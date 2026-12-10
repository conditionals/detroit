package main

import (
	"bufio"
	"bytes"
	"compress/flate"
	"compress/gzip"
	"compress/zlib"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"net/url"
	"strings"

	"github.com/andybalholm/brotli"
	"github.com/klauspost/compress/zstd"
)

const (
	maxReceivedBody = 8 << 20
	maxDecodedBody  = 32 << 20
)

var errBodyTooLarge = errors.New("response body exceeds size limit")

// Probe one byte past the budget so an exact fit succeeds and a truncated
// response can never be mistaken for a successful read.
func readBoundedBody(r io.Reader, limit int64) ([]byte, error) {
	body, err := io.ReadAll(io.LimitReader(r, limit+1))
	if int64(len(body)) > limit {
		return nil, fmt.Errorf("%w (%d bytes)", errBodyTooLarge, limit)
	}
	if err != nil {
		return nil, err
	}
	return body, nil
}

// appReader presents TLS application records as a continuous byte stream.
type appReader struct {
	tc      *tlsConn
	pending []byte
}

func (r *appReader) Read(p []byte) (int, error) {
	for len(r.pending) == 0 {
		var err error
		r.pending, err = r.tc.readAppData()
		if err != nil {
			return 0, err
		}
	}
	n := copy(p, r.pending)
	r.pending = r.pending[n:]
	return n, nil
}

func http1Get(tc *tlsConn, u *url.URL, authority string) (*response, error) {
	req := &http.Request{Method: http.MethodGet, URL: u, Host: authority, Header: make(http.Header)}
	// Reuse the navigation headers that have an HTTP/1 field equivalent.
	for _, hf := range chromeHeaders(authority, u.RequestURI()) {
		if !strings.HasPrefix(hf.name, ":") {
			req.Header.Set(hf.name, hf.value)
		}
	}
	var wire bytes.Buffer
	if err := req.Write(&wire); err != nil {
		return nil, err
	}
	if err := tc.writeAppData(wire.Bytes()); err != nil {
		return nil, err
	}
	source := &io.LimitedReader{R: &appReader{tc: tc}, N: maxHeaderListSize}
	reader := bufio.NewReader(source)
	for {
		msg, err := http.ReadResponse(reader, req)
		if err != nil {
			if source.N == 0 {
				return nil, errors.New("HTTP/1 response headers exceed size limit")
			}
			return nil, err
		}
		if msg.StatusCode == http.StatusSwitchingProtocols {
			msg.Body.Close()
			return nil, fmt.Errorf("unexpected HTTP protocol switch")
		}
		if msg.StatusCode < 200 {
			msg.Body.Close()
			continue
		}
		source.N = math.MaxInt64 // Only the body remains; it has a separate budget.
		if msg.ContentLength > maxReceivedBody {
			tc.close() // Body.Close otherwise drains unread data from the peer.
			msg.Body.Close()
			return nil, fmt.Errorf("%w (%d bytes)", errBodyTooLarge, maxReceivedBody)
		}
		resp := &response{proto: msg.Proto, status: msg.StatusCode}
		for name, values := range msg.Header {
			for _, v := range values {
				resp.headers = append(resp.headers, headerField{strings.ToLower(name), v})
			}
		}
		resp.body, err = readBoundedBody(msg.Body, maxReceivedBody)
		if err != nil {
			tc.close()
			msg.Body.Close()
			return nil, err
		}
		msg.Body.Close()
		if err := resp.decodeBody(); err != nil {
			return nil, err
		}
		return resp, nil
	}
}

func (r *response) decodeBody() error {
	if len(r.body) == 0 {
		return nil
	}
	var encodings []string
	for _, hf := range r.headers {
		if hf.name == "content-encoding" {
			encodings = append(encodings, strings.Split(strings.ToLower(hf.value), ",")...)
		}
	}
	body := r.body
	for i := len(encodings) - 1; i >= 0; i-- {
		reader, err := contentReader(strings.TrimSpace(encodings[i]), body)
		if err != nil {
			return err
		}
		if reader == nil {
			return nil
		} // preserve the original body for unknown encodings
		body, err = readBoundedBody(reader, maxDecodedBody)
		reader.Close()
		if err != nil {
			return err
		}
	}
	r.body = body
	return nil
}

func contentReader(encoding string, body []byte) (io.ReadCloser, error) {
	in := bytes.NewReader(body)
	switch encoding {
	case "identity":
		return io.NopCloser(in), nil
	case "gzip", "x-gzip":
		return gzip.NewReader(in)
	case "deflate":
		reader, err := zlib.NewReader(in)
		if err == zlib.ErrHeader {
			in.Seek(0, io.SeekStart)
			return flate.NewReader(in), nil
		}
		return reader, err
	case "br":
		return io.NopCloser(brotli.NewReader(in)), nil
	case "zstd":
		// Bound the history for both ordinary and single-segment frames.
		reader, err := zstd.NewReader(in, zstd.WithDecoderConcurrency(1), zstd.WithDecoderMaxMemory(maxDecodedBody))
		if err != nil {
			return nil, err
		}
		return reader.IOReadCloser(), nil
	default:
		return nil, nil
	}
}
