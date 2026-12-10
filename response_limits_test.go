package main

import (
	"bytes"
	"compress/gzip"
	"crypto/x509"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
)

// zeros provides large test bodies without allocating an equivalent fixture.
type zeros struct{}

func (zeros) Read(p []byte) (int, error) { clear(p); return len(p), nil }

func TestReceivedBodyLimit(t *testing.T) {
	for _, h2 := range []bool{false, true} {
		srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			n := int64(maxReceivedBody)
			if r.URL.Path != "/exact" {
				n++
			}
			if r.URL.Path == "/declared" {
				w.Header().Set("Content-Length", strconv.FormatInt(n, 10))
			}
			w.WriteHeader(200)
			w.(http.Flusher).Flush()
			io.CopyN(w, zeros{}, n)
		}))
		srv.EnableHTTP2 = h2
		srv.StartTLS()
		roots := x509.NewCertPool()
		roots.AddCert(srv.Certificate())
		c := fetchClient{roots: roots}
		for _, path := range []string{"/exact", "/streamed", "/declared"} {
			resp, err := c.get(srv.URL + path)
			if path == "/exact" {
				if err != nil || len(resp.body) != maxReceivedBody {
					t.Fatalf("h2=%t exact fit: %v", h2, err)
				}
			} else if !errors.Is(err, errBodyTooLarge) || resp != nil {
				t.Fatalf("h2=%t %s: expected size error without response, got %v", h2, path, err)
			}
		}
		c.close()
		srv.Close()
	}
}

func TestDecodedBodyLimit(t *testing.T) {
	for _, n := range []int64{maxDecodedBody, maxDecodedBody + 1} {
		var compressed bytes.Buffer
		w := gzip.NewWriter(&compressed)
		if _, err := io.CopyN(w, zeros{}, n); err != nil {
			t.Fatal(err)
		}
		if err := w.Close(); err != nil {
			t.Fatal(err)
		}
		encoding := "gzip"
		if n > maxDecodedBody {
			// The outer gzip layer must hit the limit before the inner one is parsed.
			encoding = "gzip, gzip"
		}
		r := response{headers: []headerField{{"content-encoding", encoding}}, body: compressed.Bytes()}
		err := r.decodeBody()
		if n == maxDecodedBody {
			if err != nil || int64(len(r.body)) != n {
				t.Fatalf("exact fit: %v", err)
			}
		} else if !errors.Is(err, errBodyTooLarge) {
			t.Fatalf("expected size error, got %v", err)
		}
	}
}

func TestHTTP1HeaderLimit(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Big", strings.Repeat("x", maxHeaderListSize/2))
		w.WriteHeader(http.StatusEarlyHints)
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()
	roots := x509.NewCertPool()
	roots.AddCert(srv.Certificate())
	r, err := fetchWithRoots(srv.URL, false, roots)
	if r != nil || err == nil || !strings.Contains(err.Error(), "headers exceed size limit") {
		t.Fatalf("expected cumulative HTTP/1 header limit error, got %v", err)
	}
}
