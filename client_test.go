package main

import (
	"bytes"
	"compress/gzip"
	"compress/zlib"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/andybalholm/brotli"
	"github.com/klauspost/compress/zstd"
)

func TestFetchNegotiation(t *testing.T) {
	for _, tt := range []struct {
		name  string
		alpn  []string
		proto string
		group tls.CurveID
	}{
		{"h2", []string{"h2"}, "HTTP/2", tls.X25519MLKEM768},
		{"http1", []string{"http/1.1"}, "HTTP/1.1", tls.X25519},
		{"no_alpn", []string{}, "HTTP/1.1", tls.X25519},
		{"p256_retry", []string{"h2"}, "HTTP/2", tls.CurveP256},
		{"p384_retry", []string{"h2"}, "HTTP/2", tls.CurveP384},
	} {
		t.Run(tt.name, func(t *testing.T) {
			const path = "/a%2Fb?q=x%20y"
			server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Encoding", "deflate")
				zw := zlib.NewWriter(w)
				io.WriteString(zw, strings.Join([]string{r.Host, r.RequestURI, r.TLS.NegotiatedProtocol, r.TLS.ServerName}, "|"))
				zw.Close()
			}))
			server.EnableHTTP2 = tt.proto == "HTTP/2"
			server.TLS = &tls.Config{MinVersion: tls.VersionTLS13, NextProtos: tt.alpn, CurvePreferences: []tls.CurveID{tt.group}}
			server.StartTLS()
			defer server.Close()
			roots := x509.NewCertPool()
			roots.AddCert(server.Certificate())
			resp, err := fetchWithRoots(server.URL+path, false, roots)
			if err != nil {
				t.Fatal(err)
			}
			u, _ := url.Parse(server.URL)
			wantBody := strings.Join([]string{u.Host, path, strings.Join(tt.alpn, ""), ""}, "|")
			if resp.proto != tt.proto || resp.status != 200 || string(resp.body) != wantBody {
				t.Fatalf("got %s %d %q, want %s 200 %q", resp.proto, resp.status, resp.body, tt.proto, wantBody)
			}
		})
	}
}

func TestUntrustedServer(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Error("untrusted server received HTTP request")
	}))
	defer server.Close()
	_, err := fetchWithRoots(server.URL, false, x509.NewCertPool())
	var untrusted x509.UnknownAuthorityError
	if !errors.As(err, &untrusted) {
		t.Fatalf("expected trust failure, got %v", err)
	}
}

func TestInvalidServerSignature(t *testing.T) {
	server := httptest.NewTLSServer(nil)
	defer server.Close()
	if err := verifyServerSignature([]byte{0x08, 0x04, 0, 1, 1}, server.Certificate(), bytes.Repeat([]byte{1}, 32)); err == nil {
		t.Error("accepted invalid CertificateVerify signature")
	}
}

func TestAdvertisedContentCodings(t *testing.T) {
	const content = "response with a non-ASCII path /café"
	for _, enc := range []string{"br", "zstd", "gzip, br"} {
		t.Run(enc, func(t *testing.T) {
			body := []byte(content)
			for _, token := range strings.Split(enc, ", ") {
				var dst bytes.Buffer
				var w io.WriteCloser
				switch token {
				case "br":
					w = brotli.NewWriter(&dst)
				case "zstd":
					var err error
					w, err = zstd.NewWriter(&dst)
					if err != nil {
						t.Fatal(err)
					}
				case "gzip":
					w = gzip.NewWriter(&dst)
				}
				if _, err := w.Write(body); err != nil {
					t.Fatal(err)
				}
				if err := w.Close(); err != nil {
					t.Fatal(err)
				}
				body = dst.Bytes()
			}
			r := response{headers: []headerField{{"content-encoding", enc}}, body: body}
			if err := r.decodeBody(); err != nil || string(r.body) != content {
				t.Fatalf("got %q, err %v", r.body, err)
			}
		})
	}
}

func TestCompressedCertificate(t *testing.T) {
	srv := httptest.NewTLSServer(nil)
	defer srv.Close()
	cert := srv.Certificate()
	entry := append(u24(len(cert.Raw)), cert.Raw...)
	entry = append(entry, 0, 0)
	plain := append([]byte{0}, u24(len(entry))...)
	plain = append(plain, entry...)
	var compressed bytes.Buffer
	w := brotli.NewWriter(&compressed)
	if _, err := w.Write(plain); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	msg := append([]byte{0, 2}, u24(len(plain))...)
	msg = append(msg, u24(compressed.Len())...)
	msg = append(msg, compressed.Bytes()...)
	body, err := certificateBody(25, msg)
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(cert)
	leaf, err := verifyCertificate(body, "127.0.0.1", roots)
	if err != nil || !cert.Equal(leaf) {
		t.Fatalf("verify certificate: %v", err)
	}
	if _, err := verifyCertificate(body, "wrong.invalid", roots); err == nil {
		t.Fatal("accepted incorrect hostname")
	}
	copy(msg[2:5], u24(len(plain)-1))
	if _, err := certificateBody(25, msg); err == nil {
		t.Error("accepted incorrect uncompressed length")
	}
}

func TestFragmentedHTTP2Response(t *testing.T) {
	const header = "X-Large-Header"
	value := strings.Repeat("q", 32000)
	for _, status := range []int{http.StatusOK, http.StatusNoContent} {
		server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("X-Early", "hint")
			w.WriteHeader(http.StatusEarlyHints)
			w.Header().Del("X-Early")
			w.Header().Set(header, value)
			w.WriteHeader(status)
			if status != http.StatusNoContent {
				io.WriteString(w, "body")
			}
		}))
		server.EnableHTTP2 = true
		server.StartTLS()
		roots := x509.NewCertPool()
		roots.AddCert(server.Certificate())
		resp, err := fetchWithRoots(server.URL, false, roots)
		server.Close()
		if err != nil {
			t.Fatal(err)
		}
		if resp.status != status || resp.header("x-early") != "" || resp.header("x-large-header") != value {
			t.Errorf("got status %d, early header %q, large header length %d for %d", resp.status, resp.header("x-early"), len(resp.header("x-large-header")), status)
		}
	}
}

func TestHTTP2SessionReuse(t *testing.T) {
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Connection", r.RemoteAddr)
		io.WriteString(w, r.RequestURI)
	})
	start := func() *httptest.Server {
		server := httptest.NewUnstartedServer(handler)
		server.EnableHTTP2 = true
		server.StartTLS()
		t.Cleanup(server.Close)
		return server
	}
	first, second := start(), start()
	roots := x509.NewCertPool()
	roots.AddCert(first.Certificate())
	roots.AddCert(second.Certificate())
	client := fetchClient{roots: roots}
	defer client.close()
	var peer string
	for _, path := range []string{"/one", "/two", "/document", "/style"} {
		resp, err := client.get(first.URL + path)
		if err != nil {
			t.Fatal(err)
		}
		if resp.status != 200 || string(resp.body) != path {
			t.Fatalf("unexpected response to %q", path)
		}
		current := resp.header("x-connection")
		if current == "" || (peer != "" && peer != current) {
			t.Fatal("expected same TCP connection")
		}
		peer = current
	}
	if client.h2.nextID != 9 {
		t.Errorf("next stream = %d, want 9", client.h2.nextID)
	}
	original := client.h2
	if _, err := client.get(second.URL + "/other"); err != nil {
		t.Fatal(err)
	}
	if client.h2 == original || client.h2.nextID != 3 {
		t.Fatal("connection crossed origins")
	}
}

func TestHPACKTableShrink(t *testing.T) {
	d := newHPACKTable()
	if _, err := d.decode(newHPACKTable().encode(nil, []headerField{{"x-session", "abc"}})); err != nil {
		t.Fatal(err)
	}
	if _, err := d.decode([]byte{0xbe}); err != nil {
		t.Fatalf("missing dynamic entry: %v", err)
	}
	if _, err := d.decode([]byte{0x20, 0xbe}); err == nil {
		t.Error("used an entry evicted by size update")
	}
	d = newHPACKTable()
	if _, err := d.decode(appendVarInt(nil, 5, 0x20, 65537)); err == nil {
		t.Error("accepted table above advertised limit")
	}
	if _, err := d.decode([]byte{0x88, 0x20}); err == nil {
		t.Error("accepted late table size update")
	}
}

func TestHTTP2LongRequestTarget(t *testing.T) {
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, r.RequestURI)
	}))
	server.EnableHTTP2 = true
	server.Config.HTTP2 = &http.HTTP2Config{MaxReadFrameSize: 16384, MaxDecoderHeaderTableSize: 256}
	server.StartTLS()
	defer server.Close()
	roots := x509.NewCertPool()
	roots.AddCert(server.Certificate())
	client := fetchClient{roots: roots}
	defer client.close()
	for _, path := range []string{"/short", "/query?q=" + strings.Repeat("abcdef0123456789", 4096), "/short"} {
		resp, err := client.get(server.URL + path)
		if err != nil {
			t.Fatalf("target of %d bytes: %v", len(path), err)
		}
		if resp.status != 200 || string(resp.body) != path {
			t.Errorf("request target of %d bytes failed to round trip", len(path))
		}
	}
}
