// detroit is a small HTTPS client for comparing TLS 1.3 and HTTP/2
// behavior with captured Chrome traffic.
//
// No anti-bot or TLS-impersonation libraries are used. The TLS 1.3
// handshake, record layer, HTTP/2 framing, and HPACK are implemented in
// this module directly on top of the standard library, low-level
// x/crypto primitives, and standalone compression codecs.
//
// Usage:
//
//	detroit https://tls.peet.ws/api/all
//	detroit -i -v https://example.com/
//	detroit -i https://example.com/first https://example.com/second
package main

import (
	"crypto/x509"
	"flag"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"strings"
	"time"
)

var stderr io.Writer = os.Stderr

var debugH2 = os.Getenv("DETROIT_DEBUG") != ""

func fetch(rawURL string, verbose bool) (*response, error) {
	return fetchWithRoots(rawURL, verbose, nil)
}

func fetchWithRoots(rawURL string, verbose bool, roots *x509.CertPool) (*response, error) {
	client := fetchClient{verbose: verbose, roots: roots}
	defer client.close()
	return client.get(rawURL)
}

// fetchClient keeps at most one same-origin HTTP/2 connection. Call get
// sequentially and close the client when the last request is complete.
type fetchClient struct {
	verbose bool
	roots   *x509.CertPool
	h2      *h2Session
	tickets ticketCache
}

func (c *fetchClient) close() {
	if c.h2 != nil {
		c.h2.tc.close()
		c.h2 = nil
	}
}

func (c *fetchClient) get(rawURL string) (*response, error) {
	u, err := url.Parse(rawURL)
	if err != nil {
		return nil, err
	}
	if u.Scheme != "https" {
		return nil, fmt.Errorf("only https:// URLs are supported (got %q)", u.Scheme)
	}
	host := u.Hostname()
	if host == "" {
		return nil, fmt.Errorf("missing HTTPS hostname")
	}
	port := u.Port()
	if port == "" {
		port = "443"
	}
	path := u.RequestURI()
	if path == "" {
		path = "/"
	}

	authority := u.Host
	if port == "443" {
		authority = host
		if strings.Contains(host, ":") {
			authority = "[" + host + "]"
		}
	}
	if c.h2 == nil || c.h2.host != authority || c.h2.draining {
		c.close()
		tcp, err := net.DialTimeout("tcp", net.JoinHostPort(host, port), 10*time.Second)
		if err != nil {
			return nil, err
		}
		tcp.SetDeadline(time.Now().Add(30 * time.Second))
		tc, err := c.handshake(tcp, host, authority)
		if err != nil {
			tcp.Close()
			return nil, err
		}
		if tc.alpn != "h2" {
			defer tcp.Close()
			return http1Get(tc, u, authority)
		}
		c.h2 = newH2Session(tc, authority)
	}
	c.h2.tc.rc.conn.SetDeadline(time.Now().Add(30 * time.Second))
	resp, err := c.h2.get(path)
	if err != nil {
		c.close()
	}
	return resp, err
}

func main() {
	showHeaders := flag.Bool("i", false, "print response status and headers")
	verbose := flag.Bool("v", false, "print handshake details")
	flag.Parse()

	urls := flag.Args()
	if len(urls) == 0 {
		urls = []string{"https://tls.peet.ws/api/all"}
	}
	client := fetchClient{verbose: *verbose}
	for _, rawURL := range urls {
		resp, err := client.get(rawURL)
		if err != nil {
			client.close()
			fmt.Fprintln(stderr, "error:", err)
			os.Exit(1)
		}
		printResponse(resp, *showHeaders)
	}
	client.close()
}

func printResponse(resp *response, showHeaders bool) {
	if showHeaders {
		fmt.Fprintf(os.Stdout, "%s %d\n", resp.proto, resp.status)
		for _, h := range resp.headers {
			if len(h.name) > 0 && h.name[0] != ':' {
				fmt.Printf("%s: %s\n", h.name, h.value)
			}
		}
		fmt.Println()
	}
	os.Stdout.Write(resp.body)
	if len(resp.body) > 0 && resp.body[len(resp.body)-1] != '\n' {
		fmt.Println()
	}
}
