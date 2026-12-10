package main

import (
	"bytes"
	"crypto/hkdf"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"
	"time"
)

// Each HTTP/1 request creates a new TCP connection. The independent standard
// library server verifies the PSK binder, Finished and use of the ticket.
func TestTicketResumption(t *testing.T) {
	for _, group := range []tls.CurveID{tls.X25519, tls.CurveP256} {
		t.Run(group.String(), func(t *testing.T) {
			srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				fmt.Fprint(w, strconv.FormatBool(r.TLS.DidResume))
			}))
			srv.TLS = &tls.Config{NextProtos: []string{"http/1.1"}, CurvePreferences: []tls.CurveID{group}}
			srv.StartTLS()
			defer srv.Close()
			roots := x509.NewCertPool()
			roots.AddCert(srv.Certificate())
			c := fetchClient{roots: roots}
			defer c.close()
			for i, want := range []bool{false, true, true, false, true} {
				if i == 3 {
					srv.TLS.SetSessionTicketKeys([][32]byte{{1, 2, 3}})
				}
				r, err := c.get(srv.URL)
				if err != nil {
					t.Fatal(err)
				}
				if string(r.body) != strconv.FormatBool(want) {
					t.Fatalf("connection %d: resumed=%s, want %t", i, r.body, want)
				}
			}
			// A changed trust policy also applies to resumed sessions.
			c.roots = x509.NewCertPool()
			if _, err := c.get(srv.URL); err == nil {
				t.Fatal("resumed an untrusted peer")
			}
		})
	}
}

func newPostHandshakePair(t *testing.T, info suiteInfo) (*tlsConn, *recordConn) {
	t.Helper()
	a, b := net.Pipe()
	t.Cleanup(func() { a.Close(); b.Close() })
	a.SetDeadline(time.Now().Add(3 * time.Second))
	b.SetDeadline(time.Now().Add(3 * time.Second))
	c := &tlsConn{info: info, rc: newRecordConn(a), cApp: bytes.Repeat([]byte{1}, info.newHash().Size()), sApp: bytes.Repeat([]byte{2}, info.newHash().Size())}
	peer := newRecordConn(b)
	var err error
	for _, side := range []struct {
		state  **cipherState
		secret []byte
	}{
		{&c.rc.rCipher, c.sApp}, {&peer.wCipher, c.sApp}, {&c.rc.wCipher, c.cApp}, {&peer.rCipher, c.cApp},
	} {
		*side.state, err = newCipherState(info, side.secret)
		if err != nil {
			t.Fatal(err)
		}
	}
	return c, peer
}

// Use the standard library HKDF implementation as the peer's key schedule.
func peerNextKey(info suiteInfo, secret []byte) []byte {
	label := append([]byte{0, byte(len(secret)), 17}, []byte("tls13 traffic upd")...)
	key, err := hkdf.Expand(info.newHash, secret, string(append(label, 0)), len(secret))
	if err != nil {
		panic(err)
	}
	return key
}

func TestKeyUpdateExchange(t *testing.T) {
	for id, info := range suites {
		t.Run(fmt.Sprintf("%04x", id), func(t *testing.T) {
			c, p := newPostHandshakePair(t, info)
			readSecret, writeSecret := bytes.Clone(c.cApp), bytes.Clone(c.sApp)
			peerDone := make(chan error, 1)
			go func() {
				peerDone <- func() error {
					for _, request := range []byte{0, 1, 1} {
						if err := p.writeRecord(22, 0x0303, []byte{24, 0}); err != nil {
							return err
						}
						if err := p.writeRecord(22, 0x0303, []byte{0, 1, request}); err != nil {
							return err
						}
						writeSecret = peerNextKey(info, writeSecret)
						var err error
						p.wCipher, err = newCipherState(info, writeSecret)
						if err != nil {
							return err
						}
						if request == 1 {
							typ, data, err := p.readRecord(false)
							if err != nil {
								return err
							}
							if typ != 22 || !bytes.Equal(data, []byte{24, 0, 0, 1, 0}) {
								return fmt.Errorf("wrong KeyUpdate response")
							}
							readSecret = peerNextKey(info, readSecret)
							p.rCipher, err = newCipherState(info, readSecret)
							if err != nil {
								return err
							}
						}
						if err := p.writeAppData([]byte("data")); err != nil {
							return err
						}
						typ, data, err := p.readRecord(false)
						if err != nil {
							return err
						}
						if typ != 23 || string(data) != "reply" {
							return fmt.Errorf("invalid application reply")
						}
					}
					return nil
				}()
			}()
			for range 3 {
				data, err := c.readAppData()
				if err != nil || string(data) != "data" {
					t.Fatalf("read after update: %v", err)
				}
				if err := c.writeAppData([]byte("reply")); err != nil {
					t.Fatal(err)
				}
			}
			if err := <-peerDone; err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestTicketFraming(t *testing.T) {
	c, p := newPostHandshakePair(t, suites[0x1301])
	c.tickets = &ticketCache{}
	c.resumptionMaster = make([]byte, 32)
	c.authUntil = time.Now().Add(time.Hour)
	makeTicket := func(id byte) []byte {
		body := []byte{0, 0, 0, 60, 0, 0, 0, 1, 1, id, 0, 1, id, 0, 0}
		return append(append([]byte{4}, u24(len(body))...), body...)
	}
	first, second := makeTicket(1), makeTicket(2)
	done := make(chan error, 1)
	go func() {
		err := p.writeRecord(22, 0x0303, first[:2])
		if err == nil {
			err = p.writeRecord(22, 0x0303, append(bytes.Clone(first[2:]), second...))
		}
		if err == nil {
			err = p.writeAppData([]byte("ok"))
		}
		done <- err
	}()
	data, err := c.readAppData()
	if err != nil || string(data) != "ok" {
		t.Fatal("ticket records interrupted application data", err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if len(c.tickets.entries) != 2 || bytes.Equal(c.tickets.entries[0].psk, c.tickets.entries[1].psk) {
		t.Fatal("missing distinct ticket PSKs")
	}
}

func TestTicketCache(t *testing.T) {
	var cache ticketCache
	now := time.Now()
	put := func(origin string, id byte) {
		cache.put(&sessionTicket{origin: origin, identity: []byte{id}, issued: now, expires: now.Add(time.Minute)})
	}
	for _, id := range []byte{1, 2, 3, 3} {
		put("example.test", id)
	}
	if cache.take("example.test:4433", now) != nil {
		t.Fatal("ticket crossed origin boundary")
	}
	for _, want := range []byte{3, 2} {
		got := cache.take("example.test", now)
		if got == nil || got.identity[0] != want {
			t.Fatalf("expected ticket %d", want)
		}
	}
	if cache.take("example.test", now) != nil {
		t.Fatal("used or evicted ticket remained available")
	}
	for i := 0; i <= maxCachedTickets; i++ {
		put(strconv.Itoa(i), byte(i))
	}
	if len(cache.entries) != maxCachedTickets || cache.take("0", now) != nil {
		t.Fatal("oldest ticket survived a full cache")
	}
	if cache.take("1", now.Add(time.Minute)) != nil || len(cache.entries) != 0 {
		t.Fatal("expired tickets remained available")
	}
}

func TestPostHandshakeAlerts(t *testing.T) {
	for _, tt := range []struct {
		name   string
		record []byte
		alert  byte
	}{
		{"key_update_value", []byte{24, 0, 0, 1, 2}, 47},
		{"key_update_length", []byte{24, 0, 0, 2}, 50},
		{"key_boundary", []byte{24, 0, 0, 1, 0, 4}, 10},
		{"oversize_ticket", []byte{4, 255, 255, 255}, 50},
		{"malformed_ticket", []byte{4, 0, 0, 0}, 50},
		{"unexpected", []byte{8, 0, 0, 0}, 10},
	} {
		t.Run(tt.name, func(t *testing.T) {
			c, p := newPostHandshakePair(t, suites[0x1301])
			done := make(chan error, 1)
			go func() {
				if err := p.writeRecord(22, 0x0303, tt.record); err != nil {
					done <- err
					return
				}
				typ, data, err := p.readRecord(false)
				if err == nil && (typ != 21 || !bytes.Equal(data, []byte{2, tt.alert})) {
					err = fmt.Errorf("wrong alert")
				}
				done <- err
			}()
			if _, err := c.readAppData(); err == nil || err == io.EOF {
				t.Fatal("expected TLS protocol error")
			}
			if err := <-done; err != nil {
				t.Fatal(err)
			}
		})
	}
}
