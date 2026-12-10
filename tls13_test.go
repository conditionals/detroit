package main

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"net"
	"net/http/httptest"
	"reflect"
	"testing"
	"time"
)

type flightRecorder struct {
	net.Conn
	newFlight bool
	flights   [][]byte
}

func (c *flightRecorder) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	if n != 0 {
		c.newFlight = true
	}
	return n, err
}

func (c *flightRecorder) Write(p []byte) (int, error) {
	n, err := c.Conn.Write(p)
	if c.newFlight || len(c.flights) == 0 {
		c.flights = append(c.flights, nil)
		c.newFlight = false
	}
	i := len(c.flights) - 1
	c.flights[i] = append(c.flights[i], p[:n]...)
	return n, err
}

func TestTLSCompatibilityRecord(t *testing.T) {
	for _, tt := range []struct {
		curve tls.CurveID
		want  [][]byte
	}{
		{tls.X25519, [][]byte{{22}, {20, 23}}},
		{tls.CurveP256, [][]byte{{22}, {20, 22}, {23}}},
	} {
		t.Run(tt.curve.String(), func(t *testing.T) {
			server := httptest.NewUnstartedServer(nil)
			server.TLS = &tls.Config{CurvePreferences: []tls.CurveID{tt.curve}}
			server.StartTLS()
			defer server.Close()

			conn, err := net.DialTimeout("tcp", server.Listener.Addr().String(), 3*time.Second)
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			conn.SetDeadline(time.Now().Add(3 * time.Second))
			recording := &flightRecorder{Conn: conn}
			roots := x509.NewCertPool()
			roots.AddCert(server.Certificate())
			client := fetchClient{roots: roots}
			if _, err := client.handshake(recording, "127.0.0.1", server.Listener.Addr().String()); err != nil {
				t.Fatal(err)
			}

			var flights [][]byte
			for _, stream := range recording.flights {
				var types []byte
				for len(stream) > 0 {
					if len(stream) < 5 {
						t.Fatal("incomplete outgoing record header")
					}
					size := 5 + int(binary.BigEndian.Uint16(stream[3:5]))
					if size > len(stream) {
						t.Fatal("incomplete outgoing record")
					}
					if stream[0] == 20 && !bytes.Equal(stream[:size], []byte{20, 3, 3, 0, 1, 1}) {
						t.Fatalf("invalid compatibility record %x", stream[:size])
					}
					types = append(types, stream[0])
					stream = stream[size:]
				}
				flights = append(flights, types)
			}
			if !reflect.DeepEqual(flights, tt.want) {
				t.Fatalf("client record types by flight = %v, want %v", flights, tt.want)
			}
		})
	}
}

func TestALPSNegotiation(t *testing.T) {
	h2 := extBytes(16, []byte{0, 3, 2, 'h', '2'})
	empty := extBytes(applicationSettingsExtension, nil)
	for _, tt := range []struct {
		name       string
		extensions [][]byte
		wantALPS   bool
		wantError  bool
	}{
		{"absent", [][]byte{h2}, false, false},
		{"empty", [][]byte{h2, empty}, true, false},
		{"before_alpn", [][]byte{empty, h2}, true, false},
		{"no_alpn", [][]byte{empty}, false, true},
		{"duplicate", [][]byte{h2, empty, empty}, false, true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			block := bytes.Join(tt.extensions, nil)
			_, settings, err := parseServerExtensions(append(u16(uint16(len(block))), block...))
			if (err != nil) != tt.wantError || (settings != nil) != tt.wantALPS {
				t.Fatalf("settings present = %t, error = %v", settings != nil, err)
			}
			if err != nil {
				return
			}
			suite, secret := suites[0x1301], make([]byte, 32)
			tr := &transcript{raw: []byte("server transcript")}
			flight := clientFinishedFlight(suite, secret, tr, settings != nil)
			msgs := parseHandshakeMessages(flight)
			expected := &transcript{raw: []byte("server transcript")}
			if tt.wantALPS {
				reply := []byte{8, 0, 0, 6, 0, 4, 0x44, 0xcd, 0, 0}
				if len(msgs) != 2 || !bytes.Equal(msgs[0].raw, reply) {
					t.Fatal("missing ALPS reply")
				}
				expected.add(reply)
				msgs = msgs[1:]
			}
			if len(msgs) != 1 || msgs[0].typ != 20 || !verifyFinished(suite, secret, expected, msgs[0].body) {
				t.Fatal("invalid client Finished")
			}
		})
	}
}

func TestALPSSettings(t *testing.T) {
	settings := h2PeerSettings{encoderLimit: 4096}
	tableLimit := frame(frameSettings, 0, 0, []byte{0, 1, 0, 0, 0, 128})
	if err := settings.applyALPS(tableLimit); err != nil || settings.encoderLimit != 128 || !settings.resizeEncoder {
		t.Fatalf("HPACK limit not applied: %v", err)
	}
	for _, bad := range [][]byte{tableLimit[:len(tableLimit)-1], frame(frameSettings, flagAck, 0, nil), frame(frameData, 0, 1, nil), frame(0x89, 0, 0, []byte{0, 1})} {
		if err := settings.applyALPS(bad); err == nil {
			t.Error("accepted malformed ALPS frame")
		}
	}
}
