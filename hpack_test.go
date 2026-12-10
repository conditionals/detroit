package main

import (
	"bytes"
	"encoding/hex"
	"slices"
	"testing"
)

func TestHPACKRequestExamples(t *testing.T) {
	// RFC 7541 Appendix C.4 encodes three requests in the same context.
	basic := []headerField{{":method", "GET"}, {":scheme", "http"}, {":path", "/"}, {":authority", "www.example.com"}}
	requests := []struct {
		fields []headerField
		block  string
	}{
		{basic, "828684418cf1e3c2e5f23a6ba0ab90f4ff"},
		{append(slices.Clone(basic), headerField{"cache-control", "no-cache"}), "828684be5886a8eb10649cbf"},
		{[]headerField{{":method", "GET"}, {":scheme", "https"}, {":path", "/index.html"}, {":authority", "www.example.com"}, {"custom-key", "custom-value"}}, "828785bf408825a849e95ba97d7f8925a849e95bb8e8b4bf"},
	}
	encoder := newHPACKTable()
	for i, req := range requests {
		if got := hex.EncodeToString(encoder.encode(nil, req.fields)); got != req.block {
			t.Errorf("request %d encoded as %s, want %s", i+1, got, req.block)
		}
	}
}

func TestHPACKEncoderLimitChanges(t *testing.T) {
	s := newH2Session(&tlsConn{peerSettings: h2PeerSettings{encoderLimit: initialHeaderTableSize}}, "localhost")
	decoder := newHPACKTable()
	fields := []headerField{{"x-sample", "one"}}
	roundTrip := func() []byte {
		t.Helper()
		block := s.encodeRequestHeaders(fields)
		got, err := decoder.decode(block)
		if err != nil || !slices.Equal(got, fields) {
			t.Fatalf("got %v, error %v", got, err)
		}
		return block
	}
	roundTrip()
	if !bytes.Equal(roundTrip(), []byte{0xbe}) {
		t.Fatal("expected indexed field on second request")
	}
	if err := s.h2PeerSettings.apply([]byte{0, 1, 0, 0, 0, 0, 0, 1, 0, 0, 1, 0}); err != nil {
		t.Fatal(err)
	}
	got := roundTrip()
	if !bytes.HasPrefix(got, []byte{0x20, 0x3f, 0xe1, 0x01, 0x40}) {
		t.Fatalf("missing shrink, grow or literal after eviction: %x", got)
	}
	if !bytes.Equal(roundTrip(), []byte{0xbe}) {
		t.Fatal("did not resume indexing after growth")
	}
}
