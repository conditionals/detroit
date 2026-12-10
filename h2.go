package main

// HTTP/2 framing written from scratch (RFC 7540/9113), replicating the
// exact first-flight frame sequence Chrome 160 sends:
//
//   SETTINGS [HEADER_TABLE_SIZE=65536, ENABLE_PUSH=0,
//             INITIAL_WINDOW_SIZE=6291456, MAX_HEADER_LIST_SIZE=262144]
//   WINDOW_UPDATE (stream 0, increment 15663105)
//   HEADERS (stream 1, flags 0x25 = END_STREAM|END_HEADERS|PRIORITY,
//            priority: exclusive, depends on stream 0, weight 256)
//
// with Chrome's pseudo-header order (:method, :authority, :scheme, :path)
// and Chrome's header order and values.

import (
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"strconv"
	"time"

	"golang.org/x/crypto/cryptobyte"
)

const (
	defaultFrameSize   = 16384
	maxHeaderTableSize = 65536
	maxHeaderListSize  = 262144

	frameData         = 0x0
	frameHeaders      = 0x1
	frameRSTStream    = 0x3
	frameSettings     = 0x4
	framePushPromise  = 0x5
	framePing         = 0x6
	frameGoAway       = 0x7
	frameWindowUpdate = 0x8
	frameContinuation = 0x9

	flagEndStream  = 0x1
	flagAck        = 0x1
	flagEndHeaders = 0x4
	flagPadded     = 0x8
	flagPriority   = 0x20
)

func frame(typ, flags byte, streamID uint32, payload []byte) []byte {
	out := make([]byte, 0, 9+len(payload))
	out = append(out, byte(len(payload)>>16), byte(len(payload)>>8), byte(len(payload)))
	out = append(out, typ, flags)
	var s [4]byte
	binary.BigEndian.PutUint32(s[:], streamID)
	out = append(out, s[:]...)
	return append(out, payload...)
}

// chromeSettings is the SETTINGS payload Chrome 160 emits, in order.
func chromeSettings() []byte {
	var p []byte
	add := func(id uint16, val uint32) {
		var b [2]byte
		binary.BigEndian.PutUint16(b[:], id)
		p = append(p, b[:]...)
		var v [4]byte
		binary.BigEndian.PutUint32(v[:], val)
		p = append(p, v[:]...)
	}
	add(1, maxHeaderTableSize) // HEADER_TABLE_SIZE
	add(2, 0)                  // ENABLE_PUSH
	add(4, 6291456)            // INITIAL_WINDOW_SIZE
	add(6, maxHeaderListSize)  // MAX_HEADER_LIST_SIZE
	return p
}

// chromeHeaders builds Windows Chrome 158's request header list for a
// top-level navigation, matching the order and values captured from a real
// Windows Chrome 158 desktop session (detroit/attachments/navigation.pcap).
func chromeHeaders(host, path string) []headerField {
	return []headerField{
		{":method", "GET"},
		{":authority", host},
		{":scheme", "https"},
		{":path", path},
		{"sec-ch-ua", `"Chromium";v="158", "Not.A/Brand";v="24", "Google Chrome";v="158"`},
		{"sec-ch-ua-mobile", "?0"},
		{"sec-ch-ua-platform", `"Windows"`},
		{"upgrade-insecure-requests", "1"},
		{"user-agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/158.0.0.0 Safari/537.36"},
		{"accept", "text/html,application/xhtml+xml,application/xml;q=0.9,image/jxl,image/avif,image/webp,image/apng,*/*;q=0.8,application/signed-exchange;v=b3;q=0.7"},
		{"sec-fetch-site", "none"},
		{"sec-fetch-mode", "navigate"},
		{"sec-fetch-user", "?1"},
		{"sec-fetch-dest", "document"},
		{"accept-encoding", "gzip, deflate, br, zstd"},
		{"accept-language", "en-US,en;q=0.9"},
		{"priority", "u=0, i"},
	}
}

type response struct {
	proto   string
	status  int
	headers []headerField
	body    []byte
}

// h2Session handles sequential GETs to a single origin. HPACK and unread
// frames belong to the connection, while each response has its own stream.
type h2Session struct {
	tc               *tlsConn
	host             string
	nextID           uint32
	encoder, decoder *hpackTable
	pending          []byte
	draining         bool
	finalCredit      uint32
	h2PeerSettings
}

type h2PeerSettings struct {
	encoderLimit         uint32
	smallestEncoderLimit uint32
	resizeEncoder        bool
	streamsDisabled      bool
}

func (s *h2PeerSettings) apply(data []byte) error {
	if len(data)%6 != 0 {
		return errors.New("invalid HTTP/2 SETTINGS length")
	}
	for len(data) != 0 {
		id := binary.BigEndian.Uint16(data)
		value := binary.BigEndian.Uint32(data[2:])
		switch id {
		case 1:
			// Bound encoder memory even when the peer allows a larger table.
			limit := min(value, initialHeaderTableSize)
			if limit != s.encoderLimit {
				if !s.resizeEncoder || limit < s.smallestEncoderLimit {
					s.smallestEncoderLimit = limit
				}
				s.encoderLimit = limit
				s.resizeEncoder = true
			}
		case 3:
			s.streamsDisabled = value == 0
		case 4:
			if value > 0x7fffffff {
				return errors.New("invalid HTTP/2 initial window size")
			}
		case 5:
			if value < defaultFrameSize || value > 0xffffff {
				return errors.New("invalid HTTP/2 maximum frame size")
			}
		}
		data = data[6:]
	}
	return nil
}

// Settings carried in ALPS are acknowledged by the TLS handshake.
func (s *h2PeerSettings) applyALPS(data []byte) error {
	for len(data) > 0 {
		if len(data) < 9 {
			return errors.New("short ALPS frame header")
		}
		n := int(data[0])<<16 | int(data[1])<<8 | int(data[2])
		if n > len(data)-9 || binary.BigEndian.Uint32(data[5:9])&0x7fffffff != 0 {
			return errors.New("invalid ALPS frame")
		}
		body := data[9 : 9+n]
		switch data[3] {
		case frameSettings:
			if data[4]&flagAck != 0 {
				return errors.New("unexpected SETTINGS ACK in ALPS")
			}
			if err := s.apply(body); err != nil {
				return err
			}
		case 0x89: // ACCEPT_CH contains length-prefixed (origin, hints) pairs.
			pairs := cryptobyte.String(body)
			for !pairs.Empty() {
				var origin, hints cryptobyte.String
				if !pairs.ReadUint16LengthPrefixed(&origin) || !pairs.ReadUint16LengthPrefixed(&hints) {
					return errors.New("invalid ALPS ACCEPT_CH")
				}
			}
		default:
			if data[3] <= frameContinuation {
				return fmt.Errorf("HTTP/2 frame type %d forbidden in ALPS", data[3])
			}
			// Ignore unrecognized extension frames.
		}
		data = data[9+n:]
	}
	return nil
}

func newH2Session(tc *tlsConn, host string) *h2Session {
	return &h2Session{tc: tc, host: host, nextID: 1, encoder: newHPACKTable(), decoder: newHPACKTable(), h2PeerSettings: tc.peerSettings}
}

func (s *h2Session) get(path string) (*response, error) {
	if s.streamsDisabled {
		return nil, errors.New("peer permits no new HTTP/2 streams")
	}
	requestID := s.nextID
	s.nextID += 2
	if requestID == 0x7fffffff {
		s.draining = true
	}
	tc := s.tc
	block := s.encodeRequestHeaders(chromeHeaders(s.host, path))

	var flight []byte
	if requestID == 1 {
		flight = append(flight, "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"...)
		if partialFlight < 1 {
			flight = append(flight, frame(frameSettings, 0, 0, chromeSettings())...)
		}
		if partialFlight < 2 {
			flight = append(flight, frame(frameWindowUpdate, 0, 0, be32(15663105))...)
		}
	}
	if s.finalCredit > 0 {
		flight = append(flight, frame(frameWindowUpdate, 0, 0, be32(s.finalCredit))...)
		s.finalCredit = 0
	}
	if partialFlight < 3 {
		flight = appendRequestHeaders(flight, requestID, block)
	}
	if delayFlight {
		time.Sleep(300 * time.Millisecond)
	}
	if debugH2 {
		fmt.Fprintf(stderr, "h2dbg: flight %x\n", flight)
	}
	if noFlight {
		time.Sleep(3 * time.Second)
		return &response{proto: "HTTP/2", status: 0}, nil
	}
	if err := tc.writeAppData(flight); err != nil {
		return nil, err
	}

	resp := &response{proto: "HTTP/2"}
	rbuf := s.pending
	var headerBlock []byte
	var awaitingContinuation, headerEndStream bool
	done := false

	for !done {
		// ensure at least one frame (or a fragment) is buffered
		for len(rbuf) < 9 {
			chunk, err := tc.readAppData()
			if err != nil {
				return nil, fmt.Errorf("reading h2 response: %w", err)
			}
			rbuf = append(rbuf, chunk...)
		}
		flen := int(rbuf[0])<<16 | int(rbuf[1])<<8 | int(rbuf[2])
		if flen > defaultFrameSize {
			return nil, errors.New("HTTP/2 frame exceeds advertised maximum")
		}
		for len(rbuf) < 9+flen {
			chunk, err := tc.readAppData()
			if err != nil {
				return nil, fmt.Errorf("reading h2 response: %w", err)
			}
			rbuf = append(rbuf, chunk...)
		}
		f := rbuf[:9+flen]
		rbuf = rbuf[9+flen:]

		typ := f[3]
		if debugH2 {
			fmt.Fprintf(stderr, "h2dbg: recv frame type %d flags %02x stream %d len %d\n", typ, f[4], binary.BigEndian.Uint32(f[5:9])&0x7fffffff, flen)
		}
		flags := f[4]
		streamID := binary.BigEndian.Uint32(f[5:9]) & 0x7fffffff
		data := f[9:]

		if awaitingContinuation && typ != frameContinuation {
			return nil, errors.New("interrupted HTTP/2 header block")
		}
		switch typ {
		case frameSettings:
			if streamID != 0 || len(data)%6 != 0 || (flags&flagAck != 0 && len(data) != 0) {
				return nil, errors.New("invalid HTTP/2 SETTINGS")
			}
			if flags&flagAck == 0 {
				if err := s.h2PeerSettings.apply(data); err != nil {
					return nil, err
				}
				// acknowledge server settings
				if err := tc.writeAppData(frame(frameSettings, flagAck, 0, nil)); err != nil {
					return nil, err
				}
			}
		case framePing:
			if flags&flagAck == 0 {
				if err := tc.writeAppData(frame(framePing, flagAck, 0, data)); err != nil {
					return nil, err
				}
			}
		case frameHeaders, frameContinuation:
			if streamID != requestID || (typ == frameContinuation && !awaitingContinuation) {
				return nil, errors.New("unexpected HTTP/2 header fragment")
			}
			fragment := data
			if typ == frameHeaders {
				headerEndStream = flags&flagEndStream != 0
				var err error
				fragment, err = unpadFrame(data, flags)
				if err != nil {
					return nil, err
				}
				if flags&flagPriority != 0 {
					if len(fragment) < 5 {
						return nil, errors.New("truncated HTTP/2 priority")
					}
					fragment = fragment[5:]
				}
			}
			headerBlock = append(headerBlock, fragment...)
			awaitingContinuation = flags&flagEndHeaders == 0
			if len(headerBlock) > 1<<20 {
				return nil, errors.New("HTTP/2 header block too large")
			}
			if !awaitingContinuation {
				fields, err := s.decoder.decode(headerBlock)
				if err != nil {
					return nil, err
				}
				headerBlock = nil
				if err := resp.acceptHeaders(fields, headerEndStream); err != nil {
					return nil, err
				}
				done = headerEndStream
			}
		case frameData:
			if streamID != requestID || resp.status == 0 {
				return nil, errors.New("unexpected HTTP/2 DATA")
			}
			body, err := unpadFrame(data, flags)
			if err != nil {
				return nil, err
			}
			if len(body) > maxReceivedBody-len(resp.body) {
				return nil, fmt.Errorf("%w (%d bytes)", errBodyTooLarge, maxReceivedBody)
			}
			resp.body = append(resp.body, body...)
			done = flags&flagEndStream != 0
			if done {
				// Stream credit expires at END_STREAM, connection credit does not.
				s.finalCredit = uint32(len(data))
			} else if len(data) > 0 {
				// Flow control counts the entire DATA payload, including padding.
				increment := be32(uint32(len(data)))
				for _, id := range []uint32{0, streamID} {
					if err := tc.writeAppData(frame(frameWindowUpdate, 0, id, increment)); err != nil {
						return nil, err
					}
				}
			}
		case frameRSTStream:
			if len(data) == 4 {
				return nil, fmt.Errorf("h2: RST_STREAM %d code %d", streamID,
					binary.BigEndian.Uint32(data))
			}
		case frameGoAway:
			if streamID != 0 || len(data) < 8 {
				return nil, errors.New("invalid HTTP/2 GOAWAY")
			}
			s.draining = true
			if binary.BigEndian.Uint32(data[:4])&0x7fffffff < requestID || binary.BigEndian.Uint32(data[4:8]) != 0 {
				return nil, errors.New("h2: server sent GOAWAY before completing stream")
			}
		case framePushPromise:
			// server push; decline by RST_STREAM on the promised stream
			if len(data) >= 4 {
				promised := binary.BigEndian.Uint32(data[:4]) & 0x7fffffff
				var code [4]byte
				binary.BigEndian.PutUint32(code[:], 8) // CANCEL
				tc.writeAppData(frame(frameRSTStream, 0, promised, code[:]))
			}
		}
	}

	s.pending = rbuf
	if err := resp.decodeBody(); err != nil {
		return nil, err
	}
	return resp, nil
}

func (s *h2Session) encodeRequestHeaders(fields []headerField) []byte {
	var block []byte
	if s.resizeEncoder {
		// RFC 7541 section 4.2 requires both sides to evict down to the
		// smallest intervening limit, even if capacity has since increased.
		s.encoder.maxSize = int(s.smallestEncoderLimit)
		s.encoder.evict()
		block = appendVarInt(block, 5, 0x20, s.encoder.maxSize)
		if s.smallestEncoderLimit != s.encoderLimit {
			s.encoder.maxSize = int(s.encoderLimit)
			block = appendVarInt(block, 5, 0x20, s.encoder.maxSize)
		}
		s.resizeEncoder = false
	}
	return s.encoder.encode(block, fields)
}

// appendRequestHeaders splits one HPACK block across consecutive frames.
// END_STREAM belongs to HEADERS even if CONTINUATION carries END_HEADERS.
func appendRequestHeaders(dst []byte, streamID uint32, block []byte) []byte {
	priority := []byte{0x80, 0, 0, 0, 0xff}
	n := min(len(block), defaultFrameSize-len(priority))
	flags := byte(flagEndStream | flagPriority)
	if n == len(block) {
		flags |= flagEndHeaders
	}
	dst = append(dst, frame(frameHeaders, flags, streamID, append(priority, block[:n]...))...)
	block = block[n:]
	for len(block) != 0 {
		n = min(len(block), defaultFrameSize)
		flags = 0
		if n == len(block) {
			flags = flagEndHeaders
		}
		dst = append(dst, frame(frameContinuation, flags, streamID, block[:n])...)
		block = block[n:]
	}
	return dst
}

func unpadFrame(data []byte, flags byte) ([]byte, error) {
	if flags&flagPadded == 0 {
		return data, nil
	}
	if len(data) == 0 || int(data[0]) >= len(data) {
		return nil, errors.New("invalid HTTP/2 frame padding")
	}
	return data[1 : len(data)-int(data[0])], nil
}

func (r *response) acceptHeaders(fields []headerField, endStream bool) error {
	if r.status != 0 {
		if !endStream {
			return errors.New("HTTP/2 trailers did not end stream")
		}
		return nil // Trailers do not change the response metadata.
	}
	if len(fields) == 0 || fields[0].name != ":status" || len(fields[0].value) != 3 {
		return errors.New("missing HTTP/2 response status")
	}
	status, err := strconv.Atoi(fields[0].value)
	if err != nil || status < 100 || status > 599 {
		return errors.New("invalid HTTP/2 response status")
	}
	if status < 200 {
		if endStream || status == 101 {
			return errors.New("invalid informational HTTP/2 response")
		}
		return nil
	}
	r.status = status
	r.headers = fields
	return nil
}

func be32(v uint32) []byte {
	var b [4]byte
	binary.BigEndian.PutUint32(b[:], v)
	return b[:]
}

func (r *response) header(name string) string {
	for _, h := range r.headers {
		if h.name == name {
			return h.value
		}
	}
	return ""
}

var delayFlight = os.Getenv("DETROIT_DELAY") != ""

var noFlight = os.Getenv("DETROIT_NOFLIGHT") != ""

var partialFlight = func() int {
	v := os.Getenv("DETROIT_PARTIAL")
	if v == "" {
		return 0
	}
	n := 0
	fmt.Sscanf(v, "%d", &n)
	return n
}()
