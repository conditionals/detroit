package main

// A minimal TLS 1.3 client implementing just enough of RFC 8446 to
// complete a handshake with the Chrome-shaped ClientHello from
// clienthello.go: X25519MLKEM768 / X25519 / P-256 / P-384 key exchange
// (with HelloRetryRequest support), the three TLS 1.3 AEAD suites,
// server Finished verification, and server certificate authentication.

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"fmt"
	"hash"
	"io"
	"net"
	"os"
	"time"

	"golang.org/x/crypto/chacha20poly1305"
	"golang.org/x/crypto/cryptobyte"
)

var hrrRandom = []byte{
	0xcf, 0x21, 0xad, 0x74, 0xe5, 0x9a, 0x61, 0x11, 0xbe, 0x1d, 0x8c, 0x02, 0x1e, 0x65, 0xb8, 0x91,
	0xc2, 0xa2, 0x11, 0x16, 0x7a, 0xbb, 0x8c, 0x5e, 0x07, 0x9e, 0x09, 0xe2, 0xc8, 0xa8, 0x33, 0x9c,
}

type suiteInfo struct {
	newHash func() hash.Hash
	keyLen  int
	aead    func(key []byte) (cipher.AEAD, error)
}

var suites = map[uint16]suiteInfo{
	0x1301: {sha256.New, 16, func(k []byte) (cipher.AEAD, error) {
		c, e := aes.NewCipher(k)
		if e != nil {
			return nil, e
		}
		return cipher.NewGCM(c)
	}},
	0x1302: {sha512.New384, 32, func(k []byte) (cipher.AEAD, error) {
		c, e := aes.NewCipher(k)
		if e != nil {
			return nil, e
		}
		return cipher.NewGCM(c)
	}},
	0x1303: {sha256.New, 32, chacha20poly1305.New},
}

type cipherState struct {
	aead cipher.AEAD
	iv   []byte
	seq  uint64
}

func newCipherState(info suiteInfo, secret []byte) (*cipherState, error) {
	key := expandLabel(info.newHash, secret, "key", nil, info.keyLen)
	iv := expandLabel(info.newHash, secret, "iv", nil, 12)
	aead, err := info.aead(key)
	if err != nil {
		return nil, err
	}
	ivc := make([]byte, 12)
	copy(ivc, iv)
	return &cipherState{aead: aead, iv: ivc}, nil
}

func (s *cipherState) nonce() []byte {
	var b [8]byte
	binary.BigEndian.PutUint64(b[:], s.seq)
	n := make([]byte, 12)
	copy(n, s.iv)
	for i := 0; i < 8; i++ {
		n[4+i] ^= b[i]
	}
	return n
}

func (s *cipherState) open(hdr, body []byte) ([]byte, error) {
	pt, err := s.aead.Open(nil, s.nonce(), body, hdr)
	s.seq++
	return pt, err
}

func (s *cipherState) seal(hdr, body []byte) []byte {
	ct := s.aead.Seal(nil, s.nonce(), body, hdr)
	s.seq++
	return ct
}

// recordConn is the TLS record layer over TCP.
type recordConn struct {
	conn    net.Conn
	rCipher *cipherState
	wCipher *cipherState
}

func newRecordConn(c net.Conn) *recordConn { return &recordConn{conn: c} }

func (rc *recordConn) readExact(n int) ([]byte, error) {
	b := make([]byte, n)
	if _, err := io.ReadFull(rc.conn, b); err != nil {
		return nil, err
	}
	return b, nil
}

// readRecord returns (contentType, plaintext payload). Type-23 records are
// decrypted when read keys are installed; valid handshake CCS records are skipped; alerts
// are passed up as type 21.
func (rc *recordConn) readRecord(allowCCS bool) (byte, []byte, error) {
	var hdr []byte
	var err error
	for {
		if hdr, err = rc.readExact(5); err != nil {
			return 0, nil, err
		}
		n := int(hdr[3])<<8 | int(hdr[4])
		if n > 16384+256 || (hdr[0] != 23 && n > 16384) {
			return 0, nil, errors.New("oversized TLS record")
		}
		var body []byte
		if body, err = rc.readExact(n); err != nil {
			return 0, nil, err
		}
		switch hdr[0] {
		case 20: // Unencrypted compatibility record (RFC 8446 section 5).
			if !allowCCS || len(body) != 1 || body[0] != 1 {
				return 0, nil, errors.New("unexpected TLS change_cipher_spec")
			}
			continue
		case 21: // Alerts must use the current read keys.
			if rc.rCipher != nil {
				return 0, nil, errors.New("unexpected plaintext TLS alert")
			}
			return 21, body, nil
		case 22:
			if rc.rCipher != nil {
				return 0, nil, errors.New("unexpected plaintext handshake record after ServerHello")
			}
			if debugH2 && len(body) > 0 {
				fmt.Fprintf(stderr, "tlstdbg: recv PLAINTEXT record type 22 len %d first %02x\n", n, body[0])
			}
			return 22, body, nil
		case 23:
			if rc.rCipher == nil {
				return 0, nil, errors.New("unexpected encrypted record")
			}
			pt, err := rc.rCipher.open(hdr, body)
			if err != nil {
				return 0, nil, fmt.Errorf("record decrypt: %w", err)
			}
			if len(pt) == 0 {
				return 0, nil, errors.New("empty record")
			}
			if len(pt) > 16384+1 {
				return 0, nil, errors.New("oversized TLS inner plaintext")
			}
			// RFC 8446 5.4: TLSInnerPlaintext = content || ContentType
			// || zero padding, so the content type is the last non-zero
			// byte. Some servers (e.g. Google GFE) pad handshake records.
			i := len(pt) - 1
			for i >= 0 && pt[i] == 0 {
				i--
			}
			if i < 0 {
				return 0, nil, errors.New("all-zero record")
			}
			inner := pt[i]
			if inner == 20 {
				return 0, nil, errors.New("encrypted TLS change_cipher_spec")
			}
			if debugH2 {
				fmt.Fprintf(stderr, "tlstdbg: recv record type %d inner %d len %d (pad %d)\n", hdr[0], inner, i, len(pt)-1-i)
			}
			return inner, pt[:i], nil
		default:
			return 0, nil, fmt.Errorf("unexpected record type %d", hdr[0])
		}
	}
}

// writeRecord sends one record carrying a message of the given type
// (22 handshake, 23 application data, 20 CCS), encrypting with write
// keys when installed. ver is the legacy record version (0x0301 only for
// the initial ClientHello record, as BoringSSL sends; encrypted records
// always use 0x0303).
func (rc *recordConn) writeRecord(ctype byte, ver uint16, payload []byte) error {
	if rc.wCipher != nil && ctype != 20 {
		inner := append(append([]byte{}, payload...), ctype)
		var hdr [5]byte
		hdr[0] = 23
		hdr[1] = 0x03
		hdr[2] = 0x03
		n := len(inner) + rc.wCipher.aead.Overhead()
		hdr[3] = byte(n >> 8)
		hdr[4] = byte(n)
		ct := rc.wCipher.seal(hdr[:], inner)
		buf := append(hdr[:], ct...)
		if debugH2 {
			fmt.Fprintf(stderr, "tlstdbg: send record type %d inner %d len %d\n", hdr[0], ctype, len(payload))
		}
		_, err := rc.conn.Write(buf)
		return err
	}
	hdr := []byte{ctype, byte(ver >> 8), byte(ver), byte(len(payload) >> 8), byte(len(payload))}
	_, err := rc.conn.Write(append(hdr, payload...))
	return err
}

// A ticket or retry cookie can make the ClientHello span several records.
func (rc *recordConn) writeClientHello(ch []byte, version uint16) error {
	for len(ch) > 0 {
		n := min(16384, len(ch))
		if err := rc.writeRecord(22, version, ch[:n]); err != nil {
			return err
		}
		ch = ch[n:]
	}
	return nil
}

// writeAppData sends application data (or preface/frames) as records of at
// most 16384 bytes of plaintext.
func (rc *recordConn) writeAppData(data []byte) error {
	for len(data) > 0 {
		n := len(data)
		if n > 16384 {
			n = 16384
		}
		if err := rc.writeRecord(23, 0x0303, data[:n]); err != nil {
			return err
		}
		data = data[n:]
	}
	return nil
}

// ---- HKDF / key schedule ---------------------------------------------

func hkdfExtract(newHash func() hash.Hash, salt, ikm []byte) []byte {
	mac := hmac.New(newHash, salt)
	mac.Write(ikm)
	return mac.Sum(nil)
}

func hkdfExpand(newHash func() hash.Hash, prk, info []byte, length int) []byte {
	var out, t []byte
	for i := byte(1); len(out) < length; i++ {
		mac := hmac.New(newHash, prk)
		mac.Write(t)
		mac.Write(info)
		mac.Write([]byte{i})
		t = mac.Sum(nil)
		out = append(out, t...)
	}
	return out[:length]
}

func expandLabel(newHash func() hash.Hash, secret []byte, label string, context []byte, length int) []byte {
	full := "tls13 " + label
	info := make([]byte, 0, 3+len(full)+1+len(context))
	info = append(info, byte(length>>8), byte(length))
	info = append(info, byte(len(full)))
	info = append(info, full...)
	info = append(info, byte(len(context)))
	info = append(info, context...)
	return hkdfExpand(newHash, secret, info, length)
}

// transcript accumulates raw handshake messages.
type transcript struct{ raw []byte }

func (t *transcript) add(msg []byte) { t.raw = append(t.raw, msg...) }
func (t *transcript) hash(newHash func() hash.Hash) []byte {
	h := newHash()
	h.Write(t.raw)
	return h.Sum(nil)
}

// resetToHRRSynthetic replaces the transcript with the RFC 8446 §4.4.1
// message_hash construction used after HelloRetryRequest.
func (t *transcript) resetToHRRSynthetic(ch1 []byte, newHash func() hash.Hash) {
	h := newHash()
	h.Write(ch1)
	d := h.Sum(nil)
	syn := append([]byte{0xfe, 0, 0, byte(len(d))}, d...)
	t.raw = syn
}

// ---- ServerHello parsing ----------------------------------------------

type serverHello struct {
	cipher      uint16
	group       uint16
	serverShare []byte // real ServerHello
	hrr         bool   // HelloRetryRequest
	cookie      []byte
	tlsVersion  uint16
	resumed     bool
}

func parseServerHello(body []byte) (*serverHello, error) {
	sh := &serverHello{}
	r := body
	if len(r) < 2+32+1 {
		return nil, errors.New("short ServerHello")
	}
	r = r[2:] // legacy version
	random := r[:32]
	r = r[32:]
	if bytes.Equal(random, hrrRandom) {
		sh.hrr = true
	}
	sidLen := int(r[0])
	if sidLen > 32 || len(r) < 1+sidLen {
		return nil, errors.New("bad ServerHello session ID")
	}
	r = r[1+sidLen:]
	if len(r) < 2+1+2 {
		return nil, errors.New("short ServerHello")
	}
	sh.cipher = binary.BigEndian.Uint16(r)
	r = r[2:]
	r = r[1:] // compression
	extLen := int(binary.BigEndian.Uint16(r))
	r = r[2:]
	if extLen != len(r) {
		return nil, errors.New("bad ServerHello extensions")
	}
	for len(r) >= 4 {
		typ := binary.BigEndian.Uint16(r)
		l := int(binary.BigEndian.Uint16(r[2:]))
		if 4+l > len(r) {
			return nil, errors.New("bad extension bounds")
		}
		data := r[4 : 4+l]
		r = r[4+l:]
		switch typ {
		case 51: // key_share
			if sh.hrr {
				if debugH2 {
					fmt.Fprintf(stderr, "tlstdbg: HelloRetryRequest for group %04x\n", sh.group)
				}
				if len(data) == 2 { // selected_group
					sh.group = binary.BigEndian.Uint16(data)
				}
			} else if len(data) >= 4 {
				g := binary.BigEndian.Uint16(data)
				klen := int(binary.BigEndian.Uint16(data[2:]))
				if 4+klen <= len(data) {
					sh.group = g
					sh.serverShare = data[4 : 4+klen]
				}
			}
		case 44: // cookie
			if len(data) >= 2 {
				cl := int(binary.BigEndian.Uint16(data))
				if 2+cl <= len(data) {
					sh.cookie = data[2 : 2+cl]
				}
			}
		case 41: // pre_shared_key: we offer at most one identity.
			if sh.hrr || sh.resumed || len(data) != 2 || binary.BigEndian.Uint16(data) != 0 {
				return nil, errors.New("invalid TLS resumption identity")
			}
			sh.resumed = true
		case 16:
			return nil, errors.New("unexpected ALPN in TLS 1.3 ServerHello")
		case 43: // supported_versions (server's choice)
			if len(data) == 2 {
				sh.tlsVersion = binary.BigEndian.Uint16(data)
			}
		}
	}
	return sh, nil
}

// ---- Handshake driver --------------------------------------------------

type tlsConn struct {
	rc      *recordConn
	host    string
	info    suiteInfo
	verbose bool

	cHS, sHS, cApp, sApp       []byte
	alpn                       string
	peerSettings               h2PeerSettings
	tickets                    *ticketCache
	origin                     string
	resumptionMaster, certBody []byte
	authUntil                  time.Time
}

func (c *fetchClient) handshake(tcp net.Conn, host, origin string) (*tlsConn, error) {
	ks, err := newKeyShares()
	if err != nil {
		return nil, err
	}
	r := newCHRandoms()
	tc := &tlsConn{rc: newRecordConn(tcp), host: host, verbose: c.verbose, tickets: &c.tickets, origin: origin}
	ticket := c.tickets.take(origin, time.Now())
	if ticket != nil {
		// Recheck the original chain against today's trust roots, time and hostname.
		if _, err := verifyCertificate(ticket.certBody, host, c.roots); err != nil {
			ticket = nil
		}
	}

	tr := &transcript{}
	ch, err := buildClientHello(r, ks, host, 0, nil, ticket, tr)
	if err != nil {
		return nil, err
	}
	tr.add(ch)
	if err := tc.rc.writeClientHello(ch, 0x0301); err != nil {
		return nil, err
	}

	// --- ServerHello (possibly HelloRetryRequest) ---
	var sh *serverHello
	var retry *serverHello
	var serverHelloBuf []byte
	for {
		ct, data, err := tc.rc.readRecord(true)
		if err != nil {
			return nil, fmt.Errorf("reading ServerHello: %w", err)
		}
		if ct == 21 {
			return nil, alertError(data)
		}
		if ct != 22 {
			return nil, fmt.Errorf("expected ServerHello, got record type %d", ct)
		}
		serverHelloBuf = append(serverHelloBuf, data...)
		if len(serverHelloBuf) > 1<<17 {
			return nil, errors.New("oversized ServerHello")
		}
		msgs := parseHandshakeMessages(serverHelloBuf)
		if debugH2 {
			fmt.Fprintf(stderr, "tlstdbg: SH record carries %d messages, types:", len(msgs))
			for _, m := range msgs {
				fmt.Fprintf(stderr, " %d", m.typ)
			}
			fmt.Fprintf(stderr, "\n")
		}
		if len(msgs) == 0 {
			continue
		}
		if len(msgs[0].raw) != len(serverHelloBuf) {
			return nil, errors.New("trailing data after ServerHello")
		}
		serverHelloBuf = nil
		if msgs[0].typ != 2 {
			return nil, fmt.Errorf("expected ServerHello, got handshake %d", msgs[0].typ)
		}
		if sh, err = parseServerHello(msgs[0].body); err != nil {
			return nil, err
		}
		if sh.tlsVersion != 0x0304 {
			return nil, fmt.Errorf("server did not select TLS 1.3")
		}
		if _, ok := suites[sh.cipher]; !ok {
			return nil, fmt.Errorf("unsupported server cipher %04x", sh.cipher)
		}
		if retry != nil && (sh.hrr || retry.cipher != sh.cipher || (retry.group != 0 && retry.group != sh.group)) {
			return nil, errors.New("inconsistent ServerHello after HelloRetryRequest")
		}
		if sh.hrr {
			if sh.group != groupP256 && sh.group != groupP384 && !(sh.group == 0 && len(sh.cookie) > 0) {
				return nil, fmt.Errorf("invalid retry group %04x", sh.group)
			}
			retry = sh
			if debugH2 {
				fmt.Fprintf(stderr, "tlstdbg: HelloRetryRequest for group %04x\n", sh.group)
			}
			if err := ks.ensureGroup(sh.group); err != nil {
				return nil, err
			}
			// The synthetic message_hash must use the negotiated suite's
			// hash; the HRR ServerHello carries the cipher suite.
			tr.resetToHRRSynthetic(ch, hashFor(sh.cipher))
			tr.add(msgs[0].raw)
			if ticket != nil && (ticket.info.newHash().Size() != suites[sh.cipher].newHash().Size() || !time.Now().Before(ticket.expires)) {
				ticket = nil
			}
			ch, err = buildClientHello(r, ks, host, sh.group, sh.cookie, ticket, tr)
			if err != nil {
				return nil, err
			}
			tr.add(ch)
			// Without 0-RTT the compatibility record precedes the second
			// client flight (RFC 8446 Appendix D.4).
			if !noCCS && !lateCCS {
				if err := tc.rc.writeRecord(20, 0x0303, []byte{1}); err != nil {
					return nil, err
				}
			}
			if err := tc.rc.writeClientHello(ch, 0x0303); err != nil {
				return nil, err
			}
			continue
		}
		tr.add(msgs[0].raw)
		break
	}

	info, ok := suites[sh.cipher]
	if !ok {
		return nil, fmt.Errorf("negotiated unsupported cipher %04x", sh.cipher)
	}
	tc.info = info

	// --- shared secret ---
	if sh.group == 0 || sh.serverShare == nil {
		return nil, errors.New("server sent no key share")
	}
	secret, err := ks.sharedSecret(sh.group, sh.serverShare)
	if err != nil {
		return nil, err
	}

	// --- handshake traffic secrets ---
	zero := make([]byte, info.newHash().Size())
	emptyHash := info.newHash().Sum(nil) // hash of the empty transcript
	psk := zero
	if sh.resumed {
		if ticket == nil || ticket.info.newHash().Size() != len(zero) {
			return nil, errors.New("server selected an unoffered or incompatible TLS session")
		}
		psk = ticket.psk
		tc.certBody, tc.authUntil = ticket.certBody, ticket.authUntil
	}
	early := hkdfExtract(info.newHash, zero, psk)
	derived := expandLabel(info.newHash, early, "derived", emptyHash, len(early))
	hsSecret := hkdfExtract(info.newHash, derived, secret)
	th := tr.hash(info.newHash)

	tc.cHS = expandLabel(info.newHash, hsSecret, "c hs traffic", th, len(early))
	tc.sHS = expandLabel(info.newHash, hsSecret, "s hs traffic", th, len(early))

	if tc.rc.rCipher, err = newCipherState(info, tc.sHS); err != nil {
		return nil, err
	}
	if tc.rc.wCipher, err = newCipherState(info, tc.cHS); err != nil {
		return nil, err
	}

	// --- server flight: EE, Certificate, CertificateVerify, Finished ---
	var leaf *x509.Certificate
	var applicationSettings []byte
	var hsBuf []byte
	// A full TLS 1.3 server flight must authenticate this transcript before
	// either peer can send application data.
	expected := byte(8)
	for expected != 0 {
		ct, data, err := tc.rc.readRecord(true)
		if err != nil {
			return nil, fmt.Errorf("reading server flight: %w", err)
		}
		if ct == 21 {
			return nil, alertError(data)
		}
		if ct != 22 {
			return nil, fmt.Errorf("unexpected record type %d in handshake", ct)
		}
		hsBuf = append(hsBuf, data...)
		if len(hsBuf) > maxCertificateMessage+4+16384 {
			return nil, errors.New("server handshake message too large")
		}
		for _, m := range parseHandshakeMessages(hsBuf) {
			hsBuf = hsBuf[len(m.raw):]
			if m.typ != expected && !(expected == 11 && m.typ == 25) {
				return nil, fmt.Errorf("expected server handshake message %d, got %d", expected, m.typ)
			}
			switch m.typ {
			case 8:
				tc.alpn, applicationSettings, err = parseServerExtensions(m.body)
				if err != nil {
					return nil, err
				}
				expected = 11
				if sh.resumed {
					expected = 20
				}
			case 11, 25:
				body, err := certificateBody(m.typ, m.body)
				if err != nil {
					return nil, err
				}
				leaf, err = verifyCertificate(body, host, c.roots)
				if err != nil {
					return nil, err
				}
				tc.certBody = bytes.Clone(body)
				tc.authUntil = time.Now().Add(maxTicketLifetime)
				if leaf.NotAfter.Before(tc.authUntil) {
					tc.authUntil = leaf.NotAfter
				}
				expected = 15
			case 15:
				if err := verifyServerSignature(m.body, leaf, tr.hash(info.newHash)); err != nil {
					return nil, err
				}
				expected = 20
			case 20:
				if !verifyFinished(info, tc.sHS, tr, m.body) || len(hsBuf) != 0 {
					return nil, errors.New("invalid server Finished")
				}
				expected = 0
			}
			tr.add(m.raw)
		}
	}

	// --- application traffic secrets ---
	derived2 := expandLabel(info.newHash, hsSecret, "derived", emptyHash, len(early))
	master := hkdfExtract(info.newHash, derived2, zero)
	th = tr.hash(info.newHash)
	tc.cApp = expandLabel(info.newHash, master, "c ap traffic", th, len(early))
	tc.sApp = expandLabel(info.newHash, master, "s ap traffic", th, len(early))

	tc.peerSettings.encoderLimit = initialHeaderTableSize
	if applicationSettings != nil {
		if err := tc.peerSettings.applyALPS(applicationSettings); err != nil {
			return nil, err
		}
	}
	// --- client Finished ---
	if !noCCS && (retry == nil || lateCCS) {
		if err := tc.rc.writeRecord(20, 0x0303, []byte{1}); err != nil {
			return nil, err
		}
	}
	flight := clientFinishedFlight(info, tc.cHS, tr, applicationSettings != nil)
	if err := tc.rc.writeRecord(22, 0x0303, flight); err != nil {
		return nil, err
	}

	tc.resumptionMaster = expandLabel(info.newHash, master, "res master", tr.hash(info.newHash), len(early))

	// switch to application keys
	if tc.rc.wCipher, err = newCipherState(info, tc.cApp); err != nil {
		return nil, err
	}
	if tc.rc.rCipher, err = newCipherState(info, tc.sApp); err != nil {
		return nil, err
	}

	if c.verbose {
		fmt.Fprintf(stderr, "tls: negotiated TLS 1.3, cipher %04x, group %04x, alpn %q\n",
			sh.cipher, sh.group, tc.alpn)
	}
	return tc, nil
}

func (tc *tlsConn) writeAppData(b []byte) error { return tc.rc.writeAppData(b) }
func (tc *tlsConn) close() error                { return tc.rc.conn.Close() }

// sharedSecret computes the ECDHE secret for the negotiated group.
func (ks *keyShares) sharedSecret(group uint16, serverShare []byte) ([]byte, error) {
	switch group {
	case groupX25519MLKEM768:
		if len(serverShare) != 1088+32 {
			return nil, fmt.Errorf("bad MLKEM share length %d", len(serverShare))
		}
		mlkemSS, err := ks.mlkem.Decapsulate(serverShare[:1088])
		if err != nil {
			return nil, err
		}
		pub, err := ecdh.X25519().NewPublicKey(serverShare[1088:])
		if err != nil {
			return nil, err
		}
		xSS, err := ks.xHybrid.ECDH(pub)
		if err != nil {
			return nil, err
		}
		return append(mlkemSS, xSS...), nil
	case groupX25519:
		if len(serverShare) != 32 {
			return nil, errors.New("bad X25519 share")
		}
		pub, err := ecdh.X25519().NewPublicKey(serverShare)
		if err != nil {
			return nil, err
		}
		return ks.x25519.ECDH(pub)
	case groupP256, groupP384:
		curve := ecdh.P256()
		if group == groupP384 {
			curve = ecdh.P384()
		}
		if len(serverShare) < 33 || serverShare[0] != 4 {
			return nil, errors.New("bad EC point")
		}
		pub, err := curve.NewPublicKey(serverShare)
		if err != nil {
			return nil, err
		}
		priv := ks.p256
		if group == groupP384 {
			priv = ks.p384
		}
		if priv == nil {
			return nil, errors.New("unoffered EC key share")
		}
		return priv.ECDH(pub)
	}
	return nil, fmt.Errorf("unsupported group %04x", group)
}

// parseHandshakeMessages splits a stream of handshake messages.
func parseHandshakeMessages(b []byte) []struct {
	typ  byte
	raw  []byte
	body []byte
} {
	var out []struct {
		typ  byte
		raw  []byte
		body []byte
	}
	for len(b) >= 4 {
		l := int(b[1])<<16 | int(b[2])<<8 | int(b[3])
		if 4+l > len(b) {
			break
		}
		out = append(out, struct {
			typ  byte
			raw  []byte
			body []byte
		}{b[0], b[:4+l], b[4 : 4+l]})
		b = b[4+l:]
	}
	return out
}

func verifyFinished(info suiteInfo, secret []byte, tr *transcript, body []byte) bool {
	if len(body) == 0 {
		return false
	}
	finKey := expandLabel(info.newHash, secret, "finished", nil, info.newHash().Size())
	mac := hmac.New(info.newHash, finKey)
	mac.Write(tr.hash(info.newHash))
	return hmac.Equal(mac.Sum(nil), body)
}

func hashFor(cipher uint16) func() hash.Hash {
	if s, ok := suites[cipher]; ok {
		return s.newHash
	}
	return sha256.New
}

func clientFinishedFlight(info suiteInfo, secret []byte, tr *transcript, alps bool) []byte {
	var flight []byte
	if alps {
		// HTTP/2 sends local SETTINGS in its connection preface. The TLS
		// reply carries an empty application_settings extension.
		ext := extBytes(applicationSettingsExtension, nil)
		body := append(u16(uint16(len(ext))), ext...)
		flight = append([]byte{8}, u24(len(body))...)
		flight = append(flight, body...)
		tr.add(flight)
	}
	key := expandLabel(info.newHash, secret, "finished", nil, info.newHash().Size())
	mac := hmac.New(info.newHash, key)
	mac.Write(tr.hash(info.newHash))
	fin := mac.Sum(nil)
	finished := append([]byte{20}, u24(len(fin))...)
	finished = append(finished, fin...)
	tr.add(finished)
	return append(flight, finished...)
}

// A nil settings payload means ALPS was absent. An empty payload is a valid offer.
func parseServerExtensions(body []byte) (string, []byte, error) {
	r := cryptobyte.String(body)
	var extensions cryptobyte.String
	if !r.ReadUint16LengthPrefixed(&extensions) || !r.Empty() {
		return "", nil, errors.New("malformed EncryptedExtensions")
	}
	var protocol string
	var settings []byte
	for !extensions.Empty() {
		var typ uint16
		var data cryptobyte.String
		if !extensions.ReadUint16(&typ) || !extensions.ReadUint16LengthPrefixed(&data) {
			return "", nil, errors.New("malformed TLS extension")
		}
		switch typ {
		case applicationSettingsExtension:
			if settings != nil {
				return "", nil, errors.New("duplicate application settings")
			}
			settings = data
		case 16:
			var list, selected cryptobyte.String
			if protocol != "" || !data.ReadUint16LengthPrefixed(&list) || !data.Empty() ||
				!list.ReadUint8LengthPrefixed(&selected) || selected.Empty() || !list.Empty() {
				return "", nil, errors.New("malformed ALPN selection")
			}
			protocol = string(selected)
			if protocol != "h2" && protocol != "http/1.1" {
				return "", nil, fmt.Errorf("unexpected ALPN selection %q", protocol)
			}
		}
	}
	if settings != nil && protocol != "h2" {
		return "", nil, errors.New("application settings require negotiated h2")
	}
	return protocol, settings, nil
}

func alertError(body []byte) error {
	if len(body) == 2 {
		return fmt.Errorf("TLS alert: level %d code %d", body[0], body[1])
	}
	return fmt.Errorf("TLS alert: %x", body)
}

var noCCS = os.Getenv("DETROIT_NOCCS") != ""

var lateCCS = os.Getenv("DETROIT_LATECCS") != ""
