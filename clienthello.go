package main

// ClientHello construction replicating Chrome 160 (BoringSSL) on Linux,
// derived from raw ClientHello captures of chrome-headless-shell 160
// (same network stack as the desktop browser):
//
//   - record version 0x0301 on the first flight, legacy_version 0x0303
//   - GREASE cipher first; fixed cipher order after that
//   - leading GREASE extension (empty) and trailing GREASE extension
//     (1 zero byte), with the 16 real extensions uniformly shuffled between
//   - GREASE values re-rolled per connection; the supported_groups GREASE
//     value is reused for the GREASE key_share group (as BoringSSL does)
//   - ECH "grease": an outer ECH extension with a random config id, a
//     random X25519 "enc", and a random payload of 144/176/240 bytes
//     (the sizes Chrome emits to fuzz its ClientHello size)

import (
	"crypto/ecdh"
	"crypto/mlkem"
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"math/big"
	"net"
	"os"
)

// chromeCiphers is the cipher suite list after the leading GREASE entry,
// in Chrome 160 wire order (note cca9 before cca8).
var chromeCiphers = []uint16{
	0x1301, 0x1302, 0x1303,
	0xc02b, 0xc02f, 0xc02c, 0xc030,
	0xcca9, 0xcca8,
	0xc013, 0xc014,
	0x009c, 0x009d, 0x002f, 0x0035,
}

// chromeSigAlgs is Chrome 160's signature_algorithms list after the leading
// GREASE entry. 0x0904-0x0906 are the ML-DSA signature algorithm codepoints
// newer Chrome versions advertise alongside the classic suites.
var chromeSigAlgs = []uint16{
	0x0904, 0x0905, 0x0906,
	0x0403, 0x0804, 0x0401,
	0x0503, 0x0805, 0x0501,
	0x0806, 0x0601,
}

const (
	groupX25519MLKEM768 = 0x11ec
	groupX25519         = 0x001d
	groupP256           = 0x0017
	groupP384           = 0x0018
)

// greaseValue picks a random GREASE value (0x0a0a, 0x1a1a, ... 0xfafa).
func greaseValue() uint16 {
	var b [1]byte
	_, _ = rand.Read(b[:])
	return 0x0a0a + 0x1010*uint16(b[0]%16)
}

func u16(v uint16) []byte {
	var b [2]byte
	binary.BigEndian.PutUint16(b[:], v)
	return b[:]
}

func u24(v int) []byte {
	return []byte{byte(v >> 16), byte(v >> 8), byte(v)}
}

type rawExt struct {
	typ  uint16
	data []byte
}

// keyShares holds the client key material for every group we advertise.
type keyShares struct {
	mlkem   *mlkem.DecapsulationKey768 // ML-KEM-768 half of the hybrid share
	xHybrid *ecdh.PrivateKey           // X25519 half of the hybrid share
	x25519  *ecdh.PrivateKey           // the standalone X25519 share
	p256    *ecdh.PrivateKey           // generated on demand after HRR
	p384    *ecdh.PrivateKey           // generated on demand after HRR
}

func newKeyShares() (*keyShares, error) {
	ks := &keyShares{}
	var err error
	if ks.mlkem, err = mlkem.GenerateKey768(); err != nil {
		return nil, err
	}
	if ks.xHybrid, err = ecdh.X25519().GenerateKey(rand.Reader); err != nil {
		return nil, err
	}
	if ks.x25519, err = ecdh.X25519().GenerateKey(rand.Reader); err != nil {
		return nil, err
	}
	return ks, nil
}

// share returns this client's key exchange share for group g.
func (ks *keyShares) share(g uint16) []byte {
	switch g {
	case groupX25519MLKEM768:
		ek := ks.mlkem.EncapsulationKey().Bytes() // 1184 bytes
		out := make([]byte, 0, len(ek)+32)
		out = append(out, ek...)
		return append(out, ks.xHybrid.PublicKey().Bytes()...)
	case groupX25519:
		return ks.x25519.PublicKey().Bytes()
	case groupP256:
		return ks.p256.PublicKey().Bytes()
	case groupP384:
		return ks.p384.PublicKey().Bytes()
	}
	return nil
}

// ensureGroup generates key material for g if we don't have it yet
// (used when a server sends HelloRetryRequest for P-256/P-384).
func (ks *keyShares) ensureGroup(g uint16) error {
	var err error
	switch g {
	case groupP256:
		if ks.p256 == nil {
			ks.p256, err = ecdh.P256().GenerateKey(rand.Reader)
		}
	case groupP384:
		if ks.p384 == nil {
			ks.p384, err = ecdh.P384().GenerateKey(rand.Reader)
		}
	}
	return err
}

// chRandoms are the per-connection random values of the ClientHello.
type chRandoms struct {
	random    [32]byte
	sessionID [32]byte

	greaseCipher   uint16
	greaseVersions uint16
	greaseSigAlgs  uint16
	greaseExt1     uint16 // leading GREASE extension type
	greaseExt2     uint16 // trailing GREASE extension type
	greaseGroups   uint16 // used for both supported_groups and key_share

	echConfigID byte
	echEnc      [32]byte
	echPayload  []byte // 144, 176, or 240 random bytes
}

func newCHRandoms() *chRandoms {
	r := &chRandoms{
		greaseCipher:   greaseValue(),
		greaseVersions: greaseValue(),
		greaseSigAlgs:  greaseValue(),
		greaseExt1:     greaseValue(),
		greaseExt2:     greaseValue(),
		greaseGroups:   greaseValue(),
	}
	// TLS forbids duplicate extension types, including reserved values.
	for r.greaseExt2 == r.greaseExt1 {
		r.greaseExt2 = greaseValue()
	}
	_, _ = rand.Read(r.random[:])
	_, _ = rand.Read(r.sessionID[:])
	_, _ = rand.Read(r.echEnc[:])
	r.echConfigID = r.echEnc[0]
	// Chrome pads its ClientHello to one of three size buckets via the
	// ECH grease payload; mirror the observed 144/176/240 lengths.
	var b [1]byte
	_, _ = rand.Read(b[:])
	n := []int{144, 176, 240}[int(b[0])%3]
	r.echPayload = make([]byte, n)
	_, _ = rand.Read(r.echPayload)
	return r
}

func extBytes(typ uint16, data []byte) []byte {
	out := u16(typ)
	out = append(out, u16(uint16(len(data)))...)
	return append(out, data...)
}

func extSNI(host string) rawExt {
	h := []byte(host)
	var b []byte
	b = append(b, 0) // name type: host_name
	b = append(b, u16(uint16(len(h)))...)
	b = append(b, h...)
	return rawExt{0, append(u16(uint16(len(b))), b...)}
}

func extECPointFormats() rawExt {
	return rawExt{11, []byte{1, 0}}
}

func extRenegotiationInfo() rawExt {
	return rawExt{0xff01, []byte{0}}
}

func extSupportedGroups(grease uint16) rawExt {
	groups := []uint16{grease, groupX25519MLKEM768, groupX25519, groupP256, groupP384}
	var b []byte
	for _, g := range groups {
		b = append(b, u16(g)...)
	}
	return rawExt{10, append(u16(uint16(len(b))), b...)}
}

func greaseECH(r *chRandoms) rawExt {
	var b []byte
	b = append(b, 0)          // ECHClientHelloType: outer
	b = append(b, 0x00, 0x01) // KDF: HKDF-SHA256
	b = append(b, 0x00, 0x01) // AEAD: AES-128-GCM
	b = append(b, r.echConfigID)
	b = append(b, u16(32)...)
	b = append(b, r.echEnc[:]...)
	b = append(b, u16(uint16(len(r.echPayload)))...)
	b = append(b, r.echPayload...)
	return rawExt{0xfe0d, b}
}

const applicationSettingsExtension = 17613

func extALPS() rawExt {
	// ALPN-styled list containing just "h2" (as Chrome sends on TCP).
	var b []byte
	b = append(b, 0x02, 'h', '2')
	return rawExt{applicationSettingsExtension, append(u16(uint16(len(b))), b...)}
}

func extALPN() rawExt {
	var b []byte
	b = append(b, 0x02, 'h', '2')
	b = append(b, 0x08)
	b = append(b, "http/1.1"...)
	return rawExt{16, append(u16(uint16(len(b))), b...)}
}

func extSigAlgs(r *chRandoms) rawExt {
	var b []byte
	b = append(b, u16(r.greaseSigAlgs)...)
	for _, s := range chromeSigAlgs {
		b = append(b, u16(s)...)
	}
	return rawExt{13, append(u16(uint16(len(b))), b...)}
}

func extSupportedVersions(r *chRandoms) rawExt {
	b := append(u16(r.greaseVersions), 0x03, 0x04, 0x03, 0x03)
	return rawExt{43, append([]byte{byte(len(b))}, b...)}
}

func extKeyShare(r *chRandoms, ks *keyShares, onlyGroup uint16) rawExt {
	var entries []byte
	add := func(group uint16, key []byte) {
		entries = append(entries, u16(group)...)
		entries = append(entries, u16(uint16(len(key)))...)
		entries = append(entries, key...)
	}
	if onlyGroup == 0 {
		add(r.greaseGroups, []byte{0}) // 1-byte GREASE share
		add(groupX25519MLKEM768, ks.share(groupX25519MLKEM768))
		add(groupX25519, ks.share(groupX25519))
	} else {
		add(onlyGroup, ks.share(onlyGroup))
	}
	return rawExt{51, append(u16(uint16(len(entries))), entries...)}
}

// extCA34 is the 186-byte extension (type 0xCA34) Windows Chrome 158
// sends alongside ECH, captured verbatim from
// attachments/navigation.pcap frame 4. It advertises a list of
// length-prefixed {prefix, type, value} entries; Chrome does not
// document it, so the bytes are reproduced as-is.
func extCA34() rawExt {
	data, _ := hex.DecodeString(
		"00b80582df1302010582df1302060582df13020d0582df13020e0582df13020f0582df1302120582df1302130582df130214" +
			"08839a648c9b2d010708839a648c9b2d010808839a648c9b2d010908839a648c9b2d010a08839a648c9b2d010b08839a648c9b2d010c08839a648c9b2d010d08839a648c9b2d011208839a648c9b2d0113" +
			"04d679090104d679090404d679090504d679090604d679090704d679090804d679090a04d679090b04d679090c04d679090d04d679090f")
	if len(data) != 186 {
		panic("bad 0xCA34 constant")
	}
	return rawExt{0xca34, data}
}

func extCookie(cookie []byte) rawExt {
	return rawExt{44, append(u16(uint16(len(cookie))), cookie...)}
}

// buildClientHello assembles the full ClientHello handshake message
// (4-byte handshake header included). hrrGroup/cookie are set when
// rebuilding after a HelloRetryRequest.
func buildClientHello(r *chRandoms, ks *keyShares, host string, hrrGroup uint16, cookie []byte, ticket *sessionTicket, tr *transcript) ([]byte, error) {
	middle := []rawExt{
		extECPointFormats(),
		extRenegotiationInfo(),
		extSupportedGroups(r.greaseGroups),
		greaseECH(r),
		extALPS(),
		rawExt{18, nil},          // signed_certificate_timestamp
		rawExt{35, nil},          // session_ticket (empty, TLS 1.2 compat)
		rawExt{45, []byte{1, 1}}, // psk_key_exchange_modes: psk_dhe_ke
		extKeyShare(r, ks, hrrGroup),
		extALPN(),
		rawExt{27, []byte{2, 0x00, 0x02}}, // compress_certificate: brotli
		rawExt{23, nil},                   // extended_master_secret
		rawExt{5, []byte{1, 0, 0, 0, 0}},  // status_request (OCSP)
		extSigAlgs(r),
		extSupportedVersions(r),
		extCA34(),
	}
	if net.ParseIP(host) == nil {
		middle = append(middle, extSNI(host))
	}
	if len(cookie) > 0 {
		middle = append(middle, extCookie(cookie))
	}
	if noECH {
		filtered := middle[:0]
		for _, e := range middle {
			if e.typ != 0xfe0d {
				filtered = append(filtered, e)
			}
		}
		middle = filtered
	}
	shuffle(middle)

	exts := []rawExt{rawExt{r.greaseExt1, nil}} // leading GREASE, empty
	exts = append(exts, middle...)
	exts = append(exts, rawExt{r.greaseExt2, []byte{0}}) // trailing GREASE

	if ticket != nil {
		exts = append(exts, ticket.offer())
	}
	var extBlock []byte
	for _, e := range exts {
		extBlock = append(extBlock, extBytes(e.typ, e.data)...)
	}

	if len(extBlock) > 65535 {
		return nil, errors.New("ClientHello extensions exceed TLS limit")
	}
	var body []byte
	body = append(body, 0x03, 0x03) // legacy_version
	body = append(body, r.random[:]...)
	body = append(body, 32)
	body = append(body, r.sessionID[:]...)
	var cs []byte
	cs = append(cs, u16(r.greaseCipher)...)
	for _, c := range chromeCiphers {
		cs = append(cs, u16(c)...)
	}
	body = append(body, u16(uint16(len(cs)))...)
	body = append(body, cs...)
	body = append(body, 1, 0) // compression methods: null
	body = append(body, u16(uint16(len(extBlock)))...)
	body = append(body, extBlock...)

	// handshake header
	msg := append([]byte{1}, u24(len(body))...)
	msg = append(msg, body...)
	if ticket != nil {
		ticket.bind(msg, tr)
	}
	return msg, nil
}

func shuffle(v []rawExt) {
	for i := len(v) - 1; i > 0; i-- {
		j, err := rand.Int(rand.Reader, big.NewInt(int64(i+1)))
		if err != nil {
			continue
		}
		v[i], v[j.Int64()] = v[j.Int64()], v[i]
	}
}

var noECH = os.Getenv("DETROIT_NOECH") != ""
