package main

import (
	"bytes"
	"crypto/hmac"
	"errors"
	"fmt"
	"io"
	"slices"
	"time"

	"golang.org/x/crypto/cryptobyte"
)

const (
	maxTicketLifetime = 7 * 24 * time.Hour
	// Keep even a full cache small. Larger, valid tickets may be discarded.
	maxCachedTicketSize = 8 << 10
	maxCachedTickets    = 16
	// Two uint32s and the largest possible nonce, ticket and extensions vectors.
	maxTicketMessage = 8 + 1 + 255 + 2 + 65535 + 2 + 65535
)

type sessionTicket struct {
	origin          string
	identity, psk   []byte
	info            suiteInfo
	ageAdd          uint32
	issued, expires time.Time
	// Shared by tickets descended from the same certificate handshake.
	certBody  []byte
	authUntil time.Time
}

// Each sequential fetchClient owns its cache. Keep the newest two tickets
// per origin and consume an identity before sending it, including on errors.
type ticketCache struct{ entries []*sessionTicket }

func (c *ticketCache) put(t *sessionTicket) {
	count := 0
	for i := len(c.entries) - 1; i >= 0; i-- {
		old := c.entries[i]
		if !t.issued.Before(old.expires) || (old.origin == t.origin && (count >= 1 || bytes.Equal(old.identity, t.identity))) {
			c.entries = slices.Delete(c.entries, i, i+1)
		} else if old.origin == t.origin {
			count++
		}
	}
	if len(c.entries) == maxCachedTickets {
		c.entries = slices.Delete(c.entries, 0, 1)
	}
	c.entries = append(c.entries, t)
}

func (c *ticketCache) take(origin string, now time.Time) *sessionTicket {
	for i := len(c.entries) - 1; i >= 0; i-- {
		t := c.entries[i]
		if now.Before(t.issued) || !now.Before(t.expires) {
			c.entries = slices.Delete(c.entries, i, i+1)
		} else if t.origin == origin {
			c.entries = slices.Delete(c.entries, i, i+1)
			return t
		}
	}
	return nil
}

func (tc *tlsConn) receiveTicket(body []byte) error {
	r := cryptobyte.String(body)
	var lifetime, ageAdd uint32
	var nonce, identity, exts cryptobyte.String
	if !r.ReadUint32(&lifetime) || !r.ReadUint32(&ageAdd) ||
		!r.ReadUint8LengthPrefixed(&nonce) || !r.ReadUint16LengthPrefixed(&identity) || identity.Empty() ||
		!r.ReadUint16LengthPrefixed(&exts) || !r.Empty() {
		return errors.New("malformed TLS NewSessionTicket")
	}
	seen := make(map[uint16]bool)
	for !exts.Empty() {
		var id uint16
		var data cryptobyte.String
		if !exts.ReadUint16(&id) || !exts.ReadUint16LengthPrefixed(&data) || seen[id] || (id == 42 && len(data) != 4) {
			return errors.New("malformed NewSessionTicket extension")
		}
		seen[id] = true
	}
	duration := time.Duration(lifetime) * time.Second
	if tc.tickets == nil || duration == 0 || duration > maxTicketLifetime || len(identity) > maxCachedTicketSize {
		return nil
	}
	now := time.Now()
	expires := now.Add(duration)
	if expires.After(tc.authUntil) {
		expires = tc.authUntil
	}
	if !expires.After(now) {
		return nil
	}
	size := tc.info.newHash().Size()
	tc.tickets.put(&sessionTicket{origin: tc.origin, identity: bytes.Clone(identity),
		psk:  expandLabel(tc.info.newHash, tc.resumptionMaster, "resumption", nonce, size),
		info: tc.info, ageAdd: ageAdd, issued: now, expires: expires, certBody: tc.certBody, authUntil: tc.authUntil})
	return nil
}

func (tc *tlsConn) rotateTrafficKey(secret *[]byte, cipher **cipherState) error {
	next := expandLabel(tc.info.newHash, *secret, "traffic upd", nil, tc.info.newHash().Size())
	state, err := newCipherState(tc.info, next)
	if err != nil {
		return err
	}
	clear(*secret)
	*secret, *cipher = next, state
	return nil
}

func (tc *tlsConn) receiveKeyUpdate(request byte) error {
	if err := tc.rotateTrafficKey(&tc.sApp, &tc.rc.rCipher); err != nil {
		return err
	}
	if request == 0 {
		return nil
	}
	// The acknowledgement is the last record protected by our old write key.
	if err := tc.rc.writeRecord(22, 0x0303, []byte{24, 0, 0, 1, 0}); err != nil {
		return err
	}
	return tc.rotateTrafficKey(&tc.cApp, &tc.rc.wCipher)
}

func (tc *tlsConn) postHandshakeAlert(code byte, err error) error {
	_ = tc.rc.writeRecord(21, 0x0303, []byte{2, code})
	return err
}

func (tc *tlsConn) readAppData() ([]byte, error) {
	var pending []byte
	for {
		ct, data, err := tc.rc.readRecord(false)
		if err == io.EOF {
			return nil, io.ErrUnexpectedEOF // Close-delimited HTTP requires close_notify.
		}
		if err != nil {
			return nil, err
		}
		if ct != 22 && len(pending) != 0 {
			return nil, tc.postHandshakeAlert(10, errors.New("interrupted post-handshake message"))
		}
		switch ct {
		case 23:
			return data, nil
		case 21:
			if len(data) == 2 && data[1] == 0 {
				return nil, io.EOF
			}
			return nil, alertError(data)
		case 22:
			if len(data) == 0 {
				return nil, tc.postHandshakeAlert(10, errors.New("empty handshake record"))
			}
			pending = append(pending, data...)
			for len(pending) >= 4 {
				typ := pending[0]
				n := int(pending[1])<<16 | int(pending[2])<<8 | int(pending[3])
				switch typ {
				case 4:
					if n > maxTicketMessage {
						return nil, tc.postHandshakeAlert(50, errors.New("oversized NewSessionTicket"))
					}
				case 24:
					if n != 1 {
						return nil, tc.postHandshakeAlert(50, errors.New("invalid KeyUpdate length"))
					}
				default:
					return nil, tc.postHandshakeAlert(10, fmt.Errorf("unexpected post-handshake message %d", typ))
				}
				if len(pending) < 4+n {
					break
				}
				body := pending[4 : 4+n]
				pending = pending[4+n:]
				if typ == 4 {
					if err := tc.receiveTicket(body); err != nil {
						return nil, tc.postHandshakeAlert(50, err)
					}
				} else {
					if len(pending) != 0 {
						return nil, tc.postHandshakeAlert(10, errors.New("KeyUpdate must end a TLS record"))
					}
					if body[0] > 1 {
						return nil, tc.postHandshakeAlert(47, errors.New("invalid KeyUpdate request"))
					}
					if err := tc.receiveKeyUpdate(body[0]); err != nil {
						return nil, err
					}
				}
			}
			if len(pending) == 0 {
				pending = nil
			}
		default:
			return nil, tc.postHandshakeAlert(10, fmt.Errorf("unexpected TLS inner type %d", ct))
		}
	}
}

// offer constructs the last ClientHello extension with a correctly sized
// placeholder. The enclosing lengths must already include the final binder.
func (t *sessionTicket) offer() rawExt {
	identity := append(u16(uint16(len(t.identity))), t.identity...)
	age := uint32(time.Since(t.issued).Milliseconds()) + t.ageAdd
	identity = append(identity, be32(age)...)
	offer := append(u16(uint16(len(identity))), identity...)
	size := t.info.newHash().Size()
	offer = append(offer, u16(uint16(1+size))...)
	offer = append(offer, byte(size))
	return rawExt{41, append(offer, make([]byte, size)...)}
}

func (t *sessionTicket) bind(ch []byte, prefix *transcript) {
	hash := t.info.newHash
	n := hash().Size()
	early := hkdfExtract(hash, make([]byte, n), t.psk)
	binder := expandLabel(hash, early, "res binder", hash().Sum(nil), n)
	key := expandLabel(hash, binder, "finished", nil, n)
	h := hash()
	h.Write(prefix.raw) // includes message_hash and HRR on retry
	h.Write(ch[:len(ch)-n-3])
	mac := hmac.New(hash, key)
	mac.Write(h.Sum(nil))
	copy(ch[len(ch)-n:], mac.Sum(nil))
}
