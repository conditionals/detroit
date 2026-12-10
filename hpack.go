package main

// HPACK (RFC 7541) encoder and decoder, written from scratch. The Huffman
// code table in huffman_table.go is the RFC 7541 Appendix B table.

import (
	"errors"
	"fmt"
)

type headerField struct{ name, value string }

func (h headerField) tableSize() int { return len(h.name) + len(h.value) + 32 }

var staticTable = []headerField{
	{"", ""}, // index 0 is unused
	{":authority", ""},
	{":method", "GET"},
	{":method", "POST"},
	{":path", "/"},
	{":path", "/index.html"},
	{":scheme", "http"},
	{":scheme", "https"},
	{":status", "200"},
	{":status", "204"},
	{":status", "206"},
	{":status", "304"},
	{":status", "400"},
	{":status", "404"},
	{":status", "500"},
	{"accept-charset", ""},
	{"accept-encoding", "gzip, deflate"},
	{"accept-language", ""},
	{"accept-ranges", ""},
	{"accept", ""},
	{"access-control-allow-origin", ""},
	{"age", ""},
	{"allow", ""},
	{"authorization", ""},
	{"cache-control", ""},
	{"content-disposition", ""},
	{"content-encoding", ""},
	{"content-language", ""},
	{"content-length", ""},
	{"content-location", ""},
	{"content-range", ""},
	{"content-type", ""},
	{"cookie", ""},
	{"date", ""},
	{"etag", ""},
	{"expect", ""},
	{"expires", ""},
	{"from", ""},
	{"host", ""},
	{"if-match", ""},
	{"if-modified-since", ""},
	{"if-none-match", ""},
	{"if-range", ""},
	{"if-unmodified-since", ""},
	{"last-modified", ""},
	{"link", ""},
	{"location", ""},
	{"max-forwards", ""},
	{"proxy-authenticate", ""},
	{"proxy-authorization", ""},
	{"range", ""},
	{"referer", ""},
	{"refresh", ""},
	{"retry-after", ""},
	{"server", ""},
	{"set-cookie", ""},
	{"strict-transport-security", ""},
	{"transfer-encoding", ""},
	{"user-agent", ""},
	{"vary", ""},
	{"via", ""},
	{"www-authenticate", ""},
}

// ---- Huffman ----

var huffDecodeTable map[uint8]map[uint32]byte

func init() {
	huffDecodeTable = make(map[uint8]map[uint32]byte, 31)
	for sym, code := range huffmanCodes {
		l := huffmanCodeLen[sym]
		if sym == 256 { // EOS: only valid as padding, not decoded
			continue
		}
		m, ok := huffDecodeTable[l]
		if !ok {
			m = make(map[uint32]byte)
			huffDecodeTable[l] = m
		}
		m[code] = byte(sym)
	}
}

func huffmanDecode(b []byte) ([]byte, error) {
	var out []byte
	var code uint32
	var l uint8
	for _, c := range b {
		for i := 7; i >= 0; i-- {
			bit := (c >> i) & 1
			code = code<<1 | uint32(bit)
			l++
			if l > 30 {
				return nil, errors.New("hpack: huffman code too long")
			}
			if sym, ok := huffDecodeTable[l][code]; ok {
				out = append(out, sym)
				code = 0
				l = 0
			}
		}
	}
	if l > 7 {
		return nil, errors.New("hpack: bad huffman padding")
	}
	// remaining bits must be a prefix of EOS (all ones)
	if l > 0 && code != (1<<l)-1 {
		return nil, errors.New("hpack: bad huffman padding bits")
	}
	return out, nil
}

func huffmanEncode(s []byte) []byte {
	var out []byte
	var acc uint64
	var n uint
	for _, c := range s {
		acc = acc<<uint(huffmanCodeLen[c]) | uint64(huffmanCodes[c])
		n += uint(huffmanCodeLen[c])
		for n >= 8 {
			n -= 8
			out = append(out, byte(acc>>n))
		}
	}
	if n > 0 {
		out = append(out, byte(acc<<(8-n))|byte(0xff>>n))
	}
	return out
}

// ---- integer / string primitives ----

func readVarInt(b []byte, pos *int, prefixBits uint8) int {
	if *pos >= len(b) {
		return -1
	}
	mask := (1 << prefixBits) - 1
	v := int(b[*pos]) & mask
	*pos++
	if v < mask {
		return v
	}
	m := 0
	for {
		if *pos >= len(b) {
			return -1
		}
		c := int(b[*pos])
		*pos++
		v += (c & 0x7f) << m
		m += 7
		if c&0x80 == 0 {
			break
		}
		if m > 28 {
			return -1
		}
	}
	return v
}

func appendVarInt(dst []byte, prefixBits uint8, prefix byte, v int) []byte {
	mask := (1 << prefixBits) - 1
	if v < mask {
		return append(dst, prefix|byte(v))
	}
	dst = append(dst, prefix|byte(mask))
	v -= mask
	for v >= 128 {
		dst = append(dst, byte(v&0x7f)|0x80)
		v >>= 7
	}
	return append(dst, byte(v))
}

func readString(b []byte, pos *int) (string, error) {
	if *pos >= len(b) {
		return "", errors.New("hpack: truncated string")
	}
	huff := b[*pos]&0x80 != 0
	l := readVarInt(b, pos, 7)
	if l < 0 || l > len(b)-*pos {
		return "", errors.New("hpack: bad string length")
	}
	raw := b[*pos : *pos+l]
	*pos += l
	if huff {
		dec, err := huffmanDecode(raw)
		if err != nil {
			return "", err
		}
		return string(dec), nil
	}
	return string(raw), nil
}

func appendString(dst []byte, s string) []byte {
	if h := huffmanEncode([]byte(s)); len(h) < len(s) {
		dst = appendVarInt(dst, 7, 0x80, len(h))
		return append(dst, h...)
	}
	dst = appendVarInt(dst, 7, 0x00, len(s))
	return append(dst, s...)
}

// The two directions of an HTTP/2 connection use independent tables.

type hpackTable struct {
	dyn     []headerField
	maxSize int
	size    int
}

const initialHeaderTableSize = 4096

func newHPACKTable() *hpackTable { return &hpackTable{maxSize: initialHeaderTableSize} }

func (d *hpackTable) entry(i int) (headerField, error) {
	if i <= 0 {
		return headerField{}, errors.New("hpack: index 0")
	}
	if i < len(staticTable) {
		return staticTable[i], nil
	}
	j := i - len(staticTable)
	if j < len(d.dyn) {
		return d.dyn[j], nil
	}
	return headerField{}, fmt.Errorf("hpack: bad index %d", i)
}

func (d *hpackTable) add(e headerField) {
	d.dyn = append([]headerField{e}, d.dyn...)
	d.size += e.tableSize()
	d.evict()
}

func (d *hpackTable) evict() {
	for d.size > d.maxSize {
		last := d.dyn[len(d.dyn)-1]
		d.size -= last.tableSize()
		d.dyn[len(d.dyn)-1] = headerField{}
		d.dyn = d.dyn[:len(d.dyn)-1]
	}
}

func (d *hpackTable) decode(b []byte) ([]headerField, error) {
	var out []headerField
	listSize := 0
	pos := 0
	for pos < len(b) {
		c := b[pos]
		switch {
		case c&0x80 != 0: // indexed header field
			i := readVarInt(b, &pos, 7)
			if i <= 0 {
				return nil, errors.New("hpack: index 0")
			}
			e, err := d.entry(i)
			if err != nil {
				return nil, err
			}
			out = append(out, e)
		case c&0xc0 == 0x40: // literal with incremental indexing
			i := readVarInt(b, &pos, 6)
			var e headerField
			var err error
			if i == 0 {
				if e.name, err = readString(b, &pos); err != nil {
					return nil, err
				}
			} else {
				base, err2 := d.entry(i)
				if err2 != nil {
					return nil, err2
				}
				e.name = base.name
			}
			if e.value, err = readString(b, &pos); err != nil {
				return nil, err
			}
			d.add(e)
			out = append(out, e)
		case c&0xe0 == 0x20: // dynamic table size update
			sz := readVarInt(b, &pos, 5)
			if sz < 0 || sz > maxHeaderTableSize || len(out) != 0 {
				return nil, errors.New("hpack: bad size update")
			}
			d.maxSize = sz
			d.evict()
			continue
		default: // literal without indexing / never indexed
			i := readVarInt(b, &pos, 4)
			var e headerField
			var err error
			if i == 0 {
				if e.name, err = readString(b, &pos); err != nil {
					return nil, err
				}
			} else {
				base, err2 := d.entry(i)
				if err2 != nil {
					return nil, err2
				}
				e.name = base.name
			}
			if e.value, err = readString(b, &pos); err != nil {
				return nil, err
			}
			out = append(out, e)
		}
		f := out[len(out)-1]
		listSize += f.tableSize()
		if listSize > maxHeaderListSize {
			return nil, errors.New("hpack: header list exceeds advertised limit")
		}
	}
	return out, nil
}

// lookupHeader returns an exact match or the first index with the same name.
func lookupHeader(fields []headerField, base int, h headerField) (exact, name int) {
	for i, entry := range fields {
		if entry.name != h.name {
			continue
		}
		if entry.value == h.value {
			return base + i, base + i
		}
		if name == 0 {
			name = base + i
		}
	}
	return 0, name
}

func (t *hpackTable) encode(out []byte, fields []headerField) []byte {
	for _, h := range fields {
		index, name := lookupHeader(staticTable[1:], 1, h)
		if index == 0 {
			exact, dynamicName := lookupHeader(t.dyn, len(staticTable), h)
			index = exact
			if name == 0 {
				name = dynamicName
			}
		}
		if index != 0 {
			out = appendVarInt(out, 7, 0x80, index)
			continue
		}
		if h.tableSize() <= t.maxSize {
			out = appendVarInt(out, 6, 0x40, name)
			t.add(h)
		} else {
			// An oversized literal would evict the whole table if indexed.
			out = appendVarInt(out, 4, 0, name)
		}
		if name == 0 {
			out = appendString(out, h.name)
		}
		out = appendString(out, h.value)
	}
	return out
}
