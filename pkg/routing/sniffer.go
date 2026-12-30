// Package routing provides TLS/HTTP/QUIC protocol sniffing, compact domain/IP
// rule matching (.srs + text lists + built-in rules), channel-aware load
// balancing, and a unified TCP/UDP traffic dispatcher.
package routing

import (
	"bufio"
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/sha256"
	"encoding/binary"
	"io"
	"net"
	"sort"
	"strings"
	"time"

	"golang.org/x/crypto/hkdf"

	"kot/internal/proxyutil"
)

const defaultSniffTimeout = 80 * time.Millisecond

// SniffTCP peeks initial client bytes (bounded by timeout) to extract TLS SNI
// or HTTP/1.x Host header without consuming any bytes from the returned conn.
func SniffTCP(conn net.Conn, timeout time.Duration) (host, proto string, wrapped net.Conn) {
	if timeout <= 0 {
		timeout = defaultSniffTimeout
	}
	_ = conn.SetReadDeadline(time.Now().Add(timeout))
	buf := make([]byte, 2048)
	n, _ := conn.Read(buf)
	_ = conn.SetReadDeadline(time.Time{})
	if n <= 0 {
		return "", "", conn
	}
	peek := buf[:n]
	br := bufio.NewReaderSize(bytes.NewReader(peek), len(peek))
	_, _ = br.Peek(len(peek))
	wrapped = proxyutil.NewBufferedConn(conn, br)
	if h := parseTLSClientHelloSNI(peek); h != "" {
		return h, "tls", wrapped
	}
	if h := parseHTTPHost(peek); h != "" {
		return h, "http", wrapped
	}
	return "", "", wrapped
}

// parseTLSClientHelloSNI accepts either a full TLS record (0x16 0x03 ..) or raw
// Handshake ClientHello message (0x01 len3 ... as carried inside QUIC CRYPTO).
func parseTLSClientHelloSNI(data []byte) string {
	b := data
	if len(b) >= 5 && b[0] == 0x16 && b[1] == 0x03 {
		recLen := int(binary.BigEndian.Uint16(b[3:5]))
		b = b[5:]
		if recLen < len(b) {
			b = b[:recLen]
		}
	}
	if len(b) < 42 || b[0] != 0x01 {
		return ""
	}
	hsLen := int(b[1])<<16 | int(b[2])<<8 | int(b[3])
	b = b[4:]
	if hsLen < len(b) {
		b = b[:hsLen]
	}
	if len(b) < 35 || b[0] != 0x03 {
		return ""
	}
	off := 34 // version(2) + random(32)
	sidLen := int(b[off])
	off += 1 + sidLen
	if off+2 > len(b) {
		return ""
	}
	csLen := int(binary.BigEndian.Uint16(b[off : off+2]))
	off += 2 + csLen
	if off+1 > len(b) {
		return ""
	}
	compLen := int(b[off])
	off += 1 + compLen
	if off+2 > len(b) {
		return ""
	}
	extTotal := int(binary.BigEndian.Uint16(b[off : off+2]))
	off += 2
	if off+extTotal > len(b) {
		extTotal = len(b) - off
	}
	exts := b[off : off+extTotal]
	for eoff := 0; eoff+4 <= len(exts); {
		et := binary.BigEndian.Uint16(exts[eoff : eoff+2])
		el := int(binary.BigEndian.Uint16(exts[eoff+2 : eoff+4]))
		eoff += 4
		if eoff+el > len(exts) {
			break
		}
		if et == 0x0000 && el >= 5 {
			eb := exts[eoff : eoff+el]
			listLen := int(binary.BigEndian.Uint16(eb[0:2]))
			if listLen+2 <= len(eb) && eb[2] == 0x00 {
				nl := int(binary.BigEndian.Uint16(eb[3:5]))
				if 5+nl <= len(eb) {
					dom := string(eb[5 : 5+nl])
					if proxyutil.IsValidDomainBytes([]byte(dom)) {
						return strings.ToLower(dom)
					}
				}
			}
		}
		eoff += el
	}
	return ""
}

func parseHTTPHost(data []byte) string {
	// Quick prefix check for standard HTTP/1.x request methods.
	methods := []string{"GET ", "POST ", "PUT ", "HEAD ", "DELETE ", "OPTIONS ", "PATCH ", "CONNECT "}
	matched := false
	for _, m := range methods {
		if len(data) >= len(m) && string(data[:len(m)]) == m {
			matched = true
			break
		}
	}
	if !matched {
		return ""
	}
	txt := string(data)
	for _, line := range strings.Split(txt, "\r\n") {
		if line == "" {
			break
		}
		if len(line) > 5 && strings.EqualFold(line[:5], "host:") {
			val := strings.TrimSpace(line[5:])
			if h, _, err := net.SplitHostPort(val); err == nil {
				val = h
			}
			val = strings.Trim(val, "[]")
			if proxyutil.IsValidDomainBytes([]byte(val)) {
				return strings.ToLower(val)
			}
			return ""
		}
	}
	return ""
}

var (
	quicSaltV1 = []byte{0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3, 0x4d, 0x17, 0x9a, 0xe6, 0xa4, 0xc8, 0x0c, 0xad, 0xcc, 0xbb, 0x7f, 0x0a}
	quicSaltV2 = []byte{0x0d, 0xed, 0xe3, 0xde, 0xf7, 0x00, 0xa6, 0xdb, 0x81, 0x93, 0x81, 0xbe, 0x6e, 0x26, 0x9d, 0xcb, 0xf9, 0xbd, 0x2e, 0xd9}
)

func quicExpandLabel(secret []byte, label string, length int) ([]byte, error) {
	full := "tls13 " + label
	info := make([]byte, 0, 2+1+len(full)+1)
	info = binary.BigEndian.AppendUint16(info, uint16(length))
	info = append(info, byte(len(full)))
	info = append(info, full...)
	info = append(info, 0)
	out := make([]byte, length)
	_, err := io.ReadFull(hkdf.Expand(sha256.New, secret, info), out)
	return out, err
}

func readQVarint(b []byte) (uint64, int, bool) {
	if len(b) == 0 {
		return 0, 0, false
	}
	n := 1 << (b[0] >> 6)
	if len(b) < n {
		return 0, 0, false
	}
	v := uint64(b[0] & 0x3F)
	for i := 1; i < n; i++ {
		v = (v << 8) | uint64(b[i])
	}
	return v, n, true
}

// SniffUDP inspects a QUIC v1/v2 Initial packet (RFC 9000/9001) and returns
// the extracted TLS 1.3 SNI if present.
func SniffUDP(payload []byte) (host, proto string) {
	sni := sniffQUICInitialSNI(payload)
	if sni != "" {
		return sni, "quic"
	}
	return "", ""
}

// SniffQUICInitials reassembles CRYPTO fragments across 1 or more QUIC Initial
// datagrams (e.g. post-quantum 2-datagram Chrome 146 Initials) to extract SNI.
func SniffQUICInitials(datagrams [][]byte) string {
	type frag struct {
		off  uint64
		data []byte
	}
	var frags []frag
	for _, dg := range datagrams {
		f := decryptQUICInitialCrypto(dg)
		for _, item := range f {
			frags = append(frags, frag{off: item.off, data: item.data})
		}
	}
	if len(frags) == 0 {
		return ""
	}
	sort.Slice(frags, func(i, j int) bool { return frags[i].off < frags[j].off })
	var stream []byte
	var cur uint64
	for _, f := range frags {
		if f.off > cur {
			break
		}
		end := f.off + uint64(len(f.data))
		if end > cur {
			stream = append(stream, f.data[cur-f.off:]...)
			cur = end
		}
	}
	return parseTLSClientHelloSNI(stream)
}

type quicCryptoFrag struct {
	off  uint64
	data []byte
}

func sniffQUICInitialSNI(pkt []byte) string {
	return SniffQUICInitials([][]byte{pkt})
}

func decryptQUICInitialCrypto(pkt []byte) []quicCryptoFrag {
	if len(pkt) < 128 || (pkt[0]&0xC0) != 0xC0 {
		return nil
	}
	ver := binary.BigEndian.Uint32(pkt[1:5])
	var salt []byte
	var keyLbl, ivLbl, hpLbl string
	switch ver {
	case 0x00000001:
		if ((pkt[0] >> 4) & 0x03) != 0 {
			return nil
		}
		salt, keyLbl, ivLbl, hpLbl = quicSaltV1, "quic key", "quic iv", "quic hp"
	case 0x6b3343cf:
		if ((pkt[0] >> 4) & 0x03) != 1 {
			return nil
		}
		salt, keyLbl, ivLbl, hpLbl = quicSaltV2, "quicv2 key", "quicv2 iv", "quicv2 hp"
	default:
		return nil
	}
	dLen := int(pkt[5])
	if dLen == 0 || dLen > 20 || 6+dLen >= len(pkt) {
		return nil
	}
	dcid := pkt[6 : 6+dLen]
	off := 6 + dLen
	sLen := int(pkt[off])
	off++
	if sLen > 20 || off+sLen >= len(pkt) {
		return nil
	}
	off += sLen
	tokLen, nTok, ok := readQVarint(pkt[off:])
	if !ok || off+nTok+int(tokLen) >= len(pkt) {
		return nil
	}
	off += nTok + int(tokLen)
	pLen, nLen, ok := readQVarint(pkt[off:])
	if !ok {
		return nil
	}
	off += nLen
	pnOff := off
	if pnOff+int(pLen) > len(pkt) || pnOff+20 > len(pkt) {
		return nil
	}

	initSec := hkdf.Extract(sha256.New, dcid, salt)
	cliSec, err := quicExpandLabel(initSec, "client in", 32)
	if err != nil {
		return nil
	}
	key, err := quicExpandLabel(cliSec, keyLbl, 16)
	if err != nil {
		return nil
	}
	iv, err := quicExpandLabel(cliSec, ivLbl, 12)
	if err != nil {
		return nil
	}
	hpKey, err := quicExpandLabel(cliSec, hpLbl, 16)
	if err != nil {
		return nil
	}
	hpBlk, err := aes.NewCipher(hpKey)
	if err != nil {
		return nil
	}
	var mask [16]byte
	hpBlk.Encrypt(mask[:], pkt[pnOff+4:pnOff+20])
	first := pkt[0] ^ (mask[0] & 0x0F)
	pnLen := int(first&0x03) + 1
	if pnOff+pnLen+16 > pnOff+int(pLen) {
		return nil
	}
	hdr := make([]byte, pnOff+pnLen)
	copy(hdr, pkt[:pnOff+pnLen])
	hdr[0] = first
	var pn uint64
	for i := 0; i < pnLen; i++ {
		b := pkt[pnOff+i] ^ mask[1+i]
		hdr[pnOff+i] = b
		pn = (pn << 8) | uint64(b)
	}
	var nonce [12]byte
	copy(nonce[:], iv)
	var sb [8]byte
	binary.BigEndian.PutUint64(sb[:], pn)
	for i := 0; i < 8; i++ {
		nonce[4+i] ^= sb[i]
	}
	blk, err := aes.NewCipher(key)
	if err != nil {
		return nil
	}
	aead, err := cipher.NewGCM(blk)
	if err != nil {
		return nil
	}
	plain, err := aead.Open(nil, nonce[:], pkt[pnOff+pnLen:pnOff+int(pLen)], hdr)
	if err != nil {
		return nil
	}
	var frags []quicCryptoFrag
	for poff := 0; poff < len(plain); {
		ft, n, ok := readQVarint(plain[poff:])
		if !ok {
			break
		}
		poff += n
		switch ft {
		case 0x00, 0x01: // PADDING, PING
		case 0x02, 0x03: // ACK
			for k := 0; k < 2; k++ {
				_, m, ok := readQVarint(plain[poff:])
				if !ok {
					return frags
				}
				poff += m
			}
			rc, m, ok := readQVarint(plain[poff:])
			if !ok {
				return frags
			}
			poff += m
			_, m, ok = readQVarint(plain[poff:])
			if !ok {
				return frags
			}
			poff += m
			for i := uint64(0); i < rc; i++ {
				for k := 0; k < 2; k++ {
					_, g, ok := readQVarint(plain[poff:])
					if !ok {
						return frags
					}
					poff += g
				}
			}
			if ft == 0x03 {
				for k := 0; k < 3; k++ {
					_, m, ok := readQVarint(plain[poff:])
					if !ok {
						return frags
					}
					poff += m
				}
			}
		case 0x06: // CRYPTO
			foff, n1, ok1 := readQVarint(plain[poff:])
			if !ok1 {
				return frags
			}
			poff += n1
			flen, n2, ok2 := readQVarint(plain[poff:])
			if !ok2 || poff+n2+int(flen) > len(plain) {
				return frags
			}
			poff += n2
			cp := make([]byte, int(flen))
			copy(cp, plain[poff:poff+int(flen)])
			frags = append(frags, quicCryptoFrag{off: foff, data: cp})
			poff += int(flen)
		default:
			return frags
		}
	}
	return frags
}
