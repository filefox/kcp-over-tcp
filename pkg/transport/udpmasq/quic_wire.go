package udpmasq

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/hmac"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"io"
	"sort"
	"strings"
	"time"

	"golang.org/x/crypto/hkdf"
)

// RFC 9001 §5.2 QUIC v1 Initial Salt.
var quicV1InitialSalt = []byte{
	0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3,
	0x4d, 0x17, 0x9a, 0xe6, 0xa4, 0xc8, 0x0c, 0xad,
	0xcc, 0xbb, 0x7f, 0x0a,
}

var greaseU16 = [...]uint16{
	0x0a0a, 0x1a1a, 0x2a2a, 0x3a3a, 0x4a4a, 0x5a5a, 0x6a6a, 0x7a7a,
	0x8a8a, 0x9a9a, 0xaaaa, 0xbaba, 0xcaca, 0xdada, 0xeaea, 0xfafa,
}

const (
	quicLongInitial   byte = 0xC0 // 1100 xxxx
	quicLongHandshake byte = 0xE0 // 1110 xxxx

	quicFramePadding = 0x00
	quicFramePing    = 0x01
	quicFrameACK     = 0x02
	quicFrameCrypto  = 0x06

	tlsHandshakeClientHello byte = 0x01
	tlsHandshakeServerHello byte = 0x02

	tlsCSAES128GCM       uint16 = 0x1301
	tlsCSAES256GCM       uint16 = 0x1302
	tlsCSChaCha20Poly1305 uint16 = 0x1303

	tlsExtSNI                  uint16 = 0x0000
	tlsExtStatusRequest        uint16 = 0x0005
	tlsExtSupportedGroups      uint16 = 0x000a
	tlsExtSigAlgs              uint16 = 0x000d
	tlsExtALPN                 uint16 = 0x0010
	tlsExtEMS                  uint16 = 0x0017
	tlsExtCompressCert         uint16 = 0x001b
	tlsExtRecordSizeLimit      uint16 = 0x001c
	tlsExtDelegatedCredentials uint16 = 0x0022
	tlsExtRenegotiationInfo    uint16 = 0xff01
	tlsExtSupportedVersions    uint16 = 0x002b
	tlsExtPSKModes             uint16 = 0x002d
	tlsExtKeyShare             uint16 = 0x0033
	tlsExtQUICTransportParams  uint16 = 0x0039
	tlsExtALPSNew              uint16 = 0x44cd
	tlsExtECH                  uint16 = 0xfe0d

	tlsGroupX25519MLKEM768 uint16 = 0x11ec
	tlsGroupX25519         uint16 = 0x001d
	tlsGroupP256           uint16 = 0x0017
	tlsGroupP384           uint16 = 0x0018
	tlsGroupP521           uint16 = 0x0019

	quicV3ProtoVer byte = 0x03

	domainV3Mask  = "kot-udp-v3-mask"
	domainV3CAuth = "kot-udp-v3-cauth"
	domainV3SAuth = "kot-udp-v3-sauth"
	domainV3Keys  = "kot-udp-v3-keys"
)

func hkdfExpandLabel(secret []byte, label string, context []byte, length int) ([]byte, error) {
	fullLabel := "tls13 " + label
	info := make([]byte, 0, 2+1+len(fullLabel)+1+len(context))
	info = binary.BigEndian.AppendUint16(info, uint16(length))
	info = append(info, byte(len(fullLabel)))
	info = append(info, fullLabel...)
	info = append(info, byte(len(context)))
	info = append(info, context...)
	out := make([]byte, length)
	r := hkdf.Expand(sha256.New, secret, info)
	if _, err := io.ReadFull(r, out); err != nil {
		return nil, err
	}
	return out, nil
}

type quicInitialKeys struct {
	aead cipher.AEAD
	iv   [12]byte
	hp   cipher.Block
}

func deriveQUICInitialKeys(clientDCID []byte, isClientWrite bool) (quicInitialKeys, error) {
	var out quicInitialKeys
	initialSecret := hkdf.Extract(sha256.New, clientDCID, quicV1InitialSalt)
	label := "server in"
	if isClientWrite {
		label = "client in"
	}
	secret, err := hkdfExpandLabel(initialSecret, label, nil, 32)
	if err != nil {
		return out, err
	}
	key, err := hkdfExpandLabel(secret, "quic key", nil, 16)
	if err != nil {
		return out, err
	}
	iv, err := hkdfExpandLabel(secret, "quic iv", nil, 12)
	if err != nil {
		return out, err
	}
	hpKey, err := hkdfExpandLabel(secret, "quic hp", nil, 16)
	if err != nil {
		return out, err
	}
	blk, err := aes.NewCipher(key)
	if err != nil {
		return out, err
	}
	aead, err := cipher.NewGCM(blk)
	if err != nil {
		return out, err
	}
	hpBlk, err := aes.NewCipher(hpKey)
	if err != nil {
		return out, err
	}
	out.aead = aead
	copy(out.iv[:], iv)
	out.hp = hpBlk
	return out, nil
}

func appendQUICVarint(dst []byte, v uint64) []byte {
	switch {
	case v < 64:
		return append(dst, byte(v))
	case v < 16384:
		return append(dst, byte(0x40|(v>>8)), byte(v))
	case v < (1 << 30):
		return append(dst, byte(0x80|(v>>24)), byte(v>>16), byte(v>>8), byte(v))
	default:
		return append(dst,
			byte(0xC0|(v>>56)), byte(v>>48), byte(v>>40), byte(v>>32),
			byte(v>>24), byte(v>>16), byte(v>>8), byte(v))
	}
}

func readQUICVarint(b []byte) (uint64, int, bool) {
	if len(b) == 0 {
		return 0, 0, false
	}
	prefix := b[0] >> 6
	n := 1 << prefix
	if len(b) < n {
		return 0, 0, false
	}
	v := uint64(b[0] & 0x3F)
	for i := 1; i < n; i++ {
		v = (v << 8) | uint64(b[i])
	}
	return v, n, true
}

func appendQUICVarintParam(dst []byte, id, val uint64) []byte {
	var vbuf [8]byte
	vb := appendQUICVarint(vbuf[:0], val)
	dst = appendQUICVarint(dst, id)
	dst = appendQUICVarint(dst, uint64(len(vb)))
	return append(dst, vb...)
}

func appendQUICRawParam(dst []byte, id uint64, val []byte) []byte {
	dst = appendQUICVarint(dst, id)
	dst = appendQUICVarint(dst, uint64(len(val)))
	return append(dst, val...)
}

func appendU16(dst []byte, v uint16) []byte {
	return binary.BigEndian.AppendUint16(dst, v)
}

func appendU24(dst []byte, v int) []byte {
	return append(dst, byte(v>>16), byte(v>>8), byte(v))
}

func buildTLSExt(typ uint16, body []byte) []byte {
	out := make([]byte, 0, 4+len(body))
	out = appendU16(out, typ)
	out = appendU16(out, uint16(len(body)))
	return append(out, body...)
}

type quicExt struct {
	typ  uint16
	body []byte
}

func randBytes(n int) []byte {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return b
}

func randU32() uint32 {
	var b [4]byte
	_, _ = rand.Read(b[:])
	return binary.BigEndian.Uint32(b[:])
}

func shuffleSlice[T any](s []T) {
	if len(s) <= 1 {
		return
	}
	rnd := randBytes(len(s) * 2)
	for i := len(s) - 1; i > 0; i-- {
		j := int(binary.BigEndian.Uint16(rnd[(i*2)%len(rnd):])) % (i + 1)
		s[i], s[j] = s[j], s[i]
	}
}

func normalizeFP(fp string) string {
	switch strings.ToLower(strings.TrimSpace(fp)) {
	case "firefox":
		return "firefox"
	case "safari":
		return "safari"
	default:
		return "chrome"
	}
}

func buildGREASEECH(aeadID uint16, payloadLen int) []byte {
	var cfgID [1]byte
	_, _ = rand.Read(cfgID[:])
	enc := randBytes(32)
	if priv, err := ecdh.X25519().GenerateKey(rand.Reader); err == nil {
		enc = priv.PublicKey().Bytes()
	}
	body := make([]byte, 0, 1+2+2+1+2+32+2+payloadLen)
	body = append(body, 0x00)       // outer
	body = appendU16(body, 0x0001)  // HKDF-SHA256
	body = appendU16(body, aeadID)
	body = append(body, cfgID[0])
	body = appendU16(body, uint16(len(enc)))
	body = append(body, enc...)
	body = appendU16(body, uint16(payloadLen))
	body = append(body, randBytes(payloadLen)...)
	return body
}

func buildQUICTransportParams(fp string) []byte {
	type qtp struct {
		id  uint64
		val []byte
	}
	var params []qtp
	addU := func(id, val uint64) {
		var tmp [8]byte
		params = append(params, qtp{id: id, val: appendQUICVarint(tmp[:0], val)})
	}
	addR := func(id uint64, val []byte) {
		params = append(params, qtp{id: id, val: val})
	}

	// RFC 9368 version_information (0x11): chosen v1, available [GREASE, v1].
	greaseVer := uint32(0x0a0a0a0a) | ((randU32() & 0xf0f0f0f0) &^ 0x0a0a0a0a)
	var vi [12]byte
	binary.BigEndian.PutUint32(vi[0:4], quicV1Version)
	binary.BigEndian.PutUint32(vi[4:8], greaseVer)
	binary.BigEndian.PutUint32(vi[8:12], quicV1Version)

	greaseMult := uint64(1 + (randU32() % 1000))
	greaseID := 27 + 31*greaseMult

	switch fp {
	case "firefox":
		addU(0x04, 0x1800000)
		addU(0x05, 0xc00000)
		addU(0x06, 0x100000)
		addU(0x07, 0x100000)
		addU(0x08, 16)
		addU(0x09, 16)
		addU(0x0b, 20)
		addR(0x0c, nil) // disable_active_migration
		addU(0x0e, 8)
		addR(0x0f, nil) // initial_source_connection_id (matches 3B SCID overridden below if needed)
		addR(0x11, vi[:])
		addU(0x20, 1200)
		addR(0x2ab2, nil) // grease_quic_bit
		addR(greaseID, randBytes(2))
	case "safari":
		addU(0x01, 30000)
		addU(0x04, 16777216)
		addU(0x05, 2097152)
		addU(0x06, 2097152)
		addU(0x07, 2097152)
		addU(0x08, 100)
		addU(0x09, 100)
		addR(0x0f, nil)
		addR(0x11, vi[:])
		addU(0x20, 65535)
		addR(0x2ab2, nil)
	default: // chrome (aligned with uquic QUICChrome_146)
		addU(0x01, 30000)
		addU(0x03, 1472)
		addU(0x04, 15728640)
		addU(0x05, 6291456)
		addU(0x06, 6291456)
		addU(0x07, 6291456)
		addU(0x08, 100)
		addU(0x09, 103)
		addR(0x0f, nil)
		addR(0x11, vi[:])
		addU(0x20, 65536)
		addU(0x3127, uint64(1000+randU32()%19001)) // google_initial_rtt (1000..20000 us)
		addR(0x3128, []byte("10AF"))               // google_connection_options (Chrome 146)
		gLen := int(randU32()%16) + 1
		addR(greaseID, randBytes(gLen))
	}
	shuffleSlice(params)
	var out []byte
	for _, p := range params {
		out = appendQUICRawParam(out, p.id, p.val)
	}
	return out
}

func buildQUICTransportParamsWithSCID(fp string, scid []byte) []byte {
	raw := buildQUICTransportParams(fp)
	// Replace empty 0x0f value when SCID is non-empty (Firefox/Safari).
	if len(scid) == 0 {
		return raw
	}
	var out []byte
	off := 0
	for off < len(raw) {
		id, n1, ok := readQUICVarint(raw[off:])
		if !ok {
			break
		}
		l, n2, ok := readQUICVarint(raw[off+n1:])
		if !ok || off+n1+n2+int(l) > len(raw) {
			break
		}
		val := raw[off+n1+n2 : off+n1+n2+int(l)]
		if id == 0x0f {
			val = scid
		}
		out = appendQUICRawParam(out, id, val)
		off += n1 + n2 + int(l)
	}
	return out
}

func computeV3Mask(psk []byte, dcid []byte, nonce []byte) [5]byte {
	m := hmac.New(sha256.New, psk)
	m.Write([]byte(domainV3Mask))
	m.Write(dcid)
	m.Write(nonce)
	var sum [32]byte
	m.Sum(sum[:0])
	var out [5]byte
	copy(out[:], sum[:5])
	return out
}

func computeV3CAuth(psk, dcid, randPrefix17, x25519Pub, mlkemEK []byte, sni string) [15]byte {
	ekHash := sha256.Sum256(mlkemEK)
	m := hmac.New(sha256.New, psk)
	m.Write([]byte(domainV3CAuth))
	m.Write(dcid)
	m.Write(randPrefix17)
	m.Write(x25519Pub)
	m.Write(ekHash[:])
	m.Write([]byte(strings.ToLower(strings.TrimSpace(sni))))
	var sum [32]byte
	m.Sum(sum[:0])
	var out [15]byte
	copy(out[:], sum[:15])
	return out
}

func computeV3SAuth(psk, dcid, cliNonce, srvNonce, srvX25519Pub, mlkemCT []byte, negCipher byte) [15]byte {
	ctHash := sha256.Sum256(mlkemCT)
	m := hmac.New(sha256.New, psk)
	m.Write([]byte(domainV3SAuth))
	m.Write(dcid)
	m.Write(cliNonce)
	m.Write(srvNonce)
	m.Write(srvX25519Pub)
	m.Write(ctHash[:])
	m.Write([]byte{negCipher})
	var sum [32]byte
	m.Sum(sum[:0])
	var out [15]byte
	copy(out[:], sum[:15])
	return out
}

func buildQUICClientHello(psk []byte, dcid, scid []byte, cipherPref byte, sni, fp string, now time.Time) (chMsg []byte, cliPriv *ecdh.PrivateKey, mlkemDK *mlkem.DecapsulationKey768, cliNonce [12]byte, err error) {
	fp = normalizeFP(fp)
	sni = strings.TrimSpace(sni)
	if sni == "" {
		sni = "www.microsoft.com"
	}
	cliPriv, err = ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, nil, cliNonce, err
	}
	mlkemDK, err = mlkem.GenerateKey768()
	if err != nil {
		return nil, nil, nil, cliNonce, err
	}
	xPub := cliPriv.PublicKey().Bytes()
	ek := mlkemDK.EncapsulationKey().Bytes()
	if _, err = io.ReadFull(rand.Reader, cliNonce[:]); err != nil {
		return nil, nil, nil, cliNonce, err
	}

	// Build 32-byte steganographic ClientHello.Random.
	var random [32]byte
	copy(random[0:12], cliNonce[:])
	mask := computeV3Mask(psk, dcid, cliNonce[:])
	var tsBuf [4]byte
	binary.BigEndian.PutUint32(tsBuf[:], uint32(now.Unix()))
	for i := 0; i < 4; i++ {
		random[12+i] = tsBuf[i] ^ mask[i]
	}
	random[16] = ((quicV3ProtoVer << 4) | (cipherPref & 0x0F)) ^ mask[4]
	tag := computeV3CAuth(psk, dcid, random[:17], xPub, ek, sni)
	copy(random[17:32], tag[:])

	// Build key_share entries: X25519MLKEM768 (1216B) + X25519 (32B).
	hybridShare := make([]byte, 0, len(ek)+len(xPub))
	hybridShare = append(hybridShare, ek...)
	hybridShare = append(hybridShare, xPub...)

	ksBody := make([]byte, 0, 2+4+len(hybridShare)+4+len(xPub))
	ksBody = appendU16(ksBody, uint16(4+len(hybridShare)+4+len(xPub)))
	ksBody = appendU16(ksBody, tlsGroupX25519MLKEM768)
	ksBody = appendU16(ksBody, uint16(len(hybridShare)))
	ksBody = append(ksBody, hybridShare...)
	ksBody = appendU16(ksBody, tlsGroupX25519)
	ksBody = appendU16(ksBody, uint16(len(xPub)))
	ksBody = append(ksBody, xPub...)

	// SNI extension body.
	sniBody := make([]byte, 0, 2+1+2+len(sni))
	sniBody = appendU16(sniBody, uint16(1+2+len(sni)))
	sniBody = append(sniBody, 0x00)
	sniBody = appendU16(sniBody, uint16(len(sni)))
	sniBody = append(sniBody, sni...)

	// ALPN = ["h3"].
	alpnBody := []byte{0x00, 0x03, 0x02, 'h', '3'}

	// QUIC transport parameters.
	qtpBody := buildQUICTransportParamsWithSCID(fp, scid)

	var exts []quicExt
	switch fp {
	case "firefox":
		exts = []quicExt{
			{tlsExtSNI, sniBody},
			{tlsExtEMS, nil},
			{tlsExtRenegotiationInfo, []byte{0x00}},
			{tlsExtSupportedGroups, []byte{0x00, 0x0a, 0x11, 0xec, 0x00, 0x1d, 0x00, 0x17, 0x00, 0x18, 0x00, 0x19}},
			{tlsExtALPN, alpnBody},
			{tlsExtStatusRequest, []byte{0x01, 0x00, 0x00, 0x00, 0x00}},
			{tlsExtDelegatedCredentials, []byte{0x00, 0x08, 0x04, 0x03, 0x05, 0x03, 0x06, 0x03, 0x02, 0x03}},
			{tlsExtKeyShare, ksBody},
			{tlsExtSupportedVersions, []byte{0x02, 0x03, 0x04}},
			{tlsExtSigAlgs, []byte{0x00, 0x16, 0x04, 0x03, 0x05, 0x03, 0x06, 0x03, 0x08, 0x04, 0x08, 0x05, 0x08, 0x06, 0x04, 0x01, 0x05, 0x01, 0x06, 0x01, 0x02, 0x03, 0x02, 0x01}},
			{tlsExtPSKModes, []byte{0x01, 0x01}},
			{tlsExtRecordSizeLimit, []byte{0x40, 0x01}},
			{tlsExtQUICTransportParams, qtpBody},
			{tlsExtCompressCert, []byte{0x06, 0x00, 0x01, 0x00, 0x02, 0x00, 0x03}},
			{tlsExtECH, buildGREASEECH(0x0001, 239)},
		}
	case "safari":
		exts = []quicExt{
			{tlsExtSNI, sniBody},
			{tlsExtALPN, alpnBody},
			{tlsExtSupportedGroups, []byte{0x00, 0x0a, 0x11, 0xec, 0x00, 0x1d, 0x00, 0x17, 0x00, 0x18, 0x00, 0x19}},
			{tlsExtKeyShare, ksBody},
			{tlsExtSupportedVersions, []byte{0x02, 0x03, 0x04}},
			{tlsExtSigAlgs, []byte{0x00, 0x12, 0x04, 0x03, 0x08, 0x04, 0x04, 0x01, 0x05, 0x03, 0x08, 0x05, 0x05, 0x01, 0x08, 0x06, 0x06, 0x01, 0x02, 0x01}},
			{tlsExtPSKModes, []byte{0x01, 0x01}},
			{tlsExtCompressCert, []byte{0x02, 0x00, 0x01}},
			{tlsExtQUICTransportParams, qtpBody},
		}
	default: // chrome (QUICChrome_146)
		echLens := [4]int{144, 176, 208, 240}
		echLen := echLens[randU32()%4]
		exts = []quicExt{
			{tlsExtQUICTransportParams, qtpBody},
			{tlsExtALPN, alpnBody},
			{tlsExtKeyShare, ksBody},
			{tlsExtSupportedGroups, []byte{0x00, 0x08, 0x11, 0xec, 0x00, 0x1d, 0x00, 0x17, 0x00, 0x18}},
			{tlsExtPSKModes, []byte{0x01, 0x01}},
			{tlsExtSigAlgs, []byte{0x00, 0x12, 0x04, 0x03, 0x08, 0x04, 0x04, 0x01, 0x05, 0x03, 0x08, 0x05, 0x05, 0x01, 0x08, 0x06, 0x06, 0x01, 0x02, 0x01}},
			{tlsExtCompressCert, []byte{0x02, 0x00, 0x02}},
			{tlsExtECH, buildGREASEECH(0x0001, echLen)},
			{tlsExtALPSNew, []byte{0x00, 0x03, 0x02, 'h', '3'}},
			{tlsExtSupportedVersions, []byte{0x02, 0x03, 0x04}},
			{tlsExtSNI, sniBody},
		}
		shuffleSlice(exts)
	}

	var extBytes []byte
	for _, e := range exts {
		extBytes = append(extBytes, buildTLSExt(e.typ, e.body)...)
	}

	var cs []uint16
	if fp == "firefox" {
		cs = []uint16{tlsCSAES128GCM, tlsCSChaCha20Poly1305, tlsCSAES256GCM}
	} else {
		cs = []uint16{tlsCSAES128GCM, tlsCSAES256GCM, tlsCSChaCha20Poly1305}
	}

	var body []byte
	body = append(body, 0x03, 0x03) // legacy_version = TLS 1.2
	body = append(body, random[:]...)
	body = append(body, 0x00) // RFC 9001 §8.4: empty legacy_session_id
	body = appendU16(body, uint16(len(cs)*2))
	for _, suite := range cs {
		body = appendU16(body, suite)
	}
	body = append(body, 0x01, 0x00) // legacy_compression_methods = null
	body = appendU16(body, uint16(len(extBytes)))
	body = append(body, extBytes...)

	chMsg = make([]byte, 0, 4+len(body))
	chMsg = append(chMsg, tlsHandshakeClientHello)
	chMsg = appendU24(chMsg, len(body))
	chMsg = append(chMsg, body...)
	return chMsg, cliPriv, mlkemDK, cliNonce, nil
}

func sealQUICInitialPacket(keys quicInitialKeys, dcid, scid []byte, pn uint64, pnLen int, payload []byte, minDatagramLen int) ([]byte, error) {
	// Frame length accounting: if minDatagramLen > 0, append PADDING (0x00) bytes
	// so the final UDP datagram hits minDatagramLen (matching Chrome/Firefox sizing).
	hdrPrefix := make([]byte, 0, 64)
	firstByte := quicLongInitial | byte(pnLen-1)
	hdrPrefix = append(hdrPrefix, firstByte)
	hdrPrefix = binary.BigEndian.AppendUint32(hdrPrefix, quicV1Version)
	hdrPrefix = append(hdrPrefix, byte(len(dcid)))
	hdrPrefix = append(hdrPrefix, dcid...)
	hdrPrefix = append(hdrPrefix, byte(len(scid)))
	hdrPrefix = append(hdrPrefix, scid...)
	hdrPrefix = append(hdrPrefix, 0x00) // token len = 0

	// Reserve 2-byte QUIC varint for Length (matches Chrome/quic-go/Wireshark).
	hdrLenWithVar := len(hdrPrefix) + 2 + pnLen
	pt := payload
	if minDatagramLen > hdrLenWithVar+len(pt)+aeadTagLen {
		padNeed := minDatagramLen - (hdrLenWithVar + len(pt) + aeadTagLen)
		padded := make([]byte, len(pt)+padNeed)
		copy(padded, pt)
		pt = padded
	}
	// Ensure sample offset (pnOffset + 4) always has >= 16 bytes available.
	if pnLen+len(pt)+aeadTagLen < 4+16 {
		padNeed := (4 + 16) - (pnLen + len(pt) + aeadTagLen)
		padded := make([]byte, len(pt)+padNeed)
		copy(padded, pt)
		pt = padded
	}

	pktLenField := uint64(pnLen + len(pt) + aeadTagLen)
	lenVar := [2]byte{byte(0x40 | (pktLenField >> 8)), byte(pktLenField)}
	pkt := make([]byte, 0, hdrLenWithVar+len(pt)+aeadTagLen)
	pkt = append(pkt, hdrPrefix...)
	pkt = append(pkt, lenVar[:]...)
	pnOffset := len(pkt)
	for i := pnLen - 1; i >= 0; i-- {
		pkt = append(pkt, byte(pn>>(8*i)))
	}
	aadLen := len(pkt)
	nonce := makeNonce(keys.iv, pn)
	pkt = keys.aead.Seal(pkt, nonce[:], pt, pkt[:aadLen])

	// RFC 9001 §5.4.3 AES-128-ECB Header Protection.
	sampleOff := pnOffset + 4
	var mask [16]byte
	keys.hp.Encrypt(mask[:], pkt[sampleOff:sampleOff+16])
	pkt[0] ^= mask[0] & 0x0F
	for i := 0; i < pnLen; i++ {
		pkt[pnOffset+i] ^= mask[1+i]
	}
	return pkt, nil
}

func buildQUICClientInitialFlight(psk []byte, dcid, scid []byte, cipherPref byte, sni, fp string, isIPv6 bool, now time.Time) (datagrams [][]byte, cliPriv *ecdh.PrivateKey, mlkemDK *mlkem.DecapsulationKey768, cliNonce [12]byte, err error) {
	fp = normalizeFP(fp)
	chMsg, cliPriv, mlkemDK, cliNonce, err := buildQUICClientHello(psk, dcid, scid, cipherPref, sni, fp, now)
	if err != nil {
		return nil, nil, nil, cliNonce, err
	}
	keys, err := deriveQUICInitialKeys(dcid, true)
	if err != nil {
		return nil, nil, nil, cliNonce, err
	}

	targetSize := 1232
	if isIPv6 {
		targetSize = 1212
	}
	if fp == "firefox" {
		targetSize = 1357
		if isIPv6 {
			targetSize = 1337
		}
	}

	// Calculate max CRYPTO bytes per Initial datagram (leave space for header, varint, PN, 16B tag, 1-2 PINGs).
	// Long header = 1 + 4 + 1 + len(dcid) + 1 + len(scid) + 1 + 2 + pnLen
	startPN := uint64(0)
	if fp == "chrome" {
		startPN = 1
	}
	off := 0
	idx := 0
	for off < len(chMsg) {
		pn := startPN + uint64(idx)
		pnLen := 1
		if fp == "chrome" && idx >= 1 {
			pnLen = 2
		}
		hdrOverhead := 1 + 4 + 1 + len(dcid) + 1 + len(scid) + 1 + 2 + pnLen + aeadTagLen
		avail := targetSize - hdrOverhead - 8 // room for PING + CRYPTO framing
		if avail < 128 {
			avail = 128
		}
		end := off + avail
		if end > len(chMsg) {
			end = len(chMsg)
		}
		var frames []byte
		if fp == "chrome" {
			// Scatter 1-2 PINGs + fragmented CRYPTO chunks matching QUICChrome_146.
			frames = append(frames, quicFramePing)
			chunkOff := off
			for chunkOff < end {
				step := 120 + int(randU32()%180)
				ce := chunkOff + step
				if ce > end {
					ce = end
				}
				frames = append(frames, quicFrameCrypto)
				frames = appendQUICVarint(frames, uint64(chunkOff))
				frames = appendQUICVarint(frames, uint64(ce-chunkOff))
				frames = append(frames, chMsg[chunkOff:ce]...)
				chunkOff = ce
			}
			frames = append(frames, quicFramePing)
		} else {
			frames = append(frames, quicFrameCrypto)
			frames = appendQUICVarint(frames, uint64(off))
			frames = appendQUICVarint(frames, uint64(end-off))
			frames = append(frames, chMsg[off:end]...)
		}
		dg, err := sealQUICInitialPacket(keys, dcid, scid, pn, pnLen, frames, targetSize)
		if err != nil {
			return nil, nil, nil, cliNonce, err
		}
		datagrams = append(datagrams, dg)
		off = end
		idx++
	}
	return datagrams, cliPriv, mlkemDK, cliNonce, nil
}

// buildQUICServerInitialAndHandshake builds:
//  1. A genuine RFC 9001 Server Initial packet containing ACK + TLS 1.3 ServerHello (X25519MLKEM768)
//  2. Realistic QUIC Handshake Long Header packets mimicking encrypted Cert/EE/Finished.
func buildQUICServerInitialAndHandshake(
	psk []byte,
	clientDCID []byte,
	clientSCID []byte,
	sessDCID []byte,
	clientPN uint64,
	cliNonce [12]byte,
	srvX25519Pub []byte,
	mlkemCT []byte,
	negCipher byte,
) (packets [][]byte, srvNonce [16]byte, err error) {
	if _, err = io.ReadFull(rand.Reader, srvNonce[:]); err != nil {
		return nil, srvNonce, err
	}
	keys, err := deriveQUICInitialKeys(clientDCID, false)
	if err != nil {
		return nil, srvNonce, err
	}
	var random [32]byte
	copy(random[0:16], srvNonce[:])
	mask := computeV3Mask(psk, clientDCID, srvNonce[:])
	random[16] = negCipher ^ mask[0]
	tag := computeV3SAuth(psk, clientDCID, cliNonce[:], srvNonce[:], srvX25519Pub, mlkemCT, negCipher)
	copy(random[17:32], tag[:])

	wireSuite := tlsCSAES128GCM
	switch negCipher {
	case cipherIDAES256GCM:
		wireSuite = tlsCSAES256GCM
	case cipherIDChaCha20:
		wireSuite = tlsCSChaCha20Poly1305
	}

	// Build ServerHello key_share (X25519MLKEM768: 1088B CT + 32B X25519 pub = 1120B).
	ks := make([]byte, 0, 4+len(mlkemCT)+len(srvX25519Pub))
	ks = appendU16(ks, tlsGroupX25519MLKEM768)
	ks = appendU16(ks, uint16(len(mlkemCT)+len(srvX25519Pub)))
	ks = append(ks, mlkemCT...)
	ks = append(ks, srvX25519Pub...)

	var exts []byte
	exts = append(exts, buildTLSExt(tlsExtSupportedVersions, []byte{0x03, 0x04})...)
	exts = append(exts, buildTLSExt(tlsExtKeyShare, ks)...)

	var shBody []byte
	shBody = append(shBody, 0x03, 0x03)
	shBody = append(shBody, random[:]...)
	shBody = append(shBody, 0x00) // empty legacy_session_id_echo
	shBody = appendU16(shBody, wireSuite)
	shBody = append(shBody, 0x00) // compression null
	shBody = appendU16(shBody, uint16(len(exts)))
	shBody = append(shBody, exts...)

	shMsg := make([]byte, 0, 4+len(shBody))
	shMsg = append(shMsg, tlsHandshakeServerHello)
	shMsg = appendU24(shMsg, len(shBody))
	shMsg = append(shMsg, shBody...)

	// Initial frame: ACK(clientPN) + CRYPTO(0, shMsg).
	var frames []byte
	frames = append(frames, quicFrameACK)
	frames = appendQUICVarint(frames, clientPN)
	frames = appendQUICVarint(frames, 10) // ack_delay
	frames = appendQUICVarint(frames, 0)  // ack_range_count
	frames = appendQUICVarint(frames, 0)  // first_ack_range
	frames = append(frames, quicFrameCrypto)
	frames = appendQUICVarint(frames, 0)
	frames = appendQUICVarint(frames, uint64(len(shMsg)))
	frames = append(frames, shMsg...)

	initPkt, err := sealQUICInitialPacket(keys, clientSCID, sessDCID, 0, 1, frames, 0)
	if err != nil {
		return nil, srvNonce, err
	}
	packets = append(packets, initPkt)

	// Append 2 realistic QUIC Handshake Long Header packets mimicking EE/Cert/Finished.
	hsLens := [2]int{1180, 620 + int(randU32()%400)}
	for i, pLen := range hsLens {
		packets = append(packets, buildSyntheticQUICHandshake(clientSCID, sessDCID, uint64(i), pLen))
	}
	return packets, srvNonce, nil
}

func buildSyntheticQUICHandshake(dcid, scid []byte, pn uint64, encPayloadLen int) []byte {
	var flags [1]byte
	_, _ = rand.Read(flags[:])
	// Preserve fixed bit (0x40), long header (0x80), packet type Handshake (0x20).
	b0 := quicLongHandshake | (flags[0] & 0x0F)
	out := make([]byte, 0, 1+4+1+len(dcid)+1+len(scid)+2+1+encPayloadLen)
	out = append(out, b0)
	out = binary.BigEndian.AppendUint32(out, quicV1Version)
	out = append(out, byte(len(dcid)))
	out = append(out, dcid...)
	out = append(out, byte(len(scid)))
	out = append(out, scid...)
	total := uint64(1 + encPayloadLen)
	out = append(out, byte(0x40|(total>>8)), byte(total))
	out = append(out, byte(pn))
	out = append(out, randBytes(encPayloadLen)...)
	return out
}

type decodedQUICInitial struct {
	dcid        []byte
	scid        []byte
	pn          uint64
	cryptoFrags []cryptoFrag
}

type cryptoFrag struct {
	offset uint64
	data   []byte
}

func parseQUICLongHeaderIDs(pkt []byte) (pktType byte, dcid, scid []byte, tokenEnd int, ok bool) {
	if len(pkt) < 7 || (pkt[0]&0xC0) != 0xC0 {
		return 0, nil, nil, 0, false
	}
	ver := binary.BigEndian.Uint32(pkt[1:5])
	if ver != quicV1Version {
		return 0, nil, nil, 0, false
	}
	pktType = (pkt[0] >> 4) & 0x03
	dLen := int(pkt[5])
	if 6+dLen >= len(pkt) || dLen > 20 {
		return 0, nil, nil, 0, false
	}
	dcid = pkt[6 : 6+dLen]
	sOff := 6 + dLen
	sLen := int(pkt[sOff])
	if sOff+1+sLen > len(pkt) || sLen > 20 {
		return 0, nil, nil, 0, false
	}
	scid = pkt[sOff+1 : sOff+1+sLen]
	return pktType, dcid, scid, sOff + 1 + sLen, true
}

func openQUICInitialPacket(pkt []byte, clientDCID []byte, isClientWrite bool) (decodedQUICInitial, error) {
	var out decodedQUICInitial
	pktType, dcid, scid, off, ok := parseQUICLongHeaderIDs(pkt)
	if !ok || pktType != 0 {
		return out, errBadHeader
	}
	tokLen, nTok, ok := readQUICVarint(pkt[off:])
	if !ok || off+nTok+int(tokLen) >= len(pkt) {
		return out, errBadHeader
	}
	off += nTok + int(tokLen)
	pLen, nLen, ok := readQUICVarint(pkt[off:])
	if !ok {
		return out, errBadHeader
	}
	off += nLen
	pnOff := off
	if pnOff+int(pLen) > len(pkt) || pnOff+4+16 > len(pkt) {
		return out, errShortPacket
	}
	keys, err := deriveQUICInitialKeys(clientDCID, isClientWrite)
	if err != nil {
		return out, err
	}
	var mask [16]byte
	keys.hp.Encrypt(mask[:], pkt[pnOff+4:pnOff+20])
	first := pkt[0] ^ (mask[0] & 0x0F)
	pnLen := int(first&0x03) + 1
	if pnOff+pnLen+aeadTagLen > pnOff+int(pLen) {
		return out, errShortPacket
	}
	unmasked := make([]byte, pnOff+int(pLen))
	copy(unmasked, pkt[:pnOff+int(pLen)])
	unmasked[0] = first
	var pn uint64
	for i := 0; i < pnLen; i++ {
		b := pkt[pnOff+i] ^ mask[1+i]
		unmasked[pnOff+i] = b
		pn = (pn << 8) | uint64(b)
	}
	nonce := makeNonce(keys.iv, pn)
	ctEnd := pnOff + int(pLen)
	plain, err := keys.aead.Open(nil, nonce[:], unmasked[pnOff+pnLen:ctEnd], unmasked[:pnOff+pnLen])
	if err != nil {
		return out, errAuthFailed
	}
	frags, err := parseQUICCryptoFrames(plain)
	if err != nil {
		return out, err
	}
	out.dcid = append([]byte(nil), dcid...)
	out.scid = append([]byte(nil), scid...)
	out.pn = pn
	out.cryptoFrags = frags
	return out, nil
}

func parseQUICCryptoFrames(plain []byte) ([]cryptoFrag, error) {
	var frags []cryptoFrag
	off := 0
	for off < len(plain) {
		ft, n, ok := readQUICVarint(plain[off:])
		if !ok {
			return nil, errBadHeader
		}
		off += n
		switch ft {
		case quicFramePadding, quicFramePing:
		case quicFrameACK:
			// LargestAcked, ACKDelay, ACKRangeCount, FirstACKRange (+ extra ranges)
			_, n1, ok1 := readQUICVarint(plain[off:])
			if !ok1 {
				return nil, errBadHeader
			}
			off += n1
			_, n2, ok2 := readQUICVarint(plain[off:])
			if !ok2 {
				return nil, errBadHeader
			}
			off += n2
			rc, n3, ok3 := readQUICVarint(plain[off:])
			if !ok3 {
				return nil, errBadHeader
			}
			off += n3
			_, n4, ok4 := readQUICVarint(plain[off:])
			if !ok4 {
				return nil, errBadHeader
			}
			off += n4
			for i := uint64(0); i < rc; i++ {
				_, g, okG := readQUICVarint(plain[off:])
				if !okG {
					return nil, errBadHeader
				}
				off += g
				_, r, okR := readQUICVarint(plain[off:])
				if !okR {
					return nil, errBadHeader
				}
				off += r
			}
		case quicFrameCrypto:
			foff, n1, ok1 := readQUICVarint(plain[off:])
			if !ok1 {
				return nil, errBadHeader
			}
			off += n1
			flen, n2, ok2 := readQUICVarint(plain[off:])
			if !ok2 || off+n2+int(flen) > len(plain) {
				return nil, errBadHeader
			}
			off += n2
			cp := make([]byte, int(flen))
			copy(cp, plain[off:off+int(flen)])
			frags = append(frags, cryptoFrag{offset: foff, data: cp})
			off += int(flen)
		default:
			return nil, errBadHeader
		}
	}
	return frags, nil
}

type cryptoReassembler struct {
	chunks   map[uint64][]byte
	totalLen int
}

func (r *cryptoReassembler) add(frags []cryptoFrag) ([]byte, bool) {
	if r.chunks == nil {
		r.chunks = make(map[uint64][]byte, 8)
	}
	for _, f := range frags {
		if f.offset > 8192 || len(f.data) > 8192 {
			return nil, false
		}
		if prev, ok := r.chunks[f.offset]; !ok || len(f.data) > len(prev) {
			r.chunks[f.offset] = f.data
		}
	}
	offsets := make([]uint64, 0, len(r.chunks))
	for off := range r.chunks {
		offsets = append(offsets, off)
	}
	sort.Slice(offsets, func(i, j int) bool { return offsets[i] < offsets[j] })
	var stream []byte
	var cur uint64
	for _, off := range offsets {
		data := r.chunks[off]
		end := off + uint64(len(data))
		if off > cur {
			return nil, false // gap remains
		}
		if end > cur {
			stream = append(stream, data[cur-off:]...)
			cur = end
		}
	}
	if len(stream) < 4 {
		return nil, false
	}
	hsLen := int(stream[1])<<16 | int(stream[2])<<8 | int(stream[3])
	if hsLen <= 0 || hsLen > 8192 {
		return nil, false
	}
	if len(stream) < 4+hsLen {
		return nil, false
	}
	return stream[:4+hsLen], true
}

type parsedQUICClientHello struct {
	sni        string
	cipherPref byte
	cliNonce   [12]byte
	x25519Pub  [32]byte
	mlkemEK    []byte
	tsUnix     int64
}

func parseAndVerifyQUICClientHello(chMsg, dcid, psk []byte, serverNames []string, now time.Time) (parsedQUICClientHello, error) {
	var out parsedQUICClientHello
	if len(chMsg) < 4+38 || chMsg[0] != tlsHandshakeClientHello {
		return out, errBadHeader
	}
	hsLen := int(chMsg[1])<<16 | int(chMsg[2])<<8 | int(chMsg[3])
	if 4+hsLen > len(chMsg) {
		return out, errShortPacket
	}
	b := chMsg[4 : 4+hsLen]
	if b[0] != 0x03 || b[1] != 0x03 {
		return out, errBadHeader
	}
	random := b[2:34]
	off := 34
	sidLen := int(b[off])
	off++
	if off+sidLen+2 > len(b) {
		return out, errBadHeader
	}
	off += sidLen
	csLen := int(binary.BigEndian.Uint16(b[off : off+2]))
	off += 2
	if off+csLen+1 > len(b) {
		return out, errBadHeader
	}
	off += csLen
	compLen := int(b[off])
	off++
	if off+compLen+2 > len(b) {
		return out, errBadHeader
	}
	off += compLen
	extTotal := int(binary.BigEndian.Uint16(b[off : off+2]))
	off += 2
	if off+extTotal > len(b) {
		return out, errBadHeader
	}
	exts := b[off : off+extTotal]

	var xPub []byte
	var mlkemEK []byte
	var sni string
	for eoff := 0; eoff+4 <= len(exts); {
		et := binary.BigEndian.Uint16(exts[eoff : eoff+2])
		el := int(binary.BigEndian.Uint16(exts[eoff+2 : eoff+4]))
		eoff += 4
		if eoff+el > len(exts) {
			return out, errBadHeader
		}
		eb := exts[eoff : eoff+el]
		eoff += el
		switch et {
		case tlsExtSNI:
			if len(eb) >= 5 && eb[2] == 0x00 {
				nl := int(binary.BigEndian.Uint16(eb[3:5]))
				if 5+nl <= len(eb) {
					sni = string(eb[5 : 5+nl])
				}
			}
		case tlsExtKeyShare:
			if len(eb) >= 2 {
				kl := int(binary.BigEndian.Uint16(eb[0:2]))
				if 2+kl <= len(eb) {
					for ko := 2; ko+4 <= 2+kl; {
						grp := binary.BigEndian.Uint16(eb[ko : ko+2])
						gl := int(binary.BigEndian.Uint16(eb[ko+2 : ko+4]))
						ko += 4
						if ko+gl > 2+kl {
							break
						}
						kd := eb[ko : ko+gl]
						ko += gl
						if grp == tlsGroupX25519 && gl == 32 {
							xPub = kd
						} else if grp == tlsGroupX25519MLKEM768 && gl == pqEKSize+32 {
							mlkemEK = kd[:pqEKSize]
							if xPub == nil {
								xPub = kd[pqEKSize:]
							}
						}
					}
				}
			}
		}
	}
	if len(xPub) != 32 || len(mlkemEK) != pqEKSize {
		return out, errAuthFailed
	}
	if len(serverNames) > 0 && sni != "" {
		allowed := false
		for _, sn := range serverNames {
			if strings.EqualFold(strings.TrimSpace(sn), sni) {
				allowed = true
				break
			}
		}
		if !allowed {
			return out, errAuthFailed
		}
	}
	copy(out.cliNonce[:], random[0:12])
	mask := computeV3Mask(psk, dcid, out.cliNonce[:])
	var tsBuf [4]byte
	for i := 0; i < 4; i++ {
		tsBuf[i] = random[12+i] ^ mask[i]
	}
	verByte := random[16] ^ mask[4]
	if (verByte >> 4) != quicV3ProtoVer {
		return out, errAuthFailed
	}
	expect := computeV3CAuth(psk, dcid, random[:17], xPub, mlkemEK, sni)
	if !hmac.Equal(expect[:], random[17:32]) {
		return out, errAuthFailed
	}
	ts := int64(binary.BigEndian.Uint32(tsBuf[:]))
	diff := now.Sub(time.Unix(ts, 0))
	if diff < 0 {
		diff = -diff
	}
	if diff > handshakeMaxSkew {
		return out, errClockSkew
	}
	out.sni = sni
	out.cipherPref = verByte & 0x0F
	copy(out.x25519Pub[:], xPub)
	out.mlkemEK = append([]byte(nil), mlkemEK...)
	out.tsUnix = ts
	return out, nil
}

func parseAndVerifyQUICServerHello(shMsg, clientDCID []byte, cliNonce [12]byte, psk []byte) (negCipher byte, srvNonce [16]byte, srvXPub [32]byte, mlkemCT []byte, err error) {
	if len(shMsg) < 4+38 || shMsg[0] != tlsHandshakeServerHello {
		return 0, srvNonce, srvXPub, nil, errBadHeader
	}
	hsLen := int(shMsg[1])<<16 | int(shMsg[2])<<8 | int(shMsg[3])
	if 4+hsLen > len(shMsg) {
		return 0, srvNonce, srvXPub, nil, errShortPacket
	}
	b := shMsg[4 : 4+hsLen]
	random := b[2:34]
	off := 34
	sidLen := int(b[off])
	off += 1 + sidLen + 2 + 1 // skip sid, suite, comp
	if off+2 > len(b) {
		return 0, srvNonce, srvXPub, nil, errBadHeader
	}
	extTotal := int(binary.BigEndian.Uint16(b[off : off+2]))
	off += 2
	if off+extTotal > len(b) {
		return 0, srvNonce, srvXPub, nil, errBadHeader
	}
	exts := b[off : off+extTotal]
	var xPub []byte
	for eoff := 0; eoff+4 <= len(exts); {
		et := binary.BigEndian.Uint16(exts[eoff : eoff+2])
		el := int(binary.BigEndian.Uint16(exts[eoff+2 : eoff+4]))
		eoff += 4
		if eoff+el > len(exts) {
			break
		}
		eb := exts[eoff : eoff+el]
		eoff += el
		if et == tlsExtKeyShare && len(eb) >= 4 {
			grp := binary.BigEndian.Uint16(eb[0:2])
			gl := int(binary.BigEndian.Uint16(eb[2:4]))
			if grp == tlsGroupX25519MLKEM768 && gl == pqCTSize+32 && 4+gl <= len(eb) {
				mlkemCT = append([]byte(nil), eb[4:4+pqCTSize]...)
				xPub = eb[4+pqCTSize : 4+pqCTSize+32]
			}
		}
	}
	if len(xPub) != 32 || len(mlkemCT) != pqCTSize {
		return 0, srvNonce, srvXPub, nil, errAuthFailed
	}
	copy(srvNonce[:], random[0:16])
	mask := computeV3Mask(psk, clientDCID, srvNonce[:])
	negCipher = random[16] ^ mask[0]
	expect := computeV3SAuth(psk, clientDCID, cliNonce[:], srvNonce[:], xPub, mlkemCT, negCipher)
	if !hmac.Equal(expect[:], random[17:32]) {
		return 0, srvNonce, srvXPub, nil, errAuthFailed
	}
	copy(srvXPub[:], xPub)
	return negCipher, srvNonce, srvXPub, mlkemCT, nil
}

func deriveV3PQSessionKeys(xShared, mlkemShared, psk, cliNonce, srvNonce []byte, isClient bool) (epochKeys, error) {
	ikm := make([]byte, 0, len(xShared)+len(mlkemShared)+len(psk))
	ikm = append(ikm, xShared...)
	ikm = append(ikm, mlkemShared...)
	ikm = append(ikm, psk...)
	salt := make([]byte, 0, len(cliNonce)+len(srvNonce))
	salt = append(salt, cliNonce...)
	salt = append(salt, srvNonce...)
	return deriveSessionKeys(domainV3Keys, ikm, salt, isClient)
}

func equalFoldASCII(a, b string) bool {
	return bytes.EqualFold([]byte(a), []byte(b))
}
