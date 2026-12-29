package crypto

import (
	"crypto/rand"
	"encoding/binary"
	"errors"
	"strings"
)

const (
	TLSRecordChangeCipherSpec byte = 0x14
	TLSRecordHandshake        byte = 0x16
	TLSRecordAppData          byte = 0x17

	TLSHandshakeClientHello byte = 0x01
	TLSHandshakeServerHello byte = 0x02

	TLSVersion10 uint16 = 0x0301
	TLSVersion12 uint16 = 0x0303
	TLSVersion13 uint16 = 0x0304

	tlsExtServerName           uint16 = 0x0000
	tlsExtStatusRequest        uint16 = 0x0005
	tlsExtSupportedGroups      uint16 = 0x000a
	tlsExtECPointFormats       uint16 = 0x000b
	tlsExtSignatureAlgorithms  uint16 = 0x000d
	tlsExtALPN                 uint16 = 0x0010
	tlsExtSCT                  uint16 = 0x0012 // signed_certificate_timestamp
	tlsExtPadding              uint16 = 0x0015 // RFC 7685 ClientHello padding
	tlsExtExtendedMasterSecret uint16 = 0x0017
	tlsExtCompressCertificate  uint16 = 0x001b // RFC 8879 certificate compression
	tlsExtRecordSizeLimit      uint16 = 0x001c // RFC 8449 (Firefox 148)
	tlsExtDelegatedCredentials uint16 = 0x0022 // RFC 9345 (Firefox 148)
	tlsExtSessionTicket        uint16 = 0x0023
	tlsExtSupportedVersions    uint16 = 0x002b
	tlsExtPSKKeyExchangeModes  uint16 = 0x002d
	tlsExtKeyShare             uint16 = 0x0033
	tlsExtALPS                 uint16 = 0x4469 // legacy ALPS codepoint (17513)
	tlsExtALPSNew              uint16 = 0x44cd // Chrome 133+ / 155 application_settings_new (17613)
	tlsExtTrustAnchors         uint16 = 0xca34 // draft-ietf-tls-trust-anchor-ids (Chrome 155)
	tlsExtEncryptedClientHello uint16 = 0xfe0d // GREASE ECH (BoringSSL / NSS)
	tlsExtRenegotiationInfo    uint16 = 0xff01

	tlsGroupX25519         uint16 = 0x001d
	tlsGroupSecp256r1      uint16 = 0x0017
	tlsGroupSecp384r1      uint16 = 0x0018
	tlsGroupSecp521r1      uint16 = 0x0019
	tlsGroupFFDHE2048      uint16 = 0x0100
	tlsGroupFFDHE3072      uint16 = 0x0101
	tlsGroupX25519MLKEM768 uint16 = 0x11ec

	tlsCertCompZlib   uint16 = 0x0001
	tlsCertCompBrotli uint16 = 0x0002
	tlsCertCompZstd   uint16 = 0x0003

	hpkeKDFHKDFSHA256        uint16 = 0x0001
	hpkeAEADAES128GCM        uint16 = 0x0001
	hpkeAEADChaCha20Poly1305 uint16 = 0x0003

	tlsSigMLDSA44 uint16 = 0x0904
	tlsSigMLDSA65 uint16 = 0x0905
	tlsSigMLDSA87 uint16 = 0x0906

	tlsCipherAES128GCM        uint16 = 0x1301
	tlsCipherAES256GCM        uint16 = 0x1302
	tlsCipherChaCha20Poly1305 uint16 = 0x1303

	mlkem768EncapKeyLen   = 1184
	mlkem768CiphertextLen = 1088
	hybridClientShareLen  = mlkem768EncapKeyLen + PubKeyLen   // 1216B (ClientHello 0x11ec)
	hybridPQKeyShareLen   = mlkem768CiphertextLen + PubKeyLen // 1120B (ServerHello 0x11ec)
)

var (
	ErrInvalidTLSRecord = errors.New("invalid TLS record")
	ErrSNINotAllowed    = errors.New("TLS SNI not in server allowlist")
)

func appendU16(dst []byte, v uint16) []byte {
	return append(dst, byte(v>>8), byte(v))
}

func appendTLSExt(dst []byte, extType uint16, body []byte) []byte {
	dst = appendU16(dst, extType)
	dst = appendU16(dst, uint16(len(body)))
	return append(dst, body...)
}

func buildSNIExtBody(sni string) []byte {
	// server_name_list: [2B listLen][1B host_name=0][2B nameLen][name]
	nameLen := len(sni)
	body := make([]byte, 0, 5+nameLen)
	body = appendU16(body, uint16(3+nameLen))
	body = append(body, 0x00)
	body = appendU16(body, uint16(nameLen))
	body = append(body, sni...)
	return body
}

func buildALPNExtBody(alpn []string) []byte {
	var list []byte
	for _, p := range alpn {
		if len(p) == 0 || len(p) > 255 {
			continue
		}
		list = append(list, byte(len(p)))
		list = append(list, p...)
	}
	body := make([]byte, 0, 2+len(list))
	body = appendU16(body, uint16(len(list)))
	return append(body, list...)
}

func buildU16ListExtBody(vals []uint16) []byte {
	body := make([]byte, 0, 2+len(vals)*2)
	body = appendU16(body, uint16(len(vals)*2))
	for _, v := range vals {
		body = appendU16(body, v)
	}
	return body
}

func buildCompressCertExtBody(algos []uint16) []byte {
	body := make([]byte, 0, 1+len(algos)*2)
	body = append(body, byte(len(algos)*2))
	for _, a := range algos {
		body = appendU16(body, a)
	}
	return body
}

// parseHandshakeBody validates a 4-byte TLS Handshake header and returns its body slice.
func parseHandshakeBody(payload []byte, expectedType byte) ([]byte, error) {
	if len(payload) < 4+2+32+1 || payload[0] != expectedType {
		return nil, ErrInvalidTLSRecord
	}
	hsLen := int(payload[1])<<16 | int(payload[2])<<8 | int(payload[3])
	if 4+hsLen > len(payload) {
		return nil, ErrInvalidTLSRecord
	}
	body := payload[4 : 4+hsLen]
	if len(body) < 2+32+1 {
		return nil, ErrInvalidTLSRecord
	}
	return body, nil
}

// walkTLSExtensions iterates TLV-encoded TLS extensions, invoking fn for each entry.
func walkTLSExtensions(exts []byte, fn func(extType uint16, body []byte) error) error {
	for len(exts) >= 4 {
		extType := binary.BigEndian.Uint16(exts[0:2])
		extLen := int(binary.BigEndian.Uint16(exts[2:4]))
		exts = exts[4:]
		if extLen > len(exts) {
			return ErrInvalidTLSRecord
		}
		extBody := exts[:extLen]
		exts = exts[extLen:]
		if err := fn(extType, extBody); err != nil {
			return err
		}
	}
	return nil
}

func buildClientHelloRecord(clientRandom [32]byte, sessionID [32]byte, clientPub [32]byte, opts TLSOptions, mlkemEK []byte, hybridX25519 *[PubKeyLen]byte) []byte {
	fp := strings.ToLower(strings.TrimSpace(opts.Fingerprint))
	if fp == "" {
		fp = "chrome"
	}
	sni := opts.SNI
	if sni == "" {
		sni = "www.microsoft.com"
	}
	alpn := opts.ALPN
	if len(alpn) == 0 {
		alpn = []string{"h2", "http/1.1"}
	}

	gCipher, gExt1, gExt2, gGroup, gVer, gSig := randomGreaseValues()
	useGrease := fp == "chrome" || fp == "safari"
	suites := clientHelloCipherSuites(fp, gCipher)
	midExts := buildBrowserMidExtensions(fp, sni, alpn, clientPub, mlkemEK, hybridX25519, gGroup, gVer, gSig)

	var exts []byte
	if useGrease {
		exts = appendTLSExt(exts, gExt1, nil)
	}
	for _, it := range midExts {
		exts = appendTLSExt(exts, it.typ, it.body)
	}
	if useGrease {
		exts = appendTLSExt(exts, gExt2, []byte{0x00})
	}

	// Build ClientHello handshake body
	chBody := make([]byte, 0, 2+32+1+32+2+len(suites)*2+2+2+len(exts))
	chBody = appendU16(chBody, TLSVersion12)
	chBody = append(chBody, clientRandom[:]...)
	chBody = append(chBody, 32)
	chBody = append(chBody, sessionID[:]...)
	chBody = appendU16(chBody, uint16(len(suites)*2))
	for _, cs := range suites {
		chBody = appendU16(chBody, cs)
	}
	chBody = append(chBody, 0x01, 0x00) // compression methods: null
	chBody = appendU16(chBody, uint16(len(exts)))
	chBody = append(chBody, exts...)

	// Wrap in Handshake header (4B) + TLS Record header (5B, version 0x0301)
	hsLen := 4 + len(chBody)
	record := make([]byte, 0, 5+hsLen)
	record = append(record, TLSRecordHandshake, byte(TLSVersion10>>8), byte(TLSVersion10&0xFF))
	record = appendU16(record, uint16(hsLen))
	record = append(record, TLSHandshakeClientHello, byte(len(chBody)>>16), byte(len(chBody)>>8), byte(len(chBody)))
	record = append(record, chBody...)
	return record
}

type parsedClientHello struct {
	sni             string
	clientNonce     [NonceLen]byte
	clientRandTail  [16]byte
	sessionID       [AuthTagLen]byte
	clientPub       [PubKeyLen]byte
	hasMLKEM        bool
	clientMLKEMKey  [mlkem768EncapKeyLen]byte
	hybridX25519Pub [PubKeyLen]byte
}

func parseClientHelloRecord(raw []byte) (*parsedClientHello, error) {
	if len(raw) < 5+4+2+32+1 || raw[0] != TLSRecordHandshake {
		return nil, ErrInvalidTLSRecord
	}
	recVer := binary.BigEndian.Uint16(raw[1:3])
	if recVer != TLSVersion10 && recVer != TLSVersion12 {
		return nil, ErrInvalidTLSRecord
	}
	recLen := int(binary.BigEndian.Uint16(raw[3:5]))
	if recLen < 4 || 5+recLen > len(raw) {
		return nil, ErrInvalidTLSRecord
	}
	body, err := parseHandshakeBody(raw[5:5+recLen], TLSHandshakeClientHello)
	if err != nil {
		return nil, err
	}

	off := 2 // skip legacy_version
	out := &parsedClientHello{}
	copy(out.clientNonce[:], body[off:off+NonceLen])
	copy(out.clientRandTail[:], body[off+NonceLen:off+32])
	off += 32

	sidLen := int(body[off])
	off++
	if sidLen != AuthTagLen || off+sidLen+2 > len(body) {
		return nil, ErrInvalidTLSRecord
	}
	copy(out.sessionID[:], body[off:off+sidLen])
	off += sidLen

	csLen := int(binary.BigEndian.Uint16(body[off : off+2]))
	off += 2
	if csLen == 0 || csLen%2 != 0 || off+csLen+1 > len(body) {
		return nil, ErrInvalidTLSRecord
	}
	off += csLen

	compLen := int(body[off])
	off++
	if off+compLen+2 > len(body) {
		return nil, ErrInvalidTLSRecord
	}
	off += compLen

	extTotalLen := int(binary.BigEndian.Uint16(body[off : off+2]))
	off += 2
	if off+extTotalLen > len(body) {
		return nil, ErrInvalidTLSRecord
	}

	foundKeyShare := false
	err = walkTLSExtensions(body[off:off+extTotalLen], func(extType uint16, extBody []byte) error {
		switch extType {
		case tlsExtServerName:
			if len(extBody) >= 5 {
				listLen := int(binary.BigEndian.Uint16(extBody[0:2]))
				if 2+listLen <= len(extBody) && extBody[2] == 0x00 {
					nameLen := int(binary.BigEndian.Uint16(extBody[3:5]))
					if 5+nameLen <= len(extBody) {
						out.sni = string(extBody[5 : 5+nameLen])
					}
				}
			}
		case tlsExtKeyShare:
			if len(extBody) < 2 {
				return nil
			}
			ksLen := int(binary.BigEndian.Uint16(extBody[0:2]))
			if 2+ksLen > len(extBody) {
				return ErrInvalidTLSRecord
			}
			ks := extBody[2 : 2+ksLen]
			for len(ks) >= 4 {
				grp := binary.BigEndian.Uint16(ks[0:2])
				klen := int(binary.BigEndian.Uint16(ks[2:4]))
				ks = ks[4:]
				if klen > len(ks) {
					return ErrInvalidTLSRecord
				}
				if grp == tlsGroupX25519 && klen == PubKeyLen {
					copy(out.clientPub[:], ks[:klen])
					foundKeyShare = true
				} else if grp == tlsGroupX25519MLKEM768 && klen == hybridClientShareLen {
					copy(out.clientMLKEMKey[:], ks[:mlkem768EncapKeyLen])
					copy(out.hybridX25519Pub[:], ks[mlkem768EncapKeyLen:hybridClientShareLen])
					out.hasMLKEM = true
				}
				ks = ks[klen:]
			}
		}
		return nil
	})
	if err != nil || !foundKeyShare {
		return nil, ErrInvalidTLSRecord
	}
	return out, nil
}

// BuildTLSClientFinishedFlightForCipher builds an RFC 8446-compliant TLS 1.3 client
// ChangeCipherSpec (6B) + encrypted Finished ApplicationData record sent once right
// after ServerHello: 53B (SHA-256 suites) or 69B (AES-256-GCM / SHA-384).
func BuildTLSClientFinishedFlightForCipher(cipherSuite uint16) []byte {
	finLen := 53 // 4B handshake + 32B SHA-256 verify_data + 1B content_type + 16B AEAD tag
	if cipherSuite == tlsCipherAES256GCM {
		finLen = 69 // 4B handshake + 48B SHA-384 verify_data + 1B content_type + 16B AEAD tag
	}
	out := make([]byte, 6+5+finLen)
	// Record 1: ChangeCipherSpec
	out[0], out[1], out[2], out[3], out[4], out[5] = TLSRecordChangeCipherSpec, 0x03, 0x03, 0x00, 0x01, 0x01
	// Record 2: Encrypted Finished
	out[6], out[7], out[8] = TLSRecordAppData, 0x03, 0x03
	binary.BigEndian.PutUint16(out[9:11], uint16(finLen))
	_, _ = rand.Read(out[11:])
	return out
}

// IsTLSChangeCipherSpecRecord reports whether payload begins with a valid
// RFC 8446 6-byte TLS 1.3 ChangeCipherSpec record (14 03 03 00 01 01).
// Checking all 6 bytes prevents silently dropping ~1/256 (0.39%) of virtual
// multi-segment TLS continuation frames whose random masked counter byte is 0x14.
func IsTLSChangeCipherSpecRecord(payload []byte) bool {
	return len(payload) >= 6 &&
		payload[0] == TLSRecordChangeCipherSpec &&
		payload[1] == 0x03 && payload[2] == 0x03 &&
		payload[3] == 0x00 && payload[4] == 0x01 && payload[5] == 0x01
}

func buildServerHelloFlight(serverRandom [32]byte, echoedSessionID [32]byte, kemCT []byte, serverPub [32]byte, cipherName string, profile *TLSFlightProfile) []byte {
	selectedCipher := tlsCipherAES256GCM
	switch cipherName {
	case "aes-128-gcm":
		selectedCipher = tlsCipherAES128GCM
	case "chacha20-poly1305":
		selectedCipher = tlsCipherChaCha20Poly1305
	}
	hasCCS := true
	var recSizes []int
	if profile != nil && isValidTLS13Cipher(profile.CipherSuite) && len(profile.RecordSizes) > 0 {
		selectedCipher = profile.CipherSuite
		hasCCS = profile.HasCCS
		recSizes = profile.RecordSizes
	}

	var exts []byte
	exts = appendTLSExt(exts, tlsExtSupportedVersions, []byte{0x03, 0x04})
	var ksBody []byte
	if len(kemCT) == mlkem768CiphertextLen {
		ksBody = make([]byte, 0, 4+hybridPQKeyShareLen)
		ksBody = appendU16(ksBody, tlsGroupX25519MLKEM768)
		ksBody = appendU16(ksBody, hybridPQKeyShareLen)
		ksBody = append(ksBody, kemCT...)
		ksBody = append(ksBody, serverPub[:]...)
	} else {
		ksBody = make([]byte, 0, 4+PubKeyLen)
		ksBody = appendU16(ksBody, tlsGroupX25519)
		ksBody = appendU16(ksBody, PubKeyLen)
		ksBody = append(ksBody, serverPub[:]...)
	}
	exts = appendTLSExt(exts, tlsExtKeyShare, ksBody)

	shBody := make([]byte, 0, 2+32+1+32+2+1+2+len(exts))
	shBody = appendU16(shBody, TLSVersion12)
	shBody = append(shBody, serverRandom[:]...)
	shBody = append(shBody, 32)
	shBody = append(shBody, echoedSessionID[:]...)
	shBody = appendU16(shBody, selectedCipher)
	shBody = append(shBody, 0x00)
	shBody = appendU16(shBody, uint16(len(exts)))
	shBody = append(shBody, exts...)

	if len(recSizes) == 0 {
		// Mirror a realistic 4-record TLS 1.3 handshake flight (Go crypto/tls / OpenSSL):
		// EncryptedExtensions, Certificate, CertificateVerify, Finished (53B SHA-256 / 69B SHA-384).
		var rnd [5]byte
		_, _ = rand.Read(rnd[:])
		eeLen := 27 + int(rnd[0]%19)
		certLen := 2100 + int(binary.BigEndian.Uint16(rnd[1:3])%1201)
		cvLen := 90 + int(rnd[3]%16) // ECDSA P-256 CertificateVerify (~90..105B)
		if (rnd[4] & 0x03) == 0 {
			cvLen = 274 + int(rnd[3]%12) // RSA-2048 CertificateVerify (~274..285B)
		}
		finLen := 53
		if selectedCipher == tlsCipherAES256GCM {
			finLen = 69
		}
		recSizes = []int{eeLen, certLen, cvLen, finLen}
	}

	hsLen := 4 + len(shBody)
	totalCap := 5 + hsLen
	if hasCCS {
		totalCap += 6
	}
	for _, sz := range recSizes {
		totalCap += 5 + sz
	}
	out := make([]byte, 0, totalCap)

	out = append(out, TLSRecordHandshake, 0x03, 0x03)
	out = appendU16(out, uint16(hsLen))
	out = append(out, TLSHandshakeServerHello, byte(len(shBody)>>16), byte(len(shBody)>>8), byte(len(shBody)))
	out = append(out, shBody...)

	if hasCCS {
		out = append(out, TLSRecordChangeCipherSpec, 0x03, 0x03, 0x00, 0x01, 0x01)
	}

	for _, sz := range recSizes {
		out = append(out, TLSRecordAppData, 0x03, 0x03)
		out = appendU16(out, uint16(sz))
		start := len(out)
		out = append(out, make([]byte, sz)...)
		_, _ = rand.Read(out[start:])
	}
	return out
}

type parsedServerHelloFlight struct {
	serverNonce    [NonceLen]byte
	serverRandTail [16]byte
	sessionID      [AuthTagLen]byte
	cipherSuite    uint16
	hasKEMCT       bool
	kemCT          [mlkem768CiphertextLen]byte
	serverPub      [PubKeyLen]byte
}

func parseServerHelloFlight(raw []byte) (*parsedServerHelloFlight, error) {
	out := &parsedServerHelloFlight{}
	cur := raw
	gotSH := false

	for len(cur) >= 5 {
		recType := cur[0]
		recLen := int(binary.BigEndian.Uint16(cur[3:5]))
		if 5+recLen > len(cur) {
			if gotSH {
				break
			}
			return nil, ErrInvalidTLSRecord
		}
		payload := cur[5 : 5+recLen]
		cur = cur[5+recLen:]

		switch recType {
		case TLSRecordHandshake:
			body, err := parseHandshakeBody(payload, TLSHandshakeServerHello)
			if err != nil {
				return nil, err
			}
			off := 2
			copy(out.serverNonce[:], body[off:off+NonceLen])
			copy(out.serverRandTail[:], body[off+NonceLen:off+32])
			off += 32
			sidLen := int(body[off])
			off++
			if sidLen != AuthTagLen || off+sidLen+3+2 > len(body) {
				return nil, ErrInvalidTLSRecord
			}
			copy(out.sessionID[:], body[off:off+sidLen])
			off += sidLen
			out.cipherSuite = binary.BigEndian.Uint16(body[off : off+2])
			off += 3 // cipher_suite (2B) + compression (1B)
			extLenTotal := int(binary.BigEndian.Uint16(body[off : off+2]))
			off += 2
			if off+extLenTotal > len(body) {
				return nil, ErrInvalidTLSRecord
			}
			foundKeyShare := false
			err = walkTLSExtensions(body[off:off+extLenTotal], func(et uint16, eb []byte) error {
				if et == tlsExtKeyShare && len(eb) >= 4 {
					grp := binary.BigEndian.Uint16(eb[0:2])
					kl := int(binary.BigEndian.Uint16(eb[2:4]))
					if grp == tlsGroupX25519 && kl == PubKeyLen && len(eb) == 4+PubKeyLen {
						copy(out.serverPub[:], eb[4:4+PubKeyLen])
						foundKeyShare = true
					} else if grp == tlsGroupX25519MLKEM768 && kl == hybridPQKeyShareLen && len(eb) == 4+hybridPQKeyShareLen {
						copy(out.kemCT[:], eb[4:4+mlkem768CiphertextLen])
						copy(out.serverPub[:], eb[4+mlkem768CiphertextLen:4+hybridPQKeyShareLen])
						out.hasKEMCT = true
						foundKeyShare = true
					}
				}
				return nil
			})
			if err != nil || !foundKeyShare {
				return nil, ErrInvalidTLSRecord
			}
			gotSH = true

		case TLSRecordChangeCipherSpec, TLSRecordAppData:
			// Trailing middlebox-compat / encrypted handshake records are ignored.
		}
	}

	if !gotSH {
		return nil, ErrInvalidTLSRecord
	}
	return out, nil
}
