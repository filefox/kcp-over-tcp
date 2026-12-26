package crypto

import (
	"crypto/ecdh"
	"crypto/hmac"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"strings"

	"golang.org/x/crypto/hkdf"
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

	hpkeKDFHKDFSHA256          uint16 = 0x0001
	hpkeAEADAES128GCM          uint16 = 0x0001
	hpkeAEADChaCha20Poly1305   uint16 = 0x0003

	tlsSigMLDSA44 uint16 = 0x0904
	tlsSigMLDSA65 uint16 = 0x0905
	tlsSigMLDSA87 uint16 = 0x0906

	tlsCipherAES128GCM       uint16 = 0x1301
	tlsCipherAES256GCM       uint16 = 0x1302
	tlsCipherChaCha20Poly1305 uint16 = 0x1303

	tlsClientAuthDomain = "kcp-tcp-v1-tls-cauth"
	tlsServerAuthDomain = "kcp-tcp-v1-tls-sauth"
	tlsKeyDeriveInfo    = "kcp-tcp-v1-tls-keys"

	protoVersionV1 byte = 0x01
	protoVersionV2 byte = 0x02

	mlkem768EncapKeyLen   = 1184
	mlkem768CiphertextLen = 1088
	hybridClientShareLen  = mlkem768EncapKeyLen + PubKeyLen   // 1216B (ClientHello 0x11ec)
	hybridPQKeyShareLen   = mlkem768CiphertextLen + PubKeyLen // 1120B (ServerHello 0x11ec)

	tlsV2KeyDeriveInfo = "kcp-tcp-v2-tls-keys"
	tlsV2ServerAuthDom = "kcp-tcp-v2-sauth"
	tlsV2CloseDomain   = "kcp-tcp-v2-close"

	cipherNegVersion         byte = 0x01
	cipherCodeAuto           byte = 0x00
	cipherCodeAES128GCM      byte = 0x01
	cipherCodeAES256GCM      byte = 0x02
	cipherCodeChaCha20       byte = 0x03
	tlsCipherNegClientDomain      = "kcp-tcp-v1-tls-cneg-c"
	tlsCipherNegServerDomain      = "kcp-tcp-v1-tls-cneg-s"
	tlsServerAuthCipherDom        = "kcp-tcp-v1-tls-sauth-c"
)

// RFC 8701 GREASE values used by Chrome/Safari ClientHello fingerprints.
var greaseValues = [...]uint16{
	0x0a0a, 0x1a1a, 0x2a2a, 0x3a3a, 0x4a4a, 0x5a5a, 0x6a6a, 0x7a7a,
	0x8a8a, 0x9a9a, 0xaaaa, 0xbaba, 0xcaca, 0xdada, 0xeaea, 0xfafa,
}

var (
	ErrInvalidTLSRecord = errors.New("invalid TLS record")
	ErrSNINotAllowed    = errors.New("TLS SNI not in server allowlist")
)

type TLSOptions struct {
	Enabled     bool
	SNI         string
	ServerNames []string
	ALPN        []string
	Fingerprint string          // chrome, firefox, safari
	Cipher      string          // auto, aes-128-gcm, aes-256-gcm, chacha20-poly1305
	Flights     *TLSFlightStore // optional sampled real-site ServerHello flight profiles
}

type TLSClientHandshake struct {
	psk             []byte
	isnC            uint32
	isnS            uint32
	sni             string
	priv            *ecdh.PrivateKey
	clientPub       [PubKeyLen]byte
	mlkemDK         *mlkem.DecapsulationKey768
	hybridPriv      *ecdh.PrivateKey
	hybridClientPub [PubKeyLen]byte
	clientNonce     [NonceLen]byte
	clientTag       [AuthTagLen]byte
	wireCipherSuite uint16
	protoVer        uint8
	usedPQ          bool
}

// ProtocolVersion returns the negotiated framing protocol version (1 or 2).
func (h *TLSClientHandshake) ProtocolVersion() uint8 {
	if h == nil {
		return 0
	}
	return h.protoVer
}

// UsedPQ reports whether the handshake completed using X25519MLKEM768.
func (h *TLSClientHandshake) UsedPQ() bool {
	if h == nil {
		return false
	}
	return h.usedPQ
}

// WireCipherSuite returns the TLS 1.3 cipher suite advertised by the server's
// ServerHello record (e.g. 0x1301, 0x1302, or 0x1303).
func (h *TLSClientHandshake) WireCipherSuite() uint16 {
	if h == nil {
		return 0
	}
	return h.wireCipherSuite
}

func computeTLSClientTag(psk []byte, isnC, isnS uint32, clientPub, clientNonce []byte, sni string) [AuthTagLen]byte {
	mac := hmac.New(sha256.New, psk)
	mac.Write([]byte(tlsClientAuthDomain))
	var isns [8]byte
	binary.BigEndian.PutUint32(isns[0:4], isnC)
	binary.BigEndian.PutUint32(isns[4:8], isnS)
	mac.Write(isns[:])
	mac.Write(clientPub)
	mac.Write(clientNonce)
	mac.Write([]byte(strings.ToLower(sni)))
	var out [AuthTagLen]byte
	mac.Sum(out[:0])
	return out
}

func computeTLSServerTag(psk []byte, isnC, isnS uint32, clientPub, clientNonce, serverPub, serverNonce []byte, sni string) [AuthTagLen]byte {
	mac := hmac.New(sha256.New, psk)
	mac.Write([]byte(tlsServerAuthDomain))
	var isns [8]byte
	binary.BigEndian.PutUint32(isns[0:4], isnC)
	binary.BigEndian.PutUint32(isns[4:8], isnS)
	mac.Write(isns[:])
	mac.Write(clientPub)
	mac.Write(clientNonce)
	mac.Write(serverPub)
	mac.Write(serverNonce)
	mac.Write([]byte(strings.ToLower(sni)))
	var out [AuthTagLen]byte
	mac.Sum(out[:0])
	return out
}

func computeTLSServerTagWithCipher(psk []byte, isnC, isnS uint32, clientPub, clientNonce, serverPub, serverNonce []byte, sni, cipherName string) [AuthTagLen]byte {
	mac := hmac.New(sha256.New, psk)
	mac.Write([]byte(tlsServerAuthCipherDom))
	var isns [8]byte
	binary.BigEndian.PutUint32(isns[0:4], isnC)
	binary.BigEndian.PutUint32(isns[4:8], isnS)
	mac.Write(isns[:])
	mac.Write(clientPub)
	mac.Write(clientNonce)
	mac.Write(serverPub)
	mac.Write(serverNonce)
	mac.Write([]byte(strings.ToLower(sni)))
	mac.Write([]byte(NormalizeCipher(cipherName)))
	var out [AuthTagLen]byte
	mac.Sum(out[:0])
	return out
}

func cipherToCode(name string) (byte, bool) {
	switch NormalizeCipher(name) {
	case CipherAuto:
		return cipherCodeAuto, true
	case CipherAES128GCM:
		return cipherCodeAES128GCM, true
	case CipherAES256GCM:
		return cipherCodeAES256GCM, true
	case CipherChaCha20Poly1305:
		return cipherCodeChaCha20, true
	default:
		return 0, false
	}
}

func codeToCipher(code byte, allowAuto bool) (string, bool) {
	switch code {
	case cipherCodeAuto:
		if !allowAuto {
			return "", false
		}
		return CipherAuto, true
	case cipherCodeAES128GCM:
		return CipherAES128GCM, true
	case cipherCodeAES256GCM:
		return CipherAES256GCM, true
	case cipherCodeChaCha20:
		return CipherChaCha20Poly1305, true
	default:
		return "", false
	}
}

// NegotiateTLSCipher selects the session AEAD cipher from server config and client preference.
//   - Legacy client (no negotiation token): server uses explicit cipher, or aes-256-gcm if server is auto.
//   - Negotiation-capable client:
//     1) Explicit server cipher always wins (ensures server-pinned configs work even with mismatched client defaults).
//     2) Otherwise (server is auto), client's explicit cipher wins.
//     3) Both auto -> aes-128-gcm (fastest hardware-accelerated AEAD across AES-NI/ARMv8).
func NegotiateTLSCipher(serverCfg, clientPref string, clientSupportsNeg bool) string {
	srv := NormalizeCipher(serverCfg)
	cli := NormalizeCipher(clientPref)
	if !clientSupportsNeg {
		if srv == CipherAuto {
			return CipherAES256GCM
		}
		return srv
	}
	if srv != CipherAuto {
		return srv
	}
	if cli != CipherAuto {
		return cli
	}
	return CipherAES128GCM
}

func writeCipherNegMaskWithVer(macHash func(extra []byte) [32]byte, ver byte, cipherName string, dst *[16]byte) {
	code, ok := cipherToCode(cipherName)
	if !ok {
		code = cipherCodeAuto
	}
	mask := macHash(nil)
	dst[0] = ver ^ mask[0]
	dst[1] = code ^ mask[1]
	tag := macHash(dst[0:2])
	copy(dst[2:16], tag[:14])
}

func readCipherNegMaskWithVer(macHash func(extra []byte) [32]byte, tail [16]byte, allowAuto bool) (byte, string, bool) {
	tag := macHash(tail[0:2])
	if !hmac.Equal(tail[2:16], tag[:14]) {
		return 0, "", false
	}
	mask := macHash(nil)
	ver := tail[0] ^ mask[0]
	if ver != protoVersionV1 && ver != protoVersionV2 {
		return 0, "", false
	}
	c, ok := codeToCipher(tail[1]^mask[1], allowAuto)
	if !ok {
		return 0, "", false
	}
	return ver, c, true
}

func writeCipherNegMask(macHash func(extra []byte) [32]byte, cipherName string, dst *[16]byte) {
	writeCipherNegMaskWithVer(macHash, cipherNegVersion, cipherName, dst)
}

func readCipherNegMask(macHash func(extra []byte) [32]byte, tail [16]byte, allowAuto bool) (string, bool) {
	ver, c, ok := readCipherNegMaskWithVer(macHash, tail, allowAuto)
	if !ok || ver != cipherNegVersion {
		return "", false
	}
	return c, true
}

func tlsClientNegMACHash(psk []byte, isnC, isnS uint32, clientPub, clientNonce []byte, sni string) func([]byte) [32]byte {
	lowerSNI := []byte(strings.ToLower(sni))
	var isns [8]byte
	binary.BigEndian.PutUint32(isns[0:4], isnC)
	binary.BigEndian.PutUint32(isns[4:8], isnS)
	return func(extra []byte) [32]byte {
		mac := hmac.New(sha256.New, psk)
		mac.Write([]byte(tlsCipherNegClientDomain))
		mac.Write(isns[:])
		mac.Write(clientPub)
		mac.Write(clientNonce)
		mac.Write(lowerSNI)
		if len(extra) > 0 {
			mac.Write(extra)
		}
		var out [32]byte
		mac.Sum(out[:0])
		return out
	}
}

func tlsServerNegMACHash(psk []byte, isnC, isnS uint32, clientPub, clientNonce, serverPub, serverNonce []byte, sni string) func([]byte) [32]byte {
	lowerSNI := []byte(strings.ToLower(sni))
	var isns [8]byte
	binary.BigEndian.PutUint32(isns[0:4], isnC)
	binary.BigEndian.PutUint32(isns[4:8], isnS)
	return func(extra []byte) [32]byte {
		mac := hmac.New(sha256.New, psk)
		mac.Write([]byte(tlsCipherNegServerDomain))
		mac.Write(isns[:])
		mac.Write(clientPub)
		mac.Write(clientNonce)
		mac.Write(serverPub)
		mac.Write(serverNonce)
		mac.Write(lowerSNI)
		if len(extra) > 0 {
			mac.Write(extra)
		}
		var out [32]byte
		mac.Sum(out[:0])
		return out
	}
}

func tlsServerV2AuthMACHash(psk []byte, isnC, isnS uint32, clientPubUsed, clientNonce, serverPub, serverNonce []byte, sni string, kemCTHash [32]byte) func([]byte) [32]byte {
	lowerSNI := []byte(strings.ToLower(sni))
	var isns [8]byte
	binary.BigEndian.PutUint32(isns[0:4], isnC)
	binary.BigEndian.PutUint32(isns[4:8], isnS)
	return func(extra []byte) [32]byte {
		mac := hmac.New(sha256.New, psk)
		mac.Write([]byte(tlsV2ServerAuthDom))
		mac.Write(isns[:])
		mac.Write(clientPubUsed)
		mac.Write(clientNonce)
		mac.Write(serverPub)
		mac.Write(serverNonce)
		mac.Write(lowerSNI)
		mac.Write(kemCTHash[:])
		if len(extra) > 0 {
			mac.Write(extra)
		}
		var out [32]byte
		mac.Sum(out[:0])
		return out
	}
}

func deriveTLSKeyMaterialV2(x25519Shared, kemShared, psk, clientNonce, serverNonce []byte) (
	keyC2S [32]byte, ivC2S [12]byte, hpC2S [32]byte,
	keyS2C [32]byte, ivS2C [12]byte, hpS2C [32]byte,
	err error,
) {
	ikm := make([]byte, 0, len(x25519Shared)+len(kemShared)+len(psk))
	ikm = append(ikm, x25519Shared...)
	ikm = append(ikm, kemShared...)
	ikm = append(ikm, psk...)

	salt := make([]byte, 0, len(clientNonce)+len(serverNonce))
	salt = append(salt, clientNonce...)
	salt = append(salt, serverNonce...)

	r := hkdf.New(sha256.New, ikm, salt, []byte(tlsV2KeyDeriveInfo))
	var raw [152]byte // (32+12+32)*2
	if _, err = io.ReadFull(r, raw[:]); err != nil {
		return keyC2S, ivC2S, hpC2S, keyS2C, ivS2C, hpS2C, fmt.Errorf("tls v2 hkdf read: %w", err)
	}
	copy(keyC2S[:], raw[0:32])
	copy(ivC2S[:], raw[32:44])
	copy(hpC2S[:], raw[44:76])
	copy(keyS2C[:], raw[76:108])
	copy(ivS2C[:], raw[108:120])
	copy(hpS2C[:], raw[120:152])
	return keyC2S, ivC2S, hpC2S, keyS2C, ivS2C, hpS2C, nil
}

func deriveTLSKeyMaterial(sharedSecret, psk, clientNonce, serverNonce []byte) (
	keyC2S [32]byte, ivC2S [12]byte, hpC2S [32]byte,
	keyS2C [32]byte, ivS2C [12]byte, hpS2C [32]byte,
	err error,
) {
	ikm := make([]byte, 0, len(sharedSecret)+len(psk))
	ikm = append(ikm, sharedSecret...)
	ikm = append(ikm, psk...)

	salt := make([]byte, 0, len(clientNonce)+len(serverNonce))
	salt = append(salt, clientNonce...)
	salt = append(salt, serverNonce...)

	r := hkdf.New(sha256.New, ikm, salt, []byte(tlsKeyDeriveInfo))
	var raw [152]byte // (32+12+32)*2
	if _, err = io.ReadFull(r, raw[:]); err != nil {
		return keyC2S, ivC2S, hpC2S, keyS2C, ivS2C, hpS2C, fmt.Errorf("tls hkdf read: %w", err)
	}
	copy(keyC2S[:], raw[0:32])
	copy(ivC2S[:], raw[32:44])
	copy(hpC2S[:], raw[44:76])
	copy(keyS2C[:], raw[76:108])
	copy(ivS2C[:], raw[108:120])
	copy(hpS2C[:], raw[120:152])
	return keyC2S, ivC2S, hpC2S, keyS2C, ivS2C, hpS2C, nil
}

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

// chrome155TrustAnchorIDs mirrors the Chrome Root Store trust_anchor_ids snapshot
// advertised by Google Chrome 155.0.8059.40 (refraction-networking/utls HelloChrome_155,
// adopted as default by XTLS/Xray-core in #7135).
var chrome155TrustAnchorIDs = [...][]byte{
	{0x82, 0xdf, 0x13, 0x02, 0x01},
	{0x82, 0xdf, 0x13, 0x02, 0x06},
	{0x82, 0xdf, 0x13, 0x02, 0x0d},
	{0x82, 0xdf, 0x13, 0x02, 0x0e},
	{0x82, 0xdf, 0x13, 0x02, 0x0f},
	{0x82, 0xdf, 0x13, 0x02, 0x12},
	{0x82, 0xdf, 0x13, 0x02, 0x13},
	{0x82, 0xdf, 0x13, 0x02, 0x14},
	{0x83, 0x9a, 0x64, 0x8c, 0x9b, 0x2d, 0x01, 0x07},
	{0x83, 0x9a, 0x64, 0x8c, 0x9b, 0x2d, 0x01, 0x08},
	{0x83, 0x9a, 0x64, 0x8c, 0x9b, 0x2d, 0x01, 0x09},
	{0x83, 0x9a, 0x64, 0x8c, 0x9b, 0x2d, 0x01, 0x0a},
	{0x83, 0x9a, 0x64, 0x8c, 0x9b, 0x2d, 0x01, 0x0b},
	{0x83, 0x9a, 0x64, 0x8c, 0x9b, 0x2d, 0x01, 0x0c},
	{0x83, 0x9a, 0x64, 0x8c, 0x9b, 0x2d, 0x01, 0x0d},
	{0x83, 0x9a, 0x64, 0x8c, 0x9b, 0x2d, 0x01, 0x12},
	{0x83, 0x9a, 0x64, 0x8c, 0x9b, 0x2d, 0x01, 0x13},
	{0xd6, 0x79, 0x09, 0x01},
	{0xd6, 0x79, 0x09, 0x04},
	{0xd6, 0x79, 0x09, 0x05},
	{0xd6, 0x79, 0x09, 0x06},
	{0xd6, 0x79, 0x09, 0x07},
	{0xd6, 0x79, 0x09, 0x08},
	{0xd6, 0x79, 0x09, 0x0a},
	{0xd6, 0x79, 0x09, 0x0b},
	{0xd6, 0x79, 0x09, 0x0c},
	{0xd6, 0x79, 0x09, 0x0d},
	{0xd6, 0x79, 0x09, 0x0f},
}

var greaseECHPayloadLens = [...]int{144, 176, 208, 240} // BoringSSL {128,160,192,224}+16

func buildTrustAnchorsExtBody() []byte {
	listLen := 0
	for _, id := range chrome155TrustAnchorIDs {
		listLen += 1 + len(id)
	}
	body := make([]byte, 0, 2+listLen)
	body = appendU16(body, uint16(listLen))
	for _, id := range chrome155TrustAnchorIDs {
		body = append(body, byte(len(id)))
		body = append(body, id...)
	}
	return body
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

// buildGREASEECHExtBody emits a GREASE encrypted_client_hello (0xfe0d) outer
// extension matching uTLS BoringGREASEECH() (Chrome 155) and HelloFirefox_148.
func buildGREASEECHExtBody(aeadIDs []uint16, payloadLens []int) []byte {
	var rnd [3]byte
	_, _ = rand.Read(rnd[:])
	aeadID := aeadIDs[int(rnd[0])%len(aeadIDs)]
	payloadLen := payloadLens[int(rnd[1])%len(payloadLens)]
	configID := rnd[2]
	body := make([]byte, 0, 1+2+2+1+2+32+2+payloadLen)
	body = append(body, 0x00)                 // type = outer
	body = appendU16(body, hpkeKDFHKDFSHA256) // KDF: HKDF-SHA256
	body = appendU16(body, aeadID)            // AEAD
	body = append(body, configID)             // random config_id
	body = appendU16(body, 32)                // encapsulated key length
	if priv, err := ecdh.X25519().GenerateKey(rand.Reader); err == nil {
		body = append(body, priv.PublicKey().Bytes()...)
	} else {
		encStart := len(body)
		body = append(body, make([]byte, 32)...)
		_, _ = rand.Read(body[encStart:])
	}
	body = appendU16(body, uint16(payloadLen))
	payStart := len(body)
	body = append(body, make([]byte, payloadLen)...)
	_, _ = rand.Read(body[payStart:])
	return body
}

// buildX25519MLKEM768Share builds a 1216-byte hybrid key share:
// valid 1184B ML-KEM-768 encapsulation key || 32B X25519 public key.
// When mlkemEK or x25519Pub is nil, ephemeral keys are generated on the fly.
func buildX25519MLKEM768Share(mlkemEK []byte, x25519Pub *[PubKeyLen]byte) []byte {
	share := make([]byte, 0, hybridClientShareLen)
	if len(mlkemEK) == mlkem768EncapKeyLen {
		share = append(share, mlkemEK...)
	} else if dk, err := mlkem.GenerateKey768(); err == nil {
		share = append(share, dk.EncapsulationKey().Bytes()...)
	} else {
		var tmp [mlkem768EncapKeyLen]byte
		_, _ = rand.Read(tmp[:])
		share = append(share, tmp[:]...)
	}
	if x25519Pub != nil {
		share = append(share, x25519Pub[:]...)
	} else if priv, err := ecdh.X25519().GenerateKey(rand.Reader); err == nil {
		share = append(share, priv.PublicKey().Bytes()...)
	} else {
		var tmp [PubKeyLen]byte
		_, _ = rand.Read(tmp[:])
		share = append(share, tmp[:]...)
	}
	return share
}

func buildP256KeyShare() []byte {
	if priv, err := ecdh.P256().GenerateKey(rand.Reader); err == nil {
		return priv.PublicKey().Bytes()
	}
	share := make([]byte, 65)
	share[0] = 0x04
	_, _ = rand.Read(share[1:])
	return share
}

func randomGreaseValues() (gCipher, gExt1, gExt2, gGroup, gVer, gSig uint16) {
	var b [6]byte
	_, _ = rand.Read(b[:])
	pick := func(v byte) uint16 { return greaseValues[int(v)%len(greaseValues)] }
	gCipher = pick(b[0])
	gExt1 = pick(b[1])
	gExt2 = pick(b[2])
	if gExt2 == gExt1 {
		gExt2 = greaseValues[(int(b[2])+1)%len(greaseValues)]
	}
	gGroup = pick(b[3])
	gVer = pick(b[4])
	gSig = pick(b[5])
	return gCipher, gExt1, gExt2, gGroup, gVer, gSig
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

	var suites []uint16
	switch fp {
	case "firefox": // HelloFirefox_148 / Xray hellofirefox_148
		suites = []uint16{
			tlsCipherAES128GCM, tlsCipherChaCha20Poly1305, tlsCipherAES256GCM,
			0xc02b, 0xc02f, 0xcca9, 0xcca8, 0xc02c, 0xc030, 0xc00a, 0xc009,
			0xc013, 0xc014, 0x009c, 0x009d, 0x002f, 0x0035,
		}
	case "safari": // HelloSafari_26_3 / Xray hellosafari_26_3
		suites = []uint16{
			gCipher, tlsCipherAES256GCM, tlsCipherChaCha20Poly1305, tlsCipherAES128GCM,
			0xc02c, 0xc02b, 0xcca9, 0xc030, 0xc02f, 0xcca8, 0xc00a, 0xc009,
			0xc014, 0xc013, 0x009d, 0x009c, 0x0035, 0x002f, 0xc008, 0xc012, 0x000a,
		}
	default: // chrome (HelloChrome_155 / Xray hellochrome_155)
		suites = []uint16{
			gCipher, tlsCipherAES128GCM, tlsCipherAES256GCM, tlsCipherChaCha20Poly1305,
			0xc02b, 0xc02f, 0xc02c, 0xc030, 0xcca9, 0xcca8, 0xc013, 0xc014,
			0x009c, 0x009d, 0x002f, 0x0035,
		}
	}

	type tlsExtItem struct {
		typ  uint16
		body []byte
	}
	var midExts []tlsExtItem
	addMid := func(t uint16, b []byte) {
		midExts = append(midExts, tlsExtItem{typ: t, body: b})
	}

	addMid(tlsExtServerName, buildSNIExtBody(sni))
	addMid(tlsExtExtendedMasterSecret, nil)
	addMid(tlsExtRenegotiationInfo, []byte{0x00})

	switch fp {
	case "firefox":
		// HelloFirefox_148 fixed extension order (no GREASE, no session_ticket,
		// no psk_key_exchange_modes, no padding, X25519MLKEM768 reuses clientPub).
		addMid(tlsExtSupportedGroups, buildU16ListExtBody([]uint16{
			tlsGroupX25519MLKEM768, tlsGroupX25519, tlsGroupSecp256r1,
			tlsGroupSecp384r1, tlsGroupSecp521r1, tlsGroupFFDHE2048, tlsGroupFFDHE3072,
		}))
		addMid(tlsExtECPointFormats, []byte{0x01, 0x00})
		if alpnBody := buildALPNExtBody(alpn); len(alpnBody) > 2 {
			addMid(tlsExtALPN, alpnBody)
		}
		addMid(tlsExtStatusRequest, []byte{0x01, 0x00, 0x00, 0x00, 0x00})
		addMid(tlsExtDelegatedCredentials, buildU16ListExtBody([]uint16{0x0403, 0x0503, 0x0603, 0x0203}))
		addMid(tlsExtSCT, nil)

		hybridShare := buildX25519MLKEM768Share(mlkemEK, &clientPub)
		p256Share := buildP256KeyShare()
		ksEntries := make([]byte, 0, 4+len(hybridShare)+4+PubKeyLen+4+len(p256Share))
		ksEntries = appendU16(ksEntries, tlsGroupX25519MLKEM768)
		ksEntries = appendU16(ksEntries, uint16(len(hybridShare)))
		ksEntries = append(ksEntries, hybridShare...)
		ksEntries = appendU16(ksEntries, tlsGroupX25519)
		ksEntries = appendU16(ksEntries, PubKeyLen)
		ksEntries = append(ksEntries, clientPub[:]...)
		ksEntries = appendU16(ksEntries, tlsGroupSecp256r1)
		ksEntries = appendU16(ksEntries, uint16(len(p256Share)))
		ksEntries = append(ksEntries, p256Share...)
		ksBody := make([]byte, 0, 2+len(ksEntries))
		ksBody = appendU16(ksBody, uint16(len(ksEntries)))
		ksBody = append(ksBody, ksEntries...)
		addMid(tlsExtKeyShare, ksBody)

		addMid(tlsExtSupportedVersions, []byte{0x04, 0x03, 0x04, 0x03, 0x03})
		addMid(tlsExtSignatureAlgorithms, buildU16ListExtBody([]uint16{
			0x0403, 0x0503, 0x0603, 0x0804, 0x0805, 0x0806,
			0x0401, 0x0501, 0x0601, 0x0203, 0x0201,
		}))
		addMid(tlsExtRecordSizeLimit, []byte{0x40, 0x01})
		addMid(tlsExtCompressCertificate, buildCompressCertExtBody([]uint16{
			tlsCertCompZlib, tlsCertCompBrotli, tlsCertCompZstd,
		}))
		addMid(tlsExtEncryptedClientHello, buildGREASEECHExtBody(
			[]uint16{hpkeAEADAES128GCM, hpkeAEADChaCha20Poly1305},
			[]int{239}, // uTLS CandidatePayloadLens: 223 + 16 AEAD tag
		))

	case "safari":
		// HelloSafari_26_3 fixed extension order (GREASE pinned first/last, no shuffling,
		// no session_ticket, no padding, no ECH, independent X25519 inside X25519MLKEM768).
		addMid(tlsExtSupportedGroups, buildU16ListExtBody([]uint16{
			gGroup, tlsGroupX25519MLKEM768, tlsGroupX25519,
			tlsGroupSecp256r1, tlsGroupSecp384r1, tlsGroupSecp521r1,
		}))
		addMid(tlsExtECPointFormats, []byte{0x01, 0x00})
		if alpnBody := buildALPNExtBody(alpn); len(alpnBody) > 2 {
			addMid(tlsExtALPN, alpnBody)
		}
		addMid(tlsExtStatusRequest, []byte{0x01, 0x00, 0x00, 0x00, 0x00})
		// Duplicate 0x0805 (PSSWithSHA384) intentionally mirrors real Safari 26.3 / uTLS HelloSafari_26_3.
		addMid(tlsExtSignatureAlgorithms, buildU16ListExtBody([]uint16{
			0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0805,
			0x0501, 0x0806, 0x0601, 0x0201,
		}))
		addMid(tlsExtSCT, nil)

		hybridShare := buildX25519MLKEM768Share(mlkemEK, hybridX25519)
		ksEntries := make([]byte, 0, 5+4+len(hybridShare)+4+PubKeyLen)
		ksEntries = appendU16(ksEntries, gGroup)
		ksEntries = appendU16(ksEntries, 1)
		ksEntries = append(ksEntries, 0x00)
		ksEntries = appendU16(ksEntries, tlsGroupX25519MLKEM768)
		ksEntries = appendU16(ksEntries, uint16(len(hybridShare)))
		ksEntries = append(ksEntries, hybridShare...)
		ksEntries = appendU16(ksEntries, tlsGroupX25519)
		ksEntries = appendU16(ksEntries, PubKeyLen)
		ksEntries = append(ksEntries, clientPub[:]...)
		ksBody := make([]byte, 0, 2+len(ksEntries))
		ksBody = appendU16(ksBody, uint16(len(ksEntries)))
		ksBody = append(ksBody, ksEntries...)
		addMid(tlsExtKeyShare, ksBody)

		addMid(tlsExtPSKKeyExchangeModes, []byte{0x01, 0x01})
		addMid(tlsExtSupportedVersions, []byte{0x06, byte(gVer >> 8), byte(gVer), 0x03, 0x04, 0x03, 0x03})
		addMid(tlsExtCompressCertificate, buildCompressCertExtBody([]uint16{tlsCertCompZlib}))

	default:
		// Chrome 155 (HelloChrome_155 / Xray hellochrome_155)
		addMid(tlsExtSupportedGroups, buildU16ListExtBody([]uint16{
			gGroup, tlsGroupX25519MLKEM768, tlsGroupX25519, tlsGroupSecp256r1, tlsGroupSecp384r1,
		}))
		addMid(tlsExtECPointFormats, []byte{0x01, 0x00})
		addMid(tlsExtSessionTicket, nil)
		if alpnBody := buildALPNExtBody(alpn); len(alpnBody) > 2 {
			addMid(tlsExtALPN, alpnBody)
		}
		addMid(tlsExtStatusRequest, []byte{0x01, 0x00, 0x00, 0x00, 0x00})
		addMid(tlsExtSignatureAlgorithms, buildU16ListExtBody([]uint16{
			gSig, tlsSigMLDSA44, tlsSigMLDSA65, tlsSigMLDSA87,
			0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806, 0x0601,
		}))
		addMid(tlsExtSCT, nil)
		addMid(tlsExtCompressCertificate, buildCompressCertExtBody([]uint16{tlsCertCompBrotli}))
		// Per Xray-core #7539, Chrome omits ALPS when outer ALPN is solely "http/1.1".
		if !(len(alpn) == 1 && alpn[0] == "http/1.1") {
			addMid(tlsExtALPSNew, []byte{0x00, 0x03, 0x02, 'h', '2'})
		}
		addMid(tlsExtTrustAnchors, buildTrustAnchorsExtBody())
		addMid(tlsExtEncryptedClientHello, buildGREASEECHExtBody(
			[]uint16{hpkeAEADAES128GCM},
			greaseECHPayloadLens[:],
		))
		addMid(tlsExtPSKKeyExchangeModes, []byte{0x01, 0x01})
		addMid(tlsExtSupportedVersions, []byte{0x06, byte(gVer >> 8), byte(gVer), 0x03, 0x04, 0x03, 0x03})

		hybridShare := buildX25519MLKEM768Share(mlkemEK, hybridX25519)
		ksEntries := make([]byte, 0, 5+4+len(hybridShare)+4+PubKeyLen)
		ksEntries = appendU16(ksEntries, gGroup)
		ksEntries = appendU16(ksEntries, 1)
		ksEntries = append(ksEntries, 0x00)
		ksEntries = appendU16(ksEntries, tlsGroupX25519MLKEM768)
		ksEntries = appendU16(ksEntries, uint16(len(hybridShare)))
		ksEntries = append(ksEntries, hybridShare...)
		ksEntries = appendU16(ksEntries, tlsGroupX25519)
		ksEntries = appendU16(ksEntries, PubKeyLen)
		ksEntries = append(ksEntries, clientPub[:]...)
		ksBody := make([]byte, 0, 2+len(ksEntries))
		ksBody = appendU16(ksBody, uint16(len(ksEntries)))
		ksBody = append(ksBody, ksEntries...)
		addMid(tlsExtKeyShare, ksBody)

		// Chrome 106+ randomly permutes ClientHello extensions per handshake (GREASE stays pinned).
		if len(midExts) > 1 {
			var rnd [32]byte
			_, _ = rand.Read(rnd[:])
			for i := len(midExts) - 1; i > 0; i-- {
				j := int(rnd[i%len(rnd)]) % (i + 1)
				midExts[i], midExts[j] = midExts[j], midExts[i]
			}
		}
	}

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
	if len(raw) < 5+4+2+32+1 {
		return nil, ErrInvalidTLSRecord
	}
	if raw[0] != TLSRecordHandshake {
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

	hs := raw[5 : 5+recLen]
	if hs[0] != TLSHandshakeClientHello {
		return nil, ErrInvalidTLSRecord
	}
	hsLen := int(hs[1])<<16 | int(hs[2])<<8 | int(hs[3])
	if 4+hsLen > len(hs) {
		return nil, ErrInvalidTLSRecord
	}
	body := hs[4 : 4+hsLen]
	if len(body) < 2+32+1 {
		return nil, ErrInvalidTLSRecord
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
	exts := body[off : off+extTotalLen]

	foundKeyShare := false
	for len(exts) >= 4 {
		extType := binary.BigEndian.Uint16(exts[0:2])
		extLen := int(binary.BigEndian.Uint16(exts[2:4]))
		exts = exts[4:]
		if extLen > len(exts) {
			return nil, ErrInvalidTLSRecord
		}
		extBody := exts[:extLen]
		exts = exts[extLen:]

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
				continue
			}
			ksLen := int(binary.BigEndian.Uint16(extBody[0:2]))
			if 2+ksLen > len(extBody) {
				return nil, ErrInvalidTLSRecord
			}
			ks := extBody[2 : 2+ksLen]
			for len(ks) >= 4 {
				grp := binary.BigEndian.Uint16(ks[0:2])
				klen := int(binary.BigEndian.Uint16(ks[2:4]))
				ks = ks[4:]
				if klen > len(ks) {
					return nil, ErrInvalidTLSRecord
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
	}
	if !foundKeyShare {
		return nil, ErrInvalidTLSRecord
	}
	return out, nil
}

func buildServerHelloFlight(serverRandom [32]byte, echoedSessionID [32]byte, serverPub [32]byte, serverTag [32]byte, cipherName string, profile *TLSFlightProfile) []byte {
	selectedCipher := tlsCipherAES256GCM
	switch cipherName {
	case "aes-128-gcm":
		selectedCipher = tlsCipherAES128GCM
	case "chacha20-poly1305":
		selectedCipher = tlsCipherChaCha20Poly1305
	}
	hasCCS := true
	var recSizes []int
	if profile != nil && isValidTLS13Cipher(profile.CipherSuite) && len(profile.RecordSizes) > 0 && profile.RecordSizes[0] >= AuthTagLen {
		selectedCipher = profile.CipherSuite
		hasCCS = profile.HasCCS
		recSizes = profile.RecordSizes
	}

	var exts []byte
	exts = appendTLSExt(exts, tlsExtSupportedVersions, []byte{0x03, 0x04})
	ksBody := make([]byte, 0, 4+PubKeyLen)
	ksBody = appendU16(ksBody, tlsGroupX25519)
	ksBody = appendU16(ksBody, PubKeyLen)
	ksBody = append(ksBody, serverPub[:]...)
	exts = appendTLSExt(exts, tlsExtKeyShare, ksBody)

	shBody := make([]byte, 0, 2+32+1+32+2+1+2+len(exts))
	shBody = appendU16(shBody, TLSVersion12)
	shBody = append(shBody, serverRandom[:]...)
	shBody = append(shBody, 32)
	shBody = append(shBody, echoedSessionID[:]...)
	shBody = appendU16(shBody, selectedCipher)
	shBody = append(shBody, 0x00) // compression: null
	shBody = appendU16(shBody, uint16(len(exts)))
	shBody = append(shBody, exts...)

	if len(recSizes) == 0 {
		// Default realistic TLS 1.3 multi-record ServerHello + EncryptedExtensions + Certificate +
		// CertificateVerify + Finished flight (~2.9–4.1 KB across 3 standard TCP segments).
		// Record 3 fits together with ServerHello + CCS inside Segment 1 (<=1360B) and carries
		// serverTag so the client still completes 1-RTT authentication immediately on Segment 1
		// with zero extra latency, even if trailing dummy cert records are delayed or dropped.
		var rnd [4]byte
		_, _ = rand.Read(rnd[:])
		rec3Len := 900 + int(rnd[0]) // 900..1155B (Seg 1 total ~1040..1295B)
		rec4Len := 1260 + int(rnd[1]%100)
		rec5Len := 420 + int(binary.BigEndian.Uint16(rnd[2:4])%700) // 420..1119B
		recSizes = []int{rec3Len, rec4Len, rec5Len}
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

	// Record 1: ServerHello
	out = append(out, TLSRecordHandshake, 0x03, 0x03)
	out = appendU16(out, uint16(hsLen))
	out = append(out, TLSHandshakeServerHello, byte(len(shBody)>>16), byte(len(shBody)>>8), byte(len(shBody)))
	out = append(out, shBody...)

	// Record 2: ChangeCipherSpec (RFC 8446 middlebox compatibility)
	if hasCCS {
		out = append(out, TLSRecordChangeCipherSpec, 0x03, 0x03, 0x00, 0x01, 0x01)
	}

	// Encrypted handshake records (first carries serverTag in [:32] for 1-RTT auth).
	for i, sz := range recSizes {
		out = append(out, TLSRecordAppData, 0x03, 0x03)
		out = appendU16(out, uint16(sz))
		start := len(out)
		out = append(out, make([]byte, sz)...)
		if i == 0 {
			copy(out[start:start+AuthTagLen], serverTag[:])
			if sz > AuthTagLen {
				_, _ = rand.Read(out[start+AuthTagLen:])
			}
		} else {
			_, _ = rand.Read(out[start:])
		}
	}
	return out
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

// BuildTLSClientFinishedFlight builds an RFC 8446 TLS 1.3 client ChangeCipherSpec (6B) +
// encrypted Finished ApplicationData record (53B for SHA-256 suites).
func BuildTLSClientFinishedFlight() []byte {
	return BuildTLSClientFinishedFlightForCipher(tlsCipherAES128GCM)
}

// SplitTLSRecordsForTCP packs complete TLS records from flight into TCP-sized segments (<=maxSeg)
// so Segment 1 contains complete ServerHello+CCS+AppData(serverTag) for instant 1-RTT auth.
func SplitTLSRecordsForTCP(flight []byte, maxSeg int) [][]byte {
	if maxSeg <= 0 || len(flight) <= maxSeg {
		return [][]byte{flight}
	}
	var segs [][]byte
	cur := flight
	for len(cur) > 0 {
		if len(cur) <= maxSeg {
			segs = append(segs, cur)
			break
		}
		// Accumulate whole TLS records that fit in maxSeg.
		take := 0
		for take+5 <= len(cur) {
			recLen := int(binary.BigEndian.Uint16(cur[take+3 : take+5]))
			next := take + 5 + recLen
			if next > len(cur) {
				break
			}
			if next > maxSeg {
				break
			}
			take = next
		}
		if take == 0 {
			take = maxSeg
		}
		segs = append(segs, cur[:take])
		cur = cur[take:]
	}
	return segs
}

func buildServerHelloFlightV2(serverRandom [32]byte, echoedSessionID [32]byte, kemCT []byte, serverPub [32]byte, cipherName string, profile *TLSFlightProfile) []byte {
	selectedCipher := tlsCipherAES256GCM
	switch cipherName {
	case "aes-128-gcm":
		selectedCipher = tlsCipherAES128GCM
	case "chacha20-poly1305":
		selectedCipher = tlsCipherChaCha20Poly1305
	}
	hasCCS := true
	var recSizes []int
	if profile != nil && isValidTLS13Cipher(profile.CipherSuite) && len(profile.RawRecordSizes) > 0 {
		selectedCipher = profile.CipherSuite
		hasCCS = profile.HasCCS
		recSizes = profile.RawRecordSizes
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
		var rnd [3]byte
		_, _ = rand.Read(rnd[:])
		eeLen := 27 + int(rnd[0]%19)
		certLen := 2200 + int(binary.BigEndian.Uint16(rnd[1:3])%1301)
		recSizes = []int{eeLen, certLen}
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
	hasApp         bool
	hasServerTag   bool
	serverTag      [AuthTagLen]byte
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
			if len(payload) < 4+2+32+1 || payload[0] != TLSHandshakeServerHello {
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
			exts := body[off : off+extLenTotal]
			foundKeyShare := false
			for len(exts) >= 4 {
				et := binary.BigEndian.Uint16(exts[0:2])
				el := int(binary.BigEndian.Uint16(exts[2:4]))
				exts = exts[4:]
				if el > len(exts) {
					return nil, ErrInvalidTLSRecord
				}
				eb := exts[:el]
				exts = exts[el:]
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
			}
			if !foundKeyShare {
				return nil, ErrInvalidTLSRecord
			}
			gotSH = true

		case TLSRecordChangeCipherSpec:
			// Expected middlebox-compat record; ignore content.

		case TLSRecordAppData:
			out.hasApp = true
			if !out.hasServerTag && len(payload) >= AuthTagLen {
				copy(out.serverTag[:], payload[:AuthTagLen])
				out.hasServerTag = true
			}
		}
	}

	if !gotSH {
		return nil, ErrInvalidTLSRecord
	}
	return out, nil
}

// NewTLSClientHandshake builds a realistic TLS 1.3 ClientHello carrying ephemeral
// X25519MLKEM768 + X25519 in key_share, ClientNonce in Random, and HMAC-SHA256
// ClientTag in 32-byte SessionID.
func NewTLSClientHandshake(psk []byte, isnC, isnS uint32, opts TLSOptions) (*TLSClientHandshake, []byte, error) {
	priv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, fmt.Errorf("x25519 keygen: %w", err)
	}
	mlkemDK, err := mlkem.GenerateKey768()
	if err != nil {
		return nil, nil, fmt.Errorf("mlkem768 keygen: %w", err)
	}
	fp := strings.ToLower(strings.TrimSpace(opts.Fingerprint))
	if fp == "" {
		fp = "chrome"
	}
	hybridPriv := priv
	if fp != "firefox" {
		hybridPriv, err = ecdh.X25519().GenerateKey(rand.Reader)
		if err != nil {
			return nil, nil, fmt.Errorf("hybrid x25519 keygen: %w", err)
		}
	}

	sni := opts.SNI
	if sni == "" {
		sni = "www.microsoft.com"
	}

	h := &TLSClientHandshake{
		psk:        append([]byte(nil), psk...),
		isnC:       isnC,
		isnS:       isnS,
		sni:        sni,
		priv:       priv,
		mlkemDK:    mlkemDK,
		hybridPriv: hybridPriv,
	}
	copy(h.clientPub[:], priv.PublicKey().Bytes())
	copy(h.hybridClientPub[:], hybridPriv.PublicKey().Bytes())

	var clientRandom [32]byte
	if _, err := io.ReadFull(rand.Reader, clientRandom[:]); err != nil {
		return nil, nil, fmt.Errorf("random rand: %w", err)
	}
	copy(h.clientNonce[:], clientRandom[:NonceLen])
	var tail [16]byte
	writeCipherNegMaskWithVer(tlsClientNegMACHash(h.psk, isnC, isnS, h.clientPub[:], h.clientNonce[:], sni), protoVersionV2, opts.Cipher, &tail)
	copy(clientRandom[NonceLen:32], tail[:])
	h.clientTag = computeTLSClientTag(h.psk, isnC, isnS, h.clientPub[:], h.clientNonce[:], sni)

	record := buildClientHelloRecord(clientRandom, h.clientTag, h.clientPub, opts, mlkemDK.EncapsulationKey().Bytes(), &h.hybridClientPub)
	return h, record, nil
}

// Complete verifies the ServerHello+CCS+AppData response (v2 PQ/classic first,
// falling back seamlessly to v1.x servers) and returns a TLS-record-framed SessionCipher.
func (h *TLSClientHandshake) Complete(serverFlight []byte, cipherName string) (*SessionCipher, error) {
	parsed, err := parseServerHelloFlight(serverFlight)
	if err != nil {
		return nil, err
	}
	if !hmac.Equal(parsed.sessionID[:], h.clientTag[:]) {
		return nil, ErrAuthFailed
	}

	// Try v2 authenticated ServerHello first (bound via ServerHello.Random[16:32]).
	var kemCTHash [32]byte
	cliPubUsed := h.clientPub[:]
	if parsed.hasKEMCT {
		kemCTHash = sha256.Sum256(parsed.kemCT[:])
		cliPubUsed = h.hybridClientPub[:]
	}
	v2Hash := tlsServerV2AuthMACHash(h.psk, h.isnC, h.isnS, cliPubUsed, h.clientNonce[:], parsed.serverPub[:], parsed.serverNonce[:], h.sni, kemCTHash)
	if ver, negCipher, ok := readCipherNegMaskWithVer(v2Hash, parsed.serverRandTail, false); ok && ver == protoVersionV2 {
		var kemShared []byte
		ecdhPriv := h.priv
		if parsed.hasKEMCT {
			if h.mlkemDK == nil || h.hybridPriv == nil {
				return nil, ErrInvalidTLSRecord
			}
			kemShared, err = h.mlkemDK.Decapsulate(parsed.kemCT[:])
			if err != nil {
				return nil, fmt.Errorf("mlkem768 decapsulate: %w", err)
			}
			ecdhPriv = h.hybridPriv
		}
		serverPub, err := ecdh.X25519().NewPublicKey(parsed.serverPub[:])
		if err != nil {
			return nil, fmt.Errorf("parse server x25519 pub: %w", err)
		}
		shared, err := ecdhPriv.ECDH(serverPub)
		if err != nil {
			return nil, fmt.Errorf("x25519 ecdh: %w", err)
		}
		keyC2S, ivC2S, hpC2S, keyS2C, ivS2C, hpS2C, err := deriveTLSKeyMaterialV2(shared, kemShared, h.psk, h.clientNonce[:], parsed.serverNonce[:])
		if err != nil {
			return nil, err
		}
		h.wireCipherSuite = parsed.cipherSuite
		h.protoVer = protoVersionV2
		h.usedPQ = parsed.hasKEMCT
		return NewTLSSessionCipherV2(negCipher, keyC2S, ivC2S, hpC2S, keyS2C, ivS2C, hpS2C)
	}

	// Fallback to v1.x server authentication (classic X25519 + serverTag inside AppData).
	if !parsed.hasServerTag || parsed.hasKEMCT {
		return nil, ErrInvalidTLSRecord
	}
	selectedCipher := ResolveAutoClientFallback(cipherName)
	negHash := tlsServerNegMACHash(h.psk, h.isnC, h.isnS, h.clientPub[:], h.clientNonce[:], parsed.serverPub[:], parsed.serverNonce[:], h.sni)
	if negCipher, hasNeg := readCipherNegMask(negHash, parsed.serverRandTail, false); hasNeg {
		wantTag := computeTLSServerTagWithCipher(h.psk, h.isnC, h.isnS, h.clientPub[:], h.clientNonce[:], parsed.serverPub[:], parsed.serverNonce[:], h.sni, negCipher)
		if !hmac.Equal(parsed.serverTag[:], wantTag[:]) {
			return nil, ErrAuthFailed
		}
		selectedCipher = negCipher
	} else {
		wantTag := computeTLSServerTag(h.psk, h.isnC, h.isnS, h.clientPub[:], h.clientNonce[:], parsed.serverPub[:], parsed.serverNonce[:], h.sni)
		if !hmac.Equal(parsed.serverTag[:], wantTag[:]) {
			return nil, ErrAuthFailed
		}
	}

	serverPub, err := ecdh.X25519().NewPublicKey(parsed.serverPub[:])
	if err != nil {
		return nil, fmt.Errorf("parse server x25519 pub: %w", err)
	}
	shared, err := h.priv.ECDH(serverPub)
	if err != nil {
		return nil, fmt.Errorf("x25519 ecdh: %w", err)
	}

	keyC2S, ivC2S, hpC2S, keyS2C, ivS2C, hpS2C, err := deriveTLSKeyMaterial(shared, h.psk, h.clientNonce[:], parsed.serverNonce[:])
	if err != nil {
		return nil, err
	}
	h.wireCipherSuite = parsed.cipherSuite
	h.protoVer = protoVersionV1
	h.usedPQ = false
	return NewTLSSessionCipher(selectedCipher, keyC2S, ivC2S, hpC2S, keyS2C, ivS2C, hpS2C)
}

func sniAllowed(sni string, allowlist []string) bool {
	if len(allowlist) == 0 {
		return true
	}
	for _, allowed := range allowlist {
		if strings.EqualFold(strings.TrimSpace(allowed), sni) {
			return true
		}
	}
	return false
}

// ServerHandleTLSClientHello authenticates a camouflaged TLS 1.3 ClientHello, checks
// optional SNI allowlist (like Xray REALITY serverNames), and returns a TLS 1.3
// ServerHello+CCS+AppData flight together with the server-side TLS-framed SessionCipher.
// v2 clients negotiate PQ X25519MLKEM768 (when supported by the sampled site profile)
// and exact raw record lengths; v1.x clients remain fully supported.
func ServerHandleTLSClientHello(psk []byte, isnC, isnS uint32, clientHello []byte, cipherName string, opts TLSOptions) ([]byte, *SessionCipher, error) {
	parsed, err := parseClientHelloRecord(clientHello)
	if err != nil {
		return nil, nil, err
	}
	if !sniAllowed(parsed.sni, opts.ServerNames) {
		return nil, nil, ErrSNINotAllowed
	}

	wantTag := computeTLSClientTag(psk, isnC, isnS, parsed.clientPub[:], parsed.clientNonce[:], parsed.sni)
	if !hmac.Equal(parsed.sessionID[:], wantTag[:]) {
		return nil, nil, ErrAuthFailed
	}

	var prof *TLSFlightProfile
	if opts.Flights != nil {
		if p, ok := opts.Flights.Pick(); ok {
			prof = &p
		}
	}

	clientProtoVer, clientPref, clientSupportsNeg := readCipherNegMaskWithVer(
		tlsClientNegMACHash(psk, isnC, isnS, parsed.clientPub[:], parsed.clientNonce[:], parsed.sni),
		parsed.clientRandTail,
		true,
	)
	chosenCipher := NegotiateTLSCipher(cipherName, clientPref, clientSupportsNeg)

	priv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, fmt.Errorf("x25519 keygen: %w", err)
	}
	var serverRandom [32]byte
	if _, err := io.ReadFull(rand.Reader, serverRandom[:]); err != nil {
		return nil, nil, fmt.Errorf("server random: %w", err)
	}
	var serverNonce [NonceLen]byte
	copy(serverNonce[:], serverRandom[:NonceLen])
	var serverPub [PubKeyLen]byte
	copy(serverPub[:], priv.PublicKey().Bytes())

	if clientSupportsNeg && clientProtoVer == protoVersionV2 {
		usePQ := parsed.hasMLKEM && (prof == nil || prof.KeyShareGroup == tlsGroupX25519MLKEM768)
		var kemCT, kemShared []byte
		var kemCTHash [32]byte
		cliPubBytes := parsed.clientPub[:]
		if usePQ {
			if ek, err := mlkem.NewEncapsulationKey768(parsed.clientMLKEMKey[:]); err == nil {
				kemShared, kemCT = ek.Encapsulate()
				kemCTHash = sha256.Sum256(kemCT)
				cliPubBytes = parsed.hybridX25519Pub[:]
			}
		}
		clientPub, err := ecdh.X25519().NewPublicKey(cliPubBytes)
		if err != nil {
			return nil, nil, fmt.Errorf("parse client x25519 pub: %w", err)
		}
		shared, err := priv.ECDH(clientPub)
		if err != nil {
			return nil, nil, fmt.Errorf("x25519 ecdh: %w", err)
		}
		keyC2S, ivC2S, hpC2S, keyS2C, ivS2C, hpS2C, err := deriveTLSKeyMaterialV2(shared, kemShared, psk, parsed.clientNonce[:], serverNonce[:])
		if err != nil {
			return nil, nil, err
		}
		sessCipher, err := NewTLSSessionCipherV2(chosenCipher, keyS2C, ivS2C, hpS2C, keyC2S, ivC2S, hpC2S)
		if err != nil {
			return nil, nil, err
		}
		var tail [16]byte
		writeCipherNegMaskWithVer(
			tlsServerV2AuthMACHash(psk, isnC, isnS, cliPubBytes, parsed.clientNonce[:], serverPub[:], serverNonce[:], parsed.sni, kemCTHash),
			protoVersionV2,
			chosenCipher,
			&tail,
		)
		copy(serverRandom[NonceLen:32], tail[:])
		flight := buildServerHelloFlightV2(serverRandom, parsed.sessionID, kemCT, serverPub, chosenCipher, prof)
		return flight, sessCipher, nil
	}

	// v1.x compatibility path
	clientPub, err := ecdh.X25519().NewPublicKey(parsed.clientPub[:])
	if err != nil {
		return nil, nil, fmt.Errorf("parse client x25519 pub: %w", err)
	}
	shared, err := priv.ECDH(clientPub)
	if err != nil {
		return nil, nil, fmt.Errorf("x25519 ecdh: %w", err)
	}
	keyC2S, ivC2S, hpC2S, keyS2C, ivS2C, hpS2C, err := deriveTLSKeyMaterial(shared, psk, parsed.clientNonce[:], serverNonce[:])
	if err != nil {
		return nil, nil, err
	}
	sessCipher, err := NewTLSSessionCipher(chosenCipher, keyS2C, ivS2C, hpS2C, keyC2S, ivC2S, hpC2S)
	if err != nil {
		return nil, nil, err
	}

	var serverTag [AuthTagLen]byte
	if clientSupportsNeg {
		var tail [16]byte
		writeCipherNegMask(
			tlsServerNegMACHash(psk, isnC, isnS, parsed.clientPub[:], parsed.clientNonce[:], serverPub[:], serverNonce[:], parsed.sni),
			chosenCipher,
			&tail,
		)
		copy(serverRandom[NonceLen:32], tail[:])
		serverTag = computeTLSServerTagWithCipher(psk, isnC, isnS, parsed.clientPub[:], parsed.clientNonce[:], serverPub[:], serverNonce[:], parsed.sni, chosenCipher)
	} else {
		serverTag = computeTLSServerTag(psk, isnC, isnS, parsed.clientPub[:], parsed.clientNonce[:], serverPub[:], serverNonce[:], parsed.sni)
	}
	flight := buildServerHelloFlight(serverRandom, parsed.sessionID, serverPub, serverTag, chosenCipher, prof)
	return flight, sessCipher, nil
}
