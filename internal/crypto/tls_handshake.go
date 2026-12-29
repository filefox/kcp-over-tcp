package crypto

import (
	"crypto/ecdh"
	"crypto/hmac"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"io"
	"strings"

	"golang.org/x/crypto/hkdf"
)

const (
	tlsClientAuthDomain      = "kcp-tcp-v1-tls-cauth"
	protoVersionV2      byte = 0x02

	tlsV2KeyDeriveInfo = "kcp-tcp-v2-tls-keys"
	tlsV2ServerAuthDom = "kcp-tcp-v2-sauth"
	tlsV2CloseDomain   = "kcp-tcp-v2-close"

	cipherCodeAuto           byte = 0x00
	cipherCodeAES128GCM      byte = 0x01
	cipherCodeAES256GCM      byte = 0x02
	cipherCodeChaCha20       byte = 0x03
	tlsCipherNegClientDomain      = "kcp-tcp-v1-tls-cneg-c"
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
	usedPQ          bool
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

func encodeISNPair(isnC, isnS uint32) [8]byte {
	var isns [8]byte
	binary.BigEndian.PutUint32(isns[0:4], isnC)
	binary.BigEndian.PutUint32(isns[4:8], isnS)
	return isns
}

func computeTLSClientTag(psk []byte, isnC, isnS uint32, clientPub, clientNonce []byte, sni string) [AuthTagLen]byte {
	mac := hmac.New(sha256.New, psk)
	mac.Write([]byte(tlsClientAuthDomain))
	isns := encodeISNPair(isnC, isnS)
	mac.Write(isns[:])
	mac.Write(clientPub)
	mac.Write(clientNonce)
	mac.Write([]byte(strings.ToLower(sni)))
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

// NegotiateTLSCipher selects the session AEAD cipher from server config and client preference:
//  1. Explicit server cipher always wins (ensures server-pinned configs work even with mismatched client defaults).
//  2. Otherwise (server is auto), client's explicit cipher wins.
//  3. Both auto -> aes-128-gcm (fastest hardware-accelerated AEAD across AES-NI/ARMv8).
func NegotiateTLSCipher(serverCfg, clientPref string) string {
	srv := NormalizeCipher(serverCfg)
	cli := NormalizeCipher(clientPref)
	if srv != CipherAuto {
		return srv
	}
	if cli != CipherAuto {
		return cli
	}
	return CipherAES128GCM
}

func writeCipherNegMask(macHash func(extra []byte) [32]byte, cipherName string, dst *[16]byte) {
	code, ok := cipherToCode(cipherName)
	if !ok {
		code = cipherCodeAuto
	}
	mask := macHash(nil)
	dst[0] = protoVersionV2 ^ mask[0]
	dst[1] = code ^ mask[1]
	tag := macHash(dst[0:2])
	copy(dst[2:16], tag[:14])
}

func readCipherNegMask(macHash func(extra []byte) [32]byte, tail [16]byte, allowAuto bool) (string, bool) {
	tag := macHash(tail[0:2])
	if !hmac.Equal(tail[2:16], tag[:14]) {
		return "", false
	}
	mask := macHash(nil)
	if (tail[0] ^ mask[0]) != protoVersionV2 {
		return "", false
	}
	return codeToCipher(tail[1]^mask[1], allowAuto)
}

func tlsClientNegMACHash(psk []byte, isnC, isnS uint32, clientPub, clientNonce []byte, sni string) func([]byte) [32]byte {
	lowerSNI := []byte(strings.ToLower(sni))
	isns := encodeISNPair(isnC, isnS)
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

func tlsServerV2AuthMACHash(psk []byte, isnC, isnS uint32, clientPubUsed, clientNonce, serverPub, serverNonce []byte, sni string, kemCTHash [32]byte) func([]byte) [32]byte {
	lowerSNI := []byte(strings.ToLower(sni))
	isns := encodeISNPair(isnC, isnS)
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
	writeCipherNegMask(tlsClientNegMACHash(h.psk, isnC, isnS, h.clientPub[:], h.clientNonce[:], sni), opts.Cipher, &tail)
	copy(clientRandom[NonceLen:32], tail[:])
	h.clientTag = computeTLSClientTag(h.psk, isnC, isnS, h.clientPub[:], h.clientNonce[:], sni)

	record := buildClientHelloRecord(clientRandom, h.clientTag, h.clientPub, opts, mlkemDK.EncapsulationKey().Bytes(), &h.hybridClientPub)
	return h, record, nil
}

// Complete verifies the v2 ServerHello response (bound via ServerHello.Random[16:32],
// PQ X25519MLKEM768 or classic X25519) and returns a TLS-record-framed SessionCipher.
func (h *TLSClientHandshake) Complete(serverFlight []byte) (*SessionCipher, error) {
	parsed, err := parseServerHelloFlight(serverFlight)
	if err != nil {
		return nil, err
	}
	if !hmac.Equal(parsed.sessionID[:], h.clientTag[:]) {
		return nil, ErrAuthFailed
	}

	var kemCTHash [32]byte
	cliPubUsed := h.clientPub[:]
	if parsed.hasKEMCT {
		kemCTHash = sha256.Sum256(parsed.kemCT[:])
		cliPubUsed = h.hybridClientPub[:]
	}
	v2Hash := tlsServerV2AuthMACHash(h.psk, h.isnC, h.isnS, cliPubUsed, h.clientNonce[:], parsed.serverPub[:], parsed.serverNonce[:], h.sni, kemCTHash)
	negCipher, ok := readCipherNegMask(v2Hash, parsed.serverRandTail, false)
	if !ok {
		return nil, ErrAuthFailed
	}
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
	h.usedPQ = parsed.hasKEMCT
	return NewTLSSessionCipher(negCipher, keyC2S, ivC2S, hpC2S, keyS2C, ivS2C, hpS2C)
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

// ServerHandleTLSClientHello authenticates a v2 camouflaged TLS 1.3 ClientHello, checks
// optional SNI allowlist (like Xray REALITY serverNames), and returns a TLS 1.3
// ServerHello+CCS+AppData flight (using PQ X25519MLKEM768 when supported by the sampled
// site profile) together with the server-side TLS-framed SessionCipher.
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

	clientPref, ok := readCipherNegMask(
		tlsClientNegMACHash(psk, isnC, isnS, parsed.clientPub[:], parsed.clientNonce[:], parsed.sni),
		parsed.clientRandTail,
		true,
	)
	if !ok {
		return nil, nil, ErrAuthFailed
	}
	chosenCipher := NegotiateTLSCipher(cipherName, clientPref)

	var prof *TLSFlightProfile
	if opts.Flights != nil {
		if p, ok := opts.Flights.Pick(); ok {
			prof = &p
		}
	}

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
	sessCipher, err := NewTLSSessionCipher(chosenCipher, keyS2C, ivS2C, hpS2C, keyC2S, ivC2S, hpC2S)
	if err != nil {
		return nil, nil, err
	}
	var tail [16]byte
	writeCipherNegMask(
		tlsServerV2AuthMACHash(psk, isnC, isnS, cliPubBytes, parsed.clientNonce[:], serverPub[:], serverNonce[:], parsed.sni, kemCTHash),
		chosenCipher,
		&tail,
	)
	copy(serverRandom[NonceLen:32], tail[:])
	flight := buildServerHelloFlight(serverRandom, parsed.sessionID, kemCT, serverPub, chosenCipher, prof)
	return flight, sessCipher, nil
}
