package crypto

import (
	"crypto/ecdh"
	"crypto/mlkem"
	"crypto/rand"
)

// RFC 8701 GREASE values used by Chrome/Safari ClientHello fingerprints.
var greaseValues = [...]uint16{
	0x0a0a, 0x1a1a, 0x2a2a, 0x3a3a, 0x4a4a, 0x5a5a, 0x6a6a, 0x7a7a,
	0x8a8a, 0x9a9a, 0xaaaa, 0xbaba, 0xcaca, 0xdada, 0xeaea, 0xfafa,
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

type tlsExtItem struct {
	typ  uint16
	body []byte
}

type keyShareEntry struct {
	group uint16
	key   []byte
}

func buildKeyShareExtBody(entries ...keyShareEntry) []byte {
	total := 0
	for _, e := range entries {
		total += 4 + len(e.key)
	}
	body := make([]byte, 0, 2+total)
	body = appendU16(body, uint16(total))
	for _, e := range entries {
		body = appendU16(body, e.group)
		body = appendU16(body, uint16(len(e.key)))
		body = append(body, e.key...)
	}
	return body
}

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
	// Partial Fisher-Yates over the 16 RFC 8701 GREASE codepoints so all 6 slots
	// receive distinct values per handshake.
	pool := greaseValues
	var b [6]byte
	_, _ = rand.Read(b[:])
	for i := 0; i < 6; i++ {
		j := i + int(b[i])%(len(pool)-i)
		pool[i], pool[j] = pool[j], pool[i]
	}
	return pool[0], pool[1], pool[2], pool[3], pool[4], pool[5]
}

func clientHelloCipherSuites(fp string, gCipher uint16) []uint16 {
	switch fp {
	case "firefox": // HelloFirefox_148 / Xray hellofirefox_148
		return []uint16{
			tlsCipherAES128GCM, tlsCipherChaCha20Poly1305, tlsCipherAES256GCM,
			0xc02b, 0xc02f, 0xcca9, 0xcca8, 0xc02c, 0xc030, 0xc00a, 0xc009,
			0xc013, 0xc014, 0x009c, 0x009d, 0x002f, 0x0035,
		}
	case "safari": // HelloSafari_26_3 / Xray hellosafari_26_3
		return []uint16{
			gCipher, tlsCipherAES256GCM, tlsCipherChaCha20Poly1305, tlsCipherAES128GCM,
			0xc02c, 0xc02b, 0xcca9, 0xc030, 0xc02f, 0xcca8, 0xc00a, 0xc009,
			0xc014, 0xc013, 0x009d, 0x009c, 0x0035, 0x002f, 0xc008, 0xc012, 0x000a,
		}
	default: // chrome (HelloChrome_155 / Xray hellochrome_155)
		return []uint16{
			gCipher, tlsCipherAES128GCM, tlsCipherAES256GCM, tlsCipherChaCha20Poly1305,
			0xc02b, 0xc02f, 0xc02c, 0xc030, 0xcca9, 0xcca8, 0xc013, 0xc014,
			0x009c, 0x009d, 0x002f, 0x0035,
		}
	}
}

func appendFirefoxMidExtensions(midExts []tlsExtItem, alpn []string, clientPub [32]byte, mlkemEK []byte) []tlsExtItem {
	// HelloFirefox_148 fixed extension order (no GREASE, no session_ticket,
	// no psk_key_exchange_modes, no padding, X25519MLKEM768 reuses clientPub).
	midExts = append(midExts,
		tlsExtItem{typ: tlsExtSupportedGroups, body: buildU16ListExtBody([]uint16{
			tlsGroupX25519MLKEM768, tlsGroupX25519, tlsGroupSecp256r1,
			tlsGroupSecp384r1, tlsGroupSecp521r1, tlsGroupFFDHE2048, tlsGroupFFDHE3072,
		})},
		tlsExtItem{typ: tlsExtECPointFormats, body: []byte{0x01, 0x00}},
	)
	if alpnBody := buildALPNExtBody(alpn); len(alpnBody) > 2 {
		midExts = append(midExts, tlsExtItem{typ: tlsExtALPN, body: alpnBody})
	}
	return append(midExts,
		tlsExtItem{typ: tlsExtStatusRequest, body: []byte{0x01, 0x00, 0x00, 0x00, 0x00}},
		tlsExtItem{typ: tlsExtDelegatedCredentials, body: buildU16ListExtBody([]uint16{0x0403, 0x0503, 0x0603, 0x0203})},
		tlsExtItem{typ: tlsExtSCT},
		tlsExtItem{typ: tlsExtKeyShare, body: buildKeyShareExtBody(
			keyShareEntry{group: tlsGroupX25519MLKEM768, key: buildX25519MLKEM768Share(mlkemEK, &clientPub)},
			keyShareEntry{group: tlsGroupX25519, key: clientPub[:]},
			keyShareEntry{group: tlsGroupSecp256r1, key: buildP256KeyShare()},
		)},
		tlsExtItem{typ: tlsExtSupportedVersions, body: []byte{0x04, 0x03, 0x04, 0x03, 0x03}},
		tlsExtItem{typ: tlsExtSignatureAlgorithms, body: buildU16ListExtBody([]uint16{
			0x0403, 0x0503, 0x0603, 0x0804, 0x0805, 0x0806,
			0x0401, 0x0501, 0x0601, 0x0203, 0x0201,
		})},
		tlsExtItem{typ: tlsExtRecordSizeLimit, body: []byte{0x40, 0x01}},
		tlsExtItem{typ: tlsExtCompressCertificate, body: buildCompressCertExtBody([]uint16{
			tlsCertCompZlib, tlsCertCompBrotli, tlsCertCompZstd,
		})},
		tlsExtItem{typ: tlsExtEncryptedClientHello, body: buildGREASEECHExtBody(
			[]uint16{hpkeAEADAES128GCM, hpkeAEADChaCha20Poly1305},
			[]int{239}, // uTLS CandidatePayloadLens: 223 + 16 AEAD tag
		)},
	)
}

func appendSafariMidExtensions(midExts []tlsExtItem, alpn []string, clientPub [32]byte, mlkemEK []byte, hybridX25519 *[PubKeyLen]byte, gGroup, gVer uint16) []tlsExtItem {
	// HelloSafari_26_3 fixed extension order (GREASE pinned first/last, no shuffling,
	// no session_ticket, no padding, no ECH, independent X25519 inside X25519MLKEM768).
	midExts = append(midExts,
		tlsExtItem{typ: tlsExtSupportedGroups, body: buildU16ListExtBody([]uint16{
			gGroup, tlsGroupX25519MLKEM768, tlsGroupX25519,
			tlsGroupSecp256r1, tlsGroupSecp384r1, tlsGroupSecp521r1,
		})},
		tlsExtItem{typ: tlsExtECPointFormats, body: []byte{0x01, 0x00}},
	)
	if alpnBody := buildALPNExtBody(alpn); len(alpnBody) > 2 {
		midExts = append(midExts, tlsExtItem{typ: tlsExtALPN, body: alpnBody})
	}
	// Duplicate 0x0805 (PSSWithSHA384) intentionally mirrors real Safari 26.3 / uTLS HelloSafari_26_3.
	return append(midExts,
		tlsExtItem{typ: tlsExtStatusRequest, body: []byte{0x01, 0x00, 0x00, 0x00, 0x00}},
		tlsExtItem{typ: tlsExtSignatureAlgorithms, body: buildU16ListExtBody([]uint16{
			0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0805,
			0x0501, 0x0806, 0x0601, 0x0201,
		})},
		tlsExtItem{typ: tlsExtSCT},
		tlsExtItem{typ: tlsExtKeyShare, body: buildKeyShareExtBody(
			keyShareEntry{group: gGroup, key: []byte{0x00}},
			keyShareEntry{group: tlsGroupX25519MLKEM768, key: buildX25519MLKEM768Share(mlkemEK, hybridX25519)},
			keyShareEntry{group: tlsGroupX25519, key: clientPub[:]},
		)},
		tlsExtItem{typ: tlsExtPSKKeyExchangeModes, body: []byte{0x01, 0x01}},
		tlsExtItem{typ: tlsExtSupportedVersions, body: []byte{0x06, byte(gVer >> 8), byte(gVer), 0x03, 0x04, 0x03, 0x03}},
		tlsExtItem{typ: tlsExtCompressCertificate, body: buildCompressCertExtBody([]uint16{tlsCertCompZlib})},
	)
}

func appendChromeMidExtensions(midExts []tlsExtItem, alpn []string, clientPub [32]byte, mlkemEK []byte, hybridX25519 *[PubKeyLen]byte, gGroup, gVer, gSig uint16) []tlsExtItem {
	// Chrome 155 (HelloChrome_155 / Xray hellochrome_155)
	midExts = append(midExts,
		tlsExtItem{typ: tlsExtSupportedGroups, body: buildU16ListExtBody([]uint16{
			gGroup, tlsGroupX25519MLKEM768, tlsGroupX25519, tlsGroupSecp256r1, tlsGroupSecp384r1,
		})},
		tlsExtItem{typ: tlsExtECPointFormats, body: []byte{0x01, 0x00}},
		tlsExtItem{typ: tlsExtSessionTicket},
	)
	if alpnBody := buildALPNExtBody(alpn); len(alpnBody) > 2 {
		midExts = append(midExts, tlsExtItem{typ: tlsExtALPN, body: alpnBody})
	}
	midExts = append(midExts,
		tlsExtItem{typ: tlsExtStatusRequest, body: []byte{0x01, 0x00, 0x00, 0x00, 0x00}},
		tlsExtItem{typ: tlsExtSignatureAlgorithms, body: buildU16ListExtBody([]uint16{
			gSig, tlsSigMLDSA44, tlsSigMLDSA65, tlsSigMLDSA87,
			0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806, 0x0601,
		})},
		tlsExtItem{typ: tlsExtSCT},
		tlsExtItem{typ: tlsExtCompressCertificate, body: buildCompressCertExtBody([]uint16{tlsCertCompBrotli})},
	)
	// Per Xray-core #7539, Chrome omits ALPS when outer ALPN is solely "http/1.1".
	if !(len(alpn) == 1 && alpn[0] == "http/1.1") {
		midExts = append(midExts, tlsExtItem{typ: tlsExtALPSNew, body: []byte{0x00, 0x03, 0x02, 'h', '2'}})
	}
	midExts = append(midExts,
		tlsExtItem{typ: tlsExtTrustAnchors, body: buildTrustAnchorsExtBody()},
		tlsExtItem{typ: tlsExtEncryptedClientHello, body: buildGREASEECHExtBody(
			[]uint16{hpkeAEADAES128GCM},
			greaseECHPayloadLens[:],
		)},
		tlsExtItem{typ: tlsExtPSKKeyExchangeModes, body: []byte{0x01, 0x01}},
		tlsExtItem{typ: tlsExtSupportedVersions, body: []byte{0x06, byte(gVer >> 8), byte(gVer), 0x03, 0x04, 0x03, 0x03}},
		tlsExtItem{typ: tlsExtKeyShare, body: buildKeyShareExtBody(
			keyShareEntry{group: gGroup, key: []byte{0x00}},
			keyShareEntry{group: tlsGroupX25519MLKEM768, key: buildX25519MLKEM768Share(mlkemEK, hybridX25519)},
			keyShareEntry{group: tlsGroupX25519, key: clientPub[:]},
		)},
	)
	shuffleTLSExtensions(midExts)
	return midExts
}

// shuffleTLSExtensions randomly permutes middle ClientHello extensions per handshake
// (matching Chrome 106+, where GREASE remains pinned at both ends).
func shuffleTLSExtensions(exts []tlsExtItem) {
	if len(exts) <= 1 {
		return
	}
	var rnd [32]byte
	_, _ = rand.Read(rnd[:])
	for i := len(exts) - 1; i > 0; i-- {
		j := int(rnd[i%len(rnd)]) % (i + 1)
		exts[i], exts[j] = exts[j], exts[i]
	}
}

func buildBrowserMidExtensions(
	fp, sni string,
	alpn []string,
	clientPub [32]byte,
	mlkemEK []byte,
	hybridX25519 *[PubKeyLen]byte,
	gGroup, gVer, gSig uint16,
) []tlsExtItem {
	midExts := []tlsExtItem{
		{typ: tlsExtServerName, body: buildSNIExtBody(sni)},
		{typ: tlsExtExtendedMasterSecret},
		{typ: tlsExtRenegotiationInfo, body: []byte{0x00}},
	}
	switch fp {
	case "firefox":
		return appendFirefoxMidExtensions(midExts, alpn, clientPub, mlkemEK)
	case "safari":
		return appendSafariMidExtensions(midExts, alpn, clientPub, mlkemEK, hybridX25519, gGroup, gVer)
	default:
		return appendChromeMidExtensions(midExts, alpn, clientPub, mlkemEK, hybridX25519, gGroup, gVer, gSig)
	}
}
