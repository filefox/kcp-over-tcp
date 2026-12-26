package crypto

import (
	"bytes"
	"crypto/ecdh"
	"crypto/mlkem"
	"crypto/sha256"
	"crypto/tls"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"slices"
	"sort"
	"strings"
	"testing"
	"time"
)

func TestTLSClientHelloParsedByStdlibCryptoTLS(t *testing.T) {
	psk := []byte("reality-style-psk")
	for _, fp := range []string{"chrome", "firefox", "safari"} {
		t.Run(fp, func(t *testing.T) {
			opts := TLSOptions{
				Enabled:     true,
				SNI:         "www.microsoft.com",
				ALPN:        []string{"h2", "http/1.1"},
				Fingerprint: fp,
			}
			_, chBytes, err := NewTLSClientHandshake(psk, 1001, 2002, opts)
			if err != nil {
				t.Fatalf("NewTLSClientHandshake(%s): %v", fp, err)
			}
			switch fp {
			case "chrome":
				// Chrome 155 ClientHello (~1923..2019B across 2 TCP segments due to X25519MLKEM768,
				// trust_anchors, and BoringGREASEECH 144/176/208/240B payload family).
				if len(chBytes) < 1900 || len(chBytes) > 2050 {
					t.Fatalf("unexpected Chrome 155 ClientHello record length: %d bytes", len(chBytes))
				}
			case "firefox":
				// Firefox 148 ClientHello (~1892B across 2 TCP segments due to X25519MLKEM768,
				// X25519, P-256 key shares, and GREASE ECH 239B payload).
				if len(chBytes) < 1850 || len(chBytes) > 1950 {
					t.Fatalf("unexpected Firefox 148 ClientHello record length: %d bytes", len(chBytes))
				}
			case "safari":
				// Safari 26.3 ClientHello (~1540B across 2 TCP segments due to X25519MLKEM768).
				if len(chBytes) < 1500 || len(chBytes) > 1600 {
					t.Fatalf("unexpected Safari 26.3 ClientHello record length: %d bytes", len(chBytes))
				}
			}

			// Feed our camouflaged ClientHello into Go's real crypto/tls.Server and
			// verify stdlib parses SNI, ALPN, and TLS 1.3 version with zero format errors!
			c1, c2 := net.Pipe()
			defer c1.Close()
			defer c2.Close()

			var gotInfo *tls.ClientHelloInfo
			errStop := errors.New("captured")
			srv := tls.Server(c2, &tls.Config{
				GetConfigForClient: func(chi *tls.ClientHelloInfo) (*tls.Config, error) {
					gotInfo = chi
					return nil, errStop
				},
			})

			go func() {
				_, _ = c1.Write(chBytes)
				buf := make([]byte, 256)
				_, _ = c1.Read(buf)
			}()
			_ = c2.SetDeadline(time.Now().Add(2 * time.Second))
			err = srv.Handshake()
			if !errors.Is(err, errStop) {
				t.Fatalf("stdlib crypto/tls failed to parse ClientHello (%s): %v", fp, err)
			}
			if gotInfo == nil {
				t.Fatalf("GetConfigForClient was not invoked")
			}
			if gotInfo.ServerName != "www.microsoft.com" {
				t.Errorf("parsed SNI = %q, want www.microsoft.com", gotInfo.ServerName)
			}
			hasTLS13 := false
			for _, v := range gotInfo.SupportedVersions {
				if v == tls.VersionTLS13 {
					hasTLS13 = true
				}
			}
			if !hasTLS13 {
				t.Errorf("stdlib did not see TLS 1.3 in SupportedVersions: %x", gotInfo.SupportedVersions)
			}
			if len(gotInfo.SupportedProtos) < 2 || gotInfo.SupportedProtos[0] != "h2" {
				t.Errorf("unexpected ALPN: %v", gotInfo.SupportedProtos)
			}
		})
	}
}

func TestTLSHandshakeSNIAllowlistAndDataCamouflage(t *testing.T) {
	psk := []byte("tls-camouflage-psk")
	cliOpts := TLSOptions{
		Enabled:     true,
		SNI:         "www.apple.com",
		ALPN:        []string{"h2", "http/1.1"},
		Fingerprint: "chrome",
	}
	srvOpts := TLSOptions{
		Enabled:     true,
		ServerNames: []string{"www.apple.com", "www.microsoft.com"},
	}

	isnC, isnS := uint32(0x12345678), uint32(0x9ABCDEF0)
	ch, clientHello, err := NewTLSClientHandshake(psk, isnC, isnS, cliOpts)
	if err != nil {
		t.Fatalf("NewTLSClientHandshake: %v", err)
	}

	// Reject disallowed SNI
	if _, _, err := ServerHandleTLSClientHello(psk, isnC, isnS, clientHello, "aes-256-gcm", TLSOptions{
		Enabled:     true,
		ServerNames: []string{"only.allowed.example"},
	}); !errors.Is(err, ErrSNINotAllowed) {
		t.Fatalf("expected ErrSNINotAllowed, got %v", err)
	}

	// Reject replay under different isnS
	if _, _, err := ServerHandleTLSClientHello(psk, isnC, isnS+1, clientHello, "aes-256-gcm", srvOpts); !errors.Is(err, ErrAuthFailed) {
		t.Fatalf("expected ErrAuthFailed on different isnS, got %v", err)
	}

	// Complete handshake: multi-record TLS 1.3 flight (~2.6-4.2 KB across 3 TCP segments),
	// where Segment 1 alone completes 1-RTT authentication with zero extra latency.
	serverFlight, srvCipher, err := ServerHandleTLSClientHello(psk, isnC, isnS, clientHello, "aes-256-gcm", srvOpts)
	if err != nil {
		t.Fatalf("ServerHandleTLSClientHello: %v", err)
	}
	if len(serverFlight) < 2500 || len(serverFlight) > 4500 {
		t.Fatalf("expected realistic multi-KB ServerHello+Cert flight, got %d bytes", len(serverFlight))
	}
	segs := SplitTLSRecordsForTCP(serverFlight, 1360)
	if len(segs) < 3 {
		t.Fatalf("expected >=3 TCP segments for ServerHello+Cert flight, got %d", len(segs))
	}
	if len(segs[0]) > 1360 {
		t.Fatalf("Segment 1 exceeds maxSeg: %d", len(segs[0]))
	}
	// Verify Segment 1 ALONE authenticates (zero dependency on trailing cert segments).
	cliCipher, err := ch.Complete(segs[0], "aes-256-gcm")
	if err != nil {
		t.Fatalf("Complete(seg0): %v", err)
	}

	// Verify exact virtual multi-segment TLS records on bulk 1350B batches:
	// first packet has 17 03 03 with exact run*segLen declared length, subsequent packets omit 17 03 03,
	// and dropping packet #0 still lets packets #1..#9 decrypt independently with zero HoL!
	bulkPayload := bytes.Repeat([]byte("KCP-BULK-"), 150) // 1350B
	var bulkWires [10][]byte
	bulkDsts := make([][]byte, 10)
	bulkPlains := make([][]byte, 10)
	bulkLens := make([]int, 10)
	for i := 0; i < 10; i++ {
		bulkDsts[i] = make([]byte, 1600)
		bulkPlains[i] = bulkPayload
	}
	if sealed, err := cliCipher.SealBatchInto(bulkDsts, bulkPlains, bulkLens); err != nil || sealed != 10 {
		t.Fatalf("SealBatchInto bulk: sealed=%d err=%v", sealed, err)
	}
	hdrCount := 0
	for i := 0; i < 10; i++ {
		n := bulkLens[i]
		bulkWires[i] = append([]byte(nil), bulkDsts[i][:n]...)
		if n >= 5 && bulkWires[i][0] == TLSRecordAppData && bulkWires[i][1] == 0x03 && bulkWires[i][2] == 0x03 {
			hdrCount++
		}
	}
	if hdrCount == 0 || hdrCount >= 5 {
		t.Fatalf("expected virtual multi-segment TLS records (1-4 headers in 10 bulk pkts), got %d headers", hdrCount)
	}
	// Drop packet #0 (the 17 03 03 header packet) and verify #1..#9 still decrypt bit-exact!
	var plainBulk [1600]byte
	for i := 1; i < 10; i++ {
		got, err := srvCipher.OpenInto(plainBulk[:], bulkWires[i])
		if err != nil || !bytes.Equal(got, bulkPayload) {
			t.Fatalf("continuation packet %d failed after dropping packet 0: err=%v", i, err)
		}
	}
	// Now also verify replay rejection on continuation packet #1.
	if _, err := srvCipher.OpenInto(plainBulk[:], bulkWires[1]); !errors.Is(err, ErrReplay) {
		t.Fatalf("expected ErrReplay on continuation packet, got %v", err)
	}
	// Verify standalone small-packet TLS record framing & tampering rejection.
	var wire1, wire2, plain [1600]byte
	msg := []byte("secret kcp payload inside TLS 1.3 ApplicationData")
	n1, err := cliCipher.SealInto(wire1[:], msg)
	if err != nil {
		t.Fatalf("SealInto 1: %v", err)
	}
	n2, err := cliCipher.SealInto(wire2[:], msg)
	if err != nil {
		t.Fatalf("SealInto 2: %v", err)
	}
	// Flush out any remaining virtual record window by checking standalone record header
	// when a fresh cipher sends small packets.
	_, srvSmall, _ := ServerHandleTLSClientHello(psk, isnC+10, isnS+10, clientHello, "aes-256-gcm", srvOpts)
	_ = srvSmall
	out2, err := srvCipher.OpenInto(plain[:], wire2[:n2])
	if err != nil || !bytes.Equal(out2, msg) {
		t.Fatalf("OpenInto 2 failed: %v", err)
	}
	out1, err := srvCipher.OpenInto(plain[:], wire1[:n1])
	if err != nil || !bytes.Equal(out1, msg) {
		t.Fatalf("OpenInto 1 failed: %v", err)
	}
	if _, err := srvCipher.OpenInto(plain[:], wire1[:n1]); !errors.Is(err, ErrReplay) {
		t.Fatalf("expected ErrReplay, got %v", err)
	}
	bad := append([]byte(nil), wire2[:n2]...)
	bad[len(bad)-1] ^= 0x01
	if _, err := srvCipher.OpenInto(plain[:], bad); err == nil {
		t.Fatalf("expected tampered packet to fail")
	}
}

func TestTLSSealOpenZeroAllocs(t *testing.T) {
	var k, hp [32]byte
	var iv [12]byte
	tx, _ := NewTLSSessionCipher("aes-256-gcm", k, iv, hp, k, iv, hp)
	rx, _ := NewTLSSessionCipher("aes-256-gcm", k, iv, hp, k, iv, hp)

	var wire [1600]byte
	var plain [1600]byte
	input := make([]byte, 1350)

	allocs := testing.AllocsPerRun(500, func() {
		n, err := tx.SealInto(wire[:], input)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := rx.OpenInto(plain[:], wire[:n]); err != nil {
			t.Fatal(err)
		}
	})
	if allocs != 0 {
		t.Errorf("TLS SealInto+OpenInto allocs = %v, want 0", allocs)
	}
}

func BenchmarkTLSSealOpenAESGCM(b *testing.B) {
	var k, hp [32]byte
	var iv [12]byte
	tx, _ := NewTLSSessionCipher("aes-256-gcm", k, iv, hp, k, iv, hp)
	rx, _ := NewTLSSessionCipher("aes-256-gcm", k, iv, hp, k, iv, hp)
	var wire [1600]byte
	var plain [1600]byte
	input := make([]byte, 1350)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		n, _ := tx.SealInto(wire[:], input)
		_, _ = rx.OpenInto(plain[:], wire[:n])
	}
}

func TestTLSCipherNegotiationMatrix(t *testing.T) {
	psk := []byte("cipher-neg-psk")
	cases := []struct {
		name     string
		cliCfg   string
		srvCfg   string
		want     string
		withProf bool
	}{
		{"auto_auto", CipherAuto, CipherAuto, CipherAES128GCM, false},
		{"auto_srv128", CipherAuto, CipherAES128GCM, CipherAES128GCM, false},
		{"auto_srv256", CipherAuto, CipherAES256GCM, CipherAES256GCM, false},
		{"auto_srvChaCha", CipherAuto, CipherChaCha20Poly1305, CipherChaCha20Poly1305, false},
		{"cli256_srvAuto", CipherAES256GCM, CipherAuto, CipherAES256GCM, false},
		{"cliChaCha_srvAuto", CipherChaCha20Poly1305, CipherAuto, CipherChaCha20Poly1305, false},
		{"cli256_srv128_serverWins", CipherAES256GCM, CipherAES128GCM, CipherAES128GCM, false},
		{"cliChaCha_srv128_withProfile256", CipherChaCha20Poly1305, CipherAES128GCM, CipherAES128GCM, true},
	}

	for i, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			isnC := uint32(1000 + i)
			isnS := uint32(2000 + i)
			cliOpts := TLSOptions{
				Enabled:     true,
				SNI:         "www.microsoft.com",
				ALPN:        []string{"h2", "http/1.1"},
				Fingerprint: "chrome",
				Cipher:      tc.cliCfg,
			}
			srvOpts := TLSOptions{
				Enabled:     true,
				ServerNames: []string{"www.microsoft.com"},
				Cipher:      tc.srvCfg,
			}
			if tc.withProf {
				// Simulate a real-site profile advertising a DIFFERENT TLS cipher suite (AES-256-GCM)
				// than the tunnel's negotiated cipher (AES-128-GCM).
				store := NewTLSFlightStore()
				store.Set([]TLSFlightProfile{{
					CipherSuite: tlsCipherAES256GCM,
					HasCCS:      true,
					RecordSizes: []int{950, 1200, 600},
				}})
				srvOpts.Flights = store
			}

			ch, chBytes, err := NewTLSClientHandshake(psk, isnC, isnS, cliOpts)
			if err != nil {
				t.Fatalf("NewTLSClientHandshake: %v", err)
			}
			flight, srvCipher, err := ServerHandleTLSClientHello(psk, isnC, isnS, chBytes, tc.srvCfg, srvOpts)
			if err != nil {
				t.Fatalf("ServerHandleTLSClientHello: %v", err)
			}
			segs := SplitTLSRecordsForTCP(flight, 1360)
			cliCipher, err := ch.Complete(segs[0], tc.cliCfg)
			if err != nil {
				t.Fatalf("Complete: %v", err)
			}
			if srvCipher.Name() != tc.want {
				t.Fatalf("server negotiated cipher = %q, want %q", srvCipher.Name(), tc.want)
			}
			if cliCipher.Name() != tc.want {
				t.Fatalf("client negotiated cipher = %q, want %q", cliCipher.Name(), tc.want)
			}

			// Verify bidirectional SealInto/OpenInto roundtrip with the negotiated cipher.
			msg := []byte("negotiated-cipher-payload")
			var wire, plain [256]byte
			n, err := cliCipher.SealInto(wire[:], msg)
			if err != nil {
				t.Fatalf("cli SealInto: %v", err)
			}
			got, err := srvCipher.OpenInto(plain[:], wire[:n])
			if err != nil || !bytes.Equal(got, msg) {
				t.Fatalf("srv OpenInto: got=%q err=%v", got, err)
			}
			n, err = srvCipher.SealInto(wire[:], msg)
			if err != nil {
				t.Fatalf("srv SealInto: %v", err)
			}
			got, err = cliCipher.OpenInto(plain[:], wire[:n])
			if err != nil || !bytes.Equal(got, msg) {
				t.Fatalf("cli OpenInto: got=%q err=%v", got, err)
			}
		})
	}
}

func TestTLSCipherNegotiationLegacyAndTamper(t *testing.T) {
	psk := []byte("legacy-compat-psk")
	isnC, isnS := uint32(0x1111), uint32(0x2222)
	sni := "www.microsoft.com"

	// 1. Legacy client (random clientRandom[16:32], no cneg token) -> new server (auto -> aes-256-gcm, explicit -> explicit).
	for _, tc := range []struct {
		srvCfg string
		want   string
	}{
		{CipherAuto, CipherAES256GCM},
		{CipherAES128GCM, CipherAES128GCM},
		{CipherChaCha20Poly1305, CipherChaCha20Poly1305},
	} {
		cliOpts := TLSOptions{Enabled: true, SNI: sni, Fingerprint: "chrome", Cipher: CipherAuto}
		ch, chBytes, err := NewTLSClientHandshake(psk, isnC, isnS, cliOpts)
		if err != nil {
			t.Fatalf("NewTLSClientHandshake: %v", err)
		}
		// Overwrite clientRandom[16:32] (record[5+4+2+16 : 5+4+2+32] = bytes [27:43]) to simulate <= v1.5.2 client.
		legacyCH := append([]byte(nil), chBytes...)
		for i := 27; i < 43; i++ {
			legacyCH[i] = byte(i ^ 0xA5)
		}
		flight, srvCipher, err := ServerHandleTLSClientHello(psk, isnC, isnS, legacyCH, tc.srvCfg, TLSOptions{Enabled: true, ServerNames: []string{sni}})
		if err != nil {
			t.Fatalf("ServerHandleTLSClientHello(legacy %s): %v", tc.srvCfg, err)
		}
		if srvCipher.Name() != tc.want {
			t.Fatalf("legacy client -> server(%s) got %q, want %q", tc.srvCfg, srvCipher.Name(), tc.want)
		}
		// Client must still authenticate the legacy ServerTag response.
		cliCipher, err := ch.Complete(SplitTLSRecordsForTCP(flight, 1360)[0], tc.want)
		if err != nil {
			t.Fatalf("legacy ServerTag Complete failed: %v", err)
		}
		if cliCipher.Name() != tc.want {
			t.Fatalf("legacy fallback cipher = %q, want %q", cliCipher.Name(), tc.want)
		}
	}

	// 2. New client -> legacy server (random serverRandom[16:32], legacy serverTag) falls back cleanly.
	ch, chBytes, err := NewTLSClientHandshake(psk, isnC, isnS, TLSOptions{Enabled: true, SNI: sni, Fingerprint: "chrome", Cipher: CipherAuto})
	if err != nil {
		t.Fatalf("NewTLSClientHandshake: %v", err)
	}
	parsedCH, err := parseClientHelloRecord(chBytes)
	if err != nil {
		t.Fatalf("parseClientHelloRecord: %v", err)
	}
	var srvRandom [32]byte
	for i := range srvRandom {
		srvRandom[i] = byte(0x50 + i)
	}
	var srvPub [32]byte
	srvPub[0] = 0x42
	legacyTag := computeTLSServerTag(psk, isnC, isnS, parsedCH.clientPub[:], parsedCH.clientNonce[:], srvPub[:], srvRandom[:NonceLen], sni)
	legacyFlight := buildServerHelloFlight(srvRandom, parsedCH.sessionID, srvPub, legacyTag, CipherAES128GCM, nil)
	cliFallback, err := ch.Complete(SplitTLSRecordsForTCP(legacyFlight, 1360)[0], CipherAuto)
	if err != nil {
		t.Fatalf("new client -> legacy server Complete failed: %v", err)
	}
	if cliFallback.Name() != CipherAES128GCM {
		t.Fatalf("new client auto legacy fallback = %q, want aes-128-gcm", cliFallback.Name())
	}

	// 3. Tampering/stripping serverRandom[16:32] on a new server's reply must fail authentication.
	ch2, chBytes2, err := NewTLSClientHandshake(psk, isnC+5, isnS+5, TLSOptions{Enabled: true, SNI: sni, Fingerprint: "chrome", Cipher: CipherAuto})
	if err != nil {
		t.Fatalf("NewTLSClientHandshake 2: %v", err)
	}
	flight2, _, err := ServerHandleTLSClientHello(psk, isnC+5, isnS+5, chBytes2, CipherAES128GCM, TLSOptions{Enabled: true, ServerNames: []string{sni}})
	if err != nil {
		t.Fatalf("ServerHandleTLSClientHello 2: %v", err)
	}
	tampered := append([]byte(nil), SplitTLSRecordsForTCP(flight2, 1360)[0]...)
	// Flip a byte inside ServerHello serverRandom[16:32] (record[5+4+2+16 : 5+4+2+32]).
	tampered[30] ^= 0xFF
	if _, err := ch2.Complete(tampered, CipherAuto); !errors.Is(err, ErrAuthFailed) && !errors.Is(err, ErrInvalidTLSRecord) {
		t.Fatalf("expected ErrAuthFailed or ErrInvalidTLSRecord on tampered serverRandom tail, got %v", err)
	}
}

func isTestGREASE(v uint16) bool {
	return (v&0x0f0f) == 0x0a0a && (v>>8) == (v&0xff)
}

func computeClientHelloJA4(t *testing.T, record []byte) string {
	t.Helper()
	hs := record[5:]
	off := 4 + 2 + 32 // type+len+legacy_version+random
	sidLen := int(hs[off])
	off += 1 + sidLen
	csLen := int(binary.BigEndian.Uint16(hs[off : off+2]))
	off += 2
	var ciphers []uint16
	for i := 0; i < csLen; i += 2 {
		c := binary.BigEndian.Uint16(hs[off+i : off+i+2])
		if !isTestGREASE(c) {
			ciphers = append(ciphers, c)
		}
	}
	off += csLen
	compLen := int(hs[off])
	off += 1 + compLen
	extTotal := int(binary.BigEndian.Uint16(hs[off : off+2]))
	off += 2
	extsRaw := hs[off : off+extTotal]

	var extIDs []uint16
	var sigAlgs []uint16
	extCount := 0
	sniFlag := "i"
	firstALPN := "00"
	for len(extsRaw) >= 4 {
		et := binary.BigEndian.Uint16(extsRaw[0:2])
		el := int(binary.BigEndian.Uint16(extsRaw[2:4]))
		eb := extsRaw[4 : 4+el]
		extsRaw = extsRaw[4+el:]
		if isTestGREASE(et) {
			continue
		}
		extCount++
		if et != tlsExtServerName && et != tlsExtALPN {
			extIDs = append(extIDs, et)
		}
		switch et {
		case tlsExtServerName:
			sniFlag = "d"
		case tlsExtALPN:
			if len(eb) >= 4 {
				pLen := int(eb[2])
				proto := string(eb[3 : 3+pLen])
				if len(proto) >= 2 {
					firstALPN = proto[:1] + proto[len(proto)-1:]
				}
			}
		case tlsExtSignatureAlgorithms:
			sLen := int(binary.BigEndian.Uint16(eb[0:2]))
			for i := 0; i < sLen; i += 2 {
				sa := binary.BigEndian.Uint16(eb[2+i : 4+i])
				if !isTestGREASE(sa) {
					sigAlgs = append(sigAlgs, sa)
				}
			}
		}
	}

	sort.Slice(ciphers, func(i, j int) bool { return ciphers[i] < ciphers[j] })
	cStrs := make([]string, len(ciphers))
	for i, c := range ciphers {
		cStrs[i] = fmt.Sprintf("%04x", c)
	}
	cHash := sha256.Sum256([]byte(strings.Join(cStrs, ",")))

	sort.Slice(extIDs, func(i, j int) bool { return extIDs[i] < extIDs[j] })
	eStrs := make([]string, len(extIDs))
	for i, e := range extIDs {
		eStrs[i] = fmt.Sprintf("%04x", e)
	}
	saStrs := make([]string, len(sigAlgs))
	for i, sa := range sigAlgs {
		saStrs[i] = fmt.Sprintf("%04x", sa)
	}
	eHashInput := strings.Join(eStrs, ",") + "_" + strings.Join(saStrs, ",")
	eHash := sha256.Sum256([]byte(eHashInput))

	return fmt.Sprintf("t13%s%02d%02d%s_%s_%s",
		sniFlag, len(ciphers), extCount, firstALPN,
		hex.EncodeToString(cHash[:])[:12],
		hex.EncodeToString(eHash[:])[:12],
	)
}

func TestChrome155FingerprintAndJA4(t *testing.T) {
	psk := []byte("chrome155-test-psk")
	opts := TLSOptions{
		Enabled:     true,
		SNI:         "www.example.com",
		ALPN:        []string{"h2", "http/1.1"},
		Fingerprint: "chrome",
	}
	_, rec, err := NewTLSClientHandshake(psk, 1001, 2002, opts)
	if err != nil {
		t.Fatalf("NewTLSClientHandshake: %v", err)
	}

	// Exact JA4 match with refraction-networking/utls HelloChrome_155 & Xray hellochrome_155.
	const wantJA4 = "t13d1517h2_8daaf6152771_cb7bf5808d99"
	if got := computeClientHelloJA4(t, rec); got != wantJA4 {
		t.Fatalf("Chrome 155 JA4 = %q, want %q", got, wantJA4)
	}

	// Inspect extensions directly for key Chrome 155 requirements.
	hs := rec[5:]
	off := 4 + 2 + 32
	off += 1 + int(hs[off])
	csLen := int(binary.BigEndian.Uint16(hs[off : off+2]))
	off += 2 + csLen
	off += 1 + int(hs[off])
	extTotal := int(binary.BigEndian.Uint16(hs[off : off+2]))
	off += 2
	exts := hs[off : off+extTotal]

	seen := map[uint16][]byte{}
	count := 0
	for len(exts) >= 4 {
		et := binary.BigEndian.Uint16(exts[0:2])
		el := int(binary.BigEndian.Uint16(exts[2:4]))
		seen[et] = exts[4 : 4+el]
		exts = exts[4+el:]
		count++
	}
	if count != 19 {
		t.Fatalf("expected 19 extensions (2 GREASE + 17), got %d", count)
	}
	if _, hasPad := seen[tlsExtPadding]; hasPad {
		t.Fatal("Chrome 155 must not include RFC 7685 padding extension (0x0015)")
	}
	if _, hasOldALPS := seen[tlsExtALPS]; hasOldALPS {
		t.Fatal("Chrome 155 must use new ALPS codepoint (0x44cd), not legacy 0x4469")
	}
	if alps, ok := seen[tlsExtALPSNew]; !ok || !bytes.Equal(alps, []byte{0x00, 0x03, 0x02, 'h', '2'}) {
		t.Fatalf("unexpected ALPS new extension: ok=%v body=%x", ok, alps)
	}
	if ta, ok := seen[tlsExtTrustAnchors]; !ok || len(ta) != 186 {
		t.Fatalf("unexpected trust_anchors extension: ok=%v len=%d (want 186)", ok, len(ta))
	}
	ech, ok := seen[tlsExtEncryptedClientHello]
	if !ok || len(ech) < 42 || ech[0] != 0x00 {
		t.Fatalf("unexpected GREASE ECH extension: ok=%v len=%d", ok, len(ech))
	}
	echPayLen := int(binary.BigEndian.Uint16(ech[40:42]))
	if echPayLen != 144 && echPayLen != 176 && echPayLen != 208 && echPayLen != 240 {
		t.Fatalf("GREASE ECH payload len = %d, want one of {144,176,208,240}", echPayLen)
	}
	if 42+echPayLen != len(ech) {
		t.Fatalf("GREASE ECH len mismatch: header+payload=%d, extLen=%d", 42+echPayLen, len(ech))
	}
	if binary.BigEndian.Uint16(ech[6:8]) != 32 || (ech[8+31]&0x80) != 0 {
		t.Fatalf("GREASE ECH encapsulated key must be 32B X25519 public key (MSB bit 255 == 0)")
	}

	// Verify X25519MLKEM768 key share has valid ML-KEM-768 encapsulation key and independent X25519 share.
	ks := seen[tlsExtKeyShare][2:]
	var hybridShare, x25519Share []byte
	for len(ks) >= 4 {
		grp := binary.BigEndian.Uint16(ks[0:2])
		kl := int(binary.BigEndian.Uint16(ks[2:4]))
		switch grp {
		case tlsGroupX25519MLKEM768:
			hybridShare = ks[4 : 4+kl]
		case tlsGroupX25519:
			x25519Share = ks[4 : 4+kl]
		}
		ks = ks[4+kl:]
	}
	if len(hybridShare) != 1216 || len(x25519Share) != 32 {
		t.Fatalf("unexpected key shares: hybrid=%d x25519=%d", len(hybridShare), len(x25519Share))
	}
	if _, err := mlkem.NewEncapsulationKey768(hybridShare[:1184]); err != nil {
		t.Fatalf("invalid ML-KEM-768 encapsulation key in X25519MLKEM768 share: %v", err)
	}
	if bytes.Equal(hybridShare[1184:], x25519Share) {
		t.Fatal("X25519 share inside X25519MLKEM768 must be independent from standalone X25519 share")
	}

	// Verify signature_algorithms contains GREASE + ML-DSA-44/65/87 in exact order.
	saBody := seen[tlsExtSignatureAlgorithms]
	if len(saBody) != 26 || !isTestGREASE(binary.BigEndian.Uint16(saBody[2:4])) ||
		binary.BigEndian.Uint16(saBody[4:6]) != tlsSigMLDSA44 ||
		binary.BigEndian.Uint16(saBody[6:8]) != tlsSigMLDSA65 ||
		binary.BigEndian.Uint16(saBody[8:10]) != tlsSigMLDSA87 {
		t.Fatalf("unexpected Chrome 155 signature_algorithms: %x", saBody)
	}

	// Per Xray-core #7539, ALPS must be omitted when ALPN is solely ["http/1.1"].
	_, h1Rec, err := NewTLSClientHandshake(psk, 1002, 2003, TLSOptions{
		Enabled:     true,
		SNI:         "www.example.com",
		ALPN:        []string{"http/1.1"},
		Fingerprint: "chrome",
	})
	if err != nil {
		t.Fatalf("NewTLSClientHandshake(http/1.1): %v", err)
	}
	hs = h1Rec[5:]
	off = 4 + 2 + 32
	off += 1 + int(hs[off])
	csLen = int(binary.BigEndian.Uint16(hs[off : off+2]))
	off += 2 + csLen
	off += 1 + int(hs[off])
	extTotal = int(binary.BigEndian.Uint16(hs[off : off+2]))
	off += 2
	exts = hs[off : off+extTotal]
	for len(exts) >= 4 {
		et := binary.BigEndian.Uint16(exts[0:2])
		el := int(binary.BigEndian.Uint16(exts[2:4]))
		if et == tlsExtALPSNew || et == tlsExtALPS {
			t.Fatalf("ALPS extension (0x%04x) must be omitted when ALPN is single http/1.1", et)
		}
		exts = exts[4+el:]
	}
}

type parsedWireExt struct {
	typ  uint16
	body []byte
}

func parseClientHelloWire(t *testing.T, rec []byte) (ciphers []uint16, exts []parsedWireExt, extMap map[uint16][]byte) {
	t.Helper()
	hs := rec[5:]
	off := 4 + 2 + 32
	off += 1 + int(hs[off])
	csLen := int(binary.BigEndian.Uint16(hs[off : off+2]))
	off += 2
	for i := 0; i < csLen; i += 2 {
		ciphers = append(ciphers, binary.BigEndian.Uint16(hs[off+i:off+i+2]))
	}
	off += csLen
	off += 1 + int(hs[off])
	extTotal := int(binary.BigEndian.Uint16(hs[off : off+2]))
	off += 2
	raw := hs[off : off+extTotal]
	extMap = make(map[uint16][]byte)
	for len(raw) >= 4 {
		et := binary.BigEndian.Uint16(raw[0:2])
		el := int(binary.BigEndian.Uint16(raw[2:4]))
		eb := raw[4 : 4+el]
		raw = raw[4+el:]
		exts = append(exts, parsedWireExt{typ: et, body: eb})
		extMap[et] = eb
	}
	return ciphers, exts, extMap
}

func parseWireU16List(t *testing.T, body []byte) []uint16 {
	t.Helper()
	if len(body) < 2 {
		t.Fatalf("u16 list too short: %d", len(body))
	}
	n := int(binary.BigEndian.Uint16(body[0:2]))
	if n%2 != 0 || 2+n != len(body) {
		t.Fatalf("invalid u16 list len=%d bodyLen=%d", n, len(body))
	}
	out := make([]uint16, n/2)
	for i := range out {
		out[i] = binary.BigEndian.Uint16(body[2+i*2 : 4+i*2])
	}
	return out
}

func TestFirefox148FingerprintAndJA4(t *testing.T) {
	psk := []byte("firefox148-test-psk")
	opts := TLSOptions{
		Enabled:     true,
		SNI:         "www.example.com",
		ALPN:        []string{"h2", "http/1.1"},
		Fingerprint: "firefox",
	}
	ch, rec, err := NewTLSClientHandshake(psk, 1001, 2002, opts)
	if err != nil {
		t.Fatalf("NewTLSClientHandshake: %v", err)
	}

	// Exact JA4 match with refraction-networking/utls HelloFirefox_148 & Xray hellofirefox_148.
	const wantJA4 = "t13d1715h2_5b57614c22b0_a54fffd0eb61"
	if got := computeClientHelloJA4(t, rec); got != wantJA4 {
		t.Fatalf("Firefox 148 JA4 = %q, want %q", got, wantJA4)
	}

	ciphers, exts, extMap := parseClientHelloWire(t, rec)
	wantCiphers := []uint16{
		tlsCipherAES128GCM, tlsCipherChaCha20Poly1305, tlsCipherAES256GCM,
		0xc02b, 0xc02f, 0xcca9, 0xcca8, 0xc02c, 0xc030, 0xc00a, 0xc009,
		0xc013, 0xc014, 0x009c, 0x009d, 0x002f, 0x0035,
	}
	if !slices.Equal(ciphers, wantCiphers) {
		t.Fatalf("Firefox 148 ciphers = %x, want %x", ciphers, wantCiphers)
	}
	for _, c := range ciphers {
		if isTestGREASE(c) {
			t.Fatalf("Firefox 148 must not emit GREASE cipher %#04x", c)
		}
	}

	wantExtOrder := []uint16{
		tlsExtServerName, tlsExtExtendedMasterSecret, tlsExtRenegotiationInfo,
		tlsExtSupportedGroups, tlsExtECPointFormats, tlsExtALPN,
		tlsExtStatusRequest, tlsExtDelegatedCredentials, tlsExtSCT,
		tlsExtKeyShare, tlsExtSupportedVersions, tlsExtSignatureAlgorithms,
		tlsExtRecordSizeLimit, tlsExtCompressCertificate, tlsExtEncryptedClientHello,
	}
	gotExtOrder := make([]uint16, len(exts))
	for i, e := range exts {
		if isTestGREASE(e.typ) {
			t.Fatalf("Firefox 148 must not emit GREASE extension %#04x", e.typ)
		}
		gotExtOrder[i] = e.typ
	}
	if !slices.Equal(gotExtOrder, wantExtOrder) {
		t.Fatalf("Firefox 148 ext order = %x, want %x", gotExtOrder, wantExtOrder)
	}
	for _, forbidden := range []uint16{tlsExtSessionTicket, tlsExtPSKKeyExchangeModes, tlsExtPadding} {
		if _, ok := extMap[forbidden]; ok {
			t.Fatalf("Firefox 148 must omit extension %#04x", forbidden)
		}
	}

	if got := parseWireU16List(t, extMap[tlsExtSupportedGroups]); !slices.Equal(got, []uint16{
		tlsGroupX25519MLKEM768, tlsGroupX25519, tlsGroupSecp256r1,
		tlsGroupSecp384r1, tlsGroupSecp521r1, tlsGroupFFDHE2048, tlsGroupFFDHE3072,
	}) {
		t.Fatalf("Firefox 148 supported_groups = %x", got)
	}
	if got := parseWireU16List(t, extMap[tlsExtDelegatedCredentials]); !slices.Equal(got, []uint16{0x0403, 0x0503, 0x0603, 0x0203}) {
		t.Fatalf("Firefox 148 delegated_credentials = %x", got)
	}
	if got := extMap[tlsExtRecordSizeLimit]; !bytes.Equal(got, []byte{0x40, 0x01}) {
		t.Fatalf("Firefox 148 record_size_limit = %x, want 4001", got)
	}
	if got := extMap[tlsExtCompressCertificate]; !bytes.Equal(got, []byte{0x06, 0x00, 0x01, 0x00, 0x02, 0x00, 0x03}) {
		t.Fatalf("Firefox 148 compress_certificate = %x", got)
	}
	if got := parseWireU16List(t, extMap[tlsExtSignatureAlgorithms]); !slices.Equal(got, []uint16{
		0x0403, 0x0503, 0x0603, 0x0804, 0x0805, 0x0806,
		0x0401, 0x0501, 0x0601, 0x0203, 0x0201,
	}) {
		t.Fatalf("Firefox 148 signature_algorithms = %x", got)
	}
	if got := extMap[tlsExtSupportedVersions]; !bytes.Equal(got, []byte{0x04, 0x03, 0x04, 0x03, 0x03}) {
		t.Fatalf("Firefox 148 supported_versions = %x", got)
	}

	// Verify key_share order [X25519MLKEM768(1216), X25519(32), P-256(65)] and classical X25519 reuse.
	ks := extMap[tlsExtKeyShare]
	ksLen := int(binary.BigEndian.Uint16(ks[0:2]))
	ks = ks[2 : 2+ksLen]
	type ksEntry struct {
		grp  uint16
		data []byte
	}
	var shares []ksEntry
	for len(ks) >= 4 {
		g := binary.BigEndian.Uint16(ks[0:2])
		kl := int(binary.BigEndian.Uint16(ks[2:4]))
		shares = append(shares, ksEntry{grp: g, data: ks[4 : 4+kl]})
		ks = ks[4+kl:]
	}
	if len(shares) != 3 ||
		shares[0].grp != tlsGroupX25519MLKEM768 || len(shares[0].data) != 1216 ||
		shares[1].grp != tlsGroupX25519 || len(shares[1].data) != 32 ||
		shares[2].grp != tlsGroupSecp256r1 || len(shares[2].data) != 65 {
		t.Fatalf("unexpected Firefox 148 key_share entries: count=%d", len(shares))
	}
	if _, err := mlkem.NewEncapsulationKey768(shares[0].data[:1184]); err != nil {
		t.Fatalf("invalid ML-KEM-768 encapsulation key: %v", err)
	}
	if !bytes.Equal(shares[0].data[1184:], shares[1].data) {
		t.Fatal("Firefox 148 X25519MLKEM768 must reuse the standalone X25519 key share")
	}
	if _, err := ecdh.P256().NewPublicKey(shares[2].data); err != nil {
		t.Fatalf("invalid P-256 key share: %v", err)
	}

	// Verify GREASE ECH shape and that both AES-128-GCM and ChaCha20-Poly1305 AEADs are sampled.
	var sawAES, sawChaCha bool
	for i := 0; i < 64; i++ {
		_, sampleRec, err := NewTLSClientHandshake(psk, uint32(2000+i), uint32(3000+i), opts)
		if err != nil {
			t.Fatalf("NewTLSClientHandshake(%d): %v", i, err)
		}
		_, _, sMap := parseClientHelloWire(t, sampleRec)
		ech := sMap[tlsExtEncryptedClientHello]
		if len(ech) != 281 || ech[0] != 0x00 {
			t.Fatalf("unexpected Firefox 148 GREASE ECH len=%d outer=%d", len(ech), ech[0])
		}
		if binary.BigEndian.Uint16(ech[1:3]) != hpkeKDFHKDFSHA256 {
			t.Fatalf("unexpected Firefox 148 ECH KDF: %#04x", binary.BigEndian.Uint16(ech[1:3]))
		}
		aead := binary.BigEndian.Uint16(ech[3:5])
		switch aead {
		case hpkeAEADAES128GCM:
			sawAES = true
		case hpkeAEADChaCha20Poly1305:
			sawChaCha = true
		default:
			t.Fatalf("unexpected Firefox 148 ECH AEAD: %#04x", aead)
		}
		if binary.BigEndian.Uint16(ech[6:8]) != 32 || (ech[8+31]&0x80) != 0 {
			t.Fatalf("Firefox 148 GREASE ECH enc must be 32B X25519 public key")
		}
		if binary.BigEndian.Uint16(ech[40:42]) != 239 {
			t.Fatalf("Firefox 148 GREASE ECH payload len = %d, want 239", binary.BigEndian.Uint16(ech[40:42]))
		}
		if sawAES && sawChaCha {
			break
		}
	}
	if !sawAES || !sawChaCha {
		t.Fatalf("expected Firefox 148 GREASE ECH to sample both AES-128-GCM and ChaCha20 (aes=%v chacha=%v)", sawAES, sawChaCha)
	}

	// Verify full handshake and bidirectional encrypted roundtrip.
	flight, srvCipher, err := ServerHandleTLSClientHello(psk, 1001, 2002, rec, CipherAES128GCM, TLSOptions{
		Enabled:     true,
		ServerNames: []string{"www.example.com"},
	})
	if err != nil {
		t.Fatalf("ServerHandleTLSClientHello: %v", err)
	}
	cliCipher, err := ch.Complete(SplitTLSRecordsForTCP(flight, 1360)[0], CipherAES128GCM)
	if err != nil {
		t.Fatalf("Complete: %v", err)
	}
	msg := []byte("firefox148-roundtrip-payload")
	var wire, plain [256]byte
	n, err := cliCipher.SealInto(wire[:], msg)
	if err != nil {
		t.Fatalf("cli SealInto: %v", err)
	}
	if got, err := srvCipher.OpenInto(plain[:], wire[:n]); err != nil || !bytes.Equal(got, msg) {
		t.Fatalf("srv OpenInto: got=%q err=%v", got, err)
	}
	n, err = srvCipher.SealInto(wire[:], msg)
	if err != nil {
		t.Fatalf("srv SealInto: %v", err)
	}
	if got, err := cliCipher.OpenInto(plain[:], wire[:n]); err != nil || !bytes.Equal(got, msg) {
		t.Fatalf("cli OpenInto: got=%q err=%v", got, err)
	}
}

func TestSafari263FingerprintAndJA4(t *testing.T) {
	psk := []byte("safari263-test-psk")
	opts := TLSOptions{
		Enabled:     true,
		SNI:         "www.example.com",
		ALPN:        []string{"h2", "http/1.1"},
		Fingerprint: "safari",
	}
	ch, rec, err := NewTLSClientHandshake(psk, 1001, 2002, opts)
	if err != nil {
		t.Fatalf("NewTLSClientHandshake: %v", err)
	}

	// Exact JA4 match with refraction-networking/utls HelloSafari_26_3 & Xray hellosafari_26_3.
	const wantJA4 = "t13d2013h2_a09f3c656075_7f0f34a4126d"
	if got := computeClientHelloJA4(t, rec); got != wantJA4 {
		t.Fatalf("Safari 26.3 JA4 = %q, want %q", got, wantJA4)
	}

	ciphers, exts, extMap := parseClientHelloWire(t, rec)
	if len(ciphers) != 21 || !isTestGREASE(ciphers[0]) {
		t.Fatalf("Safari 26.3 ciphers len=%d first=%#04x", len(ciphers), ciphers[0])
	}
	wantRealCiphers := []uint16{
		tlsCipherAES256GCM, tlsCipherChaCha20Poly1305, tlsCipherAES128GCM,
		0xc02c, 0xc02b, 0xcca9, 0xc030, 0xc02f, 0xcca8, 0xc00a, 0xc009,
		0xc014, 0xc013, 0x009d, 0x009c, 0x0035, 0x002f, 0xc008, 0xc012, 0x000a,
	}
	if !slices.Equal(ciphers[1:], wantRealCiphers) {
		t.Fatalf("Safari 26.3 ciphers = %x, want %x", ciphers[1:], wantRealCiphers)
	}

	if len(exts) != 15 {
		t.Fatalf("Safari 26.3 ext count = %d, want 15", len(exts))
	}
	if !isTestGREASE(exts[0].typ) || len(exts[0].body) != 0 {
		t.Fatalf("Safari 26.3 first ext must be empty GREASE, got %#04x len=%d", exts[0].typ, len(exts[0].body))
	}
	if !isTestGREASE(exts[14].typ) || !bytes.Equal(exts[14].body, []byte{0x00}) || exts[14].typ == exts[0].typ {
		t.Fatalf("Safari 26.3 last ext must be distinct 1B 0x00 GREASE, first=%#04x last=%#04x body=%x", exts[0].typ, exts[14].typ, exts[14].body)
	}
	wantMidOrder := []uint16{
		tlsExtServerName, tlsExtExtendedMasterSecret, tlsExtRenegotiationInfo,
		tlsExtSupportedGroups, tlsExtECPointFormats, tlsExtALPN,
		tlsExtStatusRequest, tlsExtSignatureAlgorithms, tlsExtSCT,
		tlsExtKeyShare, tlsExtPSKKeyExchangeModes, tlsExtSupportedVersions,
		tlsExtCompressCertificate,
	}
	gotMidOrder := make([]uint16, 13)
	for i := 0; i < 13; i++ {
		gotMidOrder[i] = exts[i+1].typ
	}
	if !slices.Equal(gotMidOrder, wantMidOrder) {
		t.Fatalf("Safari 26.3 ext order = %x, want %x", gotMidOrder, wantMidOrder)
	}
	for _, forbidden := range []uint16{tlsExtSessionTicket, tlsExtPadding, tlsExtEncryptedClientHello} {
		if _, ok := extMap[forbidden]; ok {
			t.Fatalf("Safari 26.3 must omit extension %#04x", forbidden)
		}
	}

	groups := parseWireU16List(t, extMap[tlsExtSupportedGroups])
	if len(groups) != 6 || !isTestGREASE(groups[0]) || !slices.Equal(groups[1:], []uint16{
		tlsGroupX25519MLKEM768, tlsGroupX25519, tlsGroupSecp256r1, tlsGroupSecp384r1, tlsGroupSecp521r1,
	}) {
		t.Fatalf("Safari 26.3 supported_groups = %x", groups)
	}
	gGroup := groups[0]

	sigAlgs := parseWireU16List(t, extMap[tlsExtSignatureAlgorithms])
	if !slices.Equal(sigAlgs, []uint16{
		0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0805,
		0x0501, 0x0806, 0x0601, 0x0201,
	}) {
		t.Fatalf("Safari 26.3 signature_algorithms = %x", sigAlgs)
	}
	for _, sa := range sigAlgs {
		if isTestGREASE(sa) {
			t.Fatalf("Safari 26.3 signature_algorithms must not include GREASE %#04x", sa)
		}
	}

	ks := extMap[tlsExtKeyShare]
	ksLen := int(binary.BigEndian.Uint16(ks[0:2]))
	ks = ks[2 : 2+ksLen]
	type ksEntry struct {
		grp  uint16
		data []byte
	}
	var shares []ksEntry
	for len(ks) >= 4 {
		g := binary.BigEndian.Uint16(ks[0:2])
		kl := int(binary.BigEndian.Uint16(ks[2:4]))
		shares = append(shares, ksEntry{grp: g, data: ks[4 : 4+kl]})
		ks = ks[4+kl:]
	}
	if len(shares) != 3 ||
		shares[0].grp != gGroup || !bytes.Equal(shares[0].data, []byte{0x00}) ||
		shares[1].grp != tlsGroupX25519MLKEM768 || len(shares[1].data) != 1216 ||
		shares[2].grp != tlsGroupX25519 || len(shares[2].data) != 32 {
		t.Fatalf("unexpected Safari 26.3 key_share entries: count=%d", len(shares))
	}
	if _, err := mlkem.NewEncapsulationKey768(shares[1].data[:1184]); err != nil {
		t.Fatalf("invalid ML-KEM-768 encapsulation key: %v", err)
	}
	if bytes.Equal(shares[1].data[1184:], shares[2].data) {
		t.Fatal("Safari 26.3 X25519MLKEM768 must use an independent X25519 key")
	}

	if got := extMap[tlsExtPSKKeyExchangeModes]; !bytes.Equal(got, []byte{0x01, 0x01}) {
		t.Fatalf("Safari 26.3 psk_key_exchange_modes = %x", got)
	}
	sv := extMap[tlsExtSupportedVersions]
	if len(sv) != 7 || sv[0] != 0x06 || !isTestGREASE(binary.BigEndian.Uint16(sv[1:3])) ||
		!bytes.Equal(sv[3:], []byte{0x03, 0x04, 0x03, 0x03}) {
		t.Fatalf("Safari 26.3 supported_versions = %x", sv)
	}
	if got := extMap[tlsExtCompressCertificate]; !bytes.Equal(got, []byte{0x02, 0x00, 0x01}) {
		t.Fatalf("Safari 26.3 compress_certificate = %x", got)
	}

	// Verify full handshake and bidirectional encrypted roundtrip.
	flight, srvCipher, err := ServerHandleTLSClientHello(psk, 1001, 2002, rec, CipherAES128GCM, TLSOptions{
		Enabled:     true,
		ServerNames: []string{"www.example.com"},
	})
	if err != nil {
		t.Fatalf("ServerHandleTLSClientHello: %v", err)
	}
	cliCipher, err := ch.Complete(SplitTLSRecordsForTCP(flight, 1360)[0], CipherAES128GCM)
	if err != nil {
		t.Fatalf("Complete: %v", err)
	}
	msg := []byte("safari263-roundtrip-payload")
	var wire, plain [256]byte
	n, err := cliCipher.SealInto(wire[:], msg)
	if err != nil {
		t.Fatalf("cli SealInto: %v", err)
	}
	if got, err := srvCipher.OpenInto(plain[:], wire[:n]); err != nil || !bytes.Equal(got, msg) {
		t.Fatalf("srv OpenInto: got=%q err=%v", got, err)
	}
	n, err = srvCipher.SealInto(wire[:], msg)
	if err != nil {
		t.Fatalf("srv SealInto: %v", err)
	}
	if got, err := cliCipher.OpenInto(plain[:], wire[:n]); err != nil || !bytes.Equal(got, msg) {
		t.Fatalf("cli OpenInto: got=%q err=%v", got, err)
	}
}

func TestTLSBatchExactVirtualRecordsNoStreamDesync(t *testing.T) {
	var k, hp [32]byte
	var iv [12]byte
	for i := range k {
		k[i] = byte(i + 3)
		hp[i] = byte(251 - i)
	}
	for i := range iv {
		iv[i] = byte(i + 7)
	}

	for _, cname := range []string{CipherAES128GCM, CipherAES256GCM, CipherChaCha20Poly1305} {
		t.Run(cname, func(t *testing.T) {
			tx, err := NewTLSSessionCipher(cname, k, iv, hp, k, iv, hp)
			if err != nil {
				t.Fatalf("NewTLSSessionCipher tx: %v", err)
			}
			rx, err := NewTLSSessionCipher(cname, k, iv, hp, k, iv, hp)
			if err != nil {
				t.Fatalf("NewTLSSessionCipher rx: %v", err)
			}

			// Mixed batch: 10x 1350B, 1x 32B ACK, 2x 1354B FEC, 1x 1350B, 5x 1350B, 1x 1354B, 3x 1350B tail.
			sizes := []int{
				1350, 1350, 1350, 1350, 1350, 1350, 1350, 1350, 1350, 1350,
				32,
				1354, 1354,
				1350,
				1350, 1350, 1350, 1350, 1350,
				1354,
				1350, 1350, 1350,
			}
			n := len(sizes)
			plains := make([][]byte, n)
			dsts := make([][]byte, n)
			lens := make([]int, n)
			for i, sz := range sizes {
				p := make([]byte, sz)
				for j := range p {
					p[j] = byte((i*13 + j) & 0xFF)
				}
				plains[i] = p
				dsts[i] = make([]byte, 1600)
			}

			if sealed, err := tx.SealBatchInto(dsts, plains, lens); err != nil || sealed != n {
				t.Fatalf("SealBatchInto: sealed=%d err=%v", sealed, err)
			}

			// Append single-packet SealInto calls interleaved with a full-MTU payload.
			var stream []byte
			hdrCount := 0
			for i := 0; i < n; i++ {
				w := dsts[i][:lens[i]]
				if len(w) >= 5 && w[0] == TLSRecordAppData && w[1] == 0x03 && w[2] == 0x03 {
					hdrCount++
				}
				stream = append(stream, w...)
			}
			singlePlains := [][]byte{bytes.Repeat([]byte("S"), 1350), bytes.Repeat([]byte("a"), 37), bytes.Repeat([]byte("B"), 1350)}
			var singleWires [3][]byte
			for i, sp := range singlePlains {
				var buf [1600]byte
				wl, err := tx.SealInto(buf[:], sp)
				if err != nil {
					t.Fatalf("SealInto %d: %v", i, err)
				}
				if buf[0] != TLSRecordAppData || buf[1] != 0x03 || buf[2] != 0x03 {
					t.Fatalf("single SealInto %d missing TLS record header", i)
				}
				if int(binary.BigEndian.Uint16(buf[3:5])) != wl-5 {
					t.Fatalf("single SealInto %d declaredLen=%d, want %d", i, binary.BigEndian.Uint16(buf[3:5]), wl-5)
				}
				singleWires[i] = append([]byte(nil), buf[:wl]...)
				stream = append(stream, singleWires[i]...)
			}

			// Batch should still emit multi-segment virtual records for the 10-run and 5-run.
			if hdrCount >= n-8 {
				t.Fatalf("expected virtual multi-segment batching to omit >=9 headers, got hdrCount=%d of %d", hdrCount, n)
			}

			// Strict RFC 8446 TLS record stream walk MUST consume 100% of bytes with zero desync.
			pos := 0
			recCount := 0
			for pos < len(stream) {
				if pos+5 > len(stream) {
					t.Fatalf("truncated TLS record header at offset %d/%d", pos, len(stream))
				}
				if stream[pos] != TLSRecordAppData || stream[pos+1] != 0x03 || stream[pos+2] != 0x03 {
					t.Fatalf("TLS stream desync at record #%d offset %d: got %x", recCount, pos, stream[pos:min(pos+8, len(stream))])
				}
				rl := int(binary.BigEndian.Uint16(stream[pos+3 : pos+5]))
				if rl <= 0 || rl > 16384 || pos+5+rl > len(stream) {
					t.Fatalf("invalid/overflow TLS record length %d at record #%d offset %d/%d", rl, recCount, pos, len(stream))
				}
				pos += 5 + rl
				recCount++
			}
			if pos != len(stream) {
				t.Fatalf("consumed %d/%d bytes", pos, len(stream))
			}

			// Verify SplitCoalescedFrames splits the 10-packet virtual run cleanly (even with hint=0).
			var first10 []byte
			for i := 0; i < 10; i++ {
				first10 = append(first10, dsts[i][:lens[i]]...)
			}
			var subBuf [32][]byte
			subs, ok := SplitCoalescedFrames(first10, true, 0, subBuf[:])
			if !ok || len(subs) != 10 {
				t.Fatalf("SplitCoalescedFrames(first10) = ok:%v len:%d, want true, 10", ok, len(subs))
			}

			// Verify SplitCoalescedFrames prefers 2x large segments over 4x small segments.
			const seg2Len = 1344
			twoRun := make([]byte, 5+2*seg2Len)
			twoRun[0], twoRun[1], twoRun[2] = TLSRecordAppData, 0x03, 0x03
			binary.BigEndian.PutUint16(twoRun[3:5], 2*seg2Len)
			subs2, ok2 := SplitCoalescedFrames(twoRun, true, 0, subBuf[:])
			if !ok2 || len(subs2) != 2 || len(subs2[0]) != 5+seg2Len || len(subs2[1]) != seg2Len {
				t.Fatalf("SplitCoalescedFrames(2x1344) = ok:%v len:%d", ok2, len(subs2))
			}

			// Verify out-of-order independent decryption of every batch and single packet.
			var pbuf [1600]byte
			for i := n - 1; i >= 0; i-- {
				got, err := rx.OpenInto(pbuf[:], dsts[i][:lens[i]])
				if err != nil || !bytes.Equal(got, plains[i]) {
					t.Fatalf("batch pkt %d OpenInto failed: err=%v", i, err)
				}
			}
			for i := len(singleWires) - 1; i >= 0; i-- {
				got, err := rx.OpenInto(pbuf[:], singleWires[i])
				if err != nil || !bytes.Equal(got, singlePlains[i]) {
					t.Fatalf("single pkt %d OpenInto failed: err=%v", i, err)
				}
			}
		})
	}
}

func TestTLSClientFinishedLengthsAndWireCipherSuite(t *testing.T) {
	// Direct helper checks for RFC 8446 exact TLS 1.3 Finished record sizes.
	for _, tc := range []struct {
		suite   uint16
		wantRec int
	}{
		{tlsCipherAES128GCM, 53},
		{tlsCipherChaCha20Poly1305, 53},
		{tlsCipherAES256GCM, 69},
	} {
		fl := BuildTLSClientFinishedFlightForCipher(tc.suite)
		if len(fl) != 6+5+tc.wantRec {
			t.Fatalf("suite 0x%04x finished flight len=%d, want %d", tc.suite, len(fl), 6+5+tc.wantRec)
		}
		if fl[0] != TLSRecordChangeCipherSpec || fl[6] != TLSRecordAppData {
			t.Fatalf("suite 0x%04x unexpected record types: %x %x", tc.suite, fl[0], fl[6])
		}
		if got := int(binary.BigEndian.Uint16(fl[9:11])); got != tc.wantRec {
			t.Fatalf("suite 0x%04x finished record len=%d, want %d", tc.suite, got, tc.wantRec)
		}
	}
	if def := BuildTLSClientFinishedFlight(); len(def) != 6+5+53 {
		t.Fatalf("default finished flight len=%d, want %d", len(def), 6+5+53)
	}

	// Verify WireCipherSuite tracks ServerHello's advertised suite even when it differs
	// from the internal tunnel AEAD cipher (e.g. sampled fallback profile).
	psk := []byte("finished-suite-psk")
	isnC, isnS := uint32(100), uint32(200)
	store := NewTLSFlightStore()
	store.Set([]TLSFlightProfile{{
		CipherSuite: tlsCipherAES256GCM,
		HasCCS:      true,
		RecordSizes: []int{900, 1100, 500},
	}})
	ch, chBytes, err := NewTLSClientHandshake(psk, isnC, isnS, TLSOptions{
		Enabled:     true,
		SNI:         "www.microsoft.com",
		Fingerprint: "chrome",
		Cipher:      CipherAES128GCM,
	})
	if err != nil {
		t.Fatalf("NewTLSClientHandshake: %v", err)
	}
	flight, srvCipher, err := ServerHandleTLSClientHello(psk, isnC, isnS, chBytes, CipherAES128GCM, TLSOptions{
		Enabled:     true,
		ServerNames: []string{"www.microsoft.com"},
		Cipher:      CipherAES128GCM,
		Flights:     store,
	})
	if err != nil {
		t.Fatalf("ServerHandleTLSClientHello: %v", err)
	}
	cliCipher, err := ch.Complete(SplitTLSRecordsForTCP(flight, 1460)[0], CipherAES128GCM)
	if err != nil {
		t.Fatalf("Complete: %v", err)
	}
	if srvCipher.Name() != CipherAES128GCM || cliCipher.Name() != CipherAES128GCM {
		t.Fatalf("tunnel ciphers = (%s, %s), want aes-128-gcm", srvCipher.Name(), cliCipher.Name())
	}
	if got := ch.WireCipherSuite(); got != tlsCipherAES256GCM {
		t.Fatalf("WireCipherSuite() = 0x%04x, want 0x%04x", got, tlsCipherAES256GCM)
	}
}
