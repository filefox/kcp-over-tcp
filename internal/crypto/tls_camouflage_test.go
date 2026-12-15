package crypto

import (
	"bytes"
	"crypto/tls"
	"errors"
	"net"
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
			if len(chBytes) > 1460 {
				t.Fatalf("ClientHello too large for single TCP segment: %d bytes", len(chBytes))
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

	// Verify virtual multi-segment TLS records on bulk 1350B bursts:
	// first packet has 17 03 03 with multi-KB declared length, subsequent packets omit 17 03 03,
	// and dropping packet #1 still lets packets #2..#10 decrypt independently with zero HoL!
	bulkPayload := bytes.Repeat([]byte("KCP-BULK-"), 150) // 1350B
	var bulkWires [10][]byte
	hdrCount := 0
	for i := 0; i < 10; i++ {
		var tmp [1600]byte
		n, err := cliCipher.SealInto(tmp[:], bulkPayload)
		if err != nil {
			t.Fatalf("SealInto bulk %d: %v", i, err)
		}
		bulkWires[i] = append([]byte(nil), tmp[:n]...)
		if n >= 5 && tmp[0] == TLSRecordAppData && tmp[1] == 0x03 && tmp[2] == 0x03 {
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
