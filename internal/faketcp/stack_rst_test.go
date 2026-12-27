package faketcp

import (
	"bytes"
	"context"
	"encoding/binary"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/net/ipv4"

	"kcp-over-tcp/internal/crypto"
	"kcp-over-tcp/internal/packet"
	"kcp-over-tcp/internal/rawlink"
)

func TestRFC5961RSTChallengeACKAndExactReset(t *testing.T) {
	cliLink, srvLink := rawlink.NewMockPair()
	defer cliLink.Close()
	defer srvLink.Close()
	cliEnv, srvEnv := testEnvs()

	srv, err := ListenServer(srvLink, ServerConfig{
		Env: srvEnv, ListenPort: 443, PSK: []byte("psk"), VerifyChecksum: true,
	})
	if err != nil {
		t.Fatalf("ListenServer: %v", err)
	}
	defer srv.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	cli, err := DialClient(ctx, cliLink, ClientConfig{
		Env: cliEnv, ServerIP: srvEnv.LocalIP, ServerPort: 443, PSK: []byte("psk"), VerifyChecksum: true,
	})
	if err != nil {
		t.Fatalf("DialClient: %v", err)
	}
	defer cli.Close()

	// Exchange one packet to settle rcvNxt/sndNxt.
	if _, err := cli.WriteTo([]byte("ping"), cli.RemoteAddr()); err != nil {
		t.Fatalf("WriteTo: %v", err)
	}
	buf := make([]byte, 1600)
	n, from, err := srv.ReadFrom(buf)
	if err != nil || string(buf[:n]) != "ping" {
		t.Fatalf("srv.ReadFrom: %q %v", buf[:n], err)
	}
	if _, err := srv.WriteTo([]byte("pong"), from); err != nil {
		t.Fatalf("srv.WriteTo: %v", err)
	}
	n, _, err = cli.ReadFrom(buf)
	if err != nil || string(buf[:n]) != "pong" {
		t.Fatalf("cli.ReadFrom: %q %v", buf[:n], err)
	}

	curRcvNxt := cli.rcvNxtAtomic.Load()
	var challengeAcks atomic.Int32
	cliLink.SetOnWrite(func(raw []byte) {
		var pf packet.ParsedFrame
		if packet.ParseFrame(raw, false, &pf) == nil && pf.Flags == packet.FlagACK && len(pf.Payload) == 0 && pf.Ack == curRcvNxt {
			challengeAcks.Add(1)
		}
	})

	srvTpl := packet.NewHeaderTemplate(net.HardwareAddr(srvEnv.LocalMAC[:]), net.HardwareAddr(cliEnv.LocalMAC[:]), srvEnv.LocalIP, cliEnv.LocalIP, 443, cli.localPort)
	var rstFrame [packet.MaxFrameSize]byte

	// 1. Inject in-window non-exact RST (seq = rcvNxt + 100) -> MUST NOT close, MUST send Challenge ACK.
	rn := srvTpl.BuildRST(rstFrame[:], curRcvNxt+100, 0, 10)
	cliLink.Inject(rstFrame[:rn])
	time.Sleep(30 * time.Millisecond)

	select {
	case <-cli.Done():
		t.Fatal("in-window non-exact RST must NOT close ClientConn (RFC 5961)")
	default:
	}
	if challengeAcks.Load() != 1 {
		t.Errorf("challengeAcks = %d, want 1", challengeAcks.Load())
	}

	// 2. Burst of 10 spoofed in-window RSTs -> rate-limited Challenge ACK, connection stays alive.
	for i := uint32(1); i <= 10; i++ {
		rn = srvTpl.BuildRST(rstFrame[:], curRcvNxt+200+i*10, 0, uint16(10+i))
		cliLink.Inject(rstFrame[:rn])
	}
	time.Sleep(15 * time.Millisecond)
	select {
	case <-cli.Done():
		t.Fatal("burst of non-exact RSTs must NOT close ClientConn")
	default:
	}
	if got := challengeAcks.Load(); got > 2 {
		t.Errorf("challenge ACK rate limit ineffective: got %d ACKs for 10 immediate RSTs", got)
	}

	// 3. Out-of-window RST -> silently dropped (no additional Challenge ACK).
	before := challengeAcks.Load()
	rn = srvTpl.BuildRST(rstFrame[:], curRcvNxt+cli.winTrack.windowBytes()+4096, 0, 50)
	cliLink.Inject(rstFrame[:rn])
	time.Sleep(30 * time.Millisecond)
	if challengeAcks.Load() != before {
		t.Errorf("out-of-window RST should not trigger Challenge ACK")
	}

	// Verify data still flows cleanly.
	if _, err := cli.WriteTo([]byte("after-spoofed-rsts"), cli.RemoteAddr()); err != nil {
		t.Fatalf("WriteTo after spoofed RSTs: %v", err)
	}
	n, _, err = srv.ReadFrom(buf)
	if err != nil || string(buf[:n]) != "after-spoofed-rsts" {
		t.Fatalf("expected after-spoofed-rsts, got %q %v", buf[:n], err)
	}

	// 4. Exact RST (seq == rcvNxt) -> MUST close immediately.
	rn = srvTpl.BuildRST(rstFrame[:], curRcvNxt, 0, 99)
	cliLink.Inject(rstFrame[:rn])
	select {
	case <-cli.Done():
	case <-time.After(time.Second):
		t.Fatal("exact RST (seq == rcvNxt) did not close ClientConn")
	}
}

func TestRFC5961SYNSentRSTValidation(t *testing.T) {
	cliLink, srvLink := rawlink.NewMockPair()
	defer cliLink.Close()
	defer srvLink.Close()
	cliEnv, srvEnv := testEnvs()

	initC := uint32(0x12345678)
	var sawSYN atomic.Bool
	var clientPort atomic.Uint32
	srvLink.SetOnWrite(nil)

	// Respond to SYN: first inject a forged RST with wrong ACK (must be ignored),
	// then inject a genuine RST|ACK with ack == isnC+1 (must abort DialClient).
	go func() {
		var pf packet.ParsedFrame
		for {
			raw, err := srvLink.ZeroCopyReadPacketData()
			if err != nil {
				return
			}
			if packet.ParseFrame(raw, true, &pf) != nil || pf.Flags != packet.FlagSYN {
				continue
			}
			if sawSYN.Swap(true) {
				continue
			}
			clientPort.Store(uint32(pf.SrcPort))
			tpl := packet.NewHeaderTemplate(net.HardwareAddr(srvEnv.LocalMAC[:]), net.HardwareAddr(cliEnv.LocalMAC[:]), srvEnv.LocalIP, cliEnv.LocalIP, 443, pf.SrcPort)
			var frame [packet.MaxFrameSize]byte

			// Spoofed RST with wrong ACK -> must be ignored.
			n := tpl.BuildRST(frame[:], 777, initC+99, 1)
			cliLink.Inject(frame[:n])
			time.Sleep(40 * time.Millisecond)

			// Valid RFC 5961 SYN-SENT RST|ACK with ack == isnC+1 -> aborts dial.
			n = tpl.BuildRST(frame[:], 778, initC+1, 2)
			cliLink.Inject(frame[:n])
			return
		}
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	start := time.Now()
	_, err := DialClient(ctx, cliLink, ClientConfig{
		Env: cliEnv, ServerIP: srvEnv.LocalIP, ServerPort: 443, PSK: []byte("psk"),
		VerifyChecksum: true, InitialSeq: &initC, HandshakeTimeout: 2 * time.Second,
	})
	if err == nil {
		t.Fatal("expected DialClient to fail on valid SYN-SENT RST|ACK")
	}
	if time.Since(start) < 35*time.Millisecond {
		t.Errorf("DialClient aborted too early (%v); spoofed RST with wrong ACK may have been accepted", time.Since(start))
	}
	if time.Since(start) > time.Second {
		t.Errorf("DialClient timed out instead of aborting on valid SYN-SENT RST|ACK (%v)", time.Since(start))
	}
}

func TestOSStackHeaderRealismV4AndV6(t *testing.T) {
	for _, tc := range []struct {
		name        string
		isV6        bool
		fingerprint string
		wantTTL     uint8
		wantScale   int8
		wantSYNWin  uint16
		wantTS      bool
	}{
		{"v4-chrome-windows", false, "chrome", 128, 8, packet.LinuxSYNWindowV4, false},
		{"v4-safari-darwin", false, "safari", 64, 6, 65535, true},
		{"v6-chrome-windows", true, "chrome", 128, 8, packet.LinuxSYNWindowV6, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cliLink, srvLink := rawlink.NewMockPair()
			defer cliLink.Close()
			defer srvLink.Close()

			var cliEnv, srvEnv rawlink.NetEnv
			if tc.isV6 {
				cliEnv, srvEnv = testEnvsV6()
			} else {
				cliEnv, srvEnv = testEnvs()
			}

			var mu sync.Mutex
			var synRaw, synAckRaw []byte
			cliLink.SetOnWrite(func(raw []byte) {
				var pf packet.ParsedFrame
				if packet.ParseFrame(raw, true, &pf) == nil && pf.Flags == packet.FlagSYN {
					mu.Lock()
					if synRaw == nil {
						synRaw = append([]byte(nil), raw...)
					}
					mu.Unlock()
				}
			})
			srvLink.SetOnWrite(func(raw []byte) {
				var pf packet.ParsedFrame
				if packet.ParseFrame(raw, true, &pf) == nil && pf.Flags == (packet.FlagSYN|packet.FlagACK) {
					mu.Lock()
					if synAckRaw == nil {
						synAckRaw = append([]byte(nil), raw...)
					}
					mu.Unlock()
				}
			})

			srv, err := ListenServer(srvLink, ServerConfig{
				Env: srvEnv, ListenPort: 443, PSK: []byte("psk"), VerifyChecksum: true,
			})
			if err != nil {
				t.Fatalf("ListenServer: %v", err)
			}
			defer srv.Close()

			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			cli, err := DialClient(ctx, cliLink, ClientConfig{
				Env: cliEnv, ServerIP: srvEnv.LocalIP, ServerPort: 443, PSK: []byte("psk"),
				TLS:            crypto.TLSOptions{Fingerprint: tc.fingerprint},
				VerifyChecksum: true,
			})
			if err != nil {
				t.Fatalf("DialClient: %v", err)
			}
			defer cli.Close()

			mu.Lock()
			cSYN := synRaw
			sSYNACK := synAckRaw
			mu.Unlock()
			if len(cSYN) == 0 || len(sSYNACK) == 0 {
				t.Fatalf("missing SYN (%dB) or SYN-ACK (%dB)", len(cSYN), len(sSYNACK))
			}

			// Verify client SYN TTL, window, and options.
			var cParsed, sParsed packet.ParsedFrame
			if err := packet.ParseFrame(cSYN, true, &cParsed); err != nil {
				t.Fatalf("ParseFrame(SYN): %v", err)
			}
			var gotClientTTL uint8
			if tc.isV6 {
				gotClientTTL = cSYN[21]
			} else {
				gotClientTTL = cSYN[22]
			}
			if gotClientTTL != tc.wantTTL {
				t.Errorf("client SYN TTL = %d, want %d", gotClientTTL, tc.wantTTL)
			}
			if cParsed.Window != tc.wantSYNWin {
				t.Errorf("client SYN Window = %d, want %d", cParsed.Window, tc.wantSYNWin)
			}
			cOffer := packet.ParseTCPOptions(cParsed.Options)
			if cOffer.Scale != tc.wantScale || !cOffer.SACK || cOffer.TS != tc.wantTS {
				t.Errorf("client SYN offer = %+v, want Scale=%d SACK=true TS=%v", cOffer, tc.wantScale, tc.wantTS)
			}

			// Verify server SYN-ACK Linux fingerprint: TTL=64, IPv4 ID=0, Linux window & option order.
			if err := packet.ParseFrame(sSYNACK, true, &sParsed); err != nil {
				t.Fatalf("ParseFrame(SYN-ACK): %v", err)
			}
			var gotSrvTTL uint8
			if tc.isV6 {
				gotSrvTTL = sSYNACK[21]
				if sParsed.Window != packet.LinuxSYNWindowV6 {
					t.Errorf("server IPv6 SYN-ACK window = %d, want %d", sParsed.Window, packet.LinuxSYNWindowV6)
				}
			} else {
				gotSrvTTL = sSYNACK[22]
				ipID := binary.BigEndian.Uint16(sSYNACK[18:20])
				if ipID != 0 {
					t.Errorf("server IPv4 SYN-ACK IP ID = %d, want 0 (Linux kernel behavior)", ipID)
				}
				if sParsed.Window != packet.LinuxSYNWindowV4 {
					t.Errorf("server IPv4 SYN-ACK window = %d, want %d", sParsed.Window, packet.LinuxSYNWindowV4)
				}
			}
			if gotSrvTTL != 64 {
				t.Errorf("server SYN-ACK TTL = %d, want 64", gotSrvTTL)
			}
			sOffer := packet.ParseTCPOptions(sParsed.Options)
			if sOffer.Scale != 7 || !sOffer.SACK || sOffer.TS != tc.wantTS {
				t.Errorf("server SYN-ACK offer = %+v, want Scale=7 SACK=true TS=%v", sOffer, tc.wantTS)
			}
			if tc.wantTS {
				// Verify Linux TS SYN-ACK options order (20B): MSS(4B), SACKPerm(2B), TS(10B), NOP,WScale(4B)
				if len(sParsed.Options) != 20 || sParsed.Options[0] != 2 || sParsed.Options[4] != 4 || sParsed.Options[6] != 8 || sParsed.Options[17] != 3 {
					t.Errorf("server TS SYN-ACK options not in Linux order: %x", sParsed.Options)
				}
				if sOffer.TSEcr != cOffer.TSVal {
					t.Errorf("server SYN-ACK TSecr=%d, want client TSval=%d", sOffer.TSEcr, cOffer.TSVal)
				}
			} else {
				// Verify Linux SYN-ACK options order (12B): MSS (4B), NOP,NOP,SACKPerm (4B), NOP,WScale (4B)
				if len(sParsed.Options) != 12 || sParsed.Options[0] != 2 || sParsed.Options[6] != 4 || sParsed.Options[9] != 3 {
					t.Errorf("server SYN-ACK options not in Linux order: %x", sParsed.Options)
				}
			}
		})
	}
}

func TestServerSYNACKEchoesOnlyOfferedOptions(t *testing.T) {
	cliLink, srvLink := rawlink.NewMockPair()
	defer cliLink.Close()
	defer srvLink.Close()
	cliEnv, srvEnv := testEnvs()

	srv, err := ListenServer(srvLink, ServerConfig{
		Env: srvEnv, ListenPort: 443, PSK: []byte("psk"), VerifyChecksum: true,
	})
	if err != nil {
		t.Fatalf("ListenServer: %v", err)
	}
	defer srv.Close()

	// Send a bare SYN with ONLY MSS (no SACK, no WScale).
	tpl := packet.NewHeaderTemplate(cliEnv.LocalMAC[:], srvEnv.LocalMAC[:], cliEnv.LocalIP, srvEnv.LocalIP, 43210, 443)
	var synBuf [packet.MaxFrameSize]byte
	mssOnly := []byte{0x02, 0x04, 0x05, 0xB4}
	n := tpl.BuildSYNWithOpts(synBuf[:], 1000, 64240, mssOnly, 1)
	if err := cliLink.WritePacketData(synBuf[:n]); err != nil {
		t.Fatalf("WritePacketData: %v", err)
	}

	raw, err := cliLink.ZeroCopyReadPacketData()
	if err != nil {
		t.Fatalf("ReadPacketData: %v", err)
	}
	var pf packet.ParsedFrame
	if err := packet.ParseFrame(raw, true, &pf); err != nil {
		t.Fatalf("ParseFrame: %v", err)
	}
	offer := packet.ParseTCPOptions(pf.Options)
	if offer.MSS != 1460 || offer.SACK || offer.Scale != -1 {
		t.Errorf("server SYN-ACK should echo only MSS, got %+v (raw opts=%x)", offer, pf.Options)
	}
}

func TestTCPWindowAutoTuningGrowth(t *testing.T) {
	var wt tcpWindowTracker
	wt.init(64128, 3<<20, 7)

	initialBytes := wt.windowBytes()
	if initialBytes != 64128 {
		t.Fatalf("initial windowBytes = %d, want 64128", initialBytes)
	}
	w0 := wt.advertise(0, 1024, 0)
	if w0 == 0 || w0 > 600 {
		t.Fatalf("initial scaled window = %d, want ~501", w0)
	}

	// Simulate receiving 2 MiB of data -> window should auto-tune smoothly up to 3 MiB.
	for i := 0; i < 1600; i++ {
		wt.onRecv(1350)
	}
	if got := wt.windowBytes(); got != 3<<20 {
		t.Errorf("auto-tuned windowBytes = %d, want %d", got, 3<<20)
	}
	w1 := wt.advertise(0, 1024, 1000)
	if w1 <= w0 {
		t.Errorf("expected scaled window to grow: w0=%d, w1=%d", w0, w1)
	}

	// Without peer WScale, window must clamp to <= 65535.
	var noScale tcpWindowTracker
	noScale.init(262656, 16<<20, 8)
	noScale.setNegotiatedScale(8, -1)
	if noScale.windowBytes() > 65535 {
		t.Errorf("unscaled windowBytes = %d, want <= 65535", noScale.windowBytes())
	}
}

func TestTLSFlightProfileEndToEnd(t *testing.T) {
	cliLink, srvLink := rawlink.NewMockPair()
	defer cliLink.Close()
	defer srvLink.Close()
	cliEnv, srvEnv := testEnvs()

	srv, err := ListenServer(srvLink, ServerConfig{
		Env: srvEnv, ListenPort: 443, PSK: []byte("tls-profile-psk"), Cipher: "aes-128-gcm",
		TLS:            crypto.TLSOptions{Enabled: true, ServerNames: []string{"www.microsoft.com"}},
		VerifyChecksum: true,
	})
	if err != nil {
		t.Fatalf("ListenServer: %v", err)
	}
	defer srv.Close()

	srv.SetTLSFlights([]crypto.TLSFlightProfile{{
		CipherSuite: 0x1301,
		HasCCS:      true,
		RecordSizes: []int{888, 1234, 567},
	}})
	if srv.TLSFlightCount() != 1 {
		t.Fatalf("TLSFlightCount = %d, want 1", srv.TLSFlightCount())
	}

	var mu sync.Mutex
	var authSegs [][]byte
	srvLink.SetOnWrite(func(raw []byte) {
		var pf packet.ParsedFrame
		if packet.ParseFrame(raw, false, &pf) == nil && len(pf.Payload) > 0 {
			mu.Lock()
			if len(authSegs) < 4 {
				authSegs = append(authSegs, append([]byte(nil), pf.Payload...))
			}
			mu.Unlock()
		}
	})

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	cli, err := DialClient(ctx, cliLink, ClientConfig{
		Env: cliEnv, ServerIP: srvEnv.LocalIP, ServerPort: 443, PSK: []byte("tls-profile-psk"), Cipher: "aes-128-gcm",
		TLS:            crypto.TLSOptions{Enabled: true, SNI: "www.microsoft.com", Fingerprint: "chrome"},
		VerifyChecksum: true,
	})
	if err != nil {
		t.Fatalf("DialClient: %v", err)
	}
	defer cli.Close()

	// Verify bidirectional data flows cleanly after sampled TLS handshake.
	msg := bytes.Repeat([]byte{0x77}, 1024)
	if _, err := cli.WriteTo(msg, cli.RemoteAddr()); err != nil {
		t.Fatalf("WriteTo: %v", err)
	}
	buf := make([]byte, 1600)
	n, from, err := srv.ReadFrom(buf)
	if err != nil || !bytes.Equal(buf[:n], msg) {
		t.Fatalf("srv.ReadFrom mismatch: n=%d err=%v", n, err)
	}
	if _, err := srv.WriteTo(msg, from); err != nil {
		t.Fatalf("srv.WriteTo: %v", err)
	}
	n, _, err = cli.ReadFrom(buf)
	if err != nil || !bytes.Equal(buf[:n], msg) {
		t.Fatalf("cli.ReadFrom mismatch: n=%d err=%v", n, err)
	}

	// Verify ServerHello flight carried our exact sampled record lengths [888, 1234, 567].
	mu.Lock()
	var full bytes.Buffer
	for _, s := range authSegs {
		full.Write(s)
	}
	mu.Unlock()
	raw := full.Bytes()
	var appLens []int
	for len(raw) >= 5 && len(appLens) < 3 {
		rt := raw[0]
		rl := int(binary.BigEndian.Uint16(raw[3:5]))
		if 5+rl > len(raw) {
			break
		}
		if rt == crypto.TLSRecordAppData {
			appLens = append(appLens, rl)
		}
		raw = raw[5+rl:]
	}
	want := []int{888, 1234, 567}
	if len(appLens) != len(want) || appLens[0] != want[0] || appLens[1] != want[1] || appLens[2] != want[2] {
		t.Errorf("observed AppData record lengths = %v, want %v", appLens, want)
	}
}

type mssClampLink struct {
	rawlink.RawLink
	clampMSS uint16
}

func (l *mssClampLink) WritePacketData(data []byte) error {
	cp := append([]byte(nil), data...)
	var pf packet.ParsedFrame
	if packet.ParseFrame(cp, false, &pf) == nil && pf.SrcIP.Is4() && (pf.Flags&packet.FlagSYN) != 0 && len(pf.Options) >= 4 {
		// Ethernet(14) + IPv4(20) -> TCP header at 34, options at 54.
		if len(cp) >= 58 && cp[54] == 2 && cp[55] == 4 {
			binary.BigEndian.PutUint16(cp[56:58], l.clampMSS)
			cp[50] = 0
			cp[51] = 0
			pseudo := packet.PseudoHeaderSumAddr(pf.SrcIP, pf.DstIP, 6)
			csum := packet.TCPChecksum(pseudo, cp[34:])
			binary.BigEndian.PutUint16(cp[50:52], csum)
		}
	}
	return l.RawLink.WritePacketData(cp)
}

func TestPassiveSYNACKMSSClamping(t *testing.T) {
	cliLinkRaw, srvLinkRaw := rawlink.NewMockPair()
	defer cliLinkRaw.Close()
	defer srvLinkRaw.Close()
	cliLink := &mssClampLink{RawLink: cliLinkRaw, clampMSS: 1360}
	srvLink := &mssClampLink{RawLink: srvLinkRaw, clampMSS: 1360}
	cliEnv, srvEnv := testEnvs()

	srv, err := ListenServer(srvLink, ServerConfig{
		Env: srvEnv, ListenPort: 443, PSK: []byte("mss-clamp-psk"), Cipher: "aes-128-gcm",
		TLS:            crypto.TLSOptions{Enabled: true, ServerNames: []string{"www.microsoft.com"}},
		VerifyChecksum: true,
	})
	if err != nil {
		t.Fatalf("ListenServer: %v", err)
	}
	defer srv.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	cli, err := DialClient(ctx, cliLink, ClientConfig{
		Env: cliEnv, ServerIP: srvEnv.LocalIP, ServerPort: 443, PSK: []byte("mss-clamp-psk"), Cipher: "aes-128-gcm",
		TLS:            crypto.TLSOptions{Enabled: true, SNI: "www.microsoft.com", Fingerprint: "chrome"},
		VerifyChecksum: true,
	})
	if err != nil {
		t.Fatalf("DialClient: %v", err)
	}
	defer cli.Close()

	if got := cli.PeerMSS(); got != 1360 {
		t.Fatalf("client PeerMSS = %d, want 1360", got)
	}
	wantMTU := 1360 - (packet.TLSDataHeaderLen + packet.AEADTagLen) - 10 - 1 // 1320 (v2 1B envelope)
	if got := cli.SafeKCPMTU(true); got != wantMTU {
		t.Fatalf("client SafeKCPMTU(true) = %d, want %d", got, wantMTU)
	}
	if got := srv.PeerMSS(cli.LocalAddr()); got != 1360 {
		t.Fatalf("server PeerMSS = %d, want 1360", got)
	}
	if got := srv.SafeKCPMTU(cli.LocalAddr(), true); got != wantMTU {
		t.Fatalf("server SafeKCPMTU(true) = %d, want %d", got, wantMTU)
	}
}

func TestEphemeralPortSafariZeroIPIDMSSAndServerIPIDContinuity(t *testing.T) {
	cliLink, srvLink := rawlink.NewMockPair()
	defer cliLink.Close()
	defer srvLink.Close()
	cliEnv, srvEnv := testEnvs()

	var mu sync.Mutex
	var cliFrames [][]byte
	var srvFrames [][]byte
	cliLink.SetOnWrite(func(raw []byte) {
		mu.Lock()
		cliFrames = append(cliFrames, append([]byte(nil), raw...))
		mu.Unlock()
	})
	srvLink.SetOnWrite(func(raw []byte) {
		mu.Lock()
		srvFrames = append(srvFrames, append([]byte(nil), raw...))
		mu.Unlock()
	})

	srv, err := ListenServer(srvLink, ServerConfig{
		Env: srvEnv, ListenPort: 443, PSK: []byte("fp-audit-psk"), Cipher: "aes-128-gcm",
		TLS:            crypto.TLSOptions{Enabled: true, ServerNames: []string{"www.microsoft.com"}},
		VerifyChecksum: true,
	})
	if err != nil {
		t.Fatalf("ListenServer: %v", err)
	}
	defer srv.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	cli, err := DialClient(ctx, cliLink, ClientConfig{
		Env: cliEnv, ServerIP: srvEnv.LocalIP, ServerPort: 443, PSK: []byte("fp-audit-psk"), Cipher: "aes-128-gcm",
		TLS:            crypto.TLSOptions{Enabled: true, SNI: "www.microsoft.com", Fingerprint: "safari"},
		VerifyChecksum: true,
	})
	if err != nil {
		t.Fatalf("DialClient: %v", err)
	}
	defer cli.Close()

	// 1. Ephemeral port must fall in IANA / Windows / macOS range [49152, 65535].
	cliPort := cli.LocalAddr().(*PeerAddr).Port
	if cliPort < 49152 {
		t.Fatalf("client ephemeral port = %d, want >= 49152", cliPort)
	}

	// 2. Safari WriteTo and WriteBatch frames must keep IPv4 ID == 0.
	if _, err := cli.WriteTo([]byte("safari-single"), cli.RemoteAddr()); err != nil {
		t.Fatalf("WriteTo: %v", err)
	}
	msgs := []ipv4.Message{
		{Buffers: [][]byte{bytes.Repeat([]byte("A"), 1200)}},
		{Buffers: [][]byte{bytes.Repeat([]byte("B"), 1200)}},
		{Buffers: [][]byte{bytes.Repeat([]byte("C"), 1200)}},
		{Buffers: [][]byte{bytes.Repeat([]byte("D"), 1200)}},
	}
	if n, err := cli.WriteBatch(msgs, 0); err != nil || n != len(msgs) {
		t.Fatalf("WriteBatch: n=%d err=%v", n, err)
	}
	buf := make([]byte, 1600)
	for i := 0; i < 5; i++ {
		_ = srv.SetReadDeadline(time.Now().Add(2 * time.Second))
		if _, _, err := srv.ReadFrom(buf); err != nil {
			t.Fatalf("srv.ReadFrom(%d): %v", i, err)
		}
	}

	mu.Lock()
	cFrames := append([][]byte(nil), cliFrames...)
	sFrames := append([][]byte(nil), srvFrames...)
	mu.Unlock()

	var firstCHSegLen int
	for i, raw := range cFrames {
		if len(raw) < 34 {
			continue
		}
		if ipID := binary.BigEndian.Uint16(raw[18:20]); ipID != 0 {
			t.Fatalf("safari client frame[%d] IPv4 ID = %d, want 0", i, ipID)
		}
		var pf packet.ParsedFrame
		if packet.ParseFrame(raw, false, &pf) == nil && firstCHSegLen == 0 && len(pf.Payload) > 0 {
			firstCHSegLen = len(pf.Payload)
		}
	}
	// 3. Safari negotiates 12-byte RFC 7323 Timestamps, so ClientHello first segment uses MSS-12=1448 (1500B wire MTU).
	wantFirstSeg := packet.MaxTCPPayload - 12
	if firstCHSegLen != wantFirstSeg {
		t.Fatalf("ClientHello first segment len = %d, want %d (MSS-12 with TS)", firstCHSegLen, wantFirstSeg)
	}

	// 4. Server mid-flight ACK IP ID -> ServerHello IP ID must advance sequentially by +1.
	var ackID, shID uint16
	var gotAck, gotSH bool
	for _, raw := range sFrames {
		var pf packet.ParsedFrame
		if packet.ParseFrame(raw, false, &pf) != nil {
			continue
		}
		if (pf.Flags & packet.FlagSYN) != 0 {
			continue
		}
		id := binary.BigEndian.Uint16(raw[18:20])
		if !gotAck && pf.Flags == packet.FlagACK && len(pf.Payload) == 0 {
			ackID = id
			gotAck = true
		} else if gotAck && !gotSH && len(pf.Payload) > 0 {
			shID = id
			gotSH = true
			break
		}
	}
	if !gotAck || !gotSH {
		t.Fatalf("missing server mid-flight ACK (%v) or ServerHello (%v)", gotAck, gotSH)
	}
	if shID != ackID+1 {
		t.Fatalf("server IP ID discontinuity: mid-ACK=%d ServerHello=%d (want %d)", ackID, shID, ackID+1)
	}
}

func TestFallbackMSSSegmentation(t *testing.T) {
	cliLink, srvLink := rawlink.NewMockPair()
	defer cliLink.Close()
	defer srvLink.Close()
	cliEnv, srvEnv := testEnvs()

	srv, err := ListenServer(srvLink, ServerConfig{
		Env: srvEnv, ListenPort: 443, PSK: []byte("fb-mss-psk"), VerifyChecksum: true,
	})
	if err != nil {
		t.Fatalf("ListenServer: %v", err)
	}
	defer srv.Close()

	tpl := packet.NewHeaderTemplate(net.HardwareAddr(srvEnv.LocalMAC[:]), net.HardwareAddr(cliEnv.LocalMAC[:]), srvEnv.LocalIP, cliEnv.LocalIP, 443, 55000)
	fp := &fallbackPeer{
		tpl:     tpl,
		sndNxt:  100,
		rcvNxt:  200,
		peerMSS: 1460,
	}
	fp.winTrack.init(serverProfileLinux.initWindow(false), serverProfileLinux.maxWin, serverProfileLinux.wscale)

	srv.sendFallbackData(fp, make([]byte, 2000))
	raw1, err := cliLink.ZeroCopyReadPacketData()
	if err != nil {
		t.Fatalf("read seg1: %v", err)
	}
	var pf1 packet.ParsedFrame
	if err := packet.ParseFrame(raw1, true, &pf1); err != nil {
		t.Fatalf("ParseFrame seg1: %v", err)
	}
	if len(pf1.Payload) != 1460 {
		t.Fatalf("fallback seg1 len = %d, want 1460", len(pf1.Payload))
	}
	raw2, err := cliLink.ZeroCopyReadPacketData()
	if err != nil {
		t.Fatalf("read seg2: %v", err)
	}
	var pf2 packet.ParsedFrame
	if err := packet.ParseFrame(raw2, true, &pf2); err != nil {
		t.Fatalf("ParseFrame seg2: %v", err)
	}
	if len(pf2.Payload) != 540 {
		t.Fatalf("fallback seg2 len = %d, want 540", len(pf2.Payload))
	}
}
