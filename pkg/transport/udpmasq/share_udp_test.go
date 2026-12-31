package udpmasq

import (
	"crypto/rand"
	"net"
	"net/netip"
	"testing"
	"time"
)

func TestHandleSharedUDPPacketAuthAndPass(t *testing.T) {
	psk := []byte("test-shared-udp-psk-123456")
	srv, err := ListenServer(ServerConfig{
		ListenIP:   netip.MustParseAddr("127.0.0.1"),
		ListenPort: 0,
		PSK:        psk,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()

	src := &net.UDPAddr{IP: net.ParseIP("198.51.100.10"), Port: 54321}
	localIP := netip.MustParseAddr("203.0.113.10")

	// Non-kot / random UDP payload must pass immediately with MarkSharePass.
	garbage := []byte{0x40, 0x01, 0x02, 0x03, 0x04, 0x05}
	if got := srv.HandleSharedUDPPacket(src, localIP, 443, garbage, 0); got != ShareUDPPassMark {
		t.Fatalf("garbage payload outcome = %v, want ShareUDPPassMark", got)
	}

	// Authentic fragmented ClientHello: earlier fragment(s) return ShareUDPPass,
	// final fragment authenticates and returns ShareUDPConsumeMark.
	var dcid [dcidLen]byte
	_, _ = rand.Read(dcid[:])
	flight, _, _, _, err := buildQUICClientInitialFlight(psk, dcid[:], nil, cipherIDAES128GCM, "www.microsoft.com", "chrome", false, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	for i, dg := range flight {
		got := srv.HandleSharedUDPPacket(src, localIP, 443, dg, 0)
		if i < len(flight)-1 {
			if got != ShareUDPPass {
				t.Fatalf("fragment %d/%d outcome = %v, want ShareUDPPass", i+1, len(flight), got)
			}
		} else if got != ShareUDPConsumeMark {
			t.Fatalf("final fragment outcome = %v, want ShareUDPConsumeMark", got)
		}
	}

	// Verify peer was registered and bound to shared port 443.
	srv.mu.RLock()
	peer := srv.byStable[src.String()]
	srv.mu.RUnlock()
	if peer == nil || peer.sharedDstPort.Load() != 443 || peer.txSock.Load() != nil {
		t.Fatalf("expected shared peer registered on port 443 with nil txSock, got peer=%v", peer)
	}

	// On an already-hijacked kot flow (pktMark == shareHijackMark), a corrupted
	// short-header packet or expired Initial retransmit must return ShareUDPConsume
	// rather than ShareUDPPassMark (which would flip conntrack ct mark to PASS and
	// permanently blackhole the live session to the co-hosted web service).
	corruptShort := make([]byte, shortHdrLen+aeadTagLen+8)
	corruptShort[0] = 0x40
	copy(corruptShort[1:1+dcidLen], peer.dcid[:])
	if got := srv.HandleSharedUDPPacket(src, localIP, 443, corruptShort, shareHijackMark); got != ShareUDPConsume {
		t.Fatalf("corrupt short packet on hijacked flow = %v, want ShareUDPConsume", got)
	}
	if got := srv.HandleSharedUDPPacket(src, localIP, 443, garbage, shareHijackMark); got != ShareUDPConsume {
		t.Fatalf("unmatched packet on hijacked flow = %v, want ShareUDPConsume", got)
	}
	// Expire initRespCache and replay Initial on already-hijacked flow.
	srv.initRespMu.Lock()
	clear(srv.initRespCache)
	srv.initRespMu.Unlock()
	for _, dg := range flight {
		if got := srv.HandleSharedUDPPacket(src, localIP, 443, dg, shareHijackMark); got != ShareUDPConsume {
			t.Fatalf("stale Initial retransmit on hijacked flow = %v, want ShareUDPConsume", got)
		}
	}
}
