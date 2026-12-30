package faketcp

import (
	"encoding/binary"
	"io"
	"net"
	"net/netip"
	"testing"
	"time"

	"kot/internal/crypto"
	"kot/internal/packet"
	"kot/internal/rawlink"
)

type discardRawLink struct{}

func (discardRawLink) ZeroCopyReadPacketData() ([]byte, error) { return nil, io.EOF }
func (discardRawLink) WritePacketData([]byte) error            { return nil }
func (discardRawLink) Close() error                            { return nil }

func FuzzFallbackIngest(f *testing.F) {
	// Seed: sequences of (seqOffset int16, flags byte, payloadLen byte, payload...)
	f.Add(uint32(1000), []byte{0, 0, 0, 4, 'G', 'E', 'T', ' ', 0, 4, 1, 2, '/', '\n'})
	f.Add(uint32(0xFFFFFFF8), []byte{0, 8, 0, 4, 'b', 'b', 'b', 'b', 0, 0, 0, 8, 'a', 'a', 'a', 'a', 'a', 'a', 'a', 'a'})
	f.Add(uint32(500), []byte{0, 10, 1, 0})

	f.Fuzz(func(t *testing.T, initSeq uint32, script []byte) {
		fp := &fallbackPeer{
			rcvNxt: initSeq,
			ooo:    make(map[uint32][]byte, 4),
		}
		cur := script
		for len(cur) >= 4 {
			off := int16(binary.BigEndian.Uint16(cur[0:2]))
			hasFIN := (cur[2] & 1) != 0
			plen := int(cur[3])
			cur = cur[4:]
			if plen > len(cur) {
				plen = len(cur)
			}
			payload := cur[:plen]
			cur = cur[plen:]

			seq := initSeq + uint32(int32(off))
			_, _ = fp.ingestLocked(seq, payload, hasFIN)
			if len(fp.ooo) > maxFallbackOOO {
				t.Fatalf("ooo map exceeded cap: %d > %d", len(fp.ooo), maxFallbackOOO)
			}
		}
	})
}

func FuzzClientHelloReassembly(f *testing.F) {
	psk := []byte("fuzz-ch-reasm-psk")
	opts := crypto.TLSOptions{Enabled: true, SNI: "www.example.com", Fingerprint: "chrome"}
	if _, ch, err := crypto.NewTLSClientHandshake(psk, 1000, 2000, opts); err == nil && len(ch) > 200 {
		// In-order 2-segment seed
		var s1 []byte
		addSeg := func(dst *[]byte, off int16, chunk []byte) {
			for len(chunk) > 0 {
				n := len(chunk)
				if n > 200 {
					n = 200
				}
				var h [3]byte
				binary.BigEndian.PutUint16(h[0:2], uint16(off))
				h[2] = uint8(n)
				*dst = append(*dst, h[:]...)
				*dst = append(*dst, chunk[:n]...)
				off += int16(n)
				chunk = chunk[n:]
			}
		}
		addSeg(&s1, 0, ch[:len(ch)/2])
		addSeg(&s1, int16(len(ch)/2), ch[len(ch)/2:])
		f.Add(uint32(1000), s1)

		// Out-of-order seed (tail before head)
		var s2 []byte
		addSeg(&s2, int16(len(ch)/2), ch[len(ch)/2:])
		addSeg(&s2, 0, ch[:len(ch)/2])
		f.Add(uint32(0xFFFFFE00), s2)
	}
	f.Add(uint32(1), []byte{0, 0, 5, 0x16, 0x03, 0x01, 0x00, 0x50})

	f.Fuzz(func(t *testing.T, isnC uint32, script []byte) {
		pe := &pendingEntry{isnC: isnC}
		cur := script
		for steps := 0; steps < 64 && len(cur) >= 3; steps++ {
			off := int16(binary.BigEndian.Uint16(cur[0:2]))
			plen := int(cur[2])
			cur = cur[3:]
			if plen > len(cur) {
				plen = len(cur)
			}
			payload := cur[:plen]
			cur = cur[plen:]

			seq := isnC + 1 + uint32(int32(off))
			_, _, _, _, _ = pe.ingestTLSClientHello(seq, payload)
			if len(pe.chReasm.buf) > maxPendingTLSClientHello {
				t.Fatalf("chBuf len %d > max %d", len(pe.chReasm.buf), maxPendingTLSClientHello)
			}
			if len(pe.chReasm.ooo) > maxPendingTLSOOO {
				t.Fatalf("chOOO len %d > max %d", len(pe.chReasm.ooo), maxPendingTLSOOO)
			}
		}
	})
}

func FuzzServerHelloReassembly(f *testing.F) {
	psk := []byte("fuzz-sh-reasm-psk")
	opts := crypto.TLSOptions{Enabled: true, SNI: "www.example.com", ServerNames: []string{"www.example.com"}, Fingerprint: "chrome"}
	if _, ch, err := crypto.NewTLSClientHandshake(psk, 1000, 2000, opts); err == nil {
		if sh, _, err := crypto.ServerHandleTLSClientHello(psk, 1000, 2000, ch, crypto.CipherAuto, opts); err == nil && len(sh) > 200 {
			recLen := 5 + int(binary.BigEndian.Uint16(sh[3:5]))
			if recLen > len(sh) {
				recLen = len(sh)
			}
			shRec := sh[:recLen]
			addSeg := func(dst *[]byte, off int16, chunk []byte) {
				for len(chunk) > 0 {
					n := len(chunk)
					if n > 200 {
						n = 200
					}
					var h [3]byte
					binary.BigEndian.PutUint16(h[0:2], uint16(off))
					h[2] = uint8(n)
					*dst = append(*dst, h[:]...)
					*dst = append(*dst, chunk[:n]...)
					off += int16(n)
					chunk = chunk[n:]
				}
			}
			var s1, s2 []byte
			addSeg(&s1, 0, shRec[:len(shRec)/2])
			addSeg(&s1, int16(len(shRec)/2), shRec[len(shRec)/2:])
			f.Add(uint32(2000), s1)
			addSeg(&s2, int16(len(shRec)/2), shRec[len(shRec)/2:])
			addSeg(&s2, 0, shRec[:len(shRec)/2])
			f.Add(uint32(0xFFFFFE00), s2)
		}
	}
	f.Add(uint32(10), []byte{0, 0, 5, 0x16, 0x03, 0x03, 0x04, 0x00})

	f.Fuzz(func(t *testing.T, isnS uint32, script []byte) {
		cli := &ClientConn{isnS: isnS}
		cur := script
		for steps := 0; steps < 64 && len(cur) >= 3; steps++ {
			off := int16(binary.BigEndian.Uint16(cur[0:2]))
			plen := int(cur[2])
			cur = cur[3:]
			if plen > len(cur) {
				plen = len(cur)
			}
			payload := cur[:plen]
			cur = cur[plen:]

			seq := isnS + 1 + uint32(int32(off))
			_, _, _, _ = cli.ingestServerHelloLocked(seq, payload)
			if len(cli.shReasm.buf) > maxClientSHReasm {
				t.Fatalf("shBuf len %d > max %d", len(cli.shReasm.buf), maxClientSHReasm)
			}
			if len(cli.shReasm.ooo) > maxClientSHOOO {
				t.Fatalf("shOOO len %d > max %d", len(cli.shReasm.ooo), maxClientSHOOO)
			}
		}
	})
}

func FuzzServerHandleFrameUntrusted(f *testing.F) {
	psk := []byte("fuzz-srv-frame-psk")
	opts := crypto.TLSOptions{Enabled: true, SNI: "www.example.com", ServerNames: []string{"www.example.com"}, Fingerprint: "chrome"}

	cliIP := netip.MustParseAddr("192.0.2.50")
	srvIP := netip.MustParseAddr("198.51.100.1")
	cliMAC := net.HardwareAddr{0x02, 0x11, 0x22, 0x33, 0x44, 0x55}
	srvMAC := net.HardwareAddr{0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0xee}

	_, chBytes, err := crypto.NewTLSClientHandshake(psk, 1000, 2000, opts)
	if err != nil {
		f.Fatal(err)
	}
	_, v2Cipher, err := crypto.ServerHandleTLSClientHello(psk, 1000, 2000, chBytes, crypto.CipherAuto, opts)
	if err != nil {
		f.Fatal(err)
	}
	_, caBytes, err := crypto.NewClientHandshake(psk, 3000, 4000)
	if err != nil {
		f.Fatal(err)
	}
	_, rawCipher, err := crypto.ServerHandleClientAuth(psk, 3000, 4000, caBytes, crypto.CipherAES128GCM)
	if err != nil {
		f.Fatal(err)
	}

	initActive := make(map[PeerKey]*activePeer)
	srv := &ServerConn{
		cfg: ServerConfig{
			Env: rawlink.NetEnv{
				InterfaceName: "eth0",
				LocalIP:       srvIP,
				LocalMAC:      [6]byte{0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0xee},
			},
			ListenPort:     443,
			PSK:            psk,
			Cipher:         crypto.CipherAuto,
			TLS:            opts,
			VerifyChecksum: false,
			PendingLimit:   16,
			PendingTimeout: 5 * time.Second,
			SessionTimeout: 90 * time.Second,
		},
		localAddr: NewPeerAddr(srvIP, 443),
		pool:      packet.NewFramePool(),
		pending:   make(map[PeerKey]*pendingEntry),
		active:    initActive,
		fallbacks: make(map[PeerKey]*fallbackPeer),
		rxCh:      make(chan rxItem, 64),
		readDL:    newDeadlineSignal(),
		doneCh:    make(chan struct{}),
	}
	srv.portCfg.Store(&serverPortConfig{
		singlePort:       true,
		singleListenPort: 443,
		listenRanges:     []rawlink.PortRange{{Start: 443, End: 443}},
	})
	srv.rtCfg.Store(&serverRuntimeConfig{
		psk:    psk,
		cipher: crypto.CipherAuto,
		tls:    opts,
	})
	srv.linkSnap.Store(&serverLinkBundle{link: discardRawLink{}})
	keyV2 := PeerKey{IP: cliIP, Port: 50001}
	peerV2 := &activePeer{
		key:        keyV2,
		addr:       NewPeerAddr(cliIP, 50001),
		srcMAC:     [6]byte{0x02, 0x11, 0x22, 0x33, 0x44, 0x55},
		tcpSession: tcpSession{tpl: packet.NewHeaderTemplate(srvMAC, cliMAC, srvIP, cliIP, 443, 50001)},
		cipher:     v2Cipher,
		createdAt:  time.Now(),
	}
	peerV2.rcvNxtAtomic.Store(1001)
	peerV2.winTrack.init(serverProfileLinux.initWindow(false), serverProfileLinux.maxWin, serverProfileLinux.wscale)

	keyRaw := PeerKey{IP: cliIP, Port: 50002}
	peerRaw := &activePeer{
		key:        keyRaw,
		addr:       NewPeerAddr(cliIP, 50002),
		srcMAC:     [6]byte{0x02, 0x11, 0x22, 0x33, 0x44, 0x55},
		tcpSession: tcpSession{tpl: packet.NewHeaderTemplate(srvMAC, cliMAC, srvIP, cliIP, 443, 50002)},
		cipher:     rawCipher,
		createdAt:  time.Now(),
	}
	peerRaw.rcvNxtAtomic.Store(3001)
	peerRaw.winTrack.init(serverProfileLinux.initWindow(false), serverProfileLinux.maxWin, serverProfileLinux.wscale)

	initActive[keyV2] = peerV2
	initActive[keyRaw] = peerRaw
	srv.publishActiveLocked()

	f.Add(uint8(0), uint8(packet.FlagSYN), uint32(1000), uint32(0), []byte{})
	f.Add(uint8(1), uint8(packet.FlagPSH|packet.FlagACK), uint32(1001), uint32(2001), []byte{0x17, 0x03, 0x03, 0x00, 0x13, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19})
	f.Add(uint8(1), uint8(packet.FlagRST), uint32(1001), uint32(0), []byte{})
	f.Add(uint8(2), uint8(packet.FlagPSH|packet.FlagACK), uint32(3001), uint32(4001), []byte{crypto.FrameData, 0, 0, 0, 0, 0, 0, 0, 1})
	f.Add(uint8(3), uint8(packet.FlagPSH|packet.FlagACK), uint32(1001), uint32(2001), chBytes[:min(len(chBytes), 200)])

	nowNs := time.Now().UnixNano()
	f.Fuzz(func(t *testing.T, target uint8, flags uint8, seq, ack uint32, payload []byte) {
		if len(payload) > packet.MaxTCPPayload {
			payload = payload[:packet.MaxTCPPayload]
		}
		var srcPort uint16
		switch target % 4 {
		case 0:
			srcPort = 50000 + uint16(seq%64)
		case 1:
			srcPort = 50001
		case 2:
			srcPort = 50002
		default:
			srcPort = 60000
		}
		pf := packet.ParsedFrame{
			SrcIP:   cliIP,
			DstIP:   srvIP,
			SrcPort: srcPort,
			DstPort: 443,
			Seq:     seq,
			Ack:     ack,
			Flags:   flags & (packet.FlagFIN | packet.FlagSYN | packet.FlagRST | packet.FlagPSH | packet.FlagACK),
			SrcMAC:  [6]byte{0x02, 0x11, 0x22, 0x33, 0x44, 0x55},
			Payload: payload,
		}
		srv.handleFrame(&pf, nowNs)
		srv.mu.RLock()
		pendLen := len(srv.pending)
		_, okV2 := srv.active[keyV2]
		_, okRaw := srv.active[keyRaw]
		srv.mu.RUnlock()
		if pendLen > srv.cfg.PendingLimit {
			t.Fatalf("pending table %d exceeded limit %d", pendLen, srv.cfg.PendingLimit)
		}
		if !okV2 || !okRaw {
			t.Fatalf("untrusted/spoofed frame evicted active peer (v2=%v raw=%v)", okV2, okRaw)
		}
	})
}
