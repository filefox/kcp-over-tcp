package faketcp

import (
	"net"
	"time"

	"kcp-over-tcp/internal/crypto"
	"kcp-over-tcp/internal/firewall"
	"kcp-over-tcp/internal/packet"
)

type peerPromoteParams struct {
	key          PeerKey
	pkt          *packet.ParsedFrame
	localPort    uint16
	srcMAC       [6]byte
	tpl          packet.HeaderTemplate
	cipher       *crypto.SessionCipher
	serverAuth   []byte
	isnC         uint32
	isnS         uint32
	authStartSeq uint32
	authLen      uint32
	peerScale    int8
	peerMSS      uint16
	peerSACK     bool
	peerTSVal    uint32
	kernelWScale int8
	kernelMSS    uint16
	tsOn         bool
	tsOffset     uint32
	initIPID     uint32
	now          time.Time
}

// promotePendingPeer constructs an activePeer from handshake state, swaps it
// atomically from pending into active, and returns the promoted peer plus rcvNxt.
func (s *ServerConn) promotePendingPeer(p peerPromoteParams) (*activePeer, uint32) {
	rcvNxt := p.isnC + 1
	endSeq := p.authStartSeq + p.authLen
	if SeqAfter(endSeq, rcvNxt) {
		rcvNxt = endSeq
	}
	authSeq := p.isnS + 1
	localMSS := s.effectiveLocalMSS(p.tpl.IsIPv6(), p.kernelMSS)

	peer := &activePeer{
		key:              p.key,
		addr:             s.peerAddr(p.pkt.SrcIP, p.pkt.SrcPort, p.localPort),
		srcMAC:           p.srcMAC,
		cipher:           p.cipher,
		authSeq:          authSeq,
		clientAuthSeq:    p.authStartSeq,
		createdAt:        p.now,
		cachedServerAuth: p.serverAuth,
		peerMSS:          p.peerMSS,
		localMSS:         localMSS,
	}
	peer.tpl = p.tpl
	peer.sndNxt = authSeq + uint32(len(p.serverAuth))
	peer.peerSACK.Store(p.peerSACK)
	peer.tsEnabled.Store(p.tsOn)
	peer.tsOffset = p.tsOffset
	peer.peerTSVal.Store(p.peerTSVal)
	peer.rxSeq.init(rcvNxt)
	peer.rcvNxtAtomic.Store(rcvNxt)
	peer.hasCachedAuth.Store(len(p.serverAuth) > 0)
	peer.ipID.Store(p.initIPID)
	nowNs := p.now.UnixNano()
	peer.lastSeen.Store(nowNs)
	peer.lastAuthRx.Store(nowNs)
	peer.lastAuthReplyNs.Store(nowNs)
	peer.lastTxNano.Store(nowNs)

	localScale := serverProfileLinux.wscale
	if p.kernelWScale >= 0 {
		localScale = uint8(p.kernelWScale)
	}
	peer.winTrack.init(serverProfileLinux.initWindow(p.tpl.IsIPv6()), serverProfileLinux.maxWin, localScale)
	peer.winTrack.setNegotiatedScale(localScale, p.peerScale)
	peer.winTrack.onRecv(p.authLen)

	s.mu.Lock()
	delete(s.pending, p.key)
	s.active[p.key] = peer
	s.publishActiveLocked()
	s.mu.Unlock()
	return peer, rcvNxt
}

func (s *ServerConn) handleSYN(key PeerKey, pkt *packet.ParsedFrame, now time.Time) {
	var flushPass []nfqHeldPkt
	s.mu.Lock()
	pe, exists := s.pending[key]
	if !exists {
		if len(s.pending) >= s.cfg.PendingLimit {
			// Evict expired pending entries first, releasing any held NFQUEUE packets.
			for k, v := range s.pending {
				if now.Sub(v.createdAt) >= s.cfg.PendingTimeout {
					v.mu.Lock()
					if len(v.nfqHeld) > 0 {
						flushPass = append(flushPass, v.nfqHeld...)
						v.nfqHeld = nil
					}
					v.mu.Unlock()
					delete(s.pending, k)
				}
			}
			if len(s.pending) >= s.cfg.PendingLimit {
				s.mu.Unlock()
				if len(flushPass) > 0 {
					s.releaseHeldNFQ(flushPass, firewall.MarkSharePass)
				}
				if s.cfg.Hooks.OnAuthDrop != nil {
					s.cfg.Hooks.OnAuthDrop()
				}
				return
			}
		}
		isnS := cryptoRandUint32()
		if s.cfg.InitialSeq != nil {
			isnS = *s.cfg.InitialSeq
		}
		dstIP := pkt.DstIP
		if !s.cfg.DualStack && s.cfg.Env.LocalIP.IsValid() && !s.cfg.Env.LocalIP.IsUnspecified() {
			dstIP = s.cfg.Env.LocalIP
		}
		pe = &pendingEntry{
			localPort: pkt.DstPort,
			srcMAC:    pkt.SrcMAC,
			tpl: packet.NewHeaderTemplate(
				net.HardwareAddr(s.cfg.Env.LocalMAC[:]),
				net.HardwareAddr(pkt.SrcMAC[:]),
				dstIP,
				pkt.SrcIP,
				pkt.DstPort,
				pkt.SrcPort,
			),
			peerOffer:    packet.ParseTCPOptions(pkt.Options),
			kernelWScale: -1,
			tsOffset:     cryptoRandUint32(),
			isnC:         pkt.Seq,
			isnS:         isnS,
			createdAt:    now,
		}
		pe.ipID.Store(cryptoRandUint32() & 0xFFFF)
		pe.tpl.SetTTL(serverProfileLinux.ttl)
		s.pending[key] = pe
	} else {
		pe.mu.Lock()
		pe.isnC = pkt.Seq
		pe.srcMAC = pkt.SrcMAC
		pe.peerOffer = packet.ParseTCPOptions(pkt.Options)
		pe.createdAt = now
		pe.mu.Unlock()
	}
	pe.mu.Lock()
	tpl := pe.tpl
	peerOffer := pe.peerOffer
	tsOffset := pe.tsOffset
	isnS := pe.isnS
	ackNum := pe.isnC + 1
	pe.mu.Unlock()
	s.mu.Unlock()
	if len(flushPass) > 0 {
		s.releaseHeldNFQ(flushPass, firewall.MarkSharePass)
	}

	if s.isSharePort(pkt.DstPort) {
		// Kernel TCP stack replies SYN-ACK natively in share_port mode.
		return
	}

	buf := s.pool.Get()
	var optBuf [24]byte
	synOpts := buildServerSYNACKOptions(optBuf[:], peerOffer, tpl.IsIPv6(), tcpTimestampMs(tsOffset))
	synWin := serverProfileLinux.synWindow(tpl.IsIPv6())
	// Authentic Linux server SYN-ACKs emit IPv4 Identification = 0 (DF=1).
	n := tpl.BuildSYNACKWithOpts(buf[:], isnS, ackNum, synWin, synOpts, 0)
	_ = s.link.WritePacketData(buf[:n])
	s.pool.Put(buf)
}

func (s *ServerConn) replyCachedServerAuth(ap *activePeer, now time.Time) {
	ap.mu.Lock()
	cached := ap.cachedServerAuth
	authSeq := ap.authSeq
	ap.mu.Unlock()
	if len(cached) == 0 {
		if s.cfg.Hooks.OnAuthDrop != nil {
			s.cfg.Hooks.OnAuthDrop()
		}
		return
	}
	nowNs := now.UnixNano()
	prevReplyNs := ap.lastAuthReplyNs.Load()
	if nowNs-prevReplyNs < int64(cachedAuthRetryMinInterval) || !ap.lastAuthReplyNs.CompareAndSwap(prevReplyNs, nowNs) {
		return
	}
	ap.lastSeen.Store(nowNs)
	segMax := effectiveSegMSSWithLocal(&ap.tpl, ap.peerMSS, ap.localMSS)
	if segMax > 1200 {
		segMax = 1200
	}
	_ = ap.sendSegmented(s.pool, s.link.WritePacketData, cached, authSeq, ap.rcvNxtAtomic.Load(), segMax, len(s.rxCh), cap(s.rxCh))
}

func (s *ServerConn) sendPendingACK(pe *pendingEntry, pkt *packet.ParsedFrame, ackNum uint32) {
	buf := s.pool.Get()
	initWin := serverProfileLinux.initWindow(pe.tpl.IsIPv6())
	var win uint16
	if pe.peerOffer.Scale >= 0 {
		win = uint16(initWin >> serverProfileLinux.wscale)
	} else if initWin > 0xFFFF {
		win = 0xFFFF
	} else {
		win = uint16(initWin)
	}
	var n int
	if pe.peerOffer.TS {
		peerTS := pe.peerOffer.TSVal
		if len(pkt.Options) >= 10 {
			if opt := packet.ParseTCPOptions(pkt.Options); opt.TS {
				peerTS = opt.TSVal
			}
		}
		n = pe.tpl.BuildACKWithTS(buf[:], pe.isnS+1, ackNum, win, tcpTimestampMs(pe.tsOffset), peerTS, uint16(pe.ipID.Add(1)))
	} else {
		n = pe.tpl.BuildACKWithWindow(buf[:], pe.isnS+1, ackNum, win, uint16(pe.ipID.Add(1)))
	}
	_ = s.link.WritePacketData(buf[:n])
	s.pool.Put(buf)
}

func (s *ServerConn) evictPending(key PeerKey, pe *pendingEntry) {
	var flush []nfqHeldPkt
	s.mu.Lock()
	if cur, ok := s.pending[key]; ok && cur == pe {
		pe.mu.Lock()
		if len(pe.nfqHeld) > 0 {
			flush = pe.nfqHeld
			pe.nfqHeld = nil
		}
		pe.mu.Unlock()
		delete(s.pending, key)
	}
	s.mu.Unlock()
	if len(flush) > 0 {
		s.releaseHeldNFQ(flush, firewall.MarkSharePass)
	}
}

func (s *ServerConn) recordAuthDrop() {
	if s.cfg.Hooks.OnAuthDrop != nil {
		s.cfg.Hooks.OnAuthDrop()
	}
}

func (s *ServerConn) fallbackFailedTLSClientHello(key PeerKey, pe *pendingEntry, pkt *packet.ParsedFrame, authStartSeq uint32, authPayload []byte, extraOOO map[uint32][]byte) {
	if s.cfg.FallbackAddr == "" {
		// Evict failed pending entry so client retransmissions of seg2 cannot
		// re-enter ingestTLSClientHello and emit backward ACKs (ack=isnC+1).
		s.evictPending(key, pe)
		return
	}
	fbPkt := *pkt
	fbPkt.Seq = authStartSeq
	fbPkt.Payload = authPayload
	s.startFallback(key, pe, &fbPkt)
	if len(extraOOO) == 0 {
		return
	}
	s.mu.RLock()
	fp := s.fallbacks[key]
	s.mu.RUnlock()
	if fp == nil {
		return
	}
	for oSeq, oData := range extraOOO {
		op := *pkt
		op.Seq = oSeq
		op.Payload = oData
		s.handleFallbackFrame(fp, &op)
	}
}

func (s *ServerConn) authenticatePendingClient(key PeerKey, pe *pendingEntry, pkt *packet.ParsedFrame) (serverAuth []byte, sessCipher *crypto.SessionCipher, authStartSeq, authLen uint32, ok bool) {
	pe.mu.Lock()
	chStarted := pe.chReasm.started
	hasOOO := pe.chReasm.hasOOO()
	pe.mu.Unlock()

	tlsTotal, isTLSStart := isTLSClientHelloStart(pkt.Payload)
	isNativeCand := !chStarted && !hasOOO && pkt.Seq == pe.isnC+1 && len(pkt.Payload) == crypto.AuthFrameLen && pkt.Payload[0] == crypto.FrameClientAuth
	isOOOAfterISN := !chStarted && SeqAfter(pkt.Seq, pe.isnC+1)
	// Tiny partial TLS ClientHello probes (<1180B declaring a larger record) in
	// standalone mode are handed straight to FallbackAddr so active probes never
	// hit a 5-second pending-table hang oracle.
	isTinySplitTLSProbe := !chStarted && !hasOOO && pkt.Seq == pe.isnC+1 &&
		isTLSStart && len(pkt.Payload) < tlsTotal && len(pkt.Payload) < minShareTLSSeg1Bytes && s.cfg.FallbackAddr != ""

	switch {
	case isTinySplitTLSProbe:
		s.recordAuthDrop()
		s.startFallback(key, pe, pkt)
		return nil, nil, 0, 0, false

	case isNativeCand:
		var err error
		serverAuth, sessCipher, err = crypto.ServerHandleClientAuth(s.cfg.PSK, pe.isnC, pe.isnS, pkt.Payload, s.cfg.Cipher)
		if err != nil {
			s.recordAuthDrop()
			return nil, nil, 0, 0, false
		}
		return serverAuth, sessCipher, pkt.Seq, uint32(len(pkt.Payload)), true

	case chStarted || isTLSStart || isOOOAfterISN || hasOOO:
		// Reassemble multi-segment / out-of-order PQ TLS ClientHello (Chrome 155 / Firefox 148 / Safari 26.3 ~1.5-2.0KB).
		authPayload, startSeq, needMore, ackNum, extraOOO := pe.ingestTLSClientHello(pkt.Seq, pkt.Payload)
		if needMore {
			// Immediately ACK contiguous received bytes like real Linux TCP,
			// advancing the flow's IPv4 ID sequentially into the promoted session.
			s.sendPendingACK(pe, pkt, ackNum)
			return nil, nil, 0, 0, false
		}
		var err error
		serverAuth, sessCipher, err = crypto.ServerHandleTLSClientHello(s.cfg.PSK, pe.isnC, pe.isnS, authPayload, s.cfg.Cipher, s.cfg.TLS)
		if err != nil {
			s.recordAuthDrop()
			s.fallbackFailedTLSClientHello(key, pe, pkt, startSeq, authPayload, extraOOO)
			return nil, nil, 0, 0, false
		}
		return serverAuth, sessCipher, startSeq, uint32(len(authPayload)), true

	default:
		s.recordAuthDrop()
		if s.cfg.TLS.Enabled && s.cfg.FallbackAddr != "" {
			s.startFallback(key, pe, pkt)
		} else {
			s.evictPending(key, pe)
		}
		return nil, nil, 0, 0, false
	}
}

func (s *ServerConn) handleClientAuth(key PeerKey, pkt *packet.ParsedFrame, now time.Time) {
	// Idempotent re-reply if client already promoted but missed ServerAuth.
	s.mu.RLock()
	ap := s.active[key]
	s.mu.RUnlock()
	if ap != nil {
		s.replyCachedServerAuth(ap, now)
		return
	}

	s.mu.RLock()
	pe := s.pending[key]
	s.mu.RUnlock()
	if pe == nil || now.Sub(pe.createdAt) >= s.cfg.PendingTimeout {
		s.recordAuthDrop()
		return
	}

	serverAuth, sessCipher, authStartSeq, authLen, ok := s.authenticatePendingClient(key, pe, pkt)
	if !ok {
		return
	}

	peerTSVal := pe.peerOffer.TSVal
	if len(pkt.Options) >= 10 {
		if opt := packet.ParseTCPOptions(pkt.Options); opt.TS {
			peerTSVal = opt.TSVal
		}
	}
	peer, rcvNxt := s.promotePendingPeer(peerPromoteParams{
		key:          key,
		pkt:          pkt,
		localPort:    pe.localPort,
		srcMAC:       pe.srcMAC,
		tpl:          pe.tpl,
		cipher:       sessCipher,
		serverAuth:   serverAuth,
		isnC:         pe.isnC,
		isnS:         pe.isnS,
		authStartSeq: authStartSeq,
		authLen:      authLen,
		peerScale:    pe.peerOffer.Scale,
		peerMSS:      pe.peerOffer.MSS,
		peerSACK:     pe.peerOffer.SACK,
		peerTSVal:    peerTSVal,
		kernelWScale: -1,
		tsOn:         pe.peerOffer.TS,
		tsOffset:     pe.tsOffset,
		initIPID:     pe.ipID.Load(),
		now:          now,
	})

	segMax := effectiveSegMSSWithLocal(&peer.tpl, peer.peerMSS, peer.localMSS)
	_ = peer.sendSegmented(s.pool, s.link.WritePacketData, serverAuth, peer.authSeq, rcvNxt, segMax, len(s.rxCh), cap(s.rxCh))
}

func (pe *pendingEntry) ingestTLSClientHello(seq uint32, payload []byte) (out []byte, startSeq uint32, needMore bool, ackNum uint32, extraOOO map[uint32][]byte) {
	pe.mu.Lock()
	defer pe.mu.Unlock()
	return pe.chReasm.ingestClientHello(pe.isnC+1, seq, payload)
}
