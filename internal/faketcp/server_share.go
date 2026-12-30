package faketcp

import (
	"net"
	"sort"
	"time"

	"kcp-over-tcp/internal/crypto"
	"kcp-over-tcp/internal/firewall"
	"kcp-over-tcp/internal/nfqueue"
	"kcp-over-tcp/internal/packet"
)

func (s *ServerConn) recordKernelSYNACK(pkt *packet.ParsedFrame) {
	key := s.peerKey(pkt.DstIP, pkt.DstPort, pkt.SrcPort)
	s.mu.Lock()
	pe := s.pending[key]
	if pe == nil {
		s.mu.Unlock()
		return
	}
	pe.mu.Lock()
	pe.localPort = pkt.SrcPort
	pe.isnS = pkt.Seq
	pe.synAckSeen = true
	kOffer := packet.ParseTCPOptions(pkt.Options)
	if kOffer.Scale >= 0 {
		pe.kernelWScale = kOffer.Scale
	} else {
		pe.kernelWScale = 0
	}
	if kOffer.MSS >= 536 {
		pe.kernelMSS = kOffer.MSS
	}
	if kOffer.TS {
		pe.kernelTS = true
		pe.tsOffset = kOffer.TSVal - uint32(time.Since(tsEpoch).Milliseconds())
	}
	pe.srcMAC = pkt.DstMAC
	srcMAC := pkt.SrcMAC
	pe.tpl = packet.NewHeaderTemplate(
		net.HardwareAddr(srcMAC[:]),
		net.HardwareAddr(pkt.DstMAC[:]),
		pkt.SrcIP,
		pkt.DstIP,
		pkt.SrcPort,
		pkt.DstPort,
	)
	pe.tpl.SetTTL(serverProfileLinux.ttl)
	var deferred []nfqHeldPkt
	if len(pe.nfqHeld) > 0 {
		keep := pe.nfqHeld[:0]
		for _, h := range pe.nfqHeld {
			if h.rawIP != nil {
				deferred = append(deferred, h)
			} else {
				keep = append(keep, h)
			}
		}
		if len(keep) == 0 {
			pe.nfqHeld = nil
		} else {
			pe.nfqHeld = keep
		}
	}
	pe.mu.Unlock()
	s.mu.Unlock()
	if len(deferred) > 0 {
		go s.replayDeferredSharePackets(deferred)
	}
}

func (s *ServerConn) replayDeferredSharePackets(deferred []nfqHeldPkt) {
	for _, h := range deferred {
		s.HandleSharePacket(h.id, h.rawIP)
	}
}

func (s *ServerConn) emitShareVerdict(id, verdict, mark uint32) {
	if s.cfg.ShareVerdict != nil {
		s.cfg.ShareVerdict(id, verdict, mark)
	}
}

func (s *ServerConn) releaseHeldNFQ(held []nfqHeldPkt, mark uint32) {
	if len(held) == 0 {
		return
	}
	if mark == firewall.MarkSharePass && len(held) > 1 {
		sort.Slice(held, func(i, j int) bool {
			return SeqAfter(held[j].seq, held[i].seq)
		})
	}
	for _, h := range held {
		s.emitShareVerdict(h.id, nfqueue.NFRepeat, mark)
	}
}

func (s *ServerConn) deferShareNFQUntilSYNACK(key PeerKey, pe *pendingEntry, nfqID, seq uint32, rawIP []byte, now time.Time) bool {
	s.mu.RLock()
	if s.pending[key] != pe {
		s.mu.RUnlock()
		s.emitShareVerdict(nfqID, nfqueue.NFRepeat, firewall.MarkSharePass)
		return true
	}
	pe.mu.Lock()
	if pe.synAckSeen {
		pe.mu.Unlock()
		s.mu.RUnlock()
		return false
	}
	cp := make([]byte, len(rawIP))
	copy(cp, rawIP)
	pe.nfqHeld = append(pe.nfqHeld, nfqHeldPkt{id: nfqID, seq: seq, rawIP: cp})
	if pe.nfqFirstAt.IsZero() {
		pe.nfqFirstAt = now
	}
	overflow := len(pe.nfqHeld) >= maxShareNFQHeld
	var flush []nfqHeldPkt
	if overflow {
		flush = pe.nfqHeld
		pe.nfqHeld = nil
	}
	pe.mu.Unlock()
	s.mu.RUnlock()
	if overflow {
		s.evictPending(key, pe)
		s.releaseHeldNFQ(flush, firewall.MarkSharePass)
	}
	return true
}

func pendingShareState(pe *pendingEntry) (isnC, isnS uint32, chStarted, hasOOO bool, heldCount int, ok bool) {
	pe.mu.Lock()
	ok = pe.synAckSeen
	isnC = pe.isnC
	isnS = pe.isnS
	chStarted = pe.chReasm.started
	hasOOO = pe.chReasm.hasOOO()
	heldCount = len(pe.nfqHeld)
	pe.mu.Unlock()
	return isnC, isnS, chStarted, hasOOO, heldCount, ok
}

func (s *ServerConn) holdShareNFQPacket(key PeerKey, pe *pendingEntry, nfqID uint32, seq uint32, now time.Time) {
	s.mu.RLock()
	if s.pending[key] != pe {
		s.mu.RUnlock()
		s.emitShareVerdict(nfqID, nfqueue.NFRepeat, firewall.MarkSharePass)
		return
	}
	pe.mu.Lock()
	pe.nfqHeld = append(pe.nfqHeld, nfqHeldPkt{id: nfqID, seq: seq})
	if pe.nfqFirstAt.IsZero() {
		pe.nfqFirstAt = now
	}
	overflow := len(pe.nfqHeld) >= maxShareNFQHeld
	var flush []nfqHeldPkt
	if overflow {
		flush = pe.nfqHeld
		pe.nfqHeld = nil
	}
	pe.mu.Unlock()
	s.mu.RUnlock()
	if overflow {
		s.evictPending(key, pe)
		s.releaseHeldNFQ(flush, firewall.MarkSharePass)
	}
}

func (s *ServerConn) scheduleDestroyOrphanSocket(pkt *packet.ParsedFrame) {
	if !s.cfg.ShareDestroyOrphan {
		return
	}
	srcIP, srcPort := pkt.SrcIP, pkt.SrcPort
	dstIP, dstPort := pkt.DstIP, pkt.DstPort
	time.AfterFunc(50*time.Millisecond, func() {
		if !s.closedAtomic.Load() {
			_ = destroyKernelTCPSocket(dstIP, dstPort, srcIP, srcPort)
		}
	})
}

func (s *ServerConn) finalizeShareAuthPromotion(
	key PeerKey,
	pe *pendingEntry,
	pkt *packet.ParsedFrame,
	nfqID uint32,
	isnC, isnS, authStartSeq uint32,
	authPayload, serverAuth []byte,
	sessCipher *crypto.SessionCipher,
	authErr error,
	now time.Time,
) {
	pe.mu.Lock()
	held := pe.nfqHeld
	pe.nfqHeld = nil
	tpl := pe.tpl
	srcMAC := pe.srcMAC
	peerScale := pe.peerOffer.Scale
	peerMSS := pe.peerOffer.MSS
	peerSACK := pe.peerOffer.SACK
	peerTSVal := pe.peerOffer.TSVal
	if len(pkt.Options) >= 10 {
		if opt := packet.ParseTCPOptions(pkt.Options); opt.TS {
			peerTSVal = opt.TSVal
		}
	}
	kernelWScale := pe.kernelWScale
	kernelMSS := pe.kernelMSS
	tsOn := pe.peerOffer.TS && pe.kernelTS
	tsOffset := pe.tsOffset
	initIPID := pe.ipID.Load()
	pe.mu.Unlock()
	all := append(held, nfqHeldPkt{id: nfqID, seq: pkt.Seq})

	if authErr != nil {
		if s.cfg.Hooks.OnAuthDrop != nil {
			s.cfg.Hooks.OnAuthDrop()
		}
		s.evictPending(key, pe)
		s.releaseHeldNFQ(all, firewall.MarkSharePass)
		return
	}

	peer, rcvNxt := s.promotePendingPeer(peerPromoteParams{
		key:          key,
		pkt:          pkt,
		localPort:    pkt.DstPort,
		srcMAC:       srcMAC,
		tpl:          tpl,
		cipher:       sessCipher,
		serverAuth:   serverAuth,
		isnC:         isnC,
		isnS:         isnS,
		authStartSeq: authStartSeq,
		authLen:      uint32(len(authPayload)),
		peerScale:    peerScale,
		peerMSS:      peerMSS,
		peerSACK:     peerSACK,
		peerTSVal:    peerTSVal,
		kernelWScale: kernelWScale,
		kernelMSS:    kernelMSS,
		tsOn:         tsOn,
		tsOffset:     tsOffset,
		initIPID:     initIPID,
		now:          now,
	})

	s.releaseHeldNFQ(all, firewall.MarkShareHijack)
	s.scheduleDestroyOrphanSocket(pkt)
	segMax := effectiveSegMSSWithLocal(&peer.tpl, peer.peerMSS, peer.localMSS)
	_ = peer.sendSegmented(s.pool, s.link.WritePacketData, serverAuth, peer.authSeq, rcvNxt, segMax, len(s.rxCh), cap(s.rxCh))
}

// HandleSharePacket inspects a packet queued by NFQUEUE in share_port mode.
// Unauthenticated flows are passed directly to the existing kernel TCP service
// (e.g. Caddy) via MarkSharePass; authenticated kcp-over-tcp flows are claimed
// via MarkShareHijack and promoted into activePeers using the kernel's isnS.
func (s *ServerConn) HandleSharePacket(nfqID uint32, rawIP []byte) {
	var pkt packet.ParsedFrame
	if err := packet.ParseIPPacket(rawIP, s.cfg.VerifyChecksum, &pkt); err != nil {
		s.emitShareVerdict(nfqID, nfqueue.NFAccept, 0)
		return
	}
	if !s.matchesListenPort(pkt.DstPort) || !s.isSharePort(pkt.DstPort) || len(pkt.Payload) == 0 {
		// Pure ACKs (e.g. 3WHS final ACK) carry no auth payload; let kernel finish handshake
		// without setting ct mark so the first data packet (ClientHello) still hits NFQUEUE.
		s.emitShareVerdict(nfqID, nfqueue.NFAccept, 0)
		return
	}

	key := s.peerKey(pkt.SrcIP, pkt.SrcPort, pkt.DstPort)
	if s.lookupActive(key) != nil {
		s.emitShareVerdict(nfqID, nfqueue.NFRepeat, firewall.MarkShareHijack)
		return
	}

	now := time.Now()
	s.mu.RLock()
	pe := s.pending[key]
	s.mu.RUnlock()
	if pe == nil || now.Sub(pe.createdAt) >= s.cfg.PendingTimeout {
		s.emitShareVerdict(nfqID, nfqueue.NFRepeat, firewall.MarkSharePass)
		return
	}
	isnC, isnS, chStarted, hasOOO, heldCount, synAckOK := pendingShareState(pe)
	if !synAckOK {
		if s.deferShareNFQUntilSYNACK(key, pe, nfqID, pkt.Seq, rawIP, now) {
			return
		}
		isnC, isnS, chStarted, hasOOO, heldCount, synAckOK = pendingShareState(pe)
		if !synAckOK {
			s.emitShareVerdict(nfqID, nfqueue.NFRepeat, firewall.MarkSharePass)
			return
		}
	}

	isNativeCandidate := !chStarted && heldCount == 0 && !hasOOO && pkt.Seq == isnC+1 && len(pkt.Payload) == crypto.AuthFrameLen && pkt.Payload[0] == crypto.FrameClientAuth
	tlsTotal, isTLSStart := isTLSClientHelloStart(pkt.Payload)
	isOOOAfterISN := !chStarted && SeqAfter(pkt.Seq, isnC+1)
	// Real kcp-over-tcp ClientHellos always segment at >= 1180B. Tiny partial
	// ClientHello probes declaring a larger record are passed straight to the
	// kernel service with zero NFQUEUE hold delay to prevent slow-split timing oracles.
	isTinySplitTLSProbe := !chStarted && heldCount == 0 && !hasOOO && pkt.Seq == isnC+1 &&
		isTLSStart && len(pkt.Payload) < tlsTotal && len(pkt.Payload) < minShareTLSSeg1Bytes
	if isTinySplitTLSProbe || (!chStarted && !isTLSStart && !isNativeCandidate && !isOOOAfterISN && heldCount == 0 && !hasOOO) {
		if pkt.Seq == isnC+1 {
			s.evictPending(key, pe)
		}
		s.emitShareVerdict(nfqID, nfqueue.NFRepeat, firewall.MarkSharePass)
		return
	}

	var (
		serverAuth   []byte
		sessCipher   *crypto.SessionCipher
		err          error
		authPayload  = pkt.Payload
		authStartSeq = pkt.Seq
	)
	if isNativeCandidate {
		serverAuth, sessCipher, err = crypto.ServerHandleClientAuth(s.cfg.PSK, isnC, isnS, pkt.Payload, s.cfg.Cipher)
	} else {
		var needMore bool
		authPayload, authStartSeq, needMore, _, _ = pe.ingestTLSClientHello(pkt.Seq, pkt.Payload)
		if needMore {
			s.holdShareNFQPacket(key, pe, nfqID, pkt.Seq, now)
			return
		}
		serverAuth, sessCipher, err = crypto.ServerHandleTLSClientHello(s.cfg.PSK, isnC, isnS, authPayload, s.cfg.Cipher, s.cfg.TLS)
	}
	s.finalizeShareAuthPromotion(key, pe, &pkt, nfqID, isnC, isnS, authStartSeq, authPayload, serverAuth, sessCipher, err, now)
}
