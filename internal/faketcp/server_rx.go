package faketcp

import (
	"bytes"
	"errors"
	"time"

	"kot/internal/crypto"
	"kot/internal/packet"
)

func (s *ServerConn) rxWorkerLoop(shard int, ch chan rxDecryptJob) {
	for {
		select {
		case <-s.doneCh:
			for {
				select {
				case job := <-ch:
					s.pool.Put(job.buf)
					s.rxInFlight[shard].Add(-1)
				default:
					return
				}
			}
		case job := <-ch:
			s.decryptAndDeliver(job.peer, job.seq, job.buf[:job.n], job.buf, job.nowNs)
			s.rxInFlight[shard].Add(-1)
		}
	}
}

func (s *ServerConn) enqueuePeerDecrypt(key PeerKey, peer *activePeer, seq uint32, payload []byte, nowNs int64) {
	shard := peerKeyShard(key, len(s.rxWorkers))
	ch := s.rxWorkers[shard]
	cipherBuf := s.pool.Get()
	n := copy(cipherBuf[:], payload)
	s.rxInFlight[shard].Add(1)
	select {
	case ch <- rxDecryptJob{
		peer:  peer,
		seq:   seq,
		buf:   cipherBuf,
		n:     n,
		nowNs: nowNs,
	}:
	default:
		s.rxInFlight[shard].Add(-1)
		if s.cfg.Hooks.OnRxQueueDrop != nil {
			s.cfg.Hooks.OnRxQueueDrop()
		}
		s.pool.Put(cipherBuf)
	}
}

func (s *ServerConn) handleAuthenticatedClose(peer *activePeer, endSeq uint32) {
	removed := false
	s.mu.Lock()
	if cur, ok := s.active[peer.key]; ok && cur == peer {
		delete(s.active, peer.key)
		s.publishActiveLocked()
		removed = true
	}
	s.mu.Unlock()
	if !removed {
		return
	}
	if peer.cipher != nil && peer.cipher.IsTLSMode() {
		cnBuf := s.pool.Get()
		hdrLen := peer.tpl.HeaderLen()
		peer.seqMu.Lock()
		cnSeq := peer.sndNxt
		cnLen := peer.cipher.BuildV2CloseNotify(cnBuf[hdrLen:], cnSeq)
		if cnLen > 0 {
			peer.sndNxt += uint32(cnLen)
		}
		peer.seqMu.Unlock()
		if cnLen > 0 {
			cnWin := peer.winTrack.advertise(len(s.rxCh), cap(s.rxCh), cnSeq)
			if frameLen, err := peer.buildDataFrame(cnBuf[:], cnLen, cnSeq, endSeq, packet.FlagPSH|packet.FlagACK, cnWin); err == nil {
				_ = s.writeLinkPacket(cnBuf[:frameLen])
			}
		}
		s.pool.Put(cnBuf)
	}
	finSeq := peer.reserveSeq(1)
	finAck := endSeq + 1 // account for client's accompanying FIN
	finWin := peer.winTrack.advertise(len(s.rxCh), cap(s.rxCh), finSeq)
	finBuf := s.pool.Get()
	if finLen, err := peer.buildDataFrame(finBuf[:], 0, finSeq, finAck, packet.FlagFIN|packet.FlagACK, finWin); err == nil {
		_ = s.writeLinkPacket(finBuf[:finLen])
	}
	s.pool.Put(finBuf)
	s.notifyPeerClose(peer.addr)
}

func (s *ServerConn) recordPeerRxData(peer *activePeer, seq, wireLen uint32, nowNs int64) {
	peer.recordRxData(s.pool, s.writeLinkPacket, seq, wireLen, nowNs, len(s.rxCh), cap(s.rxCh))
}

func (s *ServerConn) clearCachedAuth(peer *activePeer) {
	if peer.hasCachedAuth.Load() {
		peer.mu.Lock()
		peer.cachedServerAuth = nil
		peer.hasCachedAuth.Store(false)
		peer.mu.Unlock()
	}
}

func (s *ServerConn) noteKeepaliveMeta(peer *activePeer, nowNs int64, isPing bool) {
	s.clearCachedAuth(peer)
	liveNow := time.Now().UnixNano()
	if liveNow > nowNs {
		nowNs = liveNow
	}
	peer.lastSeen.Store(nowNs)
	peer.lastAuthRx.Store(nowNs)
	if isPing {
		go peer.sendV2Keepalive(s.pool, peer.cipher, s.writeLinkPacket, true, len(s.rxCh), cap(s.rxCh))
	}
}

func (s *ServerConn) deliverDecryptedTyped(peer *activePeer, endSeq uint32, outBuf *[packet.MaxFrameSize]byte, outOff, outLen int, frameKind byte, nowNs int64) {
	s.clearCachedAuth(peer)
	peer.lastSeen.Store(nowNs)
	peer.lastAuthRx.Store(nowNs)

	if frameKind == crypto.FrameKindDatagram || frameKind == crypto.FrameKindDatagramFEC {
		if s.cfg.Hooks.OnRx != nil {
			s.cfg.Hooks.OnRx(outLen)
		}
		if fnPtr := s.datagramHandler.Load(); fnPtr != nil && *fnPtr != nil {
			(*fnPtr)(peer.addr, frameKind, outBuf[outOff:outOff+outLen])
		}
		s.pool.Put(outBuf)
		return
	}

	if !peer.cipher.IsTLSMode() && outLen == len(closeNoticePayload) && bytes.Equal(outBuf[outOff:outOff+outLen], closeNoticePayload) {
		s.pool.Put(outBuf)
		s.handleAuthenticatedClose(peer, endSeq)
		return
	}

	if s.cfg.Hooks.OnRx != nil {
		s.cfg.Hooks.OnRx(outLen)
	}

	select {
	case s.rxCh <- rxItem{buf: outBuf, off: outOff, n: outLen, addr: peer.addr}:
	default:
		if s.cfg.Hooks.OnRxQueueDrop != nil {
			s.cfg.Hooks.OnRxQueueDrop()
		}
		s.pool.Put(outBuf)
	}
}

// decryptAndDeliver decrypts payload (in-place when ownedBuf != nil, otherwise
// into a pooled buffer), handles multi-record TLS/GRO coalescing and v2 keepalives,
// and forwards plaintext to s.rxCh (or datagramHandler for native datagrams).
// Takes ownership of ownedBuf if non-nil.
func (s *ServerConn) decryptAndDeliver(peer *activePeer, seq uint32, payload []byte, ownedBuf *[packet.MaxFrameSize]byte, nowNs int64) {
	onPlain := func(endSeq uint32, sb *[packet.MaxFrameSize]byte, n int, kind byte) {
		s.deliverDecryptedTyped(peer, endSeq, sb, 0, n, kind, nowNs)
	}
	onKeepalive := func(isPing bool) {
		s.noteKeepaliveMeta(peer, nowNs, isPing)
	}

	// O(1) multi-record fast path for small-batch coalescing & NIC GRO.
	if peer.cipher.IsTLSMode() && crypto.IsMultiTLSAppData(payload) {
		if splitOK, delivered := decryptCoalescedFrames(s.pool, peer.cipher, payload, seq, true, onPlain, onKeepalive); splitOK {
			if ownedBuf != nil {
				s.pool.Put(ownedBuf)
			}
			if delivered {
				s.recordPeerRxData(peer, seq, uint32(len(payload)), nowNs)
				return
			}
			if ownedBuf != nil {
				if s.cfg.Hooks.OnAuthDrop != nil {
					s.cfg.Hooks.OnAuthDrop()
				}
				return
			}
		}
	}

	var outBuf *[packet.MaxFrameSize]byte
	var outOff, outLen int
	var frameKind byte
	var err error
	if ownedBuf != nil {
		outOff, outLen, frameKind, err = peer.cipher.OpenTypedInPlace(payload)
		outBuf = ownedBuf
	} else {
		outBuf = s.pool.Get()
		var plain []byte
		plain, frameKind, err = peer.cipher.OpenTypedInto(outBuf[:], payload)
		outLen = len(plain)
	}
	if err != nil {
		if errors.Is(err, crypto.ErrV2KeepalivePing) || errors.Is(err, crypto.ErrV2KeepalivePong) {
			s.pool.Put(outBuf)
			s.recordPeerRxData(peer, seq, uint32(len(payload)), nowNs)
			s.noteKeepaliveMeta(peer, nowNs, errors.Is(err, crypto.ErrV2KeepalivePing))
			return
		}
		// Small-packet NIC GRO coalescing fallback (<= maxTCPPayload).
		// Only safe when OpenTypedInto was used (OpenTypedInPlace may have mutated payload in-place).
		if ownedBuf == nil && len(payload) >= 48 {
			if _, delivered := decryptCoalescedFrames(s.pool, peer.cipher, payload, seq, peer.cipher.IsTLSMode(), onPlain, onKeepalive); delivered {
				s.recordPeerRxData(peer, seq, uint32(len(payload)), nowNs)
				s.pool.Put(outBuf)
				return
			}
		}
		s.pool.Put(outBuf)
		if s.cfg.Hooks.OnAuthDrop != nil {
			s.cfg.Hooks.OnAuthDrop()
		}
		return
	}

	s.recordPeerRxData(peer, seq, uint32(len(payload)), nowNs)
	s.deliverDecryptedTyped(peer, seq+uint32(len(payload)), outBuf, outOff, outLen, frameKind, nowNs)
}

func (s *ServerConn) handleDataPeer(key PeerKey, peer *activePeer, pkt *packet.ParsedFrame, nowNs int64) {
	if len(pkt.Payload) == 0 {
		return
	}
	if peer.cipher.IsTLSMode() && len(pkt.Payload) == crypto.V2CloseNotifyLen && peer.cipher.VerifyV2CloseNotify(pkt.Payload, pkt.Seq) {
		endSeq := pkt.Seq + uint32(len(pkt.Payload))
		peer.winTrack.onRecv(uint32(len(pkt.Payload)))
		peer.advanceRcvNxtDirect(endSeq)
		s.handleAuthenticatedClose(peer, endSeq)
		return
	}
	nWorkers := len(s.rxWorkers)
	shard := 0
	if nWorkers > 0 {
		shard = peerKeyShard(key, nWorkers)
	}
	dispatchRXPayload(
		pkt.Payload, pkt.Seq, pkt.SrcIP.Is6(), nWorkers, shard,
		func(sh int) int32 { return s.rxInFlight[sh].Load() },
		func() (bool, int) { return peer.cipher.IsTLSMode(), peer.cipher.LastRxContLen() },
		nil,
		s.cfg.Hooks.OnAuthDrop,
		func(subSeq uint32, sub []byte) { s.decryptAndDeliver(peer, subSeq, sub, nil, nowNs) },
		func(_ int, subSeq uint32, sub []byte) { s.enqueuePeerDecrypt(key, peer, subSeq, sub, nowNs) },
	)
}
