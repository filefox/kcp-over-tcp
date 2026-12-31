package udpmasq

import (
	"crypto/ecdh"
	"crypto/mlkem"
	"crypto/rand"
	"net"
	"net/netip"
	"time"
)

// ShareUDPOutcome tells the Linux NFQUEUE dispatcher how to verdict an inbound
// UDP packet on a port co-hosted with an existing web service (e.g. HTTP/3).
type ShareUDPOutcome uint8

const (
	// ShareUDPPass accepts the packet without marking conntrack so subsequent
	// fragments of an incomplete QUIC Initial flight still reach the queue.
	ShareUDPPass ShareUDPOutcome = iota
	// ShareUDPPassMark marks the flow as non-kot (MarkSharePass) and accepts it
	// so future packets bypass NFQUEUE straight to the co-hosted web service.
	ShareUDPPassMark
	// ShareUDPConsume drops an already-marked kot packet after handling it locally.
	ShareUDPConsume
	// ShareUDPConsumeMark marks the flow as kot (MarkShareHijack) and drops it so
	// the co-hosted web service never sees kot packets.
	ShareUDPConsumeMark
)

const shareHijackMark uint32 = 0x4b430200

// rejectSharedPacket returns ShareUDPConsume if this 5-tuple is already marked
// as an active kot session (preventing a corrupted/replayed/stale packet from
// flipping conntrack ct mark to ShareUDPPassMark and permanently blackholing
// the live session to the co-hosted web service).
func rejectSharedPacket(pktMark uint32) ShareUDPOutcome {
	if pktMark == shareHijackMark {
		return ShareUDPConsume
	}
	return ShareUDPPassMark
}

// EnableSharedResponder attaches a raw IPPROTO_UDP reply socket (Linux) so
// ServerConn can answer authenticated packets received via NFQUEUE on a port
// already bound by another process (e.g. Caddy/Nginx HTTP/3 on UDP :443).
func (s *ServerConn) EnableSharedResponder(passMark uint32) error {
	r, err := newRawUDPResponder(passMark)
	if err != nil {
		return err
	}
	s.mu.Lock()
	old := s.shareSender
	s.shareSender = r
	s.mu.Unlock()
	if old != nil {
		_ = old.close()
	}
	return nil
}

func (s *ServerConn) sendReplyForPeer(peer *serverPeer, sock *net.UDPConn, addr *net.UDPAddr, wire []byte) error {
	if sock != nil {
		_, err := sock.WriteToUDP(wire, addr)
		return err
	}
	s.mu.RLock()
	sender := s.shareSender
	s.mu.RUnlock()
	if sender == nil {
		return errSharedSenderUnavailable
	}
	localPort := uint16(peer.sharedDstPort.Load())
	localIPPtr := peer.sharedLocalIP.Load()
	if localPort == 0 || localIPPtr == nil || !localIPPtr.IsValid() {
		return errSharedSenderUnavailable
	}
	return sender.sendFromPort(*localIPPtr, localPort, addr, wire)
}

func (s *ServerConn) sendReplyBatchForPeer(peer *serverPeer, addr *net.UDPAddr, pkts [][]byte) (int, error) {
	if len(pkts) == 0 {
		return 0, nil
	}
	s.mu.RLock()
	sender := s.shareSender
	s.mu.RUnlock()
	if sender == nil {
		return 0, errSharedSenderUnavailable
	}
	localPort := uint16(peer.sharedDstPort.Load())
	localIPPtr := peer.sharedLocalIP.Load()
	if localPort == 0 || localIPPtr == nil || !localIPPtr.IsValid() {
		return 0, errSharedSenderUnavailable
	}
	return sender.sendBatchFromPort(*localIPPtr, localPort, addr, pkts)
}

func (s *ServerConn) sendSharedInitialReply(localIP netip.Addr, localPort uint16, dst *net.UDPAddr, wire []byte) error {
	s.mu.RLock()
	sender := s.shareSender
	s.mu.RUnlock()
	if sender == nil {
		return errSharedSenderUnavailable
	}
	return sender.sendFromPort(localIP, localPort, dst, wire)
}

// HandleSharedUDPPacket inspects a UDP packet intercepted from NFQUEUE on a
// shared port (e.g. UDP :443). Authenticated kot packets are processed locally
// and replied to with source port localPort via rawUDPResponder; all other
// packets return ShareUDPPassMark so conntrack forwards the flow natively to
// the co-hosted web service.
func (s *ServerConn) HandleSharedUDPPacket(src *net.UDPAddr, localIP netip.Addr, localPort uint16, rawPkt []byte, pktMark uint32) ShareUDPOutcome {
	if len(rawPkt) == 0 || src == nil || localPort == 0 {
		return rejectSharedPacket(pktMark)
	}
	rt := s.rtCfg.Load()
	var unwrapBuf [2048]byte
	pkt, ok := obfsUnwrap(unwrapBuf[:0], rawPkt, rt.obfs)
	if !ok {
		return rejectSharedPacket(pktMark)
	}
	if isLongHeader(pkt) {
		pktType, _, _, _, hdrOK := parseQUICLongHeaderIDs(pkt)
		if !hdrOK {
			return rejectSharedPacket(pktMark)
		}
		if pktType == 2 {
			// Synthetic QUIC Handshake Finished sent by kot client after Initial.
			_, dcid, _, _, _ := parseQUICLongHeaderIDs(pkt)
			if len(dcid) == dcidLen {
				var key [dcidLen]byte
				copy(key[:], dcid)
				s.mu.RLock()
				peer := s.byDCID[key]
				s.mu.RUnlock()
				if peer != nil {
					if pktMark == shareHijackMark {
						return ShareUDPConsume
					}
					return ShareUDPConsumeMark
				}
			}
			return rejectSharedPacket(pktMark)
		}
		return s.handleSharedInitial(src, localIP, localPort, pkt, rt, pktMark)
	}

	dcid, ok := parseShortDCID(pkt)
	if !ok {
		return rejectSharedPacket(pktMark)
	}
	s.mu.RLock()
	peer := s.byDCID[dcid]
	s.mu.RUnlock()
	if peer == nil {
		return rejectSharedPacket(pktMark)
	}
	var plainBuf [2048]byte
	nowNs := time.Now().UnixNano()
	fk, pl, usedEpoch, err := peer.dual.open(plainBuf[:0], pkt, nowNs)
	if err != nil {
		if err == errReplay {
			if pktMark == shareHijackMark {
				return ShareUDPConsume
			}
			return ShareUDPConsumeMark
		}
		return rejectSharedPacket(pktMark)
	}
	peer.lastRxNs.Store(nowNs)
	ipCopy := localIP.Unmap()
	peer.sharedLocalIP.Store(&ipCopy)
	peer.sharedDstPort.Store(uint32(localPort))
	if peer.txSock.Load() != nil {
		peer.txSock.Store(nil)
	}
	curTX := peer.txAddr.Load()
	if curTX == nil || curTX.Port != src.Port || !curTX.IP.Equal(src.IP) {
		peer.txAddr.Store(cloneUDPAddr(src))
	}
	if usedEpoch == 1 && !peer.pqAcked.Swap(true) {
		peer.pqMu.Lock()
		if peer.pqNext != nil {
			peer.dual.activateTX(peer.pqNext)
		}
		peer.pqMu.Unlock()
	}
	s.processPeerFrame(peer, fk, pl, rt)
	if pktMark == shareHijackMark {
		return ShareUDPConsume
	}
	return ShareUDPConsumeMark
}

func (s *ServerConn) handleSharedInitial(src *net.UDPAddr, localIP netip.Addr, localPort uint16, pkt []byte, rt *runtimeCfg, pktMark uint32) ShareUDPOutcome {
	now := time.Now()
	_, dcid, _, _, ok := parseQUICLongHeaderIDs(pkt)
	if !ok || len(dcid) == 0 {
		return rejectSharedPacket(pktMark)
	}
	dec, err := openQUICInitialPacket(pkt, dcid, true)
	if err != nil {
		return rejectSharedPacket(pktMark)
	}
	pendingKey := string(dcid)
	s.pendingMu.Lock()
	pe := s.pendingInits[pendingKey]
	if pe == nil {
		if len(s.pendingInits) >= 4096 {
			for k, v := range s.pendingInits {
				if now.Sub(v.createdAt) >= 5*time.Second {
					delete(s.pendingInits, k)
				}
			}
			if len(s.pendingInits) >= 4096 {
				s.pendingMu.Unlock()
				return rejectSharedPacket(pktMark)
			}
		}
		pe = &pendingQUICInit{
			src:       cloneUDPAddr(src),
			createdAt: now,
		}
		s.pendingInits[pendingKey] = pe
	}
	chMsg, complete := pe.reasm.add(dec.cryptoFrags)
	if complete {
		delete(s.pendingInits, pendingKey)
	}
	s.pendingMu.Unlock()
	if !complete {
		if pktMark == shareHijackMark {
			return ShareUDPConsume
		}
		// Wait for remaining ClientHello fragments without poisoning conntrack mark.
		return ShareUDPPass
	}

	req, err := parseAndVerifyQUICClientHello(chMsg, dcid, rt.psk, rt.serverNames, now)
	if err != nil {
		return rejectSharedPacket(pktMark)
	}
	var nonce16 [16]byte
	copy(nonce16[:12], req.cliNonce[:])
	if s.nonces.seenOrAdd(nonce16, now) {
		if cached, ok := s.lookupInitResp(nonce16, now); ok {
			ipCopy := localIP.Unmap()
			for _, wp := range cached {
				_ = s.sendSharedInitialReply(ipCopy, localPort, src, obfsWrap(wp, rt.obfs))
			}
			if pktMark == shareHijackMark {
				return ShareUDPConsume
			}
			return ShareUDPConsumeMark
		}
		return rejectSharedPacket(pktMark)
	}
	cliPub, err := ecdh.X25519().NewPublicKey(req.x25519Pub[:])
	if err != nil {
		return rejectSharedPacket(pktMark)
	}
	srvPriv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return rejectSharedPacket(pktMark)
	}
	xShared, err := srvPriv.ECDH(cliPub)
	if err != nil {
		return rejectSharedPacket(pktMark)
	}
	ekObj, err := mlkem.NewEncapsulationKey768(req.mlkemEK)
	if err != nil {
		return rejectSharedPacket(pktMark)
	}
	mlkemShared, mlkemCT := ekObj.Encapsulate()
	negCipher := negotiateCipherID(req.cipherPref, rt.cipherPref)

	var sessDCID [dcidLen]byte
	_, _ = rand.Read(sessDCID[:])
	respPkts, srvNonce, err := buildQUICServerInitialAndHandshake(
		rt.psk, dcid, dec.scid, sessDCID[:], dec.pn, req.cliNonce,
		srvPriv.PublicKey().Bytes(), mlkemCT, negCipher,
	)
	if err != nil {
		return rejectSharedPacket(pktMark)
	}
	ek, err := deriveV3PQSessionKeys(xShared, mlkemShared, rt.psk, req.cliNonce[:], srvNonce[:], false)
	if err != nil {
		return rejectSharedPacket(pktMark)
	}
	es, err := newEpochState(0, sessDCID, negCipher, ek)
	if err != nil {
		return rejectSharedPacket(pktMark)
	}
	stable := cloneUDPAddr(src)
	peer := &serverPeer{
		dcid:       sessDCID,
		stableAddr: stable,
		stableKey:  stable.String(),
		baseEpoch:  es,
		dual:       newDualEpochCipher(es),
	}
	ipCopy := localIP.Unmap()
	peer.sharedLocalIP.Store(&ipCopy)
	peer.sharedDstPort.Store(uint32(localPort))
	peer.txAddr.Store(cloneUDPAddr(src))
	peer.txSock.Store(nil)
	peer.lastRxNs.Store(now.UnixNano())

	s.mu.Lock()
	if old := s.byStable[peer.stableKey]; old != nil {
		delete(s.byDCID, old.dcid)
	}
	s.byDCID[peer.dcid] = peer
	s.byStable[peer.stableKey] = peer
	s.mu.Unlock()
	s.storeInitResp(nonce16, respPkts, now)

	for _, wp := range respPkts {
		_ = s.sendSharedInitialReply(ipCopy, localPort, src, obfsWrap(wp, rt.obfs))
	}
	if pktMark == shareHijackMark {
		return ShareUDPConsume
	}
	return ShareUDPConsumeMark
}
