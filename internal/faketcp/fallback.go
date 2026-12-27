package faketcp

import (
	"context"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"kcp-over-tcp/internal/netbind"
	"kcp-over-tcp/internal/packet"
)

const (
	maxFallbackPeers    = 64
	maxFallbackOOO      = 8
	fallbackDialTimeout = 3 * time.Second
	fallbackMaxLifetime = 15 * time.Second
)

// fallbackPeer transparently relays an unauthenticated active probe (e.g. openssl, curl,
// scanner) from Fake-TCP to a real HTTPS fallback server (Xray REALITY-style fallback),
// returning genuine TLS certificates and HTTP responses instead of acting as a blackhole.
// Authenticated proxy traffic never touches this path (zero hot-path overhead).
type fallbackPeer struct {
	mu       sync.Mutex
	key      PeerKey
	tpl      packet.HeaderTemplate
	sndNxt   uint32
	rcvNxt   uint32
	ooo      map[uint32][]byte
	finSeen  bool
	finSeq   uint32
	ipID     atomic.Uint32
	peerMSS  uint16
	tsOn     bool
	tsOffset uint32
	peerTS   atomic.Uint32
	winTrack tcpWindowTracker
	inCh     chan []byte
	finCh    chan struct{}
	finOnce  sync.Once
	doneCh   chan struct{}
	closed   atomic.Bool
}

func (fp *fallbackPeer) close() {
	if !fp.closed.Swap(true) {
		close(fp.doneCh)
	}
}

// ingestLocked reassembles incoming TCP segments in strict sequence order so
// multi-segment or out-of-order probes (e.g. >1500B post-quantum TLS ClientHello)
// are forwarded intact to the real HTTPS fallback origin.
func (fp *fallbackPeer) ingestLocked(seq uint32, payload []byte, hasFIN bool) (ready []byte, fireFIN bool) {
	if len(payload) > 0 {
		endSeq := seq + uint32(len(payload))
		if !SeqAfter(seq, fp.rcvNxt) {
			if SeqAfter(endSeq, fp.rcvNxt) {
				skip := int(fp.rcvNxt - seq)
				ready = append(ready, payload[skip:]...)
				fp.rcvNxt = endSeq
			}
		} else if len(fp.ooo) < maxFallbackOOO {
			if prev, exists := fp.ooo[seq]; !exists || len(payload) > len(prev) {
				fp.ooo[seq] = append([]byte(nil), payload...)
			}
		}
	}

	for len(fp.ooo) > 0 {
		progressed := false
		for oSeq, oData := range fp.ooo {
			oEnd := oSeq + uint32(len(oData))
			if !SeqAfter(oSeq, fp.rcvNxt) {
				delete(fp.ooo, oSeq)
				if SeqAfter(oEnd, fp.rcvNxt) {
					skip := int(fp.rcvNxt - oSeq)
					ready = append(ready, oData[skip:]...)
					fp.rcvNxt = oEnd
					progressed = true
				}
			}
		}
		if !progressed {
			break
		}
	}

	if hasFIN {
		fp.finSeen = true
		fp.finSeq = seq + uint32(len(payload))
	}
	if fp.finSeen && !SeqAfter(fp.finSeq, fp.rcvNxt) {
		fp.rcvNxt = fp.finSeq + 1
		fp.finSeen = false
		fireFIN = true
	}
	return ready, fireFIN
}

func (s *ServerConn) startFallback(key PeerKey, pe *pendingEntry, pkt *packet.ParsedFrame) {
	if s.cfg.FallbackAddr == "" {
		return
	}

	s.mu.Lock()
	if _, exists := s.fallbacks[key]; exists || len(s.fallbacks) >= maxFallbackPeers {
		s.mu.Unlock()
		return
	}
	delete(s.pending, key)
	fp := &fallbackPeer{
		key:      key,
		tpl:      pe.tpl,
		sndNxt:   pe.isnS + 1,
		rcvNxt:   pe.isnC + 1,
		ooo:      make(map[uint32][]byte, 4),
		peerMSS:  pe.peerOffer.MSS,
		tsOn:     pe.peerOffer.TS,
		tsOffset: pe.tsOffset,
		inCh:     make(chan []byte, 32),
		finCh:    make(chan struct{}),
		doneCh:   make(chan struct{}),
	}
	fp.peerTS.Store(pe.peerOffer.TSVal)
	if fp.tsOn && len(pkt.Options) > 0 {
		if opt := packet.ParseTCPOptions(pkt.Options); opt.TS {
			fp.peerTS.Store(opt.TSVal)
		}
	}
	fp.ipID.Store(pe.ipID.Load())
	fp.winTrack.init(serverProfileLinux.initWindow(pe.tpl.IsIPv6()), serverProfileLinux.maxWin, serverProfileLinux.wscale)
	fp.winTrack.setNegotiatedScale(serverProfileLinux.wscale, pe.peerOffer.Scale)
	fp.winTrack.onRecv(uint32(len(pkt.Payload)))
	ready, fireFIN := fp.ingestLocked(pkt.Seq, pkt.Payload, (pkt.Flags&packet.FlagFIN) != 0)
	s.fallbacks[key] = fp
	s.fallbackCount.Store(int32(len(s.fallbacks)))
	s.mu.Unlock()

	// Immediately ACK prober's current contiguous rcvNxt (or dup-ACK if seg 2 arrived before seg 1).
	s.sendFallbackACK(fp)

	if len(ready) > 0 {
		fp.inCh <- ready
	}
	if fireFIN {
		fp.finOnce.Do(func() { close(fp.finCh) })
	}

	go s.runFallback(fp)
}

func (s *ServerConn) handleFallbackFrame(fp *fallbackPeer, pkt *packet.ParsedFrame) {
	if (pkt.Flags & packet.FlagRST) != 0 {
		fp.close()
		return
	}
	if fp.tsOn && len(pkt.Options) > 0 {
		if opt := packet.ParseTCPOptions(pkt.Options); opt.TS {
			fp.peerTS.Store(opt.TSVal)
		}
	}
	hasFIN := (pkt.Flags & packet.FlagFIN) != 0
	if len(pkt.Payload) == 0 && !hasFIN {
		return
	}

	fp.winTrack.onRecv(uint32(len(pkt.Payload)))
	fp.mu.Lock()
	ready, fireFIN := fp.ingestLocked(pkt.Seq, pkt.Payload, hasFIN)
	fp.mu.Unlock()

	// Always ACK payload/FIN frames so out-of-order segments trigger fast retransmit.
	s.sendFallbackACK(fp)

	if len(ready) > 0 {
		select {
		case fp.inCh <- ready:
		case <-fp.doneCh:
		default:
		}
	}
	if fireFIN {
		fp.finOnce.Do(func() { close(fp.finCh) })
	}
}

func (s *ServerConn) sendFallbackACK(fp *fallbackPeer) {
	fp.mu.Lock()
	seq, ack := fp.sndNxt, fp.rcvNxt
	fp.mu.Unlock()
	buf := s.pool.Get()
	win := fp.winTrack.advertise(0, 0, seq)
	var n int
	if fp.tsOn {
		n = fp.tpl.BuildACKWithTS(buf[:], seq, ack, win, tcpTimestampMs(fp.tsOffset), fp.peerTS.Load(), uint16(fp.ipID.Add(1)))
	} else {
		n = fp.tpl.BuildACKWithWindow(buf[:], seq, ack, win, uint16(fp.ipID.Add(1)))
	}
	_ = s.link.WritePacketData(buf[:n])
	s.pool.Put(buf)
}

func (s *ServerConn) sendFallbackFIN(fp *fallbackPeer) {
	fp.mu.Lock()
	seq, ack := fp.sndNxt, fp.rcvNxt
	fp.sndNxt++
	fp.mu.Unlock()
	buf := s.pool.Get()
	win := fp.winTrack.advertise(0, 0, seq)
	var n int
	var err error
	if fp.tsOn {
		n, err = fp.tpl.BuildDataFrameWithTS(buf[:], 0, seq, ack, packet.FlagFIN|packet.FlagACK, win, tcpTimestampMs(fp.tsOffset), fp.peerTS.Load(), uint16(fp.ipID.Add(1)))
	} else {
		n, err = fp.tpl.BuildDataFrameWithOpts(buf[:], 0, seq, ack, packet.FlagFIN|packet.FlagACK, win, uint16(fp.ipID.Add(1)))
	}
	if err == nil {
		_ = s.link.WritePacketData(buf[:n])
	}
	s.pool.Put(buf)
}

func (s *ServerConn) sendFallbackData(fp *fallbackPeer, data []byte) {
	segMax := effectiveSegMSSWithLocal(&fp.tpl, fp.peerMSS, s.effectiveLocalMSS(fp.tpl.IsIPv6(), 0))
	if fp.tsOn && segMax > 12 {
		segMax -= 12
	}
	for len(data) > 0 {
		n := len(data)
		if n > segMax {
			n = segMax
		}
		seg := data[:n]
		data = data[n:]

		flags := packet.FlagACK
		if len(data) == 0 {
			flags = packet.FlagPSH | packet.FlagACK
		}
		fp.mu.Lock()
		seq, ack := fp.sndNxt, fp.rcvNxt
		fp.sndNxt += uint32(n)
		fp.mu.Unlock()

		buf := s.pool.Get()
		hdrLen := fp.tpl.HeaderLen()
		copy(buf[hdrLen:], seg)
		win := fp.winTrack.advertise(0, 0, seq)
		var frameLen int
		var err error
		if fp.tsOn {
			frameLen, err = fp.tpl.BuildDataFrameWithTS(buf[:], n, seq, ack, flags, win, tcpTimestampMs(fp.tsOffset), fp.peerTS.Load(), uint16(fp.ipID.Add(1)))
		} else {
			frameLen, err = fp.tpl.BuildDataFrameWithOpts(buf[:], n, seq, ack, flags, win, uint16(fp.ipID.Add(1)))
		}
		if err == nil {
			_ = s.link.WritePacketData(buf[:frameLen])
		}
		s.pool.Put(buf)
	}
}

func (s *ServerConn) runFallback(fp *fallbackPeer) {
	defer func() {
		fp.close()
		s.mu.Lock()
		delete(s.fallbacks, fp.key)
		s.fallbackCount.Store(int32(len(s.fallbacks)))
		s.mu.Unlock()
	}()

	// Wait for first in-order byte from prober (immediate in normal case; waits for
	// missing segment 1 if segment 2 arrived out-of-order first).
	var initial []byte
	select {
	case initial = <-fp.inCh:
	case <-fp.doneCh:
		return
	case <-s.doneCh:
		return
	case <-time.After(fallbackDialTimeout):
		return
	}

	dialCtx, dialCancel := context.WithTimeout(context.Background(), fallbackDialTimeout)
	go func() {
		select {
		case <-fp.doneCh:
			dialCancel()
		case <-s.doneCh:
			dialCancel()
		case <-dialCtx.Done():
		}
	}()
	dialer := netbind.NewDialer(fallbackDialTimeout, s.cfg.OutboundInterface)
	up, err := dialer.DialContext(dialCtx, "tcp", s.cfg.FallbackAddr)
	dialCancel()
	if err != nil {
		s.sendFallbackFIN(fp)
		return
	}
	defer up.Close()
	_ = up.SetDeadline(time.Now().Add(fallbackMaxLifetime))

	if _, err := up.Write(initial); err != nil {
		s.sendFallbackFIN(fp)
		return
	}

	// Forward subsequent prober payloads (e.g. TLS CCS+Finished+HTTP GET) to fallback server.
	go func() {
		for {
			select {
			case <-fp.doneCh:
				return
			case <-s.doneCh:
				_ = up.Close()
				return
			case <-fp.finCh:
				// Drain any queued in-order chunks before half-closing upstream.
				for {
					select {
					case chunk := <-fp.inCh:
						if _, err := up.Write(chunk); err != nil {
							_ = up.Close()
							return
						}
					default:
						if tc, ok := up.(*net.TCPConn); ok {
							_ = tc.CloseWrite()
						}
						return
					}
				}
			case chunk := <-fp.inCh:
				if _, err := up.Write(chunk); err != nil {
					_ = up.Close()
					return
				}
			}
		}
	}()

	// Stream real fallback server responses (ServerHello, real X.509 cert chain, HTTP) back to prober.
	rbuf := make([]byte, 8192)
	for {
		n, err := up.Read(rbuf)
		if n > 0 {
			s.sendFallbackData(fp, rbuf[:n])
		}
		if err != nil {
			if err != io.EOF {
				// Graceful close regardless of upstream timeout/reset.
			}
			break
		}
	}
	s.sendFallbackFIN(fp)
}
