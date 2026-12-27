package faketcp

import (
	"runtime"
	"sync"
	"sync/atomic"
	"time"

	"kcp-over-tcp/internal/crypto"
	"kcp-over-tcp/internal/packet"
	"kcp-over-tcp/internal/rawlink"
)

const rxInlineFastPathMaxBytes = 256

type muxPortHandler struct {
	onFrame      func(*packet.ParsedFrame)
	onOwnedFrame func(*packet.ParsedFrame, *[packet.MaxFrameSize]byte)
	cipherHint   func() (tlsMode bool, hintSegLen int)
	onAuthDrop   func()
}

type muxRXJob struct {
	onFrame func(*packet.ParsedFrame)
	onOwned func(*packet.ParsedFrame, *[packet.MaxFrameSize]byte)
	parsed  packet.ParsedFrame
	buf     *[packet.MaxFrameSize]byte
}

// ClientMux demultiplexes a single shared RawLink across multiple client Fake-TCP
// connections (supporting conn_num > 1 and ephemeral port rotation on reconnect
// without reopening libpcap/Npcap handles).
type ClientMux struct {
	link           rawlink.RawLink
	linkBatch      rawlink.BatchWriter
	linkGSO        rawlink.GSOBatchWriter
	verifyChecksum bool
	pool           *packet.FramePool
	rxWorkers      []chan muxRXJob
	rxInFlight     []atomic.Int32
	coarseNowNs    atomic.Int64
	workerWG       sync.WaitGroup

	mu           sync.Mutex
	handlers     map[uint16]muxPortHandler
	handlersSnap atomic.Pointer[map[uint16]muxPortHandler]
	closed       bool
	done         chan struct{}
}

func NewClientMux(link rawlink.RawLink, verifyChecksum bool) *ClientMux {
	nWorkers := runtime.NumCPU()
	if nWorkers < 2 {
		nWorkers = 0
	} else if nWorkers > 4 {
		nWorkers = 4
	}
	var workers []chan muxRXJob
	var inFlight []atomic.Int32
	if nWorkers > 0 {
		workers = make([]chan muxRXJob, nWorkers)
		inFlight = make([]atomic.Int32, nWorkers)
		for i := range workers {
			workers[i] = make(chan muxRXJob, 4096)
		}
	}

	bw, _ := link.(rawlink.BatchWriter)
	gso, _ := link.(rawlink.GSOBatchWriter)
	initMap := make(map[uint16]muxPortHandler)
	m := &ClientMux{
		link:           link,
		linkBatch:      bw,
		linkGSO:        gso,
		verifyChecksum: verifyChecksum,
		pool:           packet.NewFramePool(),
		rxWorkers:      workers,
		rxInFlight:     inFlight,
		handlers:       make(map[uint16]muxPortHandler),
		done:           make(chan struct{}),
	}
	m.coarseNowNs.Store(time.Now().UnixNano())
	m.handlersSnap.Store(&initMap)
	for i, ch := range m.rxWorkers {
		m.workerWG.Add(1)
		go m.rxWorkerLoop(i, ch)
	}
	go m.readLoop()
	return m
}

func (m *ClientMux) publishHandlersLocked() {
	snap := make(map[uint16]muxPortHandler, len(m.handlers))
	for k, v := range m.handlers {
		snap[k] = v
	}
	m.handlersSnap.Store(&snap)
}

func (m *ClientMux) rxWorkerLoop(shard int, ch chan muxRXJob) {
	defer m.workerWG.Done()
	var parsed packet.ParsedFrame
	for job := range ch {
		parsed = job.parsed
		if job.onOwned != nil {
			job.onOwned(&parsed, job.buf)
		} else {
			job.onFrame(&parsed)
			m.pool.Put(job.buf)
		}
		m.rxInFlight[shard].Add(-1)
	}
}

func (m *ClientMux) readLoop() {
	defer func() {
		for _, ch := range m.rxWorkers {
			close(ch)
		}
		m.workerWG.Wait()
		close(m.done)
	}()
	var parsed packet.ParsedFrame
	var pktCount uint32
	for {
		raw, err := m.link.ZeroCopyReadPacketData()
		if err != nil {
			return
		}
		if (pktCount & 31) == 0 {
			m.coarseNowNs.Store(time.Now().UnixNano())
		}
		pktCount++
		if err := packet.ParseFrameDataFast(raw, m.verifyChecksum, &parsed); err != nil {
			continue
		}
		snap := m.handlersSnap.Load()
		h, ok := (*snap)[parsed.DstPort]
		if !ok || h.onFrame == nil {
			continue
		}
		// Offload non-empty non-SYN/RST data payloads to per-port sharded workers so
		// striped KCP pipes decrypt concurrently across CPU cores while preserving strict FIFO
		// ordering per flow. When the shard queue is empty, tiny packets (e.g. KCP ACKs <=256B)
		// run inline to avoid unnecessary copy + channel futex wakeups.
		if len(parsed.Payload) > 0 && (parsed.Flags&(packet.FlagSYN|packet.FlagRST)) == 0 {
			maxSeg := packet.MaxTCPPayload
			if parsed.SrcIP.Is6() {
				maxSeg = packet.MaxTCPPayloadV6
			}
			// De-coalesce >MTU Linux NIC GRO frames into individual <=MaxFrameSize sub-frames
			// dispatched sequentially onto the exact same per-flow RX worker shard.
			if len(parsed.Payload) > maxSeg {
				tlsMode := false
				hintSeg := 0
				if h.cipherHint != nil {
					tlsMode, hintSeg = h.cipherHint()
				}
				var subBuf [64][]byte
				subs, ok := crypto.SplitCoalescedFrames(parsed.Payload, tlsMode, hintSeg, subBuf[:])
				if !ok {
					if h.onAuthDrop != nil {
						h.onAuthDrop()
					}
					continue
				}
				subSeq := parsed.Seq
				for _, sub := range subs {
					if len(sub) > packet.MaxFrameSize {
						break
					}
					if nWorkers := len(m.rxWorkers); nWorkers > 0 {
						shard := int(parsed.DstPort) % nWorkers
						ch := m.rxWorkers[shard]
						buf := m.pool.Get()
						n := copy(buf[:], sub)
						subParsed := parsed
						subParsed.Seq = subSeq
						subParsed.Payload = buf[:n]
						job := muxRXJob{
							onFrame: h.onFrame,
							onOwned: h.onOwnedFrame,
							parsed:  subParsed,
							buf:     buf,
						}
						m.rxInFlight[shard].Add(1)
						select {
						case ch <- job:
						default:
							m.rxInFlight[shard].Add(-1)
							m.pool.Put(buf)
						}
					} else {
						subParsed := parsed
						subParsed.Seq = subSeq
						subParsed.Payload = sub
						h.onFrame(&subParsed)
					}
					subSeq += uint32(len(sub))
				}
				continue
			}

			if nWorkers := len(m.rxWorkers); nWorkers > 0 && len(parsed.Payload) <= packet.MaxFrameSize {
				shard := int(parsed.DstPort) % nWorkers
				ch := m.rxWorkers[shard]
				if len(parsed.Payload) <= rxInlineFastPathMaxBytes && m.rxInFlight[shard].Load() == 0 {
					h.onFrame(&parsed)
					continue
				}
				buf := m.pool.Get()
				n := copy(buf[:], parsed.Payload)
				job := muxRXJob{
					onFrame: h.onFrame,
					onOwned: h.onOwnedFrame,
					parsed:  parsed,
					buf:     buf,
				}
				job.parsed.Payload = buf[:n]
				m.rxInFlight[shard].Add(1)
				select {
				case ch <- job:
				default:
					m.rxInFlight[shard].Add(-1)
					m.pool.Put(buf)
				}
				continue
			}
		}
		h.onFrame(&parsed)
	}
}

func (m *ClientMux) AllocatePort(handler func(*packet.ParsedFrame)) (uint16, error) {
	return m.allocatePortHandlers(muxPortHandler{onFrame: handler})
}

func (m *ClientMux) allocatePortOwned(onFrame func(*packet.ParsedFrame), onOwned func(*packet.ParsedFrame, *[packet.MaxFrameSize]byte), cipherHint func() (bool, int), onAuthDrop func()) (uint16, error) {
	return m.allocatePortHandlers(muxPortHandler{onFrame: onFrame, onOwnedFrame: onOwned, cipherHint: cipherHint, onAuthDrop: onAuthDrop})
}

func (m *ClientMux) allocatePortHandlers(h muxPortHandler) (uint16, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed {
		return 0, ErrConnClosed
	}
	for i := 0; i < 64; i++ {
		p := randomEphemeralPort()
		if _, exists := m.handlers[p]; !exists {
			m.handlers[p] = h
			m.publishHandlersLocked()
			return p, nil
		}
	}
	for port := 49152; port <= 65535; port++ {
		p := uint16(port)
		if _, exists := m.handlers[p]; !exists {
			m.handlers[p] = h
			m.publishHandlersLocked()
			return p, nil
		}
	}
	return 0, ErrHandshakeFail
}

func (m *ClientMux) ReleasePort(port uint16) {
	m.mu.Lock()
	if _, exists := m.handlers[port]; exists {
		delete(m.handlers, port)
		m.publishHandlersLocked()
	}
	m.mu.Unlock()
}

func (m *ClientMux) WritePacketData(data []byte) error {
	return m.link.WritePacketData(data)
}

func (m *ClientMux) WritePacketBatch(frames [][]byte) (int, error) {
	if m.linkBatch != nil {
		return m.linkBatch.WritePacketBatch(frames)
	}
	for i, f := range frames {
		if err := m.link.WritePacketData(f); err != nil {
			return i, err
		}
	}
	return len(frames), nil
}

func (m *ClientMux) GSOEnabled() bool {
	return m.linkGSO != nil && m.linkGSO.GSOEnabled()
}

func (m *ClientMux) WriteGSOBatch(items []rawlink.GSOBatchItem) (int, error) {
	if m.linkGSO == nil {
		return 0, rawlink.ErrGSOUnsupported
	}
	return m.linkGSO.WriteGSOBatch(items)
}

func (m *ClientMux) Close() error {
	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		return nil
	}
	m.closed = true
	m.mu.Unlock()
	err := m.link.Close()
	<-m.done
	return err
}
