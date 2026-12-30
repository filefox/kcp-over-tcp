package faketcp

import (
	"sync"
	"sync/atomic"
	"time"

	"kot/internal/packet"
	"kot/internal/rawlink"
)

const rxInlineFastPathMaxBytes = 256

type muxPortHandler struct {
	onFrame       func(*packet.ParsedFrame)
	onOwnedFrame  func(*packet.ParsedFrame, *[packet.MaxFrameSize]byte)
	cipherHint    func() (tlsMode bool, hintSegLen int)
	onOversized   func(*packet.ParsedFrame) bool
	onAuthDrop    func()
	onRxQueueDrop func()
	onGatewayMAC  func(oldMAC, newMAC [6]byte)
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
	linkStrict     rawlink.StrictPacketWriter
	linkBatch      rawlink.BatchWriter
	linkGSO        rawlink.GSOBatchWriter
	verifyChecksum bool
	pool           *packet.FramePool
	rxWorkers      []chan muxRXJob
	rxInFlight     []atomic.Int32
	coarseNowNs    atomic.Int64
	lastRxNs       atomic.Int64
	workerWG       sync.WaitGroup

	mu           sync.Mutex
	handlers     map[uint16]muxPortHandler
	handlersSnap atomic.Pointer[map[uint16]muxPortHandler]
	closed       bool
	dead         atomic.Bool
	readErr      error
	onDead       atomic.Pointer[func(error)]
	clockStop    chan struct{}
	done         chan struct{}
}

func NewClientMux(link rawlink.RawLink, verifyChecksum bool) *ClientMux {
	nWorkers := defaultRXWorkerCount()
	var workers []chan muxRXJob
	var inFlight []atomic.Int32
	if nWorkers > 0 {
		workers = make([]chan muxRXJob, nWorkers)
		inFlight = make([]atomic.Int32, nWorkers)
		for i := range workers {
			workers[i] = make(chan muxRXJob, 1024)
		}
	}

	sw, _ := link.(rawlink.StrictPacketWriter)
	bw, _ := link.(rawlink.BatchWriter)
	gso, _ := link.(rawlink.GSOBatchWriter)
	initMap := make(map[uint16]muxPortHandler)
	m := &ClientMux{
		link:           link,
		linkStrict:     sw,
		linkBatch:      bw,
		linkGSO:        gso,
		verifyChecksum: verifyChecksum,
		pool:           packet.NewFramePool(),
		rxWorkers:      workers,
		rxInFlight:     inFlight,
		handlers:       make(map[uint16]muxPortHandler),
		clockStop:      make(chan struct{}),
		done:           make(chan struct{}),
	}
	m.coarseNowNs.Store(time.Now().UnixNano())
	m.handlersSnap.Store(&initMap)
	m.workerWG.Add(1)
	go m.coarseClockLoop()
	for i, ch := range m.rxWorkers {
		m.workerWG.Add(1)
		go m.rxWorkerLoop(i, ch)
	}
	go m.readLoop()
	return m
}

func (m *ClientMux) coarseClockLoop() {
	defer m.workerWG.Done()
	ticker := time.NewTicker(25 * time.Millisecond)
	defer ticker.Stop()
	for {
		select {
		case <-m.clockStop:
			return
		case now := <-ticker.C:
			m.coarseNowNs.Store(now.UnixNano())
		}
	}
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

func (m *ClientMux) enqueueWorker(shard int, h muxPortHandler, parsed packet.ParsedFrame, payload []byte) {
	ch := m.rxWorkers[shard]
	buf := m.pool.Get()
	n := copy(buf[:], payload)
	parsed.Payload = buf[:n]
	job := muxRXJob{
		onFrame: h.onFrame,
		onOwned: h.onOwnedFrame,
		parsed:  parsed,
		buf:     buf,
	}
	m.rxInFlight[shard].Add(1)
	select {
	case ch <- job:
	default:
		m.rxInFlight[shard].Add(-1)
		if h.onRxQueueDrop != nil {
			h.onRxQueueDrop()
		}
		m.pool.Put(buf)
	}
}

func (m *ClientMux) readLoop() {
	var exitErr error
	unexpected := false
	defer func() {
		close(m.clockStop)
		for _, ch := range m.rxWorkers {
			close(ch)
		}
		m.workerWG.Wait()
		m.mu.Lock()
		wasClosed := m.closed
		m.closed = true
		m.dead.Store(true)
		if !wasClosed {
			unexpected = true
			if exitErr == nil {
				exitErr = ErrConnClosed
			}
			m.readErr = exitErr
		}
		m.mu.Unlock()
		if unexpected {
			_ = m.link.Close()
		}
		close(m.done)
		if unexpected {
			if fnPtr := m.onDead.Load(); fnPtr != nil && *fnPtr != nil {
				go (*fnPtr)(exitErr)
			}
		}
	}()
	var parsed packet.ParsedFrame
	var pktCount uint32
	nWorkers := len(m.rxWorkers)
	inFlightFn := func(sh int) int32 { return m.rxInFlight[sh].Load() }
	exitErr = readPacketLoopErr(m.link, func(raw []byte) {
		if (pktCount & 31) == 0 {
			m.coarseNowNs.Store(time.Now().UnixNano())
		}
		pktCount++
		if err := packet.ParseFrameDataFast(raw, m.verifyChecksum, &parsed); err != nil {
			return
		}
		snap := m.handlersSnap.Load()
		h, ok := (*snap)[parsed.DstPort]
		if !ok || h.onFrame == nil {
			return
		}
		if nowNs := m.coarseNowNs.Load(); nowNs > 0 {
			m.lastRxNs.Store(nowNs)
		}
		if len(parsed.Payload) > 0 && (parsed.Flags&(packet.FlagSYN|packet.FlagRST)) == 0 {
			shard := 0
			if nWorkers > 0 {
				shard = int(parsed.DstPort) % nWorkers
			}
			dispatchRXPayload(
				parsed.Payload, parsed.Seq, parsed.SrcIP.Is6(), nWorkers, shard, inFlightFn,
				h.cipherHint,
				func() bool { return h.onOversized != nil && h.onOversized(&parsed) },
				h.onAuthDrop,
				func(subSeq uint32, sub []byte) {
					subParsed := parsed
					subParsed.Seq = subSeq
					subParsed.Payload = sub
					h.onFrame(&subParsed)
				},
				func(sh int, subSeq uint32, sub []byte) {
					subParsed := parsed
					subParsed.Seq = subSeq
					m.enqueueWorker(sh, h, subParsed, sub)
				},
			)
			return
		}
		h.onFrame(&parsed)
	})
}

func (m *ClientMux) AllocatePort(handler func(*packet.ParsedFrame)) (uint16, error) {
	return m.allocatePortHandlers(muxPortHandler{onFrame: handler})
}

func (m *ClientMux) allocatePortOwned(onFrame func(*packet.ParsedFrame), onOwned func(*packet.ParsedFrame, *[packet.MaxFrameSize]byte), cipherHint func() (bool, int), onAuthDrop, onRxQueueDrop func()) (uint16, error) {
	return m.allocatePortOwnedWithMAC(onFrame, onOwned, cipherHint, onAuthDrop, onRxQueueDrop, nil)
}

func (m *ClientMux) allocatePortOwnedWithMAC(onFrame func(*packet.ParsedFrame), onOwned func(*packet.ParsedFrame, *[packet.MaxFrameSize]byte), cipherHint func() (bool, int), onAuthDrop, onRxQueueDrop func(), onGatewayMAC func(oldMAC, newMAC [6]byte)) (uint16, error) {
	return m.allocatePortHandlers(muxPortHandler{onFrame: onFrame, onOwnedFrame: onOwned, cipherHint: cipherHint, onAuthDrop: onAuthDrop, onRxQueueDrop: onRxQueueDrop, onGatewayMAC: onGatewayMAC})
}

// UpdateGatewayMAC notifies every active ClientConn sharing this mux to patch
// outgoing Ethernet destination MAC bytes in-place when oldMAC matches (or is zero).
func (m *ClientMux) UpdateGatewayMAC(oldMAC, newMAC [6]byte) {
	snap := m.handlersSnap.Load()
	if snap == nil {
		return
	}
	for _, h := range *snap {
		if h.onGatewayMAC != nil {
			h.onGatewayMAC(oldMAC, newMAC)
		}
	}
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

func (m *ClientMux) WritePacketDataStrict(data []byte) error {
	if m.linkStrict != nil {
		return m.linkStrict.WritePacketDataStrict(data)
	}
	return m.link.WritePacketData(data)
}

// IsClosed reports whether the mux has been closed or its readLoop exited unexpectedly.
func (m *ClientMux) IsClosed() bool {
	if m.dead.Load() {
		return true
	}
	m.mu.Lock()
	c := m.closed
	m.mu.Unlock()
	return c
}

// LastRxTime returns the approximate timestamp of the last valid packet
// dispatched to a registered handler (zero if no packet has been received yet).
func (m *ClientMux) LastRxTime() time.Time {
	ns := m.lastRxNs.Load()
	if ns <= 0 {
		return time.Time{}
	}
	return time.Unix(0, ns)
}

// Done is closed once readLoop and its RX workers have exited.
func (m *ClientMux) Done() <-chan struct{} {
	return m.done
}

// Err returns the unexpected readLoop exit error, if any.
func (m *ClientMux) Err() error {
	m.mu.Lock()
	err := m.readErr
	m.mu.Unlock()
	return err
}

// SetOnDead registers a callback invoked asynchronously once if readLoop exits
// unexpectedly (i.e. before Close was called).
func (m *ClientMux) SetOnDead(fn func(error)) {
	if fn == nil {
		m.onDead.Store(nil)
		return
	}
	m.onDead.Store(&fn)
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
