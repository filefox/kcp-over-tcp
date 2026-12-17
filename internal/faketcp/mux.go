package faketcp

import (
	"runtime"
	"sync"

	"kcp-over-tcp/internal/packet"
	"kcp-over-tcp/internal/rawlink"
)

type muxRXJob struct {
	handler func(*packet.ParsedFrame)
	parsed  packet.ParsedFrame
	buf     *[packet.MaxFrameSize]byte
}

// ClientMux demultiplexes a single shared RawLink across multiple client Fake-TCP
// connections (supporting conn_num > 1 and ephemeral port rotation on reconnect
// without reopening libpcap/Npcap handles).
type ClientMux struct {
	link           rawlink.RawLink
	verifyChecksum bool
	pool           *packet.FramePool
	rxWorkers      []chan muxRXJob
	workerWG       sync.WaitGroup

	mu       sync.RWMutex
	handlers map[uint16]func(*packet.ParsedFrame)
	closed   bool
	done     chan struct{}
}

func NewClientMux(link rawlink.RawLink, verifyChecksum bool) *ClientMux {
	nWorkers := runtime.NumCPU()
	if nWorkers < 2 {
		nWorkers = 0
	} else if nWorkers > 4 {
		nWorkers = 4
	}
	var workers []chan muxRXJob
	if nWorkers > 0 {
		workers = make([]chan muxRXJob, nWorkers)
		for i := range workers {
			workers[i] = make(chan muxRXJob, 2048)
		}
	}

	m := &ClientMux{
		link:           link,
		verifyChecksum: verifyChecksum,
		pool:           packet.NewFramePool(),
		rxWorkers:      workers,
		handlers:       make(map[uint16]func(*packet.ParsedFrame)),
		done:           make(chan struct{}),
	}
	for _, ch := range m.rxWorkers {
		m.workerWG.Add(1)
		go m.rxWorkerLoop(ch)
	}
	go m.readLoop()
	return m
}

func (m *ClientMux) rxWorkerLoop(ch chan muxRXJob) {
	defer m.workerWG.Done()
	for job := range ch {
		job.handler(&job.parsed)
		m.pool.Put(job.buf)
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
	for {
		raw, err := m.link.ZeroCopyReadPacketData()
		if err != nil {
			return
		}
		if err := packet.ParseFrameDataFast(raw, m.verifyChecksum, &parsed); err != nil {
			continue
		}
		m.mu.RLock()
		h := m.handlers[parsed.DstPort]
		m.mu.RUnlock()
		if h == nil {
			continue
		}
		// Offload bulk data packets (>=512B) to per-port sharded multi-core workers so
		// striped KCP pipes decrypt concurrently across CPU cores in strict FIFO order,
		// while keeping small KCP ACKs (<512B) and handshake frames inline with 0us wake latency.
		if nWorkers := len(m.rxWorkers); nWorkers > 0 &&
			len(parsed.Payload) >= 512 && len(parsed.Payload) <= packet.MaxFrameSize &&
			(parsed.Flags&(packet.FlagSYN|packet.FlagRST)) == 0 {
			buf := m.pool.Get()
			n := copy(buf[:], parsed.Payload)
			job := muxRXJob{
				handler: h,
				parsed:  parsed,
				buf:     buf,
			}
			job.parsed.Payload = buf[:n]
			shard := int(parsed.DstPort) % nWorkers
			select {
			case m.rxWorkers[shard] <- job:
			default:
				m.pool.Put(buf)
			}
			continue
		}
		h(&parsed)
	}
}

func (m *ClientMux) AllocatePort(handler func(*packet.ParsedFrame)) (uint16, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed {
		return 0, ErrConnClosed
	}
	for i := 0; i < 64; i++ {
		p := randomEphemeralPort()
		if _, exists := m.handlers[p]; !exists {
			m.handlers[p] = handler
			return p, nil
		}
	}
	for p := uint16(32768); p <= 60999; p++ {
		if _, exists := m.handlers[p]; !exists {
			m.handlers[p] = handler
			return p, nil
		}
	}
	return 0, ErrHandshakeFail
}

func (m *ClientMux) ReleasePort(port uint16) {
	m.mu.Lock()
	delete(m.handlers, port)
	m.mu.Unlock()
}

func (m *ClientMux) WritePacketData(data []byte) error {
	return m.link.WritePacketData(data)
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
