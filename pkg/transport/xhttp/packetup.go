package xhttp

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"sync"
	"sync/atomic"
	"time"
)

const (
	maxPacketUpBody       = 1 << 20        // 1 MiB server cap per seq POST
	maxPacketUpBatch      = 128 * 1024     // 128 KiB client batch cap per seq POST
	maxPacketUpQueued     = 8 << 20        // 8 MiB server out-of-order buffer cap
	maxPacketUpOutOfOrder = 128            // max buffered out-of-order seq chunks
	maxPacketUpInFlight   = 4              // concurrent pipelined HTTP/2 POSTs
	maxPacketUpClientBuf  = 2 << 20        // 2 MiB client write buffer backpressure
	packetUpPostTimeout   = 20 * time.Second
	packetUpMaxRetries    = 2
	packetUpCoalesceBytes = 32 * 1024      // dispatch immediately once >=32 KiB queued
	packetUpCoalesceDelay = 10 * time.Millisecond
)

var packetUpChunkPool = sync.Pool{
	New: func() any {
		b := make([]byte, maxPacketUpBatch)
		return &b
	},
}

type packetUpSendFunc func(ctx context.Context, seq uint64, payload []byte) error

// packetUpWriter batches Write calls and dispatches them as ordered, pipelined
// Content-Length POST requests (seq=1, 2, ... after handshake seq=0).
type packetUpWriter struct {
	ctx      context.Context
	send     packetUpSendFunc
	onFatal  func()
	nextSeq  uint64
	mu       sync.Mutex
	cond     *sync.Cond
	buf      []byte
	inFlight int
	err      error
	closed   bool
	doneCh   chan struct{}
	stopCtx  func() bool
	wg       sync.WaitGroup
}

func newPacketUpWriter(ctx context.Context, startSeq uint64, send packetUpSendFunc) *packetUpWriter {
	pw := &packetUpWriter{
		ctx:     ctx,
		send:    send,
		nextSeq: startSeq,
		doneCh:  make(chan struct{}),
	}
	pw.cond = sync.NewCond(&pw.mu)
	// Wake any Write blocked on backpressure if the session context is cancelled.
	pw.stopCtx = context.AfterFunc(ctx, func() {
		pw.mu.Lock()
		pw.cond.Broadcast()
		pw.mu.Unlock()
	})
	pw.wg.Add(1)
	go pw.loop()
	return pw
}

func (w *packetUpWriter) Write(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	for len(w.buf) >= maxPacketUpClientBuf && !w.closed && w.err == nil && w.ctx.Err() == nil {
		w.cond.Wait()
	}
	if w.err != nil {
		return 0, w.err
	}
	if w.closed {
		return 0, io.ErrClosedPipe
	}
	if err := w.ctx.Err(); err != nil {
		return 0, err
	}
	w.buf = append(w.buf, p...)
	w.cond.Signal()
	return len(p), nil
}

func (w *packetUpWriter) loop() {
	defer w.wg.Done()
	for {
		w.mu.Lock()
		for (len(w.buf) == 0 || w.inFlight >= maxPacketUpInFlight) && !w.closed && w.err == nil {
			w.cond.Wait()
		}
		if w.err != nil || (w.closed && len(w.buf) == 0) {
			w.mu.Unlock()
			return
		}
		// Adaptive micro-batching: when idle (inFlight == 0) dispatch immediately
		// with 0ms latency; while a POST is already in flight, briefly coalesce
		// tiny frames (e.g., 12B smux cmdUPD window updates) up to 32 KiB or 10ms
		// to dramatically cut Cloudflare Worker POST request consumption.
		if w.inFlight > 0 && len(w.buf) < packetUpCoalesceBytes && !w.closed && w.err == nil {
			var expired atomic.Bool
			timer := time.AfterFunc(packetUpCoalesceDelay, func() {
				expired.Store(true)
				w.mu.Lock()
				w.cond.Broadcast()
				w.mu.Unlock()
			})
			for w.inFlight > 0 && len(w.buf) < packetUpCoalesceBytes && !w.closed && w.err == nil && !expired.Load() {
				w.cond.Wait()
			}
			timer.Stop()
			if w.err != nil || (w.closed && len(w.buf) == 0) {
				w.mu.Unlock()
				return
			}
		}
		n := len(w.buf)
		if n > maxPacketUpBatch {
			n = maxPacketUpBatch
		}
		pooled := packetUpChunkPool.Get().(*[]byte)
		chunk := (*pooled)[:n]
		copy(chunk, w.buf[:n])
		w.buf = append(w.buf[:0], w.buf[n:]...)
		seq := w.nextSeq
		w.nextSeq++
		w.inFlight++
		w.cond.Broadcast()
		w.mu.Unlock()

		w.wg.Add(1)
		go func(s uint64, data []byte, poolRef *[]byte) {
			defer w.wg.Done()
			defer packetUpChunkPool.Put(poolRef)
			var err error
			retryLoop:
			for attempt := 0; attempt <= packetUpMaxRetries; attempt++ {
				err = w.send(w.ctx, s, data)
				if err == nil || w.ctx.Err() != nil {
					break
				}
				w.mu.Lock()
				closed := w.closed
				w.mu.Unlock()
				if closed || attempt == packetUpMaxRetries {
					break
				}
				// Do not retry non-transient client/auth errors (400/401/403).
				if se, ok := err.(*httpStatusError); ok && se.code >= 400 && se.code < 500 && se.code != http.StatusTooManyRequests && se.code != http.StatusRequestTimeout {
					break
				}
				backoff := time.Duration(150*(attempt+1)) * time.Millisecond
				t := time.NewTimer(backoff)
				select {
				case <-t.C:
				case <-w.ctx.Done():
					t.Stop()
					break retryLoop
				case <-w.doneCh:
					t.Stop()
					break retryLoop
				}
			}
			w.mu.Lock()
			w.inFlight--
			triggerFatal := false
			if err != nil && w.err == nil && !w.closed {
				w.err = err
				triggerFatal = true
			}
			fatalFn := w.onFatal
			w.cond.Broadcast()
			w.mu.Unlock()
			if triggerFatal && fatalFn != nil {
				fatalFn()
			}
		}(seq, chunk, pooled)
	}
}

func (w *packetUpWriter) Close() error {
	w.mu.Lock()
	if !w.closed {
		w.closed = true
		close(w.doneCh)
		if w.stopCtx != nil {
			w.stopCtx()
		}
		w.cond.Broadcast()
	}
	w.mu.Unlock()
	return nil
}

func doPacketUpPost(
	ctx context.Context,
	client *http.Client,
	baseURL string,
	reqHost string,
	psk []byte,
	streamID string,
	cfActive bool,
	cfAuthToken string,
	cfAuthHeader string,
	path string,
	seq uint64,
	payload []byte,
) error {
	postCtx, cancel := context.WithTimeout(ctx, packetUpPostTimeout)
	defer cancel()
	urlStr := fmt.Sprintf("%s&seq=%d", baseURL, seq)
	req, err := http.NewRequestWithContext(postCtx, http.MethodPost, urlStr, bytes.NewReader(payload))
	if err != nil {
		return err
	}
	req.ContentLength = int64(len(payload))
	if reqHost != "" {
		req.Host = reqHost
	}
	req.Header.Set("Content-Type", "application/octet-stream")
	now := time.Now()
	req.Header.Set(authHeaderName, makeReqAuthHeader(psk, http.MethodPost, streamID, now))
	if cfActive {
		req.Header.Set(cfAuthHeader, makeCFAuthHeader(cfAuthToken, http.MethodPost, reqHost, path, now))
	}
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return &httpStatusError{op: fmt.Sprintf("POST seq=%d", seq), code: resp.StatusCode}
	}
	return nil
}

type httpStatusError struct {
	op   string
	code int
}

func (e *httpStatusError) Error() string {
	return fmt.Sprintf("xhttp: %s status %d", e.op, e.code)
}

// packetUpStream reorders concurrent seq POST chunks and feeds them strictly
// in order into an io.PipeReader consumed by serverStreamHandshake/aeadStreamConn.
type packetUpStream struct {
	pr       *io.PipeReader
	pw       *io.PipeWriter
	mu       sync.Mutex
	cond     *sync.Cond
	nextSeq  uint64
	buf      map[uint64][]byte
	bufBytes int
	closed   atomic.Bool
	doneCh   chan struct{}
}

func newPacketUpStream() *packetUpStream {
	pr, pw := io.Pipe()
	ps := &packetUpStream{
		pr:     pr,
		pw:     pw,
		buf:    make(map[uint64][]byte),
		doneCh: make(chan struct{}),
	}
	ps.cond = sync.NewCond(&ps.mu)
	go ps.drainLoop()
	return ps
}

func (ps *packetUpStream) push(seq uint64, data []byte) error {
	ps.mu.Lock()
	defer ps.mu.Unlock()
	if ps.closed.Load() {
		return io.ErrClosedPipe
	}
	if seq < ps.nextSeq {
		return nil // duplicate/stale
	}
	if _, exists := ps.buf[seq]; exists {
		return nil
	}
	if len(ps.buf) >= maxPacketUpOutOfOrder || ps.bufBytes+len(data) > maxPacketUpQueued {
		return errors.New("xhttp: packet-up buffer overflow")
	}
	ps.buf[seq] = data
	ps.bufBytes += len(data)
	ps.cond.Signal()
	return nil
}

func (ps *packetUpStream) drainLoop() {
	defer func() { _ = ps.pw.Close() }()
	for {
		ps.mu.Lock()
		for {
			if ps.closed.Load() {
				ps.mu.Unlock()
				return
			}
			if _, ok := ps.buf[ps.nextSeq]; ok {
				break
			}
			ps.cond.Wait()
		}
		chunk := ps.buf[ps.nextSeq]
		delete(ps.buf, ps.nextSeq)
		ps.bufBytes -= len(chunk)
		ps.nextSeq++
		ps.mu.Unlock()
		if len(chunk) == 0 {
			continue
		}
		if _, err := ps.pw.Write(chunk); err != nil {
			ps.close()
			return
		}
	}
}

func (ps *packetUpStream) close() {
	if ps.closed.Swap(true) {
		return
	}
	close(ps.doneCh)
	ps.mu.Lock()
	ps.buf = nil
	ps.bufBytes = 0
	ps.cond.Broadcast()
	ps.mu.Unlock()
	_ = ps.pw.Close()
	_ = ps.pr.Close()
}
