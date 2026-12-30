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
	packetUpMaxRetries    = 3
	packetUpCoalesceBytes = 32 * 1024      // dispatch immediately once >=32 KiB queued
	packetUpCoalesceDelay = 10 * time.Millisecond
)

var (
	// Tunable for deterministic tail-hedging and timeout unit tests.
	packetUpPostTimeout = 8 * time.Second
	packetUpHedgeDelay  = 2500 * time.Millisecond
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
	ctx         context.Context
	cancel      context.CancelFunc
	send        packetUpSendFunc
	onFatal     func()
	hedgeDelay  time.Duration
	postTimeout time.Duration
	nextSeq     uint64
	mu          sync.Mutex
	cond        *sync.Cond
	buf         []byte
	inFlight    int
	err         error
	closed      bool
	doneCh      chan struct{}
	stopCtx     func() bool
	wg          sync.WaitGroup
}

func newPacketUpWriter(ctx context.Context, startSeq uint64, send packetUpSendFunc) *packetUpWriter {
	wctx, wcancel := context.WithCancel(ctx)
	pw := &packetUpWriter{
		ctx:         wctx,
		cancel:      wcancel,
		send:        send,
		hedgeDelay:  packetUpHedgeDelay,
		postTimeout: packetUpPostTimeout,
		nextSeq:     startSeq,
		doneCh:      make(chan struct{}),
	}
	pw.cond = sync.NewCond(&pw.mu)
	// Wake any Write blocked on backpressure if the session context is cancelled.
	pw.stopCtx = context.AfterFunc(wctx, func() {
		pw.mu.Lock()
		pw.buf = nil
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
	defer func() {
		w.mu.Lock()
		w.buf = nil
		w.mu.Unlock()
		w.wg.Done()
	}()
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
			err, safeToRecycle := w.sendWithHedgingAndRetry(s, data)
			if safeToRecycle {
				packetUpChunkPool.Put(poolRef)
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

func isNonRetryablePacketUpErr(err error) bool {
	if se, ok := err.(*httpStatusError); ok {
		// Do not retry client/auth/quota errors: 429 should trigger immediate
		// multi-domain CF failover rather than stalling on an exhausted Worker.
		return se.code >= 400 && se.code < 500 && se.code != http.StatusRequestTimeout
	}
	return false
}

// sendWithHedgingAndRetry transmits one idempotent seq POST chunk with:
//  1. Tail-latency request hedging (Dean & Barroso, CACM 2013): if attempt 0
//     stalls past packetUpHedgeDelay (e.g. silent CDN HTTP/2 stream drop), a
//     hedged duplicate is launched in parallel since server packetUpStream.push
//     is strictly idempotent by seq; the first success cancels the slow twin.
//  2. Exponential backoff retries on transient 5xx/network errors.
//
// safeToRecycle is false if a background twin/canceled send may still reference
// data, preventing any pool reuse data race.
func (w *packetUpWriter) sendWithHedgingAndRetry(seq uint64, data []byte) (err error, safeToRecycle bool) {
	// Attempt 0 with optional idempotent tail hedge.
	if hedge := w.hedgeDelay; hedge > 0 && hedge < w.postTimeout {
		raceCtx, cancelRace := context.WithCancel(w.ctx)
		resCh := make(chan error, 2)
		w.wg.Add(1)
		go func() {
			defer w.wg.Done()
			resCh <- w.send(raceCtx, seq, data)
		}()

		hedgeTimer := time.NewTimer(hedge)
		var firstErr error
		hedged := false
		select {
		case firstErr = <-resCh:
			hedgeTimer.Stop()
			if firstErr == nil {
				cancelRace()
				return nil, true
			}
		case <-hedgeTimer.C:
			hedged = true
			hedgeCopy := append([]byte(nil), data...)
			w.wg.Add(1)
			go func() {
				defer w.wg.Done()
				resCh <- w.send(raceCtx, seq, hedgeCopy)
			}()
		case <-w.ctx.Done():
			hedgeTimer.Stop()
			cancelRace()
			return w.ctx.Err(), false
		}
		if hedged {
			select {
			case err1 := <-resCh:
				if err1 == nil {
					cancelRace()
					return nil, false
				}
				select {
				case err2 := <-resCh:
					cancelRace()
					if err2 == nil {
						return nil, true
					}
					firstErr = err2
				case <-w.ctx.Done():
					cancelRace()
					return w.ctx.Err(), false
				}
			case <-w.ctx.Done():
				cancelRace()
				return w.ctx.Err(), false
			}
		} else {
			cancelRace()
		}
		if w.ctx.Err() != nil || isNonRetryablePacketUpErr(firstErr) {
			return firstErr, !hedged
		}
		return w.retryRemaining(seq, data, firstErr), !hedged
	}

	err = w.send(w.ctx, seq, data)
	if err == nil || w.ctx.Err() != nil || isNonRetryablePacketUpErr(err) {
		return err, true
	}
	return w.retryRemaining(seq, data, err), true
}

func (w *packetUpWriter) retryRemaining(seq uint64, data []byte, lastErr error) error {
	backoff := 120 * time.Millisecond
	for attempt := 1; attempt <= packetUpMaxRetries; attempt++ {
		w.mu.Lock()
		closed := w.closed
		w.mu.Unlock()
		if closed || w.ctx.Err() != nil {
			return lastErr
		}
		t := time.NewTimer(backoff)
		select {
		case <-t.C:
		case <-w.ctx.Done():
			t.Stop()
			return w.ctx.Err()
		case <-w.doneCh:
			t.Stop()
			return io.ErrClosedPipe
		}
		err := w.send(w.ctx, seq, data)
		if err == nil || w.ctx.Err() != nil {
			return err
		}
		lastErr = err
		if isNonRetryablePacketUpErr(err) {
			return err
		}
		backoff = min((backoff*5)/2, 1000*time.Millisecond)
	}
	return lastErr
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

// Abort immediately cancels all in-flight POSTs and discards queued uplink data.
func (w *packetUpWriter) Abort() {
	w.mu.Lock()
	w.buf = nil
	if !w.closed {
		w.closed = true
		close(w.doneCh)
		if w.stopCtx != nil {
			w.stopCtx()
		}
		w.cond.Broadcast()
	}
	w.mu.Unlock()
	if w.cancel != nil {
		w.cancel()
	}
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
