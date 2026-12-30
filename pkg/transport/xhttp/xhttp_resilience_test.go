package xhttp

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestPacketUpTailHedgingRecoversStalledPost(t *testing.T) {
	origHedge := packetUpHedgeDelay
	origTimeout := packetUpPostTimeout
	packetUpHedgeDelay = 60 * time.Millisecond
	packetUpPostTimeout = 3 * time.Second
	t.Cleanup(func() {
		packetUpHedgeDelay = origHedge
		packetUpPostTimeout = origTimeout
	})

	var calls atomic.Int32
	var delivered sync.WaitGroup
	delivered.Add(1)
	var once sync.Once
	var attempt0Canceled atomic.Bool

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	pw := newPacketUpWriter(ctx, 1, func(pctx context.Context, seq uint64, payload []byte) error {
		n := calls.Add(1)
		if n == 1 {
			// Attempt 0 silently stalls (simulating a dropped CDN HTTP/2 POST stream).
			select {
			case <-pctx.Done():
				attempt0Canceled.Store(true)
				return pctx.Err()
			case <-time.After(2 * time.Second):
				return context.DeadlineExceeded
			}
		}
		// Hedged duplicate succeeds immediately!
		once.Do(func() { delivered.Done() })
		return nil
	})
	defer pw.Close()

	start := time.Now()
	if _, err := pw.Write([]byte("hedged-payload")); err != nil {
		t.Fatalf("Write: %v", err)
	}
	delivered.Wait()
	elapsed := time.Since(start)
	if elapsed > 400*time.Millisecond {
		t.Fatalf("expected hedged duplicate to recover within 400ms, took %s", elapsed)
	}

	deadline := time.Now().Add(time.Second)
	for time.Now().Before(deadline) && !attempt0Canceled.Load() {
		time.Sleep(10 * time.Millisecond)
	}
	if !attempt0Canceled.Load() {
		t.Fatal("expected winning hedge to cancel stalled attempt 0")
	}
}

func TestPacketUpCloseCancelsInFlightAndReleasesBuffer(t *testing.T) {
	origHedge := packetUpHedgeDelay
	packetUpHedgeDelay = 0
	t.Cleanup(func() { packetUpHedgeDelay = origHedge })

	inFlightCanceled := make(chan struct{}, 1)
	pw := newPacketUpWriter(context.Background(), 1, func(pctx context.Context, _ uint64, _ []byte) error {
		<-pctx.Done()
		select {
		case inFlightCanceled <- struct{}{}:
		default:
		}
		return pctx.Err()
	})
	if _, err := pw.Write([]byte("stuck-chunk")); err != nil {
		t.Fatalf("Write: %v", err)
	}
	time.Sleep(25 * time.Millisecond)
	pw.Abort()
	select {
	case <-inFlightCanceled:
	case <-time.After(time.Second):
		t.Fatal("expected packetUpWriter.Abort() to cancel stuck in-flight POST immediately")
	}
	pw.mu.Lock()
	bufNil := pw.buf == nil
	pw.mu.Unlock()
	if !bufNil {
		t.Fatal("expected Close() to release queued uplink buffer")
	}
}

func TestCFMultiDomainOrigin521DoesNotPoisonSharedWorker(t *testing.T) {
	clearCFPoolStates()
	entries := []CFDomainEntry{
		{Domain: "worker-a.invalid", AuthToken: "tok-a"},
		{Domain: "worker-b.invalid", AuthToken: "tok-b"},
	}
	markCFDomainSuccess(entries, "worker-a.invalid")

	// Origin-specific 521/522/523/525/526 must NOT cool down worker-a.invalid.
	for _, code := range []int{521, 522, 523, 525, 526} {
		markCFDomainFailure(entries, "worker-a.invalid", code)
		ord := orderedCFDomains(entries, time.Now())
		if ord[0].Domain != "worker-a.invalid" {
			t.Fatalf("origin status %d poisoned shared Worker domain: ordered[0]=%q", code, ord[0].Domain)
		}
	}

	// Worker-wide 429 MUST cool down worker-a.invalid and promote worker-b.invalid.
	markCFDomainFailure(entries, "worker-a.invalid", http.StatusTooManyRequests)
	ord := orderedCFDomains(entries, time.Now())
	if ord[0].Domain != "worker-b.invalid" {
		t.Fatalf("HTTP 429 failed to fail over from worker-a to worker-b: ordered[0]=%q", ord[0].Domain)
	}
}

func TestDirectXHTTPAbortedPostCancelsDownlink(t *testing.T) {
	psk := []byte("direct-abort-post-psk-123456")
	postDone := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			// Accept handshake bytes, then abruptly terminate POST (simulating middlebox/CDN reset).
			buf := make([]byte, 82)
			_, _ = r.Body.Read(buf)
			<-postDone
			w.Header().Set("Connection", "close")
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		// Hold GET open without sending anything to simulate idle downlink.
		flusher, _ := w.(http.Flusher)
		w.WriteHeader(http.StatusOK)
		if flusher != nil {
			flusher.Flush()
		}
		<-r.Context().Done()
	}))
	defer srv.Close()

	ap := netip.MustParseAddrPort(srv.Listener.Addr().String())
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	// Trigger POST abort 80ms after Dial starts; Dial must abort promptly rather than waiting full 2s timeout.
	go func() {
		time.Sleep(80 * time.Millisecond)
		close(postDone)
	}()
	start := time.Now()
	_, err := DialClient(ctx, ClientConfig{
		ServerIP:   ap.Addr(),
		ServerPort: ap.Port(),
		PSK:        psk,
		UseTLS:     false,
		Timeout:    2 * time.Second,
	})
	if err == nil {
		t.Fatal("expected DialClient to fail when POST is aborted with 502")
	}
	if elapsed := time.Since(start); elapsed > 800*time.Millisecond {
		t.Fatalf("direct POST abort took %s to cancel downlink (want < 800ms)", elapsed)
	}
}
