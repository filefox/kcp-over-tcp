// Package stats tracks atomic packet, byte, stream, and KCP telemetry counters
// with periodic log reporting.
package stats

import (
	"context"
	"sync/atomic"
	"time"

	kcp "github.com/xtaci/kcp-go/v5"
)

type Counters struct {
	TxPackets     atomic.Uint64
	RxPackets     atomic.Uint64
	TxBytes       atomic.Uint64
	RxBytes       atomic.Uint64
	AuthDrops     atomic.Uint64
	RxQueueDrops  atomic.Uint64
	ActiveStreams atomic.Int64
	Reconnects    atomic.Uint64
}

func (c *Counters) AddTx(n int) {
	c.TxPackets.Add(1)
	c.TxBytes.Add(uint64(n))
}

func (c *Counters) AddRx(n int) {
	c.RxPackets.Add(1)
	c.RxBytes.Add(uint64(n))
}

func (c *Counters) IncAuthDrop() {
	c.AuthDrops.Add(1)
}

func (c *Counters) IncRxQueueDrop() {
	c.RxQueueDrops.Add(1)
}

func (c *Counters) IncStream() {
	c.ActiveStreams.Add(1)
}

func (c *Counters) DecStream() {
	c.ActiveStreams.Add(-1)
}

func (c *Counters) IncReconnect() {
	c.Reconnects.Add(1)
}

// StartReporter periodically logs delta PPS, throughput, active streams, drops, and reconnects.
func (c *Counters) StartReporter(ctx context.Context, interval time.Duration, logf func(string, ...any)) {
	if interval <= 0 || logf == nil {
		return
	}
	go c.runReporter(ctx, interval, logf)
}

func (c *Counters) runReporter(ctx context.Context, interval time.Duration, logf func(string, ...any)) {
	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	var prevTxPkt, prevRxPkt, prevTxB, prevRxB uint64
	var prevOutSegs, prevRetrans, prevFastRetrans, prevEarlyRetrans, prevLost, prevFECRec uint64
	secs := interval.Seconds()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			txPkt := c.TxPackets.Load()
			rxPkt := c.RxPackets.Load()
			txB := c.TxBytes.Load()
			rxB := c.RxBytes.Load()

			txPPS := float64(txPkt-prevTxPkt) / secs
			rxPPS := float64(rxPkt-prevRxPkt) / secs
			txKBps := float64(txB-prevTxB) / secs / 1024.0
			rxKBps := float64(rxB-prevRxB) / secs / 1024.0
			prevTxPkt, prevRxPkt, prevTxB, prevRxB = txPkt, rxPkt, txB, rxB

			snap := kcp.DefaultSnmp.Copy()
			dOut := snap.OutSegs - prevOutSegs
			dRet := snap.RetransSegs - prevRetrans
			dFast := snap.FastRetransSegs - prevFastRetrans
			dEarly := snap.EarlyRetransSegs - prevEarlyRetrans
			dLost := snap.LostSegs - prevLost
			dFEC := snap.FECRecovered - prevFECRec
			prevOutSegs, prevRetrans, prevFastRetrans, prevEarlyRetrans, prevLost, prevFECRec =
				snap.OutSegs, snap.RetransSegs, snap.FastRetransSegs, snap.EarlyRetransSegs, snap.LostSegs, snap.FECRecovered

			if rxDrops := c.RxQueueDrops.Load(); rxDrops > 0 {
				logf("[stats] tx=%.1f pps (%.1f KB/s) rx=%.1f pps (%.1f KB/s) streams=%d auth_drops=%d rx_drops=%d reconnects=%d kcp(out=%d retrans=%d fast=%d early=%d lost=%d fec_rec=%d)",
					txPPS, txKBps, rxPPS, rxKBps, c.ActiveStreams.Load(), c.AuthDrops.Load(), rxDrops, c.Reconnects.Load(),
					dOut, dRet, dFast, dEarly, dLost, dFEC)
			} else {
				logf("[stats] tx=%.1f pps (%.1f KB/s) rx=%.1f pps (%.1f KB/s) streams=%d auth_drops=%d reconnects=%d kcp(out=%d retrans=%d fast=%d early=%d lost=%d fec_rec=%d)",
					txPPS, txKBps, rxPPS, rxKBps, c.ActiveStreams.Load(), c.AuthDrops.Load(), c.Reconnects.Load(),
					dOut, dRet, dFast, dEarly, dLost, dFEC)
			}
		}
	}
}
