package tunnel

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"io"
	"math"
	"net"
	"testing"
	"time"

	"kcp-over-tcp/internal/config"
)

type sliceConn struct {
	r *bytes.Reader
	w bytes.Buffer
}

func (c *sliceConn) Read(p []byte) (int, error)       { return c.r.Read(p) }
func (c *sliceConn) Write(p []byte) (int, error)      { return c.w.Write(p) }
func (c *sliceConn) Close() error                     { return nil }
func (c *sliceConn) LocalAddr() net.Addr              { return &net.TCPAddr{} }
func (c *sliceConn) RemoteAddr() net.Addr             { return &net.TCPAddr{} }
func (c *sliceConn) SetDeadline(time.Time) error      { return nil }
func (c *sliceConn) SetReadDeadline(time.Time) error  { return nil }
func (c *sliceConn) SetWriteDeadline(time.Time) error { return nil }

func FuzzTunnelWireFraming(f *testing.F) {
	// Seed valid ctrl frames (without leading CtrlMagic) and stripe pipe headers.
	f.Add([]byte{ctrlOpBandwidth, 0x00, 0xFA, 0x00, 0xFA})
	f.Add([]byte{ctrlOpCaps, capStripeReinject | capWarmStream | capDynamicFEC | capStreamFEC, 0, 0, 0})
	f.Add([]byte{ctrlOpMaxBandwidth, 0x03, 0xE8, 0x03, 0xE8})
	f.Add([]byte{ctrlOpFEC, fecCtrlFlagDynamic | fecCtrlFlagHasMem, 20, 10, 0})
	f.Add([]byte{ctrlOpResume, 0x01, 0x00, 0x00, 0x32})

	for _, pad := range []byte{0, 32, 160, 255} {
		initV2 := make([]byte, ctrlInitV2ReqHdr-1+int(pad))
		initV2[0] = ctrlOpInitV2
		initV2[1] = pad
		binary.BigEndian.PutUint16(initV2[2:4], 200)
		binary.BigEndian.PutUint16(initV2[4:6], 200)
		binary.BigEndian.PutUint16(initV2[6:8], 1000)
		binary.BigEndian.PutUint16(initV2[8:10], 1000)
		initV2[10] = capStripeReinject | capWarmStream | capDynamicFEC | capStreamFEC
		initV2[11] = fecCtrlFlagSeed | fecCtrlFlagDynamic
		f.Add(initV2)
	}

	var stripeSeed [10]byte
	binary.BigEndian.PutUint64(stripeSeed[0:8], 0x0102030405060708)
	stripeSeed[8] = 3
	stripeSeed[9] = 1
	f.Add(stripeSeed[:])
	f.Add([]byte{ctrlOpInitV2, 10}) // truncated initV2
	f.Add([]byte{})

	srv := &Server{
		cfg: &config.Config{
			KCP: config.KCPConfig{
				Mode:             "brutal",
				BandwidthMbps:    500,
				MaxBandwidthMbps: 1000,
				DataShards:       10,
				ParityShards:     3,
			},
		},
		hostReinject: make(map[string]bool),
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		c1 := &sliceConn{r: bytes.NewReader(data)}
		srv.handleCtrlStream(c1, nil, nil)

		c2 := &sliceConn{r: bytes.NewReader(data)}
		_, _, _, _ = readStripePipeHeaderRest(c2)
	})
}

func FuzzLossReportAndTracker(f *testing.F) {
	r1 := encodeLossReportOOB(123, 0x02, 1000, 50)
	r2 := encodeLossReportOOBV2(250, 0x01, 2000, 120, 42, -12.5, true)
	r2NoOWD := encodeLossReportOOBV2(0, 0, 500, 0, 0, 0, false)
	f.Add(r1[:], []byte{10, 1, 20, 0, 5, 3, 2, 1}, uint16(123), byte(1), uint32(1000), uint32(50), uint16(42), int16(-125), true)
	f.Add(r2[:], []byte{64, 0, 32, 32, 1, 0, 100, 20}, uint16(500), byte(3), uint32(99999), uint32(1234), uint16(0), int16(5000), true)
	f.Add(r2NoOWD[:], []byte{}, uint16(0), byte(0), uint32(0), uint32(0), uint16(0xFFFF), int16(0), false)
	f.Add([]byte{}, []byte{0, 255, 255, 0}, uint16(1000), byte(0xFF), uint32(1), uint32(1), uint16(1), int16(0), true)

	f.Fuzz(func(t *testing.T, raw []byte, script []byte, pm uint16, fl byte, exp, lost uint32, qMs uint16, slope10 int16, hasOWD bool) {
		_, _, _, _, _ = decodeLossReportOOB(raw)
		_, _, _, _, _, _, _, _ = decodeLossReportOOBAny(raw)

		e1 := encodeLossReportOOB(pm, fl, exp, lost)
		dpm, dfl, dexp, dlost, ok := decodeLossReportOOB(e1[:])
		if !ok || dpm != pm || dfl != fl || dexp != exp || dlost != lost {
			t.Fatalf("v1 loss report round-trip mismatch: ok=%v got=(%d,%d,%d,%d) want=(%d,%d,%d,%d)",
				ok, dpm, dfl, dexp, dlost, pm, fl, exp, lost)
		}

		e2 := encodeLossReportOOBV2(pm, fl, exp, lost, qMs, float64(slope10)/10.0, hasOWD)
		dpm2, dfl2, dexp2, dlost2, _, _, dHasOWD, ok2 := decodeLossReportOOBAny(e2[:])
		wantHasOWD := hasOWD && qMs != owdQueueInvalid
		if !ok2 || dpm2 != pm || dfl2 != fl || dexp2 != exp || dlost2 != lost || dHasOWD != wantHasOWD {
			t.Fatalf("v2 loss report round-trip mismatch: ok=%v hasOWD=%v/%v", ok2, dHasOWD, wantHasOWD)
		}

		var lt lossTracker
		var ot owdTracker
		now := time.Now()
		for i := 0; i+1 < len(script); i += 2 {
			deliv := uint64(script[i] % 80)
			l := uint64(script[i+1] % 40)
			lt.Observe(deliv, l)
			if i%6 == 0 {
				lt.SubtractReorder(l / 2)
			}
			_ = lt.BurstLevel()
			rxMs := uint32(i*20 + 100)
			pktTS := uint32(i*20 + int(script[i]))
			ot.Observe(now.Add(time.Duration(i*20)*time.Millisecond), rxMs, pktTS)
			q := ot.QueueMs()
			sl := ot.SlopeMsPerSec()
			if q < 0 || math.IsNaN(sl) || math.IsInf(sl, 0) {
				t.Fatalf("invalid owdTracker state: q=%d slope=%v", q, sl)
			}

			loss := lt.Loss()
			burst := lt.ConditionalBurstLoss()
			if math.IsNaN(loss) || math.IsInf(loss, 0) || loss < 0 || loss > 1.0 {
				t.Fatalf("invalid lossTracker.Loss() = %v", loss)
			}
			if math.IsNaN(burst) || math.IsInf(burst, 0) || burst < loss || burst > 0.75 {
				// Note: loss > 0.75 is possible; burst is clamped to [min(loss,0.75), 0.75].
				wantMin := loss
				if wantMin > 0.75 {
					wantMin = 0.75
				}
				if math.IsNaN(burst) || math.IsInf(burst, 0) || burst < wantMin || burst > 0.75 {
					t.Fatalf("invalid ConditionalBurstLoss() = %v (loss=%v)", burst, loss)
				}
			}
			if lt.ringLen < 0 || lt.ringLen > lossRingSize || lt.ringLost < 0 || lt.ringLost > lt.ringLen {
				t.Fatalf("invalid ring state: ringLost=%d ringLen=%d", lt.ringLost, lt.ringLen)
			}
		}
	})
}

func FuzzStripeChunkFraming(f *testing.F) {
	makeChunk := func(seq, length uint32, body []byte) []byte {
		var h [stripeChunkHdrLen]byte
		binary.BigEndian.PutUint32(h[0:4], seq)
		binary.BigEndian.PutUint32(h[4:8], length)
		return append(h[:], body...)
	}
	f.Add(makeChunk(0, 5, []byte("hello")), append(makeChunk(1, 5, []byte("world")), makeChunk(2, 0, nil)...))
	f.Add(makeChunk(0, stripeChunkRST, nil), makeChunk(1, 4, []byte("late")))
	f.Add(makeChunk(0, stripeMaxChunkSize+1, nil), []byte{})
	f.Add([]byte{0, 0, 0, 1}, []byte{})

	f.Fuzz(func(t *testing.T, p0, p1 []byte) {
		if len(p0) > 8192 {
			p0 = p0[:8192]
		}
		if len(p1) > 8192 {
			p1 = p1[:8192]
		}
		c0 := &sliceConn{r: bytes.NewReader(p0)}
		c1 := &sliceConn{r: bytes.NewReader(p1)}
		sc := NewStripedConn([]net.Conn{c0, c1})
		_, _ = io.ReadAll(io.LimitReader(sc, 32*1024))
		_ = sc.Close()

		sc.rxMu.Lock()
		rem := sc.rxBuffered
		sc.rxMu.Unlock()
		if rem != 0 {
			t.Fatalf("expected rxBuffered==0 after Close, got %d", rem)
		}
	})
}

func FuzzFECMemoryUnmarshalAndResolve(f *testing.F) {
	f.Add([]byte(`{"node-a":{"down_fec_pct":30,"up_fec_pct":10,"loss_pct":5,"down_bw_mbps":200,"min_rtt_ms":40,"updated_at":1790000000}}`), "node-a", int64(1790000100))
	f.Add([]byte(`{"node-b":{"down_fec_pct":-5,"up_fec_pct":999,"loss_pct":-1,"down_bw_mbps":99999,"min_rtt_ms":-2,"updated_at":1}}`), "node-b", int64(100))
	f.Add([]byte(`not-json`), "node-a", int64(100))
	f.Add([]byte(`{}`), "", int64(0))

	f.Fuzz(func(t *testing.T, raw []byte, key string, nowUnix int64) {
		if len(raw) > 8192 {
			return
		}
		nodes := make(map[string]NodeFECMemory)
		_ = json.Unmarshal(raw, &nodes)
		st := &FECMemoryStore{nodes: nodes}
		now := time.Unix(nowUnix, 0)

		down, up, hasMem := st.ResolveInitial(key, now, extMaxFECPct)
		if hasMem && (down < 0 || down > fecMemMaxInitPct || up < 0 || up > fecMemMaxInitPct) {
			t.Fatalf("ResolveInitial out of bounds: down=%d up=%d", down, up)
		}
		if loss, hasLoss := st.ResolveInitialLoss(key, now); hasLoss && (loss < 0 || loss > 0.80) {
			t.Fatalf("ResolveInitialLoss out of bounds: %v", loss)
		}
		_, _, _ = st.ResolveResume(key, now)

		st.Update(key, down+10, up-5, true, true, now)
		st.UpdateLoss(key, 150, now)
		st.UpdatePathResume(key, 500, 45, now)
	})
}
