package tunnel

import (
	"crypto/rand"
	"encoding/binary"
	"io"
	"net"
	"time"

	kcp "github.com/xtaci/kcp-go/v5"
	"github.com/xtaci/smux"
)

const (
	// CtrlMagic is the leading byte on a smux stream carrying tunnel control frames.
	// Legacy un-striped streams start with 0x01; striped pipes start with 0x02.
	CtrlMagic         byte = 0x03
	WarmStreamMagic   byte = 0x04
	ctrlOpInitV2      byte = 0x06
	ctrlInitV2ReqHdr       = 19
	ctrlInitV2RespHdr      = 16
	capStripeReinject byte = 0x01
	capWarmStream     byte = 0x02
	capDynamicFEC     byte = 0x04
	capExtFEC         byte = 0x08
	capTailFEC        byte = 0x10
	capHARQ           byte = 0x20
	capStreamFEC      byte = 0x40

	fecCtrlFlagHasMem  byte = 0x01
	fecCtrlFlagDynamic byte = 0x02
	fecCtrlFlagSeed    byte = 0x04
	fecPctUnknown      byte = 0xFF
)

// negotiateBandwidthMbps returns min(local, remote) when both are > 0, or whichever side
// specified a positive limit. Returns 0 when neither side configured pacing.
func negotiateBandwidthMbps(local, remote int) int {
	if local > 0 && remote > 0 {
		if local < remote {
			return local
		}
		return remote
	}
	if local > 0 {
		return local
	}
	return remote
}

func clampUint16Mbps(mbps int) uint16 {
	if mbps <= 0 {
		return 0
	}
	if mbps > 65535 {
		return 65535
	}
	return uint16(mbps)
}

type ctrlInitV2Request struct {
	ReqDownMbps    int
	ReqUpMbps      int
	ReqMaxDownMbps int
	ReqMaxUpMbps   int
	Caps           byte
	WantFEC        bool
	WantDynamicFEC bool
	HasFECMem      bool
	FECDownPct     int
	FECUpPct       int
	ResumeDownMbps int
	ResumeMinRTTMs int
}

type ctrlInitV2Response struct {
	EffDownMbps    int
	EffUpMbps      int
	EffMaxDownMbps int
	EffMaxUpMbps   int
	AgreedCaps     byte
	DynamicFEC     bool
	EffFECDown     int
	EffFECUp       int
	MaxFECPct      int
}

func randomCtrlPadLen(min, span int) int {
	var b [2]byte
	if _, err := rand.Read(b[:]); err != nil {
		return min
	}
	return min + int(binary.BigEndian.Uint16(b[:]))%span
}

func clampFECByte(v int, known bool) byte {
	if !known {
		return fecPctUnknown
	}
	if v < 0 {
		return 0
	}
	if v > extMaxFECPct {
		return extMaxFECPct
	}
	return byte(v)
}

// negotiateClientInitV2 aggregates bandwidth, max_bandwidth_mbps, capabilities,
// resume hints, and dynamic FEC negotiation into a single randomly padded smux
// control stream.
func negotiateClientInitV2(smuxSess *smux.Session, req ctrlInitV2Request, onResp func(ctrlInitV2Response)) {
	if smuxSess == nil {
		return
	}
	stream, err := smuxSess.OpenStream()
	if err != nil {
		return
	}
	defer stream.Close()
	_ = stream.SetDeadline(time.Now().Add(3 * time.Second))

	padLen := randomCtrlPadLen(32, 129) // 32..160B
	buf := make([]byte, ctrlInitV2ReqHdr+padLen)
	buf[0] = CtrlMagic
	buf[1] = ctrlOpInitV2
	buf[2] = byte(padLen)
	binary.BigEndian.PutUint16(buf[3:5], clampUint16Mbps(req.ReqDownMbps))
	binary.BigEndian.PutUint16(buf[5:7], clampUint16Mbps(req.ReqUpMbps))
	binary.BigEndian.PutUint16(buf[7:9], clampUint16Mbps(req.ReqMaxDownMbps))
	binary.BigEndian.PutUint16(buf[9:11], clampUint16Mbps(req.ReqMaxUpMbps))
	buf[11] = req.Caps
	var fecFlags byte
	if req.WantFEC {
		fecFlags |= fecCtrlFlagSeed
	}
	if req.HasFECMem {
		fecFlags |= fecCtrlFlagHasMem
	}
	if req.WantDynamicFEC {
		fecFlags |= fecCtrlFlagDynamic
	}
	buf[12] = fecFlags
	buf[13] = clampFECByte(req.FECDownPct, req.WantFEC && req.HasFECMem)
	buf[14] = clampFECByte(req.FECUpPct, req.WantFEC && req.HasFECMem)
	binary.BigEndian.PutUint16(buf[15:17], clampUint16Mbps(req.ResumeDownMbps))
	binary.BigEndian.PutUint16(buf[17:19], clampUint16Mbps(req.ResumeMinRTTMs))
	_, _ = rand.Read(buf[ctrlInitV2ReqHdr:])

	if _, err := stream.Write(buf); err != nil {
		return
	}

	var respHdr [ctrlInitV2RespHdr]byte
	if _, err := io.ReadFull(stream, respHdr[:]); err != nil {
		return
	}
	if respHdr[0] != CtrlMagic || respHdr[1] != ctrlOpInitV2 {
		return
	}
	if rPad := int(respHdr[2]); rPad > 0 {
		_, _ = io.CopyN(io.Discard, stream, int64(rPad))
	}
	if onResp != nil {
		onResp(ctrlInitV2Response{
			EffDownMbps:    int(binary.BigEndian.Uint16(respHdr[3:5])),
			EffUpMbps:      int(binary.BigEndian.Uint16(respHdr[5:7])),
			EffMaxDownMbps: int(binary.BigEndian.Uint16(respHdr[7:9])),
			EffMaxUpMbps:   int(binary.BigEndian.Uint16(respHdr[9:11])),
			AgreedCaps:     respHdr[11] & req.Caps,
			DynamicFEC:     (respHdr[12] & fecCtrlFlagDynamic) != 0,
			EffFECDown:     int(respHdr[13]),
			EffFECUp:       int(respHdr[14]),
			MaxFECPct:      int(respHdr[15]),
		})
	}
}

func (s *Server) handleCtrlInitV2(stream net.Conn, hdr [ctrlInitV2ReqHdr]byte, peerAddr net.Addr, kcpSess *kcp.UDPSession) {
	if padLen := int(hdr[2]); padLen > 0 {
		if _, err := io.CopyN(io.Discard, stream, int64(padLen)); err != nil {
			return
		}
	}

	cliDown := int(binary.BigEndian.Uint16(hdr[3:5]))
	cliUp := int(binary.BigEndian.Uint16(hdr[5:7]))
	cliMaxDown := int(binary.BigEndian.Uint16(hdr[7:9]))
	cliMaxUp := int(binary.BigEndian.Uint16(hdr[9:11]))
	if cliMaxUp == 0 {
		cliMaxUp = cliMaxDown
	}
	reqCaps := hdr[11]
	fecFlags := hdr[12]
	reqFECDown := hdr[13]
	reqFECUp := hdr[14]
	resumeDownMbps := int(binary.BigEndian.Uint16(hdr[15:17]))
	resumeMinRTTMs := int(binary.BigEndian.Uint16(hdr[17:19]))

	// 1. Bandwidth
	effDown := negotiateBandwidthMbps(s.cfg.KCP.BandwidthMbps, cliDown)
	effUp := negotiateBandwidthMbps(s.cfg.KCP.BandwidthMbps, cliUp)
	if s.paced != nil && effDown > 0 && peerAddr != nil {
		s.paced.SetHostTargetMbps(peerAddr, effDown)
	}

	// 2. Max bandwidth
	effMaxDown := negotiateBandwidthMbps(s.cfg.KCP.EffectiveMaxUpBandwidthMbps(), cliMaxDown)
	effMaxUp := negotiateBandwidthMbps(s.cfg.KCP.EffectiveMaxDownBandwidthMbps(), cliMaxUp)
	if s.paced != nil && effMaxDown > 0 && peerAddr != nil {
		s.paced.SetHostMaxTargetMbps(peerAddr, effMaxDown)
	}

	// 3. Capabilities
	supported := capStripeReinject | capWarmStream
	if s.cfg.KCP.AutoFECEnabled() {
		supported |= capDynamicFEC | capExtFEC | capTailFEC | capHARQ | capStreamFEC
	}
	agreed := reqCaps & supported
	if agreed&capStripeReinject != 0 && peerAddr != nil {
		s.setHostReinject(peerAddr, true)
	}
	if s.paced != nil && peerAddr != nil {
		s.paced.EnableSessionFECCaps(peerAddr, kcpSess, agreed&capDynamicFEC != 0, agreed&capExtFEC != 0, agreed&capTailFEC != 0)
		if agreed&capStreamFEC != 0 {
			s.paced.EnableSessionStreamFEC(peerAddr, kcpSess, true)
		}
	}
	if kcpSess != nil && agreed&capHARQ != 0 {
		kcpSess.SetHARQEnabled(true)
	}

	// 4. Resume hints
	if s.paced != nil && peerAddr != nil && resumeDownMbps >= 10 && resumeMinRTTMs > 0 {
		s.paced.SeedHostResume(peerAddr, resumeDownMbps, resumeMinRTTMs)
	}

	// 5. Dynamic FEC (only seed/overwrite live host FEC when explicitly requested;
	// secondary auto-stripe pipes and rotated slots send WantFEC=false).
	hasMem := (fecFlags & fecCtrlFlagHasMem) != 0
	wantDyn := (fecFlags & fecCtrlFlagDynamic) != 0
	seedFEC := (fecFlags&fecCtrlFlagSeed) != 0 || wantDyn || hasMem
	var respFECFlags byte
	effFECDown := s.cfg.KCP.DefaultBaseFECPct()
	effFECUp := effFECDown
	maxPct := effFECDown
	if s.paced != nil && peerAddr != nil && s.cfg.KCP.AutoFECEnabled() {
		if wantDyn {
			s.paced.EnableSessionFECCaps(peerAddr, kcpSess, true, false, false)
			respFECFlags |= fecCtrlFlagDynamic
		}
		maxPct = s.paced.SessionMaxFECPct(peerAddr, kcpSess)
		if seedFEC {
			if hasMem && reqFECDown != fecPctUnknown {
				effFECDown = s.paced.SetHostInitialFECPct(peerAddr, int(reqFECDown), true)
				respFECFlags |= fecCtrlFlagHasMem
			} else {
				effFECDown = s.paced.SetHostInitialFECPct(peerAddr, s.cfg.KCP.DefaultBaseFECPct(), false)
			}
			if hasMem && reqFECUp != fecPctUnknown {
				effFECUp = int(reqFECUp)
				if effFECUp > maxPct {
					effFECUp = maxPct
				}
			} else {
				effFECUp = s.cfg.KCP.DefaultBaseFECPct()
				if effFECUp > maxPct {
					effFECUp = maxPct
				}
			}
		} else {
			curDown, curUp, hasDown, hasUp := s.paced.HostFECMemorySample(peerAddr)
			if hasDown {
				effFECDown = curDown
			} else if liveDown, ok := s.paced.HostActiveFECPct(peerAddr); ok {
				effFECDown = liveDown
			}
			if hasUp {
				effFECUp = curUp
			}
			if effFECDown > maxPct {
				effFECDown = maxPct
			}
			if effFECUp > maxPct {
				effFECUp = maxPct
			}
		}
	}

	rPad := randomCtrlPadLen(24, 105) // 24..128B
	resp := make([]byte, ctrlInitV2RespHdr+rPad)
	resp[0] = CtrlMagic
	resp[1] = ctrlOpInitV2
	resp[2] = byte(rPad)
	binary.BigEndian.PutUint16(resp[3:5], clampUint16Mbps(effDown))
	binary.BigEndian.PutUint16(resp[5:7], clampUint16Mbps(effUp))
	binary.BigEndian.PutUint16(resp[7:9], clampUint16Mbps(effMaxDown))
	binary.BigEndian.PutUint16(resp[9:11], clampUint16Mbps(effMaxUp))
	resp[11] = agreed
	resp[12] = respFECFlags
	resp[13] = byte(effFECDown)
	resp[14] = byte(effFECUp)
	resp[15] = byte(maxPct)
	_, _ = rand.Read(resp[ctrlInitV2RespHdr:])
	_, _ = stream.Write(resp)
}

func (s *Server) handleCtrlStream(stream net.Conn, peerAddr net.Addr, kcpSess *kcp.UDPSession) {
	defer stream.Close()
	_ = stream.SetDeadline(time.Now().Add(3 * time.Second))

	var hdr [ctrlInitV2ReqHdr]byte
	hdr[0] = CtrlMagic
	if _, err := io.ReadFull(stream, hdr[1:]); err != nil {
		return
	}
	if hdr[1] != ctrlOpInitV2 {
		return
	}
	s.handleCtrlInitV2(stream, hdr, peerAddr, kcpSess)
}
