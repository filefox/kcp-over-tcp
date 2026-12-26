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
	CtrlMagic          byte = 0x03
	WarmStreamMagic    byte = 0x04
	ctrlOpBandwidth    byte = 0x01
	ctrlOpCaps         byte = 0x02
	ctrlOpMaxBandwidth byte = 0x03
	ctrlOpFEC          byte = 0x04
	ctrlOpResume       byte = 0x05
	ctrlOpInitV2       byte = 0x06
	ctrlBWFrameLen          = 6 // [0x03][op][4B payload]
	ctrlInitV2ReqHdr        = 19
	ctrlInitV2RespHdr       = 16
	capStripeReinject  byte = 0x01
	capWarmStream      byte = 0x02
	capDynamicFEC      byte = 0x04
	capExtFEC          byte = 0x08
	capTailFEC         byte = 0x10
	capHARQ            byte = 0x20
	capStreamFEC       byte = 0x40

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

// negotiateClientBandwidth opens a tiny encrypted smux control stream to inform the server
// of the client's desired download/upload bandwidth ceiling and applies the negotiated
// min(server, client) rate on both ends. Backwards-compatible with older servers (which
// simply reject 0x03 and close the control stream without disrupting the KCP/smux session).
func negotiateClientBandwidth(smuxSess *smux.Session, clientMbps int, onNegotiated func(effDownMbps, effUpMbps int)) {
	if smuxSess == nil {
		return
	}
	stream, err := smuxSess.OpenStream()
	if err != nil {
		return
	}
	defer stream.Close()
	_ = stream.SetDeadline(time.Now().Add(3 * time.Second))

	var req [ctrlBWFrameLen]byte
	req[0] = CtrlMagic
	req[1] = ctrlOpBandwidth
	v := clampUint16Mbps(clientMbps)
	binary.BigEndian.PutUint16(req[2:4], v) // requested server->client download Mbps
	binary.BigEndian.PutUint16(req[4:6], v) // requested client->server upload Mbps
	if _, err := stream.Write(req[:]); err != nil {
		return
	}

	var resp [ctrlBWFrameLen]byte
	if _, err := io.ReadFull(stream, resp[:]); err != nil {
		return
	}
	if resp[0] != CtrlMagic || resp[1] != ctrlOpBandwidth {
		return
	}
	effDown := int(binary.BigEndian.Uint16(resp[2:4]))
	effUp := int(binary.BigEndian.Uint16(resp[4:6]))
	if onNegotiated != nil {
		onNegotiated(effDown, effUp)
	}
}

// negotiateClientCapabilities probes the server for optional performance capabilities
// (such as stripe opportunistic reinject with stale-duplicate seq discard). Older v1.x
// servers simply ignore unknown op 0x02 and close the control stream harmlessly.
func negotiateClientCapabilities(smuxSess *smux.Session, caps byte, onCaps func(agreed byte)) {
	if smuxSess == nil || caps == 0 {
		return
	}
	stream, err := smuxSess.OpenStream()
	if err != nil {
		return
	}
	defer stream.Close()
	_ = stream.SetDeadline(time.Now().Add(3 * time.Second))

	var req [ctrlBWFrameLen]byte
	req[0] = CtrlMagic
	req[1] = ctrlOpCaps
	req[2] = caps
	if _, err := stream.Write(req[:]); err != nil {
		return
	}
	var resp [ctrlBWFrameLen]byte
	if _, err := io.ReadFull(stream, resp[:]); err != nil {
		return
	}
	if resp[0] != CtrlMagic || resp[1] != ctrlOpCaps {
		return
	}
	if onCaps != nil {
		onCaps(resp[2] & caps)
	}
}

// negotiateClientMaxBandwidth exchanges optional auto_tune max_bandwidth_mbps ceilings
// with the server in both directions (req[2:4]=maxDown, req[4:6]=maxUp).
// Older servers safely close unknown op 0x03 or reply [eff, eff] / [eff, 0].
func negotiateClientMaxBandwidth(smuxSess *smux.Session, clientMaxDownMbps, clientMaxUpMbps int, onNegotiated func(effDownMbps, effUpMbps int)) {
	if smuxSess == nil {
		return
	}
	stream, err := smuxSess.OpenStream()
	if err != nil {
		return
	}
	defer stream.Close()
	_ = stream.SetDeadline(time.Now().Add(3 * time.Second))

	var req [ctrlBWFrameLen]byte
	req[0] = CtrlMagic
	req[1] = ctrlOpMaxBandwidth
	binary.BigEndian.PutUint16(req[2:4], clampUint16Mbps(clientMaxDownMbps))
	binary.BigEndian.PutUint16(req[4:6], clampUint16Mbps(clientMaxUpMbps))
	if _, err := stream.Write(req[:]); err != nil {
		return
	}
	var resp [ctrlBWFrameLen]byte
	if _, err := io.ReadFull(stream, resp[:]); err != nil {
		return
	}
	if resp[0] != CtrlMagic || resp[1] != ctrlOpMaxBandwidth {
		return
	}
	effDown := int(binary.BigEndian.Uint16(resp[2:4]))
	effUp := int(binary.BigEndian.Uint16(resp[4:6]))
	if effUp == 0 {
		effUp = effDown
	}
	if onNegotiated != nil && (effDown > 0 || effUp > 0) {
		onNegotiated(effDown, effUp)
	}
}

// negotiateClientResume sends cached path resume hints (bandwidth Mbps, min RTT ms)
// to the server for Careful Resume during BBR Startup. Older servers ignore op 0x05 safely.
func negotiateClientResume(smuxSess *smux.Session, downBWMbps, minRTTMs int) {
	if smuxSess == nil || downBWMbps < 10 || minRTTMs <= 0 {
		return
	}
	stream, err := smuxSess.OpenStream()
	if err != nil {
		return
	}
	defer stream.Close()
	_ = stream.SetDeadline(time.Now().Add(3 * time.Second))

	var req [ctrlBWFrameLen]byte
	req[0] = CtrlMagic
	req[1] = ctrlOpResume
	binary.BigEndian.PutUint16(req[2:4], clampUint16Mbps(downBWMbps))
	binary.BigEndian.PutUint16(req[4:6], clampUint16Mbps(minRTTMs))
	if _, err := stream.Write(req[:]); err != nil {
		return
	}
	var resp [ctrlBWFrameLen]byte
	_, _ = io.ReadFull(stream, resp[:])
}

// negotiateClientFEC exchanges dynamic multi-tier FEC capability (0% <-> 10/3 <-> 20/8 <-> 20/12 <-> 40/x)
// and optional client-remembered initial (downPct, upPct) FEC percentages on connection startup.
// Older v1.x servers ignore unknown op 0x04 and close the control stream harmlessly.
func negotiateClientFEC(
	smuxSess *smux.Session,
	wantDynamic bool,
	hasMem bool,
	downPct, upPct int,
	onNegotiated func(dynamic bool, effDown, effUp, maxPct int),
) {
	if smuxSess == nil {
		return
	}
	stream, err := smuxSess.OpenStream()
	if err != nil {
		return
	}
	defer stream.Close()
	_ = stream.SetDeadline(time.Now().Add(3 * time.Second))

	var flags byte
	if hasMem {
		flags |= fecCtrlFlagHasMem
	}
	if wantDynamic {
		flags |= fecCtrlFlagDynamic
	}
	clampByte := func(v int, known bool) byte {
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

	var req [ctrlBWFrameLen]byte
	req[0] = CtrlMagic
	req[1] = ctrlOpFEC
	req[2] = flags
	req[3] = clampByte(downPct, hasMem)
	req[4] = clampByte(upPct, hasMem)
	if _, err := stream.Write(req[:]); err != nil {
		return
	}

	var resp [ctrlBWFrameLen]byte
	if _, err := io.ReadFull(stream, resp[:]); err != nil {
		return
	}
	if resp[0] != CtrlMagic || resp[1] != ctrlOpFEC {
		return
	}
	dynamic := (resp[2] & fecCtrlFlagDynamic) != 0
	effDown := int(resp[3])
	effUp := int(resp[4])
	maxPct := int(resp[5])
	if onNegotiated != nil {
		onNegotiated(dynamic, effDown, effUp, maxPct)
	}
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
// control stream to eliminate the v1.x startup burst of 4-5 concurrent streams.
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

func (s *Server) handleCtrlInitV2(stream net.Conn, initial [4]byte, peerAddr net.Addr, kcpSess *kcp.UDPSession) {
	var hdr [ctrlInitV2ReqHdr]byte
	hdr[0] = CtrlMagic
	hdr[1] = ctrlOpInitV2
	copy(hdr[2:6], initial[:])
	if _, err := io.ReadFull(stream, hdr[6:]); err != nil {
		return
	}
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

	var rest [ctrlBWFrameLen - 1]byte
	if _, err := io.ReadFull(stream, rest[:]); err != nil {
		return
	}
	switch rest[0] {
	case ctrlOpBandwidth:
		cliDown := int(binary.BigEndian.Uint16(rest[1:3]))
		cliUp := int(binary.BigEndian.Uint16(rest[3:5]))

		effDown := negotiateBandwidthMbps(s.cfg.KCP.BandwidthMbps, cliDown)
		effUp := negotiateBandwidthMbps(s.cfg.KCP.BandwidthMbps, cliUp)
		if s.paced != nil && effDown > 0 && peerAddr != nil {
			s.paced.SetHostTargetMbps(peerAddr, effDown)
		}

		var resp [ctrlBWFrameLen]byte
		resp[0] = CtrlMagic
		resp[1] = ctrlOpBandwidth
		binary.BigEndian.PutUint16(resp[2:4], clampUint16Mbps(effDown))
		binary.BigEndian.PutUint16(resp[4:6], clampUint16Mbps(effUp))
		_, _ = stream.Write(resp[:])
	case ctrlOpCaps:
		supported := capStripeReinject | capWarmStream
		if s.cfg.KCP.AutoFECEnabled() {
			supported |= capDynamicFEC | capExtFEC | capTailFEC | capHARQ | capStreamFEC
		}
		agreed := rest[1] & supported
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
		var resp [ctrlBWFrameLen]byte
		resp[0] = CtrlMagic
		resp[1] = ctrlOpCaps
		resp[2] = agreed
		_, _ = stream.Write(resp[:])
	case ctrlOpFEC:
		reqFlags := rest[1]
		reqDown := rest[2]
		reqUp := rest[3]
		hasMem := (reqFlags & fecCtrlFlagHasMem) != 0
		wantDyn := (reqFlags & fecCtrlFlagDynamic) != 0

		var respFlags byte
		effDown := s.cfg.KCP.DefaultBaseFECPct()
		effUp := effDown
		maxPct := effDown

		if s.paced != nil && peerAddr != nil && s.cfg.KCP.AutoFECEnabled() {
			if wantDyn {
				s.paced.EnableSessionFECCaps(peerAddr, kcpSess, true, false, false)
				respFlags |= fecCtrlFlagDynamic
			}
			maxPct = s.paced.SessionMaxFECPct(peerAddr, kcpSess)
			if hasMem && reqDown != fecPctUnknown {
				effDown = s.paced.SetHostInitialFECPct(peerAddr, int(reqDown), true)
				respFlags |= fecCtrlFlagHasMem
			} else {
				// Cold start: protect first packets at base FEC (e.g. 30%), enable fast 3s clean convergence.
				effDown = s.paced.SetHostInitialFECPct(peerAddr, s.cfg.KCP.DefaultBaseFECPct(), false)
			}
			if hasMem && reqUp != fecPctUnknown {
				effUp = int(reqUp)
				if effUp > maxPct {
					effUp = maxPct
				}
			} else {
				effUp = s.cfg.KCP.DefaultBaseFECPct()
				if effUp > maxPct {
					effUp = maxPct
				}
			}
		}

		var resp [ctrlBWFrameLen]byte
		resp[0] = CtrlMagic
		resp[1] = ctrlOpFEC
		resp[2] = respFlags
		resp[3] = byte(effDown)
		resp[4] = byte(effUp)
		resp[5] = byte(maxPct)
		_, _ = stream.Write(resp[:])
	case ctrlOpMaxBandwidth:
		cliMaxDown := int(binary.BigEndian.Uint16(rest[1:3]))
		cliMaxUp := int(binary.BigEndian.Uint16(rest[3:5]))
		if cliMaxUp == 0 {
			cliMaxUp = cliMaxDown
		}
		effDown := negotiateBandwidthMbps(s.cfg.KCP.EffectiveMaxUpBandwidthMbps(), cliMaxDown)
		effUp := negotiateBandwidthMbps(s.cfg.KCP.EffectiveMaxDownBandwidthMbps(), cliMaxUp)
		if s.paced != nil && effDown > 0 && peerAddr != nil {
			s.paced.SetHostMaxTargetMbps(peerAddr, effDown)
		}
		var resp [ctrlBWFrameLen]byte
		resp[0] = CtrlMagic
		resp[1] = ctrlOpMaxBandwidth
		binary.BigEndian.PutUint16(resp[2:4], clampUint16Mbps(effDown))
		binary.BigEndian.PutUint16(resp[4:6], clampUint16Mbps(effUp))
		_, _ = stream.Write(resp[:])
	case ctrlOpResume:
		downBWMbps := int(binary.BigEndian.Uint16(rest[1:3]))
		minRTTMs := int(binary.BigEndian.Uint16(rest[3:5]))
		if s.paced != nil && peerAddr != nil && downBWMbps >= 10 && minRTTMs > 0 {
			s.paced.SeedHostResume(peerAddr, downBWMbps, minRTTMs)
		}
		var resp [ctrlBWFrameLen]byte
		resp[0] = CtrlMagic
		resp[1] = ctrlOpResume
		resp[2] = 1
		_, _ = stream.Write(resp[:])
	case ctrlOpInitV2:
		var init4 [4]byte
		copy(init4[:], rest[1:5])
		s.handleCtrlInitV2(stream, init4, peerAddr, kcpSess)
	}
}
