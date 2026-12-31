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
	capElasticStripe  byte = 0x80

	fecCtrlFlagHasMem   byte = 0x01
	fecCtrlFlagDynamic  byte = 0x02
	fecCtrlFlagSeed     byte = 0x04
	fecCtrlFlagClientID byte = 0x08
	fecCtrlFlagCapsV2   byte = 0x10
	fecPctUnknown       byte = 0xFF

	// Extended capability flags carried in Caps2 (backward-compatible padding slot).
	cap2NativeDatagram uint16 = 1 << 0
	cap2DatagramFEC    uint16 = 1 << 1
	cap2DropWindow     uint16 = 1 << 2
	cap2PortHop        uint16 = 1 << 3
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
	Caps2          uint16
	WantFEC        bool
	WantDynamicFEC bool
	HasFECMem      bool
	FECDownPct     int
	FECUpPct       int
	ResumeDownMbps int
	ResumeMinRTTMs int
	ClientID       uint64
}

type ctrlInitV2Response struct {
	EffDownMbps    int
	EffUpMbps      int
	EffMaxDownMbps int
	EffMaxUpMbps   int
	AgreedCaps     byte
	AgreedCaps2    uint16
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

// openAndSendClientInitV2 opens the ctrlOpInitV2 stream and writes the request
// synchronously (0-RTT local KCP send buffer enqueue) so the server activates
// capabilities and NAT client isolation strictly before the first user stream.
func openAndSendClientInitV2(smuxSess *smux.Session, req ctrlInitV2Request) (net.Conn, error) {
	if smuxSess == nil {
		return nil, io.ErrClosedPipe
	}
	stream, err := smuxSess.OpenStream()
	if err != nil {
		return nil, err
	}
	_ = stream.SetDeadline(time.Now().Add(3 * time.Second))

	padLen := randomCtrlPadLen(32, 129) // 32..160B (always >= 8B for optional ClientID)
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
	if req.ClientID != 0 {
		fecFlags |= fecCtrlFlagClientID
	}
	if req.Caps2 != 0 {
		fecFlags |= fecCtrlFlagCapsV2
	}
	buf[12] = fecFlags
	buf[13] = clampFECByte(req.FECDownPct, req.WantFEC && req.HasFECMem)
	buf[14] = clampFECByte(req.FECUpPct, req.WantFEC && req.HasFECMem)
	binary.BigEndian.PutUint16(buf[15:17], clampUint16Mbps(req.ResumeDownMbps))
	binary.BigEndian.PutUint16(buf[17:19], clampUint16Mbps(req.ResumeMinRTTMs))
	_, _ = rand.Read(buf[ctrlInitV2ReqHdr:])
	padOff := ctrlInitV2ReqHdr
	if req.ClientID != 0 {
		binary.BigEndian.PutUint64(buf[padOff:padOff+8], req.ClientID)
		padOff += 8
	}
	if req.Caps2 != 0 {
		binary.BigEndian.PutUint16(buf[padOff:padOff+2], req.Caps2)
	}

	if _, err := stream.Write(buf); err != nil {
		_ = stream.Close()
		return nil, err
	}
	return stream, nil
}

func awaitClientInitV2Resp(stream net.Conn, reqCaps byte, reqCaps2 uint16, onResp func(ctrlInitV2Response)) {
	defer stream.Close()
	var respHdr [ctrlInitV2RespHdr]byte
	if _, err := io.ReadFull(stream, respHdr[:]); err != nil {
		return
	}
	if respHdr[0] != CtrlMagic || respHdr[1] != ctrlOpInitV2 {
		return
	}
	var agreedCaps2 uint16
	rPad := int(respHdr[2])
	if rPad > 0 {
		if (respHdr[12]&fecCtrlFlagCapsV2) != 0 && rPad >= 2 {
			var c2 [2]byte
			if _, err := io.ReadFull(stream, c2[:]); err != nil {
				return
			}
			agreedCaps2 = binary.BigEndian.Uint16(c2[:]) & reqCaps2
			rPad -= 2
		}
		if rPad > 0 {
			_, _ = io.CopyN(io.Discard, stream, int64(rPad))
		}
	}
	if onResp != nil {
		onResp(ctrlInitV2Response{
			EffDownMbps:    int(binary.BigEndian.Uint16(respHdr[3:5])),
			EffUpMbps:      int(binary.BigEndian.Uint16(respHdr[5:7])),
			EffMaxDownMbps: int(binary.BigEndian.Uint16(respHdr[7:9])),
			EffMaxUpMbps:   int(binary.BigEndian.Uint16(respHdr[9:11])),
			AgreedCaps:     respHdr[11] & reqCaps,
			AgreedCaps2:    agreedCaps2,
			DynamicFEC:     (respHdr[12] & fecCtrlFlagDynamic) != 0,
			EffFECDown:     int(respHdr[13]),
			EffFECUp:       int(respHdr[14]),
			MaxFECPct:      int(respHdr[15]),
		})
	}
}

// negotiateClientInitV2 aggregates bandwidth, max_bandwidth_mbps, capabilities,
// resume hints, and dynamic FEC negotiation into a single randomly padded smux
// control stream.
func negotiateClientInitV2(smuxSess *smux.Session, req ctrlInitV2Request, onResp func(ctrlInitV2Response)) {
	stream, err := openAndSendClientInitV2(smuxSess, req)
	if err != nil {
		return
	}
	awaitClientInitV2Resp(stream, req.Caps, req.Caps2, onResp)
}

func (s *Server) negotiateServerInitialFEC(peerAddr net.Addr, kcpSess *kcp.UDPSession, fecFlags, reqFECDown, reqFECUp byte) (respFECFlags byte, effFECDown, effFECUp, maxPct int) {
	kcpCfg := s.currentKCPConfig()
	effFECDown = kcpCfg.DefaultBaseFECPct()
	effFECUp = effFECDown
	maxPct = effFECDown
	if s.paced == nil || peerAddr == nil || !kcpCfg.AutoFECEnabled() {
		return 0, effFECDown, effFECUp, maxPct
	}
	hasMem := (fecFlags & fecCtrlFlagHasMem) != 0
	wantDyn := (fecFlags & fecCtrlFlagDynamic) != 0
	seedFEC := (fecFlags&fecCtrlFlagSeed) != 0 || wantDyn || hasMem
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
			effFECDown = s.paced.SetHostInitialFECPct(peerAddr, kcpCfg.DefaultBaseFECPct(), false)
		}
		if hasMem && reqFECUp != fecPctUnknown {
			effFECUp = min(int(reqFECUp), maxPct)
		} else {
			effFECUp = min(kcpCfg.DefaultBaseFECPct(), maxPct)
		}
		return respFECFlags, effFECDown, effFECUp, maxPct
	}

	curDown, curUp, hasDown, hasUp := s.paced.HostFECMemorySample(peerAddr)
	if hasDown {
		effFECDown = curDown
	} else if liveDown, ok := s.paced.HostActiveFECPct(peerAddr); ok {
		effFECDown = liveDown
	}
	if hasUp {
		effFECUp = curUp
	}
	return respFECFlags, min(effFECDown, maxPct), min(effFECUp, maxPct), maxPct
}

func encodeCtrlInitV2Response(effDown, effUp, effMaxDown, effMaxUp int, agreed byte, agreedCaps2 uint16, respFECFlags byte, effFECDown, effFECUp, maxPct int) []byte {
	rPad := randomCtrlPadLen(24, 105)
	if agreedCaps2 != 0 {
		respFECFlags |= fecCtrlFlagCapsV2
	}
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
	if agreedCaps2 != 0 {
		binary.BigEndian.PutUint16(resp[ctrlInitV2RespHdr:ctrlInitV2RespHdr+2], agreedCaps2)
	}
	return resp
}

func (s *Server) handleCtrlInitV2(stream net.Conn, hdr [ctrlInitV2ReqHdr]byte, peerAddr net.Addr, kcpSess *kcp.UDPSession) {
	var clientID uint64
	var reqCaps2 uint16
	padLen := int(hdr[2])
	if padLen > 0 {
		if (hdr[12]&fecCtrlFlagClientID) != 0 && padLen >= 8 {
			var idBuf [8]byte
			if _, err := io.ReadFull(stream, idBuf[:]); err != nil {
				return
			}
			clientID = binary.BigEndian.Uint64(idBuf[:])
			padLen -= 8
		}
		if (hdr[12]&fecCtrlFlagCapsV2) != 0 && padLen >= 2 {
			var c2Buf [2]byte
			if _, err := io.ReadFull(stream, c2Buf[:]); err != nil {
				return
			}
			reqCaps2 = binary.BigEndian.Uint16(c2Buf[:])
			padLen -= 2
		}
		if padLen > 0 {
			if _, err := io.CopyN(io.Discard, stream, int64(padLen)); err != nil {
				return
			}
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

	if clientID != 0 && peerAddr != nil {
		if s.paced != nil {
			clientKey := s.paced.SetPeerClientID(peerAddr, clientID, kcpSess)
			s.setPeerClientKey(peerAddr, clientKey)
		}
	}

	kcpCfg := s.currentKCPConfig()
	effDown := negotiateBandwidthMbps(kcpCfg.BandwidthMbps, cliDown)
	effUp := negotiateBandwidthMbps(kcpCfg.BandwidthMbps, cliUp)
	if s.paced != nil && effDown > 0 && peerAddr != nil {
		s.paced.SetHostTargetMbps(peerAddr, effDown)
	}

	effMaxDown := negotiateBandwidthMbps(kcpCfg.EffectiveMaxUpBandwidthMbps(), cliMaxDown)
	effMaxUp := negotiateBandwidthMbps(kcpCfg.EffectiveMaxDownBandwidthMbps(), cliMaxUp)
	if s.paced != nil && effMaxDown > 0 && peerAddr != nil {
		s.paced.SetHostMaxTargetMbps(peerAddr, effMaxDown)
	}

	supported := capStripeReinject | capWarmStream | capElasticStripe
	if kcpCfg.AutoFECEnabled() {
		supported |= capDynamicFEC | capExtFEC | capTailFEC | capHARQ | capStreamFEC
	}
	agreed := reqCaps & supported
	s.cfgMu.RLock()
	fullCfg := s.cfg
	s.cfgMu.RUnlock()
	var supported2 uint16 = cap2PortHop
	if fullCfg.Datagram.EnabledOrDefault() && s.conn != nil && s.conn.Capabilities().SupportsDatagram {
		supported2 |= cap2NativeDatagram
		if fullCfg.Datagram.FEC != "off" {
			supported2 |= cap2DatagramFEC
		}
	}
	if fullCfg.DropWindow.EnabledOrDefault() {
		supported2 |= cap2DropWindow
	}
	agreed2 := reqCaps2 & supported2
	if agreed&capStripeReinject != 0 && peerAddr != nil {
		s.setHostReinject(peerAddr, true)
	}
	if s.paced != nil && peerAddr != nil {
		s.paced.EnableSessionFECCaps(peerAddr, kcpSess, agreed&capDynamicFEC != 0, agreed&capExtFEC != 0, agreed&capTailFEC != 0)
		if agreed&capStreamFEC != 0 {
			s.paced.EnableSessionStreamFEC(peerAddr, kcpSess, true)
		}
		if agreed2&cap2DropWindow != 0 {
			s.paced.EnableDropWindow(peerAddr, true)
		}
	}
	if kcpSess != nil && agreed&capHARQ != 0 {
		kcpSess.SetHARQEnabled(true)
	}
	if s.paced != nil && peerAddr != nil && resumeDownMbps >= 10 && resumeMinRTTMs > 0 {
		s.paced.SeedHostResume(peerAddr, resumeDownMbps, resumeMinRTTMs)
	}

	respFECFlags, effFECDown, effFECUp, maxPct := s.negotiateServerInitialFEC(peerAddr, kcpSess, fecFlags, reqFECDown, reqFECUp)
	resp := encodeCtrlInitV2Response(effDown, effUp, effMaxDown, effMaxUp, agreed, agreed2, respFECFlags, effFECDown, effFECUp, maxPct)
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
