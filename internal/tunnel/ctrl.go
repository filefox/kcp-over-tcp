package tunnel

import (
	"encoding/binary"
	"io"
	"net"
	"time"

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
	ctrlBWFrameLen          = 6 // [0x03][op][4B payload]
	capStripeReinject  byte = 0x01
	capWarmStream      byte = 0x02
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
// with the server. Older servers safely close unknown op 0x03 without disrupting the session.
func negotiateClientMaxBandwidth(smuxSess *smux.Session, clientMaxMbps int, onNegotiated func(effMaxMbps int)) {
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
	v := clampUint16Mbps(clientMaxMbps)
	binary.BigEndian.PutUint16(req[2:4], v)
	binary.BigEndian.PutUint16(req[4:6], v)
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
	effMax := int(binary.BigEndian.Uint16(resp[2:4]))
	if onNegotiated != nil && effMax > 0 {
		onNegotiated(effMax)
	}
}

func (s *Server) handleCtrlStream(stream net.Conn, peerAddr net.Addr) {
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
		agreed := rest[1] & (capStripeReinject | capWarmStream)
		if agreed&capStripeReinject != 0 && peerAddr != nil {
			s.setHostReinject(peerAddr, true)
		}
		var resp [ctrlBWFrameLen]byte
		resp[0] = CtrlMagic
		resp[1] = ctrlOpCaps
		resp[2] = agreed
		_, _ = stream.Write(resp[:])
	case ctrlOpMaxBandwidth:
		cliMax := int(binary.BigEndian.Uint16(rest[1:3]))
		effMax := negotiateBandwidthMbps(s.cfg.KCP.MaxBandwidthMbps, cliMax)
		if s.paced != nil && effMax > 0 && peerAddr != nil {
			s.paced.SetHostMaxTargetMbps(peerAddr, effMax)
		}
		var resp [ctrlBWFrameLen]byte
		resp[0] = CtrlMagic
		resp[1] = ctrlOpMaxBandwidth
		binary.BigEndian.PutUint16(resp[2:4], clampUint16Mbps(effMax))
		binary.BigEndian.PutUint16(resp[4:6], clampUint16Mbps(effMax))
		_, _ = stream.Write(resp[:])
	}
}
