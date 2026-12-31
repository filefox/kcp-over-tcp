//go:build linux

package main

import (
	"context"
	"encoding/binary"
	"log"
	"net"
	"net/netip"
	"os/exec"
	"strings"

	"kot/internal/firewall"
	"kot/internal/nfqueue"
	"kot/pkg/transport/udpmasq"
)

func parseIPUDPPacket(pkt []byte) (src *net.UDPAddr, dstIP netip.Addr, dstPort uint16, payload []byte, ok bool) {
	if len(pkt) < 28 {
		return nil, netip.Addr{}, 0, nil, false
	}
	ver := pkt[0] >> 4
	switch ver {
	case 4:
		ihl := int(pkt[0]&0x0F) * 4
		if ihl < 20 || len(pkt) < ihl+8 || pkt[9] != 17 {
			return nil, netip.Addr{}, 0, nil, false
		}
		totalLen := int(binary.BigEndian.Uint16(pkt[2:4]))
		if totalLen >= ihl+8 && totalLen <= len(pkt) {
			pkt = pkt[:totalLen]
		}
		srcIP := net.IPv4(pkt[12], pkt[13], pkt[14], pkt[15])
		var d4 [4]byte
		copy(d4[:], pkt[16:20])
		dstIP = netip.AddrFrom4(d4)
		uh := pkt[ihl:]
		srcPort := int(binary.BigEndian.Uint16(uh[0:2]))
		dstPort = binary.BigEndian.Uint16(uh[2:4])
		udpLen := int(binary.BigEndian.Uint16(uh[4:6]))
		if udpLen < 8 || udpLen > len(uh) {
			return nil, netip.Addr{}, 0, nil, false
		}
		return &net.UDPAddr{IP: srcIP, Port: srcPort}, dstIP, dstPort, uh[8:udpLen], true
	case 6:
		if len(pkt) < 48 || pkt[6] != 17 {
			return nil, netip.Addr{}, 0, nil, false
		}
		plLen := int(binary.BigEndian.Uint16(pkt[4:6]))
		if plLen >= 8 && 40+plLen <= len(pkt) {
			pkt = pkt[:40+plLen]
		}
		srcIP := make(net.IP, 16)
		copy(srcIP, pkt[8:24])
		var d6 [16]byte
		copy(d6[:], pkt[24:40])
		dstIP = netip.AddrFrom16(d6)
		uh := pkt[40:]
		srcPort := int(binary.BigEndian.Uint16(uh[0:2]))
		dstPort = binary.BigEndian.Uint16(uh[2:4])
		udpLen := int(binary.BigEndian.Uint16(uh[4:6]))
		if udpLen < 8 || udpLen > len(uh) {
			return nil, netip.Addr{}, 0, nil, false
		}
		return &net.UDPAddr{IP: srcIP, Port: srcPort}, dstIP, dstPort, uh[8:udpLen], true
	default:
		return nil, netip.Addr{}, 0, nil, false
	}
}

func startSharedUDPSharePort(ctx context.Context, listenIP string, skippedPorts []uint16, udpQueueNum uint16, autoFW bool, uConn *udpmasq.ServerConn, logger *log.Logger) (*nfqueue.Queue, context.CancelFunc, bool) {
	if len(skippedPorts) == 0 || uConn == nil || udpQueueNum == 0 {
		return nil, nil, false
	}
	if err := uConn.EnableSharedResponder(firewall.MarkSharePass); err != nil {
		logger.Printf("UDP share_port raw responder unavailable (%v); skipped ports %v stay unbound", err, skippedPorts)
		return nil, nil, false
	}
	q, err := nfqueue.Open(udpQueueNum)
	if err != nil {
		logger.Printf("UDP share_port nfqueue %d unavailable (%v); skipped ports %v stay unbound", udpQueueNum, err, skippedPorts)
		return nil, nil, false
	}
	rules, rerr := firewall.RenderSharePortUDPNFTRules("linux", listenIP, skippedPorts, udpQueueNum)
	if rerr != nil {
		_ = q.Close()
		logger.Printf("UDP share_port render rules failed: %v", rerr)
		return nil, nil, false
	}
	if autoFW {
		for _, cmdStr := range rules {
			// Skip table/chain creation errors if already created by TCP share_port.
			out, cerr := exec.Command("sh", "-c", cmdStr).CombinedOutput()
			if cerr != nil {
				msg := strings.ToLower(string(out))
				if strings.Contains(msg, "file exists") || strings.Contains(msg, "already exists") {
					continue
				}
				logger.Printf("UDP share_port firewall rule warning (%s): %v (%s)", cmdStr, cerr, strings.TrimSpace(string(out)))
			}
		}
	} else {
		logger.Printf("UDP share_port nfqueue %d ready (auto-firewall disabled); apply rules manually: %s", udpQueueNum, strings.Join(rules, " && "))
	}

	nctx, ncancel := context.WithCancel(ctx)
	go func() {
		buf := make([]byte, 8192)
		for {
			pkt, ok, err := q.ReadPacket(buf)
			if err != nil {
				if nctx.Err() != nil {
					return
				}
				continue
			}
			if !ok {
				continue
			}
			src, dstIP, dstPort, udpPayload, parsed := parseIPUDPPacket(pkt.Payload)
			if !parsed {
				_ = q.Verdict(pkt.ID, nfqueue.NFAccept, 0)
				continue
			}
			switch uConn.HandleSharedUDPPacket(src, dstIP, dstPort, udpPayload, pkt.Mark) {
			case udpmasq.ShareUDPPass:
				_ = q.Verdict(pkt.ID, nfqueue.NFAccept, 0)
			case udpmasq.ShareUDPConsume:
				_ = q.Verdict(pkt.ID, nfqueue.NFDrop, 0)
			case udpmasq.ShareUDPConsumeMark:
				_ = q.Verdict(pkt.ID, nfqueue.NFRepeat, firewall.MarkShareHijack)
			default:
				_ = q.Verdict(pkt.ID, nfqueue.NFRepeat, firewall.MarkSharePass)
			}
		}
	}()
	logger.Printf("UDP/H3-Masquerade share_port active: ports=%v nfqueue=%d (non-kot traffic passes to co-hosted web service)", skippedPorts, udpQueueNum)
	return q, ncancel, true
}
