//go:build pcap && cgo

package rawlink

import (
	"errors"
	"fmt"
	"io"
	"sync"
	"sync/atomic"
	"time"

	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcap"
)

type pcapLink struct {
	handle  *pcap.Handle
	writeMu sync.Mutex
	closed  atomic.Bool
	closeMu sync.Mutex
}

// OpenPcap opens a live libpcap/Npcap handle in immediate mode with kernel BPF filtering.
// Only Ethernet link type is supported in v1.
func OpenPcap(ifaceName, bpfFilter string) (RawLink, error) {
	inactive, err := pcap.NewInactiveHandle(ifaceName)
	if err != nil {
		return nil, fmt.Errorf("pcap.NewInactiveHandle(%q): %w", ifaceName, err)
	}
	defer inactive.CleanUp()

	if err := inactive.SetSnapLen(1600); err != nil {
		return nil, fmt.Errorf("SetSnapLen: %w", err)
	}
	if err := inactive.SetPromisc(false); err != nil {
		return nil, fmt.Errorf("SetPromisc: %w", err)
	}
	if err := inactive.SetImmediateMode(true); err != nil {
		return nil, fmt.Errorf("SetImmediateMode: %w", err)
	}
	// Use a bounded read timeout so Close() can promptly unblock ZeroCopyReadPacketData.
	if err := inactive.SetTimeout(100 * time.Millisecond); err != nil {
		return nil, fmt.Errorf("SetTimeout: %w", err)
	}

	handle, err := inactive.Activate()
	if err != nil {
		return nil, fmt.Errorf("pcap Activate(%q): %w", ifaceName, err)
	}

	if handle.LinkType() != layers.LinkTypeEthernet {
		handle.Close()
		return nil, fmt.Errorf("interface %q link type %v is not Ethernet", ifaceName, handle.LinkType())
	}
	if bpfFilter != "" {
		if err := handle.SetBPFFilter(bpfFilter); err != nil {
			handle.Close()
			return nil, fmt.Errorf("SetBPFFilter(%q): %w", bpfFilter, err)
		}
	}
	return &pcapLink{handle: handle}, nil
}

func (p *pcapLink) ZeroCopyReadPacketData() ([]byte, error) {
	for {
		if p.closed.Load() {
			return nil, io.EOF
		}
		data, _, err := p.handle.ZeroCopyReadPacketData()
		if err == nil {
			return data, nil
		}
		if errors.Is(err, pcap.NextErrorTimeoutExpired) {
			continue
		}
		if p.closed.Load() {
			return nil, io.EOF
		}
		return nil, err
	}
}

func (p *pcapLink) WritePacketData(data []byte) error {
	p.writeMu.Lock()
	defer p.writeMu.Unlock()
	if p.closed.Load() {
		return ErrLinkClosed
	}
	return p.handle.WritePacketData(data)
}

func (p *pcapLink) Close() error {
	p.closeMu.Lock()
	defer p.closeMu.Unlock()
	if p.closed.Swap(true) {
		return nil
	}
	p.writeMu.Lock()
	p.handle.Close()
	p.writeMu.Unlock()
	return nil
}
