package rawlink

import (
	"fmt"
	"net"
)

// RawLink abstracts L2 Ethernet frame capture and injection (libpcap/Npcap or MockLink).
type RawLink interface {
	ZeroCopyReadPacketData() ([]byte, error)
	WritePacketData(data []byte) error
	Close() error
}

// BatchWriter is optionally implemented by RawLink backends that can transmit
// multiple L2 Ethernet frames in a single kernel syscall (e.g. Linux sendmmsg).
type BatchWriter interface {
	WritePacketBatch(frames [][]byte) (int, error)
}

// NetEnv holds resolved local interface, IPv4, MAC, and next-hop gateway addresses.
type NetEnv struct {
	InterfaceName string
	LocalIP       [4]byte
	LocalMAC      [6]byte
	GatewayIP     [4]byte
	GatewayMAC    [6]byte
}

// RemotePeer identifies a remote Fake-TCP server endpoint (IPv4 + port).
type RemotePeer struct {
	RemoteIP [4]byte
	Port     uint16
}

// FilterSpec describes the Fake-TCP flow(s) to capture in the kernel BPF filter.
// When Peers is non-empty on a client FilterSpec, the filter matches all listed
// RemotePeer endpoints sharing LocalIP on the same interface.
type FilterSpec struct {
	IsServer bool
	LocalIP  [4]byte
	RemoteIP [4]byte
	Port     uint16
	Peers    []RemotePeer
}

func (s FilterSpec) clientPeers() []RemotePeer {
	if len(s.Peers) > 0 {
		out := make([]RemotePeer, 0, len(s.Peers))
		seen := make(map[RemotePeer]struct{}, len(s.Peers))
		for _, p := range s.Peers {
			if p.Port == 0 {
				continue
			}
			if _, ok := seen[p]; !ok {
				seen[p] = struct{}{}
				out = append(out, p)
			}
		}
		if len(out) > 0 {
			return out
		}
	}
	if s.RemoteIP != ([4]byte{}) || s.Port != 0 {
		return []RemotePeer{{RemoteIP: s.RemoteIP, Port: s.Port}}
	}
	return nil
}

func (s FilterSpec) BPFString() string {
	if s.IsServer {
		return BuildServerBPF(s.LocalIP, s.Port)
	}
	peers := s.clientPeers()
	if len(peers) <= 1 {
		if len(peers) == 1 {
			return BuildClientBPF(s.LocalIP, peers[0].RemoteIP, peers[0].Port)
		}
		return BuildClientBPF(s.LocalIP, s.RemoteIP, s.Port)
	}
	return BuildClientMultiBPF(s.LocalIP, peers)
}

func formatIPv4(ip [4]byte) string {
	return net.IP(ip[:]).String()
}

// BuildServerBPF constructs a kernel BPF filter capturing only Fake-TCP packets
// destined to the server's listen IP and port.
func BuildServerBPF(listenIP [4]byte, listenPort uint16) string {
	if listenIP == ([4]byte{}) {
		return fmt.Sprintf("tcp and dst port %d", listenPort)
	}
	return fmt.Sprintf("tcp and dst host %s and dst port %d", formatIPv4(listenIP), listenPort)
}

// BuildClientBPF constructs a kernel BPF filter capturing only Fake-TCP packets
// coming from the server IP:port to this host's local IP.
func BuildClientBPF(localIP, serverIP [4]byte, serverPort uint16) string {
	return fmt.Sprintf("tcp and src host %s and src port %d and dst host %s",
		formatIPv4(serverIP), serverPort, formatIPv4(localIP))
}

// BuildClientMultiBPF constructs a kernel BPF filter capturing Fake-TCP packets
// from any of the listed remote servers to this host's local IP.
func BuildClientMultiBPF(localIP [4]byte, peers []RemotePeer) string {
	if len(peers) == 1 {
		return BuildClientBPF(localIP, peers[0].RemoteIP, peers[0].Port)
	}
	out := fmt.Sprintf("tcp and dst host %s and (", formatIPv4(localIP))
	for i, p := range peers {
		if i > 0 {
			out += " or "
		}
		out += fmt.Sprintf("(src host %s and src port %d)", formatIPv4(p.RemoteIP), p.Port)
	}
	out += ")"
	return out
}

func parseOverrideMAC(s string) ([6]byte, error) {
	var out [6]byte
	mac, err := net.ParseMAC(s)
	if err != nil || len(mac) != 6 {
		return out, fmt.Errorf("invalid MAC %q", s)
	}
	copy(out[:], mac)
	return out, nil
}

func parseOverrideIPv4(s string) ([4]byte, error) {
	var out [4]byte
	ip := net.ParseIP(s)
	if ip == nil || ip.To4() == nil {
		return out, fmt.Errorf("invalid IPv4 %q", s)
	}
	copy(out[:], ip.To4())
	return out, nil
}

func interfaceIPv4(iface *net.Interface) ([4]byte, error) {
	var out [4]byte
	addrs, err := iface.Addrs()
	if err != nil {
		return out, err
	}
	for _, a := range addrs {
		var ip net.IP
		switch v := a.(type) {
		case *net.IPNet:
			ip = v.IP
		case *net.IPAddr:
			ip = v.IP
		}
		if ip4 := ip.To4(); ip4 != nil {
			copy(out[:], ip4)
			return out, nil
		}
	}
	return out, fmt.Errorf("no IPv4 address on interface %s", iface.Name)
}
