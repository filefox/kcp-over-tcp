//go:build linux

package tproxy

import (
	"context"
	"encoding/binary"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"

	"kot/pkg/routing"
)

const TableName = "kot_tproxy"

// Config configures Linux TProxy transparent TCP+UDP interception.
type Config struct {
	Listen        string
	Listen6       string
	AutoRules     bool
	LanOnly       bool
	TProxyMark    uint32
	BypassMark    uint32
	RouteTable    int
	ExcludedCIDRs []string
	ServerIPs     []netip.Addr
	Dispatcher    *routing.Dispatcher
	Logger        func(format string, args ...any)
}

// Server owns IP_TRANSPARENT TCP/UDP listeners and an isolated nftables table.
type Server struct {
	cfg     Config
	tcpLns  []net.Listener
	udpCns  []*net.UDPConn
	cleanup []func()
	cancel  context.CancelFunc
	wg      sync.WaitGroup
	once    sync.Once
}

var reservedTProxyCIDRsV4 = []string{
	"0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8",
	"169.254.0.0/16", "172.16.0.0/12", "192.168.0.0/16", "224.0.0.0/4", "240.0.0.0/4",
}

var reservedTProxyCIDRsV6 = []string{
	"::1/128", "fc00::/7", "fe80::/10", "ff00::/8",
}

// RenderNFTablesRules generates an isolated inet kot_tproxy ruleset
// that never touches existing kot or kot_share tables.
func RenderNFTablesRules(cfg Config) (string, error) {
	_, portStr, err := net.SplitHostPort(cfg.Listen)
	if err != nil {
		return "", fmt.Errorf("tproxy: invalid listen %q: %w", cfg.Listen, err)
	}
	port4, err := strconv.Atoi(portStr)
	if err != nil || port4 < 1 || port4 > 65535 {
		return "", fmt.Errorf("tproxy: invalid port %q", portStr)
	}
	port6 := 0
	if cfg.Listen6 != "" {
		_, p6s, err := net.SplitHostPort(cfg.Listen6)
		if err != nil {
			return "", fmt.Errorf("tproxy: invalid listen6 %q: %w", cfg.Listen6, err)
		}
		port6, err = strconv.Atoi(p6s)
		if err != nil || port6 < 1 || port6 > 65535 {
			return "", fmt.Errorf("tproxy: invalid listen6 port %q", p6s)
		}
	}
	if cfg.TProxyMark == 0 {
		cfg.TProxyMark = 0x1
	}
	if cfg.BypassMark == 0 {
		cfg.BypassMark = 0x16a8
	}

	var bypassV4 []string
	bypassV4 = append(bypassV4, reservedTProxyCIDRsV4...)
	var bypassV6 []string
	bypassV6 = append(bypassV6, reservedTProxyCIDRsV6...)

	addPrefix := func(raw string) {
		p, perr := netip.ParsePrefix(strings.TrimSpace(raw))
		if perr != nil {
			return
		}
		if p.Addr().Is4() {
			bypassV4 = append(bypassV4, p.String())
		} else {
			bypassV6 = append(bypassV6, p.String())
		}
	}
	for _, c := range cfg.ExcludedCIDRs {
		addPrefix(c)
	}
	for _, sip := range cfg.ServerIPs {
		sip = sip.Unmap()
		if !sip.IsValid() {
			continue
		}
		if sip.Is4() {
			bypassV4 = append(bypassV4, sip.String()+"/32")
		} else {
			bypassV6 = append(bypassV6, sip.String()+"/128")
		}
	}

	var b strings.Builder
	fmt.Fprintf(&b, "table inet %s {\n", TableName)
	fmt.Fprintf(&b, "  chain prerouting {\n")
	fmt.Fprintf(&b, "    type filter hook prerouting priority mangle; policy accept;\n")
	fmt.Fprintf(&b, "    meta mark 0x%x return\n", cfg.BypassMark)
	fmt.Fprintf(&b, "    meta mark != 0x%x fib daddr type local return\n", cfg.TProxyMark)
	fmt.Fprintf(&b, "    ip daddr { %s } return\n", strings.Join(bypassV4, ", "))
	fmt.Fprintf(&b, "    ip6 daddr { %s } return\n", strings.Join(bypassV6, ", "))
	fmt.Fprintf(&b, "    meta l4proto tcp tproxy ip to :%d meta mark set 0x%x accept\n", port4, cfg.TProxyMark)
	fmt.Fprintf(&b, "    meta l4proto udp tproxy ip to :%d meta mark set 0x%x accept\n", port4, cfg.TProxyMark)
	if port6 > 0 {
		fmt.Fprintf(&b, "    meta l4proto tcp tproxy ip6 to :%d meta mark set 0x%x accept\n", port6, cfg.TProxyMark)
		fmt.Fprintf(&b, "    meta l4proto udp tproxy ip6 to :%d meta mark set 0x%x accept\n", port6, cfg.TProxyMark)
	}
	fmt.Fprintf(&b, "  }\n")
	if !cfg.LanOnly {
		fmt.Fprintf(&b, "  chain output {\n")
		fmt.Fprintf(&b, "    type route hook output priority mangle; policy accept;\n")
		fmt.Fprintf(&b, "    meta mark 0x%x return\n", cfg.BypassMark)
		fmt.Fprintf(&b, "    fib daddr type local return\n")
		fmt.Fprintf(&b, "    ip daddr { %s } return\n", strings.Join(bypassV4, ", "))
		fmt.Fprintf(&b, "    ip6 daddr { %s } return\n", strings.Join(bypassV6, ", "))
		fmt.Fprintf(&b, "    meta l4proto { tcp, udp } meta mark set 0x%x\n", cfg.TProxyMark)
		fmt.Fprintf(&b, "  }\n")
	}
	fmt.Fprintf(&b, "}\n")
	return b.String(), nil
}

func resolveBin(name string) string {
	if p, err := exec.LookPath(name); err == nil {
		return p
	}
	for _, dir := range []string{"/usr/sbin", "/sbin", "/usr/bin", "/bin"} {
		cand := dir + "/" + name
		if st, err := os.Stat(cand); err == nil && !st.IsDir() {
			return cand
		}
	}
	return name
}

func applyNFTablesAndRoutes(cfg Config) ([]func(), error) {
	nftBin := resolveBin("nft")
	ipBin := resolveBin("ip")
	rules, err := RenderNFTablesRules(cfg)
	if err != nil {
		return nil, err
	}
	if cfg.TProxyMark == 0 {
		cfg.TProxyMark = 0x1
	}
	if cfg.RouteTable == 0 {
		cfg.RouteTable = 100
	}
	markStr := fmt.Sprintf("0x%x", cfg.TProxyMark)
	tableStr := strconv.Itoa(cfg.RouteTable)

	// Clean any stale table before loading.
	_ = exec.Command(nftBin, "delete", "table", "inet", TableName).Run()
	cmd := exec.Command(nftBin, "-f", "-")
	cmd.Stdin = strings.NewReader(rules)
	if out, err := cmd.CombinedOutput(); err != nil {
		return nil, fmt.Errorf("tproxy: apply nftables: %w (%s)", err, strings.TrimSpace(string(out)))
	}
	var cleanups []func()
	cleanups = append(cleanups, func() {
		_ = exec.Command(nftBin, "delete", "table", "inet", TableName).Run()
	})
	if out, err := exec.Command(ipBin, "rule", "add", "fwmark", markStr, "lookup", tableStr, "pref", "9100").CombinedOutput(); err != nil {
		cleanups[0]()
		return nil, fmt.Errorf("tproxy: ip rule add: %w (%s)", err, strings.TrimSpace(string(out)))
	}
	cleanups = append(cleanups, func() {
		_ = exec.Command(ipBin, "rule", "del", "fwmark", markStr, "lookup", tableStr, "pref", "9100").Run()
	})
	if out, err := exec.Command(ipBin, "route", "replace", "local", "0.0.0.0/0", "dev", "lo", "table", tableStr).CombinedOutput(); err != nil {
		for i := len(cleanups) - 1; i >= 0; i-- {
			cleanups[i]()
		}
		return nil, fmt.Errorf("tproxy: ip route local: %w (%s)", err, strings.TrimSpace(string(out)))
	}
	cleanups = append(cleanups, func() {
		_ = exec.Command(ipBin, "route", "del", "local", "0.0.0.0/0", "dev", "lo", "table", tableStr).Run()
	})
	if cfg.Listen6 != "" {
		if exec.Command(ipBin, "-6", "rule", "add", "fwmark", markStr, "lookup", tableStr, "pref", "9100").Run() == nil {
			cleanups = append(cleanups, func() {
				_ = exec.Command(ipBin, "-6", "rule", "del", "fwmark", markStr, "lookup", tableStr, "pref", "9100").Run()
			})
			if exec.Command(ipBin, "-6", "route", "replace", "local", "::/0", "dev", "lo", "table", tableStr).Run() == nil {
				cleanups = append(cleanups, func() {
					_ = exec.Command(ipBin, "-6", "route", "del", "local", "::/0", "dev", "lo", "table", tableStr).Run()
				})
			}
		}
	}
	return cleanups, nil
}

func setTransparentReplyControl(isV6 bool, bypassMark uint32) func(network, address string, c syscall.RawConn) error {
	if bypassMark == 0 {
		bypassMark = 0x16a8
	}
	return func(_, _ string, c syscall.RawConn) error {
		var sockErr error
		ctrlErr := c.Control(func(fd uintptr) {
			if isV6 {
				sockErr = unix.SetsockoptInt(int(fd), unix.SOL_IPV6, unix.IPV6_TRANSPARENT, 1)
			} else {
				sockErr = unix.SetsockoptInt(int(fd), unix.SOL_IP, unix.IP_TRANSPARENT, 1)
			}
			if sockErr == nil {
				sockErr = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_REUSEADDR, 1)
			}
			if sockErr == nil {
				sockErr = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_REUSEPORT, 1)
			}
			if sockErr == nil {
				sockErr = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_MARK, int(bypassMark))
			}
		})
		if ctrlErr != nil {
			return ctrlErr
		}
		return sockErr
	}
}

func setTransparentControl(isUDP, isV6 bool) func(network, address string, c syscall.RawConn) error {
	return func(_, _ string, c syscall.RawConn) error {
		var sockErr error
		ctrlErr := c.Control(func(fd uintptr) {
			if isV6 {
				sockErr = unix.SetsockoptInt(int(fd), unix.SOL_IPV6, unix.IPV6_TRANSPARENT, 1)
				if sockErr == nil && isUDP {
					sockErr = unix.SetsockoptInt(int(fd), unix.SOL_IPV6, unix.IPV6_RECVORIGDSTADDR, 1)
				}
			} else {
				sockErr = unix.SetsockoptInt(int(fd), unix.SOL_IP, unix.IP_TRANSPARENT, 1)
				if sockErr == nil && isUDP {
					sockErr = unix.SetsockoptInt(int(fd), unix.SOL_IP, unix.IP_RECVORIGDSTADDR, 1)
				}
			}
		})
		if ctrlErr != nil {
			return ctrlErr
		}
		return sockErr
	}
}

// Start opens transparent TCP/UDP listeners and optionally installs isolated nftables rules.
func Start(parentCtx context.Context, cfg Config) (*Server, error) {
	if cfg.Dispatcher == nil {
		return nil, fmt.Errorf("tproxy: dispatcher is required")
	}
	if cfg.Listen == "" {
		cfg.Listen = "0.0.0.0:12345"
	}
	ctx, cancel := context.WithCancel(parentCtx)
	s := &Server{cfg: cfg, cancel: cancel}

	openPair := func(addr string, isV6 bool) error {
		tcpNet, udpNet := "tcp4", "udp4"
		if isV6 {
			tcpNet, udpNet = "tcp6", "udp6"
		}
		tl := net.ListenConfig{Control: setTransparentControl(false, isV6)}
		ln, err := tl.Listen(ctx, tcpNet, addr)
		if err != nil {
			return fmt.Errorf("tproxy: listen %s %s: %w", tcpNet, addr, err)
		}
		ul := net.ListenConfig{Control: setTransparentControl(true, isV6)}
		pc, err := ul.ListenPacket(ctx, udpNet, addr)
		if err != nil {
			_ = ln.Close()
			return fmt.Errorf("tproxy: listen %s %s: %w", udpNet, addr, err)
		}
		uc := pc.(*net.UDPConn)
		s.tcpLns = append(s.tcpLns, ln)
		s.udpCns = append(s.udpCns, uc)
		s.wg.Add(2)
		go func() {
			defer s.wg.Done()
			s.serveTCP(ctx, ln)
		}()
		go func() {
			defer s.wg.Done()
			s.serveUDP(ctx, uc, isV6)
		}()
		return nil
	}

	if err := openPair(cfg.Listen, false); err != nil {
		_ = s.Close()
		return nil, err
	}
	if cfg.Listen6 != "" {
		if err := openPair(cfg.Listen6, true); err != nil {
			_ = s.Close()
			return nil, err
		}
	}
	if cfg.AutoRules {
		cleanups, err := applyNFTablesAndRoutes(cfg)
		if err != nil {
			_ = s.Close()
			return nil, err
		}
		s.cleanup = cleanups
	}
	return s, nil
}

func (s *Server) serveTCP(ctx context.Context, ln net.Listener) {
	backoff := 5 * time.Millisecond
	for {
		conn, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			if ne, ok := err.(net.Error); ok && (ne.Timeout() || ne.Temporary()) {
				time.Sleep(backoff)
				backoff = min(backoff*2, 100*time.Millisecond)
				continue
			}
			if s.cfg.Logger != nil {
				s.cfg.Logger("[tproxy][tcp] fatal accept error: %v", err)
			}
			s.cancel()
			return
		}
		backoff = 5 * time.Millisecond
		go func(c net.Conn) {
			defer c.Close()
			target := c.LocalAddr().String()
			if err := s.cfg.Dispatcher.HandleTCP(ctx, c, target); err != nil && s.cfg.Logger != nil && ctx.Err() == nil {
				s.cfg.Logger("[tproxy][tcp] %s: %v", target, err)
			}
		}(conn)
	}
}

func parseOrigDst(oob []byte) (netip.AddrPort, bool) {
	cmsgs, err := unix.ParseSocketControlMessage(oob)
	if err != nil {
		return netip.AddrPort{}, false
	}
	for _, cm := range cmsgs {
		if cm.Header.Level == unix.SOL_IP && cm.Header.Type == unix.IP_ORIGDSTADDR && len(cm.Data) >= 8 {
			port := binary.BigEndian.Uint16(cm.Data[2:4])
			var ip4 [4]byte
			copy(ip4[:], cm.Data[4:8])
			return netip.AddrPortFrom(netip.AddrFrom4(ip4), port), true
		}
		if cm.Header.Level == unix.SOL_IPV6 && cm.Header.Type == unix.IPV6_ORIGDSTADDR && len(cm.Data) >= 24 {
			raw := (*unix.RawSockaddrInet6)(unsafe.Pointer(&cm.Data[0]))
			port := binary.BigEndian.Uint16((*[2]byte)(unsafe.Pointer(&raw.Port))[:])
			return netip.AddrPortFrom(netip.AddrFrom16(raw.Addr).Unmap(), port), true
		}
	}
	return netip.AddrPort{}, false
}

func (s *Server) serveUDP(ctx context.Context, uc *net.UDPConn, isV6 bool) {
	type udpSess struct {
		relay    *routing.UDPRelay
		lastSeen time.Time
	}
	var mu sync.Mutex
	sessions := make(map[string]*udpSess)
	done := make(chan struct{})
	defer func() {
		close(done)
		mu.Lock()
		for _, se := range sessions {
			_ = se.relay.Close()
		}
		mu.Unlock()
	}()
	go func() {
		ticker := time.NewTicker(30 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-done:
				return
			case <-ctx.Done():
				return
			case now := <-ticker.C:
				var expired []*routing.UDPRelay
				mu.Lock()
				for k, se := range sessions {
					if now.Sub(se.lastSeen) > 2*time.Minute {
						expired = append(expired, se.relay)
						delete(sessions, k)
					}
				}
				mu.Unlock()
				for _, r := range expired {
					_ = r.Close()
				}
			}
		}
	}()

	buf := make([]byte, 65535)
	oob := make([]byte, 128)
	backoff := 5 * time.Millisecond
	for {
		n, oobn, _, clientAddr, err := uc.ReadMsgUDP(buf, oob)
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			if ne, ok := err.(net.Error); ok && (ne.Timeout() || ne.Temporary()) {
				time.Sleep(backoff)
				backoff = min(backoff*2, 100*time.Millisecond)
				continue
			}
			if s.cfg.Logger != nil {
				s.cfg.Logger("[tproxy][udp] fatal read error: %v", err)
			}
			s.cancel()
			return
		}
		backoff = 5 * time.Millisecond
		origDst, ok := parseOrigDst(oob[:oobn])
		if !ok {
			continue
		}
		key := clientAddr.String() + "|" + origDst.String()
		mu.Lock()
		se := sessions[key]
		if se == nil {
			ca := *clientAddr
			se = &udpSess{lastSeen: time.Now()}
			se.relay = s.cfg.Dispatcher.NewUDPRelay(ctx, func(srcAddr string, payload []byte) {
				// Reply transparently using original destination IP:port as source,
				// marked with bypassMark so the reply skips TProxy output capture.
				replyFrom := srcAddr
				if h, _, err := net.SplitHostPort(srcAddr); err != nil {
					replyFrom = origDst.String()
				} else if _, perr := netip.ParseAddr(strings.Trim(h, "[]")); perr != nil {
					replyFrom = origDst.String()
				}
				lc := net.ListenConfig{Control: setTransparentReplyControl(isV6, s.cfg.BypassMark)}
				udpNet := "udp4"
				if isV6 {
					udpNet = "udp6"
				}
				pc, err := lc.ListenPacket(ctx, udpNet, replyFrom)
				if err != nil {
					return
				}
				defer pc.Close()
				_, _ = pc.WriteTo(payload, &ca)
			})
			sessions[key] = se
		} else {
			se.lastSeen = time.Now()
		}
		mu.Unlock()
		_ = se.relay.WriteTo(origDst.String(), buf[:n])
	}
}

// Close tears down listeners, stops worker goroutines, and deletes nftables/route state.
func (s *Server) Close() error {
	s.once.Do(func() {
		s.cancel()
		for _, ln := range s.tcpLns {
			_ = ln.Close()
		}
		for _, uc := range s.udpCns {
			_ = uc.Close()
		}
		s.wg.Wait()
		for i := len(s.cleanup) - 1; i >= 0; i-- {
			s.cleanup[i]()
		}
	})
	return nil
}
