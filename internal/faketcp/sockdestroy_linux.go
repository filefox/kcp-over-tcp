//go:build linux

package faketcp

import (
	"bytes"
	"encoding/binary"
	"net/netip"
	"syscall"
	"unsafe"
)

const (
	sockDiagByFamilyMsgType uint16 = 20 // SOCK_DIAG_BY_FAMILY
	sockDiagDestroyMsgType  uint16 = 21 // SOCK_DESTROY
	sockDiagReqSize                = 72 // 16B nlmsghdr + 56B inet_diag_req_v2
	sockDiagRespMinSize            = 88 // 16B nlmsghdr + 72B inet_diag_msg
	nlmFRequest                    = uint16(syscall.NLM_F_REQUEST)
	nlmFRequestAck          uint16 = syscall.NLM_F_REQUEST | syscall.NLM_F_ACK
	// Only target active/half-closed connection states; NEVER LISTEN (10) or TIME_WAIT (6).
	sockDestroyTCPStates uint32 = (1 << 1) | (1 << 3) | (1 << 4) | (1 << 5) | (1 << 8) // ESTABLISHED|SYN_RECV|FIN_WAIT1|FIN_WAIT2|CLOSE_WAIT
)

var sockDiagNoCookie = [8]byte{0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF}

func encodeSockDiagReq(msgType, flags uint16, localIP netip.Addr, localPort uint16, remoteIP netip.Addr, remotePort uint16, forceV6 bool, cookie [8]byte) [sockDiagReqSize]byte {
	var buf [sockDiagReqSize]byte
	// nlmsghdr (16B)
	binary.NativeEndian.PutUint32(buf[0:4], sockDiagReqSize)
	binary.NativeEndian.PutUint16(buf[4:6], msgType)
	binary.NativeEndian.PutUint16(buf[6:8], flags)
	binary.NativeEndian.PutUint32(buf[8:12], 1)

	// inet_diag_req_v2 (56B starting at offset 16)
	family := uint8(syscall.AF_INET)
	if forceV6 || localIP.Is6() || remoteIP.Is6() {
		family = syscall.AF_INET6
	}
	buf[16] = family
	buf[17] = syscall.IPPROTO_TCP
	binary.NativeEndian.PutUint32(buf[20:24], sockDestroyTCPStates)

	// inet_diag_sockid (48B starting at offset 24)
	binary.BigEndian.PutUint16(buf[24:26], localPort)
	binary.BigEndian.PutUint16(buf[26:28], remotePort)
	if family == syscall.AF_INET6 {
		l16 := localIP.As16()
		r16 := remoteIP.As16()
		copy(buf[28:44], l16[:])
		copy(buf[44:60], r16[:])
	} else {
		l4 := localIP.Unmap().As4()
		r4 := remoteIP.Unmap().As4()
		copy(buf[28:32], l4[:])
		copy(buf[44:48], r4[:])
	}
	copy(buf[64:72], cookie[:])
	return buf
}

func encodeSockDestroyReq(localIP netip.Addr, localPort uint16, remoteIP netip.Addr, remotePort uint16, forceV6 bool) [sockDiagReqSize]byte {
	return encodeSockDiagReq(sockDiagDestroyMsgType, nlmFRequestAck, localIP, localPort, remoteIP, remotePort, forceV6, sockDiagNoCookie)
}

func encodeSockDestroyReqWithCookie(localIP netip.Addr, localPort uint16, remoteIP netip.Addr, remotePort uint16, forceV6 bool, cookie [8]byte) [sockDiagReqSize]byte {
	return encodeSockDiagReq(sockDiagDestroyMsgType, nlmFRequestAck, localIP, localPort, remoteIP, remotePort, forceV6, cookie)
}

func isDestroyableTCPState(state uint8) bool {
	if state == 0 || state >= 32 {
		return false
	}
	return (sockDestroyTCPStates & (uint32(1) << state)) != 0
}

// lookupExactTCPSocketCookie queries SOCK_DIAG_BY_FAMILY for the exact 4-tuple
// and returns its exact 64-bit kernel socket cookie ONLY when the returned
// socket is a non-listening, destroyable TCP connection whose 4-tuple matches.
//
// Why this is mandatory on Linux:
// Exact SOCK_DESTROY ignores req.idiag_states and internally calls __inet_lookup(),
// which falls back to listening_hash when no established socket matches! Sending
// SOCK_DESTROY with INET_DIAG_NOCOOKIE (~0U) therefore kills the co-hosted
// TCP_LISTEN (*:443) socket (e.g. Caddy/Nginx) whenever the orphan socket is
// absent or lives in the other address family. Binding SOCK_DESTROY to the
// exact 64-bit cookie of a verified ESTABLISHED/SYN_RECV socket makes it
// impossible for the kernel to ever abort a LISTEN socket.
func lookupExactTCPSocketCookie(fd int, localIP netip.Addr, localPort uint16, remoteIP netip.Addr, remotePort uint16, forceV6 bool) ([8]byte, bool) {
	var zero [8]byte
	if localPort == 0 || remotePort == 0 {
		return zero, false
	}
	req := encodeSockDiagReq(sockDiagByFamilyMsgType, nlmFRequest, localIP, localPort, remoteIP, remotePort, forceV6, sockDiagNoCookie)
	sa := &syscall.SockaddrNetlink{Family: syscall.AF_NETLINK}
	if err := syscall.Sendto(fd, req[:], 0, sa); err != nil {
		return zero, false
	}
	var resp [512]byte
	n, _, err := syscall.Recvfrom(fd, resp[:], 0)
	if err != nil || n < sockDiagRespMinSize {
		return zero, false
	}
	msgLen := int(binary.NativeEndian.Uint32(resp[0:4]))
	msgType := binary.NativeEndian.Uint16(resp[4:6])
	if msgType != sockDiagByFamilyMsgType || msgLen < sockDiagRespMinSize || msgLen > n {
		return zero, false
	}
	// struct inet_diag_msg starts at offset 16:
	// [16] idiag_family, [17] idiag_state, [18] idiag_timer, [19] idiag_retrans
	// [20:68] struct inet_diag_sockid:
	//   [20:22] sport, [22:24] dport, [24:40] src, [40:56] dst, [56:60] if, [60:68] cookie
	wantFamily := uint8(syscall.AF_INET)
	if forceV6 || localIP.Is6() || remoteIP.Is6() {
		wantFamily = syscall.AF_INET6
	}
	gotFamily := resp[16]
	gotState := resp[17]
	if gotFamily != wantFamily || !isDestroyableTCPState(gotState) {
		return zero, false
	}
	gotSport := binary.BigEndian.Uint16(resp[20:22])
	gotDport := binary.BigEndian.Uint16(resp[22:24])
	if gotSport != localPort || gotDport != remotePort {
		return zero, false
	}
	if wantFamily == syscall.AF_INET6 {
		l16 := localIP.As16()
		r16 := remoteIP.As16()
		if !bytes.Equal(resp[24:40], l16[:]) || !bytes.Equal(resp[40:56], r16[:]) {
			return zero, false
		}
	} else {
		l4 := localIP.Unmap().As4()
		r4 := remoteIP.Unmap().As4()
		if !bytes.Equal(resp[24:28], l4[:]) || !bytes.Equal(resp[40:44], r4[:]) {
			return zero, false
		}
	}
	var cookie [8]byte
	copy(cookie[:], resp[60:68])
	if cookie == sockDiagNoCookie {
		return zero, false
	}
	return cookie, true
}

func sendSockDestroyReq(fd int, req *[sockDiagReqSize]byte) error {
	sa := &syscall.SockaddrNetlink{Family: syscall.AF_NETLINK}
	if err := syscall.Sendto(fd, req[:], 0, sa); err != nil {
		return err
	}
	var resp [128]byte
	_, _, _ = syscall.Recvfrom(fd, resp[:], 0)
	return nil
}

// destroyKernelTCPSocket safely asks the Linux kernel via NETLINK_SOCK_DIAG
// SOCK_DESTROY to tear down an orphan server-side TCP socket after share_port
// hijacking. It ALWAYS resolves and verifies the target socket's state and
// exact 64-bit cookie via SOCK_DIAG_BY_FAMILY first so TCP_LISTEN sockets can
// never be aborted. Errors are safely ignored on kernels without
// CONFIG_INET_DIAG_DESTROY.
func destroyKernelTCPSocket(localIP netip.Addr, localPort uint16, remoteIP netip.Addr, remotePort uint16) error {
	if localPort == 0 || remotePort == 0 {
		return nil
	}
	fd, err := syscall.Socket(syscall.AF_NETLINK, syscall.SOCK_DGRAM|syscall.SOCK_CLOEXEC, syscall.NETLINK_INET_DIAG)
	if err != nil {
		return err
	}
	defer syscall.Close(fd)

	tv := syscall.Timeval{Usec: 100_000}
	_, _, _ = syscall.Syscall6(syscall.SYS_SETSOCKOPT, uintptr(fd), syscall.SOL_SOCKET, syscall.SO_RCVTIMEO, uintptr(unsafe.Pointer(&tv)), unsafe.Sizeof(tv), 0)

	localIP = localIP.Unmap()
	remoteIP = remoteIP.Unmap()
	if cookie, ok := lookupExactTCPSocketCookie(fd, localIP, localPort, remoteIP, remotePort, false); ok {
		req := encodeSockDestroyReqWithCookie(localIP, localPort, remoteIP, remotePort, false, cookie)
		err = sendSockDestroyReq(fd, &req)
	}
	// Dual-stack listeners (e.g. Go/Caddy ":443") hold IPv4 connections inside AF_INET6
	// sockets as IPv4-mapped addresses (::ffff:a.b.c.d).
	if localIP.Is4() && remoteIP.Is4() {
		if cookie6, ok := lookupExactTCPSocketCookie(fd, localIP, localPort, remoteIP, remotePort, true); ok {
			req6 := encodeSockDestroyReqWithCookie(localIP, localPort, remoteIP, remotePort, true, cookie6)
			_ = sendSockDestroyReq(fd, &req6)
		}
	}
	return err
}
