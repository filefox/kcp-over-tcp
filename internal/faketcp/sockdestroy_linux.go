//go:build linux

package faketcp

import (
	"encoding/binary"
	"net/netip"
	"syscall"
	"unsafe"
)

const (
	sockDiagDestroyMsgType uint16 = 21 // SOCK_DESTROY
	sockDiagReqSize               = 72 // 16B nlmsghdr + 56B inet_diag_req_v2
	nlmFRequestAck         uint16 = syscall.NLM_F_REQUEST | syscall.NLM_F_ACK
	// Only target active/half-closed connection states; never LISTEN or TIME_WAIT.
	sockDestroyTCPStates uint32 = (1 << 1) | (1 << 3) | (1 << 4) | (1 << 5) | (1 << 8) // ESTABLISHED|SYN_RECV|FIN_WAIT1|FIN_WAIT2|CLOSE_WAIT
)

func encodeSockDestroyReq(localIP netip.Addr, localPort uint16, remoteIP netip.Addr, remotePort uint16, forceV6 bool) [sockDiagReqSize]byte {
	var buf [sockDiagReqSize]byte
	// nlmsghdr (16B)
	binary.NativeEndian.PutUint32(buf[0:4], sockDiagReqSize)
	binary.NativeEndian.PutUint16(buf[4:6], sockDiagDestroyMsgType)
	binary.NativeEndian.PutUint16(buf[6:8], nlmFRequestAck)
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
	// idiag_cookie = INET_DIAG_NOCOOKIE (~0U, ~0U)
	for i := 64; i < 72; i++ {
		buf[i] = 0xFF
	}
	return buf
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

// destroyKernelTCPSocket asks the Linux kernel via NETLINK_SOCK_DIAG SOCK_DESTROY
// to tear down an orphan server-side TCP socket after share_port hijacking.
// Errors are safely ignored on kernels without CONFIG_INET_DIAG_DESTROY.
func destroyKernelTCPSocket(localIP netip.Addr, localPort uint16, remoteIP netip.Addr, remotePort uint16) error {
	fd, err := syscall.Socket(syscall.AF_NETLINK, syscall.SOCK_DGRAM|syscall.SOCK_CLOEXEC, syscall.NETLINK_INET_DIAG)
	if err != nil {
		return err
	}
	defer syscall.Close(fd)

	tv := syscall.Timeval{Usec: 100_000}
	_, _, _ = syscall.Syscall6(syscall.SYS_SETSOCKOPT, uintptr(fd), syscall.SOL_SOCKET, syscall.SO_RCVTIMEO, uintptr(unsafe.Pointer(&tv)), unsafe.Sizeof(tv), 0)

	localIP = localIP.Unmap()
	remoteIP = remoteIP.Unmap()
	req := encodeSockDestroyReq(localIP, localPort, remoteIP, remotePort, false)
	err = sendSockDestroyReq(fd, &req)
	// Dual-stack listeners (e.g. Go ":443") hold IPv4 connections inside AF_INET6
	// sockets as IPv4-mapped addresses (::ffff:a.b.c.d).
	if localIP.Is4() && remoteIP.Is4() {
		req6 := encodeSockDestroyReq(localIP, localPort, remoteIP, remotePort, true)
		_ = sendSockDestroyReq(fd, &req6)
	}
	return err
}
