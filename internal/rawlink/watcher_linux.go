//go:build linux

package rawlink

import (
	"context"
	"encoding/binary"
	"errors"
	"syscall"

	"golang.org/x/sys/unix"
)

const linuxNetlinkGroups = unix.RTMGRP_LINK |
	unix.RTMGRP_IPV4_IFADDR |
	unix.RTMGRP_IPV6_IFADDR |
	unix.RTMGRP_IPV4_ROUTE |
	unix.RTMGRP_IPV6_ROUTE |
	unix.RTMGRP_NEIGH

const linuxNeighborInterestingStates = unix.NUD_REACHABLE |
	unix.NUD_PERMANENT |
	unix.NUD_STALE |
	unix.NUD_FAILED

func classifyLinuxNetlinkMsg(msg syscall.NetlinkMessage) (NetChangeReason, bool) {
	switch msg.Header.Type {
	case unix.RTM_NEWLINK, unix.RTM_DELLINK,
		unix.RTM_NEWADDR, unix.RTM_DELADDR,
		unix.RTM_NEWROUTE, unix.RTM_DELROUTE:
		return NetChangeOSNotify, true
	case unix.RTM_DELNEIGH:
		return NetChangeNeighbor, true
	case unix.RTM_NEWNEIGH:
		if len(msg.Data) < 12 {
			return 0, false
		}
		state := binary.NativeEndian.Uint16(msg.Data[8:10])
		if (state & linuxNeighborInterestingStates) == 0 {
			return 0, false
		}
		return NetChangeNeighbor, true
	default:
		return 0, false
	}
}

func emitNetReasonNonBlock(ch chan<- NetChangeReason, r NetChangeReason) {
	select {
	case ch <- r:
	default:
	}
}

func watchOSNetEvents(ctx context.Context, rawCh chan<- NetChangeReason) error {
	fd, err := unix.Socket(unix.AF_NETLINK, unix.SOCK_RAW|unix.SOCK_CLOEXEC, unix.NETLINK_ROUTE)
	if err != nil {
		return err
	}
	sa := &unix.SockaddrNetlink{
		Family: unix.AF_NETLINK,
		Groups: linuxNetlinkGroups,
	}
	if err := unix.Bind(fd, sa); err != nil {
		_ = unix.Close(fd)
		return err
	}
	go func() {
		defer unix.Close(fd)
		pollFds := [1]unix.PollFd{{Fd: int32(fd), Events: unix.POLLIN}}
		buf := make([]byte, 64*1024)
		for {
			if ctx.Err() != nil {
				return
			}
			pollFds[0].Revents = 0
			nReady, err := unix.Poll(pollFds[:], 100)
			if err != nil {
				if errors.Is(err, unix.EINTR) {
					continue
				}
				return
			}
			if nReady == 0 {
				continue
			}
			if (pollFds[0].Revents & (unix.POLLNVAL | unix.POLLHUP)) != 0 {
				return
			}
			if (pollFds[0].Revents & unix.POLLERR) != 0 {
				soErr, gErr := unix.GetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_ERROR)
				if gErr == nil && soErr != 0 && unix.Errno(soErr) == unix.ENOBUFS {
					emitNetReasonNonBlock(rawCh, NetChangeOSNotify)
					continue
				}
				if gErr == nil && soErr != 0 {
					return
				}
			}
			n, _, err := unix.Recvfrom(fd, buf, unix.MSG_DONTWAIT)
			if err != nil {
				if errors.Is(err, unix.EAGAIN) || errors.Is(err, unix.EWOULDBLOCK) || errors.Is(err, unix.EINTR) {
					continue
				}
				if errors.Is(err, unix.ENOBUFS) {
					// Kernel ring overflow means multiple events occurred; notify caller to rescan.
					emitNetReasonNonBlock(rawCh, NetChangeOSNotify)
					continue
				}
				return
			}
			msgs, err := syscall.ParseNetlinkMessage(buf[:n])
			if err != nil {
				continue
			}
			for _, msg := range msgs {
				if reason, ok := classifyLinuxNetlinkMsg(msg); ok {
					emitNetReasonNonBlock(rawCh, reason)
				}
			}
		}
	}()
	return nil
}
