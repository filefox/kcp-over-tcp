//go:build darwin && !ios

package rawlink

import (
	"context"
	"errors"

	"golang.org/x/sys/unix"
)

func classifyDarwinRouteMsg(msgType uint8) bool {
	switch msgType {
	case unix.RTM_ADD, unix.RTM_DELETE, unix.RTM_CHANGE,
		unix.RTM_NEWADDR, unix.RTM_DELADDR,
		unix.RTM_IFINFO, unix.RTM_IFINFO2,
		unix.RTM_REDIRECT, unix.RTM_MISS, unix.RTM_LOSING:
		return true
	default:
		return false
	}
}

func watchOSNetEvents(ctx context.Context, rawCh chan<- NetChangeReason) error {
	fd, err := unix.Socket(unix.AF_ROUTE, unix.SOCK_RAW, unix.AF_UNSPEC)
	if err != nil {
		return err
	}
	unix.CloseOnExec(fd)
	go func() {
		defer unix.Close(fd)
		pollFds := [1]unix.PollFd{{Fd: int32(fd), Events: unix.POLLIN}}
		buf := make([]byte, 16*1024)
		for {
			if ctx.Err() != nil {
				return
			}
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
			n, err := unix.Read(fd, buf)
			if err != nil {
				if errors.Is(err, unix.EAGAIN) || errors.Is(err, unix.EINTR) {
					continue
				}
				return
			}
			// rt_msghdr starts with uint16 rtm_msglen, uint8 rtm_version, uint8 rtm_type.
			if n >= 4 && classifyDarwinRouteMsg(buf[3]) {
				select {
				case rawCh <- NetChangeOSNotify:
				default:
				}
			}
		}
	}()
	return nil
}
