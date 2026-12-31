//go:build windows

package rawlink

import (
	"context"
	"sync"
	"syscall"
	"unsafe"
)

var (
	procNotifyIpInterfaceChange     = modIphlpapi.NewProc("NotifyIpInterfaceChange")
	procNotifyRouteChange2          = modIphlpapi.NewProc("NotifyRouteChange2")
	procNotifyUnicastIpAddressChg   = modIphlpapi.NewProc("NotifyUnicastIpAddressChange")
	procCancelMibChangeNotify2      = modIphlpapi.NewProc("CancelMibChangeNotify2")
	winNetNotifyOnce                sync.Once
	winNetNotifyCallback            uintptr
	winNetNotifyMu                  sync.RWMutex
	winNetNotifyNextID              uintptr
	winNetNotifyTargets             = make(map[uintptr]chan<- NetChangeReason)
)

const winAFUnspec = 0

func winNetNotifyDispatch(callerCtx, _, _ uintptr) uintptr {
	winNetNotifyMu.RLock()
	ch := winNetNotifyTargets[callerCtx]
	winNetNotifyMu.RUnlock()
	if ch != nil {
		select {
		case ch <- NetChangeOSNotify:
		default:
		}
	}
	return 0
}

func initWinNetNotifyCallback() {
	winNetNotifyOnce.Do(func() {
		winNetNotifyCallback = syscall.NewCallback(winNetNotifyDispatch)
	})
}

func watchOSNetEvents(ctx context.Context, rawCh chan<- NetChangeReason) error {
	initWinNetNotifyCallback()

	winNetNotifyMu.Lock()
	winNetNotifyNextID++
	id := winNetNotifyNextID
	winNetNotifyTargets[id] = rawCh
	winNetNotifyMu.Unlock()

	var handles [3]uintptr
	var registered int
	cleanup := func() {
		for i := 0; i < registered; i++ {
			if handles[i] != 0 {
				_, _, _ = procCancelMibChangeNotify2.Call(handles[i])
			}
		}
		winNetNotifyMu.Lock()
		delete(winNetNotifyTargets, id)
		winNetNotifyMu.Unlock()
	}

	procs := []*syscall.LazyProc{
		procNotifyIpInterfaceChange,
		procNotifyRouteChange2,
		procNotifyUnicastIpAddressChg,
	}
	for i, proc := range procs {
		var h uintptr
		r1, _, _ := proc.Call(
			uintptr(winAFUnspec),
			winNetNotifyCallback,
			id,
			0, // initialNotification = FALSE
			uintptr(unsafe.Pointer(&h)),
		)
		if r1 != 0 {
			cleanup()
			return syscall.Errno(r1)
		}
		handles[i] = h
		registered++
	}

	go func() {
		<-ctx.Done()
		cleanup()
	}()
	return nil
}
