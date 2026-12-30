//go:build windows

package sysproxy

import (
	"fmt"
	"strings"
	"syscall"

	"golang.org/x/sys/windows/registry"
)

const (
	internetSettingsPath = `Software\Microsoft\Windows\CurrentVersion\Internet Settings`
	internetOptionRefresh = 37
	internetOptionSettingsChanged = 39
)

var (
	wininet                  = syscall.NewLazyDLL("wininet.dll")
	procInternetSetOptionW   = wininet.NewProc("InternetSetOptionW")
)

func notifyWinINet() {
	_, _, _ = procInternetSetOptionW.Call(0, internetOptionSettingsChanged, 0, 0)
	_, _, _ = procInternetSetOptionW.Call(0, internetOptionRefresh, 0, 0)
}

func enablePlatform(host, port string, bypass []string) (func() error, error) {
	k, err := registry.OpenKey(registry.CURRENT_USER, internetSettingsPath, registry.QUERY_VALUE|registry.SET_VALUE)
	if err != nil {
		return nil, fmt.Errorf("sysproxy(windows): open registry: %w", err)
	}
	defer k.Close()

	// Snapshot prior values so Restore() returns exact pre-existing state.
	prevEnable, _, errEnable := k.GetIntegerValue("ProxyEnable")
	prevServer, _, errServer := k.GetStringValue("ProxyServer")
	prevOverride, _, errOverride := k.GetStringValue("ProxyOverride")

	proxyStr := fmt.Sprintf("%s:%s", host, port)
	overrideStr := strings.Join(bypass, ";")

	if err := k.SetDWordValue("ProxyEnable", 1); err != nil {
		return nil, err
	}
	if err := k.SetStringValue("ProxyServer", proxyStr); err != nil {
		return nil, err
	}
	_ = k.SetStringValue("ProxyOverride", overrideStr)
	notifyWinINet()

	return func() error {
		rk, err := registry.OpenKey(registry.CURRENT_USER, internetSettingsPath, registry.SET_VALUE)
		if err != nil {
			return err
		}
		defer rk.Close()
		if errEnable == nil {
			_ = rk.SetDWordValue("ProxyEnable", uint32(prevEnable))
		} else {
			_ = rk.SetDWordValue("ProxyEnable", 0)
		}
		if errServer == nil {
			_ = rk.SetStringValue("ProxyServer", prevServer)
		} else {
			_ = rk.DeleteValue("ProxyServer")
		}
		if errOverride == nil {
			_ = rk.SetStringValue("ProxyOverride", prevOverride)
		} else {
			_ = rk.DeleteValue("ProxyOverride")
		}
		notifyWinINet()
		return nil
	}, nil
}
