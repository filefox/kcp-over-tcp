//go:build !linux

package tproxy

import (
	"context"
	"errors"
	"net/netip"

	"kot/pkg/routing"
)

const TableName = "kot_tproxy"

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

type Server struct{}

func RenderNFTablesRules(_ Config) (string, error) {
	return "", errors.New("tproxy: supported only on Linux")
}

func Start(_ context.Context, _ Config) (*Server, error) {
	return nil, errors.New("tproxy: supported only on Linux")
}

func (s *Server) Close() error { return nil }
