//go:build lite

package tun

import (
	"context"
	"errors"
)

// Stack is a compile-time stub when building with -tags lite.
type Stack struct{}

func NewStackWithDevice(_ context.Context, _ PacketDevice, _ StackConfig) (*Stack, error) {
	return nil, errors.New("tun: built-in gVisor TUN stack is excluded in -tags lite build; use Linux TProxy instead")
}

func (s *Stack) DeviceName() string { return "" }
func (s *Stack) Close() error       { return nil }
