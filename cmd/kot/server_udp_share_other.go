//go:build !linux

package main

import (
	"context"
	"log"

	"kot/internal/nfqueue"
	"kot/pkg/transport/udpmasq"
)

func startSharedUDPSharePort(_ context.Context, _ string, _ []uint16, _ uint16, _ bool, _ *udpmasq.ServerConn, _ *log.Logger) (*nfqueue.Queue, context.CancelFunc, bool) {
	return nil, nil, false
}
