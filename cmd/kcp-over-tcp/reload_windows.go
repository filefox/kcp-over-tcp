//go:build windows

package main

import "context"

func watchReloadSignal(_ context.Context, _ func()) {}
