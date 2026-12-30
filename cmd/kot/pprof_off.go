//go:build !pprof

package main

import (
	"flag"
	"log"
)

func registerPprofFlag(_ *flag.FlagSet) *string {
	var empty string
	return &empty
}

func startPprofServer(_ string, _ *log.Logger) (func(), bool) {
	return func() {}, true
}
