//go:build pprof

package main

import (
	"flag"
	"log"
	"net"
	"net/http"
	httppprof "net/http/pprof"
)

func registerPprofFlag(fs *flag.FlagSet) *string {
	return fs.String("pprof", "", "optional pprof HTTP listen address (debug build only, e.g. 127.0.0.1:6060)")
}

func servePprofHTTP(srv *http.Server, ln net.Listener) {
	_ = srv.Serve(ln)
}

func startPprofServer(addr string, logger *log.Logger) (func(), bool) {
	if addr == "" {
		return func() {}, true
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/debug/pprof/", httppprof.Index)
	mux.HandleFunc("/debug/pprof/cmdline", httppprof.Cmdline)
	mux.HandleFunc("/debug/pprof/profile", httppprof.Profile)
	mux.HandleFunc("/debug/pprof/symbol", httppprof.Symbol)
	mux.HandleFunc("/debug/pprof/trace", httppprof.Trace)
	srv := &http.Server{Addr: addr, Handler: mux}
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		logger.Printf("pprof listen(%s) failed: %v", addr, err)
		return func() {}, false
	}
	logger.Printf("pprof HTTP listening on http://%s/debug/pprof/", ln.Addr().String())
	go servePprofHTTP(srv, ln)
	return func() { _ = srv.Close() }, true
}
