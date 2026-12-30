module kot

go 1.27.5

require (
	github.com/klauspost/cpuid/v2 v2.4.2
	github.com/xtaci/kcp-go/v5 v5.7.12
	github.com/xtaci/smux v1.5.63
	golang.org/x/crypto v0.61.0
	golang.org/x/net v0.64.0
	golang.org/x/sys v0.51.0
	gopkg.in/yaml.v3 v3.0.1
	gvisor.dev/gvisor v0.0.0-20260701204157-69c2d17aea96
)

require (
	github.com/emmansun/gmsm v0.45.5 // indirect
	github.com/google/btree v1.1.2 // indirect
	github.com/klauspost/reedsolomon v1.14.2 // indirect
	github.com/pion/transport/v5 v5.1.6 // indirect
	github.com/pkg/errors v0.9.1 // indirect
	github.com/puzpuzpuz/xsync/v4 v4.5.1 // indirect
	github.com/xtaci/xlib-go v1.0.6 // indirect
	golang.org/x/exp v0.0.0-20250711185948-6ae5c78190dc // indirect
	golang.org/x/time v0.15.0 // indirect
)

replace github.com/xtaci/kcp-go/v5 => ./third_party/kcp-go
