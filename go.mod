module kcp-over-tcp

go 1.27.5

require (
	github.com/google/gopacket v1.1.19
	github.com/juju/ratelimit v1.0.2
	github.com/xtaci/kcp-go/v5 v5.7.12
	github.com/xtaci/smux v1.5.63
	golang.org/x/crypto v0.61.0
	golang.org/x/net v0.64.0
	golang.org/x/sys v0.51.0
	gopkg.in/yaml.v3 v3.0.1
)

require (
	github.com/emmansun/gmsm v0.45.5 // indirect
	github.com/klauspost/cpuid/v2 v2.4.2 // indirect
	github.com/klauspost/reedsolomon v1.14.2 // indirect
	github.com/kr/pretty v0.3.1 // indirect
	github.com/pion/transport/v5 v5.1.6 // indirect
	github.com/pkg/errors v0.9.1 // indirect
	github.com/puzpuzpuz/xsync/v4 v4.5.1 // indirect
	github.com/xtaci/xlib-go v1.0.6 // indirect
)

replace github.com/xtaci/kcp-go/v5 => ./third_party/kcp-go
