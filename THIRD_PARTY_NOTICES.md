# Third-Party Notices

`kot` is licensed under the **Mozilla Public License Version 2.0 (MPL-2.0)**. See [`LICENSE`](LICENSE) for the full text.

All compiled Go module dependencies in `kot` use permissive licenses (MIT, Apache-2.0, BSD-2-Clause, or BSD-3-Clause), compatible with static linking and distribution on macOS and iOS App Store builds. Copyleft dependencies (`github.com/juju/ratelimit` / LGPL-3.0) and optional CGO `libpcap`/`gopacket` backends have been completely removed.

## Compiled Go Dependencies

| Module | License |
| :--- | :--- |
| `github.com/emmansun/gmsm` | MIT |
| `github.com/google/btree` | Apache-2.0 |
| `github.com/klauspost/cpuid/v2` | MIT |
| `github.com/klauspost/reedsolomon` | MIT |
| `github.com/pion/transport/v5` | MIT / BSD-3-Clause |
| `github.com/pkg/errors` | BSD-2-Clause |
| `github.com/puzpuzpuz/xsync/v4` | Apache-2.0 |
| `github.com/xtaci/kcp-go/v5` (vendored under `third_party/kcp-go` with MIT pure-Go `Bucket` rate limiter) | MIT |
| `github.com/xtaci/smux` | MIT |
| `github.com/xtaci/xlib-go` | MIT / BSD-3-Clause |
| `golang.org/x/crypto` | BSD-3-Clause |
| `golang.org/x/exp` | BSD-3-Clause |
| `golang.org/x/net` | BSD-3-Clause |
| `golang.org/x/sys` | BSD-3-Clause |
| `golang.org/x/time` | BSD-3-Clause |
| `gopkg.in/yaml.v3` | MIT / Apache-2.0 |
| `gvisor.dev/gvisor` | Apache-2.0 |

## Platform Runtime Notes (Not Bundled)

- **Windows only**: `internal/rawlink/windivert_windows.go` and `internal/rawlink/wpcap_windows.go` optionally load user-supplied `WinDivert.dll` (dual-licensed LGPLv3/GPLv2 by basil00) or Npcap `wpcap.dll` dynamically at runtime via `syscall.NewLazyDLL`. Neither library is bundled in this repository or release binaries, and neither file is compiled on Linux, macOS, or iOS.
- **macOS vs. iOS**: macOS-specific privileged helpers (`/dev/bpf`, `pfctl`, `networksetup`, macOS `utun`) are gated behind `//go:build darwin && !ios`, so iOS (`GOOS=ios`) builds remain clean and unprivileged.
