// Package rawlink abstracts L2 Ethernet packet capture, batch transmission, TCP GSO,
// next-hop route/neighbor discovery, and local network roaming watchers across Linux,
// macOS, and Windows using pure-Go zero-CGO backends (AF_PACKET + TPACKET_V3 + sendmmsg
// on Linux, /dev/bpf on macOS, dynamic WinDivert.dll/wpcap.dll on Windows).
package rawlink
