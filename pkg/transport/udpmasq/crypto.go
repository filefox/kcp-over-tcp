// Package udpmasq implements a zero-privilege UDP transport using QUIC v1-shaped
// Long/Short headers, 1-RTT X25519+PSK mutual authentication, background fragmented
// ML-KEM-768 post-quantum rekeying, optional XOR keystream obfuscation, and
// unauthenticated HTTP/3 UDP masquerade proxying.
package udpmasq

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/hmac"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	mathrandv2 "math/rand/v2"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/crypto/chacha20poly1305"
	"golang.org/x/crypto/hkdf"

	"kot/pkg/transport"
)

const (
	// Wire protocol version and header shapes (original kot v2 layout).
	protoVer byte = 0x02

	longHdrFlags     byte   = 0xC3 // QUIC v1 Initial-shaped Long Header
	shortHdrBase     byte   = 0x40 // QUIC v1 Short Header fixed bit set
	shortHdrEpochBit byte   = 0x04 // toggles on epoch upgrade
	quicV1Version    uint32 = 0x00000001

	dcidLen = 8
	scidLen = 8

	// Long header layout:
	// [1B flags][4B ver][1B dcidLen=8][8B dcid][1B scidLen=8][8B scid][1B tokLen=0]
	longHdrPrefixLen = 1 + 4 + 1 + dcidLen + 1 + scidLen + 1 // 24

	// Client Initial body:
	// [1B ver=2][1B flags][1B cipherPref][1B padHint][32B cliX25519Pub][16B cliNonce][8B unixSecBE][32B HMAC]
	cinitBodyLen = 1 + 1 + 1 + 1 + 32 + 16 + 8 + 32 // 92
	// Pad Client Initial datagrams to at least 1200 bytes (matching QUIC Initial sizing).
	minClientInitialWire = 1200

	// Server Initial body:
	// [1B ver=2][1B flags][1B negCipher][1B resv][32B srvX25519Pub][16B srvNonce][32B HMAC]
	sinitBodyLen = 1 + 1 + 1 + 1 + 32 + 16 + 32 // 84

	// Short header layout (RFC 9001 §5.4): [1B HP-flags][8B dcid][4B HP-PN]
	shortHdrPNLen = 4
	shortHdrLen   = 1 + dcidLen + shortHdrPNLen // 13
	aeadTagLen     = 16
	obfsSaltLen    = 8
	replayWinWords = 64
	replayWinMask  = replayWinWords - 1
	maxReplayWin   = replayWinWords * 64 // 4096-packet O(1) sliding window (RFC 6479 / WireGuard)

	// Internal transport-control frame kind for background ML-KEM-768 rekey and hop probes.
	frameKindTransportCtrl byte = 0x06
	pqOpEKFrag             byte = 0x01
	pqOpCTFrag             byte = 0x02
	pqOpAck                byte = 0x03
	ctrlOpHopProbe         byte = 0x04
	ctrlOpHopAck           byte = 0x05

	pqChunkMaxLen   = 240
	pqHdrLen        = 6 // [1B op][1B epoch][2B totalLen][2B offset]
	pqEKSize        = mlkem.EncapsulationKeySize768
	pqCTSize        = mlkem.CiphertextSize768
	pqMaxRekeyTries = 12

	cipherIDAuto      byte = 0
	cipherIDAES128GCM byte = 1
	cipherIDAES256GCM byte = 2
	cipherIDChaCha20  byte = 3

	cipherNameAES128GCM = "aes-128-gcm"
	cipherNameAES256GCM = "aes-256-gcm"
	cipherNameChaCha20  = "chacha20-poly1305"

	domainCInit   = "kot-udp-v2-cinit"
	domainSInit   = "kot-udp-v2-sinit"
	domainKeys    = "kot-udp-v2-keys"
	domainPQRekey = "kot-udp-v2-pq-rekey"
	domainObfs    = "kot-udp-v2-obfs"

	handshakeMaxSkew = 120 * time.Second
	nonceCacheTTL    = 120 * time.Second
	nonceCacheMax    = 8192
	prevEpochGrace   = 3 * time.Second
)

var (
	errShortPacket  = errors.New("udpmasq: packet too short")
	errBadHeader    = errors.New("udpmasq: malformed header")
	errAuthFailed   = errors.New("udpmasq: authentication failed")
	errReplay       = errors.New("udpmasq: replayed packet")
	errClockSkew    = errors.New("udpmasq: handshake timestamp skew")
	errCipherBad    = errors.New("udpmasq: unsupported cipher")
	errCounterLimit = errors.New("udpmasq: tx counter exhausted")
)

func cipherIDFromName(name string) byte {
	switch strings.ToLower(strings.TrimSpace(name)) {
	case cipherNameAES128GCM:
		return cipherIDAES128GCM
	case cipherNameAES256GCM:
		return cipherIDAES256GCM
	case cipherNameChaCha20:
		return cipherIDChaCha20
	default:
		return cipherIDAuto
	}
}

func cipherNameFromID(id byte) (string, error) {
	switch id {
	case cipherIDAES128GCM:
		return cipherNameAES128GCM, nil
	case cipherIDAES256GCM:
		return cipherNameAES256GCM, nil
	case cipherIDChaCha20:
		return cipherNameChaCha20, nil
	default:
		return "", errCipherBad
	}
}

func negotiateCipherID(clientPref, serverPref byte) byte {
	if serverPref != cipherIDAuto {
		return serverPref
	}
	if clientPref != cipherIDAuto {
		return clientPref
	}
	return cipherIDAES128GCM
}

func newAEADByID(id byte, key [32]byte) (cipher.AEAD, error) {
	switch id {
	case cipherIDAES128GCM:
		blk, err := aes.NewCipher(key[:16])
		if err != nil {
			return nil, err
		}
		return cipher.NewGCM(blk)
	case cipherIDAES256GCM:
		blk, err := aes.NewCipher(key[:])
		if err != nil {
			return nil, err
		}
		return cipher.NewGCM(blk)
	case cipherIDChaCha20:
		return chacha20poly1305.New(key[:])
	default:
		return nil, errCipherBad
	}
}

var obfsSaltRNGPool = sync.Pool{
	New: func() any {
		var seed [32]byte
		_, _ = rand.Read(seed[:])
		return mathrandv2.NewChaCha8(seed)
	},
}

func fillObfsSalt(dst []byte) {
	rng := obfsSaltRNGPool.Get().(*mathrandv2.ChaCha8)
	binary.LittleEndian.PutUint64(dst[:8], rng.Uint64())
	obfsSaltRNGPool.Put(rng)
}

func applyXORMask(dst, src []byte, obfsKey string, salt [obfsSaltLen]byte) {
	// Derive 32-byte blocks via SHA-256 CTR with domain separator "kot-udp-v2-obfs".
	// Build the fixed input prefix once onto a stack buffer (0 heap allocations)
	// and use SIMD-accelerated subtle.XORBytes.
	prefixLen := len(domainObfs) + len(obfsKey) + obfsSaltLen
	var stackIn [256]byte
	var in []byte
	if prefixLen+4 <= len(stackIn) {
		in = stackIn[:prefixLen+4]
	} else {
		in = make([]byte, prefixLen+4)
	}
	n := copy(in, domainObfs)
	n += copy(in[n:], obfsKey)
	n += copy(in[n:], salt[:])
	for off := 0; off < len(src); off += 32 {
		binary.BigEndian.PutUint32(in[n:n+4], uint32(off/32))
		block := sha256.Sum256(in)
		end := off + 32
		if end > len(src) {
			end = len(src)
		}
		subtle.XORBytes(dst[off:end], src[off:end], block[:end-off])
	}
}

func obfsWrap(pkt []byte, obfsKey string) []byte {
	return obfsWrapInto(nil, pkt, obfsKey)
}

func obfsWrapInto(dst, pkt []byte, obfsKey string) []byte {
	if obfsKey == "" {
		return pkt
	}
	need := obfsSaltLen + len(pkt)
	var out []byte
	if cap(dst) >= need {
		out = dst[:need]
	} else {
		out = make([]byte, need)
	}
	fillObfsSalt(out[:obfsSaltLen])
	var salt [obfsSaltLen]byte
	copy(salt[:], out[:obfsSaltLen])
	applyXORMask(out[obfsSaltLen:], pkt, obfsKey, salt)
	return out
}

func obfsUnwrap(dst, pkt []byte, obfsKey string) ([]byte, bool) {
	if obfsKey == "" {
		return pkt, true
	}
	if len(pkt) <= obfsSaltLen {
		return nil, false
	}
	var salt [obfsSaltLen]byte
	copy(salt[:], pkt[:obfsSaltLen])
	n := len(pkt) - obfsSaltLen
	if cap(dst) < n {
		dst = make([]byte, n)
	} else {
		dst = dst[:n]
	}
	applyXORMask(dst, pkt[obfsSaltLen:], obfsKey, salt)
	return dst, true
}

func hdrMaskBytes(maskKey [32]byte, epoch byte, dcid [dcidLen]byte) [8]byte {
	h := sha256.New()
	h.Write(maskKey[:])
	h.Write([]byte{epoch})
	h.Write(dcid[:])
	var sum [32]byte
	h.Sum(sum[:0])
	var out [8]byte
	copy(out[:], sum[:8])
	return out
}

func computeCInitMAC(psk []byte, dcid [dcidLen]byte, scid [scidLen]byte, bodyNoMAC []byte) [32]byte {
	m := hmac.New(sha256.New, psk)
	m.Write([]byte(domainCInit))
	m.Write(dcid[:])
	m.Write(scid[:])
	m.Write(bodyNoMAC)
	var out [32]byte
	m.Sum(out[:0])
	return out
}

func computeSInitMAC(psk []byte, dcid [dcidLen]byte, scid [scidLen]byte, cliNonce [16]byte, bodyNoMAC []byte) [32]byte {
	m := hmac.New(sha256.New, psk)
	m.Write([]byte(domainSInit))
	m.Write(dcid[:])
	m.Write(scid[:])
	m.Write(cliNonce[:])
	m.Write(bodyNoMAC)
	var out [32]byte
	m.Sum(out[:0])
	return out
}

type epochKeys struct {
	txKey      [32]byte
	txIV       [12]byte
	rxKey      [32]byte
	rxIV       [12]byte
	txHPKey    [16]byte
	rxHPKey    [16]byte
	baseSecret [32]byte
}

func deriveSessionKeys(domain string, ikm, salt []byte, isClient bool) (epochKeys, error) {
	r := hkdf.New(sha256.New, ikm, salt, []byte(domain))
	var raw [32 + 12 + 32 + 12 + 16 + 16 + 32]byte // 152
	if _, err := io.ReadFull(r, raw[:]); err != nil {
		return epochKeys{}, err
	}
	var ek epochKeys
	if isClient {
		copy(ek.txKey[:], raw[0:32])
		copy(ek.txIV[:], raw[32:44])
		copy(ek.rxKey[:], raw[44:76])
		copy(ek.rxIV[:], raw[76:88])
		copy(ek.txHPKey[:], raw[88:104])
		copy(ek.rxHPKey[:], raw[104:120])
	} else {
		copy(ek.rxKey[:], raw[0:32])
		copy(ek.rxIV[:], raw[32:44])
		copy(ek.txKey[:], raw[44:76])
		copy(ek.txIV[:], raw[76:88])
		copy(ek.rxHPKey[:], raw[88:104])
		copy(ek.txHPKey[:], raw[104:120])
	}
	copy(ek.baseSecret[:], raw[120:152])
	return ek, nil
}

// replayWin is a 4096-packet O(1) ring-buffer anti-replay window (RFC 6479 / WireGuard)
// guarded by the epoch RX mutex. Handles ~140ms of packet reordering at 300 Mbps.
type replayWin struct {
	init   bool
	maxSeq uint64
	bits   [replayWinWords]uint64
}

func (w *replayWin) isTooOldOrDup(seq uint64) bool {
	if !w.init || seq > w.maxSeq {
		return false
	}
	if w.maxSeq-seq >= maxReplayWin {
		return true
	}
	return (w.bits[(seq>>6)&replayWinMask] & (uint64(1) << (seq & 63))) != 0
}

func (w *replayWin) checkAndAccept(seq uint64) bool {
	if !w.init {
		w.init = true
		w.maxSeq = seq
		w.bits[(seq>>6)&replayWinMask] = uint64(1) << (seq & 63)
		return true
	}
	if seq > w.maxSeq {
		oldWord := w.maxSeq >> 6
		newWord := seq >> 6
		diffWords := newWord - oldWord
		if diffWords >= replayWinWords {
			clear(w.bits[:])
		} else {
			for i := uint64(1); i <= diffWords; i++ {
				w.bits[(oldWord+i)&replayWinMask] = 0
			}
		}
		w.bits[newWord&replayWinMask] |= uint64(1) << (seq & 63)
		w.maxSeq = seq
		return true
	}
	if w.maxSeq-seq >= maxReplayWin {
		return false
	}
	idx := (seq >> 6) & replayWinMask
	mask := uint64(1) << (seq & 63)
	if w.bits[idx]&mask != 0 {
		return false
	}
	w.bits[idx] |= mask
	return true
}

type epochState struct {
	epoch      byte
	dcid       [dcidLen]byte
	cipherID   byte
	cipherName string
	txAEAD     cipher.AEAD
	txIV       [12]byte
	txHP       cipher.Block
	rxAEAD     cipher.AEAD
	rxIV       [12]byte
	rxHP       cipher.Block
	baseSecret [32]byte

	txCounter atomic.Uint64

	rxMu     sync.Mutex
	rxReplay replayWin
}

func newEpochState(epoch byte, dcid [dcidLen]byte, cipherID byte, ek epochKeys) (*epochState, error) {
	name, err := cipherNameFromID(cipherID)
	if err != nil {
		return nil, err
	}
	txAEAD, err := newAEADByID(cipherID, ek.txKey)
	if err != nil {
		return nil, err
	}
	rxAEAD, err := newAEADByID(cipherID, ek.rxKey)
	if err != nil {
		return nil, err
	}
	txHP, err := aes.NewCipher(ek.txHPKey[:])
	if err != nil {
		return nil, err
	}
	rxHP, err := aes.NewCipher(ek.rxHPKey[:])
	if err != nil {
		return nil, err
	}
	return &epochState{
		epoch:      epoch,
		dcid:       dcid,
		cipherID:   cipherID,
		cipherName: name,
		txAEAD:     txAEAD,
		txIV:       ek.txIV,
		txHP:       txHP,
		rxAEAD:     rxAEAD,
		rxIV:       ek.rxIV,
		rxHP:       rxHP,
		baseSecret: ek.baseSecret,
	}, nil
}

func makeNonce(iv [12]byte, seq uint64) [12]byte {
	var n [12]byte
	copy(n[:], iv[:])
	var sb [8]byte
	binary.BigEndian.PutUint64(sb[:], seq)
	for i := 0; i < 8; i++ {
		n[4+i] ^= sb[i]
	}
	return n
}

func (e *epochState) seal(dst []byte, frameKind byte, payload []byte) ([]byte, error) {
	next := e.txCounter.Add(1)
	if next == 0 {
		return nil, errCounterLimit
	}
	seq := next - 1

	// Add subtle length jitter on small frames (0..24B) while keeping bulk frames exact.
	padLen := 0
	if len(payload) < 256 {
		padLen = int((seq * 1315423911 >> 16) % 25)
	}
	ptLen := 2 + len(payload) + padLen
	total := shortHdrLen + ptLen + aeadTagLen
	if cap(dst) < total {
		dst = make([]byte, total)
	} else {
		dst = dst[:total]
	}
	// RFC 9000/9001 Short Header: 0x40 fixed bit | spin bit (0x20) | key phase (0x04) | 4B PN (0x03).
	flags := shortHdrBase | 0x03
	if ((seq >> 6) & 1) != 0 {
		flags |= 0x20 // QUIC latency spin bit
	}
	if (e.epoch & 1) != 0 {
		flags |= shortHdrEpochBit
	}
	dst[0] = flags
	copy(dst[1:1+dcidLen], e.dcid[:])
	binary.BigEndian.PutUint32(dst[9:13], uint32(seq))
	dst[shortHdrLen] = frameKind
	dst[shortHdrLen+1] = byte(padLen)
	copy(dst[shortHdrLen+2:shortHdrLen+2+len(payload)], payload)
	if padLen > 0 {
		clear(dst[shortHdrLen+2+len(payload) : shortHdrLen+ptLen])
	}
	nonce := makeNonce(e.txIV, seq)
	e.txAEAD.Seal(dst[shortHdrLen:shortHdrLen], nonce[:], dst[shortHdrLen:shortHdrLen+ptLen], dst[:shortHdrLen])

	// RFC 9001 §5.4.3 AES-128-ECB Header Protection (sample starts at pnOffset+4 == shortHdrLen).
	var mask [16]byte
	e.txHP.Encrypt(mask[:], dst[shortHdrLen:shortHdrLen+16])
	dst[0] ^= mask[0] & 0x1F
	for i := 0; i < shortHdrPNLen; i++ {
		dst[9+i] ^= mask[1+i]
	}
	return dst[:total], nil
}

func (e *epochState) open(dst, pkt []byte) (frameKind byte, payload []byte, err error) {
	if len(pkt) < shortHdrLen+2+aeadTagLen {
		return 0, nil, errShortPacket
	}
	var mask [16]byte
	e.rxHP.Encrypt(mask[:], pkt[shortHdrLen:shortHdrLen+16])
	first := pkt[0] ^ (mask[0] & 0x1F)
	if (first & 0xC0) != 0x40 {
		return 0, nil, errAuthFailed
	}
	var hdr [shortHdrLen]byte
	hdr[0] = first
	copy(hdr[1:1+dcidLen], pkt[1:1+dcidLen])
	for i := 0; i < shortHdrPNLen; i++ {
		hdr[9+i] = pkt[9+i] ^ mask[1+i]
	}
	pnTrunc := uint64(binary.BigEndian.Uint32(hdr[9:13]))

	ptLen := len(pkt) - shortHdrLen - aeadTagLen
	if cap(dst) < ptLen {
		dst = make([]byte, ptLen)
	} else {
		dst = dst[:ptLen]
	}
	e.rxMu.Lock()
	// Reconstruct full 64-bit packet number around largest received (supports 32-bit wrap).
	var seq uint64
	if !e.rxReplay.init {
		seq = pnTrunc
	} else {
		hi := e.rxReplay.maxSeq & ^uint64(0xFFFFFFFF)
		seq = hi | pnTrunc
		if seq+0x80000000 < e.rxReplay.maxSeq {
			seq += 0x100000000
		} else if e.rxReplay.maxSeq+0x80000000 < seq && hi >= 0x100000000 {
			seq -= 0x100000000
		}
	}
	// Fast pre-decrypt reject for stale/duplicate packets (RFC 6479).
	if e.rxReplay.isTooOldOrDup(seq) {
		e.rxMu.Unlock()
		return 0, nil, errReplay
	}
	e.rxMu.Unlock()

	nonce := makeNonce(e.rxIV, seq)
	plain, err := e.rxAEAD.Open(dst[:0], nonce[:], pkt[shortHdrLen:], hdr[:])
	if err != nil {
		return 0, nil, errAuthFailed
	}

	e.rxMu.Lock()
	accepted := e.rxReplay.checkAndAccept(seq)
	e.rxMu.Unlock()
	if !accepted {
		return 0, nil, errReplay
	}
	if len(plain) < 2 {
		return 0, nil, errShortPacket
	}
	padLen := int(plain[1])
	if 2+padLen > len(plain) {
		return 0, nil, errShortPacket
	}
	return plain[0], plain[2 : len(plain)-padLen], nil
}

// dualEpochCipher allows seamless zero-drop rotation from epoch 0 to epoch 1 (ML-KEM-768 PQ).
type dualEpochCipher struct {
	txEpoch   atomic.Pointer[epochState]
	curRX     atomic.Pointer[epochState]
	prevRX    atomic.Pointer[epochState]
	prevUntil atomic.Int64
}

func newDualEpochCipher(initial *epochState) *dualEpochCipher {
	d := &dualEpochCipher{}
	d.txEpoch.Store(initial)
	d.curRX.Store(initial)
	return d
}

func (d *dualEpochCipher) installRXNext(next *epochState, now time.Time) {
	old := d.curRX.Load()
	if old != nil && old.epoch != next.epoch {
		d.prevRX.Store(old)
		d.prevUntil.Store(now.Add(prevEpochGrace).UnixNano())
	}
	d.curRX.Store(next)
}

func (d *dualEpochCipher) activateTX(next *epochState) {
	d.txEpoch.Store(next)
}

func (d *dualEpochCipher) seal(dst []byte, frameKind byte, payload []byte) ([]byte, error) {
	return d.txEpoch.Load().seal(dst, frameKind, payload)
}

func (d *dualEpochCipher) open(dst, pkt []byte, nowNs int64) (frameKind byte, payload []byte, usedEpoch byte, err error) {
	if len(pkt) < shortHdrLen+2+aeadTagLen {
		return 0, nil, 0, errShortPacket
	}
	cur := d.curRX.Load()
	if cur != nil {
		fk, pl, e := cur.open(dst, pkt)
		if e == nil || e == errReplay {
			return fk, pl, cur.epoch, e
		}
	}
	prev := d.prevRX.Load()
	if prev != nil && nowNs <= d.prevUntil.Load() {
		fk, pl, e := prev.open(dst, pkt)
		if e == nil || e == errReplay {
			return fk, pl, prev.epoch, e
		}
	}
	return 0, nil, 0, errAuthFailed
}

// isLongHeader checks QUIC v1 Long Header bit pattern.
func isLongHeader(pkt []byte) bool {
	return len(pkt) >= 7 && (pkt[0]&0xC0) == 0xC0
}

// parseShortDCID checks QUIC v1 Short Header bit pattern and extracts DCID.
func parseShortDCID(pkt []byte) ([dcidLen]byte, bool) {
	var dcid [dcidLen]byte
	if len(pkt) < shortHdrLen+2+aeadTagLen {
		return dcid, false
	}
	if (pkt[0] & 0xC0) != 0x40 {
		return dcid, false
	}
	copy(dcid[:], pkt[1:1+dcidLen])
	return dcid, true
}

func buildClientInitialPacket(psk []byte, cipherPref byte, dcid [dcidLen]byte, scid [scidLen]byte, now time.Time) (wire []byte, priv *ecdh.PrivateKey, cliNonce [16]byte, err error) {
	priv, err = ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, cliNonce, err
	}
	if _, err = io.ReadFull(rand.Reader, cliNonce[:]); err != nil {
		return nil, nil, cliNonce, err
	}
	wireLen := minClientInitialWire + int(cliNonce[0]%120)
	wire = make([]byte, wireLen)
	wire[0] = longHdrFlags
	binary.BigEndian.PutUint32(wire[1:5], quicV1Version)
	wire[5] = dcidLen
	copy(wire[6:6+dcidLen], dcid[:])
	wire[6+dcidLen] = scidLen
	copy(wire[7+dcidLen:7+dcidLen+scidLen], scid[:])
	wire[longHdrPrefixLen-1] = 0 // token len = 0

	body := wire[longHdrPrefixLen : longHdrPrefixLen+cinitBodyLen]
	body[0] = protoVer
	body[1] = 0
	body[2] = cipherPref
	padLen := wireLen - longHdrPrefixLen - cinitBodyLen
	body[3] = byte(min(padLen, 255))
	copy(body[4:36], priv.PublicKey().Bytes())
	copy(body[36:52], cliNonce[:])
	binary.BigEndian.PutUint64(body[52:60], uint64(now.Unix()))
	mac := computeCInitMAC(psk, dcid, scid, body[:60])
	copy(body[60:92], mac[:])
	_, _ = rand.Read(wire[longHdrPrefixLen+cinitBodyLen:])
	return wire, priv, cliNonce, nil
}

type parsedClientInitial struct {
	dcid       [dcidLen]byte
	scid       [scidLen]byte
	cipherPref byte
	cliPub     [32]byte
	cliNonce   [16]byte
	tsUnix     int64
}

func parseAndVerifyClientInitial(pkt, psk []byte, now time.Time) (parsedClientInitial, error) {
	var out parsedClientInitial
	if len(pkt) < longHdrPrefixLen+cinitBodyLen || !isLongHeader(pkt) {
		return out, errShortPacket
	}
	if binary.BigEndian.Uint32(pkt[1:5]) != quicV1Version {
		return out, errBadHeader
	}
	if pkt[5] != dcidLen || pkt[6+dcidLen] != scidLen || pkt[longHdrPrefixLen-1] != 0 {
		return out, errBadHeader
	}
	copy(out.dcid[:], pkt[6:6+dcidLen])
	copy(out.scid[:], pkt[7+dcidLen:7+dcidLen+scidLen])
	body := pkt[longHdrPrefixLen : longHdrPrefixLen+cinitBodyLen]
	if body[0] != protoVer {
		return out, errBadHeader
	}
	expect := computeCInitMAC(psk, out.dcid, out.scid, body[:60])
	if !hmac.Equal(expect[:], body[60:92]) {
		return out, errAuthFailed
	}
	out.cipherPref = body[2]
	copy(out.cliPub[:], body[4:36])
	copy(out.cliNonce[:], body[36:52])
	out.tsUnix = int64(binary.BigEndian.Uint64(body[52:60]))
	diff := now.Sub(time.Unix(out.tsUnix, 0))
	if diff < 0 {
		diff = -diff
	}
	if diff > handshakeMaxSkew {
		return out, errClockSkew
	}
	return out, nil
}

func buildServerInitialPacket(psk []byte, req parsedClientInitial, srvCipherPref byte) (wire []byte, es *epochState, err error) {
	cliPub, err := ecdh.X25519().NewPublicKey(req.cliPub[:])
	if err != nil {
		return nil, nil, err
	}
	srvPriv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	shared, err := srvPriv.ECDH(cliPub)
	if err != nil {
		return nil, nil, err
	}
	var srvNonce [16]byte
	if _, err = io.ReadFull(rand.Reader, srvNonce[:]); err != nil {
		return nil, nil, err
	}
	negCipher := negotiateCipherID(req.cipherPref, srvCipherPref)
	var padB [1]byte
	_, _ = rand.Read(padB[:])
	padLen := 64 + int(padB[0]%193) // 64..256B

	wire = make([]byte, longHdrPrefixLen+sinitBodyLen+padLen)
	wire[0] = longHdrFlags
	binary.BigEndian.PutUint32(wire[1:5], quicV1Version)
	wire[5] = scidLen
	copy(wire[6:6+scidLen], req.scid[:]) // echo client SCID as DCID
	wire[6+scidLen] = dcidLen
	copy(wire[7+scidLen:7+scidLen+dcidLen], req.dcid[:]) // server DCID for subsequent short headers
	wire[longHdrPrefixLen-1] = 0

	body := wire[longHdrPrefixLen : longHdrPrefixLen+sinitBodyLen]
	body[0] = protoVer
	body[1] = 0
	body[2] = negCipher
	body[3] = 0
	copy(body[4:36], srvPriv.PublicKey().Bytes())
	copy(body[36:52], srvNonce[:])
	mac := computeSInitMAC(psk, req.dcid, req.scid, req.cliNonce, body[:52])
	copy(body[52:84], mac[:])
	_, _ = rand.Read(wire[longHdrPrefixLen+sinitBodyLen:])

	ikm := make([]byte, 0, len(shared)+len(psk))
	ikm = append(ikm, shared...)
	ikm = append(ikm, psk...)
	salt := make([]byte, 0, 32)
	salt = append(salt, req.cliNonce[:]...)
	salt = append(salt, srvNonce[:]...)
	ek, err := deriveSessionKeys(domainKeys, ikm, salt, false)
	if err != nil {
		return nil, nil, err
	}
	es, err = newEpochState(0, req.dcid, negCipher, ek)
	if err != nil {
		return nil, nil, err
	}
	return wire, es, nil
}

func parseAndFinishClientHandshake(pkt, psk []byte, dcid [dcidLen]byte, scid [scidLen]byte, cliPriv *ecdh.PrivateKey, cliNonce [16]byte) (*epochState, error) {
	if len(pkt) < longHdrPrefixLen+sinitBodyLen || !isLongHeader(pkt) {
		return nil, errShortPacket
	}
	if binary.BigEndian.Uint32(pkt[1:5]) != quicV1Version {
		return nil, errBadHeader
	}
	if pkt[5] != scidLen || pkt[6+scidLen] != dcidLen {
		return nil, errBadHeader
	}
	var gotDCID [dcidLen]byte
	var gotSCID [scidLen]byte
	copy(gotSCID[:], pkt[6:6+scidLen])
	copy(gotDCID[:], pkt[7+scidLen:7+scidLen+dcidLen])
	if gotSCID != scid {
		return nil, errBadHeader
	}
	body := pkt[longHdrPrefixLen : longHdrPrefixLen+sinitBodyLen]
	if body[0] != protoVer {
		return nil, errBadHeader
	}
	expect := computeSInitMAC(psk, gotDCID, scid, cliNonce, body[:52])
	if !hmac.Equal(expect[:], body[52:84]) {
		return nil, errAuthFailed
	}
	negCipher := body[2]
	srvPub, err := ecdh.X25519().NewPublicKey(body[4:36])
	if err != nil {
		return nil, err
	}
	shared, err := cliPriv.ECDH(srvPub)
	if err != nil {
		return nil, err
	}
	ikm := make([]byte, 0, len(shared)+len(psk))
	ikm = append(ikm, shared...)
	ikm = append(ikm, psk...)
	salt := make([]byte, 0, 32)
	salt = append(salt, cliNonce[:]...)
	salt = append(salt, body[36:52]...)
	ek, err := deriveSessionKeys(domainKeys, ikm, salt, true)
	if err != nil {
		return nil, err
	}
	return newEpochState(0, gotDCID, negCipher, ek)
}

func derivePQEpochState(base *epochState, mlkemShared []byte, nextEpoch byte, isClient bool) (*epochState, error) {
	ikm := make([]byte, 0, len(base.baseSecret)+len(mlkemShared))
	ikm = append(ikm, base.baseSecret[:]...)
	ikm = append(ikm, mlkemShared...)
	salt := make([]byte, dcidLen+1)
	copy(salt[:dcidLen], base.dcid[:])
	salt[dcidLen] = nextEpoch
	ek, err := deriveSessionKeys(domainPQRekey, ikm, salt, isClient)
	if err != nil {
		return nil, err
	}
	return newEpochState(nextEpoch, base.dcid, base.cipherID, ek)
}

func fragmentPQPayload(op, epoch byte, data []byte) [][]byte {
	var out [][]byte
	for off := 0; off < len(data); off += pqChunkMaxLen {
		end := off + pqChunkMaxLen
		if end > len(data) {
			end = len(data)
		}
		chunk := make([]byte, pqHdrLen+(end-off))
		chunk[0] = op
		chunk[1] = epoch
		binary.BigEndian.PutUint16(chunk[2:4], uint16(len(data)))
		binary.BigEndian.PutUint16(chunk[4:6], uint16(off))
		copy(chunk[pqHdrLen:], data[off:end])
		out = append(out, chunk)
	}
	return out
}

type pqReassembler struct {
	mu       sync.Mutex
	total    int
	buf      []byte
	received []bool
	gotBytes int
	complete bool
}

func (r *pqReassembler) add(totalLen, offset int, frag []byte) ([]byte, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.complete {
		return r.buf, true
	}
	if totalLen <= 0 || totalLen > 2048 || offset < 0 || offset+len(frag) > totalLen {
		return nil, false
	}
	if r.total != totalLen {
		r.total = totalLen
		r.buf = make([]byte, totalLen)
		r.received = make([]bool, totalLen)
		r.gotBytes = 0
	}
	for i := 0; i < len(frag); i++ {
		if !r.received[offset+i] {
			r.received[offset+i] = true
			r.buf[offset+i] = frag[i]
			r.gotBytes++
		}
	}
	if r.gotBytes == r.total {
		r.complete = true
		return r.buf, true
	}
	return nil, false
}

// nonceReplayCache bounds server Initial replay memory with TTL eviction.
type nonceReplayCache struct {
	mu      sync.Mutex
	entries map[[16]byte]time.Time
}

func newNonceReplayCache() *nonceReplayCache {
	return &nonceReplayCache{entries: make(map[[16]byte]time.Time, 128)}
}

func (c *nonceReplayCache) seenOrAdd(nonce [16]byte, now time.Time) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	if exp, ok := c.entries[nonce]; ok && now.Before(exp) {
		return true
	}
	if len(c.entries) >= nonceCacheMax {
		for k, exp := range c.entries {
			if !now.Before(exp) {
				delete(c.entries, k)
			}
		}
		if len(c.entries) >= nonceCacheMax {
			for k := range c.entries {
				delete(c.entries, k)
				if len(c.entries) < nonceCacheMax/2 {
					break
				}
			}
		}
	}
	c.entries[nonce] = now.Add(nonceCacheTTL)
	return false
}

// Ensure canonical frame kind values stay aligned with pkg/transport.
var _ = []byte{
	transport.FrameKindStream,
	transport.FrameKindKeepalive,
	transport.FrameKindCloseNotify,
	transport.FrameKindDatagram,
	transport.FrameKindDatagramFEC,
}

func formatCipherName(id byte) string {
	n, err := cipherNameFromID(id)
	if err != nil {
		return fmt.Sprintf("unknown-%d", id)
	}
	return n
}
