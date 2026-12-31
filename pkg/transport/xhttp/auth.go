// Package xhttp implements a zero-privilege Tier-3 split-stream transport over
// HTTP/2/TLS or plain HTTP (GET downlink + POST streaming uplink) with time-windowed
// request authentication, inner X25519+PSK AEAD stream framing, and reverse-proxy fallback.
package xhttp

import (
	"bufio"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/crypto/chacha20poly1305"
	"golang.org/x/crypto/hkdf"
)

const (
	authHeaderName       = "X-Request-Token"
	legacyAuthHeaderName = "X-Kot-Auth"
	defaultCFAuthHeader  = "X-Client-Signature"
	authBucketSec        = 30

	domainReqAuth = "kot-xhttp-v1-req"
	domainCFAuth  = "edge-gw-v1"
	domainCFMask  = "hm-v1"
	domainHSC     = "kot-xhttp-v1-hs-c"
	domainHSS     = "kot-xhttp-v1-hs-s"
	domainStream  = "kot-xhttp-v1-stream"

	cfAuthRawLen = 4 + 12 + 32 // 4B bucket BE + 12B nonce + 32B HMAC-SHA256 -> 64 base64url chars

	// Client HS frame: [1B ver=1][1B cipherPref][32B cliPub][16B cliNonce][32B HMAC]
	hsClientLen = 1 + 1 + 32 + 16 + 32 // 82
	// Server HS frame: [1B ver=1][1B negCipher][32B srvPub][16B srvNonce][32B HMAC]
	hsServerLen = 1 + 1 + 32 + 16 + 32 // 82

	maxRecordPayload    = 16384
	maxRecordWriteBatch = 4 * maxRecordPayload // coalesce up to 64 KiB per underlying Flush/Write
	recordTagLen        = 16

	cipherIDAuto      byte = 0
	cipherIDAES128GCM byte = 1
	cipherIDAES256GCM byte = 2
	cipherIDChaCha20  byte = 3

	reqReplayTTL = 90 * time.Second
	reqReplayMax = 8192
)

var (
	errAuthFailed = errors.New("xhttp: authentication failed")
	errBadFrame   = errors.New("xhttp: malformed stream frame")
)

func cipherIDFromName(name string) byte {
	switch strings.ToLower(strings.TrimSpace(name)) {
	case "aes-128-gcm":
		return cipherIDAES128GCM
	case "aes-256-gcm":
		return cipherIDAES256GCM
	case "chacha20-poly1305":
		return cipherIDChaCha20
	default:
		return cipherIDAuto
	}
}

func cipherNameFromID(id byte) (string, error) {
	switch id {
	case cipherIDAES128GCM:
		return "aes-128-gcm", nil
	case cipherIDAES256GCM:
		return "aes-256-gcm", nil
	case cipherIDChaCha20:
		return "chacha20-poly1305", nil
	default:
		return "", errors.New("xhttp: unsupported cipher")
	}
}

func newAEAD(id byte, key [32]byte) (cipher.AEAD, error) {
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
		return nil, errors.New("xhttp: unsupported cipher")
	}
}

func reqTokenMAC(psk []byte, method, streamID, nonceHex string, bucket int64) []byte {
	m := hmac.New(sha256.New, psk)
	m.Write([]byte(domainReqAuth))
	m.Write([]byte{0})
	m.Write([]byte(method))
	m.Write([]byte{0})
	m.Write([]byte(streamID))
	m.Write([]byte{0})
	m.Write([]byte(nonceHex))
	m.Write([]byte{0})
	var b [8]byte
	binary.BigEndian.PutUint64(b[:], uint64(bucket))
	m.Write(b[:])
	return m.Sum(nil)
}

func makeReqAuthHeader(psk []byte, method, streamID string, now time.Time) string {
	var nonce [12]byte
	_, _ = rand.Read(nonce[:])
	nonceHex := hex.EncodeToString(nonce[:])
	bucket := now.Unix() / authBucketSec
	mac := reqTokenMAC(psk, method, streamID, nonceHex, bucket)
	return fmt.Sprintf("%d.%s.%s", bucket, nonceHex, hex.EncodeToString(mac))
}

func verifyReqAuthHeader(psk []byte, method, streamID, header string, now time.Time, cache *reqNonceCache) bool {
	if len(psk) == 0 || streamID == "" || header == "" {
		return false
	}
	parts := strings.Split(header, ".")
	if len(parts) != 3 {
		return false
	}
	bucket, err := strconv.ParseInt(parts[0], 10, 64)
	if err != nil {
		return false
	}
	curBucket := now.Unix() / authBucketSec
	if bucket < curBucket-1 || bucket > curBucket+1 {
		return false
	}
	nonceHex := parts[1]
	if len(nonceHex) != 24 {
		return false
	}
	gotMAC, err := hex.DecodeString(parts[2])
	if err != nil || len(gotMAC) != 32 {
		return false
	}
	wantMAC := reqTokenMAC(psk, method, streamID, nonceHex, bucket)
	if !hmac.Equal(gotMAC, wantMAC) {
		return false
	}
	if cache != nil && cache.seenOrAdd(method+":"+streamID+":"+nonceHex, now) {
		return false
	}
	return true
}

func cfHostMask(token string) [6]byte {
	h := sha256.New()
	h.Write([]byte(domainCFMask))
	h.Write([]byte{0})
	h.Write([]byte(token))
	var sum [32]byte
	h.Sum(sum[:0])
	var mask [6]byte
	copy(mask[:], sum[:6])
	return mask
}

func maskCFIPv4Hex(octets [4]byte, token string) string {
	mask := cfHostMask(token)
	var out [4]byte
	for i := 0; i < 4; i++ {
		out[i] = octets[i] ^ mask[i]
	}
	return hex.EncodeToString(out[:])
}

func maskCFIPv4PortHex(octets [4]byte, port uint16, token string) string {
	mask := cfHostMask(token)
	var out [6]byte
	for i := 0; i < 4; i++ {
		out[i] = octets[i] ^ mask[i]
	}
	out[4] = byte(port>>8) ^ mask[4]
	out[5] = byte(port) ^ mask[5]
	return hex.EncodeToString(out[:])
}

func cfAuthMAC(token, method, hostname, path string, prefix16 []byte) [32]byte {
	m := hmac.New(sha256.New, []byte(token))
	m.Write([]byte(domainCFAuth))
	m.Write([]byte{0})
	m.Write([]byte(strings.ToUpper(method)))
	m.Write([]byte{0})
	m.Write([]byte(strings.ToLower(hostname)))
	m.Write([]byte{0})
	m.Write([]byte(path))
	m.Write([]byte{0})
	m.Write(prefix16)
	var sum [32]byte
	m.Sum(sum[:0])
	return sum
}

func makeCFAuthHeader(token, method, hostname, path string, now time.Time) string {
	var raw [cfAuthRawLen]byte
	bucket := uint32(now.Unix() / authBucketSec)
	binary.BigEndian.PutUint32(raw[0:4], bucket)
	_, _ = rand.Read(raw[4:16])
	mac := cfAuthMAC(token, method, hostname, path, raw[0:16])
	copy(raw[16:48], mac[:])
	return base64.RawURLEncoding.EncodeToString(raw[:])
}

func verifyCFAuthHeader(token, method, hostname, path, header string, now time.Time) bool {
	if token == "" || hostname == "" || header == "" {
		return false
	}
	raw, err := base64.RawURLEncoding.DecodeString(header)
	if err != nil || len(raw) != cfAuthRawLen {
		return false
	}
	bucket := int64(binary.BigEndian.Uint32(raw[0:4]))
	curBucket := now.Unix() / authBucketSec
	if bucket < curBucket-1 || bucket > curBucket+1 {
		return false
	}
	wantMAC := cfAuthMAC(token, method, hostname, path, raw[0:16])
	return hmac.Equal(raw[16:48], wantMAC[:])
}

type reqNonceCache struct {
	mu      sync.Mutex
	entries map[string]time.Time
}

func newReqNonceCache() *reqNonceCache {
	return &reqNonceCache{entries: make(map[string]time.Time, 128)}
}

func (c *reqNonceCache) seenOrAdd(key string, now time.Time) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	if exp, ok := c.entries[key]; ok && now.Before(exp) {
		return true
	}
	if len(c.entries) >= reqReplayMax {
		for k, exp := range c.entries {
			if !now.Before(exp) {
				delete(c.entries, k)
			}
		}
		if len(c.entries) >= reqReplayMax {
			for k := range c.entries {
				delete(c.entries, k)
				if len(c.entries) < reqReplayMax/2 {
					break
				}
			}
		}
	}
	c.entries[key] = now.Add(reqReplayTTL)
	return false
}

func streamHSMAC(psk []byte, domain, streamID string, body []byte, extra []byte) [32]byte {
	m := hmac.New(sha256.New, psk)
	m.Write([]byte(domain))
	m.Write([]byte{0})
	m.Write([]byte(streamID))
	m.Write([]byte{0})
	if len(extra) > 0 {
		m.Write(extra)
	}
	m.Write(body)
	var out [32]byte
	m.Sum(out[:0])
	return out
}

func deriveStreamAEAD(shared, psk, cliNonce, srvNonce []byte, cipherID byte, isClient bool) (txAEAD cipher.AEAD, txIV [12]byte, rxAEAD cipher.AEAD, rxIV [12]byte, name string, err error) {
	name, err = cipherNameFromID(cipherID)
	if err != nil {
		return
	}
	ikm := make([]byte, 0, len(shared)+len(psk))
	ikm = append(ikm, shared...)
	ikm = append(ikm, psk...)
	salt := make([]byte, 0, len(cliNonce)+len(srvNonce))
	salt = append(salt, cliNonce...)
	salt = append(salt, srvNonce...)
	r := hkdf.New(sha256.New, ikm, salt, []byte(domainStream))
	var raw [88]byte
	if _, err = io.ReadFull(r, raw[:]); err != nil {
		return
	}
	var txKey, rxKey [32]byte
	if isClient {
		copy(txKey[:], raw[0:32])
		copy(txIV[:], raw[32:44])
		copy(rxKey[:], raw[44:76])
		copy(rxIV[:], raw[76:88])
	} else {
		copy(rxKey[:], raw[0:32])
		copy(rxIV[:], raw[32:44])
		copy(txKey[:], raw[44:76])
		copy(txIV[:], raw[76:88])
	}
	txAEAD, err = newAEAD(cipherID, txKey)
	if err != nil {
		return
	}
	rxAEAD, err = newAEAD(cipherID, rxKey)
	return
}

func prepareClientHandshake(psk []byte, streamID, cipherPrefName string) (*ecdh.PrivateKey, [16]byte, [hsClientLen]byte, error) {
	var cliNonce [16]byte
	var cFrame [hsClientLen]byte
	priv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, cliNonce, cFrame, err
	}
	if _, err := io.ReadFull(rand.Reader, cliNonce[:]); err != nil {
		return nil, cliNonce, cFrame, err
	}
	cFrame[0] = 0x01
	cFrame[1] = cipherIDFromName(cipherPrefName)
	copy(cFrame[2:34], priv.PublicKey().Bytes())
	copy(cFrame[34:50], cliNonce[:])
	mac := streamHSMAC(psk, domainHSC, streamID, cFrame[:50], nil)
	copy(cFrame[50:82], mac[:])
	return priv, cliNonce, cFrame, nil
}

func finishClientHandshake(r io.Reader, w io.Writer, psk []byte, streamID string, priv *ecdh.PrivateKey, cliNonce [16]byte) (*aeadStreamConn, error) {
	var sFrame [hsServerLen]byte
	if _, err := io.ReadFull(r, sFrame[:]); err != nil {
		return nil, err
	}
	if sFrame[0] != 0x01 {
		return nil, errBadFrame
	}
	wantSMAC := streamHSMAC(psk, domainHSS, streamID, sFrame[:50], cliNonce[:])
	if !hmac.Equal(wantSMAC[:], sFrame[50:82]) {
		return nil, errAuthFailed
	}
	srvPub, err := ecdh.X25519().NewPublicKey(sFrame[2:34])
	if err != nil {
		return nil, err
	}
	shared, err := priv.ECDH(srvPub)
	if err != nil {
		return nil, err
	}
	txAEAD, txIV, rxAEAD, rxIV, cname, err := deriveStreamAEAD(shared, psk, cliNonce[:], sFrame[34:50], sFrame[1], true)
	if err != nil {
		return nil, err
	}
	return newAEADStreamConn(r, w, txAEAD, txIV, rxAEAD, rxIV, cname), nil
}

func clientStreamHandshake(r io.Reader, w io.Writer, psk []byte, streamID, cipherPrefName string) (*aeadStreamConn, error) {
	priv, cliNonce, cFrame, err := prepareClientHandshake(psk, streamID, cipherPrefName)
	if err != nil {
		return nil, err
	}
	if _, err := w.Write(cFrame[:]); err != nil {
		return nil, err
	}
	return finishClientHandshake(r, w, psk, streamID, priv, cliNonce)
}

func serverStreamHandshake(r io.Reader, w io.Writer, psk []byte, streamID, srvCipherPref string) (*aeadStreamConn, error) {
	var cFrame [hsClientLen]byte
	if _, err := io.ReadFull(r, cFrame[:]); err != nil {
		return nil, err
	}
	if cFrame[0] != 0x01 {
		return nil, errBadFrame
	}
	wantCMAC := streamHSMAC(psk, domainHSC, streamID, cFrame[:50], nil)
	if !hmac.Equal(wantCMAC[:], cFrame[50:82]) {
		return nil, errAuthFailed
	}
	negCipher := cipherIDFromName(srvCipherPref)
	if negCipher == cipherIDAuto {
		if cFrame[1] != cipherIDAuto {
			negCipher = cFrame[1]
		} else {
			negCipher = cipherIDAES128GCM
		}
	}
	cliPub, err := ecdh.X25519().NewPublicKey(cFrame[2:34])
	if err != nil {
		return nil, err
	}
	srvPriv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	shared, err := srvPriv.ECDH(cliPub)
	if err != nil {
		return nil, err
	}
	var srvNonce [16]byte
	if _, err := io.ReadFull(rand.Reader, srvNonce[:]); err != nil {
		return nil, err
	}
	var sFrame [hsServerLen]byte
	sFrame[0] = 0x01
	sFrame[1] = negCipher
	copy(sFrame[2:34], srvPriv.PublicKey().Bytes())
	copy(sFrame[34:50], srvNonce[:])
	smac := streamHSMAC(psk, domainHSS, streamID, sFrame[:50], cFrame[34:50])
	copy(sFrame[50:82], smac[:])
	if _, err := w.Write(sFrame[:]); err != nil {
		return nil, err
	}
	txAEAD, txIV, rxAEAD, rxIV, cname, err := deriveStreamAEAD(shared, psk, cFrame[34:50], srvNonce[:], negCipher, false)
	if err != nil {
		return nil, err
	}
	return newAEADStreamConn(r, w, txAEAD, txIV, rxAEAD, rxIV, cname), nil
}

func makeRecordNonce(iv [12]byte, seq uint64) [12]byte {
	var n [12]byte
	copy(n[:], iv[:])
	var sb [8]byte
	binary.BigEndian.PutUint64(sb[:], seq)
	for i := 0; i < 8; i++ {
		n[4+i] ^= sb[i]
	}
	return n
}

// aeadStreamConn wraps separate uplink/downlink io streams in an authenticated
// length-prefixed AEAD record layer implementing net.Conn.
type aeadStreamConn struct {
	r          io.Reader
	rawR       io.Reader
	w          io.Writer
	localAddr  net.Addr
	remoteAddr net.Addr
	closeFn    func() error
	txAEAD     cipher.AEAD
	txIV       [12]byte
	rxAEAD     cipher.AEAD
	rxIV       [12]byte
	cipherName string

	txMu  sync.Mutex
	txSeq uint64
	txBuf []byte

	rxMu    sync.Mutex
	rxSeq   uint64
	rxLeft  []byte
	rxBuf   [maxRecordPayload + recordTagLen]byte
	lastRx  atomic.Int64
	doneCh  chan struct{}
	closed  atomic.Bool
	closeMu sync.Mutex
}

func newAEADStreamConn(r io.Reader, w io.Writer, txAEAD cipher.AEAD, txIV [12]byte, rxAEAD cipher.AEAD, rxIV [12]byte, cipherName string) *aeadStreamConn {
	br := bufio.NewReaderSize(r, 64*1024)
	c := &aeadStreamConn{
		r:          br,
		rawR:       r,
		w:          w,
		txAEAD:     txAEAD,
		txIV:       txIV,
		rxAEAD:     rxAEAD,
		rxIV:       rxIV,
		cipherName: cipherName,
		txBuf:      make([]byte, 0, maxRecordWriteBatch+4*(2+recordTagLen)),
		doneCh:     make(chan struct{}),
	}
	c.lastRx.Store(time.Now().UnixNano())
	return c
}

func (c *aeadStreamConn) setAddrs(local, remote net.Addr) {
	c.localAddr = local
	c.remoteAddr = remote
}

func (c *aeadStreamConn) setCloseFn(fn func() error) {
	c.closeFn = fn
}

func (c *aeadStreamConn) Read(p []byte) (int, error) {
	c.rxMu.Lock()
	defer c.rxMu.Unlock()
	if len(c.rxLeft) > 0 {
		n := copy(p, c.rxLeft)
		c.rxLeft = c.rxLeft[n:]
		return n, nil
	}
	var hdr [2]byte
	if _, err := io.ReadFull(c.r, hdr[:]); err != nil {
		return 0, err
	}
	recLen := int(binary.BigEndian.Uint16(hdr[:]))
	if recLen < recordTagLen || recLen > len(c.rxBuf) {
		return 0, errBadFrame
	}
	if _, err := io.ReadFull(c.r, c.rxBuf[:recLen]); err != nil {
		return 0, err
	}
	nonce := makeRecordNonce(c.rxIV, c.rxSeq)
	c.rxSeq++
	plain, err := c.rxAEAD.Open(c.rxBuf[:0], nonce[:], c.rxBuf[:recLen], hdr[:])
	if err != nil {
		return 0, errAuthFailed
	}
	c.lastRx.Store(time.Now().UnixNano())
	n := copy(p, plain)
	if n < len(plain) {
		c.rxLeft = append(c.rxLeft[:0], plain[n:]...)
	}
	return n, nil
}

func (c *aeadStreamConn) Write(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	c.txMu.Lock()
	defer c.txMu.Unlock()
	total := 0
	var hdr [2]byte
	for total < len(p) {
		batchEnd := total + maxRecordWriteBatch
		if batchEnd > len(p) {
			batchEnd = len(p)
		}
		buf := c.txBuf[:0]
		batchPlain := 0
		for total+batchPlain < batchEnd {
			chunk := p[total+batchPlain : batchEnd]
			if len(chunk) > maxRecordPayload {
				chunk = chunk[:maxRecordPayload]
			}
			recLen := len(chunk) + recordTagLen
			binary.BigEndian.PutUint16(hdr[:], uint16(recLen))
			buf = append(buf, hdr[0], hdr[1])
			nonce := makeRecordNonce(c.txIV, c.txSeq)
			c.txSeq++
			buf = c.txAEAD.Seal(buf, nonce[:], chunk, hdr[:])
			batchPlain += len(chunk)
		}
		c.txBuf = buf
		if _, err := c.w.Write(buf); err != nil {
			return total, err
		}
		total += batchPlain
	}
	return total, nil
}

func (c *aeadStreamConn) Close() error {
	c.closeMu.Lock()
	if c.closed.Swap(true) {
		c.closeMu.Unlock()
		return nil
	}
	close(c.doneCh)
	fn := c.closeFn
	c.closeMu.Unlock()
	if fn != nil {
		return fn()
	}
	return nil
}

func (c *aeadStreamConn) LocalAddr() net.Addr {
	if c.localAddr != nil {
		return c.localAddr
	}
	return dummyAddr("xhttp-local")
}
func (c *aeadStreamConn) RemoteAddr() net.Addr {
	if c.remoteAddr != nil {
		return c.remoteAddr
	}
	return dummyAddr("xhttp-remote")
}
func (c *aeadStreamConn) SetDeadline(t time.Time) error {
	e1 := c.SetReadDeadline(t)
	e2 := c.SetWriteDeadline(t)
	if e1 != nil {
		return e1
	}
	return e2
}

func (c *aeadStreamConn) SetReadDeadline(t time.Time) error {
	if d, ok := c.rawR.(interface{ SetReadDeadline(time.Time) error }); ok {
		return d.SetReadDeadline(t)
	}
	return nil
}

func (c *aeadStreamConn) SetWriteDeadline(t time.Time) error {
	if d, ok := c.w.(interface{ SetWriteDeadline(time.Time) error }); ok {
		return d.SetWriteDeadline(t)
	}
	return nil
}
func (c *aeadStreamConn) LastAuthRxUnixNano() int64          { return c.lastRx.Load() }
func (c *aeadStreamConn) NegotiatedCipher() string           { return c.cipherName }
func (c *aeadStreamConn) Done() <-chan struct{}              { return c.doneCh }

type dummyAddr string

func (a dummyAddr) Network() string { return "xhttp" }
func (a dummyAddr) String() string  { return string(a) }
