package netbind

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"strings"
	"sync"
	"time"
)

const (
	// RFC 8305 Happy Eyeballs connection attempt delay (faster than Go's 300ms default
	// so even the very first dial on a blackholed IPv6/IPv4 host recovers quickly).
	defaultHappyEyeballsDelay = 100 * time.Millisecond
	// Fallback delay when the healthy family is tried first and the other family is degraded.
	degradedSecondaryDelay = 500 * time.Millisecond
	// Consecutive cross-family losses (primary failed/stalled while secondary succeeded)
	// required to mark a family degraded.
	familyDegradeThreshold = 2
	// Maximum candidate IPs attempted per address family on a single dial.
	maxAddrsPerFamily = 4
)

var familyCooldownSchedule = [...]time.Duration{
	3 * time.Minute,
	10 * time.Minute,
	30 * time.Minute,
}

type ipFamily uint8

const (
	familyUnknown ipFamily = iota
	familyIPv4
	familyIPv6
)

func (f ipFamily) tcpNetwork() string {
	if f == familyIPv6 {
		return "tcp6"
	}
	return "tcp4"
}

type familyState struct {
	failStreak    int
	cooldownLevel int
	cooldownUntil time.Time
	probing       bool
}

type dualStackHealth struct {
	mu sync.Mutex
	v4 familyState
	v6 familyState
}

var (
	healthByIfaceMu sync.Mutex
	healthByIface   = make(map[string]*dualStackHealth)
)

func getDualStackHealth(ifaceName string) *dualStackHealth {
	key := strings.TrimSpace(ifaceName)
	healthByIfaceMu.Lock()
	defer healthByIfaceMu.Unlock()
	if h, ok := healthByIface[key]; ok {
		return h
	}
	h := &dualStackHealth{}
	healthByIface[key] = h
	return h
}

func (h *dualStackHealth) statePtrLocked(f ipFamily) *familyState {
	if f == familyIPv6 {
		return &h.v6
	}
	return &h.v4
}

// chooseOrder selects which address family to dial first and the stagger delay before
// starting the fallback family. If a family's cooldown has just expired, at most one
// concurrent dial is nominated to probe it so concurrent requests never stampede a dead line.
func (h *dualStackHealth) chooseOrder(defaultFirst ipFamily, now time.Time, baseDelay, degradedDelay time.Duration) (primary, secondary ipFamily, delay time.Duration, probed ipFamily) {
	other := familyIPv4
	if defaultFirst == familyIPv4 {
		other = familyIPv6
	}

	h.mu.Lock()
	defer h.mu.Unlock()

	v4Deg := !h.v4.cooldownUntil.IsZero() && now.Before(h.v4.cooldownUntil)
	v6Deg := !h.v6.cooldownUntil.IsZero() && now.Before(h.v6.cooldownUntil)

	// If both families were somehow marked degraded, clear both so recovery is immediate.
	if v4Deg && v6Deg {
		h.v4.cooldownUntil = time.Time{}
		h.v6.cooldownUntil = time.Time{}
		v4Deg, v6Deg = false, false
	}

	// Check if defaultFirst recently exited cooldown and needs a single guarded probe.
	defSt := h.statePtrLocked(defaultFirst)
	otherSt := h.statePtrLocked(other)
	defExpiredCooldown := !defSt.cooldownUntil.IsZero() && !now.Before(defSt.cooldownUntil)
	if defExpiredCooldown {
		if !defSt.probing {
			defSt.probing = true
			return defaultFirst, other, baseDelay, defaultFirst
		}
		// Another goroutine is already probing defaultFirst; keep using the healthy family.
		return other, defaultFirst, degradedDelay, familyUnknown
	}
	otherExpiredCooldown := !otherSt.cooldownUntil.IsZero() && !now.Before(otherSt.cooldownUntil)
	if otherExpiredCooldown && !otherSt.probing {
		// Healthy defaultFirst is already preferred; just clear stale cooldown metadata on other.
		otherSt.cooldownUntil = time.Time{}
	}

	defDeg := (defaultFirst == familyIPv4 && v4Deg) || (defaultFirst == familyIPv6 && v6Deg)
	if defDeg {
		return other, defaultFirst, degradedDelay, familyUnknown
	}

	otherDeg := (other == familyIPv4 && v4Deg) || (other == familyIPv6 && v6Deg)
	if otherDeg {
		return defaultFirst, other, degradedDelay, familyUnknown
	}

	return defaultFirst, other, baseDelay, familyUnknown
}

// recordWin records that winner connected successfully. If loser is non-zero, loser
// failed or stalled while winner succeeded on the same dual-stack target.
func (h *dualStackHealth) recordWin(winner, loser, probed ipFamily, now time.Time) {
	h.mu.Lock()
	defer h.mu.Unlock()

	if probed != familyUnknown {
		h.statePtrLocked(probed).probing = false
	}
	if winner != familyUnknown {
		ws := h.statePtrLocked(winner)
		ws.failStreak = 0
		ws.cooldownLevel = 0
		ws.cooldownUntil = time.Time{}
		ws.probing = false
	}
	if loser != familyUnknown && loser != winner {
		ls := h.statePtrLocked(loser)
		ls.failStreak++
		if ls.failStreak >= familyDegradeThreshold || probed == loser {
			idx := ls.cooldownLevel
			if idx >= len(familyCooldownSchedule) {
				idx = len(familyCooldownSchedule) - 1
			}
			ls.cooldownUntil = now.Add(familyCooldownSchedule[idx])
			if ls.cooldownLevel < len(familyCooldownSchedule)-1 {
				ls.cooldownLevel++
			}
		}
	}
}

func (h *dualStackHealth) releaseProbe(probed ipFamily) {
	if probed == familyUnknown {
		return
	}
	h.mu.Lock()
	h.statePtrLocked(probed).probing = false
	h.mu.Unlock()
}

// preferHealthyIP selects an IP from ips respecting learned dual-stack family health.
func (h *dualStackHealth) preferHealthyIP(ips []net.IP, now time.Time) net.IP {
	if len(ips) <= 1 {
		if len(ips) == 1 {
			return ips[0]
		}
		return nil
	}
	h.mu.Lock()
	v4Deg := !h.v4.cooldownUntil.IsZero() && now.Before(h.v4.cooldownUntil)
	v6Deg := !h.v6.cooldownUntil.IsZero() && now.Before(h.v6.cooldownUntil)
	h.mu.Unlock()

	if v6Deg && !v4Deg {
		for _, ip := range ips {
			if ip.To4() != nil {
				return ip
			}
		}
	} else if v4Deg && !v6Deg {
		for _, ip := range ips {
			if ip.To4() == nil {
				return ip
			}
		}
	}
	return ips[0]
}

type dualStackDialer struct {
	timeout               time.Duration
	ifaceName             string
	health                *dualStackHealth
	staggerDelay          time.Duration
	degradedFallbackDelay time.Duration
	now                   func() time.Time
	lookupIP              func(ctx context.Context, host string) ([]net.IPAddr, error)
	dialAddr              func(ctx context.Context, network, address string) (net.Conn, error)
}

func newDualStackDialer(timeout time.Duration, ifaceName string) *dualStackDialer {
	base := NewDialer(timeout, ifaceName)
	resolver := base.Resolver
	if resolver == nil {
		resolver = net.DefaultResolver
	}
	return &dualStackDialer{
		timeout:               timeout,
		ifaceName:             ifaceName,
		health:                getDualStackHealth(ifaceName),
		staggerDelay:          defaultHappyEyeballsDelay,
		degradedFallbackDelay: degradedSecondaryDelay,
		now:                   time.Now,
		lookupIP:              resolver.LookupIPAddr,
		dialAddr:              base.DialContext,
	}
}

// DialContext connects to address using adaptive dual-stack Happy Eyeballs when
// network is "tcp" and address resolves to both IPv4 and IPv6. If either IPv4 or
// IPv6 is blackholed or severely degraded while the other succeeds, the broken
// family is automatically deprioritized with exponential cooldown and periodic
// single-connection recovery probes.
func DialContext(ctx context.Context, network, address string, timeout time.Duration, ifaceName string) (net.Conn, error) {
	return newDualStackDialer(timeout, ifaceName).DialContext(ctx, network, address)
}

func (d *dualStackDialer) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	if d.timeout > 0 {
		if _, hasDeadline := ctx.Deadline(); !hasDeadline {
			var cancel context.CancelFunc
			ctx, cancel = context.WithTimeout(ctx, d.timeout)
			defer cancel()
		}
	}

	if network != "tcp" {
		return d.dialAddr(ctx, network, address)
	}

	host, port, err := net.SplitHostPort(address)
	if err != nil {
		return d.dialAddr(ctx, network, address)
	}
	// Literal IP addresses bypass dual-stack racing completely.
	if _, err := netip.ParseAddr(host); err == nil {
		return d.dialAddr(ctx, network, address)
	}

	addrs, err := d.lookupIP(ctx, host)
	if err != nil {
		return nil, err
	}

	var v4s, v6s []net.IPAddr
	defaultFirst := familyUnknown
	for _, a := range addrs {
		if a.IP == nil {
			continue
		}
		if ip4 := a.IP.To4(); ip4 != nil {
			if defaultFirst == familyUnknown {
				defaultFirst = familyIPv4
			}
			if len(v4s) < maxAddrsPerFamily {
				v4s = append(v4s, net.IPAddr{IP: ip4})
			}
		} else {
			if defaultFirst == familyUnknown {
				defaultFirst = familyIPv6
			}
			if len(v6s) < maxAddrsPerFamily {
				v6s = append(v6s, a)
			}
		}
	}

	if len(v4s) == 0 && len(v6s) == 0 {
		return nil, &net.DNSError{Err: "no such host", Name: host, IsNotFound: true}
	}
	if len(v4s) == 0 {
		return d.dialSerial(ctx, familyIPv6, v6s, port)
	}
	if len(v6s) == 0 {
		return d.dialSerial(ctx, familyIPv4, v4s, port)
	}

	primary, secondary, stagger, probed := d.health.chooseOrder(defaultFirst, d.now(), d.staggerDelay, d.degradedFallbackDelay)
	primAddrs, secAddrs := v4s, v6s
	if primary == familyIPv6 {
		primAddrs, secAddrs = v6s, v4s
	}

	return d.dialParallel(ctx, primary, primAddrs, secondary, secAddrs, port, stagger, probed)
}

func formatIPAddrPort(a net.IPAddr, port string) string {
	host := a.IP.String()
	if a.Zone != "" {
		host += "%" + a.Zone
	}
	return net.JoinHostPort(host, port)
}

func (d *dualStackDialer) dialSerial(ctx context.Context, fam ipFamily, addrs []net.IPAddr, port string) (net.Conn, error) {
	var firstErr error
	netName := fam.tcpNetwork()
	for i, a := range addrs {
		if err := ctx.Err(); err != nil {
			if firstErr != nil {
				return nil, firstErr
			}
			return nil, err
		}
		attemptCtx := ctx
		var cancel context.CancelFunc
		if remaining := len(addrs) - i; remaining > 1 {
			if dl, ok := ctx.Deadline(); ok {
				budget := time.Until(dl) / time.Duration(remaining)
				if budget < 2*time.Second {
					budget = 2 * time.Second
				}
				attemptCtx, cancel = context.WithTimeout(ctx, budget)
			}
		}
		conn, err := d.dialAddr(attemptCtx, netName, formatIPAddrPort(a, port))
		if cancel != nil {
			cancel()
		}
		if err == nil {
			return conn, nil
		}
		if firstErr == nil {
			firstErr = err
		}
	}
	if firstErr == nil {
		firstErr = errors.New("no addresses to dial")
	}
	return nil, firstErr
}

type dialRaceResult struct {
	conn      net.Conn
	err       error
	family    ipFamily
	isPrimary bool
}

func (d *dualStackDialer) dialParallel(
	ctx context.Context,
	primary ipFamily, primAddrs []net.IPAddr,
	secondary ipFamily, secAddrs []net.IPAddr,
	port string,
	stagger time.Duration,
	probed ipFamily,
) (net.Conn, error) {
	raceCtx, cancelRace := context.WithCancel(ctx)
	defer cancelRace()

	results := make(chan dialRaceResult, 2)
	startDial := func(fam ipFamily, addrs []net.IPAddr, isPrimary bool) {
		conn, err := d.dialSerial(raceCtx, fam, addrs, port)
		if err == nil && raceCtx.Err() != nil {
			_ = conn.Close()
			err = raceCtx.Err()
			conn = nil
		}
		results <- dialRaceResult{conn: conn, err: err, family: fam, isPrimary: isPrimary}
	}

	go startDial(primary, primAddrs, true)

	timer := time.NewTimer(stagger)
	defer timer.Stop()

	secondaryStarted := false
	pending := 1
	var primErr, secErr error

	for pending > 0 {
		if !secondaryStarted {
			select {
			case res := <-results:
				pending--
				if res.err == nil {
					cancelRace()
					d.health.recordWin(primary, familyUnknown, probed, d.now())
					return res.conn, nil
				}
				primErr = res.err
				// Primary failed before stagger expired: start secondary immediately.
				if !timer.Stop() {
					select {
					case <-timer.C:
					default:
					}
				}
				secondaryStarted = true
				pending++
				go startDial(secondary, secAddrs, false)
			case <-timer.C:
				secondaryStarted = true
				pending++
				go startDial(secondary, secAddrs, false)
			case <-ctx.Done():
				d.health.releaseProbe(probed)
				return nil, ctx.Err()
			}
			continue
		}

		select {
		case res := <-results:
			pending--
			if res.err == nil {
				cancelRace()
				loser := familyUnknown
				if !res.isPrimary {
					// Secondary won after primary either errored or stalled past stagger + secondary RTT.
					loser = primary
				} else if secErr != nil {
					// Primary won after secondary already returned an error.
					loser = secondary
				}
				d.health.recordWin(res.family, loser, probed, d.now())
				// Drain any already-racing goroutine's late connection asynchronously to prevent leaks.
				if pending > 0 {
					go func() {
						late := <-results
						if late.conn != nil {
							_ = late.conn.Close()
						}
					}()
				}
				return res.conn, nil
			}
			if res.isPrimary {
				primErr = res.err
			} else {
				secErr = res.err
			}
		case <-ctx.Done():
			d.health.releaseProbe(probed)
			if pending > 0 {
				go func(rem int) {
					for i := 0; i < rem; i++ {
						late := <-results
						if late.conn != nil {
							_ = late.conn.Close()
						}
					}
				}(pending)
			}
			if primErr != nil {
				return nil, primErr
			}
			return nil, ctx.Err()
		}
	}

	// Both families failed (e.g. target port closed or unreachable): do not blame either family.
	d.health.releaseProbe(probed)
	if primErr != nil {
		return nil, primErr
	}
	if secErr != nil {
		return nil, secErr
	}
	return nil, errors.New("dial failed for both IPv4 and IPv6")
}
