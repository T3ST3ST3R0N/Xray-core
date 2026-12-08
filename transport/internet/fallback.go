package internet

import (
	"context"
	"sync"
	"time"

	"github.com/xtls/xray-core/common/net"
)

const defaultFallbackBuffer = 16384 // 16 KiB

// raceFallbackKey marks the dials of a Happy Eyeballs TLS race (DialTCPWithHandshake).
// Its attempts skip the failed-dial fallback, which would otherwise fire for each failed
// IP and race the direct attempts; once every attempt has failed, one more dial carries
// the race's error and goes straight to the failed-dial fallback.
type raceFallbackKey struct{}

type raceFallback struct {
	cause  error
	target *net.Destination // the race's own target, domain kept, for the no-response fallback
}

func withRaceAttempt(ctx context.Context, target net.Destination) context.Context {
	return context.WithValue(ctx, raceFallbackKey{}, raceFallback{target: &target})
}

func withRaceFailure(ctx context.Context, cause error) context.Context {
	return context.WithValue(ctx, raceFallbackKey{}, raceFallback{cause: cause})
}

// raceFailure returns the error of a failed race that a dial must fall back for, if any.
func raceFailure(ctx context.Context) error {
	rf, _ := ctx.Value(raceFallbackKey{}).(raceFallback)
	return rf.cause
}

// fallbackTarget returns the target a fallback must reach: dest, or in an attempt of a
// Happy Eyeballs TLS race, which dials one IP, the race's own target.
func fallbackTarget(ctx context.Context, dest net.Destination) net.Destination {
	if rf, _ := ctx.Value(raceFallbackKey{}).(raceFallback); rf.target != nil {
		return *rf.target
	}
	return dest
}

// inRaceAttempt reports whether ctx belongs to one attempt of a Happy Eyeballs TLS race.
func inRaceAttempt(ctx context.Context) bool {
	rf, ok := ctx.Value(raceFallbackKey{}).(raceFallback)
	return ok && rf.cause == nil
}

func hasFailedDialFallback(sockopt *SocketConfig) bool {
	return sockopt != nil && sockopt.Fallback != nil && sockopt.Fallback.FailedDialFallbackDialerProxy != ""
}

// applyResponseFallback wraps a successfully dialed TCP conn with the no-response
// fallback: if the target sends no byte before the connection ends (FIN/RST/
// error) or waitMs elapses, the buffered request is replayed to dest through the
// outbound tagged Fallback.NoResponseFallbackDialerProxy. dest must be the
// ORIGINAL target (domain preserved, not a resolved IP) so the fallback outbound
// can resolve/route it itself, unless passPrimaryConnAddress gives it the primary
// conn's address. conn is returned unchanged when none is configured, and for
// non-TCP conns: wrapping UDP would hide the *net.PacketConnWrapper that freedom
// needs for full-cone UDP.
func applyResponseFallback(ctx context.Context, dest net.Destination, sockopt *SocketConfig, conn net.Conn) net.Conn {
	if conn == nil || dest.Network != net.Network_TCP || sockopt == nil || sockopt.Fallback == nil || sockopt.Fallback.NoResponseFallbackDialerProxy == "" {
		return conn
	}
	maxBuf := int(sockopt.Fallback.MaxBufferSize)
	if maxBuf <= 0 {
		maxBuf = defaultFallbackBuffer
	}
	waitMs := time.Duration(sockopt.Fallback.WaitMs) * time.Millisecond
	return newFallbackConn(conn, dest, sockopt.Fallback.NoResponseFallbackDialerProxy, maxBuf, waitMs, sockopt.Fallback.PassPrimaryConnAddress, func(tag string, d net.Destination) (net.Conn, error) {
		return DialThroughOutbound(ctx, d, tag)
	})
}

// fallbackConn sits directly on top of the dialed socket (below TLS and every
// finalmask). It buffers any request bytes; if the underlying conn ends (FIN/RST/
// error) or stalls for waitMs before ANY byte is received, it re-dials dest through
// another outbound, replays the buffer, and swaps the underlying conn — transparently
// to everything above (finalmask, TLS, the proxy). A received byte (including a TLS
// ServerHello, since this is below TLS) commits the connection and disarms the
// fallback for good. No request byte need be sent first: server-first protocols
// (SMTP/IMAP/FTP banners, a TLS ServerHello) fall over too when the server speaks
// and the GFW then resets.
type fallbackConn struct {
	mu   sync.Mutex
	cond *sync.Cond

	inner net.Conn // current underlying conn: primary, then the fallback

	buf       []byte
	maxBuf    int
	armed     bool // still buffering; fallback still possible
	committed bool // a byte arrived, or we fell over, or we gave up — no (further) fallback
	cut       bool // watchWait closed the primary; bytes a Read gets from it after that are dropped
	swapped   bool // switched to the fallback conn
	falling   bool // fallOver is dialing the fallback and replaying buf; Read and Write wait
	closed    bool // Close was called; a fallback conn dialed after it is closed too

	dest         net.Destination
	tag          string
	dialOutbound func(tag string, dest net.Destination) (net.Conn, error)

	// primaryDest, when non-nil, replaces dest as the fallback dial target: it
	// is the primary conn's remote address (IP and port), captured when the
	// conn is wrapped (right after a successful dial), since RemoteAddr may be
	// unreliable on a conn that has already failed.
	primaryDest *net.Destination

	waitMs   time.Duration
	waitStop chan struct{}
	wsOnce   sync.Once
}

func newFallbackConn(conn net.Conn, dest net.Destination, tag string, maxBuf int, waitMs time.Duration, passPrimaryAddr bool, dialOutbound func(string, net.Destination) (net.Conn, error)) net.Conn {
	c := &fallbackConn{
		inner:        conn,
		maxBuf:       maxBuf,
		armed:        tag != "" && dialOutbound != nil,
		dest:         dest,
		tag:          tag,
		dialOutbound: dialOutbound,
		waitMs:       waitMs,
		waitStop:     make(chan struct{}),
	}
	c.cond = sync.NewCond(&c.mu)
	if passPrimaryAddr {
		if addr, ok := conn.RemoteAddr().(*net.TCPAddr); ok && len(addr.IP) > 0 {
			d := net.DestinationFromAddr(addr)
			c.primaryDest = &d
		}
	}
	if c.armed && waitMs > 0 {
		go c.watchWait()
	}
	return c
}

func (c *fallbackConn) stopWait() { c.wsOnce.Do(func() { close(c.waitStop) }) }

// watchWait fires waitMs after the connection is established: if nothing has come
// back by then, it closes the underlying conn to unblock the Read, which then falls
// over. Anchoring to connect time (not the first send) also covers server-first
// protocols, where no request byte is ever sent.
func (c *fallbackConn) watchWait() {
	t := time.NewTimer(c.waitMs)
	defer t.Stop()
	select {
	case <-t.C:
		// Checked and closed under the lock, so a response that commits the conn
		// first is never cut off.
		c.mu.Lock()
		if !c.committed && !c.swapped && !c.falling {
			c.cut = true
			c.inner.Close() // unblock the blocked Read; it will fall over
		}
		c.mu.Unlock()
	case <-c.waitStop:
	}
}

func (c *fallbackConn) Write(p []byte) (int, error) {
	c.mu.Lock()
	for c.falling {
		c.cond.Wait()
	}
	if c.armed && !c.committed {
		if len(c.buf)+len(p) > c.maxBuf {
			c.armed = false // request too large to replay; disarm fallback
			c.committed = true
			c.buf = nil
			c.stopWait() // nothing left for the waitMs timer to fall over to
		} else {
			c.buf = append(c.buf, p...)
		}
	}
	inner := c.inner
	wasSwapped := c.swapped
	c.mu.Unlock()

	n, err := inner.Write(p)
	if err == nil || wasSwapped {
		return n, err
	}
	// The primary failed before any response. Fall over here rather than wait for a
	// Read, which may never come: a TLS handshake writes before it reads. Whenever the
	// fallback succeeds, p was in the replayed buffer, since a disarmed conn never falls
	// over.
	if c.fallOver() {
		return len(p), nil
	}
	return n, err
}

func (c *fallbackConn) Read(p []byte) (int, error) {
	c.mu.Lock()
	for c.falling {
		c.cond.Wait()
	}
	inner := c.inner
	done := c.committed
	c.mu.Unlock()
	if done {
		return inner.Read(p)
	}
	n, err := inner.Read(p)
	if n > 0 {
		c.mu.Lock()
		for c.falling {
			c.cond.Wait()
		}
		// The primary was given up while this Read was in it, so these bytes are not the
		// answer: the fallback, if one is reached, replays the request and answers instead.
		stale := c.inner != inner || c.cut && !c.committed
		if !stale && !c.committed {
			c.committed = true
			c.armed = false
			c.buf = nil
			c.cond.Broadcast()
		}
		c.mu.Unlock()
		if stale && c.fallOver() {
			return c.current().Read(p)
		}
		c.stopWait()
		return n, err
	}
	if err == nil {
		return 0, nil
	}
	if c.fallOver() {
		return c.current().Read(p)
	}
	return 0, err
}

// fallOver moves the connection to the fallback outbound once, when the primary has
// failed before any response (FIN/RST/error, or closed by watchWait): it dials the
// fallback, replays the buffered request and swaps the fallback in. Read and Write wait
// while it runs, so nothing written meanwhile reaches the dead primary or misses the
// replay; concurrent callers wait for its outcome. It reports whether the connection
// now runs over the fallback.
func (c *fallbackConn) fallOver() bool {
	c.mu.Lock()
	for c.falling {
		c.cond.Wait()
	}
	if c.swapped {
		c.mu.Unlock()
		return true
	}
	if c.committed || !c.armed {
		c.committed = true // disarmed (overflow), no fallback configured, or closed: give up
		c.cond.Broadcast()
		c.mu.Unlock()
		c.stopWait()
		return false
	}
	c.falling = true
	replay := c.buf
	oldInner := c.inner
	c.mu.Unlock()
	c.stopWait()
	oldInner.Close()

	target := c.dest
	if c.primaryDest != nil {
		target = *c.primaryDest
	}
	newConn, err := c.dialOutbound(c.tag, target)
	if err == nil && len(replay) > 0 {
		if _, err = newConn.Write(replay); err != nil {
			newConn.Close()
		}
	}

	c.mu.Lock()
	defer c.mu.Unlock()
	c.falling = false
	c.committed = true // one-shot: no further fallback on this conn
	c.buf = nil
	c.cond.Broadcast()
	if err != nil {
		return false
	}
	if c.closed {
		newConn.Close()
		return false
	}
	c.inner = newConn
	c.swapped = true
	return true
}

func (c *fallbackConn) Close() error {
	c.mu.Lock()
	c.closed = true
	c.committed = true
	inner := c.inner
	c.cond.Broadcast()
	c.mu.Unlock()
	c.stopWait()
	return inner.Close()
}

func (c *fallbackConn) current() net.Conn {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.inner
}

func (c *fallbackConn) LocalAddr() net.Addr  { return c.current().LocalAddr() }
func (c *fallbackConn) RemoteAddr() net.Addr { return c.current().RemoteAddr() }

func (c *fallbackConn) SetDeadline(t time.Time) error      { return c.current().SetDeadline(t) }
func (c *fallbackConn) SetReadDeadline(t time.Time) error  { return c.current().SetReadDeadline(t) }
func (c *fallbackConn) SetWriteDeadline(t time.Time) error { return c.current().SetWriteDeadline(t) }
