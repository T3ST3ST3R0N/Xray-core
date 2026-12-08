package internet

import (
	"bytes"
	"context"
	stderrors "errors"
	"io"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/xtls/xray-core/common/net"
)

type fallbackStubConn struct {
	readData []byte
	readErr  error
	remote   net.Addr
}

func (c *fallbackStubConn) Read(b []byte) (int, error) {
	if len(c.readData) > 0 {
		n := copy(b, c.readData)
		c.readData = c.readData[n:]
		return n, nil
	}
	if c.readErr != nil {
		err := c.readErr
		c.readErr = nil
		return 0, err
	}
	return 0, io.EOF
}

func (c *fallbackStubConn) Write(b []byte) (int, error) { return len(b), nil }
func (c *fallbackStubConn) Close() error                { return nil }
func (c *fallbackStubConn) LocalAddr() net.Addr         { return nil }
func (c *fallbackStubConn) RemoteAddr() net.Addr        { return c.remote }
func (c *fallbackStubConn) SetDeadline(t time.Time) error {
	return nil
}
func (c *fallbackStubConn) SetReadDeadline(t time.Time) error  { return nil }
func (c *fallbackStubConn) SetWriteDeadline(t time.Time) error { return nil }

// dialFallbackOnce arms a fallbackConn over a primary conn that fails before
// any response, triggers the fallback with a Read, and reports the destination
// the fallback dial was given.
func dialFallbackOnce(t *testing.T, passPrimaryAddr bool) net.Destination {
	t.Helper()

	// Primary remote address deliberately differs from the original target port
	// so the test proves the primary conn's own address is passed through.
	primary := &fallbackStubConn{
		readErr: io.ErrUnexpectedEOF, // RST before any byte: fallback fires
		remote:  &net.TCPAddr{IP: net.ParseIP("203.0.113.7"), Port: 8443},
	}
	orig := net.TCPDestination(net.DomainAddress("example.com"), 443)

	var gotDest net.Destination
	fallback := &fallbackStubConn{readData: []byte("ok")}
	conn := newFallbackConn(primary, orig, "fallback-out", defaultFallbackBuffer, 0, passPrimaryAddr,
		func(tag string, dest net.Destination) (net.Conn, error) {
			if tag != "fallback-out" {
				t.Fatalf("unexpected fallback tag %q", tag)
			}
			gotDest = dest
			return fallback, nil
		})

	buf := make([]byte, 8)
	n, err := conn.Read(buf)
	if err != nil || string(buf[:n]) != "ok" {
		t.Fatalf("expected replayed fallback read, got n=%d err=%v", n, err)
	}
	return gotDest
}

func TestFallbackDefaultDialsOriginalTarget(t *testing.T) {
	got := dialFallbackOnce(t, false)
	if got.Address.Family().IsDomain() == false || got.Address.String() != "example.com" {
		t.Fatalf("expected original domain target, got %v", got)
	}
	if got.Port != 443 {
		t.Fatalf("fallback dial lost the original port: %v", got)
	}
}

func TestFallbackPassPrimaryConnAddress(t *testing.T) {
	got := dialFallbackOnce(t, true)
	if got.Address.String() != "203.0.113.7" {
		t.Fatalf("expected primary conn remote IP, got %v", got)
	}
	if got.Port != 8443 {
		t.Fatalf("expected primary conn remote port, got %v", got)
	}
	if got.Network != net.Network_TCP {
		t.Fatalf("expected TCP network, got %v", got.Network)
	}
}

func TestFallbackPassPrimaryConnAddressWithoutTCPAddr(t *testing.T) {
	// The primary IP is captured at wrap time; with no TCP remote address
	// captured, the fallback dial keeps the original target.
	primary := &fallbackStubConn{readErr: io.ErrUnexpectedEOF, remote: nil}
	orig := net.TCPDestination(net.DomainAddress("example.com"), 443)

	var gotDest net.Destination
	conn := newFallbackConn(primary, orig, "fallback-out", defaultFallbackBuffer, 0, true,
		func(tag string, dest net.Destination) (net.Conn, error) {
			gotDest = dest
			return &fallbackStubConn{readData: []byte("ok")}, nil
		})

	buf := make([]byte, 8)
	if _, err := conn.Read(buf); err != nil {
		t.Fatalf("expected replayed fallback read, got %v", err)
	}
	if gotDest.Address.String() != "example.com" {
		t.Fatalf("expected original domain target, got %v", gotDest)
	}
}

// recConn records what is written to it and whether it was closed.
type recConn struct {
	mu       sync.Mutex
	written  bytes.Buffer
	closed   bool
	writeErr error
	readErr  error
	readData []byte
}

func (c *recConn) Read(b []byte) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.readData) > 0 {
		n := copy(b, c.readData)
		c.readData = c.readData[n:]
		return n, nil
	}
	if c.readErr != nil {
		return 0, c.readErr
	}
	return 0, io.EOF
}

func (c *recConn) Write(b []byte) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.writeErr != nil {
		return 0, c.writeErr
	}
	return c.written.Write(b)
}

func (c *recConn) Close() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.closed = true
	return nil
}

func (c *recConn) String() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.written.String()
}

func (c *recConn) isClosed() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.closed
}

func (c *recConn) LocalAddr() net.Addr                { return nil }
func (c *recConn) RemoteAddr() net.Addr               { return nil }
func (c *recConn) SetDeadline(t time.Time) error      { return nil }
func (c *recConn) SetReadDeadline(t time.Time) error  { return nil }
func (c *recConn) SetWriteDeadline(t time.Time) error { return nil }

var fallbackTestDest = net.TCPDestination(net.DomainAddress("example.com"), 443)

// A write made while the fallback is being dialed must reach the fallback, after the
// replayed request, and never the dead primary.
func TestFallbackReplaysWritesMadeDuringTheDial(t *testing.T) {
	primary := &recConn{readErr: io.ErrUnexpectedEOF}
	fb := &recConn{readData: []byte("ok")}
	dialing, release := make(chan struct{}), make(chan struct{})
	conn := newFallbackConn(primary, fallbackTestDest, "fb", defaultFallbackBuffer, 0, false,
		func(string, net.Destination) (net.Conn, error) {
			close(dialing)
			<-release
			return fb, nil
		})

	if _, err := conn.Write([]byte("hello ")); err != nil {
		t.Fatal(err)
	}
	readDone := make(chan error, 1)
	go func() {
		_, err := conn.Read(make([]byte, 8))
		readDone <- err
	}()
	<-dialing
	writeDone := make(chan error, 1)
	go func() {
		_, err := conn.Write([]byte("world"))
		writeDone <- err
	}()
	time.Sleep(50 * time.Millisecond) // the Write arrives while the dial is pending
	close(release)

	if err := <-readDone; err != nil {
		t.Fatal(err)
	}
	if err := <-writeDone; err != nil {
		t.Fatal(err)
	}
	if got := fb.String(); got != "hello world" {
		t.Fatalf("fallback got %q, want %q", got, "hello world")
	}
	if got := primary.String(); got != "hello " {
		t.Fatalf("primary got %q after the fallback started", got)
	}
}

// A failed write falls over by itself; it must not wait for a Read that never comes.
func TestFallbackFallsOverOnAFailedWriteWithoutARead(t *testing.T) {
	primary := &recConn{writeErr: syscall.ECONNRESET}
	fb := &recConn{}
	conn := newFallbackConn(primary, fallbackTestDest, "fb", defaultFallbackBuffer, 0, false,
		func(string, net.Destination) (net.Conn, error) { return fb, nil })

	done := make(chan error, 1)
	go func() {
		_, err := conn.Write([]byte("hello"))
		done <- err
	}()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Write hung waiting for a Read")
	}
	if got := fb.String(); got != "hello" {
		t.Fatalf("fallback got %q, want the replayed request", got)
	}
}

// Closing the conn while the fallback is being dialed must close the fallback conn too.
func TestFallbackCloseDuringTheDialClosesTheFallback(t *testing.T) {
	primary := &recConn{readErr: io.ErrUnexpectedEOF}
	fb := &recConn{}
	dialing, release := make(chan struct{}), make(chan struct{})
	conn := newFallbackConn(primary, fallbackTestDest, "fb", defaultFallbackBuffer, 0, false,
		func(string, net.Destination) (net.Conn, error) {
			close(dialing)
			<-release
			return fb, nil
		})

	readDone := make(chan error, 1)
	go func() {
		_, err := conn.Read(make([]byte, 8))
		readDone <- err
	}()
	<-dialing
	conn.Close()
	close(release)

	if err := <-readDone; err == nil {
		t.Fatal("Read succeeded on a closed conn")
	}
	if !fb.isClosed() {
		t.Fatal("the fallback conn dialed during Close was left open")
	}
}

// A failed attempt of a Happy Eyeballs TLS race does not take the failed-dial fallback.
func TestRaceAttemptsSkipFailedDialFallback(t *testing.T) {
	sockopt := &SocketConfig{Fallback: &FallbackConfig{FailedDialFallbackDialerProxy: "fb"}}
	cause := stderrors.New("dial failed")
	if conn, err := dialSystemFallback(withRaceAttempt(context.Background(), fallbackTestDest), fallbackTestDest, sockopt, nil, cause); conn != nil || err != cause {
		t.Fatalf("race attempt fell back: conn=%v err=%v", conn, err)
	}
}

// Once the race has failed, the dial that carries its error goes straight to the
// failed-dial fallback without dialing anything itself. This test has no outbound
// manager, so reaching the fallback surfaces as that error.
func TestRaceFailureGoesStraightToTheFallback(t *testing.T) {
	sockopt := &SocketConfig{Fallback: &FallbackConfig{FailedDialFallbackDialerProxy: "fb"}}
	cause := stderrors.New("every attempt failed")
	_, err := DialSystem(withRaceFailure(context.Background(), cause), net.TCPDestination(net.DomainAddress("example.invalid"), 443), sockopt)
	if err == nil || !strings.Contains(err.Error(), "sockopt.fallback") || !strings.Contains(err.Error(), cause.Error()) {
		t.Fatalf("expected the failed-dial fallback for the race error, got %v", err)
	}
}

// gatedConn's Read returns what is sent on data; Close does not unblock it, the way a
// response already on its way still arrives after a close.
type gatedConn struct {
	*recConn
	data chan []byte
}

func (c gatedConn) Read(b []byte) (int, error) { return copy(b, <-c.data), nil }

// A request too large to replay disarms the fallback for good: the waitMs timer must not
// close the primary afterwards.
func TestFallbackOverflowStopsTheWaitTimer(t *testing.T) {
	primary := gatedConn{&recConn{}, make(chan []byte, 1)}
	conn := newFallbackConn(primary, fallbackTestDest, "fb", 4, 50*time.Millisecond, false,
		func(string, net.Destination) (net.Conn, error) {
			t.Error("fell back after the request overflowed")
			return nil, io.EOF
		})
	if _, err := conn.Write([]byte("too long")); err != nil {
		t.Fatal(err)
	}
	time.Sleep(150 * time.Millisecond)
	primary.data <- []byte("ok")
	b := make([]byte, 8)
	if n, err := conn.Read(b); err != nil || string(b[:n]) != "ok" {
		t.Fatalf("Read = %q, %v", b[:n], err)
	}
	if primary.isClosed() {
		t.Fatal("waitMs closed a primary that could no longer fall over")
	}
}

// Bytes a Read gets from the primary once a failed write has started the fallback are
// dropped: the stream carries the fallback's answer alone.
func TestFallbackReadDuringTheFallbackDropsPrimaryBytes(t *testing.T) {
	primary := gatedConn{&recConn{writeErr: syscall.ECONNRESET}, make(chan []byte, 1)}
	fb := &recConn{readData: []byte("FALLBACK")}
	dialing, release := make(chan struct{}), make(chan struct{})
	conn := newFallbackConn(primary, fallbackTestDest, "fb", defaultFallbackBuffer, 0, false,
		func(string, net.Destination) (net.Conn, error) {
			close(dialing)
			<-release
			return fb, nil
		})
	readDone := make(chan string, 1)
	go func() {
		b := make([]byte, 16)
		n, _ := conn.Read(b)
		readDone <- string(b[:n])
	}()
	time.Sleep(20 * time.Millisecond) // the Read waits in the primary
	go conn.Write([]byte("req"))
	<-dialing
	primary.data <- []byte("PRIMARY")
	time.Sleep(20 * time.Millisecond)
	close(release)
	if got := <-readDone; got != "FALLBACK" {
		t.Fatalf("Read = %q, want the fallback's answer", got)
	}
}

// Bytes that reach a Read after waitMs has cut the primary are dropped, and the
// connection falls over.
func TestFallbackBytesAfterTheWaitCutFallOver(t *testing.T) {
	primary := gatedConn{&recConn{}, make(chan []byte, 1)}
	fb := &recConn{readData: []byte("FALLBACK")}
	conn := newFallbackConn(primary, fallbackTestDest, "fb", defaultFallbackBuffer, 50*time.Millisecond, false,
		func(string, net.Destination) (net.Conn, error) { return fb, nil })
	readDone := make(chan string, 1)
	go func() {
		b := make([]byte, 16)
		n, _ := conn.Read(b)
		readDone <- string(b[:n])
	}()
	time.Sleep(150 * time.Millisecond)
	primary.data <- []byte("PRIMARY")
	if got := <-readDone; got != "FALLBACK" {
		t.Fatalf("Read = %q, want the fallback's answer", got)
	}
}

// A dial that failed because its caller gave up does not reach the fallback outbound.
func TestCanceledDialSkipsFailedDialFallback(t *testing.T) {
	sockopt := &SocketConfig{Fallback: &FallbackConfig{FailedDialFallbackDialerProxy: "fb"}}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	cause := stderrors.New("dial failed")
	if conn, err := dialSystemFallback(ctx, fallbackTestDest, sockopt, nil, cause); conn != nil || err != cause {
		t.Fatalf("canceled dial fell back: conn=%v err=%v", conn, err)
	}
}

// An attempt of a Happy Eyeballs TLS race dials an IP; its fallbacks keep the race's domain.
func TestRaceAttemptFallbackKeepsTheDomain(t *testing.T) {
	ip := net.TCPDestination(net.ParseAddress("203.0.113.7"), 443)
	if got := fallbackTarget(withRaceAttempt(context.Background(), fallbackTestDest), ip); got != fallbackTestDest {
		t.Fatalf("fallback target %v, want %v", got, fallbackTestDest)
	}
	if got := fallbackTarget(context.Background(), ip); got != ip {
		t.Fatalf("fallback target %v, want %v", got, ip)
	}
}
