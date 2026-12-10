package reality

import (
	"context"
	"errors"
	"io"
	"net"
	"runtime"
	"strings"
	"testing"
	"time"
)

func tcpPair(t *testing.T) (*net.TCPConn, *net.TCPConn) {
	t.Helper()
	l, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	c, err := net.DialTCP("tcp4", nil, l.Addr().(*net.TCPAddr))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	s, err := l.AcceptTCP()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	return c, s
}

func TestRealityFallbackTimeout(t *testing.T) {
	for _, mode := range []string{"target closes", "client half-closes", "idle", "silent client", "one-way traffic", "target speaks first", "rate limited"} {
		t.Run(mode, func(t *testing.T) {
			client, inbound := tcpPair(t)
			outbound, target := tcpPair(t)
			const short = 100 * time.Millisecond
			config := &Config{
				DialContext:              func(context.Context, string, string) (net.Conn, error) { return outbound, nil },
				ClientHelloTimeout:       5 * time.Second,
				FallbackIdleTimeout:      5 * time.Second,
				FallbackHalfCloseTimeout: short,
			}
			if mode == "silent client" {
				config.ClientHelloTimeout = short
			}
			if mode == "rate limited" {
				config.LimitFallbackUpload.BytesPerSec = 1
			}
			if mode == "idle" || mode == "one-way traffic" || mode == "rate limited" {
				config.FallbackIdleTimeout = short
			}
			baseline := runtime.NumGoroutine()
			done := make(chan error, 1)
			go func() { _, err := Server(t.Context(), inbound, config); done <- err }()
			deadline := time.Now().Add(2 * time.Second)
			client.SetDeadline(deadline)
			target.SetDeadline(deadline)
			forward := func(src, dst net.Conn, data string) {
				t.Helper()
				if _, err := io.WriteString(src, data); err != nil {
					t.Fatal(err)
				}
				b := make([]byte, len(data))
				if _, err := io.ReadFull(dst, b); err != nil || string(b) != data {
					t.Fatalf("forwarded %q, error %v", b, err)
				}
			}
			eof := func(c net.Conn) {
				t.Helper()
				if _, err := c.Read(make([]byte, 1)); !errors.Is(err, io.EOF) {
					t.Fatalf("want EOF, got %v", err)
				}
			}
			if mode != "silent client" && mode != "target speaks first" {
				forward(client, target, "hello")
			}
			switch mode {
			case "target closes", "target speaks first":
				forward(target, client, "reply")
				target.Close()
				eof(client)
			case "client half-closes":
				client.CloseWrite()
				eof(target)
			case "rate limited":
				if _, err := io.WriteString(client, strings.Repeat("x", 1024)); err != nil {
					t.Fatal(err)
				}
			case "one-way traffic":
				for range 8 {
					time.Sleep(short / 3)
					forward(client, target, "a")
				}
			}
			select {
			case err := <-done:
				if err == nil {
					t.Fatal("unexpected authenticated connection")
				}
			case <-time.After(750 * time.Millisecond):
				t.Fatal("server did not exit")
			}
			eof(client)
			for runtime.NumGoroutine() > baseline && time.Now().Before(deadline) {
				time.Sleep(time.Millisecond)
			}
			if n := runtime.NumGoroutine(); n > baseline {
				t.Fatalf("goroutines after Server returned: %d, started with %d", n, baseline)
			}
		})
	}
}
