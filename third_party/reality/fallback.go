package reality

import (
	"io"
	"net"
	"sync"
	"sync/atomic"
	"time"
)

const defaultFallbackIdleTimeout = 30 * time.Minute

func timeoutOr(d, fallback time.Duration) time.Duration {
	if d > 0 {
		return d
	}
	return fallback
}

type fallbackForwarding struct {
	client   CloseWriteConn
	target   net.Conn
	config   *Config
	readIdle func() time.Duration
	start    time.Time
	lastRead atomic.Int64
	mu       sync.Mutex
	deadline time.Time
	timer    *time.Timer
	done     chan struct{}
}

func newFallback(client CloseWriteConn, target net.Conn, config *Config) *fallbackForwarding {
	f := &fallbackForwarding{
		client: client, target: target, config: config,
		start: time.Now(), done: make(chan struct{}),
	}
	f.readIdle = tcpIdleTime(client, target)
	f.mu.Lock()
	f.timer = time.AfterFunc(timeoutOr(config.FallbackIdleTimeout, defaultFallbackIdleTimeout), f.checkTimeout)
	f.mu.Unlock()
	return f
}

func (f *fallbackForwarding) checkTimeout() {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.timer == nil {
		return
	}
	remaining := time.Until(f.deadline)
	if f.deadline.IsZero() {
		var idle time.Duration
		if f.readIdle != nil {
			idle = f.readIdle()
		} else {
			idle = time.Since(f.start) - time.Duration(f.lastRead.Load())
		}
		if idle >= 0 {
			remaining = timeoutOr(f.config.FallbackIdleTimeout, defaultFallbackIdleTimeout) - idle
		}
	}
	if remaining > 0 {
		f.timer.Reset(remaining)
		return
	}
	f.deadline = time.Now()
	f.client.SetDeadline(f.deadline)
	f.target.SetDeadline(f.deadline)
	close(f.done)
	f.timer = nil
}

func (f *fallbackForwarding) stop() {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.timer != nil {
		f.timer.Stop()
		f.timer = nil
	}
}

type fallbackReader struct {
	io.Reader
	f *fallbackForwarding
}

func (r fallbackReader) Read(p []byte) (int, error) {
	n, err := r.Reader.Read(p)
	if n > 0 {
		r.f.lastRead.Store(int64(time.Since(r.f.start)))
	}
	return n, err
}

func (f *fallbackForwarding) copy(dst, src net.Conn, limit *LimitFallback) {
	reader := NewRatelimitedConn(src, limit)
	if limited, ok := reader.(*RatelimitedConn); ok {
		limited.cancel = f.done
	}
	var r io.Reader = reader
	if f.readIdle == nil {
		r = fallbackReader{reader, f}
	}
	_, err := io.Copy(dst, r)
	if writer, ok := dst.(CloseWriteConn); err == nil && ok {
		writer.CloseWrite()
	} else {
		dst.Close()
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.timer != nil && f.deadline.IsZero() {
		f.deadline = time.Now().Add(timeoutOr(f.config.FallbackHalfCloseTimeout, 10*time.Second))
		dst.SetReadDeadline(f.deadline)
		src.SetWriteDeadline(f.deadline)
		f.timer.Reset(time.Until(f.deadline))
	}
}
