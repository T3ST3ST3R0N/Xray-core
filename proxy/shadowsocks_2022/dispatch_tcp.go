package shadowsocks_2022

import (
	"context"
	"io"
	"sync"
	"sync/atomic"
	"time"

	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/signal"
	"github.com/xtls/xray-core/features/policy"
	"github.com/xtls/xray-core/features/routing"
	"github.com/xtls/xray-core/features/stats"
	"github.com/xtls/xray-core/transport"
)

// app/proxyman/inbound intercepts this carrier only in Dispatch, including XUDP.
var legacyMuxDestination = net.TCPDestination(net.DomainAddress("v1.mux.cool"), 9527)

// Let the outbound copy directly to and from the stream. Keep the inbound
// user's idle and half-close timeouts even when the outbound uses another level.
func dispatchTCP(ctx context.Context, dispatcher routing.Dispatcher, conn net.Conn, p policy.Session, req *ClientRequestHeader, reader *StreamReader, writer *ServerStreamWriter) error {
	ctx, cancel := context.WithCancel(ctx)
	timer := signal.CancelAfterInactivity(ctx, cancel, p.Timeouts.ConnectionIdle)
	defer timer.SetTimeout(0)
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	defer stop()

	reader.buffer, reader.cached = req.EarlyData, len(req.EarlyData)
	s := &tcpStream{
		reader:   reader,
		writer:   writer,
		timer:    timer,
		timeouts: p.Timeouts,
		cancel:   cancel,
	}
	err := dispatcher.DispatchLink(ctx, req.Destination, &transport.Link{Reader: s, Writer: &tcpStreamWriter{s}})
	stop()
	cancel()
	s.drainPending(conn)
	return err
}

type tcpStream struct {
	reader   *StreamReader
	writer   *ServerStreamWriter
	timer    *signal.ActivityTimer
	timeouts policy.Timeout
	cancel   context.CancelFunc

	uplinkCounter atomic.Pointer[stats.Counter]
	readMu        sync.Mutex
	pendingDone   chan struct{}
	pendingMB     buf.MultiBuffer
	pendingErr    error

	response atomic.Uint32
}

// tcpStreamWriter exposes only buf.Writer + common.Closable (not Interruptible)
// so common.Interrupt(link.Writer) preserves the existing Close() behavior,
// while link.Reader (*tcpStream) satisfies dispatcher's nativeReader.
type tcpStreamWriter struct {
	stream *tcpStream
}

var (
	_ buf.TimeoutReader    = (*tcpStream)(nil)
	_ common.Interruptible = (*tcpStream)(nil)
)

// SetUplinkCounter satisfies dispatcher's nativeReader so WrapLink does not
// wrap tcpStream in TimeoutWrapperReader.
func (s *tcpStream) SetUplinkCounter(counter stats.Counter) {
	if counter == nil {
		s.uplinkCounter.Store(nil)
		return
	}
	s.uplinkCounter.Store(&counter)
}

// Interrupt implements common.Interruptible so tcpStream satisfies dispatcher's
// nativeReader interface. It only cancels the session context (unblocking reads)
// without changing the writer's Close semantics.
func (s *tcpStream) Interrupt() {
	if s.cancel != nil {
		s.cancel()
	}
}

func (s *tcpStream) drainPending(conn net.Conn) {
	s.readMu.Lock()
	done := s.pendingDone
	s.readMu.Unlock()
	if done == nil {
		return
	}
	conn.Close()
	<-done
	s.readMu.Lock()
	if s.pendingDone == done {
		buf.ReleaseMulti(s.pendingMB)
		s.pendingDone = nil
		s.pendingMB = nil
		s.pendingErr = nil
	}
	s.readMu.Unlock()
}

func (s *tcpStream) finishRead(mb buf.MultiBuffer, err error) (buf.MultiBuffer, error) {
	if n := mb.Len(); n > 0 {
		if cp := s.uplinkCounter.Load(); cp != nil {
			(*cp).Add(int64(n))
		}
	}
	if err == nil {
		s.timer.Update()
	} else if err == io.EOF {
		s.timer.SetTimeout(s.timeouts.DownlinkOnly)
	} else {
		s.timer.SetTimeout(0)
	}
	return mb, err
}

func (s *tcpStream) ReadMultiBuffer() (buf.MultiBuffer, error) {
	s.readMu.Lock()
	defer s.readMu.Unlock()

	if s.pendingDone != nil {
		<-s.pendingDone
		mb, err := s.pendingMB, s.pendingErr
		s.pendingDone = nil
		s.pendingMB = nil
		s.pendingErr = nil
		return s.finishRead(mb, err)
	}
	mb, err := s.reader.ReadMultiBuffer()
	return s.finishRead(mb, err)
}

func (s *tcpStream) ReadMultiBufferTimeout(duration time.Duration) (buf.MultiBuffer, error) {
	s.readMu.Lock()
	defer s.readMu.Unlock()

	// Fast path: buffered EarlyData, a complete already-arrived chunk, or a
	// deferred error in aheadReader can return without blocking on the network.
	if s.pendingDone == nil && (s.reader.cached > 0 || s.reader.arrived() || s.reader.reader.err != nil) {
		mb, err := s.reader.ReadMultiBuffer()
		return s.finishRead(mb, err)
	}
	if s.pendingDone == nil && duration <= 0 {
		return nil, buf.ErrReadTimeout
	}

	if s.pendingDone == nil {
		done := make(chan struct{})
		s.pendingDone = done
		go func() {
			s.pendingMB, s.pendingErr = s.reader.ReadMultiBuffer()
			close(done)
		}()
	}

	// Non-blocking poll if a previously started read already finished.
	select {
	case <-s.pendingDone:
		mb, err := s.pendingMB, s.pendingErr
		s.pendingDone = nil
		s.pendingMB = nil
		s.pendingErr = nil
		return s.finishRead(mb, err)
	default:
	}

	if duration <= 0 {
		return nil, buf.ErrReadTimeout
	}

	timer := time.NewTimer(duration)
	defer timer.Stop()
	select {
	case <-s.pendingDone:
		mb, err := s.pendingMB, s.pendingErr
		s.pendingDone = nil
		s.pendingMB = nil
		s.pendingErr = nil
		return s.finishRead(mb, err)
	case <-timer.C:
		return nil, buf.ErrReadTimeout
	}
}

const (
	responsePending = iota
	responseStarted
	responseClosed
)

func (w *tcpStreamWriter) WriteMultiBuffer(mb buf.MultiBuffer) error {
	s := w.stream
	if mb.IsEmpty() {
		buf.ReleaseMulti(mb)
		return nil
	}
	if s.response.Load() != responseStarted && !s.response.CompareAndSwap(responsePending, responseStarted) {
		buf.ReleaseMulti(mb)
		return io.ErrClosedPipe
	}
	s.timer.Update()
	return s.writer.WriteMultiBuffer(mb)
}

func (w *tcpStreamWriter) Close() error {
	s := w.stream
	// An outbound can close while its first write is blocked. Only send an
	// empty response header if no write has taken ownership of the header.
	state := s.response.Swap(responseClosed)
	if state == responseClosed {
		return nil
	}
	defer s.timer.SetTimeout(s.timeouts.UplinkOnly)
	if state == responsePending {
		return s.writer.Close()
	}
	return nil
}
