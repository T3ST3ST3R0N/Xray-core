package shadowsocks_2022

import (
	"context"
	"io"
	"sync/atomic"

	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/signal"
	"github.com/xtls/xray-core/features/policy"
	"github.com/xtls/xray-core/features/routing"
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
	defer context.AfterFunc(ctx, func() { conn.Close() })()

	reader.buffer, reader.cached = req.EarlyData, len(req.EarlyData)
	s := &tcpStream{reader: reader, writer: writer, timer: timer, timeouts: p.Timeouts}
	return dispatcher.DispatchLink(ctx, req.Destination, &transport.Link{Reader: s, Writer: s})
}

type tcpStream struct {
	reader   *StreamReader
	writer   *ServerStreamWriter
	timer    *signal.ActivityTimer
	timeouts policy.Timeout
	response atomic.Uint32
}

func (s *tcpStream) ReadMultiBuffer() (buf.MultiBuffer, error) {
	mb, err := s.reader.ReadMultiBuffer()
	if err == nil {
		s.timer.Update()
	} else if err == io.EOF {
		s.timer.SetTimeout(s.timeouts.DownlinkOnly)
	} else {
		s.timer.SetTimeout(0)
	}
	return mb, err
}

const (
	responsePending = iota
	responseStarted
	responseClosed
)

func (s *tcpStream) WriteMultiBuffer(mb buf.MultiBuffer) error {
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

func (s *tcpStream) Close() error {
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
