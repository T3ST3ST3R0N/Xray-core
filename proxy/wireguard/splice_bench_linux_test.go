package wireguard

import (
	"io"
	"net"
	"testing"
	"time"

	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/common/signal"
	"github.com/xtls/xray-core/proxy"
	"golang.org/x/sys/unix"
)

func benchmarkTCPPair(b *testing.B) (*net.TCPConn, *net.TCPConn) {
	b.Helper()
	l, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		b.Fatal(err)
	}
	defer l.Close()
	c, err := net.DialTCP("tcp4", nil, l.Addr().(*net.TCPAddr))
	if err != nil {
		b.Fatal(err)
	}
	b.Cleanup(func() { c.Close() })
	s, err := l.AcceptTCP()
	if err != nil {
		b.Fatal(err)
	}
	b.Cleanup(func() { s.Close() })
	return c, s
}

func BenchmarkKernelTCPResponse(b *testing.B) {
	for _, path := range []string{"copy", "splice"} {
		b.Run(path, func(b *testing.B) {
			source, reader := benchmarkTCPPair(b)
			writer, sink := benchmarkTCPPair(b)
			ctx := session.ContextWithInbound(b.Context(), &session.Inbound{CanSpliceCopy: 1})
			ctx = session.ContextWithOutbounds(ctx, []*session.Outbound{{CanSpliceCopy: 1}})
			timer := signal.CancelAfterInactivity(ctx, func() {}, time.Hour)
			defer timer.SetTimeout(0)
			const size = 1 << 20
			total := int64(b.N) * size
			input := make([]byte, 64<<10)
			output := make([]byte, len(input))
			done := make(chan error, 2)
			cpu := func() int64 {
				var r unix.Rusage
				if err := unix.Getrusage(unix.RUSAGE_SELF, &r); err != nil {
					b.Fatal(err)
				}
				return r.Utime.Nano() + r.Stime.Nano()
			}
			b.SetBytes(size)
			b.ResetTimer()
			start := cpu()
			go func() {
				for left := total; left > 0; {
					n, err := source.Write(input)
					if err != nil {
						done <- err
						return
					}
					left -= int64(n)
				}
				done <- source.CloseWrite()
			}()
			go func() {
				for left := total; left > 0; {
					n, err := io.ReadFull(sink, output)
					if err != nil {
						done <- err
						return
					}
					left -= int64(n)
				}
				done <- nil
			}()
			var err error
			if path == "splice" {
				err = proxy.CopyRawConnIfExist(ctx, reader, writer, buf.NewWriter(writer), timer, nil)
			} else {
				err = buf.Copy(buf.NewReader(reader), buf.NewWriter(writer), buf.UpdateActivity(timer))
			}
			if err != nil {
				b.Fatal(err)
			}
			for range 2 {
				if err := <-done; err != nil {
					b.Fatal(err)
				}
			}
			elapsed := cpu() - start
			b.StopTimer()
			b.ReportMetric(float64(elapsed)/float64(total), "msCPU/MB")
		})
	}
}
