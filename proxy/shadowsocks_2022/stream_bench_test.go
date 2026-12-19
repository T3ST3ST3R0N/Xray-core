package shadowsocks_2022_test

import (
	"bytes"
	gonet "net"
	"strconv"
	"testing"

	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/buf"
	. "github.com/xtls/xray-core/proxy/shadowsocks_2022"
)

type countedConn struct {
	gonet.Conn
	reads int
}

func (c *countedConn) Read(p []byte) (int, error) {
	c.reads++
	return c.Conn.Read(p)
}

// BenchmarkStreamReader reads an upload that is always waiting in the socket. Official clients send chunks of 8192
// bytes, others up to 65535.
func BenchmarkStreamReader(b *testing.B) {
	method, err := GetCipherMethod(MethodAES128GCM)
	common.Must(err)
	aead, err := method.NewAEAD(make([]byte, method.KeySaltLength))
	common.Must(err)
	for _, size := range []int{100, 1400, 8192, 16384, 32768, MaxPacketSize} {
		b.Run(strconv.Itoa(size), func(b *testing.B) {
			total := int32(4 << 20 / size * size)
			var wire bytes.Buffer
			w := NewStreamWriter(&wire, aead)
			for range int(total) / size {
				common.Must(w.WriteChunk(make([]byte, size)))
			}

			listener, err := gonet.Listen("tcp", "127.0.0.1:0")
			common.Must(err)
			defer listener.Close()
			client, err := gonet.Dial("tcp", listener.Addr().String())
			common.Must(err)
			defer client.Close()
			server, err := listener.Accept()
			common.Must(err)
			defer server.Close()
			conn := &countedConn{Conn: server}

			uploads := make(chan struct{})
			defer close(uploads)
			go func() {
				for range uploads {
					_, _ = client.Write(wire.Bytes())
				}
			}()

			b.SetBytes(int64(total))
			b.ReportAllocs()
			for b.Loop() {
				uploads <- struct{}{}
				r := NewStreamReader(conn, aead)
				for left := total; left > 0; {
					mb, err := r.ReadMultiBuffer()
					common.Must(err)
					left -= mb.Len()
					buf.ReleaseMulti(mb)
				}
			}
			b.ReportMetric(float64(conn.reads)/float64(b.N)/(float64(total)/(1<<20)), "reads/MB")
		})
	}
}
