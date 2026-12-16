package shadowsocks_2022_test

import (
	"bytes"
	"context"
	gonet "net"
	"testing"
	"testing/synctest"
	"time"

	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/log"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/session"
	. "github.com/xtls/xray-core/proxy/shadowsocks_2022"
	"github.com/xtls/xray-core/transport"
	"github.com/xtls/xray-core/transport/internet"
	"github.com/xtls/xray-core/transport/internet/stat"
	"github.com/xtls/xray-core/transport/pipe"
)

type pipeDialer struct {
	internet.Dialer
	conn gonet.Conn
}

func (d pipeDialer) Dial(context.Context, net.Destination) (stat.Connection, error) {
	return d.conn, nil
}

// With TCP Fast Open only the client's first write goes into the SYN, so the payload has to be in it.
func TestFastOpenFirstWrite(t *testing.T) {
	const payloadDelay = 5 * time.Millisecond
	const synRoom = 1280 - 60 - 40 // MTU 1280 less the IPv6 and TCP headers and the TCP options

	log.ReplaceWithSeverityLogger(log.Severity_Warning) // an info line would start the logger inside synctest and block it
	key := generateRandomKey(16)
	method, err := GetCipherMethod(MethodAES128GCM)
	common.Must(err)
	psk, err := ParseKey(key, 16)
	common.Must(err)

	for _, test := range []struct {
		name     string
		tfo      int32
		payload  []byte
		sentAt   time.Duration
		inHeader []byte
	}{
		{"on", 256, bytes.Repeat([]byte{1}, 517), payloadDelay, bytes.Repeat([]byte{1}, 517)},
		{"on, server speaks first", 256, nil, 100 * time.Millisecond, nil},
		{"off", 0, bytes.Repeat([]byte{1}, 517), 0, nil},
	} {
		t.Run(test.name, func(t *testing.T) {
			ctx := session.ContextWithOutbounds(newTestContext(), []*session.Outbound{{Target: net.TCPDestination(net.DomainAddress("example.com"), 443)}})
			ctx = session.ContextWithStreamSettings(ctx, &internet.MemoryStreamConfig{SocketSettings: &internet.SocketConfig{Tfo: test.tfo}})
			client, err := NewClient(ctx, &ClientConfig{Address: net.NewIPOrDomain(net.LocalHostIP), Port: 1, Method: MethodAES128GCM, Key: key})
			common.Must(err)

			for range 50 { // the padding is random
				synctest.Test(t, func(t *testing.T) {
					conn, server := gonet.Pipe()
					uplink, app := pipe.New(pipe.WithoutSizeLimit())
					_, downlink := pipe.New(pipe.WithoutSizeLimit())
					go client.Process(ctx, &transport.Link{Reader: &buf.TimeoutWrapperReader{Reader: uplink}, Writer: downlink}, pipeDialer{conn: conn})
					go func() {
						time.Sleep(payloadDelay)
						app.WriteMultiBuffer(buf.MergeBytes(nil, test.payload))
					}()
					defer func() {
						app.Close()
						server.Close()
						time.Sleep(time.Second) // the fake clock stops with this goroutine
					}()

					start := time.Now()
					first := make([]byte, buf.Size)
					n, err := server.Read(first) // one Read returns one Write
					common.Must(err)
					if sentAt := time.Since(start); sentAt != test.sentAt {
						t.Fatalf("header sent after %v, want %v", sentAt, test.sentAt)
					}
					if n > synRoom {
						t.Fatalf("the first write has %d bytes, more than the %d that fit in a SYN", n, synRoom)
					}

					aead, err := method.NewAEAD(DeriveSessionSubKey(psk, first[:16], 16))
					common.Must(err)
					fixed, rest := first[16:][:RequestHeaderFixedChunkLength+AEADTagSize], first[16+RequestHeaderFixedChunkLength+AEADTagSize:n]
					header, err := ReadClientRequestHeaderWithFixed(NewStreamReader(bytes.NewReader(rest), aead), fixed)
					common.Must(err)
					if !bytes.Equal(header.EarlyData, test.inHeader) {
						t.Fatalf("%d payload bytes in the first write, want %d", len(header.EarlyData), len(test.inHeader))
					}
				})
			}
		})
	}
}
