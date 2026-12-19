package shadowsocks_2022_test

import (
	"context"
	"io"
	gonet "net"
	"testing"
	"testing/synctest"
	"time"

	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/log"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/protocol"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/features/policy"
	. "github.com/xtls/xray-core/proxy/shadowsocks_2022"
	"github.com/xtls/xray-core/transport"
)

type directDispatcher struct {
	dummyDispatcher
	handle func(context.Context, net.Destination, *transport.Link) error
}

func (d *directDispatcher) DispatchLink(ctx context.Context, dest net.Destination, link *transport.Link) error {
	return d.handle(ctx, dest, link)
}

func TestDirectTCP(t *testing.T) {
	method, _ := GetCipherMethod(MethodAES128GCM)
	for _, multi := range []bool{false, true} {
		ctx := newTestContext()
		key := generateRandomKey(16)
		psk, err := ParseKey(key, 16)
		common.Must(err)
		keys := [][]byte{psk}
		client, server := gonet.Pipe()
		defer client.Close()
		common.Must(client.SetDeadline(time.Now().Add(3 * time.Second)))
		done := make(chan error, 1)
		dispatch := &directDispatcher{handle: func(ctx context.Context, dest net.Destination, link *transport.Link) error {
			if dest != net.TCPDestination(net.LocalHostIP, 443) || session.InboundFromContext(ctx).User.Email != "user@example.org" {
				t.Error("destination or authenticated user changed")
			}
			for _, want := range []string{"early", "body"} {
				mb, err := link.Reader.ReadMultiBuffer()
				if err != nil || mb.String() != want {
					t.Errorf("read %q, %v, want %q", mb.String(), err, want)
				}
				buf.ReleaseMulti(mb)
			}
			return common.Close(link.Writer)
		}}
		if multi {
			master := generateRandomKey(16)
			masterPSK, err := ParseKey(master, 16)
			common.Must(err)
			keys = [][]byte{masterPSK, psk}
			in, err := NewMultiServer(ctx, &MultiUserServerConfig{Method: method.Name, Key: master})
			common.Must(err)
			common.Must(in.AddUser(ctx, &protocol.MemoryUser{Email: "user@example.org", Account: &MemoryAccount{Key: psk}}))
			go func() { done <- in.Process(ctx, net.Network_TCP, server, dispatch) }()
		} else {
			in, err := NewServer(ctx, &ServerConfig{Method: method.Name, Key: key, Email: "user@example.org"})
			common.Must(err)
			go func() { done <- in.Process(ctx, net.Network_TCP, server, dispatch) }()
		}
		salt := make([]byte, 16)
		body, err := WriteTCPRequest(client, method, keys, net.TCPDestination(net.LocalHostIP, 443), salt, []byte("early"))
		if err != nil {
			t.Fatal(err)
		}
		if err := body.WriteMultiBuffer(buf.MergeBytes(nil, []byte("body"))); err != nil {
			t.Fatalf("multi=%v, write: %v", multi, err)
		}
		reply, err := ReadTCPResponse(client, method, psk, salt)
		if err != nil {
			t.Fatal(err)
		}
		if err := <-done; err != nil {
			t.Fatal(err)
		}
		if _, err := reply.ReadMultiBuffer(); err != io.EOF {
			t.Fatalf("expected empty response, got %v", err)
		}
	}
}

func TestDirectTCPTimeout(t *testing.T) {
	defer log.ReplaceWithSeverityLogger(log.GetSeverity())
	log.ReplaceWithSeverityLogger(log.Severity_Warning)
	method, _ := GetCipherMethod(MethodAES128GCM)
	key := generateRandomKey(16)
	psk, err := ParseKey(key, 16)
	common.Must(err)
	ctx := newTestContext()
	in, err := NewServer(ctx, &ServerConfig{Method: method.Name, Key: key})
	common.Must(err)
	for i, test := range []string{"idle", "request EOF", "blocked response", "cancel"} {
		t.Run(test, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				client, server := gonet.Pipe()
				defer client.Close()
				ctx, cancel := context.WithCancel(ctx)
				defer cancel()
				go func() {
					salt := [16]byte{byte(i)}
					_, err := WriteTCPRequest(client, method, [][]byte{psk}, net.TCPDestination(net.LocalHostIP, 443), salt[:], nil)
					common.Must(err)
					if test == "request EOF" {
						client.Close()
					}
				}()
				dispatch := &directDispatcher{handle: func(ctx context.Context, _ net.Destination, link *transport.Link) error {
					start := time.Now()
					timeouts := policy.SessionDefault().Timeouts
					want := timeouts.ConnectionIdle
					switch test {
					case "blocked response":
						done := make(chan error, 1)
						go func() { done <- link.Writer.WriteMultiBuffer(buf.MergeBytes(nil, []byte("reply"))) }()
						synctest.Wait()
						common.Must(common.Close(link.Writer))
						want = timeouts.UplinkOnly
						if <-done == nil {
							t.Error("blocked write succeeded")
						}
					case "request EOF":
						if _, err := link.Reader.ReadMultiBuffer(); err != io.EOF {
							t.Fatalf("request EOF: %v", err)
						}
						want = timeouts.DownlinkOnly
					default:
						if test == "cancel" {
							want = time.Second
							time.AfterFunc(want, cancel)
						}
						if _, err := link.Reader.ReadMultiBuffer(); err == nil {
							t.Error("blocked read succeeded")
						}
					}
					<-ctx.Done()
					if elapsed := time.Since(start); elapsed != want {
						t.Errorf("canceled after %v, want %v", elapsed, want)
					}
					return nil
				}}
				common.Must(in.Process(ctx, net.Network_TCP, server, dispatch))
			})
		})
	}
}
