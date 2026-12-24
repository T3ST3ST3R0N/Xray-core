package shadowsocks_2022_test

import (
	"bytes"
	"context"
	"fmt"
	"io"
	gonet "net"
	"runtime"
	"testing"
	"testing/synctest"
	"time"

	"github.com/xtls/xray-core/app/dispatcher"
	"github.com/xtls/xray-core/app/policy"
	"github.com/xtls/xray-core/app/stats"
	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/log"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/protocol"
	"github.com/xtls/xray-core/common/session"
	core "github.com/xtls/xray-core/core/runtime"
	. "github.com/xtls/xray-core/proxy/shadowsocks_2022"
)

type directDispatcher struct {
	dummyDispatcher
	handle func(context.Context, net.Destination, *buf.Link) error
}

func (d *directDispatcher) DispatchLink(ctx context.Context, dest net.Destination, link *buf.Link) error {
	return d.handle(ctx, dest, link)
}

func TestDirectTCP(t *testing.T) {
	method, _ := GetCipherMethod(MethodAES128GCM)
	for _, multi := range []bool{false, true} {
		ctx := newTestContext(t)
		key := generateRandomKey(16)
		psk, err := ParseKey(key, 16)
		common.Must(err)
		keys := [][]byte{psk}
		client, server := gonet.Pipe()
		defer client.Close()
		common.Must(client.SetDeadline(time.Now().Add(3 * time.Second)))
		done := make(chan error, 1)
		dispatch := &directDispatcher{handle: func(ctx context.Context, dest net.Destination, link *buf.Link) error {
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
	// synctest: no Done channel from outside the bubble
	ctx := context.WithoutCancel(newTestContext(t))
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
				dispatch := &directDispatcher{handle: func(ctx context.Context, _ net.Destination, link *buf.Link) error {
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

func newStatsManagers(t testing.TB) (*policy.Instance, *stats.Instance) {
	t.Helper()
	pm, err := policy.New(context.Background(), &policy.Config{
		Level: map[uint32]*policy.Policy{
			0: {
				Stats: &policy.Policy_Stats{
					UserUplink:   true,
					UserDownlink: true,
				},
			},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	sm, err := stats.NewManager(context.Background(), &stats.Config{})
	if err != nil {
		t.Fatal(err)
	}
	return pm, sm
}

func TestDirectTCPWrapLinkNativeReader(t *testing.T) {
	defer log.ReplaceWithSeverityLogger(log.GetSeverity())
	log.ReplaceWithSeverityLogger(log.Severity_Warning)

	method, _ := GetCipherMethod(MethodAES128GCM)
	key := generateRandomKey(16)
	psk, err := ParseKey(key, 16)
	common.Must(err)

	ctx := newTestContext(t)
	in, err := NewServer(ctx, &ServerConfig{Method: method.Name, Key: key, Email: "native@example.org"})
	common.Must(err)
	pm, sm := newStatsManagers(t)

	client, server := gonet.Pipe()
	defer client.Close()
	common.Must(client.SetDeadline(time.Now().Add(3 * time.Second)))

	done := make(chan error, 1)
	dispatch := &directDispatcher{handle: func(ctx context.Context, _ net.Destination, link *buf.Link) error {
		origReader := link.Reader
		if _, isInterruptible := link.Writer.(common.Interruptible); isInterruptible {
			t.Errorf("unwrapped writer %T unexpectedly implements common.Interruptible", link.Writer)
		}
		wrapped := dispatcher.WrapLink(ctx, pm, sm, link)
		if _, isWrapper := wrapped.Reader.(*buf.TimeoutWrapperReader); isWrapper {
			t.Errorf("WrapLink wrapped tcpStream in *buf.TimeoutWrapperReader")
		}
		if wrapped.Reader != origReader {
			t.Errorf("WrapLink replaced nativeReader %T with %T", origReader, wrapped.Reader)
		}
		tr, ok := wrapped.Reader.(buf.TimeoutReader)
		if !ok {
			t.Fatalf("wrapped reader %T does not implement buf.TimeoutReader", wrapped.Reader)
		}
		if _, ok := wrapped.Reader.(common.Interruptible); !ok {
			t.Fatalf("wrapped reader %T does not implement common.Interruptible", wrapped.Reader)
		}

		mb, err := tr.ReadMultiBufferTimeout(200 * time.Millisecond)
		if err != nil || mb.String() != "early-wrap" {
			t.Errorf("early sniff read %q, %v; want %q", mb.String(), err, "early-wrap")
		}
		buf.ReleaseMulti(mb)

		mb, err = tr.ReadMultiBuffer()
		if err != nil || mb.String() != "trailing-body" {
			t.Errorf("trailing read %q, %v; want %q", mb.String(), err, "trailing-body")
		}
		buf.ReleaseMulti(mb)
		return common.Close(wrapped.Writer)
	}}

	go func() { done <- in.Process(ctx, net.Network_TCP, server, dispatch) }()

	salt := make([]byte, 16)
	salt[0] = 1
	body, err := WriteTCPRequest(client, method, [][]byte{psk}, net.TCPDestination(net.LocalHostIP, 443), salt, []byte("early-wrap"))
	if err != nil {
		t.Fatal(err)
	}
	if err := body.WriteMultiBuffer(buf.MergeBytes(nil, []byte("trailing-body"))); err != nil {
		t.Fatal(err)
	}
	reply, err := ReadTCPResponse(client, method, psk, salt)
	if err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if _, err := reply.ReadMultiBuffer(); err != io.EOF {
		t.Fatalf("expected EOF, got %v", err)
	}

	c := sm.GetCounter("user>>>native@example.org>>>traffic>>>uplink")
	if c == nil {
		t.Fatal("uplink counter not registered")
	}
	wantBytes := int64(len("early-wrap") + len("trailing-body"))
	if got := c.Value(); got != wantBytes {
		t.Fatalf("uplink counter = %d, want %d", got, wantBytes)
	}
}

// settledGoroutines waits for the goroutine count to fall to limit and returns
// it, or what it is after 100 ms. One high reading proves nothing: while the GC
// frees their stacks, the runtime counts finished goroutines as running.
func settledGoroutines(limit int) int {
	n := runtime.NumGoroutine()
	for i := 0; n > limit && i < 100; i++ {
		time.Sleep(time.Millisecond)
		n = runtime.NumGoroutine()
	}
	return n
}

func TestDirectTCPEarlyDataSniffSyncNoGoroutineLeak(t *testing.T) {
	defer log.ReplaceWithSeverityLogger(log.GetSeverity())
	log.ReplaceWithSeverityLogger(log.Severity_Warning)

	method, _ := GetCipherMethod(MethodAES128GCM)
	key := generateRandomKey(16)
	psk, err := ParseKey(key, 16)
	common.Must(err)

	ctx := newTestContext(t)
	in, err := NewServer(ctx, &ServerConfig{Method: method.Name, Key: key, Email: "early@example.org"})
	common.Must(err)
	pm, sm := newStatsManagers(t)

	// Warm up one connection so runtime/pool goroutines stabilize.
	runConn := func(saltByte byte, early, chunk1, chunk2 string) {
		client, server := gonet.Pipe()
		defer client.Close()
		common.Must(client.SetDeadline(time.Now().Add(3 * time.Second)))

		done := make(chan error, 1)
		dispatch := &directDispatcher{handle: func(ctx context.Context, _ net.Destination, link *buf.Link) error {
			wrapped := dispatcher.WrapLink(ctx, pm, sm, link)
			tr := wrapped.Reader.(buf.TimeoutReader)

			// 5s timeout would visibly leak a goroutine if a sleeping timer goroutine were spawned.
			before := runtime.NumGoroutine()
			mb, err := tr.ReadMultiBufferTimeout(5 * time.Second)
			after := settledGoroutines(before)
			if err != nil || mb.String() != early {
				t.Errorf("early read = %q, %v; want %q", mb.String(), err, early)
			}
			buf.ReleaseMulti(mb)
			if after > before {
				t.Errorf("synchronous EarlyData sniff grew goroutines from %d to %d", before, after)
			}

			var got string
			want := chunk1 + chunk2
			for len(got) < len(want) {
				mb, err := tr.ReadMultiBuffer()
				if err != nil {
					t.Errorf("trailing read failed after %d bytes: %v", len(got), err)
					break
				}
				got += mb.String()
				buf.ReleaseMulti(mb)
			}
			if got != want {
				t.Errorf("trailing payload = %q, want %q", got, want)
			}
			return common.Close(wrapped.Writer)
		}}

		go func() { done <- in.Process(ctx, net.Network_TCP, server, dispatch) }()

		var salt [16]byte
		salt[0] = saltByte
		body, err := WriteTCPRequest(client, method, [][]byte{psk}, net.TCPDestination(net.LocalHostIP, 443), salt[:], []byte(early))
		if err != nil {
			t.Fatal(err)
		}
		if err := body.WriteMultiBuffer(buf.MergeBytes(nil, []byte(chunk1))); err != nil {
			t.Fatal(err)
		}
		if err := body.WriteMultiBuffer(buf.MergeBytes(nil, []byte(chunk2))); err != nil {
			t.Fatal(err)
		}
		reply, err := ReadTCPResponse(client, method, psk, salt[:])
		if err != nil {
			t.Fatal(err)
		}
		if err := <-done; err != nil {
			t.Fatal(err)
		}
		if _, err := reply.ReadMultiBuffer(); err != io.EOF {
			t.Fatalf("expected EOF, got %v", err)
		}
	}

	runConn(1, "warmup-early", "chunk-a", "chunk-b")
	baseGoroutines := runtime.NumGoroutine()

	const iterations = 40
	var wantTotal int64 = int64(len("warmup-early") + len("chunk-a") + len("chunk-b"))
	for i := range iterations {
		early := fmt.Sprintf("early-payload-%03d", i)
		c1 := fmt.Sprintf("chunk1-%03d", i)
		c2 := fmt.Sprintf("chunk2-%03d", i)
		runConn(byte(i+2), early, c1, c2)
		wantTotal += int64(len(early) + len(c1) + len(c2))
	}

	if now := settledGoroutines(baseGoroutines + 4); now > baseGoroutines+4 {
		t.Fatalf("goroutines grew by %d after %d EarlyData sniffs (base=%d, now=%d)", now-baseGoroutines, iterations, baseGoroutines, now)
	}

	c := sm.GetCounter("user>>>early@example.org>>>traffic>>>uplink")
	if c == nil || c.Value() != wantTotal {
		t.Fatalf("uplink counter = %v, want %d", c, wantTotal)
	}
}

func TestDirectTCPSniffTimeoutThenDelayedData(t *testing.T) {
	defer log.ReplaceWithSeverityLogger(log.GetSeverity())
	log.ReplaceWithSeverityLogger(log.Severity_Warning)

	method, _ := GetCipherMethod(MethodAES128GCM)
	key := generateRandomKey(16)
	psk, err := ParseKey(key, 16)
	common.Must(err)

	// synctest: no Done channel from outside the bubble
	ctx := context.WithoutCancel(newTestContext(t))
	in, err := NewServer(ctx, &ServerConfig{Method: method.Name, Key: key, Email: "delayed@example.org"})
	common.Must(err)
	pm, sm := newStatsManagers(t)

	synctest.Test(t, func(t *testing.T) {
		client, server := gonet.Pipe()
		defer client.Close()

		writeDelayed := make(chan struct{})
		clientErr := make(chan error, 1)
		go func() {
			var salt [16]byte
			salt[0] = 0x42
			body, err := WriteTCPRequest(client, method, [][]byte{psk}, net.TCPDestination(net.LocalHostIP, 443), salt[:], nil)
			if err != nil {
				clientErr <- err
				return
			}
			<-writeDelayed
			if err := body.WriteMultiBuffer(buf.MergeBytes(nil, []byte("first-delayed-chunk"))); err != nil {
				clientErr <- err
				return
			}
			if err := body.WriteMultiBuffer(buf.MergeBytes(nil, []byte("second-delayed-chunk"))); err != nil {
				clientErr <- err
				return
			}
			reply, err := ReadTCPResponse(client, method, psk, salt[:])
			if err != nil {
				clientErr <- err
				return
			}
			if _, err := reply.ReadMultiBuffer(); err != io.EOF {
				clientErr <- fmt.Errorf("expected EOF, got %v", err)
				return
			}
			clientErr <- nil
		}()

		dispatch := &directDispatcher{handle: func(ctx context.Context, _ net.Destination, link *buf.Link) error {
			wrapped := dispatcher.WrapLink(ctx, pm, sm, link)
			tr := wrapped.Reader.(buf.TimeoutReader)

			// First sniff times out without corrupting AEAD stream state.
			if mb, err := tr.ReadMultiBufferTimeout(200 * time.Millisecond); err != buf.ErrReadTimeout || !mb.IsEmpty() {
				t.Fatalf("first timeout read = (%q, %v), want (empty, ErrReadTimeout)", mb.String(), err)
			}
			// Second zero-duration timeout reuses the same pending goroutine.
			if mb, err := tr.ReadMultiBufferTimeout(0); err != buf.ErrReadTimeout || !mb.IsEmpty() {
				t.Fatalf("zero timeout read = (%q, %v), want (empty, ErrReadTimeout)", mb.String(), err)
			}

			// Now client sends two encrypted chunks after the sniff timeout.
			close(writeDelayed)

			want := "first-delayed-chunksecond-delayed-chunk"
			var got string
			for len(got) < len(want) {
				mb, err := tr.ReadMultiBuffer()
				if err != nil {
					t.Fatalf("ReadMultiBuffer after timeout failed: %v", err)
				}
				got += mb.String()
				buf.ReleaseMulti(mb)
			}
			if got != want {
				t.Fatalf("got %q, want %q", got, want)
			}
			return common.Close(wrapped.Writer)
		}}

		if err := in.Process(ctx, net.Network_TCP, server, dispatch); err != nil {
			t.Fatal(err)
		}
		if err := <-clientErr; err != nil {
			t.Fatal(err)
		}
	})

	c := sm.GetCounter("user>>>delayed@example.org>>>traffic>>>uplink")
	wantBytes := int64(len("first-delayed-chunk") + len("second-delayed-chunk"))
	if c == nil || c.Value() != wantBytes {
		t.Fatalf("uplink counter = %v, want %d", c, wantBytes)
	}
}

func TestDirectTCPSniffTimeoutThenCancelNoLeak(t *testing.T) {
	defer log.ReplaceWithSeverityLogger(log.GetSeverity())
	log.ReplaceWithSeverityLogger(log.Severity_Warning)

	method, _ := GetCipherMethod(MethodAES128GCM)
	key := generateRandomKey(16)
	psk, err := ParseKey(key, 16)
	common.Must(err)

	// synctest: no Done channel from outside the bubble
	ctx := context.WithoutCancel(newTestContext(t))
	in, err := NewServer(ctx, &ServerConfig{Method: method.Name, Key: key, Email: "cancel@example.org"})
	common.Must(err)
	pm, sm := newStatsManagers(t)

	// synctest.Test fails if any goroutine spawned inside the bubble is still running on exit.
	synctest.Test(t, func(t *testing.T) {
		client, server := gonet.Pipe()
		defer client.Close()

		go func() {
			var salt [16]byte
			salt[0] = 0x77
			_, err := WriteTCPRequest(client, method, [][]byte{psk}, net.TCPDestination(net.LocalHostIP, 443), salt[:], nil)
			common.Must(err)
		}()

		dispatch := &directDispatcher{handle: func(ctx context.Context, _ net.Destination, link *buf.Link) error {
			wrapped := dispatcher.WrapLink(ctx, pm, sm, link)
			tr := wrapped.Reader.(buf.TimeoutReader)
			if _, err := tr.ReadMultiBufferTimeout(200 * time.Millisecond); err != buf.ErrReadTimeout {
				t.Fatalf("expected ErrReadTimeout, got %v", err)
			}
			// Return without calling ReadMultiBuffer again; dispatchTCP must interrupt and drain pending read.
			common.Interrupt(wrapped.Reader)
			return nil
		}}

		if err := in.Process(ctx, net.Network_TCP, server, dispatch); err != nil {
			t.Fatal(err)
		}
	})
}

func TestDirectTCPSniffEarlyDataWithTrailingWireChunks(t *testing.T) {
	defer log.ReplaceWithSeverityLogger(log.GetSeverity())
	log.ReplaceWithSeverityLogger(log.Severity_Warning)

	method, _ := GetCipherMethod(MethodAES128GCM)
	key := generateRandomKey(16)
	psk, err := ParseKey(key, 16)
	common.Must(err)

	ctx := newTestContext(t)
	in, err := NewServer(ctx, &ServerConfig{Method: method.Name, Key: key, Email: "coalesced@example.org"})
	common.Must(err)
	pm, sm := newStatsManagers(t)

	// Build a single byte stream containing: handshake header + EarlyData + 2 encrypted body chunks.
	// This verifies that reading the variable header via aheadReader does not drop trailing
	// encrypted bytes already coalesced in the same TCP segment, and that EarlyData is handed
	// out first via ReadMultiBufferTimeout before decrypting the trailing chunks.
	var wire bytes.Buffer
	var salt [16]byte
	salt[0] = 0x99
	body, err := WriteTCPRequest(&wire, method, [][]byte{psk}, net.TCPDestination(net.LocalHostIP, 443), salt[:], []byte("early-segment"))
	if err != nil {
		t.Fatal(err)
	}
	if err := body.WriteMultiBuffer(buf.MergeBytes(nil, []byte("chunk-one"))); err != nil {
		t.Fatal(err)
	}
	if err := body.WriteMultiBuffer(buf.MergeBytes(nil, []byte("chunk-two"))); err != nil {
		t.Fatal(err)
	}

	conn := &memConn{Reader: bytes.NewReader(wire.Bytes())}
	dispatch := &directDispatcher{handle: func(ctx context.Context, _ net.Destination, link *buf.Link) error {
		wrapped := dispatcher.WrapLink(ctx, pm, sm, link)
		tr := wrapped.Reader.(buf.TimeoutReader)

		mb, err := tr.ReadMultiBufferTimeout(200 * time.Millisecond)
		if err != nil || mb.String() != "early-segment" {
			t.Fatalf("first sniff = (%q, %v), want (%q, nil)", mb.String(), err, "early-segment")
		}
		buf.ReleaseMulti(mb)

		var got string
		for {
			mb, err := tr.ReadMultiBuffer()
			if len(mb) > 0 {
				got += mb.String()
				buf.ReleaseMulti(mb)
			}
			if err == io.EOF {
				break
			}
			if err != nil {
				t.Fatalf("trailing read error: %v", err)
			}
		}
		if got != "chunk-onechunk-two" {
			t.Fatalf("trailing payload = %q, want %q", got, "chunk-onechunk-two")
		}
		return common.Close(wrapped.Writer)
	}}

	if err := in.Process(ctx, net.Network_TCP, conn, dispatch); err != nil {
		t.Fatal(err)
	}

	c := sm.GetCounter("user>>>coalesced@example.org>>>traffic>>>uplink")
	want := int64(len("early-segment") + len("chunk-one") + len("chunk-two"))
	if c == nil || c.Value() != want {
		t.Fatalf("uplink counter = %v, want %d", c, want)
	}
}

func BenchmarkDirectTCPWrapLinkEarlyDataSniff(b *testing.B) {
	defer log.ReplaceWithSeverityLogger(log.GetSeverity())
	log.ReplaceWithSeverityLogger(log.Severity_Warning)

	method, _ := GetCipherMethod(MethodAES128GCM)
	key := generateRandomKey(16)
	psk, err := ParseKey(key, 16)
	common.Must(err)

	instance := core.NewInstance(context.Background())
	instance.Policy = new(policy.Instance)
	b.Cleanup(func() { instance.Close() })
	ctx := session.ContextWithInbound(instance.Ctx, &session.Inbound{})
	pm, sm := newStatsManagers(b)
	early := []byte("GET / HTTP/1.1\r\nHost: example.com\r\n\r\n")
	dest := net.TCPDestination(net.LocalHostIP, 443)

	b.Run("WrapLinkAndSniff", func(b *testing.B) {
		in, err := NewServer(ctx, &ServerConfig{Method: method.Name, Key: key, Email: "bench@example.org"})
		common.Must(err)
		var salt [16]byte
		var seq uint64
		var wire bytes.Buffer
		b.ReportAllocs()
		b.ResetTimer()
		for range b.N {
			b.StopTimer()
			seq++
			salt[0] = byte(seq)
			salt[1] = byte(seq >> 8)
			salt[2] = byte(seq >> 16)
			salt[3] = byte(seq >> 24)
			salt[4] = byte(seq >> 32)
			salt[5] = byte(seq >> 40)
			salt[6] = byte(seq >> 48)
			salt[7] = byte(seq >> 56)
			wire.Reset()
			if _, err := WriteTCPRequest(&wire, method, [][]byte{psk}, dest, salt[:], early); err != nil {
				b.Fatal(err)
			}
			conn := &memConn{Reader: bytes.NewReader(wire.Bytes())}
			dispatch := &directDispatcher{handle: func(ctx context.Context, _ net.Destination, link *buf.Link) error {
				b.StartTimer()
				wrapped := dispatcher.WrapLink(ctx, pm, sm, link)
				tr := wrapped.Reader.(buf.TimeoutReader)
				mb, err := tr.ReadMultiBufferTimeout(200 * time.Millisecond)
				b.StopTimer()
				if err != nil {
					return err
				}
				buf.ReleaseMulti(mb)
				return nil
			}}
			if err := in.Process(ctx, net.Network_TCP, conn, dispatch); err != nil {
				b.Fatal(err)
			}
		}
		b.StartTimer()
	})
}

type memConn struct {
	*bytes.Reader
}

func (c *memConn) Write(p []byte) (int, error) { return len(p), nil }
func (c *memConn) Close() error                { return nil }
func (c *memConn) LocalAddr() gonet.Addr {
	return &gonet.TCPAddr{IP: gonet.IPv4(127, 0, 0, 1), Port: 1080}
}

func (c *memConn) RemoteAddr() gonet.Addr {
	return &gonet.TCPAddr{IP: gonet.IPv4(127, 0, 0, 1), Port: 12345}
}
func (c *memConn) SetDeadline(time.Time) error      { return nil }
func (c *memConn) SetReadDeadline(time.Time) error  { return nil }
func (c *memConn) SetWriteDeadline(time.Time) error { return nil }
