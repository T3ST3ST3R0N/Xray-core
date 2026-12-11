package wireguard

import (
	"context"
	"io"
	"net"
	"net/netip"
	"os"
	"runtime"
	"runtime/debug"
	"strconv"
	"strings"
	"testing"
	"time"

	dnsapp "github.com/xtls/xray-core/app/dns"
	"github.com/xtls/xray-core/common/serial"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/third_party/wireguard/device"
	"github.com/xtls/xray-core/transport/internet"
)

func idleUsage(b *testing.B) (rss, heap, inuse, goroutines int64) {
	b.Helper()
	runtime.GC()
	debug.FreeOSMemory()
	data, err := os.ReadFile("/proc/self/statm")
	if err != nil {
		b.Fatal(err)
	}
	pages, err := strconv.ParseInt(strings.Fields(string(data))[1], 10, 64)
	if err != nil {
		b.Fatal(err)
	}
	var m runtime.MemStats
	runtime.ReadMemStats(&m)
	return pages * int64(os.Getpagesize()), int64(m.HeapAlloc), int64(m.HeapInuse), int64(runtime.NumGoroutine())
}

func BenchmarkIdleOutbounds50(b *testing.B) {
	for range b.N {
		benchmarkIdleOutbounds(b, false)
	}
}

// Run in a fresh network namespace with loopback up and CAP_NET_ADMIN.
func BenchmarkIdleKernelOutbounds50(b *testing.B) {
	if supported, err := KernelTunSupported(); !supported || err != nil {
		b.Fatal("kernel TUN requires CAP_NET_ADMIN")
	}
	for range b.N {
		benchmarkIdleOutbounds(b, true)
	}
}

func benchmarkIdleOutbounds(b *testing.B, kernel bool) {
	peerAddr := netip.MustParseAddr("10.77.0.1")
	if kernel {
		peerAddr = netip.MustParseAddr("fd77::1")
	}

	coreInstance, err := core.New(&core.Config{App: []*serial.TypedMessage{serial.ToTypedMessage(&dnsapp.Config{})}})
	if err != nil {
		b.Fatal(err)
	}
	defer coreInstance.Close()
	ctx := context.WithValue(b.Context(), core.XrayKey(1), coreInstance)
	ctx = session.ContextWithStreamSettings(ctx, &internet.MemoryStreamConfig{})
	ctx = session.ContextWithFullHandler(ctx, untagged{})

	accepted := make(chan net.Conn, 1)
	tdev, _, err := CreateNetTUN([]netip.Addr{peerAddr}, nil, 1420, benchmarkTCPHandler{accepted})
	if err != nil {
		b.Fatal(err)
	}
	socket := &bind{ctx: ctx, listenFunc: func(context.Context) (net.PacketConn, error) {
		return net.ListenPacket("udp4", "127.0.0.1:0")
	}}
	socket.batchEnabled.Store(true)
	peer := device.NewDevice(tdev, socket, device.NewLogger(device.LogLevelError, ""))
	defer peer.Close()
	private, public := testKey(b)
	if err := peer.IpcSet("private_key=" + private + "\n"); err != nil {
		b.Fatal(err)
	}
	if err := peer.Up(); err != nil {
		b.Fatal(err)
	}
	endpoint := socket.LocalAddr().String()
	rss0, heap0, inuse0, g0 := idleUsage(b)
	addr := peerAddr
	for i := range 50 {
		priv, pub := testKey(b)
		addr = addr.Next()
		if err := peer.IpcSet("public_key=" + pub + "\nallowed_ip=" + netip.PrefixFrom(addr, addr.BitLen()).String() + "\n"); err != nil {
			b.Fatal(err)
		}
		h, err := NewClient(ctx, &DeviceConfig{
			IsClient: true, NoKernelTun: !kernel, Mtu: 1420, SecretKey: priv, Endpoint: []string{addr.String()},
			Peers: []*PeerConfig{{PublicKey: public, Endpoint: endpoint, AllowedIps: []string{netip.PrefixFrom(peerAddr, peerAddr.BitLen()).String()}}},
		})
		if err != nil {
			b.Fatal(err)
		}
		defer h.Close()
		if err := h.up(ctx); err != nil {
			b.Fatal(err)
		}
		dialCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
		c, err := h.tnet.DialContextTCPAddrPort(dialCtx, netip.AddrPortFrom(peerAddr, 12345))
		cancel()
		if err != nil {
			b.Fatal(err)
		}
		select {
		case s := <-accepted:
			_, err = c.Write([]byte{42})
			var data [1]byte
			if err == nil {
				_, err = io.ReadFull(s, data[:])
			}
			s.Close()
			c.Close()
			if err != nil || data[0] != 42 {
				b.Fatalf("outbound %d payload: %v, %v", i, data, err)
			}
		case <-time.After(5 * time.Second):
			c.Close()
			b.Fatal("peer did not accept")
		}
	}
	time.Sleep(250 * time.Millisecond)
	rss, heap, inuse, g := idleUsage(b)
	b.ReportMetric(float64(rss-rss0)/(1<<20), "RSS-MiB")
	b.ReportMetric(float64(heap-heap0)/(1<<20), "live-heap-MiB")
	b.ReportMetric(float64(inuse-inuse0)/(1<<20), "heap-inuse-MiB")
	b.ReportMetric(float64(g-g0), "goroutines")
}
