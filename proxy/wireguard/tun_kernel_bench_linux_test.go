//go:build linux

package wireguard

import (
	"context"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/vishvananda/netlink"
	"golang.zx2c4.com/wireguard/tun"
)

// Run in a fresh network namespace with loopback up and CAP_NET_ADMIN.
func BenchmarkKernelWireGuardTCP(b *testing.B) {
	clientTUN, network, err := createKernelTun([]netip.Addr{netip.MustParseAddr("10.77.0.1")}, nil, 1420, "wg-bench")
	if err != nil {
		b.Fatal(err)
	}
	b.Cleanup(func() { clientTUN.Close() })
	link, err := netlink.LinkByName("wg-bench")
	if err != nil {
		b.Fatal(err)
	}
	_, peer, _ := net.ParseCIDR("10.77.0.2/32")
	if err := netlink.RouteAdd(&netlink.Route{LinkIndex: link.Attrs().Index, Dst: peer}); err != nil {
		b.Fatal(err)
	}
	accepted := make(chan net.Conn, 1)
	serverTUN, _, err := CreateNetTUN(b.Context(), []netip.Addr{netip.MustParseAddr("10.77.0.2")}, nil, 1420, benchmarkTCPHandler{accepted})
	if err != nil {
		b.Fatal(err)
	}
	b.Cleanup(func() { serverTUN.Close() })
	newBenchmarkWireGuardDevices(b, [2]tun.Device{clientTUN, serverTUN})
	ctx, cancel := context.WithTimeout(b.Context(), 10*time.Second)
	defer cancel()
	client, err := network.DialContextTCPAddrPort(ctx, netip.MustParseAddrPort("10.77.0.2:12345"))
	if err != nil {
		b.Fatal(err)
	}
	defer client.Close()
	select {
	case server := <-accepted:
		defer server.Close()
		b.Run("uplink", func(b *testing.B) { benchmarkTCPStream(b, client, server) })
		b.Run("downlink", func(b *testing.B) { benchmarkTCPStream(b, server, client) })
	case <-ctx.Done():
		b.Fatal(ctx.Err())
	}
}
