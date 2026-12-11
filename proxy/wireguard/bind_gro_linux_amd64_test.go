package wireguard

import (
	"net/netip"
	"testing"

	"golang.zx2c4.com/wireguard/conn"
)

func TestGROFrameOverflow(t *testing.T) {
	var segments [conn.IdealBatchSize]int
	first := netip.MustParseAddrPort("127.0.0.1:1")
	second := netip.MustParseAddrPort("127.0.0.1:2")
	read, pending := newGROReader(func(bufs [][]byte, sizes []int, addrs []netip.AddrPort) (int, error) {
		sizes[0] = copy(bufs[0], "abcde")
		sizes[1] = copy(bufs[1], "xyz")
		segments[0], segments[1] = 2, 1
		addrs[0], addrs[1] = first, second
		return 2, nil
	}, &segments)
	bufs, sizes, _ := benchmarkBuffers(2, 65535)
	addrs := make([]netip.AddrPort, 2)
	want := []string{"ab", "cd", "e", "x", "y", "z"}
	for i := 0; i < len(want); i += 2 {
		clear(bufs[0])
		clear(bufs[1])
		n, err := read(bufs, sizes, addrs)
		if err != nil || n != 2 {
			t.Fatalf("read returned %d, %v", n, err)
		}
		for j := range n {
			addr := first
			if i+j >= 3 {
				addr = second
			}
			if string(bufs[j][:sizes[j]]) != want[i+j] || addrs[j] != addr {
				t.Fatalf("packet %d: %q from %v", i+j, bufs[j][:sizes[j]], addrs[j])
			}
		}
		if pending() != (i+2 < len(want)) {
			t.Fatal("incorrect read readiness")
		}
	}
}
