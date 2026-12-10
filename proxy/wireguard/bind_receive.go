package wireguard

import (
	"net"
	"net/netip"

	"golang.org/x/net/ipv6"
	"golang.zx2c4.com/wireguard/conn"
)

type batchRead func([][]byte, []int, []netip.AddrPort) (int, error)

func portableBatchRead(bc batchConn) batchRead {
	msgs := make([]ipv6.Message, conn.IdealBatchSize)
	for i := range msgs {
		msgs[i].Buffers = make(net.Buffers, 1)
	}
	return func(bufs [][]byte, sizes []int, addrs []netip.AddrPort) (int, error) {
		count := min(len(bufs), len(msgs))
		for i := range count {
			msgs[i].Buffers[0] = bufs[i]
		}
		n, err := bc.ReadBatch(msgs[:count], 0)
		for i := range count {
			msgs[i].Buffers[0] = nil
		}
		if err == nil {
			for i := range n {
				sizes[i] = msgs[i].N
				addrs[i] = msgs[i].Addr.(*net.UDPAddr).AddrPort()
			}
		}
		return n, err
	}
}
