package wireguard

import (
	"os"

	"github.com/xtls/xray-core/common/bytespool"
	xtun "github.com/xtls/xray-core/proxy/tun"
)

// netTunPackets is one packet of the stack, or the ones that a TCP segment was split into, one after the other:
// each has size bytes, only the last may have less
type netTunPackets struct {
	// b is from bytespool, and what of it is not read yet is between start and end
	b          []byte
	start, end int
	size       int
}

// Read implements tun.Device. It takes what is there already up to len(bufs), for the bind to send it in one batch,
// and waits only when there is nothing
func (tun *netTun) Read(bufs [][]byte, sizes []int, offset int) (int, error) {
	for n := range bufs {
		if tun.pending == nil {
			select {
			case tun.pending = <-tun.packets:
			default:
				if n > 0 {
					return n, nil
				}
				select {
				case tun.pending = <-tun.packets:
				case <-tun.closed:
					return 0, os.ErrClosed
				}
			}
		}
		next := tun.pending
		end := min(next.start+next.size, next.end)
		sizes[n] = copy(bufs[n][offset:], next.b[next.start:end])
		if next.start = end; end == next.end {
			bytespool.Free(next.b)
			tun.pending = nil
		}
	}
	return len(bufs), nil
}

// Segments implements the segmenter of proxy/tun: the stack hands over what it has of a connection in one segment
// instead of a packet at a time, so that it is encrypted and sent in one batch
func (tun *netTun) Segments() bool {
	return true
}

// ReadParts is not called, as ReadPacket
func (tun *netTun) ReadParts([][]byte) (int, error) {
	<-tun.closed
	return 0, os.ErrClosed
}

// WriteSegment takes a TCP segment that may be larger than the MTU and splits it
func (tun *netTun) WriteSegment(header []byte, payload [][]byte, mss int) error {
	size := 0
	for _, p := range payload {
		size += len(p)
	}
	b := bytespool.Alloc(int32(size + (size/mss+1)*len(header)))
	select {
	case tun.packets <- &netTunPackets{b: b, end: xtun.SplitSegment(b, header, payload, mss), size: len(header) + mss}:
		return nil
	case <-tun.closed:
		bytespool.Free(b)
		return os.ErrClosed
	}
}
