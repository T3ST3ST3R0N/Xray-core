package wireguard

import (
	"bytes"
	"net/netip"
	"sync"

	"golang.zx2c4.com/wireguard/conn"
)

// Short receive vectors still need room for one complete coalesced message.
var groBuffer = sync.Pool{New: func() any { return new([65535]byte) }}

type groFrame struct {
	data []byte
	size int
	addr netip.AddrPort
}

func newGROReader(read batchRead, segments *[conn.IdealBatchSize]int) (batchRead, func() bool) {
	var pending []groFrame
	return func(bufs [][]byte, sizes []int, addrs []netip.AddrPort) (int, error) {
		if len(pending) > 0 {
			n := 0
			for n < len(bufs) && len(pending) > 0 {
				frame := &pending[0]
				end := min(frame.size, len(frame.data))
				sizes[n] = copy(bufs[n], frame.data[:end])
				addrs[n] = frame.addr
				frame.data = frame.data[end:]
				if len(frame.data) == 0 {
					pending[0] = groFrame{}
					pending = pending[1:]
				}
				n++
			}
			return n, nil
		}

		input := bufs
		direct := true
		for _, b := range bufs {
			if len(b) < 65535 {
				buffer := groBuffer.Get().(*[65535]byte)
				defer groBuffer.Put(buffer)
				direct = false
				input = [][]byte{buffer[:]}
				break
			}
		}
		n, err := read(input, sizes, addrs)
		if err != nil {
			return 0, err
		}

		if direct {
			plain := true
			for _, seg := range segments[:n] {
				if seg != 0 {
					plain = false
					break
				}
			}
			if plain {
				return n, nil
			}
		}
		var starts [conn.IdealBatchSize]int
		total := 0
		for i := range n {
			size := segments[i]
			if size == 0 {
				size = max(sizes[i], 1)
				segments[i] = size
			}
			count := max(1, (sizes[i]+size-1)/size)
			starts[i] = total
			total += count
			if total > len(bufs) {
				offset := max(0, len(bufs)-starts[i]) * size
				data := bytes.Clone(input[i][offset:sizes[i]])
				pending = append(pending, groFrame{data: data, size: size, addr: addrs[i]})
			}
		}

		// Expand backwards so moving a segment never overwrites an unread frame.
		for i := n - 1; i >= 0; i-- {
			data, addr, seg := input[i][:sizes[i]], addrs[i], segments[i]
			count := max(1, (len(data)+seg-1)/seg)
			for j := min(count, len(bufs)-starts[i]) - 1; j >= 0; j-- {
				dst, off := starts[i]+j, j*seg
				sizes[dst] = copy(bufs[dst], data[off:min(off+seg, len(data))])
				addrs[dst] = addr
			}
		}
		return min(total, len(bufs)), nil
	}, func() bool { return len(pending) > 0 }
}
