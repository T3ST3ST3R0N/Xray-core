package tun

import "encoding/binary"

// SplitSegment writes into b the packets that a TCP segment makes when none has more than mss bytes of its payload,
// one after the other, with their checksums, and returns the size of them all. Every packet but the last has
// len(header)+mss bytes. What header has as length, sequence number and checksums is that of the whole
func SplitSegment(b, header []byte, payload [][]byte, mss int) int {
	ip := ipv4HeaderSize
	if header[0]>>4 == 6 {
		ip = ipv6HeaderSize
	}
	left := 0
	for _, p := range payload {
		left += len(p)
	}
	seq, flags := binary.BigEndian.Uint32(header[ip+4:]), header[ip+13]
	var part []byte
	for n := 0; ; {
		size := min(left, mss)
		left -= size
		h := b[n : n+len(header)]
		n += copy(h, header)
		data := b[n : n+size]
		n += size
		for d := data; len(d) > 0; {
			if len(part) == 0 {
				part, payload = payload[0], payload[1:]
			}
			k := copy(d, part)
			d, part = d[k:], part[k:]
		}
		setIPLength(h[:ip], len(header)+size)
		t := h[ip:]
		binary.BigEndian.PutUint32(t[4:], seq)
		seq += uint32(size)
		if left > 0 {
			t[13] = flags &^ (tcpFin | tcpPsh)
		}
		t[16], t[17] = 0, 0
		binary.BigEndian.PutUint16(t[16:], transportChecksum(h[:ip], protoTCP, t, data))
		if left == 0 {
			return n
		}
	}
}
