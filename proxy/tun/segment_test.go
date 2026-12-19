package tun

import (
	"bytes"
	"encoding/binary"
	"net/netip"
	"testing"
)

// The packets of a segment are the ones that the system makes of it
func TestSplitSegment(t *testing.T) {
	data := make([]byte, 5000)
	for i := range data {
		data[i] = byte(i * 7)
	}
	for _, test := range []struct {
		src, dst string
		mss      int
		payload  [][]byte
	}{
		{"10.0.0.1", "10.0.0.2", 1368, [][]byte{data}},
		{"fd00::1", "fd00::2", 1348, [][]byte{data}},
		{"10.0.0.1", "10.0.0.2", 1368, [][]byte{data[:1], data[1:1368], {}, data[1368:1370], data[1370:]}},
		{"10.0.0.1", "10.0.0.2", 1000, [][]byte{data[:2999], data[2999:]}},
		{"fd00::1", "fd00::2", 48, [][]byte{data[:100], data[100:333]}},
		{"10.0.0.1", "10.0.0.2", 1368, [][]byte{data[:1368]}},
		{"10.0.0.1", "10.0.0.2", 1368, [][]byte{data[:1]}},
	} {
		size := 0
		for _, p := range test.payload {
			size += len(p)
		}
		header := make([]byte, ipv6HeaderSize+tcpHeaderSize+tcpStamps)
		ip := putIPHeader(header, protoTCP, netip.MustParseAddr(test.src), netip.MustParseAddr(test.dst))
		header = header[:ip+tcpHeaderSize+tcpStamps]
		tcp := header[ip:]
		// the sequence number starts again within the segment
		binary.BigEndian.PutUint32(tcp[4:], 1<<32-1500)
		tcp[12], tcp[13] = byte(len(tcp)/4)<<4, tcpAck|tcpPsh|tcpFin
		copy(tcp[tcpHeaderSize:], []byte{1, 1, 8, 10, 1, 2, 3, 4, 5, 6, 7, 8})
		binary.BigEndian.PutUint16(tcp[16:], ^checksum(pseudoSum(header[:ip], protoTCP, len(tcp)+size)))

		var expected [][]byte
		l := newLink()
		l.wrong, l.out = t.Error, func(b []byte) { expected = append(expected, b) }
		l.WriteSegment(header, test.payload, test.mss)
		b := make([]byte, size+(size/test.mss+1)*len(header))
		b = b[:SplitSegment(b, header, test.payload, test.mss)]
		for i, packet := range expected {
			n := min(len(header)+test.mss, len(b))
			if !bytes.Equal(b[:n], packet) {
				t.Errorf("mss %d, packet %d of %d: %x, expected %x", test.mss, i, len(expected), b[:n], packet)
			}
			b = b[n:]
		}
		if len(b) != 0 {
			t.Errorf("mss %d: %d bytes too many", test.mss, len(b))
		}
	}
}
