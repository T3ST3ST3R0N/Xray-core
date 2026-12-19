package wireguard

import (
	"bytes"
	"os"
	"testing"
)

// Read takes the packets of the stack in their order, the parts of a segment and whole ones, and goes on
// in the middle of a segment when there are more than it was given room for
func TestNetTUNRead(t *testing.T) {
	const mss, offset = 100, 16
	dev := &netTun{packets: make(chan *netTunPackets, 4), closed: make(chan struct{})}
	header := make([]byte, 40)
	header[0], header[9], header[32] = 0x45, 6, 5<<4
	data := bytes.Repeat([]byte("0123456789"), 45)
	if err := dev.WriteSegment(header, [][]byte{data[:30], data[30:]}, mss); err != nil {
		t.Fatal(err)
	}
	if err := dev.WritePacket(header, []byte("whole")); err != nil {
		t.Fatal(err)
	}
	if err := dev.WriteSegment(header, [][]byte{data[:mss]}, mss); err != nil {
		t.Fatal(err)
	}

	bufs, sizes, wait := make([][]byte, 3), make([]int, 3), dev.ReadWaiter()
	for i := range bufs {
		bufs[i] = make([]byte, offset+len(header)+mss)
	}
	var packets []string
	for _, expected := range []int{3, 3, 1} {
		wait() // as the device does, which must not lose the rest of a segment
		n, err := dev.Read(bufs, sizes, offset)
		if err != nil || n != expected {
			t.Fatal("packets: ", n, ", expected ", expected, ", error: ", err)
		}
		for i := range n {
			packets = append(packets, string(bufs[i][offset+len(header):offset+sizes[i]]))
		}
	}
	var expected []string
	for part := data; len(part) > 0; part = part[min(mss, len(part)):] {
		expected = append(expected, string(part[:min(mss, len(part))]))
	}
	expected = append(expected, "whole", string(data[:mss]))
	if len(packets) != len(expected) {
		t.Fatal("packets: ", len(packets), ", expected ", len(expected))
	}
	for i := range expected {
		if packets[i] != expected[i] {
			t.Errorf("packet %d: %q, expected %q", i, packets[i], expected[i])
		}
	}

	close(dev.closed)
	wait()
	if _, err := dev.Read(bufs, sizes, offset); err != os.ErrClosed {
		t.Error("Read of a closed device: ", err)
	}
}
