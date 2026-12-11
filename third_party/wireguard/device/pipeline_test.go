package device

import (
	"bytes"
	"encoding/binary"
	"net"
	"testing"
	"time"

	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/tun/tuntest"
)

func TestMixedCryptoBatchOrder(t *testing.T) {
	pair := genTestPair(t, true)
	if t.Failed() {
		return
	}
	pair.Send(t, Ping, nil)
	if t.Failed() {
		return
	}
	src, dst := pair[1], pair[0]
	peer := src.dev.allowedips.Lookup(dst.ip.AsSlice())

	// Capture the sender's datagrams so the receiver sees exact batch boundaries.
	wire, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer wire.Close()
	ep, err := src.dev.net.bind.ParseEndpoint(wire.LocalAddr().String())
	if err != nil {
		t.Fatal(err)
	}
	peer.SetEndpointFromPacket(ep)

	sizes := []int{inlineCryptoBatchSize + 1, 1, inlineCryptoBatchSize + 1, 1}
	var want [][]byte
	for _, size := range sizes {
		batch := src.dev.GetOutboundElementsContainer()
		for range size {
			packet := tuntest.Ping(dst.ip, src.ip)
			packet[len(packet)-1] = byte(len(want))
			want = append(want, packet)
			elem := src.dev.NewOutboundElement()
			elem.packet = append(elem.buffer[MessageTransportHeaderSize:MessageTransportHeaderSize], packet...)
			batch.elems = append(batch.elems, elem)
		}
		peer.StagePackets(batch)
		peer.SendStagedPackets()
	}

	if err := wire.SetReadDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatal(err)
	}
	var batches [][][]byte
	var lastNonce uint64
	for _, size := range sizes {
		var batch [][]byte
		if size == 1 {
			// Replay a packet from the preceding worker batch on the inline path.
			batch = append(batch, batches[len(batches)-1][0])
		}
		for range size {
			var buf [256]byte
			n, _, err := wire.ReadFromUDP(buf[:])
			if err != nil {
				t.Fatal(err)
			}
			if n <= MessageKeepaliveSize {
				t.Fatalf("unexpected transport packet of %d bytes", n)
			}
			nonce := binary.LittleEndian.Uint64(buf[MessageTransportOffsetCounter:])
			if (len(batches) > 0 || len(batch) > 0) && nonce != lastNonce+1 {
				t.Fatalf("nonce %d after %d", nonce, lastNonce)
			}
			lastNonce = nonce
			batch = append(batch, bytes.Clone(buf[:n]))
		}
		batches = append(batches, batch)
	}

	dev := dst.dev
	dev.queue.decryption.wg.Add(1)
	dev.queue.handshake.wg.Add(1)
	dev.net.stopping.Add(1)
	dev.RoutineReceiveIncoming(inlineCryptoBatchSize+1, func(bufs [][]byte, sizes []int, eps []conn.Endpoint) (int, error) {
		if len(batches) == 0 {
			return 0, net.ErrClosed
		}
		batch := batches[0]
		batches = batches[1:]
		for i, packet := range batch {
			sizes[i] = copy(bufs[i], packet)
			eps[i] = ep
		}
		return len(batch), nil
	})

	deadline := time.After(5 * time.Second)
	for i, packet := range want {
		select {
		case got := <-dst.tun.Inbound:
			if !bytes.Equal(got, packet) {
				t.Fatalf("packet %d: got %x, want %x", i, got, packet)
			}
		case <-deadline:
			t.Fatalf("timed out waiting for packet %d", i)
		}
	}
}
