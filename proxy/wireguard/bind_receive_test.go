package wireguard

import (
	"net"
	"testing"
	"time"
)

func TestReceivedEndpointSurvivesPeerChange(t *testing.T) {
	b, recv, _, _ := openTestBind(t, "udp4", "127.0.0.1:0", nil)
	bufs, sizes, eps := benchmarkBuffers(1, 16)
	peers := make([]*net.UDPConn, 2)
	for i := range peers {
		c, err := net.DialUDP("udp4", nil, b.LocalAddr().(*net.UDPAddr))
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		peers[i] = c
	}
	timer := time.AfterFunc(5*time.Second, func() { b.Close() })
	defer timer.Stop()
	for i, peer := range peers {
		if _, err := peer.Write([]byte{0}); err != nil {
			t.Fatal(err)
		}
		if _, err := recv(bufs, sizes, eps); err != nil {
			t.Fatal(err)
		}
		ep := eps[0]
		want := peer.LocalAddr().String()
		defer func() {
			if ep.DstToString() != want {
				t.Errorf("peer %d: got %s, want %s", i, ep.DstToString(), want)
			}
		}()
	}
}
