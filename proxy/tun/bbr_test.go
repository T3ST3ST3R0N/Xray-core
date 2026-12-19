package tun

import (
	"bytes"
	"context"
	"io"
	"math/rand/v2"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/xtls/xray-core/common/net"
)

// splitter is a link that splits segments with SplitSegment, as the device of WireGuard does
type splitter struct{ *link }

func (s splitter) WriteSegment(header []byte, payload [][]byte, mss int) error {
	size := 0
	for _, p := range payload {
		size += len(p)
	}
	b := make([]byte, size+(size/mss+1)*len(header))
	for b = b[:SplitSegment(b, header, payload, mss)]; len(b) > 0; {
		n := min(len(header)+mss, len(b))
		s.out(b[:n:n])
		b = b[n:]
	}
	return nil
}

// far carries packets to l as a network does: they take delay, but one of lose is lost, and one of late takes later more
func far(l *link, delay, later time.Duration, lose, late int) func([]byte) {
	type sent struct {
		packet []byte
		at     time.Time
	}
	var mu sync.Mutex
	random := rand.New(rand.NewPCG(uint64(lose), uint64(late)))
	one := func(of int) bool {
		mu.Lock()
		defer mu.Unlock()
		return of != 0 && random.IntN(of) == 0
	}
	arrive := func(packet []byte) {
		select {
		case l.in <- packet:
		case <-l.done:
		}
	}
	way := make(chan sent, 1<<14)
	go func() {
		for {
			select {
			case s := <-way:
				time.Sleep(time.Until(s.at))
				arrive(s.packet)
			case <-l.done:
				return
			}
		}
	}()
	return func(packet []byte) {
		switch {
		case one(lose):
		case one(late):
			time.AfterFunc(delay+later, func() { arrive(packet) })
		default:
			select {
			case way <- sent{packet, time.Now().Add(delay)}:
			case <-l.done:
			}
		}
	}
}

// What is sent far away gets there about as fast as the way takes it, also when some of it is lost or comes late:
// neither says that the way takes less. One that halves what it sends for it needs at least twice the time that
// this has, as with a round trip of 40 ms it sends 0.3 MB/s when one packet of 50 is lost
func TestRemoteUpload(t *testing.T) {
	const size = 4 << 20
	for _, test := range []struct {
		name       string
		lose, late int
	}{
		{"all arrives", 0, 0},
		{"lossy", 50, 0},
		{"out of order", 0, 20},
		{"lossy and out of order", 50, 20},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			near, remote := newLink(), newLink()
			var sent atomic.Int64
			way := far(remote, 20*time.Millisecond, 4*time.Millisecond, test.lose, test.late)
			near.out = func(b []byte) {
				sent.Add(int64(len(b)))
				way(b)
			}
			remote.out = far(near, 20*time.Millisecond, 0, 0, 0)
			received := make(chan []byte, 1)
			made := func(l *link, address string) Stack {
				l.segments = true
				s, err := NewStack(context.Background(), StackOptions{Tun: splitter{l}, MTU: testMTU, Addresses: []netip.Addr{netip.MustParseAddr(address)}, Remote: true}, handler(func(conn net.Conn, _ net.Destination) {
					b, _ := io.ReadAll(conn)
					conn.Close()
					received <- b
				}))
				if err != nil {
					t.Fatal(err)
				}
				s.Start()
				t.Cleanup(func() {
					s.Close()
					l.Close()
				})
				return s
			}
			client := made(near, "10.0.0.1")
			made(remote, "10.0.0.2")

			conn, err := client.DialTCP(context.Background(), netip.MustParseAddrPort("10.0.0.2:80"))
			if err != nil {
				t.Fatal(err)
			}
			data := make([]byte, size)
			rand.NewChaCha8([32]byte{}).Read(data)
			start := time.Now()
			go func() {
				conn.Write(data)
				conn.Close()
			}()
			select {
			case b := <-received:
				if !bytes.Equal(b, data) {
					t.Fatal("received something else than what was sent, bytes: ", len(b))
				}
			case <-time.After(time.Minute):
				t.Fatal("what was sent did not arrive")
			}
			took, again := time.Since(start), float64(sent.Load())/size-1
			t.Logf("took %v, and %.0f%% more was sent", took.Round(time.Millisecond), again*100)
			if took > 6*time.Second {
				t.Error("what was sent took ", took)
			}
			if again > 0.5 {
				t.Error("part that was sent again: ", again)
			}
		})
	}
}
