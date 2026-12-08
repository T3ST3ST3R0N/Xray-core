package merge

import (
	"bytes"
	"io"
	"net"
	"testing"
	"time"
)

func TestMergeCoalescesWritesAndFlushesOnClose(t *testing.T) {
	c1, c2 := net.Pipe()
	conn := newMergeConn(c1, 0, 1<<10, time.Hour)

	got := make(chan []byte, 1)
	go func() {
		b, _ := io.ReadAll(c2)
		got <- b
	}()
	for _, p := range []string{"hel", "lo"} {
		if _, err := conn.Write([]byte(p)); err != nil {
			t.Fatal(err)
		}
	}
	if err := conn.Close(); err != nil {
		t.Fatal(err)
	}
	if b := <-got; !bytes.Equal(b, []byte("hello")) {
		t.Fatalf("peer got %q, want %q", b, "hello")
	}
}

// A write stalled by a peer that never reads must not keep Close from closing the conn.
func TestMergeCloseDoesNotHangBehindAStalledWrite(t *testing.T) {
	c1, c2 := net.Pipe() // nothing ever reads c2
	defer c2.Close()
	conn := newMergeConn(c1, 0, 4, time.Hour)

	go conn.Write([]byte("more than maxBytes")) // flushes at once and blocks in the pipe
	time.Sleep(50 * time.Millisecond)

	done := make(chan struct{})
	go func() {
		conn.Close()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(closeFlushTimeout + 2*time.Second):
		t.Fatal("Close hung behind a stalled write")
	}
}

func TestMergeWriteAfterCloseFails(t *testing.T) {
	c1, c2 := net.Pipe()
	defer c2.Close()
	conn := newMergeConn(c1, 0, 1<<10, time.Hour)
	conn.Close()
	if n, err := conn.Write([]byte("hello")); n != 0 || err == nil {
		t.Fatalf("Write after Close = %d, %v; want an error", n, err)
	}
}
