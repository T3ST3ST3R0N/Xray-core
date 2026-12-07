package freedom

import (
	"bytes"
	"context"
	"strings"
	"sync"
	"testing"
	"time"
)

type lockedBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (w *lockedBuffer) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.b.Write(p)
}

func (w *lockedBuffer) String() string {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.b.String()
}

type nopCloser struct{}

func (nopCloser) Close() error { return nil }

// With the default timeout, headers split across two writes a round trip apart are still rewritten.
func TestCloseWaitsForHeadersSplitAcrossWrites(t *testing.T) {
	out := &lockedBuffer{}
	w := NewCloseWriter(context.Background(), out, nopCloser{}, &Close{})
	if _, err := w.Write([]byte("GET / HTTP/1.1\r\nHost: origin.example\r\n")); err != nil {
		t.Fatal(err)
	}
	time.Sleep(100 * time.Millisecond)
	if _, err := w.Write([]byte("\r\n")); err != nil {
		t.Fatal(err)
	}
	if got := out.String(); !strings.Contains(got, "\r\nConnection: close\r\n\r\n") {
		t.Fatalf("request was not rewritten: %q", got)
	}
}
