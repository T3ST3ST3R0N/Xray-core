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

func rewriteOnce(t *testing.T, config *Close, request string) string {
	t.Helper()
	out := &lockedBuffer{}
	if _, err := NewCloseWriter(context.Background(), out, nopCloser{}, config).Write([]byte(request)); err != nil {
		t.Fatal(err)
	}
	return out.String()
}

// rewriteHost must not add a second Host when setHeaders or overrideHeaders also write one.
func TestCloseRewriteHostWithHostInSetHeaders(t *testing.T) {
	const request = "GET / HTTP/1.1\r\nHost: origin.example\r\n\r\n"
	for _, config := range []*Close{
		{RewriteHost: "front.example", SetHeaders: map[string]string{"Host": "set.example"}},
		{RewriteHost: "front.example", OverrideHeaders: map[string]string{"host": "set.example"}},
	} {
		got := rewriteOnce(t, config, request)
		if lower := strings.ToLower(got); strings.Count(lower, "\r\nhost:") != 1 || !strings.Contains(lower, "\r\nhost: set.example\r\n") {
			t.Fatalf("want one Host: set.example, got %q", got)
		}
	}

	got := rewriteOnce(t, &Close{OriginalHostHeader: "X-Original-Host", SetHeaders: map[string]string{"Host": "set.example"}}, request)
	if strings.Count(strings.ToLower(got), "\r\nhost:") != 1 || !strings.Contains(got, "\r\nX-Original-Host: origin.example\r\n") {
		t.Fatalf("want one Host and the original host header, got %q", got)
	}
}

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

// A Connection header that the config writes takes the place of the added Connection: close.
func TestCloseConfigConnectionHeaderReplacesClose(t *testing.T) {
	const request = "GET / HTTP/1.1\r\nHost: origin.example\r\nConnection: keep-alive\r\n\r\n"
	for _, config := range []*Close{
		{SetHeaders: map[string]string{"Connection": "keep-alive"}},
		{OverrideHeaders: map[string]string{"connection": "keep-alive"}},
		{AppendHeaders: map[string]string{"Connection": "keep-alive"}},
	} {
		got := rewriteOnce(t, config, request)
		if strings.Count(strings.ToLower(got), "\r\nconnection:") != 1 {
			t.Fatalf("want one Connection header, got %q", got)
		}
	}
	if got := rewriteOnce(t, &Close{}, request); !strings.Contains(got, "\r\nConnection: close\r\n") {
		t.Fatalf("Connection: close missing, got %q", got)
	}
}

// The obs-fold continuation of a dropped header goes with it, instead of folding into the one before.
func TestCloseDropsTheFoldOfARemovedHeader(t *testing.T) {
	got := rewriteOnce(t, &Close{RemoveHeaders: []string{"X-Foo"}}, "GET / HTTP/1.1\r\nHost: a\r\nX-Foo: a\r\n b\r\nAccept: c\r\n d\r\n\r\n")
	want := "GET / HTTP/1.1\r\nHost: a\r\nAccept: c\r\n d\r\nConnection: close\r\n\r\n"
	if got != want {
		t.Fatalf("got %q, want %q", got, want)
	}
}
