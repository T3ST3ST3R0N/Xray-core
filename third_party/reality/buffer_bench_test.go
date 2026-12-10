package reality

import (
	"bytes"
	"context"
	"io"
	"net"
	"testing"
)

type benchmarkPipe struct{ net.Conn }

func (p benchmarkPipe) CloseWrite() error { return p.Close() }

func BenchmarkServerFallbackBuffers(b *testing.B) {
	reply := bytes.Repeat([]byte{0xab}, 4096)
	got := make([]byte, len(reply))
	b.ReportAllocs()
	for b.Loop() {
		client, inbound := net.Pipe()
		target, outbound := net.Pipe()
		cfg := &Config{DialContext: func(context.Context, string, string) (net.Conn, error) { return outbound, nil }}
		done := make(chan error, 1)
		go func() { _, err := Server(b.Context(), benchmarkPipe{inbound}, cfg); done <- err }()
		go func() {
			target.Write(reply)
			target.Close()
		}()
		if _, err := io.ReadFull(client, got); err != nil || !bytes.Equal(reply, got) {
			b.Fatalf("fallback payload mismatch: %v", err)
		}
		client.Close()
		if err := <-done; err == nil {
			b.Fatal("fallback authenticated")
		}
	}
}
