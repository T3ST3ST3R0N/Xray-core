package reality

import (
	"context"
	"io"
	"net"
	"testing"
	"testing/synctest"
	"time"
)

func TestFallbackTargetLifetime(t *testing.T) {
	for _, tc := range []struct {
		name       string
		idle       bool
		closeAfter time.Duration
		want       time.Duration
	}{
		{"silent target closes", false, 40 * time.Second, 40 * time.Second},
		{"idle target closes", true, 6 * time.Minute, 6 * time.Minute},
		{"silent safety net", false, time.Hour, 10 * time.Minute},
		{"idle safety net", true, time.Hour, 30 * time.Minute},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				client, inbound := net.Pipe()
				outbound, target := net.Pipe()
				defer client.Close()
				defer target.Close()
				config := &Config{DialContext: func(context.Context, string, string) (net.Conn, error) { return outbound, nil }}
				timer := time.AfterFunc(tc.closeAfter, func() { target.Close() })
				defer timer.Stop()
				start := time.Now()
				done := make(chan error, 1)
				go func() { _, err := Server(t.Context(), benchmarkPipe{inbound}, config); done <- err }()
				if tc.idle {
					go func() { io.Copy(io.Discard, target) }()
					if _, err := io.WriteString(client, "hello"); err != nil {
						t.Fatal(err)
					}
				}
				var p [1]byte
				if _, err := client.Read(p[:]); err != io.EOF {
					t.Fatalf("client read: %v", err)
				}
				if elapsed := time.Since(start); elapsed != tc.want {
					t.Errorf("client closed after %s, want %s", elapsed, tc.want)
				}
				if err := <-done; err == nil {
					t.Fatal("fallback authenticated")
				}
			})
		})
	}
}
