package reality

import (
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"io"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/xtls/xray-core/common"
	xnet "github.com/xtls/xray-core/common/net"
)

func TestAuthenticatedSilentTarget(t *testing.T) {
	const timeout = 100 * time.Millisecond
	key := common.Must2(ecdh.X25519().GenerateKey(rand.Reader))
	const name = "example.com"
	cfg := (&Config{
		Type: "tcp", Dest: "unused", PrivateKey: key.Bytes(),
		ServerNames: []string{name}, ShortIds: [][]byte{make([]byte, 8)},
	}).GetREALITYConfig()
	cfg.TargetHandshakeTimeout = timeout
	out, target := net.Pipe()
	defer target.Close()
	cfg.DialContext = func(context.Context, string, string) (net.Conn, error) { return out, nil }
	go io.Copy(io.Discard, target)

	listener := common.Must2(net.Listen("tcp4", "127.0.0.1:0"))
	defer listener.Close()
	raw := common.Must2(net.Dial("tcp", listener.Addr().String()))
	defer raw.Close()
	inbound := common.Must2(listener.Accept())
	defer inbound.Close()
	done := make(chan error, 1)
	start := time.Now()
	go func() { _, err := Server(t.Context(), inbound, cfg); done <- err }()
	go UClient(raw, &Config{ServerName: name, Fingerprint: "chrome", PublicKey: key.PublicKey().Bytes()}, t.Context(), xnet.TCPDestination(xnet.DomainAddress(name), 443))
	select {
	case err := <-done:
		if err == nil || !strings.Contains(err.Error(), "target sent incorrect server hello") {
			t.Fatalf("server did not reach authenticated target read: %v", err)
		}
		t.Logf("authenticated target wait: %v", time.Since(start))
	case <-time.After(750 * time.Millisecond):
		t.Fatal("authenticated connection still waiting for target")
	}
}
