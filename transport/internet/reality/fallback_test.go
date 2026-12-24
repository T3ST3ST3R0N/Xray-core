package reality

import (
	"crypto/ecdh"
	"crypto/rand"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/xtls/reality"
	"github.com/xtls/xray-core/common"
	xnet "github.com/xtls/xray-core/common/net"
)

func TestRealityAuthenticatedAfterIdle(t *testing.T) {
	target := httptest.NewUnstartedServer(http.NotFoundHandler())
	target.EnableHTTP2 = true
	target.StartTLS()
	defer target.Close()

	const name = "example.com"
	key := common.Must2(ecdh.X25519().GenerateKey(rand.Reader))
	config := (&Config{
		Type:        "tcp",
		Dest:        target.Listener.Addr().String(),
		PrivateKey:  key.Bytes(),
		ServerNames: []string{name},
		ShortIds:    [][]byte{make([]byte, 8)},
	}).GetREALITYConfig()
	const timeout = 250 * time.Millisecond
	config.ClientHelloTimeout = timeout
	config.TargetHandshakeTimeout = timeout
	config.FallbackHalfCloseTimeout = timeout
	config.FallbackIdleTimeout = timeout
	cacheKey := config.Dest + " " + name + " 2"
	reality.GlobalPostHandshakeRecordsLens.Store(cacheKey, []int{})
	defer reality.GlobalPostHandshakeRecordsLens.Delete(cacheKey)

	listener := common.Must2(net.Listen("tcp4", "127.0.0.1:0"))
	defer listener.Close()
	raw := common.Must2(net.Dial("tcp", listener.Addr().String()))
	defer raw.Close()
	raw.SetDeadline(time.Now().Add(5 * time.Second))
	inbound := common.Must2(listener.Accept())
	defer inbound.Close()
	done := make(chan error, 1)
	go func() {
		server, err := Server(t.Context(), inbound, config)
		if err == nil {
			var b [1]byte
			if _, err = io.ReadFull(server, b[:]); err == nil {
				_, err = server.Write(b[:])
			}
		}
		done <- err
	}()
	client, err := UClient(raw, &Config{ServerName: name, Fingerprint: "chrome", PublicKey: key.PublicKey().Bytes()}, t.Context(), xnet.TCPDestination(xnet.DomainAddress(name), 443))
	if err != nil {
		t.Fatal(err)
	}
	time.Sleep(2 * timeout)
	if _, err = client.Write([]byte("x")); err != nil {
		t.Fatal(err)
	}
	var b [1]byte
	if _, err = io.ReadFull(client, b[:]); err != nil || b[0] != 'x' {
		t.Fatalf("echo after idle: %q, error %v", b, err)
	}
	if err = <-done; err != nil {
		t.Fatal(err)
	}
}
