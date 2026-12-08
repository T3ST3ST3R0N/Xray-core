package tls

import (
	"context"
	"crypto/tls"
	gonet "net"
	"testing"

	"github.com/xtls/xray-core/common/protocol/tls/cert"
)

// With session resumption, the ALPN that WebsocketHandshakeContext adds to a fingerprint
// without one must not land after pre_shared_key, which has to be the last extension.
func TestWebsocketHandshakeResumesWithAddedALPN(t *testing.T) {
	ct, _ := cert.MustGenerate(nil, cert.DNSNames("resume.example"))
	certPEM, keyPEM := ct.ToPEM()
	keyPair, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		t.Fatal(err)
	}
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		Certificates: []tls.Certificate{keyPair},
		NextProtos:   []string{"http/1.1"},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				if c.(*tls.Conn).Handshake() == nil {
					c.Write([]byte{1})
					c.Read(make([]byte, 1))
				}
			}()
		}
	}()

	resumed := false
	for i := range 4 {
		raw, err := gonet.Dial("tcp", ln.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		conn := UClient(raw, &tls.Config{ServerName: "resume.example", InsecureSkipVerify: true, NextProtos: []string{"http/1.1"}}, GetFingerprint("randomizednoalpn")).(*UConn)
		if err := conn.WebsocketHandshakeContext(context.Background()); err != nil {
			t.Fatalf("handshake %d: %v", i, err)
		}
		resumed = resumed || conn.ConnectionState().DidResume
		conn.Read(make([]byte, 1)) // takes the session ticket
		conn.Close()
	}
	if !resumed {
		t.Skip("the fingerprint never resumed; nothing was tested")
	}
}
