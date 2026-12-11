package scenarios

import (
	"bytes"
	"context"
	"encoding/base64"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/xtls/xray-core/common/protocol/tls/cert"
	"github.com/xtls/xray-core/testing/servers/udp"
)

func TestVisionWireGuardResponse(t *testing.T) {
	payload := bytes.Repeat([]byte("Vision response\n"), 1<<16)
	target := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/warmup" {
			w.Write([]byte("ok"))
			return
		}
		w.Write(payload)
	}))
	defer target.Close()
	ct, _ := cert.MustGenerate(nil, cert.CommonName("example.com"), cert.DNSNames("example.com"))
	certPEM, keyPEM := ct.ToPEM()
	cover := startTLSServer(t, certPEM, keyPEM)
	private, public := x25519Keys(base64.RawURLEncoding)
	id := uuid.NewString()
	redirect := obj{"protocol": "freedom", "settings": obj{"redirect": target.Listener.Addr().String(), "finalRules": []obj{{"action": "allow"}}}}
	for _, mode := range []string{"freedom", "userspace", "kernel"} {
		t.Run(mode, func(t *testing.T) {
			if mode == "kernel" && os.Getenv("XRAY_TEST_KERNEL_TUN") != "1" {
				t.Skip("set XRAY_TEST_KERNEL_TUN=1 in a fresh network namespace")
			}
			serverPort, clientPort := pickPort(t), pickPort(t)
			outbound := redirect
			if mode != "freedom" {
				wgPort := udp.PickPort()
				sk, sp := x25519Keys(base64.StdEncoding)
				ck, cp := x25519Keys(base64.StdEncoding)
				peer := obj{
					"inbounds": []obj{{
						"listen": "127.0.0.1", "port": wgPort, "protocol": "wireguard",
						"settings": obj{"secretKey": sk, "address": []string{"fd77::2"}, "peers": []obj{{"publicKey": cp, "allowedIPs": []string{"fd77::1/128"}}}},
					}},
					"outbounds": []obj{redirect},
				}
				defer CloseAllServers(startXrayJSON(t, marshal(peer)))
				outbound = obj{"protocol": "wireguard", "settings": obj{
					"noKernelTun": mode == "userspace", "address": []string{"fd77::1"},
					"secretKey": ck, "peers": []obj{{"endpoint": fmt.Sprintf("127.0.0.1:%d", wgPort), "publicKey": sp, "allowedIPs": []string{"::/0"}}},
				}}
			}
			logFile := filepath.Join(t.TempDir(), "server.log")
			server := obj{
				"log": obj{"loglevel": "debug", "error": logFile},
				"inbounds": []obj{{
					"listen": "127.0.0.1", "port": serverPort, "protocol": "vless",
					"settings": obj{"clients": []obj{{"id": id, "flow": "xtls-rprx-vision"}}, "decryption": "none"},
					"streamSettings": obj{
						"network": "raw", "security": "reality",
						"realitySettings": obj{"target": cover, "serverNames": []string{"example.com"}, "privateKey": private, "shortIds": []string{"0123abcd"}},
					},
				}},
				"outbounds": []obj{outbound},
			}
			client := obj{
				"inbounds": []obj{{
					"listen": "127.0.0.1", "port": clientPort, "protocol": "dokodemo-door",
					"settings": obj{"address": "2001:db8::1", "port": 443, "network": "tcp"},
				}},
				"outbounds": []obj{{
					"protocol": "vless", "settings": obj{
						"address": "127.0.0.1", "port": serverPort,
						"id": id, "encryption": "none", "flow": "xtls-rprx-vision",
					},
					"streamSettings": obj{
						"network": "raw", "security": "reality",
						"realitySettings": obj{"serverName": "example.com", "password": public, "shortId": "0123abcd", "fingerprint": "chrome"},
					},
				}},
			}
			defer CloseAllServers(startXrayJSON(t, marshal(server), marshal(client)))
			tr := target.Client().Transport.(*http.Transport).Clone()
			defer tr.CloseIdleConnections()
			tr.DialContext = func(ctx context.Context, network, _ string) (net.Conn, error) {
				return (&net.Dialer{}).DialContext(ctx, network, fmt.Sprintf("127.0.0.1:%d", clientPort))
			}
			httpClient := &http.Client{Transport: tr, Timeout: 15 * time.Second}
			// Complete a small TLS application record before streaming the body.
			warm, err := httpClient.Get(target.URL + "/warmup")
			if err != nil {
				t.Fatal(err)
			}
			_, err = io.Copy(io.Discard, warm.Body)
			warm.Body.Close()
			if err != nil {
				t.Fatal(err)
			}
			res, err := httpClient.Get(target.URL)
			if err != nil {
				t.Fatal(err)
			}
			defer res.Body.Close()
			body, err := io.ReadAll(res.Body)
			if err != nil || !bytes.Equal(body, payload) {
				t.Fatalf("received %d bytes: %v", len(body), err)
			}
			logs, err := os.ReadFile(logFile)
			if err != nil {
				t.Fatal(err)
			}
			if got := strings.Contains(string(logs), "CopyRawConn splice"); got != (mode != "userspace") {
				t.Fatalf("splice handoff = %v\n%s", got, logs)
			}
		})
	}
}
