package shadowsocks_2022

import (
	"context"
	"time"

	proxyman "github.com/xtls/xray-core/app/proxyman/outbound"
)

// firstPayloadWait returns how long the client waits for the first payload before it sends the request header.
// With TCP Fast Open, Dial returns before the handshake and only the first write goes into the SYN. A header sent
// alone saves no round trip, and it starts the server's 200 ms sniffing limit one round trip before the payload.
func firstPayloadWait(ctx context.Context) time.Duration {
	h := proxyman.FromContext(ctx)
	if h != nil && h.StreamSettings != nil && h.StreamSettings.SocketSettings.GetTfo() > 0 {
		return 100 * time.Millisecond
	}
	return 0
}
