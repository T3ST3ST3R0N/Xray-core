package wireguard

import (
	"context"
	"testing"

	"github.com/xtls/xray-core/app/dns/types"
	"github.com/xtls/xray-core/app/policy"
	"github.com/xtls/xray-core/app/proxyman/outbound"
	"github.com/xtls/xray-core/app/stats"
	"github.com/xtls/xray-core/common/serial"
	"github.com/xtls/xray-core/core/configpb"
	"github.com/xtls/xray-core/core/runtime"
	"github.com/xtls/xray-core/proxy"
	"github.com/xtls/xray-core/transport/internet"
	"github.com/xtls/xray-core/transport/internet/raw"
	"google.golang.org/protobuf/proto"
)

func init() {
	// core registers the transports, but it imports this package.
	internet.Transports["raw"] = internet.Transport{
		NewConfig: func() interface{} { return new(raw.Config) },
		NewDialer: internet.DialerFromFunc(raw.Dial),
	}
}

// newTestClient creates a client the way the outbound manager does.
func newTestClient(t testing.TB, d dns.Client, settings *internet.MemoryStreamConfig, conf *DeviceConfig) *Handler {
	t.Helper()
	instance := runtime.NewInstance(context.Background())
	instance.Policy = new(policy.Instance)
	instance.DNS = d
	var client *Handler
	_, err := outbound.NewHandler(instance.Ctx, &configpb.OutboundHandlerConfig{}, instance.Policy, new(stats.Instance), func(ctx context.Context, _ *serial.TypedMessage) (proxy.Outbound, proto.Message, error) {
		outbound.FromContext(ctx).StreamSettings = settings
		var err error
		client, err = NewClient(ctx, conf)
		return client, conf, err
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { instance.Close() })
	return client
}
