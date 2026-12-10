package inbound

import (
	"context"
	"net"
	"testing"

	"github.com/xtls/xray-core/common/buf"
	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/protocol"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/common/uuid"
	"github.com/xtls/xray-core/features/policy"
	"github.com/xtls/xray-core/features/routing"
	"github.com/xtls/xray-core/proxy/vless"
	"github.com/xtls/xray-core/transport"
)

type benchmarkDispatcher struct{ routing.Dispatcher }

func (benchmarkDispatcher) DispatchLink(_ context.Context, _ xnet.Destination, link *transport.Link) error {
	mb, err := link.Reader.ReadMultiBuffer()
	buf.ReleaseMulti(mb)
	return err
}

func BenchmarkProcessHeader(b *testing.B) {
	id := uuid.New()
	validator := new(vless.MemoryValidator)
	if err := validator.Add(&protocol.MemoryUser{Account: &vless.MemoryAccount{ID: protocol.NewID(id)}}); err != nil {
		b.Fatal(err)
	}
	h := &Handler{policyManager: policy.DefaultManager{}, validator: validator, ctx: b.Context()}
	ctx := session.ContextWithInbound(b.Context(), &session.Inbound{})
	request := append([]byte{0}, id[:]...)
	request = append(request, 0, 1, 0, 80, 1, 127, 0, 0, 1, 'x')
	client, server := net.Pipe()
	defer client.Close()
	defer server.Close()
	go func() {
		for {
			if _, err := client.Write(request); err != nil {
				return
			}
		}
	}()
	b.ReportAllocs()
	for b.Loop() {
		if err := h.Process(ctx, xnet.Network_TCP, server, benchmarkDispatcher{}); err != nil {
			b.Fatal(err)
		}
	}
}
