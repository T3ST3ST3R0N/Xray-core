package proxy

import (
	"bytes"
	"net"
	"testing"

	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/session"
)

func TestUplinkDirectBeforeDownlink(t *testing.T) {
	client, server := net.Pipe()
	defer client.Close()
	defer server.Close()
	inbound := &session.Inbound{Conn: server, CanSpliceCopy: 2}
	ctx := session.ContextWithInbound(t.Context(), inbound)
	id := make([]byte, 16)
	state := NewTrafficState(id)
	record := append(bytes.Clone(id), CommandPaddingDirect, 0, 1, 0, 0, 'a')
	raw := bytes.NewBufferString("c")
	reader := NewVisionReader(buf.NewReader(bytes.NewReader(record)), state, true,
		ctx, server, bytes.NewReader([]byte("b")), &raw, nil)
	mb, err := reader.ReadMultiBuffer()
	if err != nil {
		t.Fatal(err)
	}
	defer buf.ReleaseMulti(mb)
	if got := mb.String(); got != "abc" {
		t.Fatalf("final decoded and buffered bytes = %q", got)
	}
	if !state.Inbound.UplinkReaderDirectCopy || !state.Inbound.IsPadding || inbound.CanSpliceCopy != 2 {
		t.Fatalf("uplink direct = %v, downlink padding = %v, splice flag = %d",
			state.Inbound.UplinkReaderDirectCopy, state.Inbound.IsPadding, inbound.CanSpliceCopy)
	}
}
