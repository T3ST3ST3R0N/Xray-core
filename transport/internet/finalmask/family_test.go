package finalmask

import (
	"context"
	"testing"

	"github.com/xtls/xray-core/common/net"
)

// Behind a dialerProxy the conn has no real remote IP, so the destination's IP picks the list.
func TestAddrIsIPv6FallsBackToTheDestination(t *testing.T) {
	unspecified := &net.TCPAddr{IP: net.IP{0, 0, 0, 0}}
	v6 := net.TCPDestination(net.ParseAddress("2001:db8::1"), 443)
	v4 := net.TCPDestination(net.ParseAddress("192.0.2.1"), 443)
	domain := net.TCPDestination(net.DomainAddress("example.com"), 443)
	if !addrIsIPv6(unspecified, v6) {
		t.Error("IPv6 destination behind an unspecified address picked IPv4")
	}
	if addrIsIPv6(unspecified, v4) || addrIsIPv6(unspecified, domain) {
		t.Error("IPv4 or domain destination behind an unspecified address picked IPv6")
	}
	if addrIsIPv6(&net.TCPAddr{IP: net.ParseIP("192.0.2.1")}, v6) {
		t.Error("a real remote IPv4 address lost to the destination")
	}
}

// The family lists only apply to dialing, so an inbound that sets them must not listen unmasked.
func TestListenRejectsFamilyMasks(t *testing.T) {
	if _, err := (&FinalMask{tcp4Masks: []TCPMask{nil}}).Listen(context.Background(), nil); err == nil {
		t.Error("Listen accepted tcp4 masks")
	}
	if _, err := (&FinalMask{udp6Masks: []UDPMask{nil}}).ListenPacket(context.Background(), nil); err == nil {
		t.Error("ListenPacket accepted udp6 masks")
	}
	if !(&FinalMask{udp4Masks: []UDPMask{nil}}).HasUDPMasks() {
		t.Error("HasUDPMasks ignored udp4 masks")
	}
}
