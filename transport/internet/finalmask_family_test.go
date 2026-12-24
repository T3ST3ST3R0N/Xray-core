package internet

import (
	"context"
	"testing"

	"github.com/xtls/xray-core/common/net"
)

// Behind a dialerProxy the conn has no real remote IP, so the destination's IP picks the list.
func TestDialedIPv6FallsBackToTheDestination(t *testing.T) {
	unspecified := &net.TCPAddr{IP: net.IP{0, 0, 0, 0}}
	v6 := net.TCPDestination(net.ParseAddress("2001:db8::1"), 443)
	v4 := net.TCPDestination(net.ParseAddress("192.0.2.1"), 443)
	domain := net.TCPDestination(net.DomainAddress("example.com"), 443)
	if !dialedIPv6(unspecified, v6) {
		t.Error("IPv6 destination behind an unspecified address picked IPv4")
	}
	if dialedIPv6(unspecified, v4) || dialedIPv6(unspecified, domain) {
		t.Error("IPv4 or domain destination behind an unspecified address picked IPv6")
	}
	if dialedIPv6(&net.TCPAddr{IP: net.ParseIP("192.0.2.1")}, v6) {
		t.Error("a real remote IPv4 address lost to the destination")
	}
}

// The family lists only apply to dialing, so an inbound that sets them must not listen unmasked.
func TestListenRejectsFamilyMasks(t *testing.T) {
	tcp4 := FinalMask{familyMasks: familyMasks{tcp4Masks: []TCPMask{nil}}}
	if _, err := tcp4.ListenTCP(context.Background(), &net.TCPAddr{IP: net.LocalHostIP.IP()}); err == nil {
		t.Error("ListenTCP accepted tcp4 masks")
	}
	udp6 := FinalMask{familyMasks: familyMasks{udp6Masks: []UDPMask{nil}}}
	if _, err := udp6.ListenUDP(context.Background(), &net.UDPAddr{IP: net.LocalHostIP.IP()}); err == nil {
		t.Error("ListenUDP accepted udp6 masks")
	}
	if !(FinalMask{familyMasks: familyMasks{udp4Masks: []UDPMask{nil}}}).HasUDPMasks() {
		t.Error("HasUDPMasks ignored udp4 masks")
	}
}
