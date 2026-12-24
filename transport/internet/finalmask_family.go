package internet

import (
	"context"
	"slices"

	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/serial"
)

var errUDPFamilyListen = errors.New("finalmask udp4/udp6 apply to dialing only; use udp on an inbound")

// familyMasks holds the family-specific outbound masks of a FinalMask: used in place of
// tcpMasks/udpMasks when the dialed connection's remote IP is of that family, and mutually
// exclusive with the generic list of the same protocol (enforced at config build). Dial side
// only, the listen/accept path keeps the generic lists.
type familyMasks struct {
	tcp4Masks []TCPMask
	tcp6Masks []TCPMask
	udp4Masks []UDPMask
	udp6Masks []UDPMask
}

func (m familyMasks) hasTCPFamily() bool { return len(m.tcp4Masks)+len(m.tcp6Masks) > 0 }
func (m familyMasks) hasUDPFamily() bool { return len(m.udp4Masks)+len(m.udp6Masks) > 0 }

// setFamilyMasks builds the family lists of s. Like NewFinalMask it reverses each list so
// config order (first = outermost) becomes apply order.
func (m *familyMasks) setFamilyMasks(s *StreamConfig) (err error) {
	if s == nil {
		return nil
	}
	if m.tcp4Masks, err = buildFamilyMasks[TCPMask]("tcp4", s.Tcp4Masks); err != nil {
		return err
	}
	if m.tcp6Masks, err = buildFamilyMasks[TCPMask]("tcp6", s.Tcp6Masks); err != nil {
		return err
	}
	if m.udp4Masks, err = buildFamilyMasks[UDPMask]("udp4", s.Udp4Masks); err != nil {
		return err
	}
	m.udp6Masks, err = buildFamilyMasks[UDPMask]("udp6", s.Udp6Masks)
	return err
}

func buildFamilyMasks[T any](name string, src []*serial.TypedMessage) ([]T, error) {
	var masks []T
	for _, m := range src {
		mask := common.Must2(m.GetInstance()).(T)
		// Family lists are applied only after the dial (to learn the family), so a
		// dial-controlling mask (HandleDial, e.g. udphop/xicmp) has nothing to dial there.
		if _, ok := any(mask).(interface{ HandleDial() }); ok {
			return nil, errors.New(`finalmask: a dial-controlling mask (e.g. udphop/xicmp) can't be used in "`, name, `"`)
		}
		masks = append(masks, mask)
	}
	slices.Reverse(masks)
	return masks, nil
}

// tcpFor returns the TCP masks for a connection to dest whose remote address is addr.
func (m familyMasks) tcpFor(addr net.Addr, dest net.Destination) []TCPMask {
	if dialedIPv6(addr, dest) {
		return m.tcp6Masks
	}
	return m.tcp4Masks
}

// dialedIPv6 reports whether a connection to dest with the remote address addr uses IPv6.
// When addr carries no IP, as behind a dialerProxy (0.0.0.0), dest's IP decides.
func dialedIPv6(addr net.Addr, dest net.Destination) bool {
	ip := addrIP(addr)
	if (ip == nil || ip.IsUnspecified()) && dest.Address.Family().IsIP() {
		ip = dest.Address.IP()
	}
	return ip != nil && ip.To4() == nil
}

// dialUDPFamily dials first, and then applies the UDP masks for the remote IP's family.
func (fm FinalMask) dialUDPFamily(ctx context.Context, dest net.Destination) (net.Conn, error) {
	conn, addr, err := fm.dialBaseUDPPacket(ctx, dest)
	if err != nil {
		return nil, err
	}
	masks := fm.udp4Masks
	if dialedIPv6(addr, dest) {
		masks = fm.udp6Masks
	}
	dialer := fm.maskDialer()
	conn, err = wrapUDPMasks(ctx, conn, masks, func(mask UDPMask, c net.PacketConn) (net.PacketConn, error) {
		if c == nil {
			return mask.WrapPacketConnClient(ctx, nil, nil, nil)
		}
		return mask.WrapPacketConnClient(ctx, c, &dest, dialer)
	})
	if err != nil {
		return nil, err
	}
	return &net.PacketConnWrapper{PacketConn: conn, Dest: addr}, nil
}

// HasUDPMasks reports whether fm changes the datagrams it sends and receives.
// Without UDP masks, DialUDP and ListenUDP give the plain socket.
func (fm FinalMask) HasUDPMasks() bool {
	return len(fm.udpMasks) > 0 || fm.hasUDPFamily()
}
