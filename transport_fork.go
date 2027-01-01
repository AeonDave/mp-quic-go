package quic

import (
	"net"

	"github.com/AeonDave/mp-quic-go/internal/wire"
)

// greasedQUICBitAcceptor is implemented by connections.
// They accept packets with the QUIC Bit set to 0 if they sent the grease_quic_bit transport parameter (RFC 9287).
type greasedQUICBitAcceptor interface {
	acceptsGreasedQUICBit() bool
}

// handleGreasedShortHeaderPacket handles a short header packet that has the QUIC Bit set to 0.
// If its connection ID belongs to a connection that accepts such packets, the packet is passed to it.
// If it is a stateless reset for such a connection, the connection is closed.
// Otherwise, it is not a QUIC packet, and handleGreasedShortHeaderPacket returns false.
func (t *Transport) handleGreasedShortHeaderPacket(p receivedPacket) bool {
	connID, err := wire.ParseConnectionID(p.data, t.connIDLen)
	if err != nil {
		return false
	}
	handler, ok := (*packetHandlerMap)(t).Get(connID)
	if !ok {
		return t.maybeHandleStatelessReset(p.data, true)
	}
	if a, ok := handler.(greasedQUICBitAcceptor); !ok || !a.acceptsGreasedQUICBit() {
		return false
	}
	handler.handlePacket(p)
	return true
}

// remoteAddrForDial maps an unspecified IP address (0.0.0.0 or ::) to the loopback address of the same address family,
// on the platforms where packets can't be sent to an unspecified address. The net package does the same when dialing (see
// internetSocket in net/ipsock_posix.go), except on macOS, where sendmsg fails with EHOSTUNREACH. Other platforms send
// these packets to the local host.
func remoteAddrForDial(goos string, addr net.Addr) net.Addr {
	switch goos {
	case "aix", "darwin", "ios", "freebsd", "windows", "openbsd", "js", "wasip1":
	default:
		return addr
	}
	udpAddr, ok := addr.(*net.UDPAddr)
	if !ok || udpAddr == nil || (len(udpAddr.IP) > 0 && !udpAddr.IP.IsUnspecified()) {
		return addr
	}
	ip := net.IPv4(127, 0, 0, 1)
	if len(udpAddr.IP) > 0 && udpAddr.IP.To4() == nil {
		ip = net.IPv6loopback
	}
	return &net.UDPAddr{IP: ip, Port: udpAddr.Port, Zone: udpAddr.Zone}
}
