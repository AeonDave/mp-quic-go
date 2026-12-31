package quic

import (
	"net"

	"github.com/AeonDave/mp-quic-go/internal/protocol"
	"github.com/AeonDave/mp-quic-go/internal/udp"
)

type packetInfoWriter interface {
	WritePacketWithInfo(b []byte, addr net.Addr, info udp.PacketInfo, gsoSize uint16, ecn protocol.ECN) (int, error)
}

// A localAddrSelector is a connection that sends from multiple sockets, depending on the packet info.
type localAddrSelector interface {
	// localAddrFor returns the local address that packets with this packet info are sent from.
	localAddrFor(udp.PacketInfo) net.Addr
}

// sendLocalAddr returns the local address that packets with the packet info are sent from.
func sendLocalAddr(c udp.Conn, info udp.PacketInfo) net.Addr {
	if s, ok := c.(localAddrSelector); ok {
		return s.localAddrFor(info)
	}
	localAddr := c.LocalAddr()
	if info.Addr.IsValid() {
		if udpAddr, ok := localAddr.(*net.UDPAddr); ok {
			addrCopy := *udpAddr
			addrCopy.IP = info.Addr.AsSlice()
			localAddr = &addrCopy
		}
	}
	return localAddr
}

func (c *sconn) newPathConn(remote net.Addr, info udp.PacketInfo) sendConn {
	return newSendConn(c.Conn, remote, info, c.logger)
}

func (c *sconn) writeWithInfo(writer packetInfoWriter, p []byte, addr net.Addr, info udp.PacketInfo, gsoSize uint16, ecn protocol.ECN) error {
	_, err := writer.WritePacketWithInfo(p, addr, info, gsoSize, ecn)
	if err != nil && udp.IsGSOError(err) {
		// disable GSO for future calls
		c.gotGSOError = true
		if c.logger.Debug() {
			c.logger.Debugf("GSO failed when sending to %s", addr)
		}
		// send out the packets one by one
		for len(p) > 0 {
			l := min(len(p), int(gsoSize))
			if _, err := writer.WritePacketWithInfo(p[:l], addr, info, 0, ecn); err != nil {
				return err
			}
			p = p[l:]
		}
		return nil
	}
	return err
}

// sendConnInfo returns the packet info that a sendConn sends with.
func sendConnInfo(c sendConn) udp.PacketInfo {
	if sc, ok := c.(*sconn); ok {
		return sc.remoteAddrInfo.Load().info
	}
	return udp.PacketInfo{}
}
