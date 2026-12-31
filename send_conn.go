package quic

import (
	"net"
	"sync/atomic"

	"github.com/AeonDave/mp-quic-go/internal/protocol"
	"github.com/AeonDave/mp-quic-go/internal/udp"
	"github.com/AeonDave/mp-quic-go/internal/utils"
)

// A sendConn allows sending using a simple Write() on a non-connected packet conn.
type sendConn interface {
	Write(b []byte, gsoSize uint16, ecn protocol.ECN) error
	WriteTo([]byte, net.Addr, udp.PacketInfo) error
	Close() error
	LocalAddr() net.Addr
	RemoteAddr() net.Addr
	ChangeRemoteAddr(addr net.Addr, info udp.PacketInfo)

	// newPathConn returns a sendConn that sends on the same underlying connection,
	// to the remote address, from the local address contained in the packet info.
	// It is used for the paths of IETF Multipath QUIC.
	newPathConn(remote net.Addr, info udp.PacketInfo) sendConn

	capabilities() udp.Capabilities
}

type packetInfoWriter interface {
	WritePacketWithInfo(b []byte, addr net.Addr, info udp.PacketInfo, gsoSize uint16, ecn protocol.ECN) (int, error)
}

type remoteAddrInfo struct {
	addr net.Addr
	info udp.PacketInfo
	oob  []byte
	// the local address, which depends on the packet info
	localAddr net.Addr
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

type sconn struct {
	udp.Conn

	remoteAddrInfo atomic.Pointer[remoteAddrInfo]

	logger utils.Logger

	// If GSO enabled, and we receive a GSO error for this remote address, GSO is disabled.
	gotGSOError bool
	// Used to catch the error sometimes returned by the first sendmsg call on Linux,
	// see https://github.com/golang/go/issues/63322.
	wroteFirstPacket bool
}

var _ sendConn = &sconn{}

func newSendConn(c udp.Conn, remote net.Addr, info udp.PacketInfo, logger utils.Logger) *sconn {
	oob := info.OOB()
	// increase oob slice capacity, so we can add the UDP_SEGMENT and ECN control messages without allocating
	l := len(oob)
	oob = append(oob, make([]byte, 64)...)[:l]
	sc := &sconn{
		Conn:   c,
		logger: logger,
	}
	sc.remoteAddrInfo.Store(&remoteAddrInfo{
		addr:      remote,
		info:      info,
		oob:       oob,
		localAddr: sendLocalAddr(c, info),
	})
	return sc
}

func (c *sconn) newPathConn(remote net.Addr, info udp.PacketInfo) sendConn {
	return newSendConn(c.Conn, remote, info, c.logger)
}

func (c *sconn) Write(p []byte, gsoSize uint16, ecn protocol.ECN) error {
	ai := c.remoteAddrInfo.Load()
	// A connection that manages multiple sockets (e.g. the MultiSocketManager)
	// selects the socket based on the local address in the packet info.
	if writer, ok := c.Conn.(packetInfoWriter); ok {
		return c.writeWithInfo(writer, p, ai.addr, ai.info, gsoSize, ecn)
	}
	err := c.writePacket(p, ai.addr, ai.oob, gsoSize, ecn)
	if err != nil && udp.IsGSOError(err) {
		// disable GSO for future calls
		c.gotGSOError = true
		if c.logger.Debug() {
			c.logger.Debugf("GSO failed when sending to %s", ai.addr)
		}
		// send out the packets one by one
		for len(p) > 0 {
			l := min(len(p), int(gsoSize))
			if err := c.writePacket(p[:l], ai.addr, ai.oob, 0, ecn); err != nil {
				return err
			}
			p = p[l:]
		}
		return nil
	}
	return err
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

func (c *sconn) writePacket(p []byte, addr net.Addr, oob []byte, gsoSize uint16, ecn protocol.ECN) error {
	_, err := c.WritePacket(p, addr, oob, gsoSize, ecn)
	if err != nil && !c.wroteFirstPacket && udp.IsPermissionError(err) {
		_, err = c.WritePacket(p, addr, oob, gsoSize, ecn)
	}
	c.wroteFirstPacket = true
	return err
}

func (c *sconn) WriteTo(b []byte, addr net.Addr, info udp.PacketInfo) error {
	// A connection that manages multiple sockets (e.g. the MultiSocketManager)
	// selects the socket based on the local address in the packet info.
	if writer, ok := c.Conn.(packetInfoWriter); ok {
		_, err := writer.WritePacketWithInfo(b, addr, info, 0, protocol.ECNUnsupported)
		return err
	}
	_, err := c.WritePacket(b, addr, info.OOB(), 0, protocol.ECNUnsupported)
	return err
}

func (c *sconn) capabilities() udp.Capabilities {
	capabilities := c.Capabilities()
	if capabilities.GSO {
		capabilities.GSO = !c.gotGSOError
	}
	return capabilities
}

// ChangeRemoteAddr changes the remote address.
// If the packet info contains a local address, packets are sent from that address from now on.
func (c *sconn) ChangeRemoteAddr(addr net.Addr, info udp.PacketInfo) {
	localAddr := c.remoteAddrInfo.Load().localAddr
	if info.Addr.IsValid() {
		localAddr = sendLocalAddr(c.Conn, info)
	}
	c.remoteAddrInfo.Store(&remoteAddrInfo{
		addr:      addr,
		info:      info,
		oob:       info.OOB(),
		localAddr: localAddr,
	})
}

// sendConnInfo returns the packet info that a sendConn sends with.
func sendConnInfo(c sendConn) udp.PacketInfo {
	if sc, ok := c.(*sconn); ok {
		return sc.remoteAddrInfo.Load().info
	}
	return udp.PacketInfo{}
}

func (c *sconn) RemoteAddr() net.Addr { return c.remoteAddrInfo.Load().addr }
func (c *sconn) LocalAddr() net.Addr  { return c.remoteAddrInfo.Load().localAddr }
