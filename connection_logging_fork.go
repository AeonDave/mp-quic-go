package quic

import (
	"net"
	"strconv"

	"github.com/AeonDave/mp-quic-go/internal/protocol"
	"github.com/AeonDave/mp-quic-go/internal/udp"
	"github.com/AeonDave/mp-quic-go/internal/wire"
)

// The TupleIDs used for the server's preferred address (client only).
// Once the client migrated to the preferred address, it is the 4-tuple of the active path (or path 0),
// and the client might still receive packets from the server's original address.
const (
	preferredAddrTupleID = "preferred"
	originalAddrTupleID  = "original"
)

// multipathTupleID returns the TupleID of the 4-tuple that a path of IETF Multipath QUIC currently uses.
// Path 0 uses the TupleID "". When a path migrates, its TupleID is assigned to the new 4-tuple.
func multipathTupleID(id protocol.PathID) string {
	if id == 0 {
		return ""
	}
	return "path" + strconv.FormatUint(uint64(id), 10)
}

// multipathProbeTupleID returns the TupleID of another 4-tuple that is validated on a path of IETF Multipath QUIC,
// see tupleManager.
func multipathProbeTupleID(id protocol.PathID, tuple pathID) string {
	return "path" + strconv.FormatUint(uint64(id), 10) + "-" + strconv.FormatInt(int64(tuple), 10)
}

// activeTupleID returns the TupleID of the 4-tuple that packets are sent on.
// The path ID is only used with IETF Multipath QUIC.
func (c *Conn) activeTupleID(id protocol.PathID) string {
	if c.mp == nil || !c.mp.active {
		return ""
	}
	return multipathTupleID(id)
}

// receivedTupleID returns the TupleID of the 4-tuple that a packet was received on.
// path is the RFC 9000 path, mpPathID is the path of IETF Multipath QUIC.
// It must only be called if the connection has a qlogger.
func (c *Conn) receivedTupleID(p receivedPacket, path pathID, mpPathID protocol.PathID) string {
	if path != activePathID {
		return strconv.FormatInt(int64(path), 10)
	}
	if m := c.prefAddrMigration; m != nil && mpPathID == 0 {
		isPreferredAddr := peerAddrsEqual(p.remoteAddr, m.addr)
		switch {
		case isPreferredAddr && m.validating():
			return preferredAddrTupleID
		case !isPreferredAddr && m.state == preferredAddrMigrated:
			return originalAddrTupleID
		}
	}
	if c.mp == nil || !c.mp.active {
		return ""
	}
	// Only the client migrates paths. The server validates the new 4-tuple, see handleMultipathPacketOnPath.
	if mpPath := c.mp.paths[mpPathID]; c.perspective == protocol.PerspectiveServer &&
		mpPath != nil && mpPath.state != mpPathAbandoned && !pathUsesAddrs(c.pathSendConn(mpPath), p.remoteAddr, p.info) {
		id, isNew := c.pathMigrationManager(mpPath).TupleID(p.remoteAddr, p.info.Addr.Unmap())
		tupleID := multipathProbeTupleID(mpPathID, id)
		if isNew {
			c.qlogger.RecordEvent(tupleAssignedEvent(tupleID, c.localAddrForPacketInfo(p.remoteAddr, p.info), p.remoteAddr))
		}
		return tupleID
	}
	return multipathTupleID(mpPathID)
}

// localAddrForPacketInfo returns the local address used for sending packets with this packet info.
func (c *Conn) localAddrForPacketInfo(remoteAddr net.Addr, info udp.PacketInfo) net.Addr {
	if !info.Addr.IsValid() {
		return c.conn.LocalAddr()
	}
	return c.conn.newPathConn(remoteAddr, info).LocalAddr()
}

// qlogTupleAssigned logs that a TupleID is assigned to a 4-tuple.
func (c *Conn) qlogTupleAssigned(tupleID string, local, remote net.Addr) {
	if c.qlogger != nil {
		c.qlogger.RecordEvent(tupleAssignedEvent(tupleID, local, remote))
	}
}

// qlogAddressDiscovery returns the value of the address_discovery transport parameter,
// or nil if the parameter is not sent.
func qlogAddressDiscovery(m wire.AddressDiscoveryMode) *uint64 {
	if m == wire.AddressDiscoveryUnsupported {
		return nil
	}
	val := uint64(m - 1)
	return &val
}
