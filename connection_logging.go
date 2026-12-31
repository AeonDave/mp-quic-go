package quic

import (
	"net"
	"net/netip"
	"slices"
	"strconv"

	"github.com/AeonDave/mp-quic-go/internal/protocol"
	"github.com/AeonDave/mp-quic-go/internal/udp"
	"github.com/AeonDave/mp-quic-go/internal/wire"
	"github.com/AeonDave/mp-quic-go/qlog"
)

// ConvertFrame converts a wire.Frame into a logging.Frame.
// This makes it possible for external packages to access the frames.
// Furthermore, it removes the data slices from CRYPTO and STREAM frames.
func toQlogFrame(frame wire.Frame) qlog.Frame {
	switch f := frame.(type) {
	case *wire.AckFrame:
		// We use a pool for ACK frames.
		// Implementations of the tracer interface may hold on to frames, so we need to make a copy here.
		return qlog.Frame{Frame: toQlogAckFrame(f)}
	case *wire.CryptoFrame:
		return qlog.Frame{
			Frame: &qlog.CryptoFrame{
				Offset: int64(f.Offset),
				Length: int64(len(f.Data)),
			},
		}
	case *wire.StreamFrame:
		return qlog.Frame{
			Frame: &qlog.StreamFrame{
				StreamID: f.StreamID,
				Offset:   int64(f.Offset),
				Length:   int64(f.DataLen()),
				Fin:      f.Fin,
			},
		}
	case *wire.DatagramFrame:
		return qlog.Frame{
			Frame: &qlog.DatagramFrame{
				Length: int64(len(f.Data)),
			},
		}
	case *rawFrame:
		return qlog.Frame{Frame: &qlog.UnknownFrame{FrameType: f.frameType}}
	default:
		return qlog.Frame{Frame: frame}
	}
}

func toQlogAckFrame(f *wire.AckFrame) *qlog.AckFrame {
	ack := &qlog.AckFrame{
		AckRanges: slices.Clone(f.AckRanges),
		DelayTime: f.DelayTime,
		ECNCE:     f.ECNCE,
		ECT0:      f.ECT0,
		ECT1:      f.ECT1,
		PathID:    f.PathID,
		HasPathID: f.HasPathID,
	}
	return ack
}

func (c *Conn) logLongHeaderPacket(p *longHeaderPacket, ecn protocol.ECN, datagramPayloadChecksum qlog.DatagramPayloadChecksum) {
	// quic-go logging
	if c.logger.Debug() {
		p.header.Log(c.logger)
		if p.ack != nil {
			wire.LogFrame(c.logger, p.ack, true)
		}
		for _, frame := range p.frames {
			wire.LogFrame(c.logger, frame.Frame, true)
		}
		for _, frame := range p.streamFrames {
			wire.LogFrame(c.logger, frame.Frame, true)
		}
	}

	// tracing
	if c.qlogger != nil {
		numFrames := len(p.frames) + len(p.streamFrames)
		if p.ack != nil {
			numFrames++
		}
		if p.PaddingLength > 0 {
			numFrames++
		}
		frames := make([]qlog.Frame, 0, numFrames)
		if p.ack != nil {
			frames = append(frames, toQlogFrame(p.ack))
		}
		// PADDING is serialized right after the ACK frame
		if p.PaddingLength > 0 {
			frames = append(frames, qlog.Frame{Frame: &qlog.PaddingFrame{Length: int64(p.PaddingLength)}})
		}
		for _, f := range p.frames {
			frames = append(frames, toQlogFrame(f.Frame))
		}
		for _, f := range p.streamFrames {
			frames = append(frames, toQlogFrame(f.Frame))
		}
		c.qlogger.RecordEvent(qlog.PacketSent{
			Header: qlog.PacketHeader{
				PacketType:       toQlogPacketType(p.header.Type),
				KeyPhaseBit:      p.header.KeyPhase,
				PacketNumber:     p.header.PacketNumber,
				Version:          p.header.Version,
				SrcConnectionID:  p.header.SrcConnectionID,
				DestConnectionID: p.header.DestConnectionID,
			},
			Raw: qlog.RawInfo{
				Length:        int(p.length),
				PayloadLength: int(p.payloadLen),
			},
			DatagramPayloadChecksum: datagramPayloadChecksum,
			Frames:                  frames,
			ECN:                     toQlogECN(ecn),
		})
	}
}

func (c *Conn) logShortHeaderPacket(p shortHeaderPacket, ecn protocol.ECN, size protocol.ByteCount) {
	c.logShortHeaderPacketWithDatagramPayloadChecksum(p, ecn, size, false, 0, c.activeTupleID(protocol.PathID(p.PathID)))
}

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

func (c *Conn) logShortHeaderPacketWithDatagramPayloadChecksum(p shortHeaderPacket, ecn protocol.ECN, size protocol.ByteCount, isCoalesced bool, datagramPayloadChecksum qlog.DatagramPayloadChecksum, tuple string) {
	if c.logger.Debug() && !isCoalesced {
		c.logger.Debugf("-> Sending packet %d (%d bytes) for connection %s, 1-RTT (ECN: %s)", p.PacketNumber, size, c.logID, ecn)
	}
	// quic-go logging
	if c.logger.Debug() {
		wire.LogShortHeader(c.logger, p.DestConnID, p.PacketNumber, p.PacketNumberLen, p.KeyPhase)
		if p.Ack != nil {
			wire.LogFrame(c.logger, p.Ack, true)
		}
		for _, ack := range p.ExtraAcks {
			wire.LogFrame(c.logger, ack, true)
		}
		for _, f := range p.Frames {
			wire.LogFrame(c.logger, f.Frame, true)
		}
		for _, f := range p.StreamFrames {
			wire.LogFrame(c.logger, f.Frame, true)
		}
	}

	// tracing
	if c.qlogger != nil {
		numFrames := len(p.Frames) + len(p.StreamFrames) + len(p.ExtraAcks)
		if p.Ack != nil {
			numFrames++
		}
		if p.PaddingLength > 0 {
			numFrames++
		}
		fs := make([]qlog.Frame, 0, numFrames)
		if p.Ack != nil {
			fs = append(fs, toQlogFrame(p.Ack))
		}
		for _, ack := range p.ExtraAcks {
			fs = append(fs, toQlogFrame(ack))
		}
		// PADDING is serialized right after the ACK frames
		if p.PaddingLength > 0 {
			fs = append(fs, qlog.Frame{Frame: &qlog.PaddingFrame{Length: int64(p.PaddingLength)}})
		}
		for _, f := range p.Frames {
			fs = append(fs, toQlogFrame(f.Frame))
		}
		for _, f := range p.StreamFrames {
			fs = append(fs, toQlogFrame(f.Frame))
		}
		header := qlog.PacketHeader{
			PacketType:       qlog.PacketType1RTT,
			KeyPhaseBit:      p.KeyPhase,
			PacketNumber:     p.PacketNumber,
			Version:          c.version,
			DestConnectionID: p.DestConnID,
		}
		// With IETF Multipath QUIC, packet numbers are only unique per path.
		if c.mp != nil && c.mp.active {
			header.PathID = protocol.PathID(p.PathID)
			header.HasPathID = true
		}
		c.qlogger.RecordEvent(qlog.PacketSent{
			Header: header,
			Raw: qlog.RawInfo{
				Length:        int(size),
				PayloadLength: int(p.PayloadLength),
			},
			DatagramPayloadChecksum: datagramPayloadChecksum,
			Frames:                  fs,
			ECN:                     toQlogECN(ecn),
			IsMTUProbePacket:        p.IsPathMTUProbePacket,
			Tuple:                   tuple,
		})
	}
}

func (c *Conn) logCoalescedPacket(packet *coalescedPacket, ecn protocol.ECN) {
	var datagramPayloadChecksum qlog.DatagramPayloadChecksum
	if c.qlogger != nil {
		datagramPayloadChecksum = qlog.CalculateDatagramPayloadChecksum(packet.buffer.Data)
	}
	if c.logger.Debug() {
		// There's a short period between dropping both Initial and Handshake keys and completion of the handshake,
		// during which we might call PackCoalescedPacket but just pack a short header packet.
		if len(packet.longHdrPackets) == 0 && packet.shortHdrPacket != nil {
			c.logShortHeaderPacketWithDatagramPayloadChecksum(
				*packet.shortHdrPacket,
				ecn,
				packet.shortHdrPacket.Length,
				false,
				datagramPayloadChecksum,
				c.activeTupleID(protocol.PathID(packet.shortHdrPacket.PathID)),
			)
			return
		}
		if len(packet.longHdrPackets) > 1 {
			c.logger.Debugf("-> Sending coalesced packet (%d parts, %d bytes) for connection %s", len(packet.longHdrPackets), packet.buffer.Len(), c.logID)
		} else {
			c.logger.Debugf("-> Sending packet %d (%d bytes) for connection %s, %s", packet.longHdrPackets[0].header.PacketNumber, packet.buffer.Len(), c.logID, packet.longHdrPackets[0].EncryptionLevel())
		}
	}
	for _, p := range packet.longHdrPackets {
		c.logLongHeaderPacket(p, ecn, datagramPayloadChecksum)
	}
	if p := packet.shortHdrPacket; p != nil {
		c.logShortHeaderPacketWithDatagramPayloadChecksum(*p, ecn, p.Length, true, datagramPayloadChecksum, c.activeTupleID(protocol.PathID(p.PathID)))
	}
}

func (c *Conn) qlogTransportParameters(tp *wire.TransportParameters, sentBy protocol.Perspective) {
	ev := qlog.ParametersSet{
		SentBy:                          sentBy,
		OriginalDestinationConnectionID: tp.OriginalDestinationConnectionID,
		InitialSourceConnectionID:       tp.InitialSourceConnectionID,
		RetrySourceConnectionID:         tp.RetrySourceConnectionID,
		StatelessResetToken:             tp.StatelessResetToken,
		DisableActiveMigration:          tp.DisableActiveMigration,
		MaxIdleTimeout:                  tp.MaxIdleTimeout,
		MaxUDPPayloadSize:               tp.MaxUDPPayloadSize,
		AckDelayExponent:                tp.AckDelayExponent,
		MaxAckDelay:                     tp.MaxAckDelay,
		ActiveConnectionIDLimit:         tp.ActiveConnectionIDLimit,
		InitialMaxData:                  tp.InitialMaxData,
		InitialMaxStreamDataBidiLocal:   tp.InitialMaxStreamDataBidiLocal,
		InitialMaxStreamDataBidiRemote:  tp.InitialMaxStreamDataBidiRemote,
		InitialMaxStreamDataUni:         tp.InitialMaxStreamDataUni,
		InitialMaxStreamsBidi:           int64(tp.MaxBidiStreamNum),
		InitialMaxStreamsUni:            int64(tp.MaxUniStreamNum),
		MaxDatagramFrameSize:            tp.MaxDatagramFrameSize,
		EnableResetStreamAt:             tp.EnableResetStreamAt,
		EnableAddAddress:                tp.EnableAddAddress,
		GreaseQUICBit:                   tp.GreaseQUICBit,
		MinAckDelay:                     tp.MinAckDelay,
	}
	if tp.HasInitialMaxPathID {
		initialMaxPathID := tp.InitialMaxPathID
		ev.InitialMaxPathID = &initialMaxPathID
	}
	ev.AddressDiscovery = qlogAddressDiscovery(tp.AddressDiscovery)
	if sentBy == c.perspective {
		ev.Initiator = qlog.InitiatorLocal
	} else {
		ev.Initiator = qlog.InitiatorRemote
	}
	if tp.PreferredAddress != nil {
		ev.PreferredAddress = &qlog.PreferredAddress{
			IPv4:                tp.PreferredAddress.IPv4,
			IPv6:                tp.PreferredAddress.IPv6,
			ConnectionID:        tp.PreferredAddress.ConnectionID,
			StatelessResetToken: tp.PreferredAddress.StatelessResetToken,
		}
	}
	if vi := tp.VersionInformation; vi != nil {
		ev.VersionInformation = &qlog.VersionInformationParameter{
			ChosenVersion:     vi.ChosenVersion,
			AvailableVersions: vi.AvailableVersions,
		}
	}
	c.qlogger.RecordEvent(ev)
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

func toQlogECN(ecn protocol.ECN) qlog.ECN {
	//nolint:exhaustive // only need to handle the 3 valid values
	switch ecn {
	case protocol.ECT0:
		return qlog.ECT0
	case protocol.ECT1:
		return qlog.ECT1
	case protocol.ECNCE:
		return qlog.ECNCE
	default:
		return qlog.ECNUnsupported
	}
}

func toQlogPacketType(pt protocol.PacketType) qlog.PacketType {
	var qpt qlog.PacketType
	switch pt {
	case protocol.PacketTypeInitial:
		qpt = qlog.PacketTypeInitial
	case protocol.PacketTypeHandshake:
		qpt = qlog.PacketTypeHandshake
	case protocol.PacketType0RTT:
		qpt = qlog.PacketType0RTT
	case protocol.PacketTypeRetry:
		qpt = qlog.PacketTypeRetry
	}
	return qpt
}

func toTupleEndpointInfo(addr *net.UDPAddr) qlog.TupleEndpointInfo {
	if addr == nil {
		return qlog.TupleEndpointInfo{}
	}

	var info qlog.TupleEndpointInfo
	if addr.IP == nil || addr.IP.To4() != nil {
		addrPort := netip.AddrPortFrom(netip.AddrFrom4([4]byte(addr.IP.To4())), uint16(addr.Port))
		if addrPort.IsValid() {
			info.IPv4 = addrPort
		}
	} else {
		addrPort := netip.AddrPortFrom(netip.AddrFrom16([16]byte(addr.IP.To16())), uint16(addr.Port))
		if addrPort.IsValid() {
			info.IPv6 = addrPort
		}
	}
	return info
}

func startedConnectionEvent(local, remote *net.UDPAddr) qlog.StartedConnection {
	localInfo, remoteInfo := toTupleEndpointInfos(local, remote)
	return qlog.StartedConnection{Local: localInfo, Remote: remoteInfo}
}

func tupleAssignedEvent(tupleID string, local, remote net.Addr) qlog.TupleAssigned {
	localAddr, _ := local.(*net.UDPAddr)
	remoteAddr, _ := remote.(*net.UDPAddr)
	localInfo, remoteInfo := toTupleEndpointInfos(localAddr, remoteAddr)
	return qlog.TupleAssigned{TupleID: tupleID, Local: localInfo, Remote: remoteInfo}
}

// toTupleEndpointInfos converts the local and remote address using consistent logic
// for both endpoints. If the local address is unspecified (e.g., dual-stack
// listener), it selects the family based on the remote address and uses the
// unspecified address of that family with the local port.
func toTupleEndpointInfos(local, remote *net.UDPAddr) (localInfo, remoteInfo qlog.TupleEndpointInfo) {
	if remote != nil {
		remoteInfo = toTupleEndpointInfo(remote)
	}
	if local != nil {
		if local.IP == nil || local.IP.IsUnspecified() {
			// Choose local family based on the remote address family.
			if remote != nil && remote.IP.To4() != nil {
				ap := netip.AddrPortFrom(netip.AddrFrom4([4]byte{}), uint16(local.Port))
				if ap.IsValid() {
					localInfo.IPv4 = ap
				}
			} else if remote != nil && remote.IP.To16() != nil && remote.IP.To4() == nil {
				ap := netip.AddrPortFrom(netip.AddrFrom16([16]byte{}), uint16(local.Port))
				if ap.IsValid() {
					localInfo.IPv6 = ap
				}
			}
		} else {
			localInfo = toTupleEndpointInfo(local)
		}
	}
	return localInfo, remoteInfo
}
