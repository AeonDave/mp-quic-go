package quic

import (
	"fmt"
	"slices"

	"github.com/AeonDave/mp-quic-go/internal/ackhandler"
	"github.com/AeonDave/mp-quic-go/internal/monotime"
	"github.com/AeonDave/mp-quic-go/internal/protocol"
	"github.com/AeonDave/mp-quic-go/internal/qerr"
	"github.com/AeonDave/mp-quic-go/internal/udp"
	"github.com/AeonDave/mp-quic-go/internal/wire"
)

// A pathAckFrameSource provides the ACK frames of IETF Multipath QUIC, which acknowledge the packets of one path.
type pathAckFrameSource interface {
	GetAckFrameForPath(_ protocol.PathID, now monotime.Time, onlyIfQueued bool) *wire.AckFrame
	AckDuePaths(now monotime.Time) []protocol.PathID
}

// A pathPacketNumberManager manages the packet numbers of the paths of IETF Multipath QUIC.
type pathPacketNumberManager interface {
	PeekPacketNumberForPath(protocol.PathID, protocol.PacketNumberSpace) (protocol.PacketNumber, protocol.PacketNumberLen)
	PopPacketNumberForPath(protocol.PathID, protocol.PacketNumberSpace) protocol.PacketNumber
}

// errPacketNumbersExhausted is returned when the next packet number reaches the largest packet number.
// The connection is then closed without sending any further packets (section 12.3 of RFC 9000).
var errPacketNumbersExhausted = &qerr.TransportError{
	ErrorCode:    qerr.InternalError,
	ErrorMessage: "packet numbers exhausted",
}

// An mpFrameSource provides frames that need to be sent on a specific path of IETF Multipath QUIC,
// e.g. PATH_RESPONSE frames.
type mpFrameSource interface {
	HasPathFrames(protocol.PathID) bool
	AppendPathFrames(_ []ackhandler.Frame, _ protocol.PathID, maxLen protocol.ByteCount, _ protocol.Version) ([]ackhandler.Frame, protocol.ByteCount)
}

// An observedAddressSource provides the OBSERVED_ADDRESS frames of QUIC Address Discovery
// (draft-ietf-quic-address-discovery-01), which need to be sent on a specific path.
type observedAddressSource interface {
	HasObservedAddress(protocol.PathID) bool
	AppendObservedAddress(_ []ackhandler.Frame, _ protocol.PathID, maxLen protocol.ByteCount, _ protocol.Version) ([]ackhandler.Frame, protocol.ByteCount)
}

// EnableMultipath enables IETF Multipath QUIC.
func (p *packetPacker) EnableMultipath(getDestConnID func(protocol.PathID) (protocol.ConnectionID, bool), pathFrames mpFrameSource) {
	p.multipath = true
	p.getPathDestConnID = getDestConnID
	p.pathFrames = pathFrames
}

// EnableAddressDiscovery enables sending of OBSERVED_ADDRESS frames.
// They are only sent in 1-RTT packets.
func (p *packetPacker) EnableAddressDiscovery(s observedAddressSource) {
	p.observedAddrs = s
}

// EnableQUICBitGreasing sets the QUIC Bit of all packets packed from now on to a random value.
// It must only be called once the peer's transport parameters were processed,
// and if the peer sent the grease_quic_bit transport parameter (section 3.1 of RFC 9287).
func (p *packetPacker) EnableQUICBitGreasing() {
	p.greaseQUICBit = true
}

// maybeGreaseQUICBit sets the QUIC Bit of the first byte of the header to a random value, if enabled.
// The first byte is protected by the AEAD, so this needs to happen before the packet is sealed.
func (p *packetPacker) maybeGreaseQUICBit(firstByte *byte) {
	if p.greaseQUICBit && p.rand.Uint32()&1 == 0 {
		*firstByte &^= 0x40
	}
}

// destConnID returns the destination connection ID for a 1-RTT packet sent on a path.
// Without IETF Multipath QUIC, the same connection ID is used on all paths.
// With IETF Multipath QUIC, packets are only sent on a path once the peer provided a connection ID for it
// (section 3.1 of draft-ietf-quic-multipath-21). Packets are never sent with an empty connection ID instead.
func (p *packetPacker) destConnID(pathID protocol.PathID) (protocol.ConnectionID, error) {
	if p.multipath && pathID != 0 {
		connID, ok := p.getPathDestConnID(pathID)
		if !ok {
			return protocol.ConnectionID{}, fmt.Errorf("no connection ID available for path %d", pathID)
		}
		return connID, nil
	}
	return p.getDestConnID(), nil
}

// pathValidationPadding returns the padding that expands a datagram containing a PATH_CHALLENGE or PATH_RESPONSE
// frame to 1200 bytes (sections 8.2.1 and 8.2.2 of RFC 9000). size is the size of the datagram without padding,
// and pl the payload of its 1-RTT packet. The datagram is not expanded beyond maxSize, and not at all if the
// anti-amplification limit doesn't allow sending a datagram of 1200 bytes.
func (p *packetPacker) pathValidationPadding(pl payload, size, maxSize protocol.ByteCount, pathID protocol.PathID) protocol.ByteCount {
	padTo := min(protocol.ByteCount(protocol.MinInitialPacketSize), maxSize)
	if size >= padTo || !slices.ContainsFunc(pl.frames, isPathValidationFrame) {
		return 0
	}
	if p.amplificationBudget != nil && p.amplificationBudget(pathID) < protocol.MinInitialPacketSize {
		return 0
	}
	return padTo - size
}

func isPathValidationFrame(f ackhandler.Frame) bool {
	switch f.Frame.(type) {
	case *wire.PathChallengeFrame, *wire.PathResponseFrame:
		return true
	default:
		return false
	}
}

func (p *packetPacker) get0RTTVersion(v protocol.Version) protocol.Version {
	if p.zeroRTTVersion != 0 {
		return p.zeroRTTVersion
	}
	return v
}

// PackMultipathProbePacket packs a packet that carries frames bound to a path of IETF Multipath QUIC,
// i.e. PATH_CHALLENGE and PATH_RESPONSE frames, and the PATH_ACK frame for the path, if one is available
// (section 3.1 of draft-ietf-quic-multipath-21).
// The packet is sent to connID, which must be a connection ID of the path. A PATH_RESPONSE sent to another
// 4-tuple than the one the path uses needs a connection ID that isn't used on any other 4-tuple
// (section 9.5 of RFC 9000).
// The packet is padded to padTo bytes, and is never larger than maxPacketSize.
// It returns errNothingToPack if the frames don't fit.
// Like the path probe packets of RFC 9000, the packet is not congestion controlled.
func (p *packetPacker) PackMultipathProbePacket(
	pathID protocol.PathID,
	connID protocol.ConnectionID,
	frames []ackhandler.Frame,
	maxPacketSize, padTo protocol.ByteCount,
	now monotime.Time,
	v protocol.Version,
) (shortHeaderPacket, *udp.PacketBuffer, error) {
	s, err := p.cryptoSetup.Get1RTTSealer()
	if err != nil {
		return shortHeaderPacket{}, nil, err
	}
	pn, pnLen := p.pnManager.PeekPacketNumberForPath(pathID, protocol.PacketNumberSpaceAppData)
	maxPayloadSize := maxPacketSize - wire.ShortHeaderLen(connID, pnLen) - protocol.ByteCount(s.Overhead())
	var pl payload
	for _, f := range frames {
		// These frames are never retransmitted, but the sent packet handler expects a handler.
		if f.Handler == nil {
			f.Handler = emptyHandler{}
		}
		pl.frames = append(pl.frames, f)
		pl.length += f.Frame.Length(v)
	}
	if pl.length > maxPayloadSize {
		return shortHeaderPacket{}, nil, errNothingToPack
	}
	if ack := p.acks.GetAckFrameForPath(pathID, now, false); ack != nil {
		// Truncation keeps at least one ACK range, so the frame might still not fit.
		ack.Truncate(maxPayloadSize-pl.length, v)
		if l := ack.Length(v); pl.length+l <= maxPayloadSize {
			pl.ack = ack
			pl.length += l
		}
	}
	var padding protocol.ByteCount
	if size := p.shortHeaderPacketLength(connID, pnLen, pl) + protocol.ByteCount(s.Overhead()); size < padTo {
		padding = min(padTo, maxPacketSize) - size
	}
	buf := udp.GetPacketBuffer()
	packet, err := p.appendShortHeaderPacket(buf, connID, pn, pnLen, s.KeyPhase(), pl, padding, maxPacketSize, s, false, v, pathID)
	if err != nil {
		buf.Release()
		return shortHeaderPacket{}, nil, err
	}
	packet.IsPathProbePacket = true
	return packet, buf, nil
}

// PackPathPacket packs a 1-RTT packet that only carries the given frames, on a path of IETF Multipath QUIC.
// It is used for copies of frames sent on other paths (frame-level duplication and reinjection),
// and for PING frames sent on a path that potentially failed.
// Frames without a handler are never retransmitted. The frames must fit into a packet of maxPacketSize bytes.
// Unlike the probe packets used for path validation, the packet is congestion controlled.
func (p *packetPacker) PackPathPacket(
	pathID protocol.PathID,
	frames []ackhandler.Frame,
	streamFrames []ackhandler.StreamFrame,
	maxPacketSize protocol.ByteCount,
	v protocol.Version,
) (shortHeaderPacket, *udp.PacketBuffer, error) {
	if len(frames) == 0 && len(streamFrames) == 0 {
		return shortHeaderPacket{}, nil, errNothingToPack
	}
	s, err := p.cryptoSetup.Get1RTTSealer()
	if err != nil {
		return shortHeaderPacket{}, nil, err
	}
	connID, err := p.destConnID(pathID)
	if err != nil {
		return shortHeaderPacket{}, nil, err
	}
	pn, pnLen := p.pnManager.PeekPacketNumberForPath(pathID, protocol.PacketNumberSpaceAppData)
	pl := payload{frames: frames, streamFrames: streamFrames}
	for _, f := range frames {
		pl.length += f.Frame.Length(v)
	}
	for _, f := range streamFrames {
		pl.length += f.Frame.Length(v)
	}
	buf := udp.GetPacketBuffer()
	packet, err := p.appendShortHeaderPacket(buf, connID, pn, pnLen, s.KeyPhase(), pl, 0, maxPacketSize, s, false, v, pathID)
	if err != nil {
		buf.Release()
		return shortHeaderPacket{}, nil, err
	}
	return packet, buf, nil
}

// maxTruncatedPathAckSize is the largest possible size of a PATH_ACK frame that was truncated to a single ACK range:
// type (1 byte), path ID, largest acknowledged, ACK delay (8 bytes each), range count (1 byte),
// first ACK range and three ECN counts (8 bytes each).
// An additional PATH_ACK frame is only added to a packet if this many bytes are left.
const maxTruncatedPathAckSize protocol.ByteCount = 1 + 3*8 + 1 + 4*8

// appendExtraAcks adds the PATH_ACK frames that are due for other paths than the path the packet is sent on,
// in ascending order of their path IDs, as long as they fit into the packet (IETF Multipath QUIC).
// This way, acknowledgments for paths that are not used for sending (at the moment) are sent as well.
func (p *packetPacker) appendExtraAcks(pl *payload, maxPayloadSize protocol.ByteCount, now monotime.Time, v protocol.Version, pathID protocol.PathID) {
	for _, id := range p.acks.AckDuePaths(now) {
		if id == pathID {
			continue
		}
		if maxPayloadSize-pl.length < maxTruncatedPathAckSize {
			return
		}
		ack := p.acks.GetAckFrameForPath(id, now, true)
		if ack == nil {
			continue
		}
		ack.Truncate(maxPayloadSize-pl.length, v)
		pl.extraAcks = append(pl.extraAcks, ack)
		pl.length += ack.Length(v)
	}
}
