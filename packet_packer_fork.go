package quic

import (
	"fmt"
	"slices"

	"github.com/AeonDave/mp-quic-go/internal/ackhandler"
	"github.com/AeonDave/mp-quic-go/internal/handshake"
	"github.com/AeonDave/mp-quic-go/internal/monotime"
	"github.com/AeonDave/mp-quic-go/internal/protocol"
	"github.com/AeonDave/mp-quic-go/internal/qerr"
	"github.com/AeonDave/mp-quic-go/internal/udp"
	"github.com/AeonDave/mp-quic-go/internal/wire"
)

// A pathPacker packs packets for the paths of IETF Multipath QUIC, and for the extensions of this module.
// The methods of quic-go's packer interface pack packets for path 0, and so do the ...ForPath methods if the path ID is 0.
// All methods that take a path ID require that EnableMultipath was called, unless the path ID is 0.
type pathPacker interface {
	// SetAmplificationBudget sets the function that returns how many bytes can be sent on a path before its
	// anti-amplification limit is reached. Datagrams containing PATH_RESPONSE frames are only expanded within that
	// limit (section 8.2.2 of RFC 9000).
	SetAmplificationBudget(func(protocol.PathID) protocol.ByteCount)
	// Set0RTTVersion sets the version of 0-RTT packets, which always use the client's Chosen Version, even after
	// compatible version negotiation (section 4.1 of RFC 9369).
	Set0RTTVersion(protocol.Version)

	AppendPacketForPath(_ protocol.PathID, _ *udp.PacketBuffer, maxPacketSize protocol.ByteCount, now monotime.Time, v protocol.Version) (shortHeaderPacket, error)
	PackAckOnlyPacketForPath(_ protocol.PathID, maxPacketSize protocol.ByteCount, now monotime.Time, v protocol.Version) (shortHeaderPacket, *udp.PacketBuffer, error)
	// PackPTOProbePacketForPath packs a 1-RTT probe packet.
	PackPTOProbePacketForPath(_ protocol.PathID, maxPacketSize protocol.ByteCount, addPingIfEmpty, immediateAck bool, now monotime.Time, v protocol.Version) (*coalescedPacket, error)
	PackMTUProbePacketForPath(_ protocol.PathID, ping ackhandler.Frame, size protocol.ByteCount, v protocol.Version) (shortHeaderPacket, *udp.PacketBuffer, error)
	// PackConnectionCloseForPath packs the 1-RTT packet for the path. Long header packets always belong to path 0.
	PackConnectionCloseForPath(protocol.PathID, *qerr.TransportError, protocol.ByteCount, protocol.Version) (*coalescedPacket, error)
	// PackApplicationCloseForPath packs the 1-RTT packet for the path. Long header packets always belong to path 0.
	PackApplicationCloseForPath(protocol.PathID, *qerr.ApplicationError, protocol.ByteCount, protocol.Version) (*coalescedPacket, error)

	// PackPathProbe is PackPathProbePacket with a limit for the size of the datagram.
	// The datagram is expanded to 1200 bytes, unless maxPacketSize is smaller.
	PackPathProbe(_ protocol.ConnectionID, _ []ackhandler.Frame, maxPacketSize protocol.ByteCount, _ protocol.Version) (shortHeaderPacket, *udp.PacketBuffer, error)
	// PackMultipathProbePacket packs a packet that carries frames bound to a path of IETF Multipath QUIC
	// (PATH_CHALLENGE and PATH_RESPONSE frames), and the PATH_ACK frame for the path, if one is available.
	// It is sent to connID, a connection ID of the path.
	PackMultipathProbePacket(pathID protocol.PathID, connID protocol.ConnectionID, frames []ackhandler.Frame, maxPacketSize, padTo protocol.ByteCount, now monotime.Time, v protocol.Version) (shortHeaderPacket, *udp.PacketBuffer, error)
	// PackPathPacket packs a packet that only carries the given frames, on a path of IETF Multipath QUIC.
	PackPathPacket(pathID protocol.PathID, frames []ackhandler.Frame, streamFrames []ackhandler.StreamFrame, maxPacketSize protocol.ByteCount, v protocol.Version) (shortHeaderPacket, *udp.PacketBuffer, error)

	// EnableMultipath enables IETF Multipath QUIC.
	// From now on, the path ID of 1-RTT packets selects the destination connection ID, the packet number space
	// and the nonce, and the packets carry PATH_ACK frames.
	// getDestConnID returns false if the peer didn't provide a connection ID for a path.
	EnableMultipath(getDestConnID func(protocol.PathID) (protocol.ConnectionID, bool), pathFrames mpFrameSource)
	// EnableAddressDiscovery enables sending of the OBSERVED_ADDRESS frames of QUIC Address Discovery.
	EnableAddressDiscovery(observedAddressSource)
	// EnableQUICBitGreasing sets the QUIC Bit of all packets packed from now on to a random value (RFC 9287).
	EnableQUICBitGreasing()
}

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

// packerExtension is the state that this module adds to the packetPacker.
type packerExtension struct {
	// If set, 0-RTT packets use this version, and not the version in use for the connection.
	// The client sets it to its Chosen Version (section 4.1 of RFC 9369).
	zeroRTTVersion protocol.Version
	// Set once the peer sent the grease_quic_bit transport parameter (RFC 9287), if greasing is enabled locally.
	greaseQUICBit bool
	// Returns the number of bytes that can be sent on a path before its anti-amplification limit is reached.
	// If nil, the limit doesn't apply.
	amplificationBudget func(protocol.PathID) protocol.ByteCount
	observedAddrs       observedAddressSource // QUIC Address Discovery
	paths               *packerPaths          // nil without IETF Multipath QUIC
}

// packerPaths binds the packetPacker to the path that a packet is packed for (IETF Multipath QUIC).
//
// quic-go's code packs a 1-RTT packet by requesting the 1-RTT sealer, a packet number, a connection ID and an ACK
// frame. EnableMultipath replaces the sources of these four values by the packerPaths, so that this code doesn't need
// to know about paths. The selected path only applies once the 1-RTT sealer was requested: the long header packets
// packed into the same datagram are built before that, and belong to path 0.
type packerPaths struct {
	// the sources used by the packetPacker before
	sealingManager
	packetNumberManager
	ackFrameSource
	getPath0DestConnID func() protocol.ConnectionID

	getDestConnID func(protocol.PathID) (protocol.ConnectionID, bool) // for paths other than path 0
	frames        mpFrameSource

	selected protocol.PathID // the path to pack a packet for, set by selectPath
	current  protocol.PathID // the selected path once the 1-RTT sealer was requested, 0 before
	connID   protocol.ConnectionID
	sealer   pathSealer

	// The packetPacker counts the ACK-only packets sent in a row. If none of the packets sent on a path elicited an
	// ACK, it would not be detected that the path failed, and the ACK ranges sent on it would never be dropped.
	// These are the counters of the paths that are not selected.
	// Paths whose path IDs differ by a multiple of protocol.MaxMultipathPaths share an entry, which is harmless.
	numNonAckElicitingAcks [protocol.MaxMultipathPaths]int
}

// SetAmplificationBudget sets the function that returns the anti-amplification limit of a path.
func (p *packetPacker) SetAmplificationBudget(budget func(protocol.PathID) protocol.ByteCount) {
	p.amplificationBudget = budget
}

// Set0RTTVersion sets the version of 0-RTT packets.
func (p *packetPacker) Set0RTTVersion(v protocol.Version) {
	p.zeroRTTVersion = v
}

// EnableMultipath enables IETF Multipath QUIC.
func (p *packetPacker) EnableMultipath(getDestConnID func(protocol.PathID) (protocol.ConnectionID, bool), pathFrames mpFrameSource) {
	p.paths = &packerPaths{
		sealingManager:      p.cryptoSetup,
		packetNumberManager: p.pnManager,
		ackFrameSource:      p.acks,
		getPath0DestConnID:  p.getDestConnID,
		getDestConnID:       getDestConnID,
		frames:              pathFrames,
	}
	p.cryptoSetup = p.paths
	p.pnManager = p.paths
	p.acks = p.paths
	p.getDestConnID = p.paths.destConnID
}

// selectPath selects the path of the packets packed from now on.
// Every method that selects a path selects path 0 again before it returns.
func (p *packetPacker) selectPath(id protocol.PathID) {
	s := p.paths
	if s == nil {
		return
	}
	s.numNonAckElicitingAcks[s.selected%protocol.MaxMultipathPaths] = p.numNonAckElicitingAcks
	p.numNonAckElicitingAcks = s.numNonAckElicitingAcks[id%protocol.MaxMultipathPaths]
	s.selected, s.current = id, 0
}

// currentPath returns the path of the 1-RTT packet that is being packed.
func (e *packerExtension) currentPath() protocol.PathID {
	if e.paths == nil {
		return 0
	}
	return e.paths.current
}

// Get1RTTSealer returns the sealer for the selected path.
// Packets are only sent on a path once the peer provided a connection ID for it
// (section 3.1 of draft-ietf-quic-multipath-21). Packets are never sent with an empty connection ID instead.
func (s *packerPaths) Get1RTTSealer() (handshake.ShortHeaderSealer, error) {
	s.current = 0
	sealer, err := s.sealingManager.Get1RTTSealer()
	if err != nil || s.selected == 0 {
		return sealer, err
	}
	connID, ok := s.getDestConnID(s.selected)
	if !ok {
		return nil, fmt.Errorf("no connection ID available for path %d", s.selected)
	}
	return s.bind(sealer, connID), nil
}

// bind makes the selected path the current path. connID is the destination connection ID used on that path.
func (s *packerPaths) bind(sealer handshake.ShortHeaderSealer, connID protocol.ConnectionID) handshake.ShortHeaderSealer {
	s.current = s.selected
	if s.current == 0 {
		return sealer
	}
	s.connID = connID
	s.sealer = pathSealer{ShortHeaderSealer: sealer, pathID: s.current}
	return &s.sealer
}

func (s *packerPaths) destConnID() protocol.ConnectionID {
	if s.current == 0 {
		return s.getPath0DestConnID()
	}
	return s.connID
}

// PeekPacketNumber returns the next packet number of the current path.
// Only the application data packet number space exists once per path.
func (s *packerPaths) PeekPacketNumber(space protocol.PacketNumberSpace) (protocol.PacketNumber, protocol.PacketNumberLen) {
	if s.current == 0 || space != protocol.PacketNumberSpaceAppData {
		return s.packetNumberManager.PeekPacketNumber(space)
	}
	return s.PeekPacketNumberForPath(s.current, space)
}

// PopPacketNumber consumes the next packet number of the current path.
func (s *packerPaths) PopPacketNumber(space protocol.PacketNumberSpace) protocol.PacketNumber {
	if s.current == 0 || space != protocol.PacketNumberSpaceAppData {
		return s.packetNumberManager.PopPacketNumber(space)
	}
	return s.PopPacketNumberForPath(s.current, space)
}

// GetAckFrame returns the ACK frame of the current path.
func (s *packerPaths) GetAckFrame(encLevel protocol.EncryptionLevel, now monotime.Time, onlyIfQueued bool) *wire.AckFrame {
	if s.current == 0 || encLevel != protocol.Encryption1RTT {
		return s.ackFrameSource.GetAckFrame(encLevel, now, onlyIfQueued)
	}
	return s.GetAckFrameForPath(s.current, now, onlyIfQueued)
}

// A pathSealer seals the packets of a path other than path 0.
// The nonce of IETF Multipath QUIC contains the path ID (section 2.4 of draft-ietf-quic-multipath-21).
// For path 0, it is the nonce of RFC 9001.
type pathSealer struct {
	handshake.ShortHeaderSealer
	pathID protocol.PathID
}

func (s *pathSealer) Seal(dst, src []byte, pn protocol.PacketNumber, associatedData []byte) []byte {
	return s.SealForPath(dst, src, s.pathID, pn, associatedData)
}

// AppendPacketForPath is AppendPacket for a path of IETF Multipath QUIC.
func (p *packetPacker) AppendPacketForPath(id protocol.PathID, buf *udp.PacketBuffer, maxPacketSize protocol.ByteCount, now monotime.Time, v protocol.Version) (shortHeaderPacket, error) {
	p.selectPath(id)
	defer p.selectPath(0)
	return p.AppendPacket(buf, maxPacketSize, now, v)
}

// PackAckOnlyPacketForPath is PackAckOnlyPacket for a path of IETF Multipath QUIC.
func (p *packetPacker) PackAckOnlyPacketForPath(id protocol.PathID, maxPacketSize protocol.ByteCount, now monotime.Time, v protocol.Version) (shortHeaderPacket, *udp.PacketBuffer, error) {
	p.selectPath(id)
	defer p.selectPath(0)
	return p.PackAckOnlyPacket(maxPacketSize, now, v)
}

// PackPTOProbePacketForPath is PackPTOProbePacket for the 1-RTT packets of a path of IETF Multipath QUIC.
func (p *packetPacker) PackPTOProbePacketForPath(id protocol.PathID, maxPacketSize protocol.ByteCount, addPingIfEmpty, immediateAck bool, now monotime.Time, v protocol.Version) (*coalescedPacket, error) {
	p.selectPath(id)
	defer p.selectPath(0)
	return p.PackPTOProbePacket(protocol.Encryption1RTT, maxPacketSize, addPingIfEmpty, immediateAck, now, v)
}

// PackMTUProbePacketForPath is PackMTUProbePacket for a path of IETF Multipath QUIC.
func (p *packetPacker) PackMTUProbePacketForPath(id protocol.PathID, ping ackhandler.Frame, size protocol.ByteCount, v protocol.Version) (shortHeaderPacket, *udp.PacketBuffer, error) {
	p.selectPath(id)
	defer p.selectPath(0)
	return p.PackMTUProbePacket(ping, size, v)
}

// PackConnectionCloseForPath is PackConnectionClose for a path of IETF Multipath QUIC.
func (p *packetPacker) PackConnectionCloseForPath(id protocol.PathID, e *qerr.TransportError, maxPacketSize protocol.ByteCount, v protocol.Version) (*coalescedPacket, error) {
	p.selectPath(id)
	defer p.selectPath(0)
	return p.PackConnectionClose(e, maxPacketSize, v)
}

// PackApplicationCloseForPath is PackApplicationClose for a path of IETF Multipath QUIC.
func (p *packetPacker) PackApplicationCloseForPath(id protocol.PathID, e *qerr.ApplicationError, maxPacketSize protocol.ByteCount, v protocol.Version) (*coalescedPacket, error) {
	p.selectPath(id)
	defer p.selectPath(0)
	return p.PackApplicationClose(e, maxPacketSize, v)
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

// finishHeader is called for every packet, once its header was serialized to raw and before the packet is sealed.
func (p *packetPacker) finishHeader(raw []byte, pn protocol.PacketNumber) error {
	if pn >= protocol.MaxPacketNumber {
		return errPacketNumbersExhausted
	}
	// The first byte is protected by the AEAD, so the QUIC Bit needs to be greased before the packet is sealed.
	if p.greaseQUICBit && p.rand.Uint32()&1 == 0 {
		raw[0] &^= 0x40
	}
	return nil
}

// pathValidationPadding returns the padding that expands a datagram containing a PATH_CHALLENGE or PATH_RESPONSE
// frame to 1200 bytes (sections 8.2.1 and 8.2.2 of RFC 9000). pl is the payload of its 1-RTT packet, and offset the
// size of the packets that precede it in the datagram. The datagram is not expanded beyond maxSize, and not at all if
// the anti-amplification limit doesn't allow sending a datagram of 1200 bytes.
func (p *packetPacker) pathValidationPadding(
	pl payload,
	offset protocol.ByteCount,
	connID protocol.ConnectionID,
	pnLen protocol.PacketNumberLen,
	sealer sealer,
	maxSize protocol.ByteCount,
) protocol.ByteCount {
	if !slices.ContainsFunc(pl.frames, isPathValidationFrame) {
		return 0
	}
	size := offset + p.shortHeaderPacketLength(connID, pnLen, pl) + protocol.ByteCount(sealer.Overhead())
	padTo := min(protocol.ByteCount(protocol.MinInitialPacketSize), maxSize)
	if size >= padTo {
		return 0
	}
	if p.amplificationBudget != nil && p.amplificationBudget(p.currentPath()) < protocol.MinInitialPacketSize {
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

// get0RTTVersion returns the version of 0-RTT packets. v is the version in use for the connection.
func (p *packetPacker) get0RTTVersion(v protocol.Version) protocol.Version {
	if p.zeroRTTVersion != 0 {
		return p.zeroRTTVersion
	}
	return v
}

// PackPathProbe packs a packet that only contains the given frames (PATH_CHALLENGE, PATH_RESPONSE and
// OBSERVED_ADDRESS frames), sent to connID.
// The datagram is expanded to 1200 bytes (sections 8.2.1 and 8.2.2 of RFC 9000). If the anti-amplification limit
// doesn't allow sending 1200 bytes, maxPacketSize is smaller, and the datagram is only expanded to maxPacketSize.
// It returns errNothingToPack if the frames don't fit into maxPacketSize.
func (p *packetPacker) PackPathProbe(connID protocol.ConnectionID, frames []ackhandler.Frame, maxPacketSize protocol.ByteCount, v protocol.Version) (shortHeaderPacket, *udp.PacketBuffer, error) {
	s, err := p.cryptoSetup.Get1RTTSealer()
	if err != nil {
		return shortHeaderPacket{}, nil, err
	}
	pn, pnLen := p.pnManager.PeekPacketNumber(protocol.PacketNumberSpaceAppData)
	pl := payload{frames: frames}
	for _, f := range frames {
		pl.length += f.Frame.Length(v)
	}
	size := p.shortHeaderPacketLength(connID, pnLen, pl) + protocol.ByteCount(s.Overhead())
	if size > maxPacketSize {
		return shortHeaderPacket{}, nil, errNothingToPack
	}
	padding := max(0, min(protocol.ByteCount(protocol.MinInitialPacketSize), maxPacketSize)-size)
	buf := udp.GetPacketBuffer()
	packet, err := p.appendShortHeaderPacket(buf, connID, pn, pnLen, s.KeyPhase(), pl, padding, maxPacketSize, s, false, v)
	if err != nil {
		buf.Release()
		return shortHeaderPacket{}, nil, err
	}
	packet.IsPathProbePacket = true
	return packet, buf, nil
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
	p.selectPath(pathID)
	defer p.selectPath(0)
	sealingManager := p.cryptoSetup
	if p.paths != nil {
		// The connection ID is given, so this doesn't ask for the one that the path uses.
		sealingManager = p.paths.sealingManager
	}
	s, err := sealingManager.Get1RTTSealer()
	if err != nil {
		return shortHeaderPacket{}, nil, err
	}
	if p.paths != nil {
		s = p.paths.bind(s, connID)
	}
	pn, pnLen := p.pnManager.PeekPacketNumber(protocol.PacketNumberSpaceAppData)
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
	if ack := p.acks.GetAckFrame(protocol.Encryption1RTT, now, false); ack != nil {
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
	packet, err := p.appendShortHeaderPacket(buf, connID, pn, pnLen, s.KeyPhase(), pl, padding, maxPacketSize, s, false, v)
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
	p.selectPath(pathID)
	defer p.selectPath(0)
	s, err := p.cryptoSetup.Get1RTTSealer()
	if err != nil {
		return shortHeaderPacket{}, nil, err
	}
	connID := p.getDestConnID()
	pn, pnLen := p.pnManager.PeekPacketNumber(protocol.PacketNumberSpaceAppData)
	pl := payload{frames: frames, streamFrames: streamFrames}
	for _, f := range frames {
		pl.length += f.Frame.Length(v)
	}
	for _, f := range streamFrames {
		pl.length += f.Frame.Length(v)
	}
	buf := udp.GetPacketBuffer()
	packet, err := p.appendShortHeaderPacket(buf, connID, pn, pnLen, s.KeyPhase(), pl, 0, maxPacketSize, s, false, v)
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

// composeAckOnlyPacket composes a packet that only contains ACK frames: the one of the current path, and those that
// are due for other paths.
func (s *packerPaths) composeAckOnlyPacket(maxPayloadSize protocol.ByteCount, now monotime.Time, v protocol.Version) payload {
	var pl payload
	if ack := s.GetAckFrame(protocol.Encryption1RTT, now, true); ack != nil {
		ack.Truncate(maxPayloadSize, v)
		pl.ack = ack
		pl.length = ack.Length(v)
	}
	s.appendExtraAcks(&pl, maxPayloadSize, now, v)
	return pl
}

// hasPathFrames says if a 1-RTT packet sent on the current path carries frames that are bound to that path.
func (e *packerExtension) hasPathFrames() bool {
	id := e.currentPath()
	return (e.paths != nil && e.paths.frames.HasPathFrames(id)) ||
		(e.observedAddrs != nil && e.observedAddrs.HasObservedAddress(id))
}

// appendPathFrames adds the PATH_ACK frames of the other paths, and the frames that are bound to the current path.
// ackAllowed is false for 0-RTT packets.
func (e *packerExtension) appendPathFrames(pl *payload, ackAllowed bool, maxPayloadSize protocol.ByteCount, now monotime.Time, v protocol.Version) {
	id := e.currentPath()
	var lengthAdded protocol.ByteCount
	if e.paths != nil {
		if ackAllowed {
			e.paths.appendExtraAcks(pl, maxPayloadSize, now, v)
		}
		if e.paths.frames.HasPathFrames(id) {
			pl.frames, lengthAdded = e.paths.frames.AppendPathFrames(pl.frames, id, maxPayloadSize-pl.length, v)
			pl.length += lengthAdded
		}
	}
	// OBSERVED_ADDRESS frames are only sent in 1-RTT packets, never in 0-RTT packets.
	if ackAllowed && e.observedAddrs != nil && e.observedAddrs.HasObservedAddress(id) {
		pl.frames, lengthAdded = e.observedAddrs.AppendObservedAddress(pl.frames, id, maxPayloadSize-pl.length, v)
		pl.length += lengthAdded
	}
}

// appendExtraAcks adds the PATH_ACK frames that are due for other paths than the path the packet is sent on,
// in ascending order of their path IDs, as long as they fit into the packet (IETF Multipath QUIC).
// This way, acknowledgments for paths that are not used for sending (at the moment) are sent as well.
// If there is no ACK frame for the path of the packet, the payload's ack is set to the first of them, since quic-go's
// code uses it to tell if the packet contains an ACK (see ownAck).
func (s *packerPaths) appendExtraAcks(pl *payload, maxPayloadSize protocol.ByteCount, now monotime.Time, v protocol.Version) {
	for _, id := range s.AckDuePaths(now) {
		if id == s.current {
			continue
		}
		if maxPayloadSize-pl.length < maxTruncatedPathAckSize {
			return
		}
		ack := s.GetAckFrameForPath(id, now, true)
		if ack == nil {
			continue
		}
		ack.Truncate(maxPayloadSize-pl.length, v)
		if pl.ack == nil {
			pl.ack = ack
		}
		pl.extraAcks = append(pl.extraAcks, ack)
		pl.length += ack.Length(v)
	}
}

// ownAck returns the ACK frame for the path that the packet is sent on, or nil if there is none.
func (pl *payload) ownAck() *wire.AckFrame {
	if len(pl.extraAcks) > 0 && pl.extraAcks[0] == pl.ack {
		return nil
	}
	return pl.ack
}

// appendAcks serializes the ACK frame, followed by the PATH_ACK frames for other paths.
func (pl *payload) appendAcks(raw []byte, v protocol.Version) ([]byte, error) {
	var err error
	if ack := pl.ownAck(); ack != nil {
		if raw, err = ack.Append(raw, v); err != nil {
			return nil, err
		}
	}
	for _, ack := range pl.extraAcks {
		if raw, err = ack.Append(raw, v); err != nil {
			return nil, err
		}
	}
	return raw, nil
}

// hasSpaceForPing says if a PING frame can be added to a packet that only contains ACK frames.
// The PATH_ACK frames of several paths might fill the packet. The PING is then sent in one of the next packets.
func (pl *payload) hasSpaceForPing(maxPayloadSize protocol.ByteCount, v protocol.Version) bool {
	return pl.length+(&wire.PingFrame{}).Length(v) <= maxPayloadSize
}
