package ackhandler

import (
	"iter"
	"time"

	"github.com/AeonDave/mp-quic-go/internal/congestion"
	"github.com/AeonDave/mp-quic-go/internal/monotime"
	"github.com/AeonDave/mp-quic-go/internal/protocol"
	"github.com/AeonDave/mp-quic-go/internal/utils"
)

var _ MultipathSentPacketHandler = &sentPacketHandler{}

// MultipathSentPacketHandler is the SentPacketHandler of a connection that might use IETF Multipath QUIC.
// The methods of SentPacketHandler refer to path 0.
type MultipathSentPacketHandler interface {
	SentPacketHandler

	// SentPacketForPath is SentPacket for a packet sent on a path.
	// pathAcks are the PATH_ACK frames contained in the packet (IETF Multipath QUIC),
	// largestAcked refers to the ACK frame.
	SentPacketForPath(t monotime.Time, pn, largestAcked protocol.PacketNumber, streamFrames []StreamFrame, frames []Frame, encLevel protocol.EncryptionLevel, ecn protocol.ECN, size protocol.ByteCount, isPathMTUProbePacket, isPathProbePacket bool, pathID protocol.PathID, pathAcks ...PathAck)
	PeekPacketNumberForPath(protocol.PathID, protocol.PacketNumberSpace) (protocol.PacketNumber, protocol.PacketNumberLen)
	PopPacketNumberForPath(protocol.PathID, protocol.PacketNumberSpace) protocol.PacketNumber

	// BytesInFlight returns the bytes in flight of all paths.
	BytesInFlight() protocol.ByteCount
	SetPacketObserver(PacketObserver)
	SetCongestionControlFactory(func(protocol.PathID, *utils.RTTStats, protocol.ByteCount) congestion.SendAlgorithm)
	AddPath(_ protocol.PathID, addressValidated bool)
	// AbandonPath declares all packets sent on a path lost.
	AbandonPath(protocol.PathID, monotime.Time)
	RemovePath(protocol.PathID, monotime.Time)
	PathCongestionState(protocol.PathID) (cwnd, bytesInFlight protocol.ByteCount, ok bool)
	GetPathRTTStats(protocol.PathID) *utils.RTTStats
	ECNModeForPath(protocol.PathID) protocol.ECN

	// EnableMultipath enables IETF Multipath QUIC.
	EnableMultipath(ignorePacketsBelow func(protocol.PathID, protocol.PacketNumber))
	SetPathAddressValidated(protocol.PathID, monotime.Time)
	// AmplificationBudgetForPath returns the number of bytes that can be sent on a path
	// before the anti-amplification limit of the path is reached.
	// For path 0, this is the anti-amplification limit of the handshake.
	AmplificationBudgetForPath(protocol.PathID) protocol.ByteCount
	ReceivedBytesForPath(_ protocol.PathID, _ protocol.ByteCount, rcvTime monotime.Time)
	SendModeForPath(_ protocol.PathID, now monotime.Time) SendMode
	// CanSendPathProbe says if another path probe packet can be sent in response to a packet received on a path.
	CanSendPathProbe(protocol.PathID) bool
	TimeUntilSendForPath(protocol.PathID) monotime.Time
	QueueProbePacketForPath(protocol.PathID) bool /* was a packet queued */
	NextProbePath() (protocol.PathID, bool)
	SetMaxDatagramSizeForPath(protocol.PathID, protocol.ByteCount)
	// SetPrimaryPath sets the path whose congestion window is reported in the connection statistics.
	SetPrimaryPath(protocol.PathID)
	MigratedPathForPath(_ protocol.PathID, now monotime.Time, initialMaxPacketSize protocol.ByteCount)
	// MaxPTO returns the largest PTO of all paths that were not removed.
	MaxPTO(includeMaxAckDelay bool) time.Duration
	// OutstandingPackets iterates over the outstanding packets sent on a path (IETF Multipath QUIC).
	OutstandingPackets(protocol.PathID) iter.Seq[PacketEvent]
	// DeclareOutstandingLost declares the outstanding packets sent on a path lost (IETF Multipath QUIC).
	DeclareOutstandingLost(protocol.PathID, monotime.Time)
}
