package congestion

import (
	"github.com/AeonDave/mp-quic-go/internal/monotime"
	"github.com/AeonDave/mp-quic-go/internal/protocol"
)

// Algorithm is a congestion control algorithm.
type Algorithm uint8

const (
	// AlgorithmNewReno is NewReno (RFC 9002).
	AlgorithmNewReno Algorithm = iota
	// AlgorithmPrague is Prague (draft-briscoe-iccrg-prague-congestion-control).
	AlgorithmPrague
)

// A SendAlgorithm performs congestion control
type SendAlgorithm interface {
	TimeUntilSend() monotime.Time
	HasPacingBudget(now monotime.Time) bool
	OnPacketSent(sentTime monotime.Time, packetNumber protocol.PacketNumber, bytes protocol.ByteCount, isRetransmittable bool)
	CanSend(bytesInFlight protocol.ByteCount) bool
	GetCongestionWindow() protocol.ByteCount
	// AckElicitingThreshold is the number of ack-eliciting packets that the peer should receive without sending an ACK
	AckElicitingThreshold() uint64
	MaybeExitSlowStart()
	OnPacketAcked(number protocol.PacketNumber, ackedBytes, priorInFlight protocol.ByteCount, eventTime monotime.Time)
	OnCongestionEvent(number protocol.PacketNumber)
	// OnECNCongestionEvent is called when an ACK frame increases the CE count by newECNCE.
	OnECNCongestionEvent(largestAcked protocol.PacketNumber, newECNCE int64, eventTime monotime.Time)
	// OnPersistentCongestion is called when persistent congestion is established (section 7.6 of RFC 9002).
	// It is called after OnCongestionEvent was called for the lost packets.
	OnPersistentCongestion()
	OnSpuriousLoss(number protocol.PacketNumber)
	SetMaxDatagramSize(protocol.ByteCount)
}
