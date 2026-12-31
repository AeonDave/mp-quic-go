package quic

import (
	"time"

	"github.com/AeonDave/mp-quic-go/internal/congestion"
	"github.com/AeonDave/mp-quic-go/internal/monotime"
	"github.com/AeonDave/mp-quic-go/internal/protocol"
	"github.com/AeonDave/mp-quic-go/internal/utils"
)

// oliaCongestionAdapter adapts OLIACongestionControl to the SendAlgorithm interface.
// CanSend, MaybeExitSlowStart, OnPersistentCongestion, OnSpuriousLoss,
// SetMaxDatagramSize, InSlowStart, InRecovery and GetCongestionWindow are promoted from OLIACongestionControl.
type oliaCongestionAdapter struct {
	*OLIACongestionControl
}

var (
	_ congestion.SendAlgorithm = &oliaCongestionAdapter{}
	_ congestion.StateImporter = &oliaCongestionAdapter{}
)

// OnPacketSent is called when a packet is sent.
func (a *oliaCongestionAdapter) OnPacketSent(
	sentTime monotime.Time,
	packetNumber protocol.PacketNumber,
	bytes protocol.ByteCount,
	isRetransmittable bool,
) {
	a.OLIACongestionControl.OnPacketSent(sentTime.ToTime(), packetNumber, bytes, isRetransmittable)
}

// OnPacketAcked is called when a packet is acked.
func (a *oliaCongestionAdapter) OnPacketAcked(
	packetNumber protocol.PacketNumber,
	ackedBytes protocol.ByteCount,
	priorInFlight protocol.ByteCount,
	_ monotime.Time,
) {
	a.OLIACongestionControl.OnPacketAcked(packetNumber, ackedBytes, priorInFlight, time.Time{}) // OLIA doesn't use the event time
}

// OnCongestionEvent is called when a packet is lost.
func (a *oliaCongestionAdapter) OnCongestionEvent(packetNumber protocol.PacketNumber) {
	a.OLIACongestionControl.OnCongestionEvent(packetNumber, 0, 0) // OLIA only uses the packet number
}

// OnECNCongestionEvent is called when the peer reports ECN-CE marked packets.
// It is treated like the loss of a packet.
func (a *oliaCongestionAdapter) OnECNCongestionEvent(largestAcked protocol.PacketNumber, _ int64, _ monotime.Time) {
	a.OnCongestionEvent(largestAcked)
}

// AckElicitingThreshold returns the number of ack-eliciting packets that the peer should receive without sending an ACK.
func (a *oliaCongestionAdapter) AckElicitingThreshold() uint64 {
	return a.ackElicitingThreshold()
}

// TakeOverState continues with the state of the congestion controller that this controller replaces.
func (a *oliaCongestionAdapter) TakeOverState(s congestion.State) {
	a.takeOverState(s)
}

// HasPacingBudget returns whether there is pacing budget available.
func (a *oliaCongestionAdapter) HasPacingBudget(monotime.Time) bool {
	// OLIA doesn't implement pacing
	return true
}

// TimeUntilSend returns when the next packet should be sent.
// OLIA doesn't implement pacing: sending is only limited by the congestion window (CanSend),
// so there is never a pacing delay.
func (a *oliaCongestionAdapter) TimeUntilSend() monotime.Time {
	return 0
}

// NewOLIACongestionControlFactory creates a factory function for OLIA congestion controllers.
// This factory is used by sent_packet_handler to create per-path OLIA instances.
// The controllers take their RTT from the RTT stats passed to the factory.
// All controllers created by the factory are coupled through sharedState,
// so a factory (and a shared state) must only be used for a single connection.
// Closed paths should be removed from the shared state with Unregister.
func NewOLIACongestionControlFactory(sharedState *oliaSharedState) func(pathID protocol.PathID, rttStats *utils.RTTStats, initialMaxDatagramSize protocol.ByteCount) congestion.SendAlgorithm {
	if sharedState == nil {
		sharedState = NewOLIASharedState()
	}
	return func(pathID protocol.PathID, rttStats *utils.RTTStats, initialMaxDatagramSize protocol.ByteCount) congestion.SendAlgorithm {
		olia := newOLIACongestionControl(pathID, sharedState, initialMaxDatagramSize, rttStats)
		return &oliaCongestionAdapter{OLIACongestionControl: olia}
	}
}
