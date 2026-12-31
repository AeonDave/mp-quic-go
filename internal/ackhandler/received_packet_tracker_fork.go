package ackhandler

import (
	"github.com/AeonDave/mp-quic-go/internal/monotime"
)

// copyAckFrequency makes the tracker use the values requested by the peer that another tracker uses.
func (h *appDataReceivedPacketTracker) copyAckFrequency(from *appDataReceivedPacketTracker) {
	h.nextAckFrequencySeq = from.nextAckFrequencySeq
	h.ackElicitingThreshold = from.ackElicitingThreshold
	h.maxAckDelay = from.maxAckDelay
	h.reorderingThreshold = from.reorderingThreshold
}

// Abandon is called when the path is abandoned.
// All packets received on the path are acknowledged promptly (draft-ietf-quic-multipath, section 3.4.3):
// an ACK is queued for the packets received so far, and for every ack-eliciting packet received afterwards.
func (h *appDataReceivedPacketTracker) Abandon() {
	h.abandoned = true
	if h.hasNewAck {
		h.ackQueued = true
		h.ackAlarm = 0
	}
}

// ackDue says if an ACK frame should be sent now.
func (h *appDataReceivedPacketTracker) ackDue(now monotime.Time) bool {
	return h.ackQueued || (!h.ackAlarm.IsZero() && !h.ackAlarm.After(now))
}
