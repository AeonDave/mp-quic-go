package congestion

import (
	"github.com/AeonDave/mp-quic-go/internal/protocol"
)

// State is the state of a congestion controller that another controller can continue with,
// such that the response to the losses detected so far is kept (section 7.3.2 of RFC 9002).
type State struct {
	CongestionWindow   protocol.ByteCount
	SlowStartThreshold protocol.ByteCount

	LargestSentPacketNumber  protocol.PacketNumber
	LargestAckedPacketNumber protocol.PacketNumber
	// The largest packet number sent when the congestion window was last reduced.
	// The recovery period ends when a packet sent after it is acknowledged.
	LargestSentAtLastCutback protocol.PacketNumber
}

// A StateExporter is a congestion controller that another controller can take over from.
type StateExporter interface {
	State() State
}

// A StateImporter is a congestion controller that can continue with the state of another controller.
type StateImporter interface {
	TakeOverState(State)
}
