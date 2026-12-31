package congestion

import (
	"github.com/AeonDave/mp-quic-go/qlog"
)

// State returns the state of the controller, for a controller that replaces it.
func (c *renoSender) State() State {
	return State{
		CongestionWindow:         c.congestionWindow,
		SlowStartThreshold:       c.slowStartThreshold,
		LargestSentPacketNumber:  c.largestSent,
		LargestAckedPacketNumber: c.largestAcked,
		LargestSentAtLastCutback: c.largestSentAtLastCutback,
	}
}

// OnPersistentCongestion is called when persistent congestion is established (section 7.6 of RFC 9002).
// The congestion window is reduced to the minimum congestion window, and slow start begins again.
// The slow start threshold and the recovery period of the preceding congestion event are kept,
// so that losses of packets sent before that event don't reduce the window again.
func (c *renoSender) OnPersistentCongestion() {
	c.hybridSlowStart.Restart()
	c.bytesAcked = 0
	c.congestionWindow = c.minCongestionWindow()
	// The reduction to the minimum window can't be undone by reports of spurious losses.
	c.undoState.Reset()
	if c.qlogger != nil {
		c.qlogger.RecordEvent(qlog.CongestionStateUpdated{
			State:   qlog.CongestionStateRecovery,
			Trigger: qlog.CongestionStateTriggerPersistentCongestion,
		})
		c.lastState = qlog.CongestionStateRecovery
	}
}
