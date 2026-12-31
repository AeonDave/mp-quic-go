package congestion

import (
	"testing"

	"github.com/AeonDave/mp-quic-go/internal/protocol"
	"github.com/AeonDave/mp-quic-go/qlog"
	"github.com/AeonDave/mp-quic-go/qlogwriter"
	"github.com/AeonDave/mp-quic-go/testutils/events"
	"github.com/stretchr/testify/require"
)

func TestRenoSenderPersistentCongestion(t *testing.T) {
	sender := newTestRenoSender()
	var eventRecorder events.Recorder
	sender.sender.qlogger = &eventRecorder

	sender.SendAvailableSendWindow()
	sender.AckNPackets(2)
	sender.LoseNPackets(1)
	cwnd := sender.sender.GetCongestionWindow()
	require.Less(t, cwnd, defaultWindowTCP)
	require.True(t, sender.sender.inRecovery())
	eventRecorder.Clear()

	// The window drops to the minimum window, and slow start begins again.
	// The slow start threshold of the congestion event is kept, and so is the recovery period.
	sender.sender.OnPersistentCongestion()
	require.Equal(t, 2*maxDatagramSize, sender.sender.GetCongestionWindow())
	require.Equal(t, cwnd, sender.sender.slowStartThreshold)
	require.True(t, sender.sender.inSlowStart())
	require.True(t, sender.sender.inRecovery())
	require.Equal(t,
		[]qlogwriter.Event{qlog.CongestionStateUpdated{
			State:   qlog.CongestionStateRecovery,
			Trigger: qlog.CongestionStateTriggerPersistentCongestion,
		}},
		eventRecorder.Events(qlog.CongestionStateUpdated{}),
	)

	// losses of packets sent before the congestion event don't reduce the window again
	sender.LoseNPackets(1)
	require.Equal(t, 2*maxDatagramSize, sender.sender.GetCongestionWindow())

	// The remaining packets sent before the congestion event are declared lost.
	// Once packets sent afterwards are acknowledged, the window grows in slow start.
	sender.LoseNPackets(int(sender.nextPN - 1 - sender.largestAcked))
	require.Zero(t, sender.bytesInFlight)
	sender.SendAvailableSendWindow()
	sender.AckNPackets(2)
	require.False(t, sender.sender.inRecovery())
	require.Equal(t, 4*maxDatagramSize, sender.sender.GetCongestionWindow())
	require.True(t, sender.sender.inSlowStart())
}

// State returns the state that a controller replacing this controller continues with.
func TestRenoSenderState(t *testing.T) {
	sender := newTestRenoSender()
	require.Equal(t, State{
		CongestionWindow:         defaultWindowTCP,
		SlowStartThreshold:       protocol.MaxByteCount,
		LargestSentPacketNumber:  protocol.InvalidPacketNumber,
		LargestAckedPacketNumber: protocol.InvalidPacketNumber,
		LargestSentAtLastCutback: protocol.InvalidPacketNumber,
	}, sender.sender.State())

	sender.SendAvailableSendWindow()
	sender.AckNPackets(2)
	sender.LoseNPackets(1)
	cwnd := sender.sender.GetCongestionWindow()
	require.Less(t, cwnd, defaultWindowTCP)
	require.True(t, sender.sender.inRecovery())
	require.Equal(t, State{
		CongestionWindow:         cwnd,
		SlowStartThreshold:       cwnd,
		LargestSentPacketNumber:  sender.nextPN - 1,
		LargestAckedPacketNumber: 2,
		LargestSentAtLastCutback: sender.nextPN - 1,
	}, sender.sender.State())
}
