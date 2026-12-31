package ackhandler

import (
	"testing"
	"time"

	"github.com/AeonDave/mp-quic-go/internal/monotime"
	"github.com/AeonDave/mp-quic-go/internal/protocol"
	"github.com/AeonDave/mp-quic-go/internal/utils"
	"github.com/AeonDave/mp-quic-go/qlog"
	"github.com/AeonDave/mp-quic-go/qlogwriter"
	"github.com/AeonDave/mp-quic-go/testutils/events"
	"github.com/stretchr/testify/require"
)

// drainOldPath sends a packet after the old path drained, and acknowledges it.
// The ECN counts are the counts for all packets sent on the old path.
func drainOldPath(t *testing.T, ecnTracker *ecnTracker, now monotime.Time, pn protocol.PacketNumber, ect0, ecnce int64) {
	t.Helper()
	require.Equal(t, protocol.ECNNon, ecnTracker.Mode())
	ecnTracker.SentPacket(now, pn, protocol.ECNNon)
	require.Equal(t, protocol.ECNNon, ecnTracker.Mode())
	require.Zero(t, ecnTracker.HandleNewlyAcked(getAckedPackets(pn), ect0, 0, ecnce))
}

// Late acknowledgments for packets sent before the migration don't confirm ECN capability,
// and don't start ECN validation on the new path.
func TestECNPathMigrationLateAcks(t *testing.T) {
	var eventRecorder events.Recorder
	ecnTracker := newECNTracker(protocol.ECT0, utils.DefaultLogger, &eventRecorder)

	sendECNTestingPackets(t, ecnTracker, &eventRecorder)
	require.Zero(t, ecnTracker.HandleNewlyAcked(getAckedPackets(0, 1, 2), 3, 0, 0))
	require.Equal(t,
		[]qlogwriter.Event{qlog.ECNStateUpdated{State: qlog.ECNStateCapable}},
		eventRecorder.Events(),
	)
	now := monotime.Now()
	for pn := protocol.PacketNumber(10); pn < 15; pn++ {
		require.Equal(t, protocol.ECT0, ecnTracker.Mode())
		ecnTracker.SentPacket(now, pn, protocol.ECT0)
	}
	eventRecorder.Clear()

	ecnTracker.MigratedPath(now.Add(time.Second))
	require.Zero(t, ecnTracker.HandleNewlyAcked(getAckedPackets(10, 11, 12), 6, 0, 0))
	require.Equal(t, protocol.ECNNon, ecnTracker.Mode())
	require.Empty(t, eventRecorder.Events())

	drainOldPath(t, ecnTracker, now.Add(time.Second), 15, 6, 0)
	// 10 testing packets are sent
	for pn := protocol.PacketNumber(20); pn < 30; pn++ {
		require.Equal(t, protocol.ECT0, ecnTracker.Mode())
		ecnTracker.SentPacket(now.Add(time.Second), pn, protocol.ECT0)
	}
	require.Equal(t,
		[]qlogwriter.Event{
			qlog.ECNStateUpdated{State: qlog.ECNStateTesting},
			qlog.ECNStateUpdated{State: qlog.ECNStateUnknown},
		},
		eventRecorder.Events(),
	)
	eventRecorder.Clear()
	require.Equal(t, protocol.ECNNon, ecnTracker.Mode())
	// an even later acknowledgment for packets sent before the migration doesn't confirm ECN capability
	require.Zero(t, ecnTracker.HandleNewlyAcked(getAckedPackets(13, 14), 8, 0, 0))
	require.Empty(t, eventRecorder.Events())
	// an acknowledgment for a testing packet confirms ECN capability
	require.Zero(t, ecnTracker.HandleNewlyAcked(getAckedPackets(20), 9, 0, 0))
	require.Equal(t,
		[]qlogwriter.Event{qlog.ECNStateUpdated{State: qlog.ECNStateCapable}},
		eventRecorder.Events(),
	)
}

// Mangling is detected after a migration, even if packets sent before the migration were marked CE.
func TestECNPathMigrationMangling(t *testing.T) {
	var eventRecorder events.Recorder
	ecnTracker := newECNTracker(protocol.ECT0, utils.DefaultLogger, &eventRecorder)

	sendECNTestingPackets(t, ecnTracker, &eventRecorder)
	// ECN is validated, and a CE mark is a congestion signal
	require.EqualValues(t, 1, ecnTracker.HandleNewlyAcked(getAckedPackets(0, 1), 1, 0, 1))
	now := monotime.Now()
	ecnTracker.MigratedPath(now)
	drainOldPath(t, ecnTracker, now, 10, 1, 1)
	for pn := protocol.PacketNumber(20); pn < 30; pn++ {
		require.Equal(t, protocol.ECT0, ecnTracker.Mode())
		ecnTracker.SentPacket(now, pn, protocol.ECT0)
	}
	eventRecorder.Clear()
	// 9 of the testing packets are marked CE, one is lost
	require.Zero(t, ecnTracker.HandleNewlyAcked(getAckedPackets(20, 21, 22, 23, 24, 25, 26, 27, 28), 1, 0, 10))
	require.Empty(t, eventRecorder.Events())
	ecnTracker.LostPacket(29)
	require.Equal(t,
		[]qlogwriter.Event{qlog.ECNStateUpdated{State: qlog.ECNStateFailed, Trigger: ecnFailedManglingDetected}},
		eventRecorder.Events(),
	)
}

// ECN validation also restarts after it failed.
func TestECNPathMigrationAfterFailure(t *testing.T) {
	var eventRecorder events.Recorder
	ecnTracker := newECNTracker(protocol.ECT0, utils.DefaultLogger, &eventRecorder)

	sendECNTestingPackets(t, ecnTracker, &eventRecorder)
	for pn := range protocol.PacketNumber(10) {
		ecnTracker.LostPacket(pn)
	}
	require.Equal(t, protocol.ECNNon, ecnTracker.Mode())
	now := monotime.Now()
	ecnTracker.MigratedPath(now)
	drainOldPath(t, ecnTracker, now, 10, 0, 0)
	require.Equal(t, protocol.ECT0, ecnTracker.Mode())
	ecnTracker.SentPacket(now, 11, protocol.ECT0)
	require.Zero(t, ecnTracker.HandleNewlyAcked(getAckedPackets(11), 1, 0, 0))
	require.Equal(t, protocol.ECT0, ecnTracker.Mode())
}

// If the path migrates before testing started, testing starts once the old path drained.
func TestECNPathMigrationBeforeTesting(t *testing.T) {
	var eventRecorder events.Recorder
	ecnTracker := newECNTracker(protocol.ECT0, utils.DefaultLogger, &eventRecorder)
	now := monotime.Now()
	ecnTracker.MigratedPath(now)
	drainOldPath(t, ecnTracker, now, 0, 0, 0)
	require.Empty(t, eventRecorder.Events())
	require.Equal(t, protocol.ECT0, ecnTracker.Mode())
	require.Equal(t,
		[]qlogwriter.Event{qlog.ECNStateUpdated{State: qlog.ECNStateTesting}},
		eventRecorder.Events(),
	)
}
