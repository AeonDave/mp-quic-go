package ackhandler

// Tests of the changes that this module makes to the sent packet handler of connections that don't use
// IETF Multipath QUIC.

import (
	"testing"
	"time"

	"github.com/AeonDave/mp-quic-go/internal/congestion"
	"github.com/AeonDave/mp-quic-go/internal/monotime"
	"github.com/AeonDave/mp-quic-go/internal/protocol"
	"github.com/AeonDave/mp-quic-go/internal/utils"
	"github.com/AeonDave/mp-quic-go/internal/wire"
	"github.com/AeonDave/mp-quic-go/qlog"
	"github.com/AeonDave/mp-quic-go/testutils/events"

	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"
)

// After a migration, ECN validation starts again on the new path (sections 9.2 and 13.4.2 of RFC 9000).
// If the client switches to a connection that can't set the ECN bits, packets are sent without ECN marking.
func TestSentPacketHandlerECNAfterMigration(t *testing.T) {
	mockCtrl := gomock.NewController(t)
	rttStats := utils.NewRTTStats()
	sph := NewMultipathSentPacketHandler(
		0,
		1200,
		rttStats,
		&utils.ConnectionStats{},
		true,
		true, // ECN enabled
		congestion.AlgorithmNewReno,
		nil,
		protocol.PerspectiveClient,
		nil,
		utils.DefaultLogger,
	)
	// ECN is only used after handshake confirmation
	sph.DropPackets(protocol.EncryptionHandshake, monotime.Now())
	require.Equal(t, protocol.ECT0, sph.ECNMode(true))
	ecnHandler := NewMockECNHandler(mockCtrl)
	sph.(*testSentPacketHandler).path0.ecnTracker = ecnHandler

	now := monotime.Now()
	ecnHandler.EXPECT().MigratedPath(now.Add(3 * rttStats.PTO(true)))
	sph.MigratedPath(now, 1200, true)
	ecnHandler.EXPECT().Mode().Return(protocol.ECT0)
	require.Equal(t, protocol.ECT0, sph.ECNMode(true))

	// the new path's connection can't set the ECN bits
	ecnHandler.EXPECT().MigratedPath(now.Add(3 * rttStats.PTO(true)))
	sph.MigratedPath(now, 1200, false)
	require.Equal(t, protocol.ECNUnsupported, sph.ECNMode(true))
	pn := sph.PopPacketNumber(protocol.PacketNumberSpaceAppData)
	sph.SentPacket(now, pn, protocol.InvalidPacketNumber, nil, []Frame{{Frame: &wire.PingFrame{}}}, protocol.Encryption1RTT, protocol.ECNUnsupported, 1200, false, false)
	// The ECN tracker keeps track of the ECN counts, which the peer reports for all paths.
	ecnHandler.EXPECT().HandleNewlyAcked(gomock.Any(), int64(0), int64(0), int64(0))
	_, err := sph.ReceivedAck(&wire.AckFrame{AckRanges: []wire.AckRange{{Smallest: pn, Largest: pn}}}, protocol.Encryption1RTT, now.Add(time.Millisecond))
	require.NoError(t, err)

	// the client switches to a connection that can set the ECN bits: ECN validation starts again
	ecnHandler.EXPECT().MigratedPath(now.Add(3 * rttStats.PTO(true)))
	sph.MigratedPath(now, 1200, true)
	ecnHandler.EXPECT().Mode().Return(protocol.ECT0)
	require.Equal(t, protocol.ECT0, sph.ECNMode(true))
}

// If the connection started on a socket that can't set the ECN bits, ECN validation starts
// when the client switches to a connection that can.
func TestSentPacketHandlerECNEnabledByMigration(t *testing.T) {
	t.Run("NewReno", func(t *testing.T) {
		testSentPacketHandlerECNEnabledByMigration(t, congestion.AlgorithmNewReno, protocol.ECT0, "newreno")
	})
	t.Run("Prague", func(t *testing.T) {
		testSentPacketHandlerECNEnabledByMigration(t, congestion.AlgorithmPrague, protocol.ECT1, "prague")
	})
}

func testSentPacketHandlerECNEnabledByMigration(t *testing.T, cc congestion.Algorithm, expectedECN protocol.ECN, expectedCC string) {
	rttStats := utils.NewRTTStats()
	var eventRecorder events.Recorder
	sph := NewMultipathSentPacketHandler(0, 1200, rttStats, &utils.ConnectionStats{}, true, false, cc, nil, protocol.PerspectiveClient, &eventRecorder, utils.DefaultLogger)
	now := monotime.Now()
	sph.DropPackets(protocol.EncryptionInitial, now)
	sph.DropPackets(protocol.EncryptionHandshake, now)
	require.Equal(t, protocol.ECNUnsupported, sph.ECNMode(true))
	params := eventRecorder.Events(qlog.RecoveryParametersSet{})
	require.Len(t, params, 1)
	require.Equal(t, "newreno", params[0].(qlog.RecoveryParametersSet).CongestionController)
	eventRecorder.Clear()

	drainTime := now.Add(3 * rttStats.PTO(true))
	sph.MigratedPath(now, 1200, true)
	params = eventRecorder.Events(qlog.RecoveryParametersSet{})
	require.Len(t, params, 1)
	require.Equal(t, expectedCC, params[0].(qlog.RecoveryParametersSet).CongestionController)
	require.Equal(t, protocol.ECNNon, sph.ECNMode(true))

	// ECN validation starts once a packet sent after the old path drained is acknowledged
	pn := sph.PopPacketNumber(protocol.PacketNumberSpaceAppData)
	sph.SentPacket(drainTime, pn, protocol.InvalidPacketNumber, nil, []Frame{{Frame: &wire.PingFrame{}}}, protocol.Encryption1RTT, protocol.ECNNon, 1200, false, false)
	_, err := sph.ReceivedAck(&wire.AckFrame{AckRanges: ackRanges(pn)}, protocol.Encryption1RTT, drainTime.Add(time.Millisecond))
	require.NoError(t, err)
	require.Equal(t, expectedECN, sph.ECNMode(true))
}

func TestSentPacketHandlerMigratedPathWithPathProbes(t *testing.T) {
	sph := NewMultipathSentPacketHandler(
		0,
		1200,
		utils.NewRTTStats(),
		&utils.ConnectionStats{},
		true,
		false,
		congestion.AlgorithmNewReno,
		nil,
		protocol.PerspectiveClient,
		nil,
		utils.DefaultLogger,
	).(*testSentPacketHandler)
	now := monotime.Now()
	sph.DropPackets(protocol.EncryptionInitial, now)
	sph.DropPackets(protocol.EncryptionHandshake, now)

	var packets packetTracker
	for range 3 {
		pn := sph.PopPacketNumber(protocol.PacketNumberSpaceAppData)
		sph.SentPacket(now, pn, protocol.InvalidPacketNumber, nil, []Frame{packets.NewPingFrame(pn)}, protocol.Encryption1RTT, protocol.ECNNon, 1200, false, true)
	}
	require.Equal(t, now.Add(pathProbePacketLossTimeout), sph.GetLossDetectionTimeout())

	// all path probe packets are dropped, without declaring them lost
	sph.MigratedPath(now, 1200, false)
	require.False(t, pathHistory(sph, 0).HasOutstandingPathProbes())
	require.Zero(t, sph.GetLossDetectionTimeout())
	require.NoError(t, sph.OnLossDetectionTimeout(now.Add(2*pathProbePacketLossTimeout)))
	require.Empty(t, packets.Lost)
}

// The budget of path 0 is what is left of the anti-amplification limit of the handshake.
func TestSentPacketHandlerAmplificationBudgetServer(t *testing.T) {
	t.Run("address validated", func(t *testing.T) {
		sph := NewMultipathSentPacketHandler(0, 1200, utils.NewRTTStats(), &utils.ConnectionStats{}, true, false, congestion.AlgorithmNewReno, nil, protocol.PerspectiveServer, nil, utils.DefaultLogger)
		require.Equal(t, protocol.MaxByteCount, sph.AmplificationBudgetForPath(0))
	})

	t.Run("address not validated", func(t *testing.T) {
		sph := NewMultipathSentPacketHandler(0, 1200, utils.NewRTTStats(), &utils.ConnectionStats{}, false, false, congestion.AlgorithmNewReno, nil, protocol.PerspectiveServer, nil, utils.DefaultLogger)
		require.Zero(t, sph.AmplificationBudgetForPath(0))

		sph.ReceivedBytes(1000, monotime.Now())
		require.Equal(t, protocol.ByteCount(3000), sph.AmplificationBudgetForPath(0))
		// the last packet exceeds the limit
		for i := range 4 {
			require.Equal(t, protocol.ByteCount(3000-999*i), sph.AmplificationBudgetForPath(0))
			pn := sph.PopPacketNumber(protocol.PacketNumberSpaceInitial)
			sph.SentPacket(monotime.Now(), pn, protocol.InvalidPacketNumber, nil, []Frame{{Frame: &wire.PingFrame{}}}, protocol.EncryptionInitial, protocol.ECNNon, 999, false, false)
		}
		require.Zero(t, sph.AmplificationBudgetForPath(0))

		// receiving a Handshake packet validates the client's address
		sph.ReceivedPacket(protocol.EncryptionHandshake, monotime.Now())
		require.Equal(t, protocol.MaxByteCount, sph.AmplificationBudgetForPath(0))
	})
}
