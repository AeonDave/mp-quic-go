package ackhandler

import (
	"testing"
	"time"

	"github.com/AeonDave/mp-quic-go/internal/monotime"
	"github.com/AeonDave/mp-quic-go/internal/protocol"
	"github.com/AeonDave/mp-quic-go/internal/qerr"
	"github.com/AeonDave/mp-quic-go/internal/utils"
	"github.com/AeonDave/mp-quic-go/internal/wire"

	"github.com/stretchr/testify/require"
)

// These tests cover IETF Multipath QUIC (draft-ietf-quic-multipath):
// every path has its own packet number space, and its packets are acknowledged using PATH_ACK frames.

func newMultipathReceivedPacketHandler() *MultipathReceivedPacketHandler {
	h := NewMultipathReceivedPacketHandler(utils.DefaultLogger)
	h.EnableMultipath()
	return h
}

func TestReceivedPacketHandlerMultipathPerPathTrackers(t *testing.T) {
	handler := newMultipathReceivedPacketHandler()
	now := monotime.Now()

	// Every path uses its own packet numbers, starting at 0.
	for pn := range protocol.PacketNumber(10) {
		require.False(t, handler.IsPotentiallyDuplicateForPath(1, pn))
		require.NoError(t, handler.ReceivedPacketForPath(1, pn, protocol.ECNNon, now, true))
		require.True(t, handler.IsPotentiallyDuplicateForPath(1, pn))
		// The same packet number on another path is not a duplicate.
		require.False(t, handler.IsPotentiallyDuplicateForPath(2, pn))
		require.False(t, handler.IsPotentiallyDuplicate(pn, protocol.PacketNumberSpaceAppData))
	}
	for _, pn := range []protocol.PacketNumber{0, 1, 2, 5} {
		require.NoError(t, handler.ReceivedPacketForPath(2, pn, protocol.ECT1, now, true))
	}
	require.NoError(t, handler.ReceivedPacket(0, protocol.ECNNon, protocol.Encryption1RTT, now, true))
	require.True(t, handler.IsPotentiallyDuplicate(0, protocol.PacketNumberSpaceAppData))
	require.Equal(t, []protocol.PathID{1, 2}, handler.pathIDs)

	// PATH_ACK frames acknowledge the packets received on one path.
	ack := handler.GetAckFrameForPath(2, now, false)
	require.NotNil(t, ack)
	require.True(t, ack.HasPathID)
	require.Equal(t, protocol.PathID(2), ack.PathID)
	require.Equal(t, protocol.PacketNumber(5), ack.LargestAcked())
	require.True(t, ack.AcksPacket(2))
	require.False(t, ack.AcksPacket(3))
	require.False(t, ack.AcksPacket(9))
	require.Equal(t, uint64(4), ack.ECT1)

	ack = handler.GetAckFrameForPath(1, now, false)
	require.NotNil(t, ack)
	require.True(t, ack.HasPathID)
	require.Equal(t, protocol.PathID(1), ack.PathID)
	require.Equal(t, protocol.PacketNumber(9), ack.LargestAcked())
	require.False(t, ack.HasMissingRanges())
	require.Zero(t, ack.ECT1)

	// path 0 also uses PATH_ACK frames
	ack = handler.GetAckFrame(protocol.Encryption1RTT, now, false)
	require.NotNil(t, ack)
	require.True(t, ack.HasPathID)
	require.Zero(t, ack.PathID)
	require.Equal(t, protocol.PacketNumber(0), ack.LargestAcked())

	// no ACK for a path that didn't receive any packets
	require.Nil(t, handler.GetAckFrameForPath(3, now, false))
	require.NotContains(t, handler.paths, protocol.PathID(3))
}

// ACK_FREQUENCY frames don't name a path: they apply to all paths, including paths used later.
func TestReceivedPacketHandlerMultipathAckFrequency(t *testing.T) {
	handler := newMultipathReceivedPacketHandler()
	now := monotime.Now()
	require.NoError(t, handler.ReceivedPacket(0, protocol.ECNNon, protocol.Encryption1RTT, now, false))
	require.NoError(t, handler.ReceivedPacketForPath(1, 0, protocol.ECNNon, now, false))

	const maxAckDelay = 10 * time.Millisecond
	require.NoError(t, handler.HandleAckFrequencyFrame(&wire.AckFrequencyFrame{
		SequenceNumber:        5,
		AckElicitingThreshold: 3,
		RequestedMaxAckDelay:  maxAckDelay,
		ReorderingThreshold:   1,
	}))
	checkPath := func(pathID protocol.PathID) {
		t.Helper()
		for pn := range protocol.PacketNumber(3) {
			require.NoError(t, handler.ReceivedPacketForPath(pathID, pn+1, protocol.ECNNon, now, true))
			require.Nil(t, handler.GetAckFrameForPath(pathID, now, true))
		}
		require.Equal(t, now.Add(maxAckDelay-protocol.TimerGranularity), handler.GetAlarmTimeout())
		require.NoError(t, handler.ReceivedPacketForPath(pathID, 4, protocol.ECNNon, now, true))
		require.Equal(t, []protocol.PathID{pathID}, handler.AckDuePaths(now))
		require.NotNil(t, handler.GetAckFrameForPath(pathID, now, true))
	}
	checkPath(0)
	checkPath(1)
	// path 2 is used for the first time after the frame was received
	checkPath(2)

	// Path 2 also ignores frames that are older than the last one.
	require.NoError(t, handler.HandleAckFrequencyFrame(&wire.AckFrequencyFrame{SequenceNumber: 4, RequestedMaxAckDelay: maxAckDelay}))
	for _, pathID := range []protocol.PathID{0, 1, 2} {
		require.Equal(t, 3, handler.tracker(pathID).ackElicitingThreshold)
	}

	// The values are kept when path 0 is removed.
	handler.RemovePath(0)
	require.NoError(t, handler.ReceivedPacketForPath(3, 0, protocol.ECNNon, now, false))
	checkPath(3)
	require.NoError(t, handler.HandleAckFrequencyFrame(&wire.AckFrequencyFrame{SequenceNumber: 6, AckElicitingThreshold: 7, RequestedMaxAckDelay: maxAckDelay}))
	require.Equal(t, 7, handler.tracker(1).ackElicitingThreshold)
	require.NoError(t, handler.ReceivedPacketForPath(4, 0, protocol.ECNNon, now, false))
	require.Equal(t, 7, handler.tracker(4).ackElicitingThreshold)

	require.ErrorIs(t,
		handler.HandleAckFrequencyFrame(&wire.AckFrequencyFrame{SequenceNumber: 7, RequestedMaxAckDelay: MinAckDelay - 1}),
		&qerr.TransportError{ErrorCode: qerr.ProtocolViolation, FrameType: uint64(wire.FrameTypeAckFrequency)},
	)
}

// An IMMEDIATE_ACK frame requests an ACK for the path that it was received on.
func TestReceivedPacketHandlerMultipathImmediateAck(t *testing.T) {
	handler := newMultipathReceivedPacketHandler()
	now := monotime.Now()
	require.NoError(t, handler.ReceivedPacket(0, protocol.ECNNon, protocol.Encryption1RTT, now, true))
	require.Empty(t, handler.AckDuePaths(now))
	// this is the first packet received on path 1
	handler.HandleImmediateAckFrameForPath(1)
	require.NoError(t, handler.ReceivedPacketForPath(1, 0, protocol.ECNNon, now, true))
	require.Equal(t, []protocol.PathID{1}, handler.AckDuePaths(now))
	require.Nil(t, handler.GetAckFrame(protocol.Encryption1RTT, now, true))
	require.NotNil(t, handler.GetAckFrameForPath(1, now, true))

	// a removed path is not created again
	handler.RemovePath(1)
	handler.HandleImmediateAckFrameForPath(1)
	require.Empty(t, handler.AckDuePaths(now))
}

func TestReceivedPacketHandlerMultipathNoFallback(t *testing.T) {
	handler := newMultipathReceivedPacketHandler()
	now := monotime.Now()
	// two packets: an ACK is queued for path 2
	require.NoError(t, handler.ReceivedPacketForPath(2, 0, protocol.ECNNon, now, true))
	require.NoError(t, handler.ReceivedPacketForPath(2, 1, protocol.ECNNon, now, true))
	require.NoError(t, handler.ReceivedPacketForPath(1, 0, protocol.ECNNon, now, true))
	// the ACK for path 2 is not returned for path 1
	require.Nil(t, handler.GetAckFrameForPath(1, now, true))
	require.Nil(t, handler.GetAckFrame(protocol.Encryption1RTT, now, true))
	ack := handler.GetAckFrameForPath(2, now, true)
	require.NotNil(t, ack)
	require.Equal(t, protocol.PathID(2), ack.PathID)
}

func TestReceivedPacketHandlerMultipathMissingPackets(t *testing.T) {
	handler := newMultipathReceivedPacketHandler()
	now := monotime.Now()
	// Packets 0 and 1 are acknowledged.
	require.NoError(t, handler.ReceivedPacketForPath(1, 0, protocol.ECNNon, now, true))
	require.NoError(t, handler.ReceivedPacketForPath(1, 1, protocol.ECNNon, now, true))
	require.NotNil(t, handler.GetAckFrameForPath(1, now, true))
	// Packet 2 is missing. Every path has its own packet number space, so a gap means that packets were lost,
	// and an ACK is sent immediately.
	require.NoError(t, handler.ReceivedPacketForPath(1, 3, protocol.ECNNon, now, true))
	ack := handler.GetAckFrameForPath(1, now, true)
	require.NotNil(t, ack)
	require.True(t, ack.HasMissingRanges())
}

func TestReceivedPacketHandlerMultipathAckDuePaths(t *testing.T) {
	handler := newMultipathReceivedPacketHandler()
	now := monotime.Now()
	require.Empty(t, handler.AckDuePaths(now))

	// A single ack-eliciting packet arms the ACK timer.
	require.NoError(t, handler.ReceivedPacketForPath(4, 0, protocol.ECNNon, now, true))
	// Two ack-eliciting packets queue an ACK.
	for _, pathID := range []protocol.PathID{3, 1, 0} {
		require.NoError(t, handler.ReceivedPacketForPath(pathID, 0, protocol.ECNNon, now, true))
		require.NoError(t, handler.ReceivedPacketForPath(pathID, 1, protocol.ECNNon, now, true))
	}
	// A non-ack-eliciting packet doesn't need to be acknowledged.
	require.NoError(t, handler.ReceivedPacketForPath(2, 0, protocol.ECNNon, now, false))
	require.Equal(t, []protocol.PathID{0, 1, 3}, handler.AckDuePaths(now))
	require.Equal(t, now.Add(MaxAckDelay), handler.GetAlarmTimeout())

	// After max_ack_delay, the ACK for path 4 is due as well.
	require.Equal(t, []protocol.PathID{0, 1, 3, 4}, handler.AckDuePaths(now.Add(MaxAckDelay)))
	require.NotNil(t, handler.GetAckFrameForPath(1, now, true))
	require.Equal(t, []protocol.PathID{0, 3, 4}, handler.AckDuePaths(now.Add(MaxAckDelay)))
	require.Nil(t, handler.GetAckFrameForPath(4, now, true))
	require.NotNil(t, handler.GetAckFrameForPath(4, now.Add(MaxAckDelay), true))
	require.NotNil(t, handler.GetAckFrame(protocol.Encryption1RTT, now, true))
	require.NotNil(t, handler.GetAckFrameForPath(3, now, true))
	require.Empty(t, handler.AckDuePaths(now.Add(time.Hour)))
	require.Zero(t, handler.GetAlarmTimeout())
}

func TestReceivedPacketHandlerMultipathAbandonPath(t *testing.T) {
	handler := newMultipathReceivedPacketHandler()
	now := monotime.Now()
	require.NoError(t, handler.ReceivedPacketForPath(1, 0, protocol.ECNNon, now, true))
	require.NoError(t, handler.ReceivedPacketForPath(2, 0, protocol.ECNNon, now, true))
	require.Empty(t, handler.AckDuePaths(now))

	// Abandoning the path queues an ACK immediately.
	handler.AbandonPath(1)
	require.Equal(t, []protocol.PathID{1}, handler.AckDuePaths(now))
	ack := handler.GetAckFrameForPath(1, now, true)
	require.NotNil(t, ack)
	require.Equal(t, protocol.PathID(1), ack.PathID)
	require.Empty(t, handler.AckDuePaths(now))

	// Every ack-eliciting packet received on the abandoned path is acknowledged immediately.
	require.NoError(t, handler.ReceivedPacketForPath(1, 2, protocol.ECNNon, now, true))
	require.Equal(t, []protocol.PathID{1}, handler.AckDuePaths(now))
	ack = handler.GetAckFrameForPath(1, now, true)
	require.NotNil(t, ack)
	require.Equal(t, protocol.PacketNumber(2), ack.LargestAcked())
	// but not non-ack-eliciting packets
	require.NoError(t, handler.ReceivedPacketForPath(1, 3, protocol.ECNNon, now, false))
	require.Empty(t, handler.AckDuePaths(now))

	// path 0 can be abandoned as well
	require.NoError(t, handler.ReceivedPacket(0, protocol.ECNNon, protocol.Encryption1RTT, now, true))
	handler.AbandonPath(0)
	require.Equal(t, []protocol.PathID{0}, handler.AckDuePaths(now))
	ack = handler.GetAckFrame(protocol.Encryption1RTT, now, true)
	require.NotNil(t, ack)
	require.Zero(t, ack.PathID)
	require.True(t, ack.HasPathID)

	// Abandoning a path without packets to acknowledge doesn't queue an ACK.
	require.NotNil(t, handler.GetAckFrameForPath(2, now, false))
	handler.AbandonPath(2)
	require.Empty(t, handler.AckDuePaths(now))
	require.Nil(t, handler.GetAckFrameForPath(2, now, true))
	require.Zero(t, handler.GetAlarmTimeout())
	handler.AbandonPath(5) // unknown path
	require.Empty(t, handler.AckDuePaths(now))
	require.NotContains(t, handler.paths, protocol.PathID(5))
}

func TestReceivedPacketHandlerMultipathRemovePath(t *testing.T) {
	handler := newMultipathReceivedPacketHandler()
	now := monotime.Now()
	require.NoError(t, handler.ReceivedPacketForPath(1, 0, protocol.ECNNon, now, true))
	require.NoError(t, handler.ReceivedPacketForPath(1, 1, protocol.ECNNon, now, true))
	require.Equal(t, []protocol.PathID{1}, handler.AckDuePaths(now))

	handler.RemovePath(1)
	require.NotContains(t, handler.paths, protocol.PathID(1))
	require.Empty(t, handler.pathIDs)
	require.Empty(t, handler.AckDuePaths(now))
	require.Nil(t, handler.GetAckFrameForPath(1, now, false))
	// packets received on the path are ignored
	require.True(t, handler.IsPotentiallyDuplicateForPath(1, 5))
	require.NoError(t, handler.ReceivedPacketForPath(1, 5, protocol.ECNNon, now, true))
	require.NotContains(t, handler.paths, protocol.PathID(1))
	require.Nil(t, handler.GetAckFrameForPath(1, now, false))

	// path 0 can be removed as well
	require.NoError(t, handler.ReceivedPacket(0, protocol.ECNNon, protocol.Encryption1RTT, now, true))
	handler.RemovePath(0)
	require.Nil(t, handler.GetAckFrame(protocol.Encryption1RTT, now, false))
	require.True(t, handler.IsPotentiallyDuplicate(1, protocol.PacketNumberSpaceAppData))
	require.NoError(t, handler.ReceivedPacket(1, protocol.ECNNon, protocol.Encryption1RTT, now, true))
	require.NoError(t, handler.ReceivedPacket(0, protocol.ECNNon, protocol.Encryption0RTT, now, true))
	require.Empty(t, handler.AckDuePaths(now))
	require.Nil(t, handler.GetAckFrame(protocol.Encryption1RTT, now, false))
	require.NotContains(t, handler.paths, protocol.PathID(0))
	require.Zero(t, handler.GetAlarmTimeout())
}

func TestReceivedPacketHandlerMultipathIgnorePacketsBelow(t *testing.T) {
	handler := newMultipathReceivedPacketHandler()
	now := monotime.Now()
	for _, pathID := range []protocol.PathID{0, 1, 2} {
		for pn := range protocol.PacketNumber(10) {
			require.NoError(t, handler.ReceivedPacketForPath(pathID, pn, protocol.ECNNon, now, true))
		}
	}
	handler.IgnorePacketsBelowForPath(1, 5)
	handler.IgnorePacketsBelowForPath(3, 5) // unknown path
	// An ACK frame acknowledged packets of path 0.
	handler.IgnorePacketsBelow(3)
	for _, tc := range []struct {
		pathID protocol.PathID
		lowest protocol.PacketNumber
	}{{0, 3}, {1, 5}, {2, 0}} {
		ack := handler.GetAckFrameForPath(tc.pathID, now, false)
		require.NotNil(t, ack)
		require.Equal(t, tc.lowest, ack.LowestAcked(), "path %d", tc.pathID)
		require.Equal(t, protocol.PacketNumber(9), ack.LargestAcked())
	}
	require.True(t, handler.IsPotentiallyDuplicateForPath(1, 4))
	require.False(t, handler.IsPotentiallyDuplicateForPath(1, 10))
}

func TestReceivedPacketHandlerMultipath0RTT(t *testing.T) {
	handler := newMultipathReceivedPacketHandler()
	now := monotime.Now()
	// 1-RTT packets on other paths don't affect the check that 0-RTT packets have lower packet numbers
	require.NoError(t, handler.ReceivedPacketForPath(1, 0, protocol.ECNNon, now, true))
	require.NoError(t, handler.ReceivedPacket(2, protocol.ECNNon, protocol.Encryption0RTT, now, true))
	require.NoError(t, handler.ReceivedPacket(3, protocol.ECNNon, protocol.Encryption1RTT, now, true))
	require.NoError(t, handler.ReceivedPacket(1, protocol.ECNNon, protocol.Encryption0RTT, now, true))
	require.Error(t, handler.ReceivedPacket(4, protocol.ECNNon, protocol.Encryption0RTT, now, true))
	// 0-RTT and 1-RTT packets share the packet number space of path 0
	require.True(t, handler.IsPotentiallyDuplicate(2, protocol.PacketNumberSpaceAppData))
	require.True(t, handler.IsPotentiallyDuplicate(3, protocol.PacketNumberSpaceAppData))
	require.False(t, handler.IsPotentiallyDuplicateForPath(1, 2))
	ack := handler.GetAckFrame(protocol.Encryption1RTT, now, false)
	require.NotNil(t, ack)
	require.True(t, ack.AcksPacket(1))
	require.True(t, ack.AcksPacket(2))
	require.True(t, ack.AcksPacket(3))
}

// A reordered packet received on a path after a PATH_ACK frame that acknowledged later packets of that path.
// Once the peer acknowledges the packet containing the PATH_ACK frame, there's nothing left to acknowledge
// on the path, and no PATH_ACK frame without ACK ranges is sent. Other paths are not affected.
func TestReceivedPacketHandlerMultipathIgnoreBelowReorderedPacket(t *testing.T) {
	h := newMultipathReceivedPacketHandler()
	now := monotime.Now()
	for _, pathID := range []protocol.PathID{0, 1} {
		require.NoError(t, h.ReceivedPacketForPath(pathID, 10, protocol.ECNNon, now, true))
		require.NoError(t, h.ReceivedPacketForPath(pathID, 11, protocol.ECNNon, now, true))
		ack := h.GetAckFrameForPath(pathID, now, false)
		require.NotNil(t, ack)
		require.Equal(t, []wire.AckRange{{Smallest: 10, Largest: 11}}, ack.AckRanges)
	}

	// the reordered packet was reported missing, so a PATH_ACK is queued
	require.NoError(t, h.ReceivedPacketForPath(1, 9, protocol.ECNNon, now, true))
	require.Equal(t, []protocol.PathID{1}, h.AckDuePaths(now))
	// the peer acknowledges the packet that contained the PATH_ACK frame
	h.IgnorePacketsBelowForPath(1, 12)
	require.Empty(t, h.AckDuePaths(now))
	require.Nil(t, h.GetAckFrameForPath(1, now, true))
	require.Nil(t, h.GetAckFrameForPath(1, now.Add(time.Hour), false))
	require.Zero(t, h.GetAlarmTimeout())

	// newly received packets are acknowledged
	require.NoError(t, h.ReceivedPacketForPath(1, 12, protocol.ECNNon, now, true))
	require.NoError(t, h.ReceivedPacketForPath(1, 13, protocol.ECNNon, now, true))
	ack := h.GetAckFrameForPath(1, now, true)
	require.NotNil(t, ack)
	require.True(t, ack.HasPathID)
	require.Equal(t, protocol.PathID(1), ack.PathID)
	require.Equal(t, []wire.AckRange{{Smallest: 12, Largest: 13}}, ack.AckRanges)
	require.NotZero(t, ack.Length(protocol.Version1))
}

// An abandoned path 0 also acknowledges packets immediately that are not registered by path ID, including 0-RTT packets.
func TestReceivedPacketHandlerMultipathAbandonPath0(t *testing.T) {
	for _, encLevel := range []protocol.EncryptionLevel{protocol.Encryption0RTT, protocol.Encryption1RTT} {
		t.Run(encLevel.String(), func(t *testing.T) {
			handler := newMultipathReceivedPacketHandler()
			now := monotime.Now()
			handler.AbandonPath(0)
			require.Empty(t, handler.AckDuePaths(now))
			require.NoError(t, handler.ReceivedPacket(0, protocol.ECNNon, encLevel, now, false))
			require.Empty(t, handler.AckDuePaths(now))
			require.NoError(t, handler.ReceivedPacket(1, protocol.ECNNon, encLevel, now, true))
			require.Equal(t, []protocol.PathID{0}, handler.AckDuePaths(now))
			require.Zero(t, handler.GetAlarmTimeout())
			ack := handler.GetAckFrame(protocol.Encryption1RTT, now, true)
			require.NotNil(t, ack)
			require.Equal(t, protocol.PacketNumber(1), ack.LargestAcked())
		})
	}
}

// Abandoning a path takes precedence over the values of an ACK_FREQUENCY frame.
func TestReceivedPacketHandlerMultipathAbandonPathAckFrequency(t *testing.T) {
	handler := newMultipathReceivedPacketHandler()
	now := monotime.Now()
	require.NoError(t, handler.ReceivedPacketForPath(1, 0, protocol.ECNNon, now, false))
	handler.AbandonPath(1)
	require.NoError(t, handler.HandleAckFrequencyFrame(&wire.AckFrequencyFrame{
		AckElicitingThreshold: 10,
		RequestedMaxAckDelay:  time.Second,
	}))
	for pn := range protocol.PacketNumber(3) {
		require.NoError(t, handler.ReceivedPacketForPath(1, pn+1, protocol.ECNNon, now, true))
		require.Equal(t, []protocol.PathID{1}, handler.AckDuePaths(now))
		require.NotNil(t, handler.GetAckFrameForPath(1, now, true))
	}
}

// Without IETF Multipath QUIC, path 0 is the only path, and it can't be removed.
func TestReceivedPacketHandlerWithoutMultipath(t *testing.T) {
	handler := NewMultipathReceivedPacketHandler(utils.DefaultLogger)
	now := monotime.Now()
	require.NoError(t, handler.ReceivedPacketForPath(1, 0, protocol.ECNNon, now, true))
	handler.HandleImmediateAckFrameForPath(1)
	require.Empty(t, handler.AckDuePaths(now))
	require.Nil(t, handler.GetAckFrameForPath(1, now, false))
	require.False(t, handler.IsPotentiallyDuplicateForPath(1, 0))

	handler.RemovePath(0)
	require.NoError(t, handler.ReceivedPacketForPath(0, 0, protocol.ECNNon, now, true))
	require.True(t, handler.IsPotentiallyDuplicate(0, protocol.PacketNumberSpaceAppData))
	require.Equal(t, now.Add(MaxAckDelay), handler.GetAlarmTimeout())
	handler.HandleImmediateAckFrameForPath(0)
	require.Equal(t, []protocol.PathID{0}, handler.AckDuePaths(now))
	ack := handler.GetAckFrameForPath(0, now, true)
	require.NotNil(t, ack)
	require.False(t, ack.HasPathID)
	require.Zero(t, ack.PathID)
}

// Initial and Handshake packets don't belong to a path, and are always acknowledged using ACK frames.
func TestReceivedPacketHandlerMultipathHandshakePackets(t *testing.T) {
	handler := newMultipathReceivedPacketHandler()
	now := monotime.Now()
	handler.AbandonPath(0)
	handler.RemovePath(0)
	for _, encLevel := range []protocol.EncryptionLevel{protocol.EncryptionInitial, protocol.EncryptionHandshake} {
		require.False(t, handler.IsPotentiallyDuplicate(3, encLevel.PacketNumberSpace()))
		require.NoError(t, handler.ReceivedPacket(3, protocol.ECNNon, encLevel, now, true))
		require.True(t, handler.IsPotentiallyDuplicate(3, encLevel.PacketNumberSpace()))
		ack := handler.GetAckFrame(encLevel, now, true)
		require.NotNil(t, ack)
		require.False(t, ack.HasPathID)
		require.Equal(t, []wire.AckRange{{Smallest: 3, Largest: 3}}, ack.AckRanges)
		handler.DropPackets(encLevel)
		require.Nil(t, handler.GetAckFrame(encLevel, now, true))
	}
}

// New trackers use all values of the last ACK_FREQUENCY frame, including the reordering threshold.
func TestReceivedPacketHandlerMultipathAckFrequencyReordering(t *testing.T) {
	handler := newMultipathReceivedPacketHandler()
	now := monotime.Now()
	require.NoError(t, handler.HandleAckFrequencyFrame(&wire.AckFrequencyFrame{
		AckElicitingThreshold: 10,
		RequestedMaxAckDelay:  MaxAckDelay,
		ReorderingThreshold:   3,
	}))
	require.NoError(t, handler.ReceivedPacketForPath(1, 0, protocol.ECNNon, now, true))
	// packet 1 is missing, but only reported once packet 4 was received
	for _, pn := range []protocol.PacketNumber{2, 3} {
		require.NoError(t, handler.ReceivedPacketForPath(1, pn, protocol.ECNNon, now, true))
		require.Empty(t, handler.AckDuePaths(now))
	}
	require.NoError(t, handler.ReceivedPacketForPath(1, 4, protocol.ECNNon, now, true))
	require.Equal(t, []protocol.PathID{1}, handler.AckDuePaths(now))
}

// Packets received on a removed path are not registered. Registering a packet twice would be an error.
func TestReceivedPacketHandlerMultipathRemovedPathIgnoresPackets(t *testing.T) {
	handler := newMultipathReceivedPacketHandler()
	now := monotime.Now()
	for _, pathID := range []protocol.PathID{0, 1} {
		handler.RemovePath(pathID)
		for range 2 {
			require.NoError(t, handler.ReceivedPacketForPath(pathID, 0, protocol.ECNNon, now, true))
		}
	}
	for range 2 {
		require.NoError(t, handler.ReceivedPacket(0, protocol.ECNNon, protocol.Encryption0RTT, now, true))
	}
	require.Empty(t, handler.AckDuePaths(now))
}
