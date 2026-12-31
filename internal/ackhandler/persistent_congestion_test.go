package ackhandler

import (
	"testing"

	"github.com/AeonDave/mp-quic-go/internal/protocol"

	"github.com/stretchr/testify/require"
)

func TestSentPacketHistoryPrecedingAcked(t *testing.T) {
	hist := newSentPacketHistory()
	packets := make(map[protocol.PacketNumber]*packet)
	send := func(pn protocol.PacketNumber) {
		p := ackElicitingPacket()
		packets[pn] = p
		hist.SentPacket(pn, p)
	}
	for pn := range protocol.PacketNumber(4) {
		send(pn)
	}
	for _, p := range packets {
		require.Equal(t, protocol.InvalidPacketNumber, p.precedingAcked)
	}

	// packet 1 is acknowledged: it precedes packet 2
	require.NoError(t, hist.Remove(1))
	require.Equal(t, protocol.InvalidPacketNumber, packets[0].precedingAcked)
	require.Equal(t, protocol.PacketNumber(1), packets[2].precedingAcked)
	require.Equal(t, protocol.InvalidPacketNumber, packets[3].precedingAcked)

	// Packet 2 is declared lost: packet 1 now precedes packet 3.
	require.NoError(t, hist.Remove(0))
	hist.DeclareLost(2)
	require.Equal(t, protocol.PacketNumber(1), packets[3].precedingAcked)
	require.Equal(t, []protocol.PacketNumber{3}, hist.getPacketNumbers())

	// The last packet is acknowledged: it precedes the next packet sent.
	// Skipped packet numbers don't change that.
	require.NoError(t, hist.Remove(3))
	require.Empty(t, hist.getPacketNumbers())
	hist.SkippedPacket(4)
	send(5)
	require.Equal(t, protocol.PacketNumber(3), packets[5].precedingAcked)
	send(6)
	require.Equal(t, protocol.InvalidPacketNumber, packets[6].precedingAcked)

	// packets acknowledged out of order: the precedingAcked value is the largest one
	send(7)
	send(8)
	send(9)
	require.NoError(t, hist.Remove(8))
	require.NoError(t, hist.Remove(7))
	require.Equal(t, protocol.PacketNumber(8), packets[9].precedingAcked)
	require.Equal(t, protocol.InvalidPacketNumber, packets[6].precedingAcked)

	// declaring a packet lost that doesn't follow an acknowledged packet doesn't change the next packet
	send(10)
	send(11)
	hist.DeclareLost(10)
	require.Equal(t, protocol.InvalidPacketNumber, packets[11].precedingAcked)
	// packet 9 follows packet 8, which was acknowledged
	hist.DeclareLost(9)
	require.Equal(t, protocol.PacketNumber(8), packets[11].precedingAcked)
	hist.DeclareLost(5)
	hist.DeclareLost(6)
	hist.DeclareLost(11)
	require.Empty(t, hist.getPacketNumbers())
	send(12)
	require.Equal(t, protocol.PacketNumber(8), packets[12].precedingAcked)

	// path probe packets take the value as well
	require.NoError(t, hist.Remove(12))
	hist.SentPathProbePacket(13, ackElicitingPacket())
	send(14)
	require.Equal(t, protocol.InvalidPacketNumber, packets[14].precedingAcked)
	for pn, p := range hist.Packets() {
		if pn == 13 {
			require.True(t, p.IsPathProbePacket)
			require.Equal(t, protocol.PacketNumber(12), p.precedingAcked)
		}
	}
	// ... and pass it on when they are declared lost
	hist.DeclareLost(13)
	require.Equal(t, protocol.PacketNumber(12), packets[14].precedingAcked)
}

func TestSentPacketHistoryDeclareProbed(t *testing.T) {
	hist := newSentPacketHistory()
	p0 := ackElicitingPacket()
	hist.SentPacket(0, p0)
	hist.SentPacket(1, ackElicitingPacket())
	require.Equal(t, 2, hist.NumOutstanding())

	hist.DeclareProbed(0)
	require.True(t, p0.probed)
	require.False(t, p0.Outstanding())
	require.Equal(t, 1, hist.NumOutstanding())
	// the packet stays in the history
	require.Equal(t, []protocol.PacketNumber{0, 1}, hist.getPacketNumbers())
	pn, _ := hist.FirstOutstanding(protocol.PacketNumberSpaceAppData)
	require.Equal(t, protocol.PacketNumber(1), pn)

	// declaring it lost doesn't change the number of outstanding packets
	hist.DeclareLost(0)
	require.Equal(t, 1, hist.NumOutstanding())
	require.Equal(t, []protocol.PacketNumber{1}, hist.getPacketNumbers())

	// neither does removing a probed packet
	hist.DeclareProbed(1)
	require.Zero(t, hist.NumOutstanding())
	require.NoError(t, hist.Remove(1))
	require.Zero(t, hist.NumOutstanding())
	require.False(t, hist.HasOutstandingPackets())
}
