package ackhandler

import (
	"testing"
	"time"

	"github.com/AeonDave/mp-quic-go/internal/congestion"
	"github.com/AeonDave/mp-quic-go/internal/monotime"
	"github.com/AeonDave/mp-quic-go/internal/protocol"
	"github.com/AeonDave/mp-quic-go/internal/utils"
	"github.com/AeonDave/mp-quic-go/internal/wire"

	"github.com/stretchr/testify/require"
)

// BenchmarkMultipathSendAndAcknowledge is BenchmarkSendAndAcknowledge for the handler used by the connection.
// Compare them to get the overhead of the multipathSentPacketHandler.
func BenchmarkMultipathSendAndAcknowledge(b *testing.B) {
	for _, bc := range []struct {
		name     string
		numPaths int // 0 for a connection that doesn't use IETF Multipath QUIC
	}{
		{name: "without multipath", numPaths: 0},
		{name: "1 path", numPaths: 1},
		{name: "2 paths", numPaths: 2},
	} {
		b.Run(bc.name, func(b *testing.B) {
			b.Run("ack every: 2, in flight: 0", func(b *testing.B) {
				benchmarkMultipathSendAndAcknowledge(b, bc.numPaths, 2, 0)
			})
			b.Run("ack every: 10, in flight: 100", func(b *testing.B) {
				benchmarkMultipathSendAndAcknowledge(b, bc.numPaths, 10, 100)
			})
		})
	}
}

// ackEvery and inFlight apply to every path. The packets are distributed evenly over the paths.
func benchmarkMultipathSendAndAcknowledge(b *testing.B, numPaths, ackEvery, inFlight int) {
	b.ReportAllocs()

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
	)
	if numPaths > 0 {
		sph.EnableMultipath(nil)
	}
	numPaths = max(numPaths, 1)
	now := monotime.Now()
	sph.DropPackets(protocol.EncryptionInitial, now)
	sph.DropPackets(protocol.EncryptionHandshake, now)
	for id := 1; id < numPaths; id++ {
		sph.AddPath(protocol.PathID(id), true)
	}

	streamFrames := []StreamFrame{{Frame: &wire.StreamFrame{}}}
	pns := make([][]protocol.PacketNumber, numPaths)
	for i := range pns {
		pns[i] = make([]protocol.PacketNumber, 0, ackEvery+inFlight)
	}

	var counter int
	ranges := make([]wire.AckRange, 0, ackEvery)
	for b.Loop() {
		i := counter % numPaths
		counter++
		pathID := protocol.PathID(i)
		pn := sph.PopPacketNumberForPath(pathID, protocol.PacketNumberSpaceAppData)
		sph.SentPacketForPath(now, pn, protocol.InvalidPacketNumber, streamFrames, nil, protocol.Encryption1RTT, protocol.ECNNon, 1200, false, false, pathID)
		now = now.Add(time.Millisecond)
		pns[i] = append(pns[i], pn)

		if len(pns[i]) == ackEvery+inFlight {
			acked, err := sph.ReceivedAck(
				&wire.AckFrame{PathID: pathID, AckRanges: appendAckRanges(ranges, pns[i][:ackEvery]...)},
				protocol.Encryption1RTT,
				now,
			)
			if err != nil || !acked {
				b.Fatalf("packets were not acknowledged: %v", err)
			}
			pns[i] = append(pns[i][:0], pns[i][ackEvery:]...)
			ranges = ranges[:0]
		}
	}
	b.StopTimer()
	var outstanding int
	for i := range pns {
		outstanding += len(pns[i])
	}
	require.Equal(b, protocol.ByteCount(outstanding*1200), sph.BytesInFlight())
}
