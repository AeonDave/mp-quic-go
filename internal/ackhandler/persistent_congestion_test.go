package ackhandler

import (
	"math/rand/v2"
	"slices"
	"testing"
	"time"

	"github.com/AeonDave/mp-quic-go/internal/monotime"
	"github.com/AeonDave/mp-quic-go/internal/protocol"
	"github.com/AeonDave/mp-quic-go/internal/wire"

	"github.com/stretchr/testify/require"
)

func TestPersistentCongestionDetectorAckedPackets(t *testing.T) {
	var d persistentCongestionDetector
	require.False(t, d.ackedBetween(0, 100))

	// packet 1 is acknowledged
	d.packetAcked(1)
	require.True(t, d.ackedBetween(0, 2))
	require.True(t, d.ackedBetween(0, 100))
	require.False(t, d.ackedBetween(1, 2))
	require.False(t, d.ackedBetween(0, 1))
	require.False(t, d.ackedBetween(2, 100))

	// packets are acknowledged out of order
	d.packetAcked(8)
	d.packetAcked(5)
	d.packetAcked(7)
	require.Equal(t, []wire.AckRange{{Smallest: 1, Largest: 1}, {Smallest: 5, Largest: 5}, {Smallest: 7, Largest: 8}}, d.acked)
	require.True(t, d.ackedBetween(4, 6))
	require.False(t, d.ackedBetween(5, 7))
	require.True(t, d.ackedBetween(6, 9))
	require.True(t, d.ackedBetween(7, 9))
	require.False(t, d.ackedBetween(8, 9))
	d.packetAcked(6)
	require.Equal(t, []wire.AckRange{{Smallest: 1, Largest: 1}, {Smallest: 5, Largest: 8}}, d.acked)

	// packets sent before the first packet in the history don't matter anymore
	d.forgetAcked(1)
	require.Equal(t, []wire.AckRange{{Smallest: 1, Largest: 1}, {Smallest: 5, Largest: 8}}, d.acked)
	d.forgetAcked(7)
	require.Equal(t, []wire.AckRange{{Smallest: 5, Largest: 8}}, d.acked)
	// unless a packet sent earlier was probed
	d.packetProbed(sentPacketTime{pn: 3, encLevel: protocol.Encryption1RTT})
	d.forgetAcked(9)
	require.Equal(t, []wire.AckRange{{Smallest: 5, Largest: 8}}, d.acked)
	d.forgetAcked(protocol.InvalidPacketNumber)
	require.Equal(t, []wire.AckRange{{Smallest: 5, Largest: 8}}, d.acked)
	d.dropPackets(protocol.Encryption1RTT)
	d.forgetAcked(protocol.InvalidPacketNumber)
	require.Empty(t, d.acked)
}

func TestPersistentCongestionDetectorAckedPacketsInOrder(t *testing.T) {
	var d persistentCongestionDetector
	for _, pn := range []protocol.PacketNumber{3, 4, 5, 7, 8, 10} {
		d.packetAcked(pn)
	}
	require.Equal(t, []wire.AckRange{{Smallest: 3, Largest: 5}, {Smallest: 7, Largest: 8}, {Smallest: 10, Largest: 10}}, d.acked)
}

func TestPersistentCongestionDetectorAckedPacketsRandomized(t *testing.T) {
	const num = 50
	r := rand.New(rand.NewPCG(1, 2))
	for range 100 {
		var d persistentCongestionDetector
		acked := make([]bool, num)
		for _, pn := range r.Perm(num)[:r.IntN(num)] {
			d.packetAcked(protocol.PacketNumber(pn))
			acked[pn] = true
		}
		// packets a and b are lost
		for a := range num {
			for b := a + 1; b < num; b++ {
				if acked[a] || acked[b] {
					continue
				}
				require.Equal(t, slices.Contains(acked[a+1:b], true), d.ackedBetween(protocol.PacketNumber(a), protocol.PacketNumber(b)))
			}
		}
	}
}

func TestPersistentCongestionDetectorProbedPackets(t *testing.T) {
	now := monotime.Now()
	var d persistentCongestionDetector
	probe := func(pn protocol.PacketNumber, encLevel protocol.EncryptionLevel) sentPacketTime {
		p := sentPacketTime{pn: pn, time: now.Add(time.Duration(pn) * time.Second), encLevel: encLevel}
		d.packetProbed(p)
		return p
	}
	p5 := probe(5, protocol.Encryption1RTT)
	p1 := probe(1, protocol.EncryptionHandshake)
	p3 := probe(3, protocol.Encryption1RTT)
	p4 := probe(4, protocol.Encryption0RTT)
	require.Equal(t, []sentPacketTime{p1, p3, p4, p5}, d.probed)

	// An ACK only acknowledges packets of its packet number space.
	// Acknowledged probed packets are acknowledged packets.
	d.receivedAck(&wire.AckFrame{AckRanges: []wire.AckRange{{Smallest: 0, Largest: 3}}}, protocol.PacketNumberSpaceAppData)
	require.Equal(t, []sentPacketTime{p1, p4, p5}, d.probed)
	require.Equal(t, []wire.AckRange{{Smallest: 3, Largest: 3}}, d.acked)

	// 0-RTT is rejected
	d.dropPackets(protocol.Encryption0RTT)
	require.Equal(t, []sentPacketTime{p1, p5}, d.probed)
}

func TestPersistentCongestionDetectorLostPackets(t *testing.T) {
	now := monotime.Now()
	packet := func(pn protocol.PacketNumber) sentPacketTime {
		return sentPacketTime{pn: pn, time: now.Add(time.Duration(pn) * time.Second), encLevel: protocol.Encryption1RTT}
	}
	// Packets 1 and 4 are lost. Packet 1 was probed.
	newDetector := func() *persistentCongestionDetector {
		d := &persistentCongestionDetector{firstRTTSampleTime: now}
		d.packetProbed(packet(1))
		d.packetProbed(packet(6))
		d.packetLost(packet(4))
		d.probedPacketsLost(func(p sentPacketTime) bool { return p.pn < 4 })
		require.Equal(t, []sentPacketTime{packet(1), packet(4)}, d.lost)
		require.Equal(t, []sentPacketTime{packet(6)}, d.probed)
		return d
	}
	require.False(t, newDetector().detect(3*time.Second))
	require.True(t, newDetector().detect(3*time.Second-1))

	// every round of loss detection starts again
	d := newDetector()
	require.True(t, d.detect(time.Second))
	require.False(t, d.detect(time.Second))

	// a packet sent between them was acknowledged
	d = newDetector()
	d.packetAcked(3)
	require.False(t, d.detect(time.Second))

	// packet 1 was sent before the first RTT sample
	d = newDetector()
	d.firstRTTSampleTime = now.Add(time.Second)
	require.False(t, d.detect(time.Second))
	// no RTT sample
	d = newDetector()
	d.migrated()
	require.False(t, d.detect(time.Second))
}
