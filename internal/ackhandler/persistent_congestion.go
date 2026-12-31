package ackhandler

import (
	"slices"
	"time"

	"github.com/AeonDave/mp-quic-go/internal/monotime"
	"github.com/AeonDave/mp-quic-go/internal/protocol"
	"github.com/AeonDave/mp-quic-go/internal/wire"
)

// The persistent congestion duration, as a multiple of the PTO including max_ack_delay (RFC 9002, section 7.6.1).
const persistentCongestionThreshold = 3

type sentPacketTime struct {
	pn       protocol.PacketNumber
	time     monotime.Time
	encLevel protocol.EncryptionLevel
}

// A persistentCongestionDetector establishes persistent congestion (section 7.6 of RFC 9002) on a path:
// two ack-eliciting packets declared lost at the same time were sent more than the persistent congestion duration
// apart, and no packet sent between them was acknowledged.
// Only packets sent after the first RTT sample on the path, and only lost packets of one packet number space,
// are taken into account. On path 0, the packet number spaces share their packet numbers:
// acknowledged packets of all of them are taken into account.
//
// Only packets that are newly acknowledged count as acknowledged.
// An ACK for a packet that was already declared lost doesn't prevent persistent congestion.
type persistentCongestionDetector struct {
	// The time when the first RTT sample was taken on this path, zero before.
	firstRTTSampleTime monotime.Time

	// The acknowledged packets, in ascending order.
	// Packets sent before all packets that can still be declared lost are removed.
	acked []wire.AckRange
	// The packets declared lost in the current round of loss detection.
	lost []sentPacketTime
	// The packets whose frames were retransmitted in a PTO probe packet, in ascending order.
	// quic-go removes them from the sent packet history.
	// They are kept until they are acknowledged or lost: their loss can establish persistent congestion.
	probed []sentPacketTime
}

// packetAcked is called for every newly acknowledged packet.
func (d *persistentCongestionDetector) packetAcked(pn protocol.PacketNumber) {
	// idx is the first range that starts after pn
	idx, _ := slices.BinarySearchFunc(d.acked, pn, func(r wire.AckRange, pn protocol.PacketNumber) int {
		if r.Smallest <= pn {
			return -1
		}
		return 1
	})
	extendsPrevious := idx > 0 && pn <= d.acked[idx-1].Largest+1
	extendsNext := idx < len(d.acked) && pn+1 == d.acked[idx].Smallest
	switch {
	case extendsPrevious && extendsNext:
		d.acked[idx-1].Largest = d.acked[idx].Largest
		d.acked = slices.Delete(d.acked, idx, idx+1)
	case extendsPrevious:
		d.acked[idx-1].Largest = max(d.acked[idx-1].Largest, pn)
	case extendsNext:
		d.acked[idx].Smallest = pn
	default:
		d.acked = slices.Insert(d.acked, idx, wire.AckRange{Smallest: pn, Largest: pn})
	}
}

// packetProbed is called when the frames of a packet are retransmitted in a PTO probe packet.
func (d *persistentCongestionDetector) packetProbed(p sentPacketTime) {
	idx, _ := slices.BinarySearchFunc(d.probed, p.pn, func(p sentPacketTime, pn protocol.PacketNumber) int { return int(p.pn - pn) })
	d.probed = slices.Insert(d.probed, idx, p)
}

// receivedAck acknowledges the probed packets contained in an ACK frame.
func (d *persistentCongestionDetector) receivedAck(ack *wire.AckFrame, space protocol.PacketNumberSpace) {
	if len(d.probed) == 0 {
		return
	}
	d.probed = slices.DeleteFunc(d.probed, func(p sentPacketTime) bool {
		if p.encLevel.PacketNumberSpace() != space || !ack.AcksPacket(p.pn) {
			return false
		}
		d.packetAcked(p.pn)
		return true
	})
}

// packetLost is called for every ack-eliciting packet declared lost, in ascending order,
// except for path probe and Path MTU probe packets, whose loss is not a congestion signal.
func (d *persistentCongestionDetector) packetLost(p sentPacketTime) {
	d.lost = append(d.lost, p)
}

// probedPacketsLost declares the probed packets lost that isLost returns true for.
func (d *persistentCongestionDetector) probedPacketsLost(isLost func(sentPacketTime) bool) {
	numLost := len(d.lost)
	d.probed = slices.DeleteFunc(d.probed, func(p sentPacketTime) bool {
		if !isLost(p) {
			return false
		}
		d.lost = append(d.lost, p)
		return true
	})
	if len(d.lost) > numLost {
		slices.SortFunc(d.lost, func(a, b sentPacketTime) int { return int(a.pn - b.pn) })
	}
}

// detect ends the current round of loss detection. It says if the lost packets establish persistent congestion.
func (d *persistentCongestionDetector) detect(duration time.Duration) bool {
	lost := d.lost
	d.lost = d.lost[:0]
	// Persistent congestion can only be established after an RTT sample (section 7.6.2 of RFC 9002).
	if len(lost) < 2 || d.firstRTTSampleTime.IsZero() {
		return false
	}
	var start sentPacketTime // the first lost packet since the last acknowledged packet
	for _, p := range lost {
		if !p.time.After(d.firstRTTSampleTime) {
			continue
		}
		if start.time.IsZero() || d.ackedBetween(start.pn, p.pn) {
			start = p
			continue
		}
		if p.time.Sub(start.time) > duration {
			return true
		}
	}
	return false
}

// ackedBetween says if a packet sent between two lost packets was acknowledged.
func (d *persistentCongestionDetector) ackedBetween(a, b protocol.PacketNumber) bool {
	// the first range that contains a packet number larger than a
	idx, _ := slices.BinarySearchFunc(d.acked, a, func(r wire.AckRange, a protocol.PacketNumber) int {
		if r.Largest <= a {
			return -1
		}
		return 1
	})
	return idx < len(d.acked) && d.acked[idx].Smallest < b
}

// forgetAcked removes acknowledged packets that were sent before all packets that can still be declared lost.
// first is the first packet in the sent packet history, or InvalidPacketNumber if it is empty.
func (d *persistentCongestionDetector) forgetAcked(first protocol.PacketNumber) {
	if len(d.probed) > 0 && (first == protocol.InvalidPacketNumber || d.probed[0].pn < first) {
		first = d.probed[0].pn
	}
	if first == protocol.InvalidPacketNumber {
		d.acked = d.acked[:0]
		return
	}
	var n int
	for n < len(d.acked) && d.acked[n].Largest < first {
		n++
	}
	if n > 0 {
		d.acked = slices.Delete(d.acked, 0, n)
	}
}

// dropPackets forgets the probed packets of an encryption level.
func (d *persistentCongestionDetector) dropPackets(encLevel protocol.EncryptionLevel) {
	d.probed = slices.DeleteFunc(d.probed, func(p sentPacketTime) bool { return p.encLevel == encLevel })
}

// dropAppData forgets the probed application data packets.
// Path 0 can be abandoned before the handshake is confirmed: Initial and Handshake packets are kept.
func (d *persistentCongestionDetector) dropAppData() {
	d.probed = slices.DeleteFunc(d.probed, func(p sentPacketTime) bool {
		return p.encLevel.PacketNumberSpace() == protocol.PacketNumberSpaceAppData
	})
}

// resetForRetry forgets all packets.
func (d *persistentCongestionDetector) resetForRetry() {
	d.acked, d.lost, d.probed = d.acked[:0], d.lost[:0], d.probed[:0]
}

// migrated is called when the path migrated: the RTT estimate was reset.
func (d *persistentCongestionDetector) migrated() {
	d.dropAppData()
	d.firstRTTSampleTime = 0
}
