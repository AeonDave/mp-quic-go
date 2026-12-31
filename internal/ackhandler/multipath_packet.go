package ackhandler

import (
	"github.com/AeonDave/mp-quic-go/internal/monotime"
	"github.com/AeonDave/mp-quic-go/internal/protocol"
)

// PacketEvent describes a sent packet with its path association.
type PacketEvent struct {
	PacketNumber         protocol.PacketNumber
	Length               protocol.ByteCount
	EncryptionLevel      protocol.EncryptionLevel
	PathID               protocol.PathID
	IsAckEliciting       bool
	IsPathProbePacket    bool
	IsPathMTUProbePacket bool
	SendTime             monotime.Time
	EventTime            monotime.Time
	Frames               []Frame
	StreamFrames         []StreamFrame
}

// PacketObserver receives packet lifecycle events.
type PacketObserver interface {
	OnPacketSent(PacketEvent)
	OnPacketAcked(PacketEvent)
	OnPacketLost(PacketEvent)
}

func newPacketEvent(pathID protocol.PathID, pn protocol.PacketNumber, p *packet, eventTime monotime.Time) PacketEvent {
	return PacketEvent{
		PacketNumber:         pn,
		Length:               p.Length,
		EncryptionLevel:      p.EncryptionLevel,
		PathID:               pathID,
		IsAckEliciting:       p.IsAckEliciting(),
		IsPathProbePacket:    p.IsPathProbePacket,
		IsPathMTUProbePacket: p.IsPathMTUProbePacket,
		SendTime:             p.SendTime,
		EventTime:            eventTime,
		Frames:               p.Frames,
		StreamFrames:         p.StreamFrames,
	}
}

// A PathAck describes a PATH_ACK frame (IETF Multipath QUIC) contained in a sent packet.
type PathAck struct {
	PathID       protocol.PathID
	LargestAcked protocol.PacketNumber
}
