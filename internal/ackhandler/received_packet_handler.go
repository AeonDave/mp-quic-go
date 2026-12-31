package ackhandler

import (
	"fmt"

	"github.com/AeonDave/mp-quic-go/internal/monotime"
	"github.com/AeonDave/mp-quic-go/internal/protocol"
	"github.com/AeonDave/mp-quic-go/internal/utils"
	"github.com/AeonDave/mp-quic-go/internal/wire"
)

type ReceivedPacketHandler struct {
	initialPackets   *receivedPacketTracker
	handshakePackets *receivedPacketTracker
	// The application data packets received on path 0.
	appDataPackets appDataReceivedPacketTracker
	// IETF Multipath QUIC: the trackers of all other paths, and their path IDs in ascending order.
	// Every path has its own packet number space.
	paths   map[protocol.PathID]*appDataReceivedPacketTracker
	pathIDs []protocol.PathID
	// IETF Multipath QUIC: paths that were removed
	closedPaths utils.PathIDSet
	// Is IETF Multipath QUIC used?
	multipath bool

	ackDuePaths []protocol.PathID // returned by AckDuePaths

	lowest1RTTPacket protocol.PacketNumber
	logger           utils.Logger
}

func NewReceivedPacketHandler(logger utils.Logger) *ReceivedPacketHandler {
	return &ReceivedPacketHandler{
		initialPackets:   newReceivedPacketTracker(),
		handshakePackets: newReceivedPacketTracker(),
		appDataPackets:   *newAppDataReceivedPacketTracker(logger),
		lowest1RTTPacket: protocol.InvalidPacketNumber,
		logger:           logger,
	}
}

func (h *ReceivedPacketHandler) ReceivedPacket(
	pn protocol.PacketNumber,
	ecn protocol.ECN,
	encLevel protocol.EncryptionLevel,
	rcvTime monotime.Time,
	ackEliciting bool,
) error {
	switch encLevel {
	case protocol.EncryptionInitial:
		return h.initialPackets.ReceivedPacket(pn, ecn, ackEliciting)
	case protocol.EncryptionHandshake:
		// The Handshake packet number space might already have been dropped as a result
		// of processing the CRYPTO frame that was contained in this packet.
		if h.handshakePackets == nil {
			return nil
		}
		return h.handshakePackets.ReceivedPacket(pn, ecn, ackEliciting)
	case protocol.Encryption0RTT:
		if h.lowest1RTTPacket != protocol.InvalidPacketNumber && pn > h.lowest1RTTPacket {
			return fmt.Errorf("received packet number %d on a 0-RTT packet after receiving %d on a 1-RTT packet", pn, h.lowest1RTTPacket)
		}
		// 0-RTT packets are sent on path 0.
		tracker := h.tracker(0)
		if tracker == nil {
			return nil
		}
		return tracker.ReceivedPacket(pn, ecn, rcvTime, ackEliciting)
	case protocol.Encryption1RTT:
		return h.ReceivedPacketForPath(0, pn, ecn, rcvTime, ackEliciting)
	default:
		panic(fmt.Sprintf("received packet with unknown encryption level: %s", encLevel))
	}
}

// IgnorePacketsBelow is called when an ACK frame that acknowledged packets up to pn-1 was acknowledged by the peer.
// ACK frames acknowledge packets received on path 0.
func (h *ReceivedPacketHandler) IgnorePacketsBelow(pn protocol.PacketNumber) {
	h.appDataPackets.IgnoreBelow(pn)
}

// HandleAckFrequencyFrame applies the values requested by the peer.
// ACK_FREQUENCY frames don't name a path. The values apply to all paths, including paths that are used later:
// the tracker of path 0 always processes the frame, and new trackers start with its values.
func (h *ReceivedPacketHandler) HandleAckFrequencyFrame(f *wire.AckFrequencyFrame) error {
	if err := h.appDataPackets.HandleAckFrequencyFrame(f); err != nil {
		return err
	}
	for _, pathID := range h.pathIDs {
		if err := h.paths[pathID].HandleAckFrequencyFrame(f); err != nil {
			return err
		}
	}
	return nil
}

func (h *ReceivedPacketHandler) HandleImmediateAckFrame() {
	h.HandleImmediateAckFrameForPath(0)
}

func (h *ReceivedPacketHandler) DropPackets(encLevel protocol.EncryptionLevel) {
	//nolint:exhaustive // 1-RTT packet number space is never dropped.
	switch encLevel {
	case protocol.EncryptionInitial:
		h.initialPackets = nil
	case protocol.EncryptionHandshake:
		h.handshakePackets = nil
	case protocol.Encryption0RTT:
		// Nothing to do here.
		// If we are rejecting 0-RTT, no 0-RTT packets will have been decrypted.
	default:
		panic(fmt.Sprintf("Cannot drop keys for encryption level %s", encLevel))
	}
}

func (h *ReceivedPacketHandler) GetAlarmTimeout() monotime.Time {
	var alarm monotime.Time
	for _, tracker := range h.allTrackers() {
		t := tracker.GetAlarmTimeout()
		if alarm.IsZero() || (!t.IsZero() && t.Before(alarm)) {
			alarm = t
		}
	}
	return alarm
}

func (h *ReceivedPacketHandler) GetAckFrame(encLevel protocol.EncryptionLevel, now monotime.Time, onlyIfQueued bool) *wire.AckFrame {
	//nolint:exhaustive // 0-RTT packets can't contain ACK frames.
	switch encLevel {
	case protocol.EncryptionInitial:
		if h.initialPackets != nil {
			return h.initialPackets.GetAckFrame()
		}
		return nil
	case protocol.EncryptionHandshake:
		if h.handshakePackets != nil {
			return h.handshakePackets.GetAckFrame()
		}
		return nil
	case protocol.Encryption1RTT:
		return h.GetAckFrameForPath(0, now, onlyIfQueued)
	default:
		// 0-RTT packets can't contain ACK frames
		return nil
	}
}

func (h *ReceivedPacketHandler) IsPotentiallyDuplicate(pn protocol.PacketNumber, space protocol.PacketNumberSpace) bool {
	switch space {
	case protocol.PacketNumberSpaceInitial:
		if h.initialPackets != nil {
			return h.initialPackets.IsPotentiallyDuplicate(pn)
		}
	case protocol.PacketNumberSpaceHandshake:
		if h.handshakePackets != nil {
			return h.handshakePackets.IsPotentiallyDuplicate(pn)
		}
	case protocol.PacketNumberSpaceAppData:
		return h.IsPotentiallyDuplicateForPath(0, pn)
	}
	panic("unexpected packet number space")
}
