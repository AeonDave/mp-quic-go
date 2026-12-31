package ackhandler

import (
	"iter"
	"slices"

	"github.com/AeonDave/mp-quic-go/internal/monotime"
	"github.com/AeonDave/mp-quic-go/internal/protocol"
	"github.com/AeonDave/mp-quic-go/internal/wire"
)

// EnableMultipath enables IETF Multipath QUIC (draft-ietf-quic-multipath).
// Every path has its own packet number space, and 1-RTT packets are acknowledged using PATH_ACK frames.
// The tracker used so far becomes the tracker of path 0.
func (h *ReceivedPacketHandler) EnableMultipath() {
	h.multipath = true
}

// tracker returns the tracker of a path, or nil if there's no tracker for the path.
func (h *ReceivedPacketHandler) tracker(pathID protocol.PathID) *appDataReceivedPacketTracker {
	if h.closedPaths.Contains(pathID) {
		return nil
	}
	if pathID == 0 {
		return &h.appDataPackets
	}
	return h.paths[pathID]
}

// getOrCreateTracker returns the tracker of a path, and creates it if it doesn't exist yet.
// Trackers for paths other than path 0 are only created with IETF Multipath QUIC.
// It returns nil if the path was removed.
func (h *ReceivedPacketHandler) getOrCreateTracker(pathID protocol.PathID) *appDataReceivedPacketTracker {
	if tracker := h.tracker(pathID); tracker != nil {
		return tracker
	}
	if !h.multipath || h.closedPaths.Contains(pathID) {
		return nil
	}
	tracker := h.newTracker()
	if h.paths == nil {
		h.paths = make(map[protocol.PathID]*appDataReceivedPacketTracker)
	}
	h.paths[pathID] = tracker
	idx, _ := slices.BinarySearch(h.pathIDs, pathID)
	h.pathIDs = slices.Insert(h.pathIDs, idx, pathID)
	return tracker
}

// newTracker creates a tracker that uses the values of the last ACK_FREQUENCY frame (see HandleAckFrequencyFrame).
func (h *ReceivedPacketHandler) newTracker() *appDataReceivedPacketTracker {
	tracker := newAppDataReceivedPacketTracker(h.logger)
	tracker.copyAckFrequency(&h.appDataPackets)
	return tracker
}

func (h *ReceivedPacketHandler) deleteTracker(pathID protocol.PathID) {
	delete(h.paths, pathID)
	if idx, found := slices.BinarySearch(h.pathIDs, pathID); found {
		h.pathIDs = slices.Delete(h.pathIDs, idx, idx+1)
	}
}

// allTrackers iterates over the trackers of all paths, in ascending order of their path IDs.
func (h *ReceivedPacketHandler) allTrackers() iter.Seq2[protocol.PathID, *appDataReceivedPacketTracker] {
	return func(yield func(protocol.PathID, *appDataReceivedPacketTracker) bool) {
		if !h.closedPaths.Contains(0) && !yield(0, &h.appDataPackets) {
			return
		}
		for _, pathID := range h.pathIDs {
			if !yield(pathID, h.paths[pathID]) {
				return
			}
		}
	}
}

// IgnorePacketsBelowForPath is called when a PATH_ACK frame (or an ACK frame, for path 0)
// that acknowledged packets of a path up to pn-1 was acknowledged by the peer (IETF Multipath QUIC).
func (h *ReceivedPacketHandler) IgnorePacketsBelowForPath(pathID protocol.PathID, pn protocol.PacketNumber) {
	if tracker := h.tracker(pathID); tracker != nil {
		tracker.IgnoreBelow(pn)
	}
}

// AckDuePaths returns the paths for which an ACK frame should be sent now,
// in ascending order of their path IDs.
// The returned slice is only valid until the next call.
func (h *ReceivedPacketHandler) AckDuePaths(now monotime.Time) []protocol.PathID {
	h.ackDuePaths = h.ackDuePaths[:0]
	for pathID, tracker := range h.allTrackers() {
		if tracker.ackDue(now) {
			h.ackDuePaths = append(h.ackDuePaths, pathID)
		}
	}
	return h.ackDuePaths
}

// AbandonPath is called when a path is abandoned (IETF Multipath QUIC).
// The packets received on the path, and on the path until it is removed, are acknowledged immediately.
func (h *ReceivedPacketHandler) AbandonPath(pathID protocol.PathID) {
	if tracker := h.tracker(pathID); tracker != nil {
		tracker.Abandon()
	}
}

// RemovePath removes the tracker for a path (IETF Multipath QUIC).
// Packets received on the path afterwards are ignored, and no ACK is sent for the path.
func (h *ReceivedPacketHandler) RemovePath(pathID protocol.PathID) {
	if !h.multipath {
		return
	}
	h.closedPaths.Add(pathID)
	if pathID == 0 {
		h.appDataPackets = *h.newTracker()
		return
	}
	h.deleteTracker(pathID)
}

// ReceivedPacketForPath registers a 1-RTT packet received on a path.
func (h *ReceivedPacketHandler) ReceivedPacketForPath(pathID protocol.PathID, pn protocol.PacketNumber, ecn protocol.ECN, rcvTime monotime.Time, ackEliciting bool) error {
	tracker := h.getOrCreateTracker(pathID)
	if tracker == nil {
		return nil
	}
	// 0-RTT and 1-RTT packets share the packet number space of path 0.
	if pathID == 0 && (h.lowest1RTTPacket == protocol.InvalidPacketNumber || pn < h.lowest1RTTPacket) {
		h.lowest1RTTPacket = pn
	}
	return tracker.ReceivedPacket(pn, ecn, rcvTime, ackEliciting)
}

// HandleImmediateAckFrameForPath queues an ACK for the packets received on a path.
// pathID is the path that the IMMEDIATE_ACK frame was received on.
func (h *ReceivedPacketHandler) HandleImmediateAckFrameForPath(pathID protocol.PathID) {
	if tracker := h.getOrCreateTracker(pathID); tracker != nil {
		tracker.QueueACK()
	}
}

// GetAckFrameForPath returns the ACK frame for the 1-RTT packets received on a path.
// With IETF Multipath QUIC, 1-RTT packets are acknowledged using PATH_ACK frames.
func (h *ReceivedPacketHandler) GetAckFrameForPath(pathID protocol.PathID, now monotime.Time, onlyIfQueued bool) *wire.AckFrame {
	tracker := h.tracker(pathID)
	if tracker == nil {
		return nil
	}
	ack := tracker.GetAckFrame(now, onlyIfQueued)
	if ack != nil && h.multipath {
		ack.PathID = pathID
		ack.HasPathID = true
	}
	return ack
}

// IsPotentiallyDuplicateForPath is IsPotentiallyDuplicate for 1-RTT packets received on a path.
// With IETF Multipath QUIC, packets received on a removed path are reported as duplicates.
func (h *ReceivedPacketHandler) IsPotentiallyDuplicateForPath(pathID protocol.PathID, pn protocol.PacketNumber) bool {
	if h.closedPaths.Contains(pathID) {
		return true
	}
	if tracker := h.tracker(pathID); tracker != nil {
		return tracker.IsPotentiallyDuplicate(pn)
	}
	return false
}
