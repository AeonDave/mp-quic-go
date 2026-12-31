package ackhandler

import (
	"iter"
	"slices"

	"github.com/AeonDave/mp-quic-go/internal/monotime"
	"github.com/AeonDave/mp-quic-go/internal/protocol"
	"github.com/AeonDave/mp-quic-go/internal/utils"
	"github.com/AeonDave/mp-quic-go/internal/wire"
)

// MultipathReceivedPacketHandler is the ReceivedPacketHandler of a connection that might use IETF Multipath QUIC.
// Every path has its own packet number space. The embedded ReceivedPacketHandler is quic-go's, and tracks the packets
// of path 0. Its methods refer to path 0, and they are only redefined here if other paths, or the abandonment of
// path 0, make a difference.
type MultipathReceivedPacketHandler struct {
	*ReceivedPacketHandler

	// Path 0, using the tracker of the ReceivedPacketHandler.
	path0 receivedPath
	// All other paths, and their path IDs in ascending order.
	paths   map[protocol.PathID]*receivedPath
	pathIDs []protocol.PathID
	// paths that were removed
	closedPaths utils.PathIDSet
	// Is IETF Multipath QUIC used?
	multipath bool

	ackDuePaths []protocol.PathID // returned by AckDuePaths

	logger utils.Logger
}

// NewMultipathReceivedPacketHandler creates a handler that only uses path 0 until EnableMultipath is called.
func NewMultipathReceivedPacketHandler(logger utils.Logger) *MultipathReceivedPacketHandler {
	h := NewReceivedPacketHandler(logger)
	return &MultipathReceivedPacketHandler{
		ReceivedPacketHandler: h,
		path0:                 receivedPath{appDataReceivedPacketTracker: &h.appDataPackets},
		logger:                logger,
	}
}

// A receivedPath tracks the 1-RTT packets received on a path.
type receivedPath struct {
	*appDataReceivedPacketTracker

	// The path was abandoned: every ack-eliciting packet is acknowledged immediately.
	abandoned bool
}

// abandon is called when the path is abandoned.
// All packets received on the path are acknowledged promptly (draft-ietf-quic-multipath, section 3.4.3):
// an ACK is queued for the packets received so far, and for every ack-eliciting packet received afterwards.
func (p *receivedPath) abandon() {
	p.abandoned = true
	if p.hasNewAck {
		p.QueueACK()
	}
}

// receivedPacket is called after the tracker registered a packet.
func (p *receivedPath) receivedPacket(pn protocol.PacketNumber, ackEliciting bool) {
	if !p.abandoned || !ackEliciting || p.ackQueued {
		return
	}
	if p.logger.Debug() {
		p.logger.Debugf("\tQueueing ACK because packet %d was received on an abandoned path.", pn)
	}
	p.QueueACK()
}

// ackDue says if an ACK frame should be sent now.
func (p *receivedPath) ackDue(now monotime.Time) bool {
	return p.ackQueued || (!p.ackAlarm.IsZero() && !p.ackAlarm.After(now))
}

// EnableMultipath enables IETF Multipath QUIC (draft-ietf-quic-multipath).
// From now on, 1-RTT packets are acknowledged using PATH_ACK frames, and packets can be received on all paths.
func (h *MultipathReceivedPacketHandler) EnableMultipath() {
	h.multipath = true
}

// tracker returns the tracker of a path, or nil if there's no tracker for the path.
func (h *MultipathReceivedPacketHandler) tracker(pathID protocol.PathID) *receivedPath {
	if h.closedPaths.Contains(pathID) {
		return nil
	}
	if pathID == 0 {
		return &h.path0
	}
	return h.paths[pathID]
}

// getOrCreateTracker returns the tracker of a path, and creates it if it doesn't exist yet.
// Trackers for paths other than path 0 are only created with IETF Multipath QUIC.
// It returns nil if the path was removed.
func (h *MultipathReceivedPacketHandler) getOrCreateTracker(pathID protocol.PathID) *receivedPath {
	if path := h.tracker(pathID); path != nil {
		return path
	}
	if !h.multipath || h.closedPaths.Contains(pathID) {
		return nil
	}
	path := &receivedPath{appDataReceivedPacketTracker: h.newTracker()}
	if h.paths == nil {
		h.paths = make(map[protocol.PathID]*receivedPath)
	}
	h.paths[pathID] = path
	idx, _ := slices.BinarySearch(h.pathIDs, pathID)
	h.pathIDs = slices.Insert(h.pathIDs, idx, pathID)
	return path
}

// newTracker creates a tracker that uses the values of the last ACK_FREQUENCY frame (see HandleAckFrequencyFrame).
func (h *MultipathReceivedPacketHandler) newTracker() *appDataReceivedPacketTracker {
	tracker := newAppDataReceivedPacketTracker(h.logger)
	tracker.nextAckFrequencySeq = h.appDataPackets.nextAckFrequencySeq
	tracker.ackElicitingThreshold = h.appDataPackets.ackElicitingThreshold
	tracker.maxAckDelay = h.appDataPackets.maxAckDelay
	tracker.reorderingThreshold = h.appDataPackets.reorderingThreshold
	return tracker
}

// allTrackers iterates over the trackers of all paths, in ascending order of their path IDs.
func (h *MultipathReceivedPacketHandler) allTrackers() iter.Seq2[protocol.PathID, *receivedPath] {
	return func(yield func(protocol.PathID, *receivedPath) bool) {
		if !h.closedPaths.Contains(0) && !yield(0, &h.path0) {
			return
		}
		for _, pathID := range h.pathIDs {
			if !yield(pathID, h.paths[pathID]) {
				return
			}
		}
	}
}

// AbandonPath is called when a path is abandoned.
// The packets received on the path, and on the path until it is removed, are acknowledged immediately.
func (h *MultipathReceivedPacketHandler) AbandonPath(pathID protocol.PathID) {
	if path := h.tracker(pathID); path != nil {
		path.abandon()
	}
}

// RemovePath removes the tracker for a path.
// Packets received on the path afterwards are ignored, and no ACK is sent for the path.
func (h *MultipathReceivedPacketHandler) RemovePath(pathID protocol.PathID) {
	if !h.multipath {
		return
	}
	h.closedPaths.Add(pathID)
	if pathID == 0 {
		// The tracker is still needed for the values of the ACK_FREQUENCY frames.
		h.appDataPackets = *h.newTracker()
		return
	}
	delete(h.paths, pathID)
	if idx, found := slices.BinarySearch(h.pathIDs, pathID); found {
		h.pathIDs = slices.Delete(h.pathIDs, idx, idx+1)
	}
}

// ReceivedPacket registers a packet. 0-RTT and 1-RTT packets are packets received on path 0.
func (h *MultipathReceivedPacketHandler) ReceivedPacket(
	pn protocol.PacketNumber,
	ecn protocol.ECN,
	encLevel protocol.EncryptionLevel,
	rcvTime monotime.Time,
	ackEliciting bool,
) error {
	isAppData := encLevel == protocol.Encryption0RTT || encLevel == protocol.Encryption1RTT
	if isAppData && h.closedPaths.Contains(0) {
		return nil
	}
	if err := h.ReceivedPacketHandler.ReceivedPacket(pn, ecn, encLevel, rcvTime, ackEliciting); err != nil {
		return err
	}
	if isAppData {
		h.path0.receivedPacket(pn, ackEliciting)
	}
	return nil
}

// ReceivedPacketForPath registers a 1-RTT packet received on a path.
func (h *MultipathReceivedPacketHandler) ReceivedPacketForPath(pathID protocol.PathID, pn protocol.PacketNumber, ecn protocol.ECN, rcvTime monotime.Time, ackEliciting bool) error {
	if pathID == 0 {
		return h.ReceivedPacket(pn, ecn, protocol.Encryption1RTT, rcvTime, ackEliciting)
	}
	path := h.getOrCreateTracker(pathID)
	if path == nil {
		return nil
	}
	if err := path.ReceivedPacket(pn, ecn, rcvTime, ackEliciting); err != nil {
		return err
	}
	path.receivedPacket(pn, ackEliciting)
	return nil
}

// IgnorePacketsBelowForPath is called when a PATH_ACK frame (or an ACK frame, for path 0)
// that acknowledged packets of a path up to pn-1 was acknowledged by the peer.
func (h *MultipathReceivedPacketHandler) IgnorePacketsBelowForPath(pathID protocol.PathID, pn protocol.PacketNumber) {
	if path := h.tracker(pathID); path != nil {
		path.IgnoreBelow(pn)
	}
}

// HandleAckFrequencyFrame applies the values requested by the peer.
// ACK_FREQUENCY frames don't name a path. The values apply to all paths, including paths that are used later:
// the tracker of path 0 always processes the frame, and new trackers start with its values.
func (h *MultipathReceivedPacketHandler) HandleAckFrequencyFrame(f *wire.AckFrequencyFrame) error {
	if err := h.ReceivedPacketHandler.HandleAckFrequencyFrame(f); err != nil {
		return err
	}
	for _, pathID := range h.pathIDs {
		if err := h.paths[pathID].HandleAckFrequencyFrame(f); err != nil {
			return err
		}
	}
	return nil
}

// HandleImmediateAckFrameForPath queues an ACK for the packets received on a path.
// pathID is the path that the IMMEDIATE_ACK frame was received on.
func (h *MultipathReceivedPacketHandler) HandleImmediateAckFrameForPath(pathID protocol.PathID) {
	if path := h.getOrCreateTracker(pathID); path != nil {
		path.QueueACK()
	}
}

// GetAlarmTimeout returns the time when the first ACK of all paths is due.
func (h *MultipathReceivedPacketHandler) GetAlarmTimeout() monotime.Time {
	var alarm monotime.Time
	for _, path := range h.allTrackers() {
		t := path.GetAlarmTimeout()
		if alarm.IsZero() || (!t.IsZero() && t.Before(alarm)) {
			alarm = t
		}
	}
	return alarm
}

// AckDuePaths returns the paths for which an ACK frame should be sent now,
// in ascending order of their path IDs.
// The returned slice is only valid until the next call.
func (h *MultipathReceivedPacketHandler) AckDuePaths(now monotime.Time) []protocol.PathID {
	h.ackDuePaths = h.ackDuePaths[:0]
	for pathID, path := range h.allTrackers() {
		if path.ackDue(now) {
			h.ackDuePaths = append(h.ackDuePaths, pathID)
		}
	}
	return h.ackDuePaths
}

// GetAckFrame returns the ACK frame for an encryption level. 1-RTT packets are the packets received on path 0.
func (h *MultipathReceivedPacketHandler) GetAckFrame(encLevel protocol.EncryptionLevel, now monotime.Time, onlyIfQueued bool) *wire.AckFrame {
	if encLevel == protocol.Encryption1RTT {
		return h.GetAckFrameForPath(0, now, onlyIfQueued)
	}
	return h.ReceivedPacketHandler.GetAckFrame(encLevel, now, onlyIfQueued)
}

// GetAckFrameForPath returns the ACK frame for the 1-RTT packets received on a path.
// With IETF Multipath QUIC, 1-RTT packets are acknowledged using PATH_ACK frames.
func (h *MultipathReceivedPacketHandler) GetAckFrameForPath(pathID protocol.PathID, now monotime.Time, onlyIfQueued bool) *wire.AckFrame {
	path := h.tracker(pathID)
	if path == nil {
		return nil
	}
	var ack *wire.AckFrame
	if pathID == 0 {
		ack = h.ReceivedPacketHandler.GetAckFrame(protocol.Encryption1RTT, now, onlyIfQueued)
	} else {
		ack = path.GetAckFrame(now, onlyIfQueued)
	}
	if ack != nil && h.multipath {
		ack.PathID = pathID
		ack.HasPathID = true
	}
	return ack
}

// IsPotentiallyDuplicate says if a packet might have been received before.
// 0-RTT and 1-RTT packets are packets received on path 0.
func (h *MultipathReceivedPacketHandler) IsPotentiallyDuplicate(pn protocol.PacketNumber, space protocol.PacketNumberSpace) bool {
	// With IETF Multipath QUIC, packets received on a removed path are reported as duplicates.
	if space == protocol.PacketNumberSpaceAppData && h.closedPaths.Contains(0) {
		return true
	}
	return h.ReceivedPacketHandler.IsPotentiallyDuplicate(pn, space)
}

// IsPotentiallyDuplicateForPath is IsPotentiallyDuplicate for 1-RTT packets received on a path.
func (h *MultipathReceivedPacketHandler) IsPotentiallyDuplicateForPath(pathID protocol.PathID, pn protocol.PacketNumber) bool {
	if pathID == 0 {
		return h.IsPotentiallyDuplicate(pn, protocol.PacketNumberSpaceAppData)
	}
	if h.closedPaths.Contains(pathID) {
		return true
	}
	if path := h.tracker(pathID); path != nil {
		return path.IsPotentiallyDuplicate(pn)
	}
	return false
}
