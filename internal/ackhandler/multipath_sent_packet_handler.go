package ackhandler

import (
	"cmp"
	"fmt"
	"iter"
	"slices"
	"sync/atomic"
	"time"

	"github.com/AeonDave/mp-quic-go/internal/congestion"
	"github.com/AeonDave/mp-quic-go/internal/monotime"
	"github.com/AeonDave/mp-quic-go/internal/protocol"
	"github.com/AeonDave/mp-quic-go/internal/qerr"
	"github.com/AeonDave/mp-quic-go/internal/utils"
	"github.com/AeonDave/mp-quic-go/internal/wire"
	"github.com/AeonDave/mp-quic-go/qlog"
	"github.com/AeonDave/mp-quic-go/qlogwriter"
)

type congestionControlFactory = func(pathID protocol.PathID, rttStats *utils.RTTStats, initialMaxDatagramSize protocol.ByteCount) congestion.SendAlgorithm

// The multipathSentPacketHandler runs one of quic-go's sentPacketHandlers per path (RFC 9002 applied per path).
// Without IETF Multipath QUIC, path 0 is the only path, and all calls are passed on to its handler.
//
// These rules apply to state that isn't specific to a path:
//   - Initial, Handshake and 0-RTT packets are only sent on path 0, and only path 0 handles a Retry.
//   - Handshake confirmation is copied from path 0 to all other paths, when it happens and when a path is created.
//   - On a client, an ACK for a path other than path 0 means that the server completed the address validation,
//     like an ACK for a Handshake packet.
//   - The peer's max_ack_delay is copied when a path is created.
//   - The bytes in flight of the connection are the sum over all paths.
//   - The connection has a single alarm: the earliest of the alarms of all paths.
//   - The connection statistics report the congestion window of the primary path.
//
// The recoveryHooks are how a sentPacketHandler reports to this type while it processes an ACK or a timeout.
type multipathSentPacketHandler struct {
	path0 *sentPath
	// All other paths (IETF Multipath QUIC), and the same paths in ascending order of their path IDs.
	paths       map[protocol.PathID]*sentPath
	sortedPaths []*sentPath
	// Paths that were removed. Path IDs are never reused.
	removedPaths utils.PathIDSet
	// Is IETF Multipath QUIC used?
	multipath bool

	// The alarm of an IETF Multipath QUIC connection, and the path that it is set for.
	alarm       alarmTimer
	alarmPathID protocol.PathID
	// Set by the recoveryHooks if losses were detected while processing an ACK: the alarm needs to be updated.
	detectedLosses bool

	// The buffer for the packets acknowledged by an ACK, see sentPath.receivedAckWithBuffer.
	ackedPackets []packetWithPacketNumber

	ignorePacketsBelow        func(protocol.PacketNumber)
	ignorePacketsBelowForPath func(protocol.PathID, protocol.PacketNumber)
	packetObserver            PacketObserver

	// The primary path (IETF Multipath QUIC), see SetPrimaryPath, and the congestion window reported last.
	primaryPathID  protocol.PathID
	reportedWindow uint64

	maxDatagramSize        protocol.ByteCount // of path 0
	initialMaxDatagramSize protocol.ByteCount
	// Creates the congestion controllers. If nil, Reno or Prague is used.
	ccFactory congestionControlFactory
	prague    bool // was Prague congestion control requested?

	connStats *utils.ConnectionStats
	qlogger   qlogwriter.Recorder
	logger    utils.Logger
}

var _ MultipathSentPacketHandler = &multipathSentPacketHandler{}

// NewMultipathSentPacketHandler creates a handler for a connection that might use IETF Multipath QUIC.
// The parameters are those of NewSentPacketHandler.
func NewMultipathSentPacketHandler(
	initialPN protocol.PacketNumber,
	initialMaxDatagramSize protocol.ByteCount,
	rttStats *utils.RTTStats,
	connStats *utils.ConnectionStats,
	clientAddressValidated bool,
	enableECN bool,
	cc congestion.Algorithm,
	ignorePacketsBelow func(protocol.PacketNumber),
	pers protocol.Perspective,
	qlogger qlogwriter.Recorder,
	logger utils.Logger,
) MultipathSentPacketHandler {
	m := &multipathSentPacketHandler{
		ignorePacketsBelow:     ignorePacketsBelow,
		maxDatagramSize:        initialMaxDatagramSize,
		initialMaxDatagramSize: initialMaxDatagramSize,
		prague:                 cc == congestion.AlgorithmPrague,
		connStats:              connStats,
		qlogger:                qlogger,
		logger:                 logger,
	}
	h := NewSentPacketHandler(
		initialPN, initialMaxDatagramSize, rttStats, connStats, clientAddressValidated, enableECN, cc,
		func(pn protocol.PacketNumber) { m.ackOfAckReceived(0, pn) },
		pers, qlogger, logger,
	).(*sentPacketHandler)
	m.path0 = m.newSentPath(0, h)
	return m
}

// EnableMultipath enables IETF Multipath QUIC (draft-ietf-quic-multipath).
// Every path gets its own packet number space, RTT estimate, congestion controller, ECN validation and PTO state.
// When a packet containing a PATH_ACK frame for a path (or an ACK frame, for path 0) is acknowledged,
// ignorePacketsBelow is called for that path.
// If it is nil, the callback passed to NewMultipathSentPacketHandler is used for path 0.
// It must be called before any path other than path 0 is used.
// If a congestion control factory is set, path 0 gets a controller created by the factory,
// which continues with the state of the controller used so far: path 0 was used before,
// and the response to losses must not be undone (section 7.3.2 of RFC 9002).
func (m *multipathSentPacketHandler) EnableMultipath(ignorePacketsBelow func(protocol.PathID, protocol.PacketNumber)) {
	if m.multipath {
		return
	}
	m.multipath = true
	m.ignorePacketsBelowForPath = ignorePacketsBelow
	m.alarm = m.path0.alarm
	m.reportedWindow = m.connStats.CongestionWindow.Load()
	if m.qlogger != nil {
		m.path0.logTo(&pathRecorder{Recorder: m.qlogger, mux: m})
	}
	if m.ccFactory != nil {
		m.path0.replaceController(m.ccFactory, m.maxDatagramSize, m.qlogger)
	}
	m.reportCongestionWindow()
}

func (m *multipathSentPacketHandler) SetPacketObserver(o PacketObserver) { m.packetObserver = o }

// SetCongestionControlFactory sets a custom factory for creating per-path congestion controllers.
// This allows using OLIA or other multipath-aware congestion control algorithms.
// It is used for congestion controllers created after this call.
func (m *multipathSentPacketHandler) SetCongestionControlFactory(factory congestionControlFactory) {
	m.ccFactory = factory
}

// path returns the state of a path, or nil if the path doesn't exist.
func (m *multipathSentPacketHandler) path(pathID protocol.PathID) *sentPath {
	if pathID == 0 {
		return m.path0
	}
	return m.paths[pathID]
}

// getOrCreatePath returns the state of a path, creating it if it doesn't exist yet.
// Paths other than path 0 can only be created with IETF Multipath QUIC.
func (m *multipathSentPacketHandler) getOrCreatePath(pathID protocol.PathID) *sentPath {
	if r := m.path(pathID); r != nil {
		return r
	}
	if !m.multipath {
		panic(fmt.Sprintf("ackhandler BUG: path %d used without multipath", pathID))
	}
	if m.removedPaths.Contains(pathID) {
		// Recreating the path would reuse its packet numbers.
		panic(fmt.Sprintf("ackhandler BUG: path %d was removed", pathID))
	}
	r := m.newAdditionalSentPath(pathID)
	if m.paths == nil {
		m.paths = make(map[protocol.PathID]*sentPath)
	}
	m.paths[pathID] = r
	idx, _ := slices.BinarySearchFunc(m.sortedPaths, pathID, func(r *sentPath, id protocol.PathID) int { return cmp.Compare(r.id, id) })
	m.sortedPaths = slices.Insert(m.sortedPaths, idx, r)
	m.reportCongestionWindow()
	return r
}

// pathForPacketNumberSpace returns the path that packets of a packet number space are sent on.
// Initial and Handshake packets are always sent on path 0.
func (m *multipathSentPacketHandler) pathForPacketNumberSpace(pathID protocol.PathID, space protocol.PacketNumberSpace) *sentPath {
	if space != protocol.PacketNumberSpaceAppData || pathID == 0 {
		return m.path0
	}
	return m.getOrCreatePath(pathID)
}

// allPaths iterates over all paths, in ascending order of their path IDs.
func (m *multipathSentPacketHandler) allPaths() iter.Seq[*sentPath] {
	return func(yield func(*sentPath) bool) {
		if !yield(m.path0) {
			return
		}
		for _, r := range m.sortedPaths {
			if !yield(r) {
				return
			}
		}
	}
}

// AddPath creates the state of a path (IETF Multipath QUIC).
// addressValidated says if the peer's address on this path was validated.
// Until it is, the server doesn't send more than 3 times the bytes received on the path.
func (m *multipathSentPacketHandler) AddPath(pathID protocol.PathID, addressValidated bool) {
	if !m.multipath || m.removedPaths.Contains(pathID) {
		return
	}
	if r := m.getOrCreatePath(pathID); addressValidated && r != m.path0 {
		r.validateAddress()
	}
}

// SetPathAddressValidated is called when the peer's address on a path was validated (IETF Multipath QUIC).
func (m *multipathSentPacketHandler) SetPathAddressValidated(pathID protocol.PathID, now monotime.Time) {
	r := m.path(pathID)
	if !m.multipath || r == nil || r == m.path0 {
		return
	}
	if r.validateAddress() {
		m.updateAlarm(now)
	}
}

// AbandonPath declares all packets sent on a path lost, and queues their frames for retransmission
// (IETF Multipath QUIC). This is not a congestion event.
// No packets must be sent on the path afterwards, and acknowledgments for the path are ignored.
func (m *multipathSentPacketHandler) AbandonPath(pathID protocol.PathID, now monotime.Time) {
	r := m.path(pathID)
	if !m.multipath || r == nil {
		return
	}
	r.abandon()
	m.updateAlarm(now)
}

// RemovePath removes all state kept for a path (IETF Multipath QUIC).
// Outstanding packets sent on the path are declared lost, and their frames are queued for retransmission.
// Path 0 can't be removed, it is abandoned instead.
// The path ID of a removed path must not be used again.
func (m *multipathSentPacketHandler) RemovePath(pathID protocol.PathID, now monotime.Time) {
	if !m.multipath {
		return
	}
	if pathID == 0 {
		m.AbandonPath(pathID, now)
		m.path0.removed = true
		return
	}
	if r, ok := m.paths[pathID]; ok {
		r.abandon()
		delete(m.paths, pathID)
		m.sortedPaths = slices.DeleteFunc(m.sortedPaths, func(other *sentPath) bool { return other == r })
	}
	m.removedPaths.Add(pathID)
	m.updateAlarm(now)
}

// SetPrimaryPath sets the path whose congestion window is reported in the connection statistics.
func (m *multipathSentPacketHandler) SetPrimaryPath(pathID protocol.PathID) {
	m.primaryPathID = pathID
	m.reportCongestionWindow()
}

// reportCongestionWindow updates the congestion window in the connection statistics.
// Every sentPacketHandler stores the window of its own path there,
// so it must be called after every call that does so for a path other than the primary path.
func (m *multipathSentPacketHandler) reportCongestionWindow() {
	if !m.multipath {
		return
	}
	if r := m.path(m.primaryPathID); r != nil {
		m.reportedWindow = uint64(r.congestionWindow())
		storeIfChanged(&m.connStats.PrimaryPathCongestionWindow, m.reportedWindow)
	}
	storeIfChanged(&m.connStats.CongestionWindow, m.reportedWindow)
}

// storeIfChanged avoids atomic writes, which are a lot more expensive than reads.
// It must only be used for values that are not written concurrently.
func storeIfChanged(v *atomic.Uint64, n uint64) {
	if v.Load() != n {
		v.Store(n)
	}
}

// updateAlarm updates the alarms of all paths, and sets the alarm of the connection for the earliest of them.
// If alarms are equal, the path with the lowest path ID is selected.
// It is called whenever packets were sent, acknowledged or declared lost with IETF Multipath QUIC.
func (m *multipathSentPacketHandler) updateAlarm(now monotime.Time) { m.updateAlarmAfter(nil, now) }

// updateAlarmAfter is updateAlarm after a packet was sent or acknowledged on a path.
// The path's sentPacketHandler already updated the path's alarm, unless nothing changed that the alarm depends on.
func (m *multipathSentPacketHandler) updateAlarmAfter(updated *sentPath, now monotime.Time) {
	m.reportCongestionWindow()
	oldAlarm := m.alarm
	m.alarm, m.alarmPathID = alarmTimer{}, 0
	for r := range m.allPaths() {
		if r != updated {
			r.setLossDetectionTimer(now)
		}
		r.setPathProbeAlarm()
		if t := r.alarm.Time; !t.IsZero() && (m.alarm.Time.IsZero() || t.Before(m.alarm.Time)) {
			m.alarm, m.alarmPathID = r.alarm, r.id
		}
	}
	if m.qlogger == nil || m.alarm == oldAlarm {
		return
	}
	if m.alarm.Time.IsZero() {
		m.qlogger.RecordEvent(qlog.TimerUpdated{Type: qlog.TimerEventTypeCancelled})
		return
	}
	m.qlogger.RecordEvent(qlog.TimerUpdated{
		Type:      qlog.TimerEventTypeSet,
		TimerType: m.alarm.TimerType,
		EncLevel:  m.alarm.EncryptionLevel,
		Time:      m.alarm.Time.ToTime(),
	})
}

func (m *multipathSentPacketHandler) GetLossDetectionTimeout() monotime.Time {
	if !m.multipath {
		return m.path0.GetLossDetectionTimeout()
	}
	return m.alarm.Time
}

// OnLossDetectionTimeout handles the alarm of the path that the alarm of the connection was set for.
// If the alarms of other paths expired as well, the alarm is set for the next one, and it fires right away.
func (m *multipathSentPacketHandler) OnLossDetectionTimeout(now monotime.Time) error {
	if !m.multipath {
		return m.path0.OnLossDetectionTimeout(now)
	}
	defer m.updateAlarm(now)
	if m.path0.handshakeConfirmed {
		m.detectLostPathProbes(now)
	}
	r := m.path(m.alarmPathID)
	if m.alarm.TimerType == qlog.TimerTypePathProbe || r == nil {
		return nil
	}
	// The alarm isn't updated when a packet is sent that isn't ack-eliciting.
	// If that packet reached the anti-amplification limit of the path, no probe packets can be sent.
	if r != m.path0 && r.isAmplificationLimited() {
		return nil
	}
	m.detectedLosses = false
	err := r.OnLossDetectionTimeout(now)
	if m.detectedLosses && r != m.path0 {
		m.path0.logMetrics()
	}
	return err
}

// detectLostPathProbes declares the path probe packets of all paths lost whose timer expired.
func (m *multipathSentPacketHandler) detectLostPathProbes(now monotime.Time) {
	for r := range m.allPaths() {
		r.detectLostPathProbes(now)
	}
}

// lossDetectionDone is called by the recoveryHooks when losses were detected on a path,
// because of an ACK that acknowledged new packets, or because of a timeout.
func (m *multipathSentPacketHandler) lossDetectionDone(now monotime.Time, encLevel protocol.EncryptionLevel) {
	if !m.multipath {
		return
	}
	m.detectedLosses = true
	if encLevel == protocol.Encryption1RTT {
		m.detectLostPathProbes(now)
	}
}

// ackOfAckReceived is called when a packet containing an ACK or a PATH_ACK frame was acknowledged.
// pathID is the path acknowledged by the frame: an ACK frame acknowledges packets received on path 0.
func (m *multipathSentPacketHandler) ackOfAckReceived(pathID protocol.PathID, ignoreBelow protocol.PacketNumber) {
	if m.ignorePacketsBelowForPath != nil {
		m.ignorePacketsBelowForPath(pathID, ignoreBelow)
	} else if pathID == 0 && m.ignorePacketsBelow != nil {
		m.ignorePacketsBelow(ignoreBelow)
	}
}

func (m *multipathSentPacketHandler) SentPacket(
	t monotime.Time,
	pn, largestAcked protocol.PacketNumber,
	streamFrames []StreamFrame,
	frames []Frame,
	encLevel protocol.EncryptionLevel,
	ecn protocol.ECN,
	size protocol.ByteCount,
	isPathMTUProbePacket bool,
	isPathProbePacket bool,
) {
	m.SentPacketForPath(t, pn, largestAcked, streamFrames, frames, encLevel, ecn, size, isPathMTUProbePacket, isPathProbePacket, 0)
}

// SentPacketForPath is SentPacket for a packet sent on a path.
// pathAcks are the PATH_ACK frames contained in the packet (IETF Multipath QUIC),
// largestAcked refers to the ACK frame.
func (m *multipathSentPacketHandler) SentPacketForPath(
	t monotime.Time,
	pn, largestAcked protocol.PacketNumber,
	streamFrames []StreamFrame,
	frames []Frame,
	encLevel protocol.EncryptionLevel,
	ecn protocol.ECN,
	size protocol.ByteCount,
	isPathMTUProbePacket bool,
	isPathProbePacket bool,
	pathID protocol.PathID,
	pathAcks ...PathAck,
) {
	r := m.pathForPacketNumberSpace(pathID, encLevel.PacketNumberSpace())
	isAckEliciting := len(streamFrames) > 0 || len(frames) > 0
	if m.packetObserver != nil {
		m.packetObserver.OnPacketSent(PacketEvent{
			PacketNumber:         pn,
			Length:               size,
			EncryptionLevel:      encLevel,
			PathID:               r.id,
			IsAckEliciting:       isAckEliciting,
			IsPathProbePacket:    isPathProbePacket,
			IsPathMTUProbePacket: isPathMTUProbePacket,
			SendTime:             t,
			EventTime:            t,
			Frames:               frames,
			StreamFrames:         streamFrames,
		})
	}
	qlogger := r.qlogger
	if m.multipath {
		// The sentPacketHandler only logs the metrics and the alarm here. This is done below.
		r.qlogger = nil
	}
	r.SentPacket(t, pn, largestAcked, streamFrames, frames, encLevel, ecn, size, isPathMTUProbePacket, isPathProbePacket)
	r.qlogger = qlogger
	if len(pathAcks) > 0 {
		r.addPathAcks(pathAcks, isPathProbePacket)
	}
	if !m.multipath {
		return
	}
	if isAckEliciting && !isPathProbePacket {
		m.path0.logMetrics()
	}
	// like the sentPacketHandler, which doesn't update its alarm for other packets
	if isAckEliciting || isPathProbePacket || !m.path0.peerCompletedAddressValidation {
		m.updateAlarmAfter(r, t)
	}
}

// ReceivedAck processes an ACK frame.
// With IETF Multipath QUIC, a PATH_ACK frame acknowledges packets sent on the path it names,
// and an ACK frame acknowledges packets sent on path 0.
// The path the frame was received on doesn't matter.
func (m *multipathSentPacketHandler) ReceivedAck(ack *wire.AckFrame, encLevel protocol.EncryptionLevel, rcvTime monotime.Time) (bool /* contained 1-RTT packet */, error) {
	r := m.path0
	if m.multipath && encLevel.PacketNumberSpace() == protocol.PacketNumberSpaceAppData {
		r = m.path(ack.PathID)
		if r == nil {
			// PATH_ACK frames for removed paths are ignored (draft-ietf-quic-multipath, section 3.4.3).
			if m.removedPaths.Contains(ack.PathID) {
				return false, nil
			}
			return false, &qerr.TransportError{
				ErrorCode:    qerr.ProtocolViolation,
				ErrorMessage: fmt.Sprintf("received ACK for path %d, which didn't send any packets", ack.PathID),
			}
		}
		// So are PATH_ACK frames for abandoned paths.
		// Packets sent on these paths were already declared lost.
		if r.abandoned {
			return false, nil
		}
	}
	r.persistentCongestion.receivedAck(ack, encLevel.PacketNumberSpace())
	if !m.multipath {
		return r.ReceivedAck(ack, encLevel, rcvTime)
	}

	addressValidationCompleted := m.path0.peerCompletedAddressValidation
	packetsLost := m.connStats.PacketsLost.Load()
	m.detectedLosses = false
	acked1RTTPacket, err := r.receivedAckWithBuffer(ack, encLevel, rcvTime, &m.ackedPackets)
	if err != nil {
		m.reportCongestionWindow()
		return false, err
	}
	// The server completes the address validation when it receives a Handshake packet, and only processes 1-RTT packets
	// after that. An ACK for path 0 might only acknowledge 0-RTT packets, but these are never sent on another path.
	if r != m.path0 {
		m.path0.peerCompletedAddressValidation = true
	}
	// If the ACK only revealed spurious losses, the number of lost packets decreased.
	if r != m.path0 && (m.detectedLosses || m.connStats.PacketsLost.Load() != packetsLost) {
		m.path0.logMetrics()
	}
	if m.detectedLosses || m.path0.peerCompletedAddressValidation != addressValidationCompleted {
		m.updateAlarmAfter(r, rcvTime)
	} else {
		m.reportCongestionWindow()
	}
	return acked1RTTPacket, nil
}

func (m *multipathSentPacketHandler) ReceivedPacket(l protocol.EncryptionLevel, t monotime.Time) {
	addressValidated := m.path0.peerAddressValidated
	m.path0.ReceivedPacket(l, t)
	if m.multipath && m.path0.peerAddressValidated != addressValidated {
		m.updateAlarm(t)
	}
}

func (m *multipathSentPacketHandler) ReceivedBytes(n protocol.ByteCount, t monotime.Time) {
	m.receivedBytes(m.path0, n, t)
}

// ReceivedBytesForPath is called for every datagram received on a path.
// The bytes received on a path increase the anti-amplification limit of that path.
// Without IETF Multipath QUIC, and for path 0, it is equivalent to ReceivedBytes.
func (m *multipathSentPacketHandler) ReceivedBytesForPath(pathID protocol.PathID, n protocol.ByteCount, t monotime.Time) {
	if !m.multipath || pathID == 0 {
		m.ReceivedBytes(n, t)
		return
	}
	if m.removedPaths.Contains(pathID) {
		m.connStats.BytesReceived.Add(uint64(n))
		return
	}
	m.receivedBytes(m.getOrCreatePath(pathID), n, t)
}

func (m *multipathSentPacketHandler) receivedBytes(r *sentPath, n protocol.ByteCount, t monotime.Time) {
	wasLimited := r.isAmplificationLimited()
	r.ReceivedBytes(n, t)
	if m.multipath && wasLimited && !r.isAmplificationLimited() {
		m.updateAlarm(t)
	}
}

func (m *multipathSentPacketHandler) DropPackets(encLevel protocol.EncryptionLevel, now monotime.Time) {
	m.path0.persistentCongestion.dropPackets(encLevel)
	m.path0.DropPackets(encLevel, now)
	if !m.multipath {
		return
	}
	for _, r := range m.paths {
		r.handshakeConfirmed = m.path0.handshakeConfirmed
	}
	m.updateAlarm(now)
}

// ResetForRetry is called when the client receives a Retry packet.
// IETF Multipath QUIC is only used once the handshake completes, so all packets were sent on path 0.
func (m *multipathSentPacketHandler) ResetForRetry(now monotime.Time) {
	// The persistentCongestionDetector doesn't need to forget the packets sent before the Retry:
	// none of them was acknowledged, so they were sent before the first RTT sample.
	m.path0.ResetForRetry(now)
}

// SendMode says what kind of packets can be sent.
// With IETF Multipath QUIC, it summarizes the send modes of all paths:
// a probe packet is due if a path needs to send one (the path with the lowest path ID is preferred),
// otherwise the connection can send if any path can send.
func (m *multipathSentPacketHandler) SendMode(now monotime.Time) SendMode {
	if !m.multipath {
		return m.path0.SendMode(now)
	}
	mode := SendNone
	for r := range m.allPaths() {
		switch s := r.sendMode(now); s {
		case SendPTOInitial, SendPTOHandshake, SendPTOAppData:
			return s
		case SendAny:
			mode = SendAny
		case SendPacingLimited:
			if mode != SendAny {
				mode = SendPacingLimited
			}
		case SendAck:
			if mode == SendNone {
				mode = SendAck
			}
		case SendNone:
		}
	}
	return mode
}

// SendModeForPath returns the send mode of a path.
// The anti-amplification limit, the number of tracked packets, PTO probes, the congestion window
// and pacing apply per path.
// Without IETF Multipath QUIC, it returns the SendMode of the connection.
func (m *multipathSentPacketHandler) SendModeForPath(pathID protocol.PathID, now monotime.Time) SendMode {
	if !m.multipath {
		return m.path0.SendMode(now)
	}
	r := m.path(pathID)
	if r == nil {
		return SendNone
	}
	return r.sendMode(now)
}

// CanSendPathProbe says if another path probe packet can be sent in response to a packet received on a path.
// Path probe packets are not counted as bytes in flight, so that a new address can be validated while the path is
// congestion limited. The peer decides how many of them are sent, so their total size is limited to the congestion
// window, and the limit on tracked packets applies.
func (m *multipathSentPacketHandler) CanSendPathProbe(pathID protocol.PathID) bool {
	r := m.path(pathID)
	return r != nil && r.canSendPathProbe()
}

// TimeUntilSend is the time when the next packet should be sent.
// With IETF Multipath QUIC, this is the earliest time at which a path that is not congestion limited can send.
func (m *multipathSentPacketHandler) TimeUntilSend() monotime.Time {
	if !m.multipath {
		return m.path0.TimeUntilSend()
	}
	var t monotime.Time
	var found bool
	for r := range m.allPaths() {
		if r.abandoned || r.isCongestionLimited() {
			continue
		}
		pt := r.TimeUntilSend()
		if pt.IsZero() {
			return 0
		}
		if !found || pt.Before(t) {
			t = pt
			found = true
		}
	}
	if !found {
		return m.path0.TimeUntilSend()
	}
	return t
}

// TimeUntilSendForPath is the time when the next packet should be sent on a path.
// Without IETF Multipath QUIC, it returns TimeUntilSend.
func (m *multipathSentPacketHandler) TimeUntilSendForPath(pathID protocol.PathID) monotime.Time {
	if !m.multipath {
		return m.path0.TimeUntilSend()
	}
	r := m.path(pathID)
	if r == nil {
		return 0
	}
	return r.TimeUntilSend()
}

// SetMaxDatagramSize sets the maximum datagram size of path 0.
// With IETF Multipath QUIC, every path has its own maximum datagram size (see SetMaxDatagramSizeForPath).
func (m *multipathSentPacketHandler) SetMaxDatagramSize(s protocol.ByteCount) {
	m.maxDatagramSize = s
	m.path0.SetMaxDatagramSize(s)
	m.reportCongestionWindow()
}

// SetMaxDatagramSizeForPath sets the maximum datagram size of a path.
// Without IETF Multipath QUIC, it is equivalent to SetMaxDatagramSize.
func (m *multipathSentPacketHandler) SetMaxDatagramSizeForPath(pathID protocol.PathID, s protocol.ByteCount) {
	if !m.multipath || pathID == 0 {
		m.SetMaxDatagramSize(s)
		return
	}
	if r := m.path(pathID); r != nil {
		r.SetMaxDatagramSize(s)
		m.reportCongestionWindow()
	}
}

// BytesInFlight returns the bytes in flight of all paths.
func (m *multipathSentPacketHandler) BytesInFlight() protocol.ByteCount {
	var n protocol.ByteCount
	for r := range m.allPaths() {
		n += r.bytesInFlight
	}
	return n
}

// PathCongestionState returns the congestion window and the bytes in flight of a path.
// ok is false if the path doesn't exist.
func (m *multipathSentPacketHandler) PathCongestionState(pathID protocol.PathID) (cwnd, bytesInFlight protocol.ByteCount, ok bool) {
	r := m.path(pathID)
	if r == nil {
		return 0, 0, false
	}
	return r.congestionWindow(), r.bytesInFlight, true
}

// GetPathRTTStats returns the RTT stats of a path, or nil if the path doesn't exist.
func (m *multipathSentPacketHandler) GetPathRTTStats(pathID protocol.PathID) *utils.RTTStats {
	if r := m.path(pathID); r != nil {
		return r.rttStats
	}
	return nil
}

// MaxPTO returns the largest PTO (without exponential backoff) of all paths that were not removed.
// This includes abandoned paths: packets sent by the peer on these paths might still arrive
// (section 3.4 of draft-ietf-quic-multipath-21).
// Without IETF Multipath QUIC, it is the PTO of the connection.
func (m *multipathSentPacketHandler) MaxPTO(includeMaxAckDelay bool) time.Duration {
	var pto time.Duration
	for r := range m.allPaths() {
		if !r.removed {
			pto = max(pto, r.rttStats.PTO(includeMaxAckDelay))
		}
	}
	if pto == 0 { // all paths were removed
		return m.path0.rttStats.PTO(includeMaxAckDelay)
	}
	return pto
}

// AmplificationBudgetForPath returns the number of bytes that can be sent on a path
// before the anti-amplification limit of the path is reached.
// For path 0, this is the anti-amplification limit of the handshake. The other paths are paths of IETF Multipath QUIC.
// It returns protocol.MaxByteCount if the limit doesn't apply to the path.
func (m *multipathSentPacketHandler) AmplificationBudgetForPath(pathID protocol.PathID) protocol.ByteCount {
	r := m.path(pathID)
	if r == nil {
		return protocol.MaxByteCount
	}
	return r.amplificationBudget()
}

func (m *multipathSentPacketHandler) QueueProbePacket(space protocol.PacketNumberSpace) bool {
	// With IETF Multipath QUIC, the probe packet is sent on the path whose PTO expired.
	if m.multipath && space == protocol.PacketNumberSpaceAppData {
		pathID, ok := m.NextProbePath()
		if !ok {
			pathID = 0
		}
		return m.QueueProbePacketForPath(pathID)
	}
	return m.path0.queueProbePacket(space)
}

// QueueProbePacketForPath queues the frames of the oldest outstanding 1-RTT packet sent on a path for retransmission.
// Without IETF Multipath QUIC, it is equivalent to QueueProbePacket for 1-RTT packets.
func (m *multipathSentPacketHandler) QueueProbePacketForPath(pathID protocol.PathID) bool {
	if !m.multipath {
		pathID = 0
	}
	r := m.path(pathID)
	return r != nil && r.queueProbePacket(protocol.PacketNumberSpaceAppData)
}

// NextProbePath returns the path with the lowest path ID that needs to send PTO probe packets.
// Without IETF Multipath QUIC, this is path 0.
func (m *multipathSentPacketHandler) NextProbePath() (protocol.PathID, bool) {
	if !m.multipath {
		return 0, m.path0.needsProbePackets()
	}
	for r := range m.allPaths() {
		if r.needsProbePackets() {
			return r.id, true
		}
	}
	return protocol.InvalidPathID, false
}

func (m *multipathSentPacketHandler) ECNMode(isShortHeaderPacket bool) protocol.ECN {
	return m.path0.ECNMode(isShortHeaderPacket)
}

// ECNModeForPath returns the ECN marking to use for a 1-RTT packet sent on the given path.
func (m *multipathSentPacketHandler) ECNModeForPath(pathID protocol.PathID) protocol.ECN {
	// 1-RTT packets sent on path 0 might be coalesced with long header packets.
	if pathID == 0 {
		return m.ECNMode(true)
	}
	if !m.path0.enableECN {
		return protocol.ECNUnsupported
	}
	r := m.path(pathID)
	if r == nil || r.ecnTracker == nil {
		return protocol.ECNNon
	}
	return r.ecnTracker.Mode()
}

func (m *multipathSentPacketHandler) PeekPacketNumber(space protocol.PacketNumberSpace) (protocol.PacketNumber, protocol.PacketNumberLen) {
	return m.path0.PeekPacketNumber(space)
}

func (m *multipathSentPacketHandler) PeekPacketNumberForPath(pathID protocol.PathID, space protocol.PacketNumberSpace) (protocol.PacketNumber, protocol.PacketNumberLen) {
	return m.pathForPacketNumberSpace(pathID, space).PeekPacketNumber(space)
}

func (m *multipathSentPacketHandler) PopPacketNumber(space protocol.PacketNumberSpace) protocol.PacketNumber {
	return m.path0.PopPacketNumber(space)
}

func (m *multipathSentPacketHandler) PopPacketNumberForPath(pathID protocol.PathID, space protocol.PacketNumberSpace) protocol.PacketNumber {
	return m.pathForPacketNumberSpace(pathID, space).PopPacketNumber(space)
}

func (m *multipathSentPacketHandler) EnableAckFrequency() { m.path0.EnableAckFrequency() }

// GetAckFrequencyFrame requests the smallest threshold of all paths: ACK_FREQUENCY frames don't name a path,
// and no path should receive fewer ACKs than its congestion controller asks for.
func (m *multipathSentPacketHandler) GetAckFrequencyFrame(maxLen protocol.ByteCount, v protocol.Version) (Frame, bool) {
	if !m.multipath {
		return m.path0.GetAckFrequencyFrame(maxLen, v)
	}
	if m.path0.ackFrequency == nil {
		return Frame{}, false
	}
	var threshold uint64
	var found bool
	for r := range m.allPaths() {
		if r.abandoned || r.removed {
			continue
		}
		t := r.congestion.AckElicitingThreshold()
		if !found || t < threshold {
			threshold = t
			found = true
		}
	}
	if !found {
		return Frame{}, false
	}
	// requesting the peer's own max_ack_delay doesn't change the PTO
	return m.path0.ackFrequency.GetFrame(threshold, m.path0.rttStats.MaxAckDelay(), maxLen, v)
}

// OutstandingPackets iterates over the outstanding packets sent on a path, in ascending order of their packet numbers:
// the ack-eliciting packets that were neither acknowledged nor declared lost.
// Path probe packets and Path MTU probe packets are not included, and neither are packets sent on abandoned paths.
// It is only used with IETF Multipath QUIC. The frames of the packets must not be modified.
func (m *multipathSentPacketHandler) OutstandingPackets(pathID protocol.PathID) iter.Seq[PacketEvent] {
	return func(yield func(PacketEvent) bool) {
		r := m.path(pathID)
		if !m.multipath || r == nil || r.abandoned {
			return
		}
		for pn, p := range r.appDataHistory() {
			if !p.Outstanding() {
				continue
			}
			if !yield(newPacketEvent(r.id, pn, p, p.SendTime)) {
				return
			}
		}
	}
}

// DeclareOutstandingLost declares the outstanding packets sent on a path lost, and queues their frames for
// retransmission. Like for any other lost packet, the congestion controller of the path reduces the congestion
// window (section 7.3.2 of RFC 9002). The PTO state of the path is kept.
// It is used when a path potentially failed (IETF Multipath QUIC): without acknowledgments for the path,
// its packets would only be declared lost by the path's probe timeouts (section 5.7 of draft-ietf-quic-multipath-21).
// Acknowledgments received for these packets later are only processed as spurious losses.
func (m *multipathSentPacketHandler) DeclareOutstandingLost(pathID protocol.PathID, now monotime.Time) {
	r := m.path(pathID)
	if !m.multipath || r == nil || r.abandoned {
		return
	}
	declaredLost := r.declareOutstandingLost(now)
	m.updateAlarm(now)
	if declaredLost {
		m.path0.logMetrics()
	}
}

// MigratedPath resets the path state.
// ECN is only used on the new path if enableECN is set.
// If ECN wasn't used so far, ECN validation starts (section 13.4.2 of RFC 9000).
// With IETF Multipath QUIC, a path keeps its connection when it migrates, and with it, its ECN capability.
// The ECN marking is chosen for every path, see ECNModeForPath.
func (m *multipathSentPacketHandler) MigratedPath(now monotime.Time, initialMaxDatagramSize protocol.ByteCount, enableECN bool) {
	if m.multipath {
		m.MigratedPathForPath(0, now, initialMaxDatagramSize)
		return
	}
	if enableECN {
		m.path0.enableECNForMigration(m.prague, m.qlogger)
	}
	m.path0.migrated(now, initialMaxDatagramSize, enableECN, nil)
}

// MigratedPathForPath resets the RTT estimate and the congestion controller of a path
// after the path's peer address changed, and declares all packets sent on the path lost.
// Without IETF Multipath QUIC, it is equivalent to MigratedPath, without a change of the ECN capability.
func (m *multipathSentPacketHandler) MigratedPathForPath(pathID protocol.PathID, now monotime.Time, initialMaxDatagramSize protocol.ByteCount) {
	if !m.multipath {
		m.MigratedPath(now, initialMaxDatagramSize, m.path0.enableECN)
		return
	}
	r := m.path(pathID)
	if r == nil {
		return
	}
	unregisterCongestionController(r.congestion)
	r.migrated(now, initialMaxDatagramSize, r.enableECN, m.ccFactory)
	m.path0.logMetrics()
	m.updateAlarm(now)
}
