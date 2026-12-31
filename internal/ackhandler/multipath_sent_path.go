package ackhandler

// This file contains the code of the multipathSentPacketHandler that depends on how quic-go's sentPacketHandler works
// internally. When quic-go changes loss recovery, check this file.

import (
	"iter"

	"github.com/AeonDave/mp-quic-go/internal/congestion"
	"github.com/AeonDave/mp-quic-go/internal/monotime"
	"github.com/AeonDave/mp-quic-go/internal/protocol"
	"github.com/AeonDave/mp-quic-go/internal/utils"
	"github.com/AeonDave/mp-quic-go/internal/wire"
	"github.com/AeonDave/mp-quic-go/qlog"
	"github.com/AeonDave/mp-quic-go/qlogwriter"
)

// A sentPath is quic-go's sentPacketHandler for the packets sent on one path.
// On path 0, it handles the Initial, Handshake and 0-RTT packets as well.
type sentPath struct {
	*sentPacketHandler

	id        protocol.PathID
	abandoned bool
	// Path 0 of an IETF Multipath QUIC connection was removed. Other paths are deleted when they are removed.
	removed bool

	persistentCongestion persistentCongestionDetector
	// The packet numbers of the Initial and Handshake packets, nil for paths other than path 0.
	// The sentPacketHandler forgets them once its history doesn't contain packets sent before the last of them.
	// The persistentCongestion detector keeps some packets longer than the history.
	cryptoPNs *handshakePacketNumbers
}

func (m *multipathSentPacketHandler) newSentPath(id protocol.PathID, h *sentPacketHandler) *sentPath {
	r := &sentPath{sentPacketHandler: h, id: id, cryptoPNs: h.handshakePNs}
	h.hooks = &recoveryHooks{mux: m, path: r}
	return r
}

// newAdditionalSentPath creates the state of a path other than path 0.
// It starts in the state that a sentPacketHandler is in after the handshake: the Initial and Handshake packet
// number spaces only exist on path 0. Handshake confirmation is copied from path 0.
func (m *multipathSentPacketHandler) newAdditionalSentPath(id protocol.PathID) *sentPath {
	p0 := m.path0
	rttStats := utils.NewRTTStats()
	rttStats.SetMaxAckDelay(p0.rttStats.MaxAckDelay()) // applies to all paths
	// ECT(1) can only be used with a controller that responds to ECN like Prague.
	cc := congestion.AlgorithmNewReno
	if m.prague && m.ccFactory == nil {
		cc = congestion.AlgorithmPrague
	}
	// Congestion control and ECN events don't name a path in qlog. Only those of path 0 are logged.
	h := NewSentPacketHandler(0, m.initialMaxDatagramSize, rttStats, m.connStats, false, p0.enableECN, cc,
		p0.ignorePacketsBelow, p0.perspective, nil, m.logger).(*sentPacketHandler)
	h.initialPackets, h.handshakePackets, h.handshakePNs = nil, nil, nil
	h.peerCompletedAddressValidation = true
	h.handshakeConfirmed = p0.handshakeConfirmed
	if m.ccFactory != nil {
		h.congestion = m.ccFactory(id, rttStats, m.initialMaxDatagramSize)
	}
	r := m.newSentPath(id, h)
	if m.qlogger != nil {
		r.logTo(&pathRecorder{Recorder: m.qlogger, mux: m, id: id})
	}
	return r
}

func (r *sentPath) logTo(rec qlogwriter.Recorder) { r.qlogger = rec }

// logMetrics logs the metrics that changed since they were logged last.
func (r *sentPath) logMetrics() {
	if r.qlogger != nil {
		r.qlogMetricsUpdated()
	}
}

func (r *sentPath) congestionWindow() protocol.ByteCount { return r.congestion.GetCongestionWindow() }

func (r *sentPath) isCongestionLimited() bool { return !r.congestion.CanSend(r.bytesInFlight) }

// sendMode is the SendMode of the path, regardless of all other paths.
func (r *sentPath) sendMode(now monotime.Time) SendMode {
	if r.abandoned {
		return SendNone
	}
	return r.SendMode(now)
}

// canSendPathProbe says if the outstanding path probe packets leave space for another one.
func (r *sentPath) canSendPathProbe() bool {
	if r.abandoned || r.hist.Len() >= protocol.MaxTrackedSentPackets {
		return false
	}
	var size protocol.ByteCount
	for _, p := range r.hist.PathProbes() {
		size += p.Length
	}
	return size < r.congestionWindow()
}

// needsProbePackets says if PTO probe packets need to be sent on the path.
func (r *sentPath) needsProbePackets() bool { return !r.abandoned && r.numProbesToSend > 0 }

// addPathAcks records the PATH_ACK frames contained in the packet that was sent last.
func (r *sentPath) addPathAcks(acks []PathAck, isPathProbePacket bool) {
	p := r.hist.packets[len(r.hist.packets)-1]
	if isPathProbePacket {
		p = r.hist.pathProbePackets[len(r.hist.pathProbePackets)-1].packet
	}
	p.pathAcks = append(p.pathAcks, acks...)
}

// amplificationBudget is what is left of the anti-amplification limit of the path.
func (r *sentPath) amplificationBudget() protocol.ByteCount {
	if r.peerAddressValidated {
		return protocol.MaxByteCount
	}
	return max(0, amplificationFactor*r.bytesReceived-r.bytesSent)
}

// validateAddress lifts the anti-amplification limit. It says if the path was blocked by the limit.
func (r *sentPath) validateAddress() (wasLimited bool) {
	wasLimited = r.isAmplificationLimited()
	r.peerAddressValidated = true
	return wasLimited
}

// receivedAckWithBuffer is ReceivedAck. The sentPacketHandler keeps the buffer that it collects the acknowledged packets
// in. An ACK can acknowledge a lot of packets, so all paths share a single buffer.
func (r *sentPath) receivedAckWithBuffer(
	ack *wire.AckFrame,
	encLevel protocol.EncryptionLevel,
	now monotime.Time,
	buf *[]packetWithPacketNumber,
) (bool, error) {
	r.ackedPackets = *buf
	acked1RTTPacket, err := r.ReceivedAck(ack, encLevel, now)
	*buf, r.ackedPackets = r.ackedPackets, nil
	return acked1RTTPacket, err
}

// setPathProbeAlarm sets the alarm for the path probe packets, if the sentPacketHandler didn't set an alarm.
func (r *sentPath) setPathProbeAlarm() {
	// The sentPacketHandler doesn't set an alarm if the path is blocked by the anti-amplification limit.
	// However, a server probes a new path (PATH_CHALLENGE) before the client's address is validated,
	// so the packet that reaches the limit can be a path probe packet.
	if r.id == 0 || !r.alarm.Time.IsZero() {
		return
	}
	if _, p := r.hist.FirstOutstandingPathProbe(); p != nil {
		r.alarm = alarmTimer{
			Time:            p.SendTime.Add(pathProbePacketLossTimeout),
			TimerType:       qlog.TimerTypePathProbe,
			EncryptionLevel: protocol.Encryption1RTT,
		}
	}
}

// replaceController replaces the congestion controller. The new one takes over the state of the old one.
// If that's not possible, the path keeps its controller.
func (r *sentPath) replaceController(factory congestionControlFactory, maxDatagramSize protocol.ByteCount, ecnQlogger qlogwriter.Recorder) {
	from, ok := r.congestion.(congestion.StateExporter)
	if !ok {
		return
	}
	cc := factory(r.id, r.rttStats, maxDatagramSize)
	to, ok := cc.(congestion.StateImporter)
	if !ok {
		unregisterCongestionController(cc)
		return
	}
	to.TakeOverState(from.State())
	r.congestion = cc
	// ECT(1) can only be used with a controller that responds to ECN like Prague.
	// No ECN-marked packets were sent before handshake confirmation, so ECN validation didn't start yet.
	if r.prague && r.enableECN {
		r.ecnTracker = newECNTracker(protocol.ECT0, r.logger, ecnQlogger)
	}
}

// enableECNForMigration prepares a connection that didn't use ECN so far for a migration to a path that can use it.
func (r *sentPath) enableECNForMigration(prague bool, qlogger qlogwriter.Recorder) {
	if r.ecnTracker != nil {
		return
	}
	// quic-go disables Prague for good if ECN can't be used on the first path.
	r.prague = prague
	ect := protocol.ECT0
	if prague {
		ect = protocol.ECT1
	}
	r.ecnTracker = newECNTracker(ect, r.logger, qlogger)
}

// migrated resets the path after its peer address changed.
// If factory is set, it creates the new congestion controller.
func (r *sentPath) migrated(now monotime.Time, maxDatagramSize protocol.ByteCount, enableECN bool, factory congestionControlFactory) {
	r.persistentCongestion.migrated()
	// MigratedPath removes path probe packets while iterating over them, and misses some of them.
	r.removePathProbes()
	if factory == nil {
		r.MigratedPath(now, maxDatagramSize, enableECN)
		return
	}
	// MigratedPath creates a Reno controller. Don't log its events and parameters.
	qlogger := r.qlogger
	r.qlogger = nil
	r.MigratedPath(now, maxDatagramSize, enableECN)
	r.qlogger = qlogger
	r.congestion = factory(r.id, r.rttStats, maxDatagramSize)
	if r.qlogger != nil {
		r.qlogRecoveryParametersSet(true)
		r.qlogMetricsUpdated()
	}
}

// queueProbePacket is QueueProbePacket.
// It keeps track of the packet, since its loss can still establish persistent congestion.
func (r *sentPath) queueProbePacket(space protocol.PacketNumberSpace) bool {
	if pn, p := r.hist.FirstOutstanding(space); p != nil {
		r.persistentCongestion.packetProbed(sentPacketTime{pn: pn, time: p.SendTime, encLevel: p.EncryptionLevel})
	}
	return r.QueueProbePacket(space)
}

// appDataHistory iterates over the application data packets in the history.
// The history of path 0 also contains the Initial and Handshake packets.
func (r *sentPath) appDataHistory() iter.Seq2[protocol.PacketNumber, *packet] {
	return func(yield func(protocol.PacketNumber, *packet) bool) {
		for pn, p := range r.hist.Packets() {
			if p.EncryptionLevel.PacketNumberSpace() != protocol.PacketNumberSpaceAppData {
				continue
			}
			if !yield(pn, p) {
				return
			}
		}
	}
}

// removePathProbes removes all path probe packets from the history, and returns them.
func (r *sentPath) removePathProbes() []packetWithPacketNumber {
	// RemovePathProbe cannot be called while iterating.
	var pathProbes []packetWithPacketNumber
	for pn, p := range r.hist.PathProbes() {
		pathProbes = append(pathProbes, packetWithPacketNumber{PacketNumber: pn, packet: p})
	}
	for _, p := range pathProbes {
		r.hist.RemovePathProbe(p.PacketNumber)
	}
	return pathProbes
}

// abandon declares all application data packets lost, and queues their frames for retransmission.
// This is not a congestion event.
func (r *sentPath) abandon() {
	r.abandoned = true
	for pn, p := range r.appDataHistory() {
		r.hist.DeclareLost(pn)
		if p.IsPathProbePacket {
			continue
		}
		r.removeFromBytesInFlight(p)
		if p.IsAckEliciting() {
			r.queueFramesForRetransmission(p)
		}
	}
	for _, p := range r.removePathProbes() {
		for _, f := range p.Frames {
			if f.Handler != nil {
				f.Handler.OnLost(f.Frame)
			}
		}
	}
	r.appDataPackets.lossTime = 0
	r.numProbesToSend = 0
	r.ptoCount = 0
	r.ptoMode = SendNone
	// No packets are sent on the path anymore.
	// A coupled congestion controller (e.g. OLIA) stops taking it into account.
	unregisterCongestionController(r.congestion)
}

// declareOutstandingLost declares the outstanding application data packets lost, and says if there were any.
func (r *sentPath) declareOutstandingLost(now monotime.Time) bool {
	var declaredLost bool
	for pn, p := range r.appDataHistory() {
		if !p.Outstanding() {
			continue
		}
		declaredLost = true
		if r.logger.Debug() {
			r.logger.Debugf("\tlost packet %d (path %d potentially failed)", pn, r.id)
		}
		if r.qlogger != nil {
			r.qlogger.RecordEvent(qlog.PacketLost{
				Header: qlog.PacketHeader{
					PacketType:   qlog.EncryptionLevelToPacketType(p.EncryptionLevel),
					PacketNumber: pn,
				},
				IsMTUProbePacket: p.IsPathMTUProbePacket,
			})
		}
		r.lostPackets.Add(pn, p.SendTime, p.Length)
		r.hist.DeclareLost(pn)
		if o := r.hooks.mux.packetObserver; o != nil {
			o.OnPacketLost(newPacketEvent(r.id, pn, p, now))
		}
		r.removeFromBytesInFlight(p)
		r.queueFramesForRetransmission(p)
		r.connStats.PacketsLost.Add(1)
		r.connStats.BytesLost.Add(int64(p.Length))
		r.congestion.OnCongestionEvent(pn)
		if r.ecnTracker != nil {
			r.ecnTracker.LostPacket(pn)
		}
	}
	r.appDataPackets.lossTime = 0
	return declaredLost
}

// packetDistance is the distance that detectLostPackets compares with the packet threshold.
func (r *sentPath) packetDistance(largestAcked, pn protocol.PacketNumber, space protocol.PacketNumberSpace) protocol.PacketNumber {
	//nolint:exhaustive // Initial, Handshake and application data are the only packet number spaces.
	switch space {
	case protocol.PacketNumberSpaceInitial:
		return countPacketNumbers(r.cryptoPNs.Initial, pn, largestAcked)
	case protocol.PacketNumberSpaceHandshake:
		return countPacketNumbers(r.cryptoPNs.Handshake, pn, largestAcked)
	default:
		distance := r.hist.Difference(largestAcked, pn)
		if r.cryptoPNs != nil {
			distance -= countPacketNumbers(r.cryptoPNs.Initial, pn, largestAcked)
			distance -= countPacketNumbers(r.cryptoPNs.Handshake, pn, largestAcked)
		}
		return distance
	}
}

// detectPersistentCongestion is called at the end of detectLostPackets.
// Packets sent at or before lostSendTime are lost.
func (r *sentPath) detectPersistentCongestion(now monotime.Time, encLevel protocol.EncryptionLevel, lostSendTime monotime.Time) {
	d := &r.persistentCongestion
	// A Retry also provides an RTT estimate, but only a packet that was acknowledged counts as a sample.
	if d.firstRTTSampleTime.IsZero() && !r.largestAckedTime.IsZero() && r.rttStats.HasMeasurement() {
		d.firstRTTSampleTime = now
	}
	if len(d.probed) > 0 {
		space := encLevel.PacketNumberSpace()
		largestAcked := r.getPacketNumberSpace(space).largestAcked
		usePacketThreshold := space != protocol.PacketNumberSpaceAppData || !r.packetThresholdDisabled
		d.probedPacketsLost(func(p sentPacketTime) bool {
			if p.encLevel.PacketNumberSpace() != space || p.pn > largestAcked {
				return false
			}
			return !p.time.After(lostSendTime) ||
				(usePacketThreshold && r.packetDistance(largestAcked, p.pn, space) >= packetThreshold)
		})
	}
	if d.detect(persistentCongestionThreshold * r.rttStats.PTO(true)) {
		if r.logger.Debug() {
			r.logger.Debugf("\tpersistent congestion (%s)", encLevel)
		}
		r.congestion.OnPersistentCongestion()
	}
	d.forgetAcked(r.hist.FirstPacketNumber())
}

// The recoveryHooks are called by the sentPacketHandler of a path.
// They don't do anything if the sentPacketHandler is used without the multipathSentPacketHandler.
type recoveryHooks struct {
	mux  *multipathSentPacketHandler
	path *sentPath
}

// packetNewlyAcked is called for every newly acknowledged packet, before losses are detected.
func (h *recoveryHooks) packetNewlyAcked(pn protocol.PacketNumber, p *packet) {
	if h == nil {
		return
	}
	h.path.persistentCongestion.packetAcked(pn)
	for _, a := range p.pathAcks {
		h.mux.ackOfAckReceived(a.PathID, a.LargestAcked+1)
	}
}

// packetAcked is called for every newly acknowledged packet, after losses were detected.
func (h *recoveryHooks) packetAcked(pn protocol.PacketNumber, p *packet, now monotime.Time) {
	if h == nil || h.mux.packetObserver == nil {
		return
	}
	h.mux.packetObserver.OnPacketAcked(newPacketEvent(h.path.id, pn, p, now))
}

// packetLost is called for every packet declared lost, before its frames are queued for retransmission.
func (h *recoveryHooks) packetLost(pn protocol.PacketNumber, p *packet, now monotime.Time) {
	if h == nil {
		return
	}
	if h.mux.packetObserver != nil {
		h.mux.packetObserver.OnPacketLost(newPacketEvent(h.path.id, pn, p, now))
	}
	if p.IsAckEliciting() && !p.IsPathProbePacket && !p.IsPathMTUProbePacket {
		h.path.persistentCongestion.packetLost(sentPacketTime{pn: pn, time: p.SendTime, encLevel: p.EncryptionLevel})
	}
}

// lossDetectionDone is called at the end of detectLostPackets.
func (h *recoveryHooks) lossDetectionDone(now monotime.Time, encLevel protocol.EncryptionLevel, lostSendTime monotime.Time) {
	if h == nil {
		return
	}
	h.path.detectPersistentCongestion(now, encLevel, lostSendTime)
	h.mux.lossDetectionDone(now, encLevel)
}

// A pathRecorder records the qlog events of a path of an IETF Multipath QUIC connection.
// Most recovery events don't name a path. Only those of path 0 are logged.
type pathRecorder struct {
	qlogwriter.Recorder
	mux *multipathSentPacketHandler
	id  protocol.PathID
}

func (r *pathRecorder) RecordEvent(ev qlogwriter.Event) {
	switch e := ev.(type) {
	case qlog.PacketLost:
		if e.Header.PacketType == qlog.PacketType1RTT {
			e.Header.PathID = r.id
			e.Header.HasPathID = true
			ev = e
		}
	case qlog.TimerUpdated:
		// The connection has a single alarm, which is logged by the multipathSentPacketHandler.
		if e.Type != qlog.TimerEventTypeExpired {
			return
		}
	case qlog.RecoveryParametersSet:
		if r.id != 0 {
			return
		}
		// The controllers created by a factory are not known here.
		if r.mux.ccFactory != nil {
			e.CongestionController = ""
			ev = e
		}
	case qlog.MetricsUpdated, qlog.PTOCountUpdated, qlog.CongestionStateUpdated, qlog.ECNStateUpdated:
		if r.id != 0 {
			return
		}
	}
	r.Recorder.RecordEvent(ev)
}

// unregisterCongestionController removes the congestion controller of a path from the state it shares with
// the controllers of the other paths, if it is a coupled congestion controller.
func unregisterCongestionController(cc congestion.SendAlgorithm) {
	if u, ok := cc.(interface{ Unregister() }); ok {
		u.Unregister()
	}
}
