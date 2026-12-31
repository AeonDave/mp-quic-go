package ackhandler

// The multipath tests reach into the sent packet handler only through this file,
// such that a change of how the handler keeps its state only changes this file.
// The state of a path is selected by its path ID. Path 0 is also the path of the handshake.

import (
	"math"
	"slices"
	"time"

	"github.com/AeonDave/mp-quic-go/internal/congestion"
	"github.com/AeonDave/mp-quic-go/internal/monotime"
	"github.com/AeonDave/mp-quic-go/internal/protocol"
	"github.com/AeonDave/mp-quic-go/internal/utils"
)

// testSentPacketHandler is the handler under test.
type testSentPacketHandler = multipathSentPacketHandler

func newMultipathSentPacketHandler(
	pers protocol.Perspective,
	enableECN bool,
	ignorePacketsBelow func(protocol.PathID, protocol.PacketNumber),
) *testSentPacketHandler {
	sph := NewMultipathSentPacketHandler(
		0,
		1200,
		utils.NewRTTStats(),
		&utils.ConnectionStats{},
		true,
		enableECN,
		congestion.AlgorithmNewReno,
		nil,
		pers,
		nil,
		utils.DefaultLogger,
	).(*testSentPacketHandler)
	sph.EnableMultipath(ignorePacketsBelow)
	return sph
}

func getPathState(sph *testSentPacketHandler, pathID protocol.PathID) pathState {
	r := sph.path(pathID)
	s := pathState{
		LargestAcked:      r.appDataPackets.largestAcked,
		LargestSent:       r.appDataPackets.largestSent,
		HistoryLen:        r.hist.Len(),
		NumOutstanding:    r.hist.NumOutstanding(),
		LossTime:          r.appDataPackets.lossTime,
		BytesInFlight:     r.bytesInFlight,
		CongestionWindow:  r.congestion.GetCongestionWindow(),
		InSlowStart:       inSlowStart(r.congestion),
		InRecovery:        inRecovery(r.congestion),
		SmoothedRTT:       r.rttStats.SmoothedRTT(),
		LatestRTT:         r.rttStats.LatestRTT(),
		MeanDeviation:     r.rttStats.MeanDeviation(),
		HasRTTMeasurement: r.rttStats.HasMeasurement(),
		PTOCount:          r.ptoCount,
		NumProbesToSend:   r.numProbesToSend,
		LostPackets:       slices.Clone(r.lostPackets.lostPackets),
	}
	if t, ok := r.ecnTracker.(*ecnTracker); ok {
		s.ECN = *t
	}
	return s
}

// Connection state.

func handlerAlarm(sph *testSentPacketHandler) alarmTimer                 { return sph.alarm }
func alarmPath(sph *testSentPacketHandler) protocol.PathID               { return sph.alarmPathID }
func handlerConnStats(sph *testSentPacketHandler) *utils.ConnectionStats { return sph.connStats }
func ecnEnabled(sph *testSentPacketHandler) bool                         { return sph.path0.enableECN }

func initialLossTime(sph *testSentPacketHandler) monotime.Time {
	return sph.path0.initialPackets.lossTime
}

func handshakeLossTime(sph *testSentPacketHandler) monotime.Time {
	return sph.path0.handshakePackets.lossTime
}

// additionalPathIDs returns the IDs of the paths other than path 0, as the handler lists them.
func additionalPathIDs(sph *testSentPacketHandler) []protocol.PathID {
	var ids []protocol.PathID
	for _, r := range sph.sortedPaths {
		ids = append(ids, r.id)
	}
	return ids
}

// statePathIDs returns the IDs of the paths other than path 0 that the handler keeps state for.
func statePathIDs(sph *testSentPacketHandler) []protocol.PathID {
	var ids []protocol.PathID
	for id := range sph.paths {
		ids = append(ids, id)
	}
	slices.Sort(ids)
	return ids
}

// ackedPacketsBufferSize returns the number of acknowledged packets that a path has a buffer for.
func ackedPacketsBufferSize(sph *testSentPacketHandler, id protocol.PathID) int {
	return cap(sph.path(id).ackedPackets)
}

// Path state.

func pathHistory(sph *testSentPacketHandler, id protocol.PathID) *sentPacketHistory {
	return &sph.path(id).hist
}

func pathPacketNumberGenerator(sph *testSentPacketHandler, id protocol.PathID) *packetNumberGenerator {
	return sph.path(id).pns
}

// disableSkipping makes a path not skip any packet number.
func disableSkipping(sph *testSentPacketHandler, id protocol.PathID) {
	sph.path(id).pns.packetsUntilSkip = math.MaxUint32
}

func pathRTTStats(sph *testSentPacketHandler, id protocol.PathID) *utils.RTTStats {
	return sph.path(id).rttStats
}

func pathECNTracker(sph *testSentPacketHandler, id protocol.PathID) ecnHandler {
	return sph.path(id).ecnTracker
}

func pathCongestion(sph *testSentPacketHandler, id protocol.PathID) congestion.SendAlgorithm {
	return sph.path(id).congestion
}

func setPathCongestion(sph *testSentPacketHandler, id protocol.PathID, cc congestion.SendAlgorithm) {
	sph.path(id).congestion = cc
}

func pathBytesInFlight(sph *testSentPacketHandler, id protocol.PathID) protocol.ByteCount {
	return sph.path(id).bytesInFlight
}

func pathLargestAcked(sph *testSentPacketHandler, id protocol.PathID) protocol.PacketNumber {
	return sph.path(id).appDataPackets.largestAcked
}

func pathLargestSent(sph *testSentPacketHandler, id protocol.PathID) protocol.PacketNumber {
	return sph.path(id).appDataPackets.largestSent
}

// pathLossTimeOf returns the loss time of the application data packets of a path.
func pathLossTimeOf(sph *testSentPacketHandler, id protocol.PathID) monotime.Time {
	return sph.path(id).appDataPackets.lossTime
}

func pathLastAckElicitingTime(sph *testSentPacketHandler, id protocol.PathID) monotime.Time {
	return sph.path(id).appDataPackets.lastAckElicitingPacketTime
}

func pathFirstRTTSampleTime(sph *testSentPacketHandler, id protocol.PathID) monotime.Time {
	return sph.path(id).persistentCongestion.firstRTTSampleTime
}

// numAckedRanges returns the number of ranges of acknowledged packets that the detection of persistent congestion
// keeps for a path.
func numAckedRanges(sph *testSentPacketHandler, id protocol.PathID) int {
	return len(sph.path(id).persistentCongestion.acked)
}

func pathPacketThresholdDisabled(sph *testSentPacketHandler, id protocol.PathID) bool {
	return sph.path(id).packetThresholdDisabled
}

func pathAbandoned(sph *testSentPacketHandler, id protocol.PathID) bool {
	return sph.path(id).abandoned
}

func pathPTOCount(sph *testSentPacketHandler, id protocol.PathID) uint32 {
	return sph.path(id).ptoCount
}

func setPathPTOCount(sph *testSentPacketHandler, id protocol.PathID, n uint32) {
	sph.path(id).ptoCount = n
}

func setPathPTOMode(sph *testSentPacketHandler, id protocol.PathID, m SendMode) {
	sph.path(id).ptoMode = m
}

func pathNumProbes(sph *testSentPacketHandler, id protocol.PathID) int {
	return sph.path(id).numProbesToSend
}

func setPathNumProbes(sph *testSentPacketHandler, id protocol.PathID, n int) {
	sph.path(id).numProbesToSend = n
}

// Timers.

// scalePTO applies the exponential backoff to a PTO, independently of the sentPacketHandler.
func scalePTO(pto time.Duration, ptoCount uint32) time.Duration {
	if pto > maxPTODuration>>ptoCount {
		return maxPTODuration
	}
	return pto << ptoCount
}

func scaledPathPTO(sph *testSentPacketHandler, id protocol.PathID) time.Duration {
	return sph.path(id).getScaledPTO(true)
}

// pathTimerAt updates the alarm of a path, and returns it.
func pathTimerAt(sph *testSentPacketHandler, id protocol.PathID, now monotime.Time) alarmTimer {
	sph.path(id).setLossDetectionTimer(now)
	sph.path(id).setPathProbeAlarm()
	return sph.path(id).alarm
}

// pathPTOTimer returns the PTO time of a path other than path 0.
func pathPTOTimer(sph *testSentPacketHandler, id protocol.PathID) monotime.Time {
	t, _ := sph.path(id).getPTOTimeAndSpace(0)
	return t
}
