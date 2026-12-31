// Package ackdiff compares the sent packet handler of internal/ackhandler with the frozen copy of it in
// internal/ackold, while the loss recovery of internal/ackhandler is replaced.
// Both handlers are driven with the same random operations, and must behave the same after every step.
//
// Temporary: it is deleted together with internal/ackold.
//
//	go test -count=1 ./internal/ackdiff
//	LIMIT=1 go test -count=1 ./internal/ackdiff     # with addresses that aren't validated
//	SPURIOUS=1 go test -count=1 ./internal/ackdiff  # with late ACKs of packets already declared lost
//	OLD_TIMER_ORDER=1 go test -count=1 ./internal/ackdiff  # without the exception for equal timers, see below
//	SEEDS=5000 go test -count=1 ./internal/ackdiff  # more runs per combination than the default of 1000
//
// The comparison tolerates these differences between the two handlers:
//   - With multipath, the order of the qlog events of one step doesn't matter.
//   - The loss of a path probe packet placeholder (length 0) is not compared: the old handler reports it to the
//     observer for path 0, the new one for the path the packet was sent on.
//   - With multipath, the path probe timer of a path can expire at the same time as its PTO or loss timer.
//     The old handler handled the PTO or loss timer first. The new one handles the path probe timer first, as quic-go
//     does, and the other timer right after it. The old handler is switched to the new order
//     (ackold.PathProbeTimerFirst), such that no other difference can hide behind this one.
package ackdiff

import (
	"fmt"
	"maps"
	"math/rand/v2"
	"os"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	newh "github.com/AeonDave/mp-quic-go/internal/ackhandler"
	oldh "github.com/AeonDave/mp-quic-go/internal/ackold"
	"github.com/AeonDave/mp-quic-go/internal/congestion"
	"github.com/AeonDave/mp-quic-go/internal/monotime"
	"github.com/AeonDave/mp-quic-go/internal/protocol"
	"github.com/AeonDave/mp-quic-go/internal/utils"
	"github.com/AeonDave/mp-quic-go/internal/wire"
	"github.com/AeonDave/mp-quic-go/qlogwriter"
	"github.com/stretchr/testify/require"
)

const steps = 600

type key struct {
	path protocol.PathID
	lvl  protocol.EncryptionLevel
}

// packetName identifies a packet: all packet number spaces of a path share its packet numbers.
func packetName(id protocol.PathID, pn protocol.PacketNumber) string {
	return fmt.Sprintf("path %d packet %d", id, pn)
}

// rec records what one handler reports.
type rec struct {
	ev, ql, obs []string
	// The congestion controllers created by the factory, and the state they took over.
	cc []string
	// The controllers that are coupled with each other, by path.
	registered map[protocol.PathID]*coupledController
	// The ack-eliciting packets that were neither acknowledged nor declared lost, by their frame handlers.
	// Path probe and path MTU probe packets are not tracked.
	outstanding map[string]key
}

type hdl struct {
	r *rec
	s string
}

func (h hdl) OnAcked(wire.Frame) { h.report("acked ") }
func (h hdl) OnLost(wire.Frame)  { h.report("lost ") }

func (h hdl) report(what string) {
	h.r.ev = append(h.r.ev, what+h.s)
	delete(h.r.outstanding, h.s)
}

// A coupledController is a congestion controller created by a factory, like the ones used for OLIA.
type coupledController struct {
	congestion.SendAlgorithm
	r  *rec
	id protocol.PathID
}

// Unregister can be called more than once, and after another controller was created for the path.
func (c *coupledController) Unregister() {
	if c.r.registered[c.id] == c {
		delete(c.r.registered, c.id)
	}
}

// An importingController can also replace the controller that path 0 used during the handshake.
type importingController struct{ *coupledController }

func (c importingController) TakeOverState(s congestion.State) {
	c.r.cc = append(c.r.cc, fmt.Sprintf("path %d takes over %+v", c.id, s))
}

func controllerFactory(r *rec, importState bool) func(protocol.PathID, *utils.RTTStats, protocol.ByteCount) congestion.SendAlgorithm {
	return func(id protocol.PathID, rttStats *utils.RTTStats, size protocol.ByteCount) congestion.SendAlgorithm {
		r.cc = append(r.cc, fmt.Sprintf("path %d created with size %d", id, size))
		c := &coupledController{congestion.NewRenoSender(rttStats, size, false, nil), r, id}
		r.registered[id] = c
		if importState {
			return importingController{c}
		}
		return c
	}
}

type qrec struct{ r *rec }

func (q qrec) Close() error { return nil }
func (q qrec) RecordEvent(e qlogwriter.Event) {
	q.r.ql = append(q.r.ql, fmt.Sprintf("%T %+v", e, e))
}

type obsOld struct{ r *rec }

func (o obsOld) record(what string, e oldh.PacketEvent) {
	o.r.obs = append(o.r.obs, fmt.Sprint(what, e.PathID, e.PacketNumber, e.Length, e.IsAckEliciting, e.IsPathProbePacket, e.IsPathMTUProbePacket, e.EncryptionLevel, e.SendTime, e.EventTime, len(e.Frames), len(e.StreamFrames)))
}
func (o obsOld) OnPacketSent(e oldh.PacketEvent)  { o.record("sent ", e) }
func (o obsOld) OnPacketAcked(e oldh.PacketEvent) { o.record("acked ", e) }
func (o obsOld) OnPacketLost(e oldh.PacketEvent) {
	if e.Length == 0 && e.IsPathProbePacket {
		return // placeholder of a path probe packet: the fork reports it for path 0
	}
	o.record("lost ", e)
}

type obsNew struct{ r *rec }

func (o obsNew) OnPacketSent(e newh.PacketEvent)  { obsOld(o).OnPacketSent(conv(e)) }
func (o obsNew) OnPacketAcked(e newh.PacketEvent) { obsOld(o).OnPacketAcked(conv(e)) }
func (o obsNew) OnPacketLost(e newh.PacketEvent)  { obsOld(o).OnPacketLost(conv(e)) }

func conv(e newh.PacketEvent) oldh.PacketEvent {
	return oldh.PacketEvent{
		PacketNumber: e.PacketNumber, Length: e.Length, EncryptionLevel: e.EncryptionLevel, PathID: e.PathID,
		IsAckEliciting: e.IsAckEliciting, IsPathProbePacket: e.IsPathProbePacket, IsPathMTUProbePacket: e.IsPathMTUProbePacket,
		SendTime: e.SendTime, EventTime: e.EventTime,
		Frames: make([]oldh.Frame, len(e.Frames)), StreamFrames: make([]oldh.StreamFrame, len(e.StreamFrames)),
	}
}

// generator is the harness's state of the packet number generator of a path.
type generator struct {
	untilSkip uint32
	next      protocol.PacketNumber // the packet number after the last one popped
	skipped   []protocol.PacketNumber
}

// stats counts what the runs of one combination covered.
type stats struct {
	runs, fails, minWindow, skips, skippedAcked, abandoned, retries, ecnCapable int

	zeroRTTAccepted, zeroRTTRejected, factories, removedAcked, path0Removed int
}

func run(t *testing.T, seed uint64, pers protocol.Perspective, multipath, handshake bool, st *stats) {
	r := rand.New(rand.NewPCG(seed, 42))
	skipRand := rand.New(rand.NewPCG(seed, 43))
	extra := rand.New(rand.NewPCG(seed, 44))
	a := rec{outstanding: map[string]key{}, registered: map[protocol.PathID]*coupledController{}}
	b := rec{outstanding: map[string]key{}, registered: map[protocol.PathID]*coupledController{}}
	enabled := false
	sa, sb := &utils.ConnectionStats{}, &utils.ConnectionStats{}
	ra, rb := utils.NewRTTStats(), utils.NewRTTStats()
	// The connection sets the peer's max_ack_delay on the RTT stats of path 0. The other paths take it from there.
	// Some ACK delays are larger.
	maxAckDelay := time.Duration(1+extra.IntN(25)) * time.Millisecond
	ra.SetMaxAckDelay(maxAckDelay)
	rb.SetMaxAckDelay(maxAckDelay)
	validated := r.IntN(2) == 0 || os.Getenv("LIMIT") == ""
	cc := congestion.AlgorithmNewReno
	if seed%4 == 0 {
		cc = congestion.AlgorithmPrague
	}
	o := oldh.NewSentPacketHandler(0, 1200, ra, sa, validated, true, cc, func(pn protocol.PacketNumber) { a.ev = append(a.ev, fmt.Sprint("below ", pn)) }, pers, qrec{&a}, utils.DefaultLogger)
	n := newh.NewMultipathSentPacketHandler(0, 1200, rb, sb, validated, true, cc, func(pn protocol.PacketNumber) { b.ev = append(b.ev, fmt.Sprint("below ", pn)) }, pers, qrec{&b}, utils.DefaultLogger)
	o.SetPacketObserver(obsOld{&a})
	n.SetPacketObserver(obsNew{&b})
	now := monotime.Now()
	paths := []protocol.PathID{0}
	abandoned := map[protocol.PathID]bool{}
	initial, hs := handshake, handshake
	confirmed := false // set when the Handshake packet number space is dropped
	sent := map[key][]protocol.PacketNumber{}
	ackable := map[key][]protocol.PacketNumber{}
	lost := map[string]bool{}
	ecnCounts := map[key]*[3]uint64{}

	gens := map[protocol.PathID]*generator{}
	// Path 0 can be addressed by the methods of SentPacketHandler as well as by those that take a path ID.
	noPathID := func(id protocol.PathID) bool { return id == 0 && extra.IntN(2) == 0 }
	setSkip := func(id protocol.PathID) {
		oldh.SetPacketsUntilSkip(o, id, gens[id].untilSkip)
		newh.SetPacketsUntilSkip(n, id, gens[id].untilSkip)
	}
	addGenerator := func(id protocol.PathID) {
		gens[id] = &generator{untilSkip: 3 + skipRand.Uint32N(30)}
		setSkip(id)
	}
	addGenerator(0)

	cmp := func(op string) {
		t.Helper()
		for _, e := range a.ev {
			if l, ok := strings.CutPrefix(e, "lost "); ok {
				lost[l] = true
			}
		}
		require.Equal(t, a.ev, b.ev, op)
		a.ev, b.ev = a.ev[:0], b.ev[:0]
		require.Equal(t, a.obs, b.obs, op)
		a.obs, b.obs = a.obs[:0], b.obs[:0]
		require.Equal(t, a.cc, b.cc, op)
		a.cc, b.cc = a.cc[:0], b.cc[:0]
		require.Equal(t, slices.Sorted(maps.Keys(a.registered)), slices.Sorted(maps.Keys(b.registered)), "registered congestion controllers "+op)
		if enabled {
			slices.Sort(a.ql)
			slices.Sort(b.ql)
		}
		require.Equal(t, a.ql, b.ql, "qlog "+op)
		a.ql, b.ql = a.ql[:0], b.ql[:0]
		require.Equal(t, o.GetLossDetectionTimeout(), n.GetLossDetectionTimeout(), op)
		require.Equal(t, int(o.SendMode(now)), int(n.SendMode(now)), op)
		require.Equal(t, o.TimeUntilSend(), n.TimeUntilSend(), op)
		require.Equal(t, o.BytesInFlight(), n.BytesInFlight(), op)
		for i, c := range [][2]uint64{
			{sa.CongestionWindow.Load(), sb.CongestionWindow.Load()},
			{sa.PrimaryPathCongestionWindow.Load(), sb.PrimaryPathCongestionWindow.Load()},
			{sa.BytesSent.Load(), sb.BytesSent.Load()},
			{sa.PacketsSent.Load(), sb.PacketsSent.Load()},
			{sa.BytesReceived.Load(), sb.BytesReceived.Load()},
			{sa.PacketsReceived.Load(), sb.PacketsReceived.Load()},
			{uint64(sa.BytesLost.Load()), uint64(sb.BytesLost.Load())},
			{uint64(sa.PacketsLost.Load()), uint64(sb.PacketsLost.Load())},
		} {
			require.Equal(t, c[0], c[1], "%s connection stat %d", op, i)
		}
		require.Equal(t, o.MaxPTO(true), n.MaxPTO(true), op)
		require.Equal(t, o.ECNMode(false), n.ECNMode(false), op)
		require.Equal(t, o.ECNMode(true), n.ECNMode(true), op)
		require.Equal(t, o.MaxPTO(false), n.MaxPTO(false), op)
		for _, id := range paths {
			c1, f1, ok1 := o.PathCongestionState(id)
			c2, f2, ok2 := n.PathCongestionState(id)
			require.Equal(t, fmt.Sprint(c1, f1, ok1), fmt.Sprint(c2, f2, ok2), "%s path %d", op, id)
			require.Equal(t, int(o.SendModeForPath(id, now)), int(n.SendModeForPath(id, now)), "%s path %d", op, id)
			require.Equal(t, o.TimeUntilSendForPath(id), n.TimeUntilSendForPath(id), "%s path %d", op, id)
			require.Equal(t, o.AmplificationBudgetForPath(id), n.AmplificationBudgetForPath(id), "%s path %d", op, id)
			require.Equal(t, o.CanSendPathProbe(id), n.CanSendPathProbe(id), "%s path %d", op, id)
			require.Equal(t, o.ECNModeForPath(id), n.ECNModeForPath(id), "%s path %d", op, id)
			require.Equal(t, fmt.Sprintf("%+v", o.GetPathRTTStats(id)), fmt.Sprintf("%+v", n.GetPathRTTStats(id)), "%s path %d", op, id)
			var out1, out2 []string
			for p := range o.OutstandingPackets(id) {
				out1 = append(out1, fmt.Sprint(p.PacketNumber, p.Length, p.SendTime, len(p.Frames), len(p.StreamFrames)))
			}
			for p := range n.OutstandingPackets(id) {
				out2 = append(out2, fmt.Sprint(p.PacketNumber, p.Length, p.SendTime, len(p.Frames), len(p.StreamFrames)))
			}
			require.Equal(t, out1, out2, "%s path %d", op, id)
			if c1 == 2400 {
				st.minWindow++
			}
			if o.ECNModeForPath(id) == protocol.ECT0 || o.ECNModeForPath(id) == protocol.ECT1 {
				st.ecnCapable++
			}
		}
		// Invariant of the new handler on its own: ack-eliciting packets in flight arm the loss detection timer,
		// unless their path is abandoned or blocked by the anti-amplification limit.
		for s, k := range b.outstanding {
			// The PTO of application data packets is only armed once the handshake is confirmed (section 6.2.1 of RFC 9002).
			if k.lvl.PacketNumberSpace() == protocol.PacketNumberSpaceAppData && !confirmed {
				continue
			}
			if abandoned[k.path] || n.AmplificationBudgetForPath(k.path) == 0 {
				continue
			}
			require.False(t, n.GetLossDetectionTimeout().IsZero(), "%s: no loss detection timer, but packet %s is outstanding", op, s)
		}
	}

	// advance records that the generator of a path used a packet number, and reports the number.
	advance := func(id protocol.PathID, allowSkip bool) protocol.PacketNumber {
		g := gens[id]
		pn := g.next
		if allowSkip {
			if g.untilSkip == 0 {
				g.skipped = append(g.skipped, pn)
				st.skips++
				pn++
				g.untilSkip = 3 + skipRand.Uint32N(30)
			} else {
				g.untilSkip--
			}
		}
		g.next = pn + 1
		setSkip(id)
		return pn
	}
	// timeout fires the loss detection timer of both handlers.
	timeout := func() {
		t.Helper()
		e1, e2 := o.OnLossDetectionTimeout(now), n.OnLossDetectionTimeout(now)
		require.Equal(t, e1, e2)
		// A probe timeout for application data skips a packet number.
		for _, id := range paths {
			next := oldh.NextPacketNumber(o, id)
			require.Equal(t, next, newh.NextPacketNumber(n, id), "path %d", id)
			if next != gens[id].next {
				pn := advance(id, true)
				require.Equal(t, gens[id].next, next, "path %d", id)
				gens[id].skipped = append(gens[id].skipped, pn)
			}
		}
	}
	send := func(id protocol.PathID, lvl protocol.EncryptionLevel, eliciting, probe, mtu bool) {
		t.Helper()
		sp := lvl.PacketNumberSpace()
		peek1, len1 := o.PeekPacketNumberForPath(id, sp)
		peek2, len2 := n.PeekPacketNumberForPath(id, sp)
		require.Equal(t, peek1, peek2)
		require.Equal(t, len1, len2)
		var p1, p2 protocol.PacketNumber
		if noPathID(id) {
			peek2, len2 = n.PeekPacketNumber(sp)
			require.Equal(t, peek1, peek2)
			require.Equal(t, len1, len2)
			p1, p2 = o.PopPacketNumber(sp), n.PopPacketNumber(sp)
		} else {
			p1, p2 = o.PopPacketNumberForPath(id, sp), n.PopPacketNumberForPath(id, sp)
		}
		require.Equal(t, p1, p2)
		require.Equal(t, peek1, p1)
		// Only application data packet numbers are skipped.
		require.Equal(t, advance(id, sp == protocol.PacketNumberSpaceAppData), p1)

		s := packetName(id, p1)
		var f1 []oldh.Frame
		var f2 []newh.Frame
		var sf1 []oldh.StreamFrame
		var sf2 []newh.StreamFrame
		if eliciting || probe || mtu {
			if r.IntN(4) == 0 && !probe && !mtu {
				sf := &wire.StreamFrame{StreamID: 4, Data: []byte("x")}
				sf1 = []oldh.StreamFrame{{Frame: sf, Handler: hdl{&a, s}}}
				sf2 = []newh.StreamFrame{{Frame: sf, Handler: hdl{&b, s}}}
			} else {
				f1 = []oldh.Frame{{Frame: &wire.PingFrame{}, Handler: hdl{&a, s}}}
				f2 = []newh.Frame{{Frame: &wire.PingFrame{}, Handler: hdl{&b, s}}}
			}
			if !probe && !mtu {
				a.outstanding[s] = key{id, lvl}
				b.outstanding[s] = key{id, lvl}
			}
			if lvl == protocol.Encryption1RTT && !probe && r.IntN(10) == 0 {
				af1, ok1 := o.GetAckFrequencyFrame(protocol.MaxByteCount, protocol.Version1)
				af2, ok2 := n.GetAckFrequencyFrame(protocol.MaxByteCount, protocol.Version1)
				require.Equal(t, ok1, ok2)
				if ok1 {
					require.Equal(t, fmt.Sprintf("%+v", af1.Frame), fmt.Sprintf("%+v", af2.Frame))
					f1 = append(f1, af1)
					f2 = append(f2, af2)
				}
			}
		}
		la := protocol.InvalidPacketNumber
		var a1 []oldh.PathAck
		var a2 []newh.PathAck
		if r.IntN(3) == 0 && lvl != protocol.Encryption0RTT { // 0-RTT packets can't contain ACK frames
			if multipath && lvl == protocol.Encryption1RTT {
				for range 1 + r.IntN(2) {
					q := paths[r.IntN(len(paths))]
					l := protocol.PacketNumber(r.IntN(1000))
					a1 = append(a1, oldh.PathAck{PathID: q, LargestAcked: l})
					a2 = append(a2, newh.PathAck{PathID: q, LargestAcked: l})
				}
			} else {
				la = protocol.PacketNumber(r.IntN(1000))
			}
		}
		size := protocol.ByteCount(100 + r.IntN(1100))
		ecn := protocol.ECNNon
		if lvl == protocol.Encryption1RTT {
			ecn = o.ECNModeForPath(id)
			n.ECNModeForPath(id)
		}
		if len(a1) == 0 && noPathID(id) {
			o.SentPacket(now, p1, la, sf1, f1, lvl, ecn, size, mtu, probe)
			n.SentPacket(now, p1, la, sf2, f2, lvl, ecn, size, mtu, probe)
		} else {
			o.SentPacketForPath(now, p1, la, sf1, f1, lvl, ecn, size, mtu, probe, id, a1...)
			n.SentPacketForPath(now, p1, la, sf2, f2, lvl, ecn, size, mtu, probe, id, a2...)
		}
		k := key{id, lvl}
		sent[k] = append(sent[k], p1)
		if r.IntN(10) < 6 {
			ackable[k] = append(ackable[k], p1)
		}
	}
	// ack reports whether the connection would be closed, because a handler returned an error.
	ack := func(k key) (closed bool) {
		t.Helper()
		pns := ackable[k]
		if len(pns) == 0 {
			return false
		}
		// acknowledge a random subset, sometimes including packets that were acknowledged before or lost
		cut := 1 + r.IntN(len(pns))
		sel := slices.Clone(pns[:cut])
		if r.IntN(4) == 0 && len(sel) > 3 {
			i := r.IntN(len(sel) - 1)
			sel = slices.Delete(sel, i, i+1)
		}
		if r.IntN(20) == 0 { // late ACK of a packet sent earlier
			sel = append(sel, sent[k][r.IntN(len(sent[k]))])
			slices.Sort(sel)
			sel = slices.Compact(sel)
		}
		if r.IntN(3) == 0 {
			sel = sel[len(sel)/2:]
		}
		if os.Getenv("SPURIOUS") == "" {
			sel = slices.DeleteFunc(sel, func(pn protocol.PacketNumber) bool { return lost[packetName(k.path, pn)] })
			if len(sel) == 0 {
				return false
			}
		}
		// an optimistic ACK of a skipped packet number
		var optimistic bool
		if g := gens[k.path]; k.lvl == protocol.Encryption1RTT && len(g.skipped) > 0 && r.IntN(500) == 0 {
			if pn := g.skipped[len(g.skipped)-1]; pn < sel[len(sel)-1] {
				sel = append(sel, pn)
				slices.Sort(sel)
				sel = slices.Compact(sel)
				st.skippedAcked++
				optimistic = true
			}
		}
		var rs []wire.AckRange
		for i := len(sel) - 1; i >= 0; i-- {
			if l := len(rs); l > 0 && rs[l-1].Smallest == sel[i]+1 {
				rs[l-1].Smallest = sel[i]
			} else {
				rs = append(rs, wire.AckRange{Smallest: sel[i], Largest: sel[i]})
			}
		}
		f := &wire.AckFrame{AckRanges: rs, DelayTime: time.Duration(r.IntN(20)) * time.Millisecond}
		if k.lvl == protocol.Encryption1RTT {
			if multipath {
				f.PathID, f.HasPathID = k.path, true
			}
			// Mostly plausible ECN counts, such that ECN validation can succeed, and sometimes CE marks.
			c := ecnCounts[k]
			if c == nil {
				c = &[3]uint64{}
				ecnCounts[k] = c
			}
			newly := uint64(len(sel))
			switch mode := o.ECNModeForPath(k.path); {
			case r.IntN(20) == 0: // the counts don't increase
			case r.IntN(10) == 0:
				c[2] += newly
			case mode == protocol.ECT1:
				c[1] += newly
			default:
				c[0] += newly
			}
			f.ECT0, f.ECT1, f.ECNCE = c[0], c[1], c[2]
		}
		if !slices.Contains(paths, k.path) {
			st.removedAcked++
		}
		x1, e1 := o.ReceivedAck(f, k.lvl, now)
		x2, e2 := n.ReceivedAck(f, k.lvl, now)
		require.Equal(t, e1, e2)
		require.Equal(t, x1, x2)
		// Any other error would end the run early and go unnoticed.
		if e1 != nil {
			require.True(t, optimistic, "unexpected error: %v", e1)
		}
		return e1 != nil
	}
	drop := func(l protocol.EncryptionLevel) {
		o.DropPackets(l, now)
		n.DropPackets(l, now)
		// Dropped packets are neither acknowledged nor declared lost.
		for _, rc := range []*rec{&a, &b} {
			for s, k := range rc.outstanding {
				if k.lvl == l {
					delete(rc.outstanding, s)
				}
			}
		}
		if l == protocol.EncryptionHandshake {
			confirmed = true
		}
	}
	if !handshake {
		o.ReceivedPacket(protocol.EncryptionHandshake, now)
		n.ReceivedPacket(protocol.EncryptionHandshake, now)
		drop(protocol.EncryptionInitial)
		drop(protocol.EncryptionHandshake)
	}
	enable := func() {
		if !multipath || enabled {
			return
		}
		enabled = true
		// The connection sets a factory right before it enables multipath, if OLIA is used.
		if extra.IntN(2) == 0 {
			importState := extra.IntN(4) > 0
			o.SetCongestionControlFactory(controllerFactory(&a, importState))
			n.SetCongestionControlFactory(controllerFactory(&b, importState))
			st.factories++
		}
		o.EnableMultipath(func(id protocol.PathID, pn protocol.PacketNumber) { a.ev = append(a.ev, fmt.Sprint("belowp ", id, pn)) })
		n.EnableMultipath(func(id protocol.PathID, pn protocol.PacketNumber) { b.ev = append(b.ev, fmt.Sprint("belowp ", id, pn)) })
		for id := protocol.PathID(1); id < 4; id++ {
			v := r.IntN(2) == 0 || os.Getenv("LIMIT") == ""
			o.AddPath(id, v)
			n.AddPath(id, v)
			paths = append(paths, id)
			addGenerator(id)
		}
	}
	if !handshake {
		enable()
	}
	if r.IntN(2) == 0 {
		o.EnableAckFrequency()
		n.EnableAckFrequency()
	}
	// A client can receive a Retry before it receives anything else.
	retryAt := -1
	if handshake && pers == protocol.PerspectiveClient && r.IntN(4) == 0 {
		retryAt = 1 + r.IntN(20)
	}
	// A client that resumes a session sends 0-RTT instead of 1-RTT packets, until it learns if the server accepts them.
	zeroRTT := handshake && pers == protocol.PerspectiveClient && extra.IntN(2) == 0
	zeroRTTDecidedAt := 1 + extra.IntN(100)
	if zeroRTT {
		send(0, protocol.EncryptionInitial, true, false, false)
		for range 1 + extra.IntN(10) {
			send(0, protocol.Encryption0RTT, true, false, false)
		}
		cmp("0-RTT")
	}
	var removed []protocol.PathID
	var acked bool
	for i := range steps {
		if zeroRTT && i == zeroRTTDecidedAt {
			zeroRTT = false
			early, oneRTT := key{0, protocol.Encryption0RTT}, key{0, protocol.Encryption1RTT}
			if extra.IntN(2) == 0 {
				// The server acknowledges 0-RTT packets in 1-RTT packets.
				sent[oneRTT] = append(sent[oneRTT], sent[early]...)
				ackable[oneRTT] = append(ackable[oneRTT], ackable[early]...)
				st.zeroRTTAccepted++
			} else {
				drop(protocol.Encryption0RTT)
				st.zeroRTTRejected++
				cmp("0-RTT rejected")
			}
		}
		if r.IntN(3) > 0 {
			now = now.Add(time.Duration(r.IntN(30)) * time.Millisecond)
		} else if r.IntN(20) == 0 {
			now = now.Add(time.Duration(r.IntN(3000)) * time.Millisecond)
		}
		if i == retryAt && !acked && initial {
			o.ResetForRetry(now)
			n.ResetForRetry(now)
			// Packets sent before the Retry are forgotten.
			clear(a.outstanding)
			clear(b.outstanding)
			clear(sent)
			clear(ackable)
			st.retries++
			cmp("retry")
		}
		for range 100 {
			tm := o.GetLossDetectionTimeout()
			if tm.IsZero() || tm.After(now) {
				break
			}
			timeout()
			cmp("timeout")
			switch o.SendMode(now) {
			case oldh.SendPTOInitial:
				require.Equal(t, o.QueueProbePacket(protocol.PacketNumberSpaceInitial), n.QueueProbePacket(protocol.PacketNumberSpaceInitial))
				send(0, protocol.EncryptionInitial, true, false, false)
			case oldh.SendPTOHandshake:
				require.Equal(t, o.QueueProbePacket(protocol.PacketNumberSpaceHandshake), n.QueueProbePacket(protocol.PacketNumberSpaceHandshake))
				send(0, protocol.EncryptionHandshake, true, false, false)
			case oldh.SendPTOAppData:
				for range 2 {
					id, ok := o.NextProbePath()
					id2, ok2 := n.NextProbePath()
					require.Equal(t, id, id2)
					require.Equal(t, ok, ok2)
					if !ok || r.IntN(8) == 0 {
						break
					}
					// QueueProbePacket chooses the path itself, and it has to be the one that needs to send a probe packet.
					if extra.IntN(2) == 0 {
						require.Equal(t, o.QueueProbePacket(protocol.PacketNumberSpaceAppData), n.QueueProbePacket(protocol.PacketNumberSpaceAppData))
					} else {
						require.Equal(t, o.QueueProbePacketForPath(id), n.QueueProbePacketForPath(id))
					}
					send(id, protocol.Encryption1RTT, true, false, false)
				}
			}
			cmp("probe")
		}
		id := paths[r.IntN(len(paths))]
		op := r.IntN(100)
		switch {
		case op < 55:
			lvl := protocol.Encryption1RTT
			if initial && r.IntN(3) > 0 {
				lvl = protocol.EncryptionInitial
				id = 0
			} else if hs && r.IntN(3) > 0 {
				lvl = protocol.EncryptionHandshake
				id = 0
			} else if zeroRTT {
				lvl = protocol.Encryption0RTT
			}
			// no packets are sent on abandoned paths
			if abandoned[id] {
				break
			}
			if o.SendModeForPath(id, now) != oldh.SendAny {
				if noPathID(id) {
					o.ReceivedBytes(1200, now)
					n.ReceivedBytes(1200, now)
				} else {
					o.ReceivedBytesForPath(id, 1200, now)
					n.ReceivedBytesForPath(id, 1200, now)
				}
				break
			}
			oneRTT := lvl == protocol.Encryption1RTT && !hs
			probe := oneRTT && r.IntN(30) == 0
			mtu := oneRTT && !probe && r.IntN(30) == 0
			send(id, lvl, lvl == protocol.Encryption0RTT || r.IntN(5) > 0, probe, mtu)
		case op < 85:
			ks := []key{{id, protocol.Encryption1RTT}}
			if initial {
				ks = append(ks, key{0, protocol.EncryptionInitial})
			}
			if hs {
				ks = append(ks, key{0, protocol.EncryptionHandshake})
			}
			acked = true
			k := ks[r.IntN(len(ks))]
			// PATH_ACK frames for removed paths are ignored.
			if len(removed) > 0 && extra.IntN(10) == 0 {
				k = key{removed[extra.IntN(len(removed))], protocol.Encryption1RTT}
			}
			if ack(k) {
				cmp(fmt.Sprintf("step %d error", i))
				return
			}
		case op < 86 && i > 100 && initial:
			initial = false
			drop(protocol.EncryptionInitial)
		case op < 88 && i > 200 && hs && !initial:
			enable()
			if r.IntN(2) == 0 {
				o.ReceivedPacket(protocol.EncryptionHandshake, now)
				n.ReceivedPacket(protocol.EncryptionHandshake, now)
				hs = false
				drop(protocol.EncryptionHandshake)
			}
		case op == 88:
			size := protocol.ByteCount(1200 + r.IntN(300))
			if multipath && !noPathID(id) {
				o.SetMaxDatagramSizeForPath(id, size)
				n.SetMaxDatagramSizeForPath(id, size)
			} else {
				o.SetMaxDatagramSize(size)
				n.SetMaxDatagramSize(size)
			}
		case op == 89 && enabled:
			o.SetPrimaryPath(id)
			n.SetPrimaryPath(id)
		case op == 90 && !hs && r.IntN(3) == 0:
			if noPathID(id) {
				ecnEnabled := r.IntN(2) == 0
				o.MigratedPath(now, 1200, ecnEnabled)
				n.MigratedPath(now, 1200, ecnEnabled)
			} else {
				o.MigratedPathForPath(id, now, 1200)
				n.MigratedPathForPath(id, now, 1200)
			}
		case op == 91:
			o.SetPathAddressValidated(id, now)
			n.SetPathAddressValidated(id, now)
		case op == 92:
			o.DeclareOutstandingLost(id, now)
			n.DeclareOutstandingLost(id, now)
		case op == 93 && len(paths) > 2 && r.IntN(4) == 0 && id != 0:
			o.RemovePath(id, now)
			n.RemovePath(id, now)
			paths = slices.DeleteFunc(paths, func(p protocol.PathID) bool { return p == id })
			removed = append(removed, id)
		case op == 95 && enabled && id == 0 && extra.IntN(8) == 0:
			// The state of path 0 is kept.
			o.RemovePath(0, now)
			n.RemovePath(0, now)
			abandoned[0] = true
			st.path0Removed++
		case op == 94 && enabled && r.IntN(4) == 0:
			o.AbandonPath(id, now)
			n.AbandonPath(id, now)
			abandoned[id] = true
			st.abandoned++
		}
		cmp(fmt.Sprintf("step %d op %d", i, op))
	}
}

func TestDiff(t *testing.T) {
	oldh.PathProbeTimerFirst = os.Getenv("OLD_TIMER_ORDER") == ""
	seeds := uint64(1000)
	if s, err := strconv.ParseUint(os.Getenv("SEEDS"), 10, 64); err == nil {
		seeds = s
	}
	for _, mp := range []bool{false, true} {
		for _, hs := range []bool{false, true} {
			for _, pers := range []protocol.Perspective{protocol.PerspectiveClient, protocol.PerspectiveServer} {
				t.Run(fmt.Sprintf("multipath=%t handshake=%t %s", mp, hs, pers), func(t *testing.T) {
					t.Parallel()
					var st stats
					for seed := range seeds {
						st.runs++
						if !t.Run(fmt.Sprint(seed), func(t *testing.T) { run(t, seed, pers, mp, hs, &st) }) {
							st.fails++
						}
					}
					t.Logf("limit=%q spurious=%q: %d of %d runs equal; path steps at the minimum window %d, with ECN marking %d; "+
						"skipped packet numbers %d, ACKs of them %d; abandoned paths %d, retries %d; 0-RTT accepted %d, rejected %d; congestion controller factories %d; "+
						"ACKs for removed paths %d, path 0 removed %d",
						os.Getenv("LIMIT"), os.Getenv("SPURIOUS"), st.runs-st.fails, st.runs,
						st.minWindow, st.ecnCapable, st.skips, st.skippedAcked, st.abandoned, st.retries,
						st.zeroRTTAccepted, st.zeroRTTRejected, st.factories, st.removedAcked, st.path0Removed)
					require.NotZero(t, st.skips, "packet number skipping was not exercised")
					if mp {
						require.NotZero(t, st.factories, "the congestion controller factory was not exercised")
						require.NotZero(t, st.removedAcked, "ACKs for removed paths were not exercised")
						require.NotZero(t, st.path0Removed, "the removal of path 0 was not exercised")
					}
					if hs && pers == protocol.PerspectiveClient {
						require.NotZero(t, st.zeroRTTAccepted, "accepted 0-RTT was not exercised")
						require.NotZero(t, st.zeroRTTRejected, "rejected 0-RTT was not exercised")
					}
				})
			}
		}
	}
}
