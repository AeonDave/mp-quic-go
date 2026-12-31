package quic

import (
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/AeonDave/mp-quic-go/internal/monotime"
	"github.com/AeonDave/mp-quic-go/internal/protocol"
	"github.com/AeonDave/mp-quic-go/internal/udp"
	"github.com/AeonDave/mp-quic-go/internal/utils"
	"github.com/AeonDave/mp-quic-go/internal/wire"

	"github.com/stretchr/testify/require"
)

// Packets received on different local addresses belong to different 4-tuples.
// SwitchToTuple returns the ID of the 4-tuple that the path switched to.
func TestTupleManagerTuples(t *testing.T) {
	connIDs := []protocol.ConnectionID{
		protocol.ParseConnectionID([]byte{1, 2, 3, 4, 5, 6, 7, 8}),
		protocol.ParseConnectionID([]byte{2, 3, 4, 5, 6, 7, 8, 9}),
		protocol.ParseConnectionID([]byte{3, 4, 5, 6, 7, 8, 9, 0}),
	}
	var retiredConnIDs []protocol.ConnectionID
	m := newTupleManager(
		func(id pathID) (protocol.ConnectionID, bool) { return connIDs[id], true },
		func(id pathID) { retiredConnIDs = append(retiredConnIDs, connIDs[id]) },
		func() time.Duration { return time.Second },
		utils.DefaultLogger,
	)
	now := monotime.Now()
	remoteAddr := &net.UDPAddr{IP: net.IPv4(1, 2, 3, 4), Port: 1000}
	local1 := netip.MustParseAddr("10.0.0.1")
	local2 := netip.MustParseAddr("10.0.0.2")

	connID, frames, shouldSwitch := m.HandlePacketOnTuple(remoteAddr, udp.PacketInfo{Addr: local1}, now, nil, true)
	require.Equal(t, connIDs[0], connID)
	require.Len(t, frames, 1)
	require.False(t, shouldSwitch)
	challenge1 := frames[0].Frame.(*wire.PathChallengeFrame)
	// the same remote address, received on another local address
	connID, frames, shouldSwitch = m.HandlePacketOnTuple(remoteAddr, udp.PacketInfo{Addr: local2}, now, nil, true)
	require.Equal(t, connIDs[1], connID)
	require.Len(t, frames, 1)
	require.False(t, shouldSwitch)
	// the first 4-tuple is known
	connID, frames, _ = m.HandlePacketOnTuple(remoteAddr, udp.PacketInfo{Addr: local1}, now, nil, true)
	require.Zero(t, connID)
	require.Empty(t, frames)

	m.HandlePathResponseFrame(&wire.PathResponseFrame{Data: challenge1.Data})
	_, _, shouldSwitch = m.HandlePacketOnTuple(remoteAddr, udp.PacketInfo{Addr: local1}, now, nil, true)
	require.True(t, shouldSwitch)
	id, ok := m.SwitchToTuple(remoteAddr, local1)
	require.True(t, ok)
	require.Equal(t, pathID(0), id)
	require.Equal(t, []protocol.ConnectionID{connIDs[1]}, retiredConnIDs)
	_, ok = m.SwitchToTuple(remoteAddr, local1)
	require.False(t, ok)
}

// TupleID returns the ID that HandlePacketOnTuple assigns to a new 4-tuple.
func TestTupleManagerTupleID(t *testing.T) {
	var haveConnID bool
	m := newTupleManager(
		func(id pathID) (protocol.ConnectionID, bool) {
			return protocol.ParseConnectionID([]byte{byte(id)}), haveConnID
		},
		func(pathID) {},
		func() time.Duration { return time.Second },
		utils.DefaultLogger,
	)
	addr1 := &net.UDPAddr{IP: net.IPv4(1, 2, 3, 4), Port: 1000}
	addr2 := &net.UDPAddr{IP: net.IPv4(1, 2, 3, 4), Port: 1001}
	local1 := netip.MustParseAddr("10.0.0.1")
	local2 := netip.MustParseAddr("10.0.0.2")
	check := func(addr net.Addr, local netip.Addr, expected pathID, expectedNew bool) {
		t.Helper()
		id, isNew := m.TupleID(addr, local)
		require.Equal(t, expected, id)
		require.Equal(t, expectedNew, isNew)
	}

	// no state is created for the 4-tuple as long as no connection ID is available
	check(addr1, local1, 0, true)
	m.HandlePacketOnTuple(addr1, udp.PacketInfo{Addr: local1}, monotime.Now(), nil, true)
	check(addr1, local1, 0, false)
	check(addr1, local2, 0, true)
	check(addr2, local2, 0, true)
	haveConnID = true
	m.HandlePacketOnTuple(addr2, udp.PacketInfo{Addr: local2}, monotime.Now(), nil, true)
	check(addr2, local2, 0, false)
	check(addr1, local1, 1, true)
	check(addr2, local2, 0, false)
	check(addr1, local1, 1, false)
	// the previous 4-tuple takes the next ID
	require.Equal(t, pathID(1), m.AddPreviousTuple(addr2, udp.PacketInfo{Addr: local1}, monotime.Now()))
	check(addr2, local1, 1, false)
	check(addr1, local1, 2, true)
}

// If the PATH_CHALLENGE wasn't sent in a datagram of at least 1200 bytes, the PATH_RESPONSE only validates
// the peer's address. A second PATH_CHALLENGE validates the path MTU (section 8.2.1 of RFC 9000).
func TestTupleManagerChallengeNotExpanded(t *testing.T) {
	connIDs := []protocol.ConnectionID{
		protocol.ParseConnectionID([]byte{1, 2, 3, 4, 5, 6, 7, 8}),
		protocol.ParseConnectionID([]byte{2, 3, 4, 5, 6, 7, 8, 9}),
	}
	var retiredConnIDs []protocol.ConnectionID
	m := newTupleManager(
		func(id pathID) (protocol.ConnectionID, bool) { return connIDs[id], true },
		func(id pathID) { retiredConnIDs = append(retiredConnIDs, connIDs[id]) },
		func() time.Duration { return time.Second },
		utils.DefaultLogger,
	)
	now := monotime.Now()
	remoteAddr := &net.UDPAddr{IP: net.IPv4(1, 2, 3, 4), Port: 1000}
	info := udp.PacketInfo{Addr: netip.MustParseAddr("10.0.0.1")}
	connID, frames, _ := m.HandlePacketOnTuple(remoteAddr, info, now, nil, true)
	require.Equal(t, connIDs[0], connID)
	require.Len(t, frames, 1)
	challenge := frames[0].Frame.(*wire.PathChallengeFrame)
	m.ChallengeNotExpanded(challenge.Data)
	require.False(t, m.AddrValidated(remoteAddr, info.Addr))
	_, _, _, _, ok := m.PopDueChallenge(now)
	require.False(t, ok)

	m.HandlePathResponseFrame(&wire.PathResponseFrame{Data: challenge.Data})
	require.True(t, m.AddrValidated(remoteAddr, info.Addr))
	require.False(t, m.AddrValidated(remoteAddr, netip.MustParseAddr("10.0.0.2")))
	_, _, shouldSwitch := m.HandlePacketOnTuple(remoteAddr, info, now, nil, true)
	require.False(t, shouldSwitch)
	// the second PATH_CHALLENGE uses the same connection ID, and is only returned once
	connID, addr, sendInfo, f, ok := m.PopDueChallenge(now)
	require.True(t, ok)
	require.Equal(t, connIDs[0], connID)
	require.Equal(t, remoteAddr, addr)
	require.Equal(t, info, sendInfo)
	mtuChallenge := f.Frame.(*wire.PathChallengeFrame)
	require.NotEqual(t, challenge.Data, mtuChallenge.Data)
	_, _, _, _, ok = m.PopDueChallenge(now)
	require.False(t, ok)
	// a repeated response to the first PATH_CHALLENGE doesn't validate the 4-tuple
	m.HandlePathResponseFrame(&wire.PathResponseFrame{Data: challenge.Data})
	_, _, shouldSwitch = m.HandlePacketOnTuple(remoteAddr, info, now, nil, true)
	require.False(t, shouldSwitch)
	// losing the first PATH_CHALLENGE doesn't matter anymore
	frames[0].Handler.OnLost(challenge)
	require.Empty(t, retiredConnIDs)

	m.HandlePathResponseFrame(&wire.PathResponseFrame{Data: mtuChallenge.Data})
	_, _, shouldSwitch = m.HandlePacketOnTuple(remoteAddr, info, now, nil, true)
	require.True(t, shouldSwitch)
}

// After switching to another 4-tuple, the previously active 4-tuple is validated (section 9.3.3 of RFC 9000).
// Its address was validated before.
func TestTupleManagerPreviousTuple(t *testing.T) {
	connIDs := []protocol.ConnectionID{
		protocol.ParseConnectionID([]byte{1, 2, 3, 4, 5, 6, 7, 8}),
		protocol.ParseConnectionID([]byte{2, 3, 4, 5, 6, 7, 8, 9}),
		protocol.ParseConnectionID([]byte{3, 4, 5, 6, 7, 8, 9, 0}),
	}
	var retiredConnIDs []protocol.ConnectionID
	m := newTupleManager(
		func(id pathID) (protocol.ConnectionID, bool) {
			if int(id) >= len(connIDs) {
				return protocol.ConnectionID{}, false
			}
			return connIDs[id], true
		},
		func(id pathID) {
			// no connection ID was used for this 4-tuple
			if int(id) >= len(connIDs) {
				return
			}
			retiredConnIDs = append(retiredConnIDs, connIDs[id])
		},
		func() time.Duration { return time.Second },
		utils.DefaultLogger,
	)
	now := monotime.Now()
	newAddr := &net.UDPAddr{IP: net.IPv4(1, 2, 3, 4), Port: 1000}
	prevAddr := &net.UDPAddr{IP: net.IPv4(1, 2, 3, 4), Port: 2000}
	prevInfo := udp.PacketInfo{Addr: netip.MustParseAddr("10.0.0.1"), IfIndex: 42}
	_, frames, _ := m.HandlePacketOnTuple(newAddr, udp.PacketInfo{}, now, nil, true)
	require.Len(t, frames, 1)
	m.HandlePathResponseFrame(&wire.PathResponseFrame{Data: frames[0].Frame.(*wire.PathChallengeFrame).Data})
	_, _, shouldSwitch := m.HandlePacketOnTuple(newAddr, udp.PacketInfo{}, now, nil, true)
	require.True(t, shouldSwitch)
	id, ok := m.SwitchToTuple(newAddr, netip.Addr{})
	require.True(t, ok)
	require.Equal(t, pathID(0), id)

	prevID := m.AddPreviousTuple(prevAddr, prevInfo, now)
	require.Equal(t, pathID(1), prevID)
	require.True(t, m.AddrValidated(prevAddr, prevInfo.Addr))
	connID, addr, info, f, ok := m.PopDueChallenge(now)
	require.True(t, ok)
	require.Equal(t, connIDs[1], connID)
	require.Equal(t, prevAddr, addr)
	require.Equal(t, prevInfo, info)
	challenge := f.Frame.(*wire.PathChallengeFrame)
	_, _, _, _, ok = m.PopDueChallenge(now)
	require.False(t, ok)
	// a non-probing packet received on the previous 4-tuple only switches back after the validation succeeded
	_, frames, shouldSwitch = m.HandlePacketOnTuple(prevAddr, prevInfo, now, nil, true)
	require.Empty(t, frames)
	require.False(t, shouldSwitch)
	m.HandlePathResponseFrame(&wire.PathResponseFrame{Data: challenge.Data})
	_, _, shouldSwitch = m.HandlePacketOnTuple(prevAddr, prevInfo, now, nil, true)
	require.True(t, shouldSwitch)
	id, ok = m.SwitchToTuple(prevAddr, prevInfo.Addr)
	require.True(t, ok)
	require.Equal(t, prevID, id)
	require.Empty(t, retiredConnIDs)

	// if the validation fails, the connection ID is retired
	prevID = m.AddPreviousTuple(newAddr, udp.PacketInfo{}, now)
	_, _, _, f, ok = m.PopDueChallenge(now)
	require.True(t, ok)
	f.Handler.OnLost(f.Frame)
	require.Equal(t, []protocol.ConnectionID{connIDs[prevID]}, retiredConnIDs)
	require.False(t, m.AddrValidated(newAddr, netip.Addr{}))

	// if no connection ID is available, the previous 4-tuple is not validated
	m.AddPreviousTuple(newAddr, udp.PacketInfo{}, now)
	_, _, _, _, ok = m.PopDueChallenge(now)
	require.False(t, ok)
	require.False(t, m.AddrValidated(newAddr, netip.Addr{}))
}

// A PATH_CHALLENGE received on a known 4-tuple is answered (section 8.2.2 of RFC 9000),
// even if the maximum number of 4-tuples is being validated. No other 4-tuple is evicted.
func TestTupleManagerChallengeOnKnownTuple(t *testing.T) {
	var connIDs []protocol.ConnectionID
	for i := range maxTuplesPerPath {
		connIDs = append(connIDs, protocol.ParseConnectionID([]byte{byte(i), 1, 2, 3, 4, 5, 6, 7}))
	}
	var retiredConnIDs []protocol.ConnectionID
	m := newTupleManager(
		func(id pathID) (protocol.ConnectionID, bool) { return connIDs[id], true },
		func(id pathID) { retiredConnIDs = append(retiredConnIDs, connIDs[id]) },
		func() time.Duration { return time.Hour }, // no PATH_CHALLENGE is sent again in this test
		utils.DefaultLogger,
	)
	now := monotime.Now()
	remoteAddr := &net.UDPAddr{IP: net.IPv4(1, 2, 3, 4), Port: 1000}
	// the 4-tuples only differ in the local address
	var infos []udp.PacketInfo
	for i := range maxTuplesPerPath {
		info := udp.PacketInfo{Addr: netip.AddrFrom4([4]byte{10, 0, 0, byte(i + 1)})}
		infos = append(infos, info)
		connID, frames, _ := m.HandlePacketOnTuple(remoteAddr, info, now, nil, false)
		require.Equal(t, connIDs[i], connID)
		require.Len(t, frames, 1)
	}
	connID, frames, _ := m.HandlePacketOnTuple(
		remoteAddr,
		infos[1],
		now,
		&wire.PathChallengeFrame{Data: [8]byte{1, 2, 3, 4, 5, 6, 7, 8}},
		false,
	)
	require.Equal(t, connIDs[1], connID)
	require.Len(t, frames, 1)
	require.Equal(t, &wire.PathResponseFrame{Data: [8]byte{1, 2, 3, 4, 5, 6, 7, 8}}, frames[0].Frame)

	// The first 4-tuple didn't receive a packet for pathTimeout.
	// Answering a PATH_CHALLENGE on another known 4-tuple doesn't evict it.
	now = now.Add(pathTimeout)
	connID, frames, _ = m.HandlePacketOnTuple(
		remoteAddr,
		infos[2],
		now,
		&wire.PathChallengeFrame{Data: [8]byte{8, 7, 6, 5, 4, 3, 2, 1}},
		false,
	)
	require.Equal(t, connIDs[2], connID)
	require.Len(t, frames, 1)
	require.Equal(t, &wire.PathResponseFrame{Data: [8]byte{8, 7, 6, 5, 4, 3, 2, 1}}, frames[0].Frame)
	require.Empty(t, retiredConnIDs)
	// the first 4-tuple is still known
	connID, frames, _ = m.HandlePacketOnTuple(remoteAddr, infos[0], now, nil, false)
	require.Zero(t, connID)
	require.Empty(t, frames)
}

// Losing a PATH_CHALLENGE doesn't remove the 4-tuple, and doesn't reset the backoff.
func TestTupleManagerPathChallengeLost(t *testing.T) {
	const pto = 100 * time.Millisecond
	connID := protocol.ParseConnectionID([]byte{1, 2, 3, 4, 5, 6, 7, 8})
	m := newTupleManager(
		func(id pathID) (protocol.ConnectionID, bool) {
			require.Zero(t, id)
			return connID, true
		},
		func(id pathID) { t.Fatalf("unexpected retirement of connection ID %d", id) },
		func() time.Duration { return pto },
		utils.DefaultLogger,
	)
	remoteAddr := &net.UDPAddr{IP: net.IPv4(1, 2, 3, 4), Port: 1000}
	info := udp.PacketInfo{Addr: netip.MustParseAddr("10.0.0.1")}
	now := monotime.Now()

	_, frames, _ := m.HandlePacketOnTuple(remoteAddr, info, now, nil, true)
	require.Len(t, frames, 1)
	firstChallenge := frames[0].Frame.(*wire.PathChallengeFrame)
	frames[0].Handler.OnLost(firstChallenge)
	for i := range 6 {
		_, frames, _ = m.HandlePacketOnTuple(remoteAddr, info, now.Add(pto<<i-time.Nanosecond), nil, true)
		require.Empty(t, frames)
		now = now.Add(pto << i)
		c, frames, _ := m.HandlePacketOnTuple(remoteAddr, info, now, nil, true)
		require.Equal(t, connID, c)
		require.Len(t, frames, 1)
		require.IsType(t, &wire.PathChallengeFrame{}, frames[0].Frame)
		frames[0].Handler.OnLost(frames[0].Frame)
	}

	// The response to a PATH_CHALLENGE that was declared lost validates the 4-tuple.
	m.HandlePathResponseFrame(&wire.PathResponseFrame{Data: firstChallenge.Data})
	_, frames, shouldSwitch := m.HandlePacketOnTuple(remoteAddr, info, now, nil, true)
	require.Empty(t, frames)
	require.True(t, shouldSwitch)
}

// If the second PATH_CHALLENGE, which validates the path MTU, is lost, the address stays validated,
// and another PATH_CHALLENGE is sent after the PTO.
func TestTupleManagerChallengeNotExpandedLost(t *testing.T) {
	const pto = 100 * time.Millisecond
	connID := protocol.ParseConnectionID([]byte{1, 2, 3, 4, 5, 6, 7, 8})
	m := newTupleManager(
		func(id pathID) (protocol.ConnectionID, bool) { return connID, true },
		func(id pathID) { t.Fatalf("unexpected retirement of connection ID %d", id) },
		func() time.Duration { return pto },
		utils.DefaultLogger,
	)
	remoteAddr := &net.UDPAddr{IP: net.IPv4(1, 2, 3, 4), Port: 1000}
	info := udp.PacketInfo{Addr: netip.MustParseAddr("10.0.0.1")}
	now := monotime.Now()

	_, frames, _ := m.HandlePacketOnTuple(remoteAddr, info, now, nil, true)
	require.Len(t, frames, 1)
	challenge := frames[0].Frame.(*wire.PathChallengeFrame)
	m.ChallengeNotExpanded(challenge.Data)
	m.HandlePathResponseFrame(&wire.PathResponseFrame{Data: challenge.Data})
	_, _, _, f, ok := m.PopDueChallenge(now)
	require.True(t, ok)
	f.Handler.OnLost(f.Frame)
	require.True(t, m.AddrValidated(remoteAddr, info.Addr))

	_, frames, shouldSwitch := m.HandlePacketOnTuple(remoteAddr, info, now.Add(pto-time.Nanosecond), nil, true)
	require.Empty(t, frames)
	require.False(t, shouldSwitch)
	_, frames, shouldSwitch = m.HandlePacketOnTuple(remoteAddr, info, now.Add(pto), nil, true)
	require.Len(t, frames, 1)
	require.False(t, shouldSwitch)
	m.HandlePathResponseFrame(&wire.PathResponseFrame{Data: frames[0].Frame.(*wire.PathChallengeFrame).Data})
	_, _, shouldSwitch = m.HandlePacketOnTuple(remoteAddr, info, now.Add(pto), nil, true)
	require.True(t, shouldSwitch)
}

// If no connection ID is available for a new 4-tuple, the least recently used 4-tuple is evicted, but only if
// no packet was received from it for pathTimeout. Retiring its connection ID makes the client provide a new one.
// Until the client had the time to do that, no other 4-tuple is evicted.
func TestTupleManagerEvictionWithoutConnectionID(t *testing.T) {
	const pto = 100 * time.Millisecond
	numConnIDs := 2 // fewer than maxTuplesPerPath
	inUse := make(map[pathID]protocol.ConnectionID)
	var retired []pathID
	m := newTupleManager(
		func(id pathID) (protocol.ConnectionID, bool) {
			if connID, ok := inUse[id]; ok {
				return connID, true
			}
			if numConnIDs == 0 {
				return protocol.ConnectionID{}, false
			}
			numConnIDs--
			inUse[id] = protocol.ParseConnectionID([]byte{1, 2, 3, byte(id)})
			return inUse[id], true
		},
		func(id pathID) {
			delete(inUse, id)
			retired = append(retired, id)
		},
		func() time.Duration { return pto },
		utils.DefaultLogger,
	)
	addr := func(port int) net.Addr { return &net.UDPAddr{IP: net.IPv4(1, 2, 3, 4), Port: port} }
	start := monotime.Now()
	for i := range 2 {
		_, frames, _ := m.HandlePacketOnTuple(addr(i), udp.PacketInfo{}, start, nil, true)
		require.Len(t, frames, 1)
	}

	// the 4-tuples are not idle for long enough
	_, frames, _ := m.HandlePacketOnTuple(addr(2), udp.PacketInfo{}, start.Add(pathTimeout-time.Nanosecond), nil, true)
	require.Empty(t, frames)
	require.Empty(t, retired)

	// both 4-tuples are idle, but only one of them is evicted
	now := start.Add(pathTimeout)
	for _, d := range []time.Duration{0, 0, pto - time.Nanosecond} {
		_, frames, _ = m.HandlePacketOnTuple(addr(2), udp.PacketInfo{}, now.Add(d), nil, true)
		require.Empty(t, frames)
		require.Equal(t, []pathID{0}, retired)
	}

	// the client provides a new connection ID
	numConnIDs++
	connID, frames, _ := m.HandlePacketOnTuple(addr(2), udp.PacketInfo{}, now, nil, true)
	require.Equal(t, inUse[2], connID)
	require.Len(t, frames, 1)
	require.Equal(t, []pathID{0}, retired)

	// The connection ID is needed for yet another 4-tuple.
	_, frames, _ = m.HandlePacketOnTuple(addr(3), udp.PacketInfo{}, now.Add(pto), nil, true)
	require.Empty(t, frames)
	require.Equal(t, []pathID{0, 1}, retired)
}

// The packet containing the PATH_CHALLENGE is acknowledged, but the PATH_RESPONSE is lost.
// Packets received from the 4-tuple trigger another PATH_CHALLENGE after a PTO of the path,
// with exponential backoff.
func TestTupleManagerRetryPathChallenge(t *testing.T) {
	const pto = 100 * time.Millisecond
	connID := protocol.ParseConnectionID([]byte{1, 2, 3, 4, 5, 6, 7, 8})
	m := newTupleManager(
		func(id pathID) (protocol.ConnectionID, bool) { return connID, true },
		func(id pathID) { t.Fatalf("unexpected retirement of connection ID %d", id) },
		func() time.Duration { return pto },
		utils.DefaultLogger,
	)
	remoteAddr := &net.UDPAddr{IP: net.IPv4(1, 2, 3, 4), Port: 1000}
	info := udp.PacketInfo{Addr: netip.MustParseAddr("10.0.0.1")}
	start := monotime.Now()

	_, frames, _ := m.HandlePacketOnTuple(remoteAddr, info, start, nil, true)
	require.Len(t, frames, 1)
	frames[0].Handler.OnAcked(frames[0].Frame)
	challenges := [][8]byte{frames[0].Frame.(*wire.PathChallengeFrame).Data}

	_, frames, shouldSwitch := m.HandlePacketOnTuple(remoteAddr, info, start.Add(pto-time.Nanosecond), nil, true)
	require.Empty(t, frames)
	require.False(t, shouldSwitch)

	sendTime := start
	for i := 1; i < 10; i++ {
		backoff := pto << (i - 1)
		_, frames, _ = m.HandlePacketOnTuple(remoteAddr, info, sendTime.Add(backoff-time.Nanosecond), nil, true)
		require.Empty(t, frames)
		sendTime = sendTime.Add(backoff)
		c, frames, _ := m.HandlePacketOnTuple(remoteAddr, info, sendTime, nil, true)
		require.Equal(t, connID, c)
		require.Len(t, frames, 1)
		data := frames[0].Frame.(*wire.PathChallengeFrame).Data
		require.NotContains(t, challenges, data)
		challenges = append(challenges, data)
	}

	// a response to any of the PATH_CHALLENGEs validates the 4-tuple
	m.HandlePathResponseFrame(&wire.PathResponseFrame{Data: challenges[1]})
	_, frames, shouldSwitch = m.HandlePacketOnTuple(remoteAddr, info, sendTime.Add(time.Hour), nil, true)
	require.Empty(t, frames)
	require.True(t, shouldSwitch)
}
