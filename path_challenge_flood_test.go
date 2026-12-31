package quic

import (
	"context"
	"encoding/binary"
	"net"
	"slices"
	"testing"
	"testing/synctest"
	"time"

	"github.com/AeonDave/mp-quic-go/internal/ackhandler"
	"github.com/AeonDave/mp-quic-go/internal/monotime"
	"github.com/AeonDave/mp-quic-go/internal/protocol"
	"github.com/AeonDave/mp-quic-go/internal/udp"
	"github.com/AeonDave/mp-quic-go/internal/wire"
	"github.com/AeonDave/mp-quic-go/qlog"

	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"
)

// newTestPathChallenges returns n different PATH_CHALLENGE frames.
func newTestPathChallenges(n int) []wire.Frame {
	frames := make([]wire.Frame, 0, n)
	for i := range n {
		f := &wire.PathChallengeFrame{}
		binary.BigEndian.PutUint64(f.Data[:], uint64(i+1))
		frames = append(frames, f)
	}
	return frames
}

func probedBytes(probes []probeCall) protocol.ByteCount {
	var n protocol.ByteCount
	for _, p := range probes {
		n += p.size
	}
	return n
}

// A peer can put more than 100 PATH_CHALLENGE frames into a datagram. They are answered in a single datagram,
// and the datagrams sent in response are limited by the congestion window of the path.
func TestMultipathPathChallengeFlood(t *testing.T) {
	const numChallenges = 130

	testFlood := func(t *testing.T, tc *mpPathTestConn, pathID protocol.PathID) {
		c := tc.conn.Conn
		// the client's address was validated during the handshake
		c.sentPacketHandler.ReceivedPacket(protocol.EncryptionHandshake, monotime.Now())
		remoteAddr := c.pathSendConn(c.mp.paths[pathID]).RemoteAddr()
		receive := func(frames ...wire.Frame) {
			t.Helper()
			_, err := tc.receivePacket(t, pathID, remoteAddr, udp.PacketInfo{}, 1200, frames...)
			require.NoError(t, err)
			require.NoError(t, c.triggerSending(monotime.Now()))
		}

		tc.probes = nil
		receive(newTestPathChallenges(numChallenges)...)
		require.Len(t, tc.probes, 1)
		require.LessOrEqual(t, tc.probes[0].size, protocol.ByteCount(protocol.MinInitialPacketSize))
		_, responses := sentProbeFrames(tc.probes, pathID)
		require.Len(t, responses, maxPathResponsesPerPacket)

		// The peer doesn't acknowledge any packets.
		for range 100 {
			receive(newTestPathChallenges(numChallenges)...)
		}
		cwnd, _, ok := c.sentPacketHandler.PathCongestionState(pathID)
		require.True(t, ok)
		require.Less(t, probedBytes(tc.probes), cwnd+protocol.MinInitialPacketSize)
		require.Greater(t, probedBytes(tc.probes), cwnd/2)

		// The queue is full. A new PATH_CHALLENGE frame is not dropped because of this:
		// once the packets are declared lost, it is answered as well.
		receive(newTestPathChallenges(maxPathResponses - 2*maxPathResponsesPerPacket)...)
		var numQueued int
		for _, frames := range c.mp.paths[pathID].frames {
			numQueued += len(frames)
		}
		require.Equal(t, maxPathResponses, numQueued)
		receive(&wire.PathChallengeFrame{Data: [8]byte{1, 2, 3}})
		time.Sleep(2 * time.Second)
		require.NoError(t, c.sentPacketHandler.OnLossDetectionTimeout(monotime.Now()))
		tc.probes = nil
		receive(&wire.PathChallengeFrame{Data: [8]byte{4, 5, 6}})
		_, responses = sentProbeFrames(tc.probes, pathID)
		require.LessOrEqual(t, len(responses), maxPathResponses)
		require.Equal(t, []*wire.PathResponseFrame{{Data: [8]byte{1, 2, 3}}, {Data: [8]byte{4, 5, 6}}}, responses[len(responses)-2:])
		require.Empty(t, c.mp.paths[pathID].frames)
	}

	for _, pers := range []protocol.Perspective{protocol.PerspectiveClient, protocol.PerspectiveServer} {
		t.Run("active path, "+pers.String(), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				testFlood(t, newMPPathTestConn(t, pers, 3, 3), 0)
			})
		})
	}

	// The client doesn't apply the anti-amplification limit to the paths it opens.
	t.Run("path that is being validated", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			tc := newMPPathTestConn(t, protocol.PerspectiveClient, 3, 3)
			c := tc.conn.Conn
			require.NoError(t, c.peerConnIDs.Add(newTestPathNewConnectionIDFrame(1, 0)))
			errChan := probeMultipathPath(t.Context(), tc.newTestPath(newMockPathConn(tc.mockCtrl, tc.remoteAddr, udp.Capabilities{})))
			require.NoError(t, c.handleMultipathEvents(monotime.Now()))
			require.NoError(t, c.triggerSending(monotime.Now()))
			testFlood(t, tc, 1)
			require.Equal(t, mpPathValidating, c.mp.paths[1].state)
			requireProbeBlocked(t, errChan)
		})
	})
}

// A PATH_RESPONSE is only delayed if the path is constrained by congestion control (section 8.2.2 of RFC 9000).
func TestMultipathPathResponseCongestionLimited(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		tc := newMPPathTestConn(t, protocol.PerspectiveServer, 3, 3)
		c := tc.conn.Conn
		// the client's address was validated during the handshake
		c.sentPacketHandler.ReceivedPacket(protocol.EncryptionHandshake, monotime.Now())
		var pns []protocol.PacketNumber
		for c.sentPacketHandler.SendModeForPath(0, monotime.Now()) != ackhandler.SendAck {
			p := tc.packPacket(0, []ackhandler.Frame{{Frame: &wire.PingFrame{}}}, 1200, false)
			pns = append(pns, p.PacketNumber)
			c.registerPackedShortHeaderPacket(p, protocol.ECNNon, monotime.Now())
		}

		_, err := tc.receivePacket(t, 0, tc.remoteAddr, udp.PacketInfo{}, 1200, &wire.PathChallengeFrame{Data: [8]byte{1}})
		require.NoError(t, err)
		require.NoError(t, c.triggerSending(monotime.Now()))
		require.Empty(t, tc.probes)

		// A PATH_CHALLENGE is not congestion controlled. It is sent without the PATH_RESPONSE.
		c.mp.paths[0].challengeDue = true
		require.NoError(t, c.triggerSending(monotime.Now()))
		require.Len(t, tc.probes, 1)
		challenges, responses := sentProbeFrames(tc.probes, 0)
		require.Len(t, challenges, 1)
		require.Empty(t, responses)
		tc.probes = nil

		// some packet numbers might have been skipped
		ack := &wire.AckFrame{HasPathID: true}
		for _, pn := range slices.Backward(pns) {
			if l := len(ack.AckRanges); l > 0 && ack.AckRanges[l-1].Smallest == pn+1 {
				ack.AckRanges[l-1].Smallest = pn
			} else {
				ack.AckRanges = append(ack.AckRanges, wire.AckRange{Smallest: pn, Largest: pn})
			}
		}
		time.Sleep(10 * time.Millisecond)
		_, err = tc.receivePacket(t, 0, tc.remoteAddr, udp.PacketInfo{}, 1200, ack)
		require.NoError(t, err)
		require.NoError(t, c.triggerSending(monotime.Now()))
		_, responses = sentProbeFrames(tc.probes, 0)
		require.Equal(t, []*wire.PathResponseFrame{{Data: [8]byte{1}}}, responses)
	})
}

// A PATH_RESPONSE is not delayed by the pacer.
func TestMultipathPathResponsePacingLimited(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		tc := newMPPathTestConn(t, protocol.PerspectiveServer, 3, 3)
		c := tc.conn.Conn
		// the client's address was validated during the handshake
		c.sentPacketHandler.ReceivedPacket(protocol.EncryptionHandshake, monotime.Now())
		c.rttStats.UpdateRTT(time.Second, 0)
		for c.sentPacketHandler.SendModeForPath(0, monotime.Now()) == ackhandler.SendAny {
			c.registerPackedShortHeaderPacket(tc.packPacket(0, []ackhandler.Frame{{Frame: &wire.PingFrame{}}}, 1200, false), protocol.ECNNon, monotime.Now())
		}
		require.Equal(t, ackhandler.SendPacingLimited, c.sentPacketHandler.SendModeForPath(0, monotime.Now()))

		_, err := tc.receivePacket(t, 0, tc.remoteAddr, udp.PacketInfo{}, 1200, &wire.PathChallengeFrame{Data: [8]byte{1}})
		require.NoError(t, err)
		require.NoError(t, c.triggerSending(monotime.Now()))
		_, responses := sentProbeFrames(tc.probes, 0)
		require.Equal(t, []*wire.PathResponseFrame{{Data: [8]byte{1}}}, responses)
	})
}

// After a path migrated, the previous address of the client might be spoofed by an attacker.
// The packets sent in response to a datagram received from it are limited to 3 times the size of that datagram,
// or 1200 bytes for small datagrams.
func TestMultipathPathChallengeFloodFromPreviousAddress(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		tc := newMPPathTestConn(t, protocol.PerspectiveServer, 3, 3)
		c := tc.conn.Conn
		prevAddr := &net.UDPAddr{IP: net.IPv4(1, 2, 3, 5), Port: 5678}
		pathConn := tc.acceptMigratingServerPath(t, prevAddr)
		newAddr := &net.UDPAddr{IP: net.IPv4(5, 6, 7, 8), Port: 9999}
		var written protocol.ByteCount
		pathConn.EXPECT().WriteTo(gomock.Any(), gomock.Any(), udp.PacketInfo{}).DoAndReturn(func(b []byte, _ net.Addr, _ udp.PacketInfo) error {
			written += protocol.ByteCount(len(b))
			return nil
		}).AnyTimes()
		_, err := tc.receivePacket(t, 1, newAddr, udp.PacketInfo{}, 1200, &wire.PingFrame{})
		require.NoError(t, err)
		challenges, _ := sentProbeFrames(tc.probes, 1)
		require.Len(t, challenges, 1)
		_, err = tc.receivePacket(t, 1, newAddr, udp.PacketInfo{}, 1200, &wire.PathResponseFrame{Data: challenges[0].Data}, &wire.PingFrame{})
		require.NoError(t, err)
		require.Equal(t, newAddr, pathConn.RemoteAddr())
		require.NoError(t, c.triggerSending(monotime.Now()))

		written = 0
		_, err = tc.receivePacket(t, 1, prevAddr, udp.PacketInfo{}, 1200, newTestPathChallenges(120)...)
		require.NoError(t, err)
		require.NotZero(t, written)
		require.LessOrEqual(t, written, protocol.ByteCount(3*1200))

		// a PATH_CHALLENGE in a small datagram is answered in a datagram of 1200 bytes
		written = 0
		_, err = tc.receivePacket(t, 1, prevAddr, udp.PacketInfo{}, 100, newTestPathChallenges(10)...)
		require.NoError(t, err)
		require.Equal(t, protocol.ByteCount(protocol.MinInitialPacketSize), written)

		// The total number of bytes is limited as well, if the packets are not acknowledged.
		written = 0
		for range 100 {
			_, err = tc.receivePacket(t, 1, prevAddr, udp.PacketInfo{}, 1200, newTestPathChallenges(120)...)
			require.NoError(t, err)
		}
		cwnd, _, ok := c.sentPacketHandler.PathCongestionState(1)
		require.True(t, ok)
		require.LessOrEqual(t, written, cwnd)
		require.False(t, c.sentPacketHandler.CanSendPathProbe(1))

		// The limit doesn't prevent the server from validating another address of the client.
		tc.probes = nil
		_, err = tc.receivePacket(t, 1, &net.UDPAddr{IP: net.IPv4(5, 6, 7, 9), Port: 9999}, udp.PacketInfo{}, 1200, &wire.PingFrame{})
		require.NoError(t, err)
		challenges, _ = sentProbeFrames(tc.probes, 1)
		require.Len(t, challenges, 1)
	})
}

// Without IETF Multipath QUIC, the packets sent in response to PATH_CHALLENGE frames received from another address than
// the client's current address are limited to the congestion window, if they are not acknowledged.
// The limit doesn't apply to the PATH_CHALLENGE frames that the server sends.
func TestPathChallengeFloodFromOtherAddress(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		mockCtrl := gomock.NewController(t)
		unpacker := NewMockUnpacker(mockCtrl)
		tc := newServerTestConnection(t, mockCtrl, nil, false,
			connectionOptHandshakeConfirmed(),
			connectionOptSender(&recordingSendQueue{}),
			connectionOptUnpacker(unpacker),
		)
		c := tc.conn.Conn
		require.NoError(t, c.handleTransportParameters(&wire.TransportParameters{MaxUDPPayloadSize: 1456, InitialSourceConnectionID: protocol.ZeroLengthConnectionID}))
		// the client's address was validated during the handshake
		c.sentPacketHandler.ReceivedPacket(protocol.EncryptionHandshake, monotime.Now())
		var challenges, responses int
		tc.packer.EXPECT().PackPathProbePacket(gomock.Any(), gomock.Any(), gomock.Any(), protocol.Version1, protocol.PathID(0)).DoAndReturn(
			func(_ protocol.ConnectionID, frames []ackhandler.Frame, maxSize protocol.ByteCount, _ protocol.Version, _ protocol.PathID) (shortHeaderPacket, *udp.PacketBuffer, error) {
				var size protocol.ByteCount
				for _, f := range frames {
					size += f.Frame.Length(protocol.Version1)
				}
				if size > maxSize-50 {
					return shortHeaderPacket{}, nil, errNothingToPack
				}
				for _, f := range frames {
					switch f.Frame.(type) {
					case *wire.PathChallengeFrame:
						challenges++
					case *wire.PathResponseFrame:
						responses++
					}
				}
				buf := udp.GetPacketBuffer()
				buf.Data = append(buf.Data, make([]byte, protocol.MinInitialPacketSize)...)
				return newTestProbePacket(c, frames), buf, nil
			},
		).AnyTimes()
		tc.sendConn.EXPECT().WriteTo(gomock.Any(), gomock.Any(), gomock.Any()).AnyTimes()
		var pn protocol.PacketNumber
		receive := func(remoteAddr net.Addr, frames ...wire.Frame) {
			t.Helper()
			pn++
			require.True(t, receiveTestPacketWithSize(t, c, unpacker, remoteAddr, udp.PacketInfo{}, pn, 1200, frames...))
		}

		addr := &net.UDPAddr{IP: net.IPv4(5, 6, 7, 8), Port: 9999}
		for range 100 {
			receive(addr, newTestPathChallenges(100)...)
		}
		require.Equal(t, 1, challenges)
		cwnd, _, ok := c.sentPacketHandler.PathCongestionState(0)
		require.True(t, ok)
		require.LessOrEqual(t, responses, 100*int(cwnd/protocol.MinInitialPacketSize+1))
		require.NotZero(t, responses)
		require.False(t, c.sentPacketHandler.CanSendPathProbe(0))

		receive(&net.UDPAddr{IP: net.IPv4(5, 6, 7, 9), Port: 9999}, &wire.PingFrame{})
		require.Equal(t, 2, challenges)
	})
}

// Without IETF Multipath QUIC, the PATH_CHALLENGE frames of a packet are answered in a single packet as well.
func TestPathChallengeFlood(t *testing.T) {
	for _, tt := range []struct {
		name             string
		withoutMultipath bool
	}{
		{name: "without multipath", withoutMultipath: true},
		{name: "IETF Multipath QUIC"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				p := newMultipathPathTestPair(t, multipathPathTestOpts{withoutMultipath: tt.withoutMultipath})
				// The client only accepts PATH_RESPONSE frames once a path was added.
				_, err := p.client.AddPath(p.clientTr2)
				require.NoError(t, err)

				for _, f := range newTestPathChallenges(130) {
					p.client.framer.QueueControlFrameWithHandler(f, emptyHandler{})
				}
				p.client.scheduleSending()
				time.Sleep(time.Second)
				synctest.Wait()

				var challengePackets, responsePackets, challenges, responses int
				for _, ev := range p.clientEvents.Events(qlog.PacketSent{}) {
					ps := ev.(qlog.PacketSent)
					if hasFrame[*qlog.PathChallengeFrame](ps) {
						challengePackets++
					}
					for _, f := range ps.Frames {
						if _, ok := f.Frame.(*qlog.PathChallengeFrame); ok {
							challenges++
						}
					}
				}
				for _, ev := range p.serverEvents.Events(qlog.PacketSent{}) {
					ps := ev.(qlog.PacketSent)
					if hasFrame[*qlog.PathResponseFrame](ps) {
						responsePackets++
						require.GreaterOrEqual(t, ps.Raw.Length, protocol.MinInitialPacketSize)
					}
					for _, f := range ps.Frames {
						if _, ok := f.Frame.(*qlog.PathResponseFrame); ok {
							responses++
						}
					}
				}
				require.Equal(t, 130, challenges)
				require.Equal(t, 1, challengePackets)
				require.Equal(t, 1, responsePackets)
				require.Equal(t, maxPathResponsesPerPacket, responses)
				require.NoError(t, context.Cause(p.client.Context()))
			})
		})
	}
}
