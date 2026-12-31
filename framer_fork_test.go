package quic

import (
	"encoding/binary"
	"testing"

	"github.com/AeonDave/mp-quic-go/internal/ackhandler"
	"github.com/AeonDave/mp-quic-go/internal/monotime"
	"github.com/AeonDave/mp-quic-go/internal/protocol"
	"github.com/AeonDave/mp-quic-go/internal/wire"
	"github.com/stretchr/testify/require"
)

// QueueControlFrame is used for frames that the framer doesn't track itself, e.g. raw extension frames.
func TestFramerControlFrameQueue(t *testing.T) {
	framer := newTestFramer()
	f1 := &wire.MaxPathIDFrame{MaximumPathID: 1}
	f2 := &wire.MaxPathIDFrame{MaximumPathID: 2}
	framer.QueueControlFrame(f1)
	framer.QueueControlFrameWithHandler(f2, emptyHandler{})
	require.True(t, framer.HasData())
	require.False(t, framer.HasRetransmission())
	frames, l := framer.AppendControlFrames(nil, protocol.MaxByteCount, monotime.Now(), protocol.Version1)
	require.Len(t, frames, 2)
	require.Equal(t, f1.Length(protocol.Version1)+f2.Length(protocol.Version1), l)
	require.False(t, framer.HasData())
	for _, f := range frames {
		f.Handler.OnLost(f.Frame)
	}

	// only the frame queued without a handler is queued again
	require.True(t, framer.HasRetransmission())
	frames, _ = framer.AppendControlFrames(nil, protocol.MaxByteCount, monotime.Now(), protocol.Version1)
	require.Len(t, frames, 1)
	require.Equal(t, f1, frames[0].Frame)
	require.False(t, framer.HasRetransmission())
	require.False(t, framer.HasData())

	// a lost frame that the framer tracks itself
	framer.QueueHandshakeDone()
	require.False(t, framer.HasRetransmission())
	frames, _ = framer.AppendControlFrames(nil, protocol.MaxByteCount, monotime.Now(), protocol.Version1)
	require.Len(t, frames, 1)
	frames[0].Handler.OnLost(frames[0].Frame)
	require.True(t, framer.HasRetransmission())
}

func TestFramerControlFrameSizing(t *testing.T) {
	const maxSize = protocol.ByteCount(1000)
	bf := &wire.DataBlockedFrame{MaximumData: 0x1337}
	bfLen := bf.Length(protocol.Version1)

	framer := newTestFramer()
	numFrames := int(maxSize / bfLen) // max number of frames that fit into maxSize
	for range numFrames + 1 {
		framer.QueueControlFrame(bf)
	}
	frames, length := framer.AppendControlFrames(nil, maxSize, monotime.Now(), protocol.Version1)
	require.Len(t, frames, numFrames)
	require.Greater(t, length, maxSize-bfLen)
	require.LessOrEqual(t, length, maxSize)
	require.True(t, framer.HasData())
	// now make sure that the last frame is also added
	frames, length = framer.AppendControlFrames(nil, maxSize, monotime.Now(), protocol.Version1)
	require.Len(t, frames, 1)
	require.Equal(t, bfLen, length)
	require.False(t, framer.HasData())
}

func TestFramerDetectsFrameDoS(t *testing.T) {
	framer := newTestFramer()
	for range maxControlFrames {
		framer.QueueControlFrame(&wire.PingFrame{})
	}
	require.False(t, framer.QueuedTooManyControlFrames())
	require.Len(t, framer.controlFrames, maxControlFrames)
	framer.QueueControlFrame(&wire.PingFrame{})
	require.True(t, framer.QueuedTooManyControlFrames())
	require.Len(t, framer.controlFrames, maxControlFrames)
}

// The PATH_RESPONSE frames that are sent don't count towards the limit anymore.
func TestFramerPathResponseLimitAfterSending(t *testing.T) {
	framer := newTestFramerWithFlowController(newConnectionFlowController(0, 0, nil, nil, nil))
	for i := range 3 * maxPathResponses {
		f := &wire.PathResponseFrame{}
		binary.BigEndian.PutUint64(f.Data[:], uint64(i))
		framer.QueuePathResponse(f)
		frames, _ := framer.AppendControlFrames(nil, protocol.MaxByteCount, monotime.Now(), protocol.Version1)
		require.Equal(t, []ackhandler.Frame{{Frame: f}}, frames)
		require.False(t, framer.HasData())
	}
}

// If the PATH_RESPONSE frames sent in response to a packet don't fit into a packet,
// the remaining ones are sent in the next packet.
func TestFramerSplitsPathResponses(t *testing.T) {
	framer := newTestFramerWithFlowController(newConnectionFlowController(0, 0, nil, nil, nil))
	f1 := &wire.PathResponseFrame{Data: [8]byte{1}}
	f2 := &wire.PathResponseFrame{Data: [8]byte{2}}
	f3 := &wire.PathResponseFrame{Data: [8]byte{3}}
	framer.QueuePathResponse(f1, f2, f3)
	frameLen := f1.Length(protocol.Version1)
	frames, length := framer.AppendControlFrames(nil, 3*frameLen-1, monotime.Now(), protocol.Version1)
	require.Equal(t, []ackhandler.Frame{{Frame: f1}, {Frame: f2}}, frames)
	require.Equal(t, 2*frameLen, length)
	require.True(t, framer.HasData())
	frames, length = framer.AppendControlFrames(nil, 3*frameLen-1, monotime.Now(), protocol.Version1)
	require.Equal(t, []ackhandler.Frame{{Frame: f3}}, frames)
	require.Equal(t, frameLen, length)
	require.False(t, framer.HasData())
}
