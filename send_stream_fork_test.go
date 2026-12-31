package quic

import (
	"context"
	"testing"

	"github.com/AeonDave/mp-quic-go/internal/monotime"
	"github.com/AeonDave/mp-quic-go/internal/protocol"
	"github.com/AeonDave/mp-quic-go/internal/wire"
	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"
)

// resendLimit says how much of the data of a STREAM frame may be sent again, in a copy that the stream doesn't track.
// mayReportBlocked says if STREAM_DATA_BLOCKED frames may be sent.
// Neither is allowed after the stream was reset (section 3.3 of RFC 9000),
// except for the data below the reliable size of a RESET_STREAM_AT frame.
func TestSendStreamResendLimit(t *testing.T) {
	mockCtrl := gomock.NewController(t)
	mockSender := NewMockStreamSender(mockCtrl)
	mockSender.EXPECT().supportsResetStreamAt().Return(true).AnyTimes()
	str := newSendStream(context.Background(), 1337, mockSender, newTestStreamFlowControllerWithSendWindow(1337, protocol.MaxByteCount))

	mockSender.EXPECT().onHasStreamData(protocol.StreamID(1337), str).Times(2)
	_, err := str.Write([]byte("foobar"))
	require.NoError(t, err)
	str.SetReliableBoundary()
	_, err = str.Write([]byte("baz"))
	require.NoError(t, err)
	f, _, _ := str.popStreamFrame(protocol.MaxByteCount, protocol.Version1)
	require.NotNil(t, f.Frame)
	handler, ok := f.Handler.(*sendStreamAckHandler)
	require.True(t, ok)
	end, ok := handler.resendLimit(f.Frame)
	require.True(t, ok)
	require.Equal(t, protocol.ByteCount(9), end)
	require.True(t, str.mayReportBlocked())

	// RESET_STREAM_AT: only the first 6 bytes are sent again
	mockSender.EXPECT().onHasStreamControlFrame(protocol.StreamID(1337), str)
	str.CancelWrite(42)
	end, ok = handler.resendLimit(f.Frame)
	require.True(t, ok)
	require.Equal(t, protocol.ByteCount(6), end)
	_, ok = handler.resendLimit(&wire.StreamFrame{StreamID: 1337, Offset: 6, Data: []byte("baz")})
	require.False(t, ok)
	require.False(t, str.mayReportBlocked())

	// STOP_SENDING: the stream is reset with a RESET_STREAM frame
	mockSender.EXPECT().onHasStreamControlFrame(protocol.StreamID(1337), str)
	str.handleStopSendingFrame(&wire.StopSendingFrame{StreamID: 1337, ErrorCode: 42})
	_, ok = handler.resendLimit(f.Frame)
	require.False(t, ok)
}

// Once all data was acknowledged, nothing is sent for a stream anymore (section 3.3 of RFC 9000).
func TestSendStreamResendLimitCompleted(t *testing.T) {
	mockCtrl := gomock.NewController(t)
	mockSender := NewMockStreamSender(mockCtrl)
	mockSender.EXPECT().supportsResetStreamAt().Return(true).AnyTimes()
	str := newSendStream(context.Background(), 1337, mockSender, newTestStreamFlowControllerWithSendWindow(1337, protocol.MaxByteCount))

	mockSender.EXPECT().onHasStreamData(protocol.StreamID(1337), str).Times(2)
	_, err := str.Write([]byte("foobar"))
	require.NoError(t, err)
	require.NoError(t, str.Close())
	f, _, _ := str.popStreamFrame(protocol.MaxByteCount, protocol.Version1)
	require.NotNil(t, f.Frame)
	require.True(t, f.Frame.Fin)
	sent := &wire.StreamFrame{StreamID: 1337, Data: []byte("foobar"), Fin: true}
	handler := f.Handler.(*sendStreamAckHandler)
	end, ok := handler.resendLimit(sent)
	require.True(t, ok)
	require.Equal(t, protocol.ByteCount(6), end)
	require.True(t, str.mayReportBlocked())

	mockSender.EXPECT().onStreamCompleted(protocol.StreamID(1337))
	f.Handler.OnAcked(f.Frame)
	_, ok = handler.resendLimit(sent)
	require.False(t, ok)
	require.False(t, str.mayReportBlocked())
}

// The final size of a RESET_STREAM_AT frame is subject to flow control (section 4 of
// draft-ietf-quic-reliable-stream-reset-11). Data below the reliable size that wasn't sent yet
// consumes flow control credit when the stream is cancelled.
func TestSendStreamResetStreamAtReservesFlowControlCredit(t *testing.T) {
	const streamID protocol.StreamID = 1337
	mockCtrl := gomock.NewController(t)
	fc := newTestStreamFlowControllerWithSendWindow(streamID, 10)
	mockSender := NewMockStreamSender(mockCtrl)
	mockSender.EXPECT().supportsResetStreamAt().Return(true).AnyTimes()
	str := newSendStream(context.Background(), streamID, mockSender, fc)

	mockSender.EXPECT().onHasStreamData(streamID, str).Times(2)
	_, err := str.Write([]byte("foobar"))
	require.NoError(t, err)
	str.SetReliableBoundary()
	_, err = str.Write([]byte("baz"))
	require.NoError(t, err)
	require.Equal(t, protocol.ByteCount(10), fc.SendWindowSize())

	mockSender.EXPECT().onHasStreamControlFrame(streamID, str)
	str.CancelWrite(42)
	require.Equal(t, protocol.ByteCount(4), fc.SendWindowSize())
	cf, ok, _ := str.getControlFrame(protocol.MaxByteCount, monotime.Now(), protocol.Version1)
	require.True(t, ok)
	require.Equal(t, &wire.ResetStreamFrame{StreamID: streamID, FinalSize: 6, ErrorCode: 42, ReliableSize: 6}, cf.Frame)

	// the data doesn't consume flow control credit again
	f, blocked, state := str.popStreamFrame(protocol.MaxByteCount, protocol.Version1)
	require.Nil(t, blocked.Frame)
	require.Equal(t, sendStateIdle, state)
	require.Equal(t, []byte("foobar"), f.Frame.Data)
	require.Equal(t, protocol.ByteCount(4), fc.SendWindowSize())

	cf.Handler.OnAcked(cf.Frame)
	mockSender.EXPECT().onStreamCompleted(streamID)
	f.Handler.OnAcked(f.Frame)
}

// If the flow control credit doesn't suffice to send the data below the reliable size,
// the RESET_STREAM_AT frame is only sent once the peer increased the limit.
func TestSendStreamResetStreamAtFlowControlBlocked(t *testing.T) {
	t.Run("last STREAM frame acknowledged", func(t *testing.T) {
		testSendStreamResetStreamAtFlowControlBlocked(t, false)
	})
	t.Run("last STREAM frame lost", func(t *testing.T) {
		testSendStreamResetStreamAtFlowControlBlocked(t, true)
	})
}

func testSendStreamResetStreamAtFlowControlBlocked(t *testing.T, loseLastFrame bool) {
	const streamID protocol.StreamID = 1337
	mockCtrl := gomock.NewController(t)
	fc := newTestStreamFlowControllerWithSendWindow(streamID, 4)
	mockSender := NewMockStreamSender(mockCtrl)
	mockSender.EXPECT().supportsResetStreamAt().Return(true).AnyTimes()
	str := newSendStream(context.Background(), streamID, mockSender, fc)

	mockSender.EXPECT().onHasStreamData(streamID, str)
	_, err := str.Write([]byte("foobar"))
	require.NoError(t, err)
	str.SetReliableBoundary()

	// the RESET_STREAM_AT frame stays queued: its final size would exceed the flow control limit
	mockSender.EXPECT().onHasStreamControlFrame(streamID, str)
	str.CancelWrite(42)
	require.True(t, mockCtrl.Satisfied())
	_, ok, hasMore := str.getControlFrame(protocol.MaxByteCount, monotime.Now(), protocol.Version1)
	require.False(t, ok)
	require.True(t, hasMore)

	f1, blocked, state := str.popStreamFrame(protocol.MaxByteCount, protocol.Version1)
	require.Equal(t, []byte("foob"), f1.Frame.Data)
	require.Equal(t, &wire.StreamDataBlockedFrame{StreamID: streamID, MaximumStreamData: 4}, blocked.Frame)
	require.Equal(t, sendStateIdle, state)
	f1.Handler.OnAcked(f1.Frame)
	_, ok, hasMore = str.getControlFrame(protocol.MaxByteCount, monotime.Now(), protocol.Version1)
	require.False(t, ok)
	require.True(t, hasMore)
	require.True(t, mockCtrl.Satisfied())

	mockSender.EXPECT().onHasStreamData(streamID, str)
	str.updateSendWindow(100)
	f2, _, state := str.popStreamFrame(protocol.MaxByteCount, protocol.Version1)
	require.Equal(t, []byte("ar"), f2.Frame.Data)
	require.Equal(t, sendStateIdle, state)
	require.Equal(t, protocol.ByteCount(100-6), fc.SendWindowSize())

	if loseLastFrame {
		mockSender.EXPECT().onHasStreamRetransmission(streamID, str)
		f2.Handler.OnLost(f2.Frame)
	} else {
		f2.Handler.OnAcked(f2.Frame)
	}
	require.True(t, mockCtrl.Satisfied())
	// the RESET_STREAM_AT frame can be sent now, and doesn't consume flow control credit again
	cf, ok, hasMore := str.getControlFrame(protocol.MaxByteCount, monotime.Now(), protocol.Version1)
	require.True(t, ok)
	require.False(t, hasMore)
	require.Equal(t, &wire.ResetStreamFrame{StreamID: streamID, FinalSize: 6, ErrorCode: 42, ReliableSize: 6}, cf.Frame)
	require.Equal(t, protocol.ByteCount(100-6), fc.SendWindowSize())

	if loseLastFrame {
		retransmission, _ := str.popRetransmissionFrame(protocol.MaxByteCount, protocol.Version1)
		require.Equal(t, []byte("ar"), retransmission.Frame.Data)
		cf.Handler.OnAcked(cf.Frame)
		mockSender.EXPECT().onStreamCompleted(streamID)
		retransmission.Handler.OnAcked(retransmission.Frame)
	} else {
		mockSender.EXPECT().onStreamCompleted(streamID)
		cf.Handler.OnAcked(cf.Frame)
	}
}

// A STOP_SENDING frame received while the RESET_STREAM_AT frame is held back results in a RESET_STREAM frame
// with the final size of the data sent so far.
func TestSendStreamResetStreamAtFlowControlBlockedStopSending(t *testing.T) {
	const streamID protocol.StreamID = 1337
	mockCtrl := gomock.NewController(t)
	fc := newTestStreamFlowControllerWithSendWindow(streamID, 4)
	mockSender := NewMockStreamSender(mockCtrl)
	mockSender.EXPECT().supportsResetStreamAt().Return(true).AnyTimes()
	str := newSendStream(context.Background(), streamID, mockSender, fc)

	mockSender.EXPECT().onHasStreamData(streamID, str)
	_, err := str.Write([]byte("foobar"))
	require.NoError(t, err)
	str.SetReliableBoundary()
	mockSender.EXPECT().onHasStreamControlFrame(streamID, str)
	str.CancelWrite(42)

	f, _, _ := str.popStreamFrame(protocol.MaxByteCount, protocol.Version1)
	require.Equal(t, []byte("foob"), f.Frame.Data)

	mockSender.EXPECT().onHasStreamControlFrame(streamID, str)
	str.handleStopSendingFrame(&wire.StopSendingFrame{StreamID: streamID, ErrorCode: 1234})
	cf, ok, _ := str.getControlFrame(protocol.MaxByteCount, monotime.Now(), protocol.Version1)
	require.True(t, ok)
	require.Equal(t, &wire.ResetStreamFrame{StreamID: streamID, FinalSize: 4, ErrorCode: 42}, cf.Frame)
	_, ok, _ = str.getControlFrame(protocol.MaxByteCount, monotime.Now(), protocol.Version1)
	require.False(t, ok)

	// the STREAM frame doesn't need to be retransmitted, and doesn't cause another frame to be queued
	f.Handler.OnLost(f.Frame)
	mockSender.EXPECT().onStreamCompleted(streamID)
	cf.Handler.OnAcked(cf.Frame)
}

// The final size must not change after a RESET_STREAM_AT frame was sent (section 5.2 of
// draft-ietf-quic-reliable-stream-reset-11), also if the frame's final size includes data that was trimmed to the
// reliable size.
func TestSendStreamResetStreamAtStopSendingKeepsFinalSize(t *testing.T) {
	const streamID protocol.StreamID = 1337
	mockCtrl := gomock.NewController(t)
	fc := newTestStreamFlowControllerWithSendWindow(streamID, 100)
	mockSender := NewMockStreamSender(mockCtrl)
	mockSender.EXPECT().supportsResetStreamAt().Return(true).AnyTimes()
	str := newSendStream(context.Background(), streamID, mockSender, fc)

	mockSender.EXPECT().onHasStreamData(streamID, str).Times(2)
	_, err := str.Write([]byte("foobar"))
	require.NoError(t, err)
	str.SetReliableBoundary()
	// reserves flow control credit for all 9 bytes
	require.NoError(t, str.TryWriteAll([]byte("baz")))

	mockSender.EXPECT().onHasStreamControlFrame(streamID, str)
	str.CancelWrite(42)
	cf1, ok, _ := str.getControlFrame(protocol.MaxByteCount, monotime.Now(), protocol.Version1)
	require.True(t, ok)
	require.Equal(t, &wire.ResetStreamFrame{StreamID: streamID, FinalSize: 9, ErrorCode: 42, ReliableSize: 6}, cf1.Frame)

	mockSender.EXPECT().onHasStreamControlFrame(streamID, str)
	str.handleStopSendingFrame(&wire.StopSendingFrame{StreamID: streamID, ErrorCode: 1234})
	cf2, ok, _ := str.getControlFrame(protocol.MaxByteCount, monotime.Now(), protocol.Version1)
	require.True(t, ok)
	require.Equal(t, &wire.ResetStreamFrame{StreamID: streamID, FinalSize: 9, ErrorCode: 42}, cf2.Frame)
}
