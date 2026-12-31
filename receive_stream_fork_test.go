package quic

import (
	"testing"

	"github.com/AeonDave/mp-quic-go/internal/monotime"
	"github.com/AeonDave/mp-quic-go/internal/qerr"
	"github.com/AeonDave/mp-quic-go/internal/wire"
	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"
)

// Section 5.2 of draft-ietf-quic-reliable-stream-reset-11:
// the error code must not change in subsequent RESET_STREAM_AT and RESET_STREAM frames.
func TestReceiveStreamResetStreamAtErrorCodeChange(t *testing.T) {
	for _, tc := range []struct {
		name          string
		first, second *wire.ResetStreamFrame
		expectErr     bool
	}{
		{
			name:      "RESET_STREAM_AT, then RESET_STREAM",
			first:     &wire.ResetStreamFrame{StreamID: 42, ErrorCode: 1, FinalSize: 10, ReliableSize: 6},
			second:    &wire.ResetStreamFrame{StreamID: 42, ErrorCode: 2, FinalSize: 10},
			expectErr: true,
		},
		{
			name:      "RESET_STREAM_AT, then RESET_STREAM_AT",
			first:     &wire.ResetStreamFrame{StreamID: 42, ErrorCode: 1, FinalSize: 10, ReliableSize: 6},
			second:    &wire.ResetStreamFrame{StreamID: 42, ErrorCode: 2, FinalSize: 10, ReliableSize: 3},
			expectErr: true,
		},
		{
			name:      "RESET_STREAM, then RESET_STREAM_AT",
			first:     &wire.ResetStreamFrame{StreamID: 42, ErrorCode: 1, FinalSize: 10},
			second:    &wire.ResetStreamFrame{StreamID: 42, ErrorCode: 2, FinalSize: 10, ReliableSize: 3},
			expectErr: true,
		},
		{
			// RFC 9000 doesn't require the error code of RESET_STREAM frames to stay the same
			name:   "RESET_STREAM, then RESET_STREAM",
			first:  &wire.ResetStreamFrame{StreamID: 42, ErrorCode: 1, FinalSize: 10},
			second: &wire.ResetStreamFrame{StreamID: 42, ErrorCode: 2, FinalSize: 10},
		},
		{
			name:   "same error code",
			first:  &wire.ResetStreamFrame{StreamID: 42, ErrorCode: 1, FinalSize: 10, ReliableSize: 6},
			second: &wire.ResetStreamFrame{StreamID: 42, ErrorCode: 1, FinalSize: 10},
		},
		// A RESET_STREAM_AT frame with a reliable size of 0 is a RESET_STREAM_AT frame as well
		// (section 5.2 of draft-ietf-quic-reliable-stream-reset-11).
		{
			name:      "RESET_STREAM_AT with reliable size 0, then RESET_STREAM",
			first:     &wire.ResetStreamFrame{StreamID: 42, ErrorCode: 1, FinalSize: 10, IsResetStreamAt: true},
			second:    &wire.ResetStreamFrame{StreamID: 42, ErrorCode: 2, FinalSize: 10},
			expectErr: true,
		},
		{
			name:      "RESET_STREAM, then RESET_STREAM_AT with reliable size 0",
			first:     &wire.ResetStreamFrame{StreamID: 42, ErrorCode: 1, FinalSize: 10},
			second:    &wire.ResetStreamFrame{StreamID: 42, ErrorCode: 2, FinalSize: 10, IsResetStreamAt: true},
			expectErr: true,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for _, cancelRead := range []bool{false, true} {
				mockCtrl := gomock.NewController(t)
				mockSender := NewMockStreamSender(mockCtrl)
				mockSender.EXPECT().onHasStreamControlFrame(gomock.Any(), gomock.Any()).AnyTimes()
				mockSender.EXPECT().onStreamCompleted(gomock.Any()).AnyTimes()
				str := newReceiveStream(42, mockSender, newTestStreamFlowController(42))
				if cancelRead {
					str.CancelRead(1234)
				}

				require.NoError(t, str.handleResetStreamFrame(tc.first, monotime.Now()))
				err := str.handleResetStreamFrame(tc.second, monotime.Now())
				if !tc.expectErr {
					require.NoError(t, err)
					continue
				}
				var transportErr *qerr.TransportError
				require.ErrorAs(t, err, &transportErr)
				require.Equal(t, qerr.StreamStateError, transportErr.ErrorCode)
			}
		})
	}
}

// Section 5.2 of draft-ietf-quic-reliable-stream-reset-11:
// increases of the reliable size are ignored, also when the stream was cancelled locally before.
func TestReceiveStreamResetStreamAtReliableSizeIncrease(t *testing.T) {
	for _, cancelRead := range []bool{false, true} {
		mockCtrl := gomock.NewController(t)
		mockSender := NewMockStreamSender(mockCtrl)
		mockSender.EXPECT().onHasStreamControlFrame(gomock.Any(), gomock.Any()).AnyTimes()
		mockSender.EXPECT().onStreamCompleted(gomock.Any()).AnyTimes()
		str := newReceiveStream(42, mockSender, newTestStreamFlowController(42))
		if cancelRead {
			str.CancelRead(1234)
		}

		require.NoError(t, str.handleResetStreamFrame(&wire.ResetStreamFrame{StreamID: 42, ErrorCode: 1, FinalSize: 10, ReliableSize: 6}, monotime.Now()))
		require.NoError(t, str.handleResetStreamFrame(&wire.ResetStreamFrame{StreamID: 42, ErrorCode: 1, FinalSize: 10}, monotime.Now()))
		require.NoError(t, str.handleResetStreamFrame(&wire.ResetStreamFrame{StreamID: 42, ErrorCode: 1, FinalSize: 10, ReliableSize: 6}, monotime.Now()))
		require.Zero(t, str.reliableSize)
	}
}

// Section 5.2 of draft-ietf-quic-reliable-stream-reset-11:
// a change of the final size is a FINAL_SIZE_ERROR.
func TestReceiveStreamResetStreamAtFinalSizeChange(t *testing.T) {
	mockCtrl := gomock.NewController(t)
	mockSender := NewMockStreamSender(mockCtrl)
	str := newReceiveStream(42, mockSender, newTestStreamFlowController(42))

	require.NoError(t, str.handleResetStreamFrame(&wire.ResetStreamFrame{StreamID: 42, ErrorCode: 1, FinalSize: 10, ReliableSize: 6}, monotime.Now()))
	err := str.handleResetStreamFrame(&wire.ResetStreamFrame{StreamID: 42, ErrorCode: 1, FinalSize: 11, ReliableSize: 6}, monotime.Now())
	var transportErr *qerr.TransportError
	require.ErrorAs(t, err, &transportErr)
	require.Equal(t, qerr.FinalSizeError, transportErr.ErrorCode)
	err = str.handleStreamFrame(&wire.StreamFrame{StreamID: 42, Offset: 6, Data: []byte("foobar"), Fin: true}, monotime.Now())
	require.ErrorAs(t, err, &transportErr)
	require.Equal(t, qerr.FinalSizeError, transportErr.ErrorCode)
}
