package http3

import (
	"bytes"
	"context"
	"io"
	"math"
	"os"
	"testing"
	"time"

	quic "github.com/AeonDave/mp-quic-go"
	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"
)

// A stream that ends in the middle of a frame is a connection error of type H3_FRAME_ERROR
// (section 7.1 of RFC 9114).
func TestStreamTruncatedFrame(t *testing.T) {
	t.Run("DATA frame", func(t *testing.T) {
		b := (&dataFrame{Length: 6}).Append(nil)
		testStreamTruncatedFrame(t, append(b, []byte("foo")...), "foo")
	})
	t.Run("frame header", func(t *testing.T) {
		b := (&dataFrame{Length: 3}).Append(nil)
		b = append(b, []byte("foo")...)
		b = append(b, 0) // the type of the next frame, but no length
		testStreamTruncatedFrame(t, b, "foo")
	})
	t.Run("trailers", func(t *testing.T) {
		b := (&dataFrame{Length: 3}).Append(nil)
		b = append(b, []byte("foo")...)
		b = (&headersFrame{Length: 10}).Append(b)
		testStreamTruncatedFrame(t, append(b, 1, 2, 3), "foo")
	})
}

func testStreamTruncatedFrame(t *testing.T, data []byte, expected string) {
	buf := bytes.NewBuffer(data)
	mockCtrl := gomock.NewController(t)
	qstr := NewMockDatagramStream(mockCtrl)
	qstr.EXPECT().StreamID().Return(quic.StreamID(42)).AnyTimes()
	qstr.EXPECT().Read(gomock.Any()).DoAndReturn(buf.Read).AnyTimes()
	clientConn, serverConn := newConnPair(t)

	str := newStream(
		qstr,
		newRawConn(clientConn, false, math.MaxInt, nil, nopControlStrHandler, nil, nil),
		nil,
		nil,
	)
	b, err := io.ReadAll(str)
	require.ErrorIs(t, err, io.ErrUnexpectedEOF)
	require.Equal(t, expected, string(b))

	select {
	case <-serverConn.Context().Done():
		var appErr *quic.ApplicationError
		require.ErrorAs(t, context.Cause(serverConn.Context()), &appErr)
		require.Equal(t, quic.ApplicationErrorCode(ErrCodeFrameError), appErr.ErrorCode)
	case <-time.After(time.Second):
		t.Fatal("timeout")
	}
}

// If a write failed, the last frame might be incomplete, so the stream is reset instead of being closed
// (section 7.1 of RFC 9114).
func TestStreamResetAfterIncompleteWrite(t *testing.T) {
	t.Run("successful writes", func(t *testing.T) {
		mockCtrl := gomock.NewController(t)
		qstr := NewMockDatagramStream(mockCtrl)
		qstr.EXPECT().StreamID().Return(quic.StreamID(42)).AnyTimes()
		qstr.EXPECT().Write(gomock.Any()).DoAndReturn(func(b []byte) (int, error) { return len(b), nil }).Times(2)
		qstr.EXPECT().Close()
		str := newStream(qstr, nil, nil, nil)
		_, err := str.Write([]byte("foobar"))
		require.NoError(t, err)
		require.NoError(t, str.Close())
	})

	t.Run("failed write", func(t *testing.T) {
		mockCtrl := gomock.NewController(t)
		qstr := NewMockDatagramStream(mockCtrl)
		qstr.EXPECT().StreamID().Return(quic.StreamID(42)).AnyTimes()
		gomock.InOrder(
			qstr.EXPECT().Write(gomock.Any()).DoAndReturn(func(b []byte) (int, error) { return len(b), nil }),
			qstr.EXPECT().Write(gomock.Any()).Return(3, os.ErrDeadlineExceeded),
		)
		qstr.EXPECT().CancelWrite(quic.StreamErrorCode(ErrCodeRequestCanceled))
		str := newStream(qstr, nil, nil, nil)
		n, err := str.Write([]byte("foobar"))
		require.ErrorIs(t, err, os.ErrDeadlineExceeded)
		require.Equal(t, 3, n)
		require.ErrorContains(t, str.Close(), "stream reset")
	})

	t.Run("failed write that is completed later", func(t *testing.T) {
		mockCtrl := gomock.NewController(t)
		qstr := NewMockDatagramStream(mockCtrl)
		qstr.EXPECT().StreamID().Return(quic.StreamID(42)).AnyTimes()
		gomock.InOrder(
			qstr.EXPECT().Write(gomock.Any()).DoAndReturn(func(b []byte) (int, error) { return len(b), nil }),
			qstr.EXPECT().Write([]byte("foobar")).Return(3, os.ErrDeadlineExceeded),
			qstr.EXPECT().Write([]byte("b")).Return(1, nil),
			qstr.EXPECT().CancelWrite(quic.StreamErrorCode(ErrCodeRequestCanceled)),
			qstr.EXPECT().Write([]byte("ar")).Return(2, nil),
			qstr.EXPECT().Close(),
		)
		str := newStream(qstr, nil, nil, nil)
		_, err := str.Write([]byte("foobar"))
		require.ErrorIs(t, err, os.ErrDeadlineExceeded)
		// the frame is still incomplete
		_, err = str.Write([]byte("b"))
		require.NoError(t, err)
		require.ErrorContains(t, str.Close(), "stream reset")
		// now the frame is complete
		_, err = str.Write([]byte("ar"))
		require.NoError(t, err)
		require.NoError(t, str.Close())
	})
}
