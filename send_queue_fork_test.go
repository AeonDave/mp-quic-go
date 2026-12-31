package quic

import (
	"errors"
	"testing"
	"testing/synctest"

	"github.com/AeonDave/mp-quic-go/internal/protocol"
	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"
)

// Packets passed to SendOnConn are written using the given sendConn.
// Errors on this sendConn are passed to the error handler, and don't stop the queue.
func TestSendQueueSendOnConn(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		mockCtrl := gomock.NewController(t)
		c := NewMockSendConn(mockCtrl)
		pathConn := NewMockSendConn(mockCtrl)
		type connError struct {
			conn sendConn
			err  error
		}
		var errs []connError
		q := newSendQueue(c, func(conn sendConn, err error) { errs = append(errs, connError{conn: conn, err: err}) })
		errChan := make(chan error, 1)
		go func() { errChan <- q.Run() }()

		writeErr := errors.New("network unreachable")
		gomock.InOrder(
			pathConn.EXPECT().Write([]byte("foo"), uint16(0), protocol.ECT0).Return(writeErr),
			pathConn.EXPECT().Write([]byte("bar"), uint16(3), protocol.ECNNon),
			c.EXPECT().Write([]byte("baz"), uint16(0), protocol.ECNNon),
		)
		q.SendOnConn(getPacketWithContents([]byte("foo")), 0, protocol.ECT0, pathConn)
		q.SendOnConn(getPacketWithContents([]byte("bar")), 3, protocol.ECNNon, pathConn)
		q.Send(getPacketWithContents([]byte("baz")), 0, protocol.ECNNon)
		synctest.Wait()
		require.Equal(t, []connError{{conn: pathConn, err: writeErr}}, errs)

		// Errors on the queue's sendConn stop the queue.
		c.EXPECT().Write([]byte("qux"), uint16(0), protocol.ECNNon).Return(writeErr)
		q.Send(getPacketWithContents([]byte("qux")), 0, protocol.ECNNon)
		synctest.Wait()
		select {
		case err := <-errChan:
			require.ErrorIs(t, err, writeErr)
		default:
			t.Fatal("Run should have returned")
		}
		require.Len(t, errs, 1)
	})
}

// Without an error handler, errors on any sendConn stop the queue.
func TestSendQueueSendOnConnWithoutErrorHandler(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		mockCtrl := gomock.NewController(t)
		pathConn := NewMockSendConn(mockCtrl)
		q := newSendQueue(NewMockSendConn(mockCtrl), nil)
		errChan := make(chan error, 1)
		go func() { errChan <- q.Run() }()

		writeErr := errors.New("network unreachable")
		pathConn.EXPECT().Write([]byte("foo"), uint16(0), protocol.ECNNon).Return(writeErr)
		q.SendOnConn(getPacketWithContents([]byte("foo")), 0, protocol.ECNNon, pathConn)
		synctest.Wait()
		select {
		case err := <-errChan:
			require.ErrorIs(t, err, writeErr)
		default:
			t.Fatal("Run should have returned")
		}
	})
}
