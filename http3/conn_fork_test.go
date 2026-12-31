package http3

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"testing"
	"time"

	quic "github.com/AeonDave/mp-quic-go"
	"github.com/AeonDave/mp-quic-go/quicvarint"
	"github.com/stretchr/testify/require"
)

// The QPACK encoder and decoder streams are read, see section 4.2 of RFC 9204.
// We don't allow the peer to use the dynamic table, and we never refer to the dynamic table.
func TestConnQPACKStreams(t *testing.T) {
	t.Run("encoder stream: Set Dynamic Table Capacity 0", func(t *testing.T) {
		// The instruction is valid. The stream is then closed, which is a connection error.
		testConnQPACKStream(t, streamTypeQPACKEncoderStream, []byte{0x20, 0x20}, io.EOF, ErrCodeClosedCriticalStream)
	})
	t.Run("encoder stream: closed", func(t *testing.T) {
		testConnQPACKStream(t, streamTypeQPACKEncoderStream, nil, io.EOF, ErrCodeClosedCriticalStream)
	})
	t.Run("encoder stream: reset", func(t *testing.T) {
		testConnQPACKStream(t, streamTypeQPACKEncoderStream, []byte{0x20}, &quic.StreamError{ErrorCode: 42}, ErrCodeClosedCriticalStream)
	})
	t.Run("encoder stream: closed inside an instruction", func(t *testing.T) {
		// Set Dynamic Table Capacity with a capacity that doesn't fit into the prefix
		testConnQPACKStream(t, streamTypeQPACKEncoderStream, []byte{0x3f, 0x80}, io.EOF, ErrCodeClosedCriticalStream)
	})
	t.Run("encoder stream: capacity exceeds the limit", func(t *testing.T) {
		testConnQPACKStream(t, streamTypeQPACKEncoderStream, []byte{0x21}, nil, ErrCodeQPACKEncoderStreamError)
	})
	t.Run("encoder stream: large capacity", func(t *testing.T) {
		testConnQPACKStream(t, streamTypeQPACKEncoderStream, []byte{0x3f, 0xe1, 0x1f}, nil, ErrCodeQPACKEncoderStreamError)
	})
	t.Run("encoder stream: Insert with Name Reference", func(t *testing.T) {
		testConnQPACKStream(t, streamTypeQPACKEncoderStream, []byte{0xc0, 0x03, 'f', 'o', 'o'}, nil, ErrCodeQPACKEncoderStreamError)
	})
	t.Run("encoder stream: Insert with Literal Name", func(t *testing.T) {
		testConnQPACKStream(t, streamTypeQPACKEncoderStream, []byte{0x43, 'f', 'o', 'o', 0x03, 'b', 'a', 'r'}, nil, ErrCodeQPACKEncoderStreamError)
	})
	t.Run("encoder stream: Duplicate", func(t *testing.T) {
		testConnQPACKStream(t, streamTypeQPACKEncoderStream, []byte{0x00}, nil, ErrCodeQPACKEncoderStreamError)
	})
	t.Run("decoder stream: Stream Cancellation", func(t *testing.T) {
		// The instructions are valid. The stream is then closed, which is a connection error.
		testConnQPACKStream(t, streamTypeQPACKDecoderStream, []byte{0x40, 0x7f, 0x81, 0x01}, io.EOF, ErrCodeClosedCriticalStream)
	})
	t.Run("decoder stream: closed", func(t *testing.T) {
		testConnQPACKStream(t, streamTypeQPACKDecoderStream, nil, io.EOF, ErrCodeClosedCriticalStream)
	})
	t.Run("decoder stream: reset", func(t *testing.T) {
		testConnQPACKStream(t, streamTypeQPACKDecoderStream, []byte{0x44}, &quic.StreamError{ErrorCode: 42}, ErrCodeClosedCriticalStream)
	})
	t.Run("decoder stream: closed inside an instruction", func(t *testing.T) {
		testConnQPACKStream(t, streamTypeQPACKDecoderStream, []byte{0x7f, 0x80}, io.EOF, ErrCodeClosedCriticalStream)
	})
	t.Run("decoder stream: stream ID too large", func(t *testing.T) {
		testConnQPACKStream(t, streamTypeQPACKDecoderStream, append([]byte{0x7f}, bytes.Repeat([]byte{0xff}, 9)...), nil, ErrCodeQPACKDecoderStreamError)
	})
	t.Run("decoder stream: Section Acknowledgment", func(t *testing.T) {
		testConnQPACKStream(t, streamTypeQPACKDecoderStream, []byte{0x80}, nil, ErrCodeQPACKDecoderStreamError)
	})
	t.Run("decoder stream: Insert Count Increment 0", func(t *testing.T) {
		testConnQPACKStream(t, streamTypeQPACKDecoderStream, []byte{0x00}, nil, ErrCodeQPACKDecoderStreamError)
	})
	t.Run("decoder stream: Insert Count Increment", func(t *testing.T) {
		testConnQPACKStream(t, streamTypeQPACKDecoderStream, []byte{0x01}, nil, ErrCodeQPACKDecoderStreamError)
	})
}

func testConnQPACKStream(t *testing.T, typ uint64, data []byte, streamEnd error, expectedErr ErrCode) {
	t.Helper()

	localConn, peerConn := newConnPair(t)
	conn := newRawConn(localConn, false, 0, nil, nopControlStrHandler, nil, nil)
	str, err := peerConn.OpenUniStream()
	require.NoError(t, err)
	_, err = str.Write(append(quicvarint.Append(nil, typ), data...))
	require.NoError(t, err)

	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	localStr, err := localConn.AcceptUniStream(ctx)
	require.NoError(t, err)

	done := make(chan struct{})
	switch streamEnd {
	case nil, io.EOF:
		go func() {
			defer close(done)
			conn.handleUnidirectionalStream(localStr, true)
		}()
		if streamEnd == io.EOF {
			require.NoError(t, str.Close())
		}
	default:
		// Read the stream type and the data before the stream is reset,
		// since a reset stream doesn't return the data that was not read yet.
		_, err := io.ReadFull(localStr, make([]byte, quicvarint.Len(typ)+len(data)))
		require.NoError(t, err)
		go func() {
			defer close(done)
			if typ == streamTypeQPACKEncoderStream {
				conn.handleQPACKEncoderStream(localStr)
			} else {
				conn.handleQPACKDecoderStream(localStr)
			}
		}()
		str.CancelWrite(1337)
	}
	expectConnClosedByPeer(t, peerConn, expectedErr)
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("timeout")
	}
}

// QUIC DATAGRAM frames are only sent once SETTINGS_H3_DATAGRAM was sent and received with a value of 1
// (section 2.1.1 of RFC 9297).
func TestConnSendDatagramRequiresSettings(t *testing.T) {
	t.Run("not enabled locally", func(t *testing.T) {
		clientConn, _ := newConnPair(t, withDatagrams())
		conn := newRawConn(clientConn, false, 0, nil, nopControlStrHandler, nil, nil)
		require.EqualError(t, conn.sendDatagram(0, []byte("foo")), "http3: HTTP datagrams not enabled")
	})

	for _, peerSupport := range []bool{true, false} {
		t.Run(fmt.Sprintf("peer support: %t", peerSupport), func(t *testing.T) {
			clientConn, serverConn := newConnPair(t, withDatagrams())
			conn := newRawConn(clientConn, true, 0, nil, nopControlStrHandler, nil, nil)

			// sending blocks until the peer's SETTINGS frame was received
			errChan := make(chan error, 1)
			go func() { errChan <- conn.sendDatagram(0, []byte("foo")) }()
			select {
			case err := <-errChan:
				t.Fatalf("sendDatagram returned before receiving the SETTINGS: %v", err)
			case <-time.After(scaleDuration(10 * time.Millisecond)):
			}

			b := quicvarint.Append(nil, streamTypeControlStream)
			b = (&settingsFrame{Datagram: peerSupport}).Append(b)
			controlStr, err := serverConn.OpenUniStream()
			require.NoError(t, err)
			_, err = controlStr.Write(b)
			require.NoError(t, err)
			ctx, cancel := context.WithTimeout(context.Background(), time.Second)
			defer cancel()
			clientStr, err := clientConn.AcceptUniStream(ctx)
			require.NoError(t, err)
			go conn.handleUnidirectionalStream(clientStr, false)

			select {
			case err := <-errChan:
				if peerSupport {
					require.NoError(t, err)
					data, err := serverConn.ReceiveDatagram(ctx)
					require.NoError(t, err)
					require.Equal(t, append([]byte{0}, []byte("foo")...), data)
				} else {
					require.EqualError(t, err, "http3: peer doesn't support HTTP datagrams")
				}
			case <-time.After(time.Second):
				t.Fatal("timeout")
			}
		})
	}
}
