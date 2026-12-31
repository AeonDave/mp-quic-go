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

// existingSendStream returns the send side of the streams that exist. It never opens a stream.
func TestStreamsMapExistingSendStream(t *testing.T) {
	mockCtrl := gomock.NewController(t)
	mockSender := NewMockStreamSender(mockCtrl)
	m := newStreamsMap(
		context.Background(),
		mockSender,
		func(protocol.StreamType, protocol.StreamNum, bool) {},
		func(protocol.StreamType, protocol.StreamNum) {},
		newTestStreamFlowController,
		100,
		100,
		false,
		protocol.PerspectiveClient,
	)
	m.HandleTransportParameters(&wire.TransportParameters{MaxBidiStreamNum: 10, MaxUniStreamNum: 10})

	str, err := m.OpenStream()
	require.NoError(t, err)
	require.Same(t, str.sendStr, m.existingSendStream(str.StreamID()))
	ustr, err := m.OpenUniStream()
	require.NoError(t, err)
	require.Same(t, ustr, m.existingSendStream(ustr.StreamID()))
	// streams that weren't opened yet
	require.Nil(t, m.existingSendStream(str.StreamID()+4))
	require.Nil(t, m.existingSendStream(ustr.StreamID()+4))
	// streams opened by the peer
	require.Nil(t, m.existingSendStream(protocol.FirstIncomingBidiStreamClient))
	require.NoError(t, m.HandleStreamFrame(&wire.StreamFrame{StreamID: protocol.FirstIncomingBidiStreamClient}, monotime.Now()))
	incoming := m.existingSendStream(protocol.FirstIncomingBidiStreamClient)
	require.NotNil(t, incoming)
	require.Equal(t, protocol.FirstIncomingBidiStreamClient, incoming.StreamID())
	// a stream that the peer didn't open yet is not opened
	require.Nil(t, m.existingSendStream(protocol.FirstIncomingBidiStreamClient+8))
	require.Equal(t, protocol.FirstIncomingBidiStreamClient+4, m.incomingBidiStreams.nextStreamToOpen)
	// unidirectional streams opened by the peer don't have a send side
	require.NoError(t, m.HandleStreamFrame(&wire.StreamFrame{StreamID: protocol.FirstIncomingUniStreamClient}, monotime.Now()))
	require.Nil(t, m.existingSendStream(protocol.FirstIncomingUniStreamClient))

	// deleted streams
	require.NoError(t, m.DeleteStream(str.StreamID()))
	require.Nil(t, m.existingSendStream(str.StreamID()))
	require.NoError(t, m.DeleteStream(ustr.StreamID()))
	require.Nil(t, m.existingSendStream(ustr.StreamID()))
	require.NoError(t, m.DeleteStream(protocol.FirstIncomingBidiStreamClient))
	require.Nil(t, m.existingSendStream(protocol.FirstIncomingBidiStreamClient))
}
