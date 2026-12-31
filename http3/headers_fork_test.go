package http3

import (
	"bytes"
	"slices"
	"testing"

	quic "github.com/AeonDave/mp-quic-go"
	"github.com/AeonDave/mp-quic-go/http3/qlog"
	"github.com/AeonDave/mp-quic-go/testutils/events"
	"github.com/quic-go/qpack"
	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"
)

func TestReadTrailerDecodedSizeLimit(t *testing.T) {
	// Static table entries are encoded in a single byte,
	// but count with their full name and value length towards the field section size.
	fields := slices.Repeat([]qpack.HeaderField{{Name: "accept-encoding", Value: "gzip, deflate, br"}}, 100)
	trailer := encodeTrailerFrame(t, fields...)
	const maxHeaderBytes = 1000
	require.Less(t, len(trailer), maxHeaderBytes)

	mockCtrl := gomock.NewController(t)
	qstr := NewMockDatagramStream(mockCtrl)
	qstr.EXPECT().StreamID().Return(quic.StreamID(4)).AnyTimes()
	qstr.EXPECT().Read(gomock.Any()).DoAndReturn(bytes.NewReader(trailer).Read).AnyTimes()
	qstr.EXPECT().CancelRead(quic.StreamErrorCode(ErrCodeExcessiveLoad))
	qstr.EXPECT().CancelWrite(quic.StreamErrorCode(ErrCodeExcessiveLoad))
	var eventRecorder events.Recorder
	clientConn, _ := newConnPair(t)
	conn := newRawConn(clientConn, false, maxHeaderBytes, nil, nopControlStrHandler, &eventRecorder, nil)
	str := newStream(qstr, conn, nil, &eventRecorder)
	_, err := str.Read([]byte{0})
	require.ErrorIs(t, err, errHeaderTooLarge)
	require.Nil(t, str.receivedTrailer())
	require.Len(t, eventRecorder.Events(qlog.FrameParsed{}), 1)

	// the same field section is accepted if the limit is large enough
	qstr = NewMockDatagramStream(mockCtrl)
	qstr.EXPECT().StreamID().Return(quic.StreamID(4)).AnyTimes()
	qstr.EXPECT().Read(gomock.Any()).DoAndReturn(bytes.NewReader(trailer).Read).AnyTimes()
	conn = newRawConn(nil, false, 100*(len("accept-encoding")+len("gzip, deflate, br")+32), nil, nil, nil, nil)
	str = newStream(qstr, conn, nil, nil)
	_, err = str.Read([]byte{0})
	require.NoError(t, err)
	require.Len(t, str.receivedTrailer().Values("Accept-Encoding"), 100)
}
