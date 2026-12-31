package http3

import (
	"bytes"
	"net/http"
	"os"
	"testing"

	quic "github.com/AeonDave/mp-quic-go"
	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"
)

// WriteHeader can't report that writing an informational response failed.
// If its HEADERS frame was partially written, it needs to be completed before sending the next frame.
func TestResponseWriterInformationalHeaderFailure(t *testing.T) {
	for _, tc := range []struct {
		name     string
		written  []int // number of bytes written by the first calls to Write, before the write deadline expires
		statuses []string
	}{
		{name: "nothing written", written: []int{0}, statuses: []string{"200"}},
		{name: "partially written", written: []int{3}, statuses: []string{"103", "200"}},
		{name: "nothing written in the second attempt", written: []int{3, 0}, statuses: []string{"103", "200"}},
		{name: "partially written in the second attempt", written: []int{3, 1}, statuses: []string{"103", "200"}},
		{name: "second frame partially written", written: []int{3, -2}, statuses: []string{"103", "103", "200"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var buf bytes.Buffer
			mockCtrl := gomock.NewController(t)
			qstr := NewMockDatagramStream(mockCtrl)
			qstr.EXPECT().StreamID().Return(quic.StreamID(42)).AnyTimes()
			var calls []any
			for _, n := range tc.written {
				calls = append(calls, qstr.EXPECT().Write(gomock.Any()).DoAndReturn(func(b []byte) (int, error) {
					if n < 0 {
						n += len(b)
					}
					buf.Write(b[:n])
					return n, os.ErrDeadlineExceeded
				}))
			}
			calls = append(calls, qstr.EXPECT().Write(gomock.Any()).DoAndReturn(buf.Write).AnyTimes())
			gomock.InOrder(calls...)
			rw := newResponseWriter(newStream(qstr, nil, nil, nil), nil, http.MethodGet, nil)
			for range tc.written {
				rw.WriteHeader(http.StatusEarlyHints)
			}
			_, err := rw.Write([]byte("foobar"))
			require.NoError(t, err)
			require.NoError(t, rw.FlushError())

			for _, status := range tc.statuses {
				require.Equal(t, []string{status}, decodeHeader(t, &buf)[":status"])
			}
			require.Equal(t, getDataFrame([]byte("foobar")), buf.Bytes())
		})
	}
}
