package http3

import (
	"bytes"
	"fmt"
	"io"
	"testing"

	quic "github.com/AeonDave/mp-quic-go"
	"github.com/AeonDave/mp-quic-go/quicvarint"
	"github.com/stretchr/testify/require"
)

// A stream ending in the middle of the frame type, the frame length, or the payload of a frame that is skipped
// results in an io.ErrUnexpectedEOF, and closes the connection with H3_FRAME_ERROR.
func TestParserTruncatedFrame(t *testing.T) {
	data := quicvarint.Append(nil, 0x1f*7+0x21) // reserved frame type, encoded in 2 bytes
	data = quicvarint.Append(data, 0x1337)      // length, encoded in 2 bytes
	data = append(data, make([]byte, 0x1337)...)
	for _, n := range []int{1, 3, 4, 100, len(data) - 1} {
		var closeCodes []quic.ApplicationErrorCode
		fp := frameParser{
			r: bytes.NewReader(data[:n]),
			closeConn: func(code quic.ApplicationErrorCode, _ string) error {
				closeCodes = append(closeCodes, code)
				return nil
			},
		}
		_, err := fp.ParseNext(nil)
		require.ErrorIs(t, err, io.ErrUnexpectedEOF)
		require.Equal(t, []quic.ApplicationErrorCode{quic.ApplicationErrorCode(ErrCodeFrameError)}, closeCodes)
	}
	fp := frameParser{
		r: bytes.NewReader(data),
		closeConn: func(code quic.ApplicationErrorCode, _ string) error {
			t.Errorf("connection closed with error code %d", code)
			return nil
		},
	}
	_, err := fp.ParseNext(nil)
	require.ErrorIs(t, err, io.EOF)
}

// The payload of GOAWAY, CANCEL_PUSH and MAX_PUSH_ID frames is a single variable-length integer.
// A frame that declares a different length is rejected, without waiting for a payload that is too long.
func TestParserSingleVarIntFrameInvalidLength(t *testing.T) {
	for _, tc := range []struct {
		name string
		typ  uint64
	}{
		{name: "GOAWAY", typ: 0x7},
		{name: "CANCEL_PUSH", typ: 0x3},
		{name: "MAX_PUSH_ID", typ: 0xd},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for _, l := range []uint64{0, 9, 1 << 30} {
				data := quicvarint.Append(nil, tc.typ)
				data = quicvarint.Append(data, l)
				fp := frameParser{r: bytes.NewReader(data)}
				_, err := fp.ParseNext(nil)
				require.EqualError(t, err, fmt.Sprintf("%s frame: inconsistent length: %d", tc.name, l))
				var fe *frameError
				require.ErrorAs(t, err, &fe)
				require.Equal(t, tc.typ, fe.Type)
				require.True(t, isControlStreamFrame(err))
			}

			// the varint is shorter than the declared length
			data := quicvarint.Append(nil, tc.typ)
			data = quicvarint.Append(data, 2)
			data = quicvarint.Append(data, 1)
			data = append(data, 0)
			fp := frameParser{r: bytes.NewReader(data)}
			_, err := fp.ParseNext(nil)
			require.EqualError(t, err, fmt.Sprintf("%s frame: inconsistent length", tc.name))
		})
	}
}

// Settings that are only defined for HTTP/2 are a connection error of type H3_SETTINGS_ERROR,
// see section 7.2.4.1 of RFC 9114.
func TestParserSettingsFrameHTTP2Settings(t *testing.T) {
	for _, id := range []uint64{0x2, 0x3, 0x4, 0x5} {
		t.Run(fmt.Sprintf("setting %d", id), func(t *testing.T) {
			settings := appendSetting(nil, 0x21, 0) // reserved setting
			settings = appendSetting(settings, id, 0)
			data := quicvarint.Append(nil, 4) // type byte
			data = quicvarint.Append(data, uint64(len(settings)))
			data = append(data, settings...)
			fp := frameParser{r: bytes.NewReader(data)}
			_, err := fp.ParseNext(nil)
			require.EqualError(t, err, fmt.Sprintf("http3: SETTINGS error: reserved setting: %#x", id))
			require.ErrorAs(t, err, new(*settingsError))
		})
	}
}

// A SETTINGS frame whose payload ends inside a setting is a frame error, see section 7.1 of RFC 9114.
func TestParserSettingsFrameTruncatedSetting(t *testing.T) {
	for _, tc := range []struct {
		name     string
		settings []byte
	}{
		{name: "no value", settings: quicvarint.Append(nil, 0x1)},
		{name: "truncated identifier", settings: []byte{0x40}},
		{name: "truncated value", settings: append(quicvarint.Append(nil, 0x1), 0x80)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			data := quicvarint.Append(nil, 4) // type byte
			data = quicvarint.Append(data, uint64(len(tc.settings)))
			data = append(data, tc.settings...)
			fp := frameParser{r: bytes.NewReader(data)}
			_, err := fp.ParseNext(nil)
			require.ErrorIs(t, err, errTruncatedSettings)
			require.NotErrorIs(t, err, io.EOF)
			require.True(t, isControlStreamFrame(err))
		})
	}
}

// SETTINGS frames are not allowed on request streams. This is an error of type H3_FRAME_UNEXPECTED,
// even if the payload is invalid, so the parser must not close the connection with H3_SETTINGS_ERROR.
func TestParserInvalidSettingsFrameOnRequestStream(t *testing.T) {
	fp := frameParser{
		streamID: 4,
		r:        bytes.NewReader((&settingsFrame{Other: map[uint64]uint64{2: 0}}).Append(nil)),
		closeConn: func(code quic.ApplicationErrorCode, _ string) error {
			t.Errorf("connection closed with error code %d", code)
			return nil
		},
	}
	_, err := fp.ParseNext(nil)
	require.ErrorAs(t, err, new(*settingsError))
	require.True(t, isControlStreamFrame(err))
}
