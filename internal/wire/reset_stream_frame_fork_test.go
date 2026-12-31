package wire

import (
	"testing"

	"github.com/AeonDave/mp-quic-go/internal/protocol"
	"github.com/stretchr/testify/require"
)

// The reliable size of a RESET_STREAM_AT frame can be 0. It must not turn into a RESET_STREAM frame.
func TestWriteResetStreamAtWithoutReliableSize(t *testing.T) {
	frame := &ResetStreamFrame{StreamID: 1337, FinalSize: 42, ErrorCode: 0xcafe, IsResetStreamAt: true}
	b, err := frame.Append(nil, protocol.Version1)
	require.NoError(t, err)
	require.Equal(t, byte(FrameTypeResetStreamAt), b[0])
	require.Len(t, b, int(frame.Length(protocol.Version1)))
	parsed, l, err := parseResetStreamFrame(b[1:], true, protocol.Version1)
	require.NoError(t, err)
	require.Equal(t, len(b)-1, l)
	require.Equal(t, frame, parsed)
}
