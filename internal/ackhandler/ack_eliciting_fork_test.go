package ackhandler

import (
	"testing"

	"github.com/AeonDave/mp-quic-go/internal/protocol"
	"github.com/stretchr/testify/require"
)

type testAckElicitingFrame struct {
	ackEliciting bool
}

func (f *testAckElicitingFrame) Append(b []byte, _ protocol.Version) ([]byte, error) {
	return b, nil
}

func (f *testAckElicitingFrame) Length(protocol.Version) protocol.ByteCount {
	return 0
}

func (f *testAckElicitingFrame) AckEliciting() bool {
	return f.ackEliciting
}

func TestIsFrameAckElicitingCustomFrame(t *testing.T) {
	frame := &testAckElicitingFrame{ackEliciting: false}
	require.False(t, IsFrameAckEliciting(frame))
	require.False(t, HasAckElicitingFrames([]Frame{{Frame: frame}}))

	frame.ackEliciting = true
	require.True(t, IsFrameAckEliciting(frame))
	require.True(t, HasAckElicitingFrames([]Frame{{Frame: frame}}))
}
