package quic

import (
	"github.com/AeonDave/mp-quic-go/internal/protocol"
	"github.com/AeonDave/mp-quic-go/internal/wire"
)

// hasLostControlFrame says if a lost STREAM_DATA_BLOCKED frame is queued again.
// It doesn't include RESET_STREAM and RESET_STREAM_AT frames:
// they might be held back until the peer increases the flow control limits.
func (s *SendStream) hasLostControlFrame() bool {
	s.mutex.Lock()
	defer s.mutex.Unlock()
	return s.queuedBlockedFrame != nil && s.blockedFrameLost
}

// mayReportBlocked says if STREAM_DATA_BLOCKED frames may be sent for the stream:
// not after the stream was reset, and not in a terminal state (section 3.3 of RFC 9000).
func (s *SendStream) mayReportBlocked() bool {
	s.mutex.Lock()
	defer s.mutex.Unlock()
	return !s.completed && s.shutdownErr == nil && s.resetErr == nil
}

// resendLimit says how much of the data of a STREAM frame that was sent before may be sent again,
// in a copy that is not tracked by this handler (e.g. a copy sent on another path with IETF Multipath QUIC).
// It returns the offset that the data that may be sent ends at, and false if no part of the frame may be sent.
// After a RESET_STREAM frame, no STREAM frames are sent (section 3.3 of RFC 9000).
// After a RESET_STREAM_AT frame, the data below its reliable size is still sent.
func (s *sendStreamAckHandler) resendLimit(f *wire.StreamFrame) (protocol.ByteCount, bool) {
	s.mutex.Lock()
	defer s.mutex.Unlock()

	if s.completed || s.shutdownErr != nil {
		return 0, false
	}
	end := f.Offset + f.DataLen()
	if s.resetErr == nil {
		return end, true
	}
	reliableOffset := (*SendStream)(s).reliableOffset()
	if f.Offset >= reliableOffset {
		return 0, false
	}
	return min(end, reliableOffset), true
}
