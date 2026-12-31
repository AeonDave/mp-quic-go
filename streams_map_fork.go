package quic

import (
	"github.com/AeonDave/mp-quic-go/internal/protocol"
)

// existingSendStream returns the send side of a stream, or nil if the stream doesn't exist (anymore).
// Unlike getSendStream, it never opens a stream.
func (m *streamsMap) existingSendStream(id protocol.StreamID) *SendStream {
	switch protocol.StreamTypeOf(id) {
	case protocol.StreamTypeUni:
		if protocol.StreamInitiator(id) != m.perspective {
			return nil
		}
		str, _ := m.outgoingUniStreams.GetStream(id)
		return str
	case protocol.StreamTypeBidi:
		var str *Stream
		if protocol.StreamInitiator(id) == m.perspective {
			str, _ = m.outgoingBidiStreams.GetStream(id)
		} else {
			str = m.incomingBidiStreams.getExistingStream(id)
		}
		if str == nil {
			return nil
		}
		return str.sendStr
	}
	return nil
}
