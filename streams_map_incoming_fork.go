package quic

import (
	"github.com/AeonDave/mp-quic-go/internal/protocol"
)

// getExistingStream returns a stream that the peer opened,
// or the zero value if the stream wasn't opened, or was already deleted.
func (m *incomingStreamsMap[T]) getExistingStream(id protocol.StreamID) T {
	m.mutex.RLock()
	defer m.mutex.RUnlock()
	if entry, ok := m.streams[id]; ok && !entry.completed {
		return entry.stream
	}
	return *new(T)
}
