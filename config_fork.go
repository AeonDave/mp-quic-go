package quic

import (
	"cmp"

	"github.com/AeonDave/mp-quic-go/internal/protocol"
)

// newPathPacketSize is the initial packet size used on a new path, and after a migration.
// The size used for the handshake might be too large for that path.
func (c *Config) newPathPacketSize() protocol.ByteCount {
	return protocol.ByteCount(cmp.Or(c.InitialPacketSize, protocol.MinInitialPacketSize))
}
