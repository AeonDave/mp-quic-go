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

// serverPreferredVersions returns the versions that the server switches to, in order of preference.
// The server only switches versions if the application configured the versions (and their order).
func (c *Config) serverPreferredVersions() []protocol.Version {
	if !c.versionsConfigured {
		return nil
	}
	return c.Versions
}
