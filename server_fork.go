package quic

import (
	"slices"

	"github.com/AeonDave/mp-quic-go/internal/protocol"
)

// orderVersions returns the supported versions, starting with the preferred versions among them.
func orderVersions(preferred, supported []protocol.Version) []protocol.Version {
	versions := make([]protocol.Version, 0, len(supported))
	for _, v := range preferred {
		if slices.Contains(supported, v) && !slices.Contains(versions, v) {
			versions = append(versions, v)
		}
	}
	for _, v := range supported {
		if !slices.Contains(versions, v) {
			versions = append(versions, v)
		}
	}
	return versions
}
