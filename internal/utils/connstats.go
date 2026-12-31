package utils

import "sync/atomic"

// ConnectionStats stores stats for the connection. See the public
// ConnectionStats struct in connection.go for more information
type ConnectionStats struct {
	// CongestionWindow is written by the congestion controllers.
	// With IETF Multipath QUIC, the controllers of all paths write to it.
	CongestionWindow atomic.Uint64
	// PrimaryPathCongestionWindow is the congestion window of the primary path.
	// It is 0 until IETF Multipath QUIC is active.
	PrimaryPathCongestionWindow atomic.Uint64

	BytesSent       atomic.Uint64
	PacketsSent     atomic.Uint64
	BytesReceived   atomic.Uint64
	PacketsReceived atomic.Uint64
	BytesLost       atomic.Uint64
	PacketsLost     atomic.Uint64
}
