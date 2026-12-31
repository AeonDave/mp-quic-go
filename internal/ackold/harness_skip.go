package ackold

import "github.com/AeonDave/mp-quic-go/internal/protocol"

// The packet number generator draws the distance to the next skipped packet number from crypto/rand,
// which would make two handlers diverge. These functions let internal/ackdiff choose it instead.
//
// Temporary: only internal/ackdiff calls them, and they are deleted together with that package.

// SetPacketsUntilSkip sets the number of packet numbers that are used on a path before one is skipped.
func SetPacketsUntilSkip(h MultipathSentPacketHandler, pathID protocol.PathID, n uint32) {
	h.(*sentPacketHandler).path(pathID).pns.packetsUntilSkip = n
}

// NextPacketNumber returns the next packet number of a path, ignoring a skip that might be due.
// The handler uses a packet number itself when a probe timeout fires.
func NextPacketNumber(h MultipathSentPacketHandler, pathID protocol.PathID) protocol.PacketNumber {
	return h.(*sentPacketHandler).path(pathID).pns.next
}

// PathProbeTimerFirst makes the handler treat equal timers of a path like quic-go does with IETF Multipath QUIC:
// if the path probe timer and the PTO or loss timer of a path expire at the same time, the path probe timer comes
// first. Without it, the other timer does, as this module did before every path used quic-go's handler.
var PathProbeTimerFirst bool
