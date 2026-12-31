package quic

import (
	"github.com/AeonDave/mp-quic-go/internal/protocol"
	"github.com/AeonDave/mp-quic-go/internal/udp"
)

// SendOnConn sends out a packet using conn. It's guaranteed to not block.
// Callers need to make sure that there's actually space in the send queue by calling WouldBlock.
// Otherwise SendOnConn will panic.
func (h *sendQueue) SendOnConn(p *udp.PacketBuffer, gsoSize uint16, ecn protocol.ECN, conn sendConn) {
	h.enqueue(queueEntry{buf: p, gsoSize: gsoSize, ecn: ecn, conn: conn})
}
