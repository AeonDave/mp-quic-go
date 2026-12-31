package quic

import (
	"github.com/AeonDave/mp-quic-go/internal/protocol"
)

// closedConnAddr counts the bytes received from and sent to an address.
type closedConnAddr struct {
	received, sent protocol.ByteCount
}

// maxClosedConnAddrs is the number of addresses that a closedLocalConn answers.
// Packets from further addresses are dropped.
const maxClosedConnAddrs = 8

// A greasedQUICBitClosedConn is a closed connection that sent the grease_quic_bit transport parameter (RFC 9287).
// It handles the packets with the QUIC Bit set to 0 as well.
type greasedQUICBitClosedConn struct {
	packetHandler
}

var _ greasedQUICBitAcceptor = &greasedQUICBitClosedConn{}

func (c *greasedQUICBitClosedConn) acceptsGreasedQUICBit() bool { return true }
