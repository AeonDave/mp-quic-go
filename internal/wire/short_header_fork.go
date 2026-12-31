package wire

import (
	"github.com/AeonDave/mp-quic-go/internal/protocol"
)

// ParseShortHeaderWithGreasedQUICBit is like ParseShortHeader, but also accepts packets with the QUIC Bit set to 0.
// It is used by endpoints that sent the grease_quic_bit transport parameter (RFC 9287).
func ParseShortHeaderWithGreasedQUICBit(data []byte, connIDLen int) (length int, _ protocol.PacketNumber, _ protocol.PacketNumberLen, _ protocol.KeyPhaseBit, _ error) {
	return parseShortHeader(data, connIDLen, true)
}
