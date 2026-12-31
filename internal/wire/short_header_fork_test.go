package wire

import (
	"testing"

	"github.com/AeonDave/mp-quic-go/internal/protocol"
	"github.com/stretchr/testify/require"
)

// An endpoint that sent the grease_quic_bit transport parameter accepts packets with the QUIC Bit set to 0
// (section 3 of RFC 9287).
func TestParseShortHeaderWithGreasedQUICBit(t *testing.T) {
	for _, firstByte := range []byte{0b00000110, 0b01000110} {
		data := []byte{
			firstByte,
			0xde, 0xad, 0xbe, 0xef,
			0x13, 0x37, 0x99,
		}
		l, pn, pnLen, kp, err := ParseShortHeaderWithGreasedQUICBit(data, 4)
		require.NoError(t, err)
		require.Equal(t, len(data), l)
		require.Equal(t, protocol.KeyPhaseOne, kp)
		require.Equal(t, protocol.PacketNumber(0x133799), pn)
		require.Equal(t, protocol.PacketNumberLen3, pnLen)
	}

	// the reserved bits are still checked
	_, _, _, _, err := ParseShortHeaderWithGreasedQUICBit([]byte{0b00010101, 0xde, 0xad, 0xbe, 0xef, 0x13, 0x37}, 4)
	require.ErrorIs(t, err, ErrInvalidReservedBits)
	_, _, _, _, err = ParseShortHeaderWithGreasedQUICBit([]byte{0x80}, 4)
	require.EqualError(t, err, "not a short header packet")
}
