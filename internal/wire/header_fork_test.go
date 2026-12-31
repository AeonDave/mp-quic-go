package wire

import (
	"fmt"
	"testing"

	"github.com/AeonDave/mp-quic-go/internal/protocol"
	"github.com/stretchr/testify/require"
)

// An endpoint that sent the grease_quic_bit transport parameter accepts packets with the QUIC Bit set to 0
// (section 3 of RFC 9287).
func TestParsePacketWithGreasedQUICBit(t *testing.T) {
	for _, tc := range []struct {
		version    protocol.Version
		packetType protocol.PacketType
	}{
		{version: protocol.Version1, packetType: protocol.PacketTypeInitial},
		{version: protocol.Version1, packetType: protocol.PacketTypeHandshake},
		{version: protocol.Version1, packetType: protocol.PacketType0RTT},
		{version: protocol.Version2, packetType: protocol.PacketTypeInitial},
		{version: protocol.Version2, packetType: protocol.PacketTypeHandshake},
	} {
		t.Run(fmt.Sprintf("%s/%s", tc.version, tc.packetType), func(t *testing.T) {
			extHdr := &ExtendedHeader{
				Header: Header{
					Type:             tc.packetType,
					DestConnectionID: protocol.ParseConnectionID([]byte{1, 2, 3, 4}),
					SrcConnectionID:  protocol.ParseConnectionID([]byte{5, 6, 7, 8, 9}),
					Length:           2 + 6, // packet number and payload
					Version:          tc.version,
				},
				PacketNumber:    0x1337,
				PacketNumberLen: protocol.PacketNumberLen2,
			}
			if tc.packetType == protocol.PacketTypeInitial {
				extHdr.Token = []byte("token")
			}
			data, err := extHdr.Append(nil, tc.version)
			require.NoError(t, err)
			data = append(data, []byte("raboof")...)
			data = append(data, []byte("coalesced")...)
			data[0] &^= 0x40

			_, _, _, err = ParsePacket(data)
			require.EqualError(t, err, "not a QUIC packet")

			hdr, packet, rest, err := ParsePacketWithGreasedQUICBit(data)
			require.NoError(t, err)
			require.Equal(t, tc.packetType, hdr.Type)
			require.Equal(t, tc.version, hdr.Version)
			require.Equal(t, extHdr.DestConnectionID, hdr.DestConnectionID)
			require.Equal(t, extHdr.SrcConnectionID, hdr.SrcConnectionID)
			require.Equal(t, extHdr.Token, hdr.Token)
			require.Equal(t, data[:len(data)-len("coalesced")], packet)
			require.Equal(t, []byte("coalesced"), rest)
			parsed, err := hdr.ParseExtended(packet)
			require.NoError(t, err)
			require.Equal(t, protocol.PacketNumber(0x1337), parsed.PacketNumber)
		})
	}
}
