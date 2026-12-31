package qlog

import (
	"fmt"
	"testing"

	"github.com/AeonDave/mp-quic-go/internal/protocol"
)

func TestHeader1RTTWithPathID(t *testing.T) {
	for _, pathID := range []PathID{0, 42, protocol.MaxPathID} {
		checkHeader(t,
			&PacketHeader{
				PacketType:       PacketType1RTT,
				PacketNumber:     42,
				DestConnectionID: protocol.ParseConnectionID([]byte{0x55, 0x66, 0x77, 0x88}),
				KeyPhaseBit:      KeyPhaseOne,
				PathID:           pathID,
				HasPathID:        true,
			},
			fmt.Sprintf(`{
				"packet_type": "1RTT",
				"packet_number": 42,
				"path_id": %d,
				"dcid": "55667788",
				"key_phase_bit": true
			}`, pathID),
		)
	}
}
