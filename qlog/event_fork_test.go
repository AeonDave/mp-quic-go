package qlog

import (
	"bytes"
	"encoding/json"
	"fmt"
	"testing"
	"time"

	"github.com/AeonDave/mp-quic-go/internal/protocol"
	"github.com/AeonDave/mp-quic-go/internal/qerr"
	"github.com/AeonDave/mp-quic-go/qlogwriter/jsontext"
	"github.com/stretchr/testify/require"
)

// The connection_closed event uses the same names for transport error codes as the connection_close frame.
func TestTransportErrorNamesMatchConnectionCloseFrame(t *testing.T) {
	for code := range qerr.TransportErrorCode(0x4000) {
		if code.IsCryptoError() {
			continue
		}
		var buf bytes.Buffer
		require.NoError(t, ConnectionClosed{Initiator: InitiatorLocal, ConnectionError: &code}.Encode(jsontext.NewEncoder(&buf), time.Time{}))
		var m map[string]any
		require.NoError(t, json.Unmarshal(buf.Bytes(), &m))
		expected := transportError(code).String()
		if expected == "" {
			expected = "unknown"
		}
		require.Equal(t, expected, m["connection_error"], "error code %#x", uint64(code))
	}
}

func TestTransportParametersWithMultipathExtension(t *testing.T) {
	initialMaxPathID := PathID(7)
	name, ev := testEventEncoding(t, &ParametersSet{
		Initiator:            InitiatorRemote,
		SentBy:               protocol.PerspectiveClient,
		MaxDatagramFrameSize: protocol.InvalidByteCount,
		InitialMaxPathID:     &initialMaxPathID,
	})

	require.Equal(t, "quic:parameters_set", name)
	require.JSONEq(t, `{
		"initiator": "remote",
		"initial_source_connection_id": "",
		"disable_active_migration": false,
		"ack_delay_exponent": 0,
		"max_ack_delay": 0,
		"initial_max_path_id": 7
	}`, ev)
}

func TestTransportParametersWithAddAddressExtension(t *testing.T) {
	initialMaxPathID := PathID(2)
	name, ev := testEventEncoding(t, &ParametersSet{
		Initiator:            InitiatorRemote,
		SentBy:               protocol.PerspectiveClient,
		MaxDatagramFrameSize: protocol.InvalidByteCount,
		InitialMaxPathID:     &initialMaxPathID,
		EnableAddAddress:     true,
	})

	require.Equal(t, "quic:parameters_set", name)
	require.JSONEq(t, `{
		"initiator": "remote",
		"initial_source_connection_id": "",
		"disable_active_migration": false,
		"ack_delay_exponent": 0,
		"max_ack_delay": 0,
		"initial_max_path_id": 2,
		"add_address": true
	}`, ev)
}

func TestTransportParametersWithAddressDiscovery(t *testing.T) {
	for _, val := range []uint64{0, 1, 2} {
		name, ev := testEventEncoding(t, &ParametersSet{
			Initiator:            InitiatorLocal,
			SentBy:               protocol.PerspectiveServer,
			MaxDatagramFrameSize: protocol.InvalidByteCount,
			AddressDiscovery:     &val,
		})

		require.Equal(t, "quic:parameters_set", name)
		require.JSONEq(t, fmt.Sprintf(`{
			"initiator": "local",
			"initial_source_connection_id": "",
			"original_destination_connection_id": "",
			"disable_active_migration": false,
			"ack_delay_exponent": 0,
			"max_ack_delay": 0,
			"address_discovery": %d
		}`, val), ev)
	}
}

func TestTransportParametersWithGreaseQUICBit(t *testing.T) {
	name, ev := testEventEncoding(t, &ParametersSet{
		Initiator:            InitiatorLocal,
		SentBy:               protocol.PerspectiveServer,
		MaxDatagramFrameSize: protocol.InvalidByteCount,
		GreaseQUICBit:        true,
	})

	require.Equal(t, "quic:parameters_set", name)
	require.JSONEq(t, `{
		"initiator": "local",
		"initial_source_connection_id": "",
		"original_destination_connection_id": "",
		"disable_active_migration": false,
		"ack_delay_exponent": 0,
		"max_ack_delay": 0,
		"grease_quic_bit": true
	}`, ev)
}

func TestRestoredTransportParametersWithExtensions(t *testing.T) {
	_, ev := testEventEncoding(t, &ParametersRestored{
		MaxDatagramFrameSize: protocol.InvalidByteCount,
		AddressDiscovery:     new(uint64(2)),
		InitialMaxPathID:     new(PathID(7)),
	})

	require.JSONEq(t, `{
		"address_discovery": 2,
		"initial_max_path_id": 7
	}`, ev)
}

func TestCongestionStateUpdatedWithTrigger(t *testing.T) {
	name, ev := testEventEncoding(t, &CongestionStateUpdated{
		State:   CongestionStateRecovery,
		Trigger: CongestionStateTriggerPersistentCongestion,
	})

	require.Equal(t, "quic:congestion_state_updated", name)
	require.JSONEq(t, `{"new": "recovery", "trigger": "persistent_congestion"}`, ev)
}
