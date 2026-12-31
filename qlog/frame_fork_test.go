package qlog

import (
	"bytes"
	"net/netip"
	"testing"
	"time"

	"github.com/AeonDave/mp-quic-go/internal/protocol"
	"github.com/AeonDave/mp-quic-go/internal/qerr"
	"github.com/AeonDave/mp-quic-go/qlogwriter/jsontext"
	"github.com/stretchr/testify/require"
)

func TestPathAckFrame(t *testing.T) {
	check(t,
		&AckFrame{
			DelayTime: 86 * time.Millisecond,
			AckRanges: []AckRange{{Smallest: 120, Largest: 120}},
			PathID:    3,
			HasPathID: true,
		},
		`{
			"frame_type": "path_ack",
			"path_id": 3,
			"ack_delay": 86,
			"acked_ranges": [[120]]
		}`,
	)
	check(t,
		&AckFrame{
			AckRanges: []AckRange{{Smallest: 5, Largest: 50}, {Smallest: 1, Largest: 3}},
			ECT0:      10,
			ECT1:      100,
			ECNCE:     1000,
			HasPathID: true,
		},
		`{
			"frame_type": "path_ack",
			"path_id": 0,
			"acked_ranges": [[5, 50], [1, 3]],
			"ect0": 10,
			"ect1": 100,
			"ce": 1000
		}`,
	)
}

func TestPathAbandonFrame(t *testing.T) {
	check(t,
		&PathAbandonFrame{PathID: 4, ErrorCode: qerr.PathUnstableOrPoor},
		`{
			"frame_type": "path_abandon",
			"path_id": 4,
			"error_code": "path_unstable_or_poor",
			"raw_error_code": 15990
		}`,
	)
	check(t,
		&PathAbandonFrame{PathID: 4, ErrorCode: 0x1337},
		`{
			"frame_type": "path_abandon",
			"path_id": 4,
			"error_code": 4919,
			"raw_error_code": 4919
		}`,
	)
}

func TestPathStatusFrames(t *testing.T) {
	check(t,
		&PathStatusFrame{PathID: 1, SequenceNumber: 2, Backup: true},
		`{
			"frame_type": "path_status_backup",
			"path_id": 1,
			"path_status_sequence_number": 2
		}`,
	)
	check(t,
		&PathStatusFrame{PathID: 1, SequenceNumber: 3},
		`{
			"frame_type": "path_status_available",
			"path_id": 1,
			"path_status_sequence_number": 3
		}`,
	)
}

func TestPathNewConnectionIDFrame(t *testing.T) {
	check(t,
		&PathNewConnectionIDFrame{
			PathID:              2,
			SequenceNumber:      42,
			RetirePriorTo:       24,
			ConnectionID:        protocol.ParseConnectionID([]byte{0xde, 0xad, 0xbe, 0xef}),
			StatelessResetToken: protocol.StatelessResetToken{0x1, 0x2, 0x3, 0x4, 0x5, 0x6, 0x7, 0x8, 0x9, 0xa, 0xb, 0xc, 0xd, 0xe, 0xf, 0x10},
		},
		`{
			"frame_type": "path_new_connection_id",
			"path_id": 2,
			"sequence_number": 42,
			"retire_prior_to": 24,
			"connection_id": "deadbeef",
			"stateless_reset_token": "0102030405060708090a0b0c0d0e0f10"
		}`,
	)
}

func TestPathRetireConnectionIDFrame(t *testing.T) {
	check(t,
		&PathRetireConnectionIDFrame{PathID: 2, SequenceNumber: 1337},
		`{
			"frame_type": "path_retire_connection_id",
			"path_id": 2,
			"sequence_number": 1337
		}`,
	)
}

func TestMaxPathIDFrame(t *testing.T) {
	check(t,
		&MaxPathIDFrame{MaximumPathID: 1337},
		`{
			"frame_type": "max_path_id",
			"maximum_path_id": 1337
		}`,
	)
}

func TestPathsBlockedFrame(t *testing.T) {
	check(t,
		&PathsBlockedFrame{MaximumPathID: 1337},
		`{
			"frame_type": "paths_blocked",
			"maximum_path_id": 1337
		}`,
	)
}

func TestPathCIDsBlockedFrame(t *testing.T) {
	check(t,
		&PathCIDsBlockedFrame{PathID: 3, NextSequenceNumber: 7},
		`{
			"frame_type": "path_cids_blocked",
			"path_id": 3,
			"next_sequence_number": 7
		}`,
	)
}

func TestAddAddressFrame(t *testing.T) {
	check(t,
		&AddAddressFrame{AddressID: 3, SequenceNumber: 1, IPVersion: 4, Address: []byte{192, 0, 2, 1}, Port: 4433},
		`{
			"frame_type": "add_address",
			"address_id": 3,
			"sequence_number": 1,
			"ip_version": 4,
			"ip": "192.0.2.1",
			"port": 4433
		}`,
	)
	check(t,
		&AddAddressFrame{AddressID: 0, IPVersion: 6, Address: []byte{0x20, 0x01, 0x0d, 0xb8, 15: 1}, Port: 443},
		`{
			"frame_type": "add_address",
			"address_id": 0,
			"sequence_number": 0,
			"ip_version": 6,
			"ip": "2001:db8::1",
			"port": 443
		}`,
	)
}

func TestObservedAddressFrame(t *testing.T) {
	check(t,
		&ObservedAddressFrame{SequenceNumber: 7, Address: netip.MustParseAddrPort("192.0.2.1:4433")},
		`{
			"frame_type": "observed_address",
			"sequence_number": 7,
			"ip": "192.0.2.1",
			"port": 4433
		}`,
	)
	check(t,
		&ObservedAddressFrame{Address: netip.MustParseAddrPort("[2001:db8::1]:443")},
		`{
			"frame_type": "observed_address",
			"sequence_number": 0,
			"ip": "2001:db8::1",
			"port": 443
		}`,
	)
}

func TestRedactedAddressFrames(t *testing.T) {
	for _, tc := range []struct {
		frame    any
		expected string
	}{
		{
			frame:    &AddAddressFrame{AddressID: 3, SequenceNumber: 1, IPVersion: 4, Address: []byte{192, 0, 2, 1}, Port: 4433},
			expected: `{"frame_type": "add_address", "address_id": 3, "sequence_number": 1, "ip_version": 4, "ip": "***"}`,
		},
		{
			frame:    &ObservedAddressFrame{SequenceNumber: 7, Address: netip.MustParseAddrPort("192.0.2.1:4433")},
			expected: `{"frame_type": "observed_address", "sequence_number": 7, "ip": "***"}`,
		},
	} {
		var buf bytes.Buffer
		require.NoError(t, (Frame{Frame: tc.frame, RedactedAddress: new("***")}).Encode(jsontext.NewEncoder(&buf)))
		require.JSONEq(t, tc.expected, buf.String())
	}
}

func TestUnknownFrame(t *testing.T) {
	check(t,
		&UnknownFrame{FrameType: 0x1f0f9c0d40},
		`{
			"frame_type": "unknown",
			"frame_type_value": 133405871424
		}`,
	)
}
