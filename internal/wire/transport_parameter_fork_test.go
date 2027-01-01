package wire

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"testing"

	"github.com/AeonDave/mp-quic-go/internal/protocol"
	"github.com/AeonDave/mp-quic-go/internal/qerr"
	"github.com/AeonDave/mp-quic-go/quicvarint"
	"github.com/stretchr/testify/require"
)

func TestTransportParametersStringRepresentationWithInitialMaxPathID(t *testing.T) {
	p := &TransportParameters{
		OriginalDestinationConnectionID: protocol.ParseConnectionID([]byte{0xde, 0xad, 0xbe, 0xef}),
		InitialSourceConnectionID:       protocol.ParseConnectionID([]byte{0xde, 0xca, 0xfb, 0xad}),
		ActiveConnectionIDLimit:         2,
		MaxDatagramFrameSize:            protocol.InvalidByteCount,
		InitialMaxPathID:                42,
		HasInitialMaxPathID:             true,
	}
	expected := "&wire.TransportParameters{OriginalDestinationConnectionID: deadbeef, InitialSourceConnectionID: decafbad, InitialMaxStreamDataBidiLocal: 0, InitialMaxStreamDataBidiRemote: 0, InitialMaxStreamDataUni: 0, InitialMaxData: 0, MaxBidiStreamNum: 0, MaxUniStreamNum: 0, MaxIdleTimeout: 0s, AckDelayExponent: 0, MaxAckDelay: 0s, ActiveConnectionIDLimit: 2, EnableResetStreamAt: false, InitialMaxPathID: 42}"
	require.Equal(t, expected, p.String())

	p.InitialMaxPathID = 0
	require.Contains(t, p.String(), "InitialMaxPathID: 0}")
	p.HasInitialMaxPathID = false
	require.NotContains(t, p.String(), "InitialMaxPathID")
}

// The grease_quic_bit transport parameter (RFC 9287) has an empty value.
func TestGreaseQUICBitTransportParameter(t *testing.T) {
	for _, pers := range []protocol.Perspective{protocol.PerspectiveClient, protocol.PerspectiveServer} {
		t.Run(pers.String(), func(t *testing.T) {
			params := &TransportParameters{
				StatelessResetToken:     &protocol.StatelessResetToken{},
				ActiveConnectionIDLimit: 2,
				MaxDatagramFrameSize:    protocol.InvalidByteCount,
			}
			if pers == protocol.PerspectiveClient {
				params.StatelessResetToken = nil
			}
			expected := quicvarint.Append(nil, 0x2ab2)
			expected = quicvarint.Append(expected, 0)

			data := params.Marshal(pers)
			require.False(t, bytes.Contains(data, expected))
			p := &TransportParameters{}
			require.NoError(t, p.Unmarshal(data, pers))
			require.False(t, p.GreaseQUICBit)
			require.NotContains(t, p.String(), "GreaseQUICBit")

			params.GreaseQUICBit = true
			data = params.Marshal(pers)
			require.True(t, bytes.Contains(data, expected))
			p = &TransportParameters{}
			require.NoError(t, p.Unmarshal(data, pers))
			require.True(t, p.GreaseQUICBit)
			require.Contains(t, p.String(), "GreaseQUICBit: true")
		})
	}

	// section 3 of RFC 9287
	t.Run("non-empty value", func(t *testing.T) {
		b := quicvarint.Append(nil, 0x2ab2)
		b = quicvarint.Append(b, 1)
		b = append(b, 1)
		b = appendInitialSourceConnectionID(b)
		err := (&TransportParameters{}).Unmarshal(b, protocol.PerspectiveClient)
		var transportErr *qerr.TransportError
		require.ErrorAs(t, err, &transportErr)
		require.Equal(t, qerr.TransportParameterError, transportErr.ErrorCode)
		require.Equal(t, "wrong length for grease_quic_bit: 1 (expected empty)", transportErr.ErrorMessage)
	})

	t.Run("duplicate", func(t *testing.T) {
		b := quicvarint.Append(nil, 0x2ab2)
		b = quicvarint.Append(b, 0)
		b = quicvarint.Append(b, 0x2ab2)
		b = quicvarint.Append(b, 0)
		b = appendInitialSourceConnectionID(b)
		err := (&TransportParameters{}).Unmarshal(b, protocol.PerspectiveClient)
		var transportErr *qerr.TransportError
		require.ErrorAs(t, err, &transportErr)
		require.Equal(t, qerr.TransportParameterError, transportErr.ErrorCode)
		require.Equal(t, "received duplicate transport parameter 0x2ab2", transportErr.ErrorMessage)
	})

	// A server must not set the QUIC Bit to 0 based on a previous connection (section 3.1 of RFC 9287).
	t.Run("not saved in session ticket", func(t *testing.T) {
		params := &TransportParameters{
			ActiveConnectionIDLimit: 2,
			MaxDatagramFrameSize:    protocol.InvalidByteCount,
			GreaseQUICBit:           true,
		}
		b := params.MarshalForSessionTicket(nil)
		var tp TransportParameters
		require.NoError(t, tp.UnmarshalFromSessionTicket(b))
		require.False(t, tp.GreaseQUICBit)

		b = quicvarint.Append(b, 0x2ab2)
		b = quicvarint.Append(b, 0)
		require.EqualError(t, tp.UnmarshalFromSessionTicket(b), "grease_quic_bit in session ticket")
	})
}

func TestVersionInformationTransportParameter(t *testing.T) {
	appendVersionInformation := func(b []byte, versions ...uint32) []byte {
		b = quicvarint.Append(b, uint64(versionInformationParameterID))
		b = quicvarint.Append(b, uint64(4*len(versions)))
		for _, v := range versions {
			b = binary.BigEndian.AppendUint32(b, v)
		}
		return b
	}

	t.Run("absent", func(t *testing.T) {
		data := (&TransportParameters{ActiveConnectionIDLimit: 2}).Marshal(protocol.PerspectiveClient)
		var p TransportParameters
		require.NoError(t, p.Unmarshal(data, protocol.PerspectiveClient))
		require.Nil(t, p.VersionInformation)
		require.NotContains(t, p.String(), "VersionInformation")
	})

	t.Run("wire encoding", func(t *testing.T) {
		data := (&TransportParameters{
			ActiveConnectionIDLimit: 2,
			VersionInformation: &VersionInformation{
				ChosenVersion:     protocol.Version1,
				AvailableVersions: []protocol.Version{protocol.Version1, protocol.Version2},
			},
		}).Marshal(protocol.PerspectiveClient)
		require.True(t, bytes.Contains(data, []byte{0x11, 12, 0, 0, 0, 1, 0, 0, 0, 1, 0x6b, 0x33, 0x43, 0xcf}))
	})

	t.Run("sent by the client", func(t *testing.T) {
		data := appendInitialSourceConnectionID(appendVersionInformation(nil, 1, 0x6b3343cf, 1))
		var p TransportParameters
		require.NoError(t, p.Unmarshal(data, protocol.PerspectiveClient))
		require.Equal(t, &VersionInformation{
			ChosenVersion:     protocol.Version1,
			AvailableVersions: []protocol.Version{protocol.Version2, protocol.Version1},
		}, p.VersionInformation)
		require.Contains(t, p.String(), "VersionInformation: {ChosenVersion: v1, AvailableVersions: [v2 v1]}")
	})

	t.Run("sent by the server, with empty Available Versions", func(t *testing.T) {
		// Section 3 of RFC 9368: the server's Available Versions field may be empty,
		// and it doesn't need to contain the Chosen Version.
		data := appendVersionInformation(nil, 0x6b3343cf)
		data = quicvarint.Append(data, uint64(originalDestinationConnectionIDParameterID))
		data = quicvarint.Append(data, 0)
		data = appendInitialSourceConnectionID(data)
		var p TransportParameters
		require.NoError(t, p.Unmarshal(data, protocol.PerspectiveServer))
		require.Equal(t, protocol.Version2, p.VersionInformation.ChosenVersion)
		require.Empty(t, p.VersionInformation.AvailableVersions)

		data = appendVersionInformation(nil, 0x6b3343cf, 1, 0x1a2a3a4a)
		data = quicvarint.Append(data, uint64(originalDestinationConnectionIDParameterID))
		data = quicvarint.Append(data, 0)
		data = appendInitialSourceConnectionID(data)
		require.NoError(t, p.Unmarshal(data, protocol.PerspectiveServer))
		require.Equal(t, []protocol.Version{protocol.Version1, 0x1a2a3a4a}, p.VersionInformation.AvailableVersions)
	})

	// Section 4 of RFC 9368: parsing failures are TRANSPORT_PARAMETER_ERRORs.
	for _, tc := range []struct {
		name   string
		data   []byte
		sentBy protocol.Perspective
		errMsg string
	}{
		{
			name:   "empty",
			data:   appendVersionInformation(nil),
			sentBy: protocol.PerspectiveClient,
			errMsg: "invalid length for version_information: 0",
		},
		{
			name: "length not divisible by four",
			data: func() []byte {
				b := quicvarint.Append(nil, uint64(versionInformationParameterID))
				b = quicvarint.Append(b, 6)
				return append(b, 0, 0, 0, 1, 0, 0)
			}(),
			sentBy: protocol.PerspectiveServer,
			errMsg: "invalid length for version_information: 6",
		},
		{
			name:   "Chosen Version is 0",
			data:   appendVersionInformation(nil, 0, 1),
			sentBy: protocol.PerspectiveServer,
			errMsg: "version_information: Chosen Version is 0",
		},
		{
			name:   "Available Version is 0",
			data:   appendVersionInformation(nil, 1, 1, 0),
			sentBy: protocol.PerspectiveServer,
			errMsg: "version_information: Available Version is 0",
		},
		{
			name:   "client's Chosen Version not contained in Available Versions",
			data:   appendVersionInformation(nil, 1, 0x6b3343cf),
			sentBy: protocol.PerspectiveClient,
			errMsg: "version_information: Chosen Version v1 not contained in Available Versions [v2]",
		},
		{
			name:   "client's empty Available Versions",
			data:   appendVersionInformation(nil, 1),
			sentBy: protocol.PerspectiveClient,
			errMsg: "version_information: Chosen Version v1 not contained in Available Versions []",
		},
		{
			name:   "duplicate",
			data:   appendVersionInformation(appendVersionInformation(nil, 1, 1), 1, 1),
			sentBy: protocol.PerspectiveClient,
			errMsg: "received duplicate transport parameter 0x11",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			data := appendInitialSourceConnectionID(tc.data)
			if tc.sentBy == protocol.PerspectiveServer {
				data = quicvarint.Append(data, uint64(originalDestinationConnectionIDParameterID))
				data = quicvarint.Append(data, 0)
			}
			var p TransportParameters
			err := p.Unmarshal(data, tc.sentBy)
			require.Equal(t, &qerr.TransportError{
				ErrorCode:    qerr.TransportParameterError,
				ErrorMessage: tc.errMsg,
			}, err)
		})
	}
}

func TestVersionInformationNotSavedInSessionTicket(t *testing.T) {
	params := &TransportParameters{
		ActiveConnectionIDLimit: 2,
		MaxDatagramFrameSize:    protocol.InvalidByteCount,
		VersionInformation: &VersionInformation{
			ChosenVersion:     protocol.Version1,
			AvailableVersions: []protocol.Version{protocol.Version1},
		},
	}
	var tp TransportParameters
	require.NoError(t, tp.UnmarshalFromSessionTicket(params.MarshalForSessionTicket(nil)))
	require.Nil(t, tp.VersionInformation)

	// a session ticket containing the parameter is rejected
	b := quicvarint.Append(nil, transportParameterMarshalingVersion)
	b = quicvarint.Append(b, uint64(versionInformationParameterID))
	b = quicvarint.Append(b, 8)
	b = append(b, 0, 0, 0, 1, 0, 0, 0, 1)
	require.EqualError(t, tp.UnmarshalFromSessionTicket(b), "version_information in session ticket")
}

func TestInitialMaxPathIDTransportParameter(t *testing.T) {
	t.Run("absent", func(t *testing.T) {
		for _, pers := range []protocol.Perspective{protocol.PerspectiveClient, protocol.PerspectiveServer} {
			params := &TransportParameters{
				StatelessResetToken:     &protocol.StatelessResetToken{},
				ActiveConnectionIDLimit: 2,
				MaxDatagramFrameSize:    protocol.InvalidByteCount,
				// ignored, since HasInitialMaxPathID is not set
				InitialMaxPathID: 42,
			}
			if pers == protocol.PerspectiveClient {
				params.StatelessResetToken = nil
			}
			data := params.Marshal(pers)
			p := &TransportParameters{}
			require.NoError(t, p.Unmarshal(data, pers))
			require.False(t, p.HasInitialMaxPathID)
			require.Zero(t, p.InitialMaxPathID)
		}
	})

	for _, val := range []protocol.PathID{0, 1, protocol.MaxPathID, protocol.MaxPathID + 1, quicvarint.Max} {
		t.Run(fmt.Sprintf("value %d", val), func(t *testing.T) {
			for _, pers := range []protocol.Perspective{protocol.PerspectiveClient, protocol.PerspectiveServer} {
				params := &TransportParameters{
					StatelessResetToken:     &protocol.StatelessResetToken{},
					ActiveConnectionIDLimit: 2,
					MaxDatagramFrameSize:    protocol.InvalidByteCount,
					InitialMaxPathID:        val,
					HasInitialMaxPathID:     true,
				}
				if pers == protocol.PerspectiveClient {
					params.StatelessResetToken = nil
				}
				data := params.Marshal(pers)
				expected := quicvarint.Append(nil, 0x3e)
				expected = quicvarint.Append(expected, uint64(quicvarint.Len(uint64(val))))
				expected = quicvarint.Append(expected, uint64(val))
				require.True(t, bytes.Contains(data, expected))
				p := &TransportParameters{}
				require.NoError(t, p.Unmarshal(data, pers))
				require.True(t, p.HasInitialMaxPathID)
				require.Equal(t, val, p.InitialMaxPathID)
			}
		})
	}

	// The value is a varint. Like all other parameters, the length must match its encoding.
	t.Run("malformed", func(t *testing.T) {
		for _, tc := range []struct {
			name string
			val  []byte
		}{
			{name: "empty", val: []byte{}},
			{name: "too long", val: []byte{0x1, 0x2}},
			{name: "too short", val: []byte{0x40}},
			{name: "non-minimal encoding with wrong length", val: append(quicvarint.AppendWithLen(nil, 1, 2), 0)},
		} {
			t.Run(tc.name, func(t *testing.T) {
				b := quicvarint.Append(nil, 0x3e)
				b = quicvarint.Append(b, uint64(len(tc.val)))
				b = append(b, tc.val...)
				b = appendInitialSourceConnectionID(b)
				err := (&TransportParameters{}).Unmarshal(b, protocol.PerspectiveClient)
				var transportErr *qerr.TransportError
				require.ErrorAs(t, err, &transportErr)
				require.Equal(t, qerr.TransportParameterError, transportErr.ErrorCode)
			})
		}
	})

	t.Run("duplicate", func(t *testing.T) {
		b := quicvarint.Append(nil, 0x3e)
		b = quicvarint.Append(b, 1)
		b = quicvarint.Append(b, 2)
		b = quicvarint.Append(b, 0x3e)
		b = quicvarint.Append(b, 1)
		b = quicvarint.Append(b, 2)
		b = appendInitialSourceConnectionID(b)
		err := (&TransportParameters{}).Unmarshal(b, protocol.PerspectiveClient)
		var transportErr *qerr.TransportError
		require.ErrorAs(t, err, &transportErr)
		require.Equal(t, qerr.TransportParameterError, transportErr.ErrorCode)
		require.Equal(t, "received duplicate transport parameter 0x3e", transportErr.ErrorMessage)
	})
}

// Section 2.1 of draft-ietf-quic-multipath: initial_max_path_id must not be remembered.
func TestInitialMaxPathIDNotSavedInSessionTicket(t *testing.T) {
	params := &TransportParameters{
		InitialMaxStreamDataBidiLocal: 1,
		ActiveConnectionIDLimit:       2,
		MaxDatagramFrameSize:          protocol.InvalidByteCount,
		InitialMaxPathID:              3,
		HasInitialMaxPathID:           true,
	}
	b := params.MarshalForSessionTicket(nil)
	withoutPathID := *params
	withoutPathID.InitialMaxPathID = 0
	withoutPathID.HasInitialMaxPathID = false
	require.Equal(t, withoutPathID.MarshalForSessionTicket(nil), b)

	var tp TransportParameters
	require.NoError(t, tp.UnmarshalFromSessionTicket(b))
	require.False(t, tp.HasInitialMaxPathID)
	require.Zero(t, tp.InitialMaxPathID)

	// a session ticket containing the parameter is rejected
	b = quicvarint.Append(b, 0x3e)
	b = quicvarint.Append(b, 1)
	b = quicvarint.Append(b, 3)
	require.EqualError(t, tp.UnmarshalFromSessionTicket(b), "initial_max_path_id in session ticket")
}

// The add_address transport parameter of the address advertisement extension has an empty value.
func TestAddAddressTransportParameter(t *testing.T) {
	// the codepoint is not a reserved value (section 18.1 of RFC 9000)
	require.NotZero(t, (uint64(addAddressParameterID)-27)%31)

	for _, pers := range []protocol.Perspective{protocol.PerspectiveClient, protocol.PerspectiveServer} {
		t.Run(pers.String(), func(t *testing.T) {
			params := &TransportParameters{
				StatelessResetToken:     &protocol.StatelessResetToken{},
				ActiveConnectionIDLimit: 2,
				MaxDatagramFrameSize:    protocol.InvalidByteCount,
			}
			if pers == protocol.PerspectiveClient {
				params.StatelessResetToken = nil
			}
			expected := quicvarint.Append(nil, 0x1f0f9c0d40)
			expected = quicvarint.Append(expected, 0)

			data := params.Marshal(pers)
			require.False(t, bytes.Contains(data, expected))
			p := &TransportParameters{}
			require.NoError(t, p.Unmarshal(data, pers))
			require.False(t, p.EnableAddAddress)

			params.EnableAddAddress = true
			data = params.Marshal(pers)
			require.True(t, bytes.Contains(data, expected))
			p = &TransportParameters{}
			require.NoError(t, p.Unmarshal(data, pers))
			require.True(t, p.EnableAddAddress)
			require.Contains(t, p.String(), "EnableAddAddress: true")
		})
	}

	t.Run("non-empty value", func(t *testing.T) {
		b := quicvarint.Append(nil, 0x1f0f9c0d40)
		b = quicvarint.Append(b, 1)
		b = append(b, 1)
		b = appendInitialSourceConnectionID(b)
		err := (&TransportParameters{}).Unmarshal(b, protocol.PerspectiveClient)
		var transportErr *qerr.TransportError
		require.ErrorAs(t, err, &transportErr)
		require.Equal(t, qerr.TransportParameterError, transportErr.ErrorCode)
		require.Equal(t, "wrong length for add_address: 1 (expected empty)", transportErr.ErrorMessage)
	})

	t.Run("duplicate", func(t *testing.T) {
		b := quicvarint.Append(nil, 0x1f0f9c0d40)
		b = quicvarint.Append(b, 0)
		b = quicvarint.Append(b, 0x1f0f9c0d40)
		b = quicvarint.Append(b, 0)
		b = appendInitialSourceConnectionID(b)
		err := (&TransportParameters{}).Unmarshal(b, protocol.PerspectiveClient)
		var transportErr *qerr.TransportError
		require.ErrorAs(t, err, &transportErr)
		require.Equal(t, qerr.TransportParameterError, transportErr.ErrorCode)
		require.Equal(t, "received duplicate transport parameter 0x1f0f9c0d40", transportErr.ErrorMessage)
	})

	// The extension is only used together with IETF Multipath QUIC, whose transport parameter is not remembered
	// for 0-RTT either.
	t.Run("not saved in session ticket", func(t *testing.T) {
		params := &TransportParameters{
			ActiveConnectionIDLimit: 2,
			MaxDatagramFrameSize:    protocol.InvalidByteCount,
			EnableAddAddress:        true,
		}
		b := params.MarshalForSessionTicket(nil)
		var tp TransportParameters
		require.NoError(t, tp.UnmarshalFromSessionTicket(b))
		require.False(t, tp.EnableAddAddress)

		b = quicvarint.Append(b, 0x1f0f9c0d40)
		b = quicvarint.Append(b, 0)
		require.EqualError(t, tp.UnmarshalFromSessionTicket(b), "add_address in session ticket")
	})
}

// Versions of this module before IETF Multipath QUIC was implemented (up to v0.1.3, and v0.2.0) negotiated their own
// multipath protocol, using a transport parameter from the private use range. Peers sending it are treated like
// peers that don't support multipath: the parameter is ignored, like any other unknown transport parameter
// (section 18.1 of RFC 9000). Session tickets that remembered it are not used for 0-RTT.
func TestAddressDiscoveryTransportParameter(t *testing.T) {
	for _, tc := range []struct {
		mode               AddressDiscoveryMode
		value              uint64
		provides, receives bool
	}{
		{mode: AddressDiscoveryProvide, value: 0, provides: true},
		{mode: AddressDiscoveryReceive, value: 1, receives: true},
		{mode: AddressDiscoveryProvideAndReceive, value: 2, provides: true, receives: true},
	} {
		t.Run(tc.mode.String(), func(t *testing.T) {
			require.Equal(t, tc.provides, tc.mode.Provides())
			require.Equal(t, tc.receives, tc.mode.Receives())
			for _, pers := range []protocol.Perspective{protocol.PerspectiveClient, protocol.PerspectiveServer} {
				params := &TransportParameters{
					ActiveConnectionIDLimit: 2,
					MaxDatagramFrameSize:    protocol.InvalidByteCount,
					AddressDiscovery:        tc.mode,
				}
				expected := quicvarint.Append(nil, 0x9f81a176)
				expected = quicvarint.Append(expected, uint64(quicvarint.Len(tc.value)))
				expected = quicvarint.Append(expected, tc.value)
				data := params.Marshal(pers)
				require.True(t, bytes.Contains(data, expected))
				p := &TransportParameters{}
				require.NoError(t, p.Unmarshal(data, pers))
				require.Equal(t, tc.mode, p.AddressDiscovery)
				require.Contains(t, p.String(), "AddressDiscovery: "+tc.mode.String())
			}
		})
	}

	t.Run("not sent", func(t *testing.T) {
		require.False(t, AddressDiscoveryUnsupported.Provides())
		require.False(t, AddressDiscoveryUnsupported.Receives())
		params := &TransportParameters{
			ActiveConnectionIDLimit: 2,
			MaxDatagramFrameSize:    protocol.InvalidByteCount,
		}
		data := params.Marshal(protocol.PerspectiveClient)
		require.False(t, bytes.Contains(data, quicvarint.Append(nil, 0x9f81a176)))
		p := &TransportParameters{}
		require.NoError(t, p.Unmarshal(data, protocol.PerspectiveClient))
		require.Equal(t, AddressDiscoveryUnsupported, p.AddressDiscovery)
		require.NotContains(t, p.String(), "AddressDiscovery")
	})

	// Section 3 of draft-ietf-quic-address-discovery-01:
	// Any other value is a TRANSPORT_PARAMETER_ERROR.
	t.Run("invalid value", func(t *testing.T) {
		for _, val := range []uint64{3, 4, 1 << 20, quicvarint.Max} {
			b := quicvarint.Append(nil, 0x9f81a176)
			b = quicvarint.Append(b, uint64(quicvarint.Len(val)))
			b = quicvarint.Append(b, val)
			b = appendInitialSourceConnectionID(b)
			err := (&TransportParameters{}).Unmarshal(b, protocol.PerspectiveClient)
			var transportErr *qerr.TransportError
			require.ErrorAs(t, err, &transportErr)
			require.Equal(t, qerr.TransportParameterError, transportErr.ErrorCode)
			require.Equal(t, fmt.Sprintf("invalid value for address_discovery: %d", val), transportErr.ErrorMessage)
		}
	})

	t.Run("inconsistent length", func(t *testing.T) {
		b := quicvarint.Append(nil, 0x9f81a176)
		b = quicvarint.Append(b, 2)
		b = append(b, 1, 0)
		b = appendInitialSourceConnectionID(b)
		err := (&TransportParameters{}).Unmarshal(b, protocol.PerspectiveClient)
		var transportErr *qerr.TransportError
		require.ErrorAs(t, err, &transportErr)
		require.Equal(t, qerr.TransportParameterError, transportErr.ErrorCode)
	})

	t.Run("duplicate", func(t *testing.T) {
		b := quicvarint.Append(nil, 0x9f81a176)
		b = quicvarint.Append(b, 1)
		b = quicvarint.Append(b, 0)
		b = quicvarint.Append(b, 0x9f81a176)
		b = quicvarint.Append(b, 1)
		b = quicvarint.Append(b, 2)
		b = appendInitialSourceConnectionID(b)
		err := (&TransportParameters{}).Unmarshal(b, protocol.PerspectiveClient)
		var transportErr *qerr.TransportError
		require.ErrorAs(t, err, &transportErr)
		require.Equal(t, qerr.TransportParameterError, transportErr.ErrorCode)
		require.Equal(t, "received duplicate transport parameter 0x9f81a176", transportErr.ErrorMessage)
	})

	// Section 3 of draft-ietf-quic-address-discovery-01:
	// When using 0-RTT, both endpoints remember the value of the transport parameter.
	t.Run("saved in session ticket", func(t *testing.T) {
		for _, mode := range []AddressDiscoveryMode{AddressDiscoveryUnsupported, AddressDiscoveryProvide, AddressDiscoveryReceive, AddressDiscoveryProvideAndReceive} {
			params := &TransportParameters{
				ActiveConnectionIDLimit: 2,
				MaxDatagramFrameSize:    protocol.InvalidByteCount,
				AddressDiscovery:        mode,
			}
			var tp TransportParameters
			require.NoError(t, tp.UnmarshalFromSessionTicket(params.MarshalForSessionTicket(nil)))
			require.Equal(t, mode, tp.AddressDiscovery)
		}
	})
}

// If 0-RTT is accepted, the server must not disable QUIC Address Discovery,
// or change the value of the address_discovery transport parameter
// (section 3 of draft-ietf-quic-address-discovery-01).
func TestAddressDiscoveryTransportParameterFor0RTT(t *testing.T) {
	modes := []AddressDiscoveryMode{AddressDiscoveryUnsupported, AddressDiscoveryProvide, AddressDiscoveryReceive, AddressDiscoveryProvideAndReceive}
	for _, saved := range modes {
		for _, current := range modes {
			savedParams := &TransportParameters{ActiveConnectionIDLimit: 2, MaxDatagramFrameSize: protocol.InvalidByteCount, AddressDiscovery: saved}
			params := &TransportParameters{ActiveConnectionIDLimit: 2, MaxDatagramFrameSize: protocol.InvalidByteCount, AddressDiscovery: current}
			require.Equal(t, saved == current, params.ValidFor0RTT(savedParams), "saved: %s, current: %s", saved, current)
			require.Equal(t, saved == current, params.ValidForUpdate(savedParams), "saved: %s, current: %s", saved, current)
		}
	}
}

func TestRemovedMultipathTransportParameter(t *testing.T) {
	// the transport parameter IDs used by v0.1.3 and by v0.2.0
	for _, id := range []uint64{133405871402, 133405871403} {
		t.Run(fmt.Sprintf("%#x", id), func(t *testing.T) {
			b := quicvarint.Append(nil, id)
			b = quicvarint.Append(b, 0)
			b = appendInitialSourceConnectionID(b)
			p := &TransportParameters{}
			require.NoError(t, p.Unmarshal(b, protocol.PerspectiveClient))
			require.False(t, p.HasInitialMaxPathID)
			require.NotContains(t, string(p.Marshal(protocol.PerspectiveClient)), string(quicvarint.Append(nil, id)))

			ticket := (&TransportParameters{ActiveConnectionIDLimit: 2, MaxDatagramFrameSize: protocol.InvalidByteCount}).MarshalForSessionTicket(nil)
			ticket = quicvarint.Append(ticket, id)
			ticket = quicvarint.Append(ticket, 0)
			require.EqualError(t,
				(&TransportParameters{}).UnmarshalFromSessionTicket(ticket),
				fmt.Sprintf("unknown transport parameter %#x in session ticket", id),
			)
		})
	}
}
