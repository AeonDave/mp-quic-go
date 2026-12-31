package wire

import (
	"net/netip"
	"testing"

	"github.com/AeonDave/mp-quic-go/internal/protocol"
	"github.com/AeonDave/mp-quic-go/internal/qerr"
	"github.com/AeonDave/mp-quic-go/quicvarint"
	"github.com/stretchr/testify/require"
)

type multipathTestFrame struct {
	name      string
	frameType FrameType
	frame     Frame
}

// multipathTestFrames returns one frame of every frame type of the multipath extension.
func multipathTestFrames() []multipathTestFrame {
	return []multipathTestFrame{
		{
			name:      "PATH_ACK",
			frameType: FrameTypePathAck,
			frame:     &AckFrame{AckRanges: []AckRange{{Smallest: 10, Largest: 20}}, PathID: 3, HasPathID: true},
		},
		{
			name:      "PATH_ACK with ECN",
			frameType: FrameTypePathAckECN,
			frame:     &AckFrame{AckRanges: []AckRange{{Smallest: 10, Largest: 20}}, ECT0: 1, PathID: 3, HasPathID: true},
		},
		{
			name:      "PATH_ABANDON",
			frameType: FrameTypePathAbandon,
			frame:     &PathAbandonFrame{PathID: 1, ErrorCode: 0x3e},
		},
		{
			name:      "PATH_STATUS_BACKUP",
			frameType: FrameTypePathStatusBackup,
			frame:     &PathStatusFrame{PathID: 2, SequenceNumber: 3, Backup: true},
		},
		{
			name:      "PATH_STATUS_AVAILABLE",
			frameType: FrameTypePathStatusAvailable,
			frame:     &PathStatusFrame{PathID: 2, SequenceNumber: 4},
		},
		{
			name:      "PATH_NEW_CONNECTION_ID",
			frameType: FrameTypePathNewConnectionID,
			frame: &PathNewConnectionIDFrame{
				PathID:              1,
				SequenceNumber:      2,
				RetirePriorTo:       1,
				ConnectionID:        protocol.ParseConnectionID([]byte{0xde, 0xad, 0xbe, 0xef}),
				StatelessResetToken: protocol.StatelessResetToken{0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15},
			},
		},
		{
			name:      "PATH_RETIRE_CONNECTION_ID",
			frameType: FrameTypePathRetireConnectionID,
			frame:     &PathRetireConnectionIDFrame{PathID: 1, SequenceNumber: 2},
		},
		{
			name:      "MAX_PATH_ID",
			frameType: FrameTypeMaxPathID,
			frame:     &MaxPathIDFrame{MaximumPathID: 7},
		},
		{
			name:      "PATHS_BLOCKED",
			frameType: FrameTypePathsBlocked,
			frame:     &PathsBlockedFrame{MaximumPathID: 7},
		},
		{
			name:      "PATH_CIDS_BLOCKED",
			frameType: FrameTypePathCIDsBlocked,
			frame:     &PathCIDsBlockedFrame{PathID: 3, NextSequenceNumber: 5},
		},
	}
}

func TestFrameParserMultipathFrames(t *testing.T) {
	encLevels := []protocol.EncryptionLevel{
		protocol.EncryptionInitial,
		protocol.EncryptionHandshake,
		protocol.Encryption0RTT,
		protocol.Encryption1RTT,
	}
	for _, tc := range multipathTestFrames() {
		t.Run(tc.name, func(t *testing.T) {
			b, err := tc.frame.Append(nil, protocol.Version1)
			require.NoError(t, err)
			require.True(t, tc.frameType.IsMultipathFrameType())

			// Unless EnableMultipath was called, the frame types are unknown (section 12.4 of RFC 9000).
			for _, enableAddAddress := range []bool{false, true} {
				parser := NewFrameParser(true, true, true)
				if enableAddAddress {
					parser.EnableAddAddress()
				}
				require.False(t, parser.IsKnownFrameType(tc.frameType))
				for _, encLevel := range encLevels {
					_, _, err := parser.ParseType(b, encLevel)
					checkFrameUnsupported(t, err, uint64(tc.frameType))
				}
			}

			parser := NewFrameParser(false, false, false)
			parser.EnableMultipath()
			parser.SetAckDelayExponent(protocol.AckDelayExponent)
			require.True(t, parser.IsKnownFrameType(tc.frameType))
			// Section 4 of draft-ietf-quic-multipath: the frames are only allowed in 1-RTT packets.
			for _, encLevel := range encLevels[:3] {
				_, _, err := parser.ParseType(b, encLevel)
				var transportErr *qerr.TransportError
				require.ErrorAs(t, err, &transportErr)
				require.Equal(t, qerr.ProtocolViolation, transportErr.ErrorCode, "encryption level %s", encLevel)
				require.Equal(t, uint64(tc.frameType), transportErr.FrameType)
			}

			frameType, l, err := parser.ParseType(b, protocol.Encryption1RTT)
			require.NoError(t, err)
			require.Equal(t, tc.frameType, frameType)
			require.Equal(t, quicvarint.Len(uint64(tc.frameType)), l)
			var frame Frame
			var n int
			if frameType.IsPathAckFrameType() {
				require.False(t, frameType.IsAckFrameType())
				frame, n, err = parser.ParseAckFrame(frameType, b[l:], protocol.Encryption1RTT, protocol.Version1)
			} else {
				frame, n, err = parser.ParseLessCommonFrame(frameType, b[l:], protocol.Version1)
			}
			require.NoError(t, err)
			require.Equal(t, tc.frame, frame)
			require.Equal(t, len(b)-l, n)

			// truncated frames are a FRAME_ENCODING_ERROR
			if frameType.IsPathAckFrameType() {
				_, _, err = parser.ParseAckFrame(frameType, b[l:len(b)-1], protocol.Encryption1RTT, protocol.Version1)
			} else {
				_, _, err = parser.ParseLessCommonFrame(frameType, b[l:len(b)-1], protocol.Version1)
			}
			var transportErr *qerr.TransportError
			require.ErrorAs(t, err, &transportErr)
			require.Equal(t, qerr.FrameEncodingError, transportErr.ErrorCode)
			require.Equal(t, uint64(tc.frameType), transportErr.FrameType)
		})
	}
}

// Unknown frame types are passed to the extension frame handler.
// This includes the multipath frame types, unless EnableMultipath was called.
func TestFrameParserMultipathFramesAllowUnknownFrameTypes(t *testing.T) {
	for _, tc := range multipathTestFrames() {
		t.Run(tc.name, func(t *testing.T) {
			b, err := tc.frame.Append(nil, protocol.Version1)
			require.NoError(t, err)

			parser := NewFrameParser(true, true, true)
			parser.AllowUnknownFrameTypes()
			for _, encLevel := range []protocol.EncryptionLevel{protocol.Encryption0RTT, protocol.Encryption1RTT} {
				frameType, _, err := parser.ParseType(b, encLevel)
				require.NoError(t, err)
				require.Equal(t, tc.frameType, frameType)
				require.False(t, parser.IsKnownFrameType(frameType))
			}

			parser.EnableMultipath()
			_, _, err = parser.ParseType(b, protocol.Encryption0RTT)
			var transportErr *qerr.TransportError
			require.ErrorAs(t, err, &transportErr)
			require.Equal(t, qerr.ProtocolViolation, transportErr.ErrorCode)
		})
	}
}

func TestFrameParserEnableAddAddress(t *testing.T) {
	f := &AddAddressFrame{AddressID: 1, SequenceNumber: 2, IPVersion: 4, Address: []byte{192, 0, 2, 1}, Port: 4433}
	b, err := f.Append(nil, protocol.Version1)
	require.NoError(t, err)

	// the multipath extension doesn't enable ADD_ADDRESS
	parser := NewFrameParser(true, true, true)
	parser.EnableMultipath()
	require.False(t, parser.IsKnownFrameType(FrameTypeAddAddress))
	_, _, err = parser.ParseType(b, protocol.Encryption1RTT)
	checkFrameUnsupported(t, err, uint64(FrameTypeAddAddress))

	parser = NewFrameParser(true, true, true)
	parser.EnableAddAddress()
	require.True(t, parser.IsKnownFrameType(FrameTypeAddAddress))
	// Like the frames of the multipath extension, ADD_ADDRESS frames are only allowed in 1-RTT packets.
	// In particular, they are never accepted in 0-RTT packets, which can be replayed.
	for _, encLevel := range []protocol.EncryptionLevel{protocol.EncryptionInitial, protocol.EncryptionHandshake, protocol.Encryption0RTT} {
		_, _, err := parser.ParseType(b, encLevel)
		var transportErr *qerr.TransportError
		require.ErrorAs(t, err, &transportErr)
		require.Equal(t, qerr.ProtocolViolation, transportErr.ErrorCode, "encryption level %s", encLevel)
		require.Equal(t, uint64(FrameTypeAddAddress), transportErr.FrameType)
	}
	frameType, l, err := parser.ParseType(b, protocol.Encryption1RTT)
	require.NoError(t, err)
	require.Equal(t, FrameTypeAddAddress, frameType)
	frame, n, err := parser.ParseLessCommonFrame(frameType, b[l:], protocol.Version1)
	require.NoError(t, err)
	require.Equal(t, f, frame)
	require.Equal(t, len(b), l+n)
}

func TestFrameParserEnableObservedAddress(t *testing.T) {
	frames := []*ObservedAddressFrame{
		{SequenceNumber: 1, Address: netip.MustParseAddrPort("192.0.2.1:443")},
		{SequenceNumber: 2, Address: netip.MustParseAddrPort("[2001:db8::1]:4433")},
	}
	for _, f := range frames {
		b, err := f.Append(nil, protocol.Version1)
		require.NoError(t, err)
		typ, _, err := quicvarint.Parse(b)
		require.NoError(t, err)
		frameType := FrameType(typ)

		// Unless EnableObservedAddress was called, the frame types are unknown (section 12.4 of RFC 9000).
		parser := NewFrameParser(true, true, true)
		parser.EnableMultipath()
		parser.EnableAddAddress()
		require.False(t, parser.IsKnownFrameType(frameType))
		_, _, err = parser.ParseType(b, protocol.Encryption1RTT)
		checkFrameUnsupported(t, err, typ)

		parser = NewFrameParser(false, false, false)
		parser.EnableObservedAddress()
		require.True(t, parser.IsKnownFrameType(frameType))
		// Section 4.1 of draft-ietf-quic-address-discovery-01:
		// The frame is only allowed in the application data packet number space.
		for _, encLevel := range []protocol.EncryptionLevel{protocol.EncryptionInitial, protocol.EncryptionHandshake} {
			_, _, err := parser.ParseType(b, encLevel)
			var transportErr *qerr.TransportError
			require.ErrorAs(t, err, &transportErr)
			require.Equal(t, qerr.ProtocolViolation, transportErr.ErrorCode, "encryption level %s", encLevel)
			require.Equal(t, typ, transportErr.FrameType)
		}
		for _, encLevel := range []protocol.EncryptionLevel{protocol.Encryption0RTT, protocol.Encryption1RTT} {
			ft, l, err := parser.ParseType(b, encLevel)
			require.NoError(t, err)
			require.Equal(t, frameType, ft)
			frame, n, err := parser.ParseLessCommonFrame(ft, b[l:], protocol.Version1)
			require.NoError(t, err)
			require.Equal(t, f, frame)
			require.Equal(t, len(b), l+n)

			// truncated frames are a FRAME_ENCODING_ERROR
			_, _, err = parser.ParseLessCommonFrame(ft, b[l:len(b)-1], protocol.Version1)
			var transportErr *qerr.TransportError
			require.ErrorAs(t, err, &transportErr)
			require.Equal(t, qerr.FrameEncodingError, transportErr.ErrorCode)
			require.Equal(t, typ, transportErr.FrameType)
		}
	}
}

// The FrameParser reuses the same AckFrame for ACK and PATH_ACK frames.
func TestFrameParserReusesAckFrameForPathAck(t *testing.T) {
	parser := NewFrameParser(true, true, true)
	parser.EnableMultipath()
	b, err := (&AckFrame{AckRanges: []AckRange{{Smallest: 1, Largest: 5}}, PathID: 42, HasPathID: true}).Append(nil, protocol.Version1)
	require.NoError(t, err)
	b, err = (&AckFrame{AckRanges: []AckRange{{Smallest: 3, Largest: 4}}}).Append(b, protocol.Version1)
	require.NoError(t, err)

	frameType, l, err := parser.ParseType(b, protocol.Encryption1RTT)
	require.NoError(t, err)
	require.Equal(t, FrameTypePathAck, frameType)
	b = b[l:]
	ack, l, err := parser.ParseAckFrame(frameType, b, protocol.Encryption1RTT, protocol.Version1)
	require.NoError(t, err)
	require.True(t, ack.HasPathID)
	require.Equal(t, protocol.PathID(42), ack.PathID)
	b = b[l:]

	frameType, l, err = parser.ParseType(b, protocol.Encryption1RTT)
	require.NoError(t, err)
	require.Equal(t, FrameTypeAck, frameType)
	b = b[l:]
	ack, l, err = parser.ParseAckFrame(frameType, b, protocol.Encryption1RTT, protocol.Version1)
	require.NoError(t, err)
	require.False(t, ack.HasPathID)
	require.Zero(t, ack.PathID)
	require.Equal(t, []AckRange{{Smallest: 3, Largest: 4}}, ack.AckRanges)
	require.Equal(t, len(b), l)
}

// Like ACK frames, PATH_ACK frames are parsed by ParseAckFrame.
func TestFrameParserPathAckNotParsedAsLessCommonFrame(t *testing.T) {
	parser := NewFrameParser(true, true, true)
	parser.EnableMultipath()
	b, err := (&AckFrame{AckRanges: []AckRange{{Smallest: 1, Largest: 5}}, PathID: 1, HasPathID: true}).Append(nil, protocol.Version1)
	require.NoError(t, err)
	_, _, err = parser.ParseLessCommonFrame(FrameTypePathAck, b[1:], protocol.Version1)
	checkFrameUnsupported(t, err, uint64(FrameTypePathAck))
}

func TestFrameParserAllowsUnknownFrameTypes(t *testing.T) {
	parser := NewFrameParser(true, true, true)
	parser.AllowUnknownFrameTypes()

	require.False(t, parser.IsKnownFrameType(FrameType(0x42)))
	frameType, l, err := parser.ParseType(encodeVarInt(0x42), protocol.Encryption1RTT)
	require.NoError(t, err)
	require.Equal(t, FrameType(0x42), frameType)
	require.Equal(t, 2, l)
}

// checkExtensionFrameRoundTrip checks that the frames of the multipath, address advertisement and
// address discovery extensions are parsed back into the same frame after serialization.
func checkExtensionFrameRoundTrip(t *testing.T, frameType FrameType, frame Frame, b []byte, v protocol.Version) {
	t.Helper()

	if !frameType.IsMultipathFrameType() && frameType != FrameTypeAddAddress && !frameType.IsObservedAddressFrameType() {
		return
	}
	// Use a separate parser: the ACK frame returned by a parser is overwritten by the next ACK frame it parses.
	parser := NewFrameParser(false, false, false)
	parser.EnableMultipath()
	parser.EnableAddAddress()
	parser.EnableObservedAddress()
	parser.SetAckDelayExponent(protocol.DefaultAckDelayExponent)
	typ, l, err := parser.ParseType(b, protocol.Encryption1RTT)
	require.NoError(t, err)
	b = b[l:]
	var parsed Frame
	if typ.IsPathAckFrameType() {
		parsed, l, err = parser.ParseAckFrame(typ, b, protocol.Encryption1RTT, v)
	} else {
		parsed, l, err = parser.ParseLessCommonFrame(typ, b, v)
	}
	require.NoError(t, err)
	require.Equal(t, len(b), l, "re-parsed frame length")
	if af, ok := frame.(*AckFrame); ok {
		paf := parsed.(*AckFrame)
		require.True(t, paf.HasPathID, "PATH_ACK frame re-parsed without a Path ID")
		require.Equal(t, af.PathID, paf.PathID, "PATH_ACK Path ID")
		require.Equal(t, af.AckRanges, paf.AckRanges, "PATH_ACK ranges")
		require.Equal(t, [3]uint64{af.ECT0, af.ECT1, af.ECNCE}, [3]uint64{paf.ECT0, paf.ECT1, paf.ECNCE}, "PATH_ACK ECN counts")
		return
	}
	require.Equal(t, frame, parsed, "re-parsed frame")
}
