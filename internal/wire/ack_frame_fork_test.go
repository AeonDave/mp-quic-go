package wire

import (
	"encoding/hex"
	"io"
	"testing"
	"time"

	"github.com/AeonDave/mp-quic-go/internal/protocol"
	"github.com/AeonDave/mp-quic-go/quicvarint"
	"github.com/stretchr/testify/require"
)

func TestParsePathACK(t *testing.T) {
	data := encodeVarInt(1337)                // path ID
	data = append(data, encodeVarInt(100)...) // largest acked
	data = append(data, encodeVarInt(0)...)   // delay
	data = append(data, encodeVarInt(1)...)   // num blocks
	data = append(data, encodeVarInt(10)...)  // first ack block
	data = append(data, encodeVarInt(8)...)   // gap
	data = append(data, encodeVarInt(5)...)   // ack block
	var frame AckFrame
	n, err := parseAckFrame(&frame, data, FrameTypePathAck, protocol.AckDelayExponent, protocol.Version1)
	require.NoError(t, err)
	require.Equal(t, len(data), n)
	require.True(t, frame.HasPathID)
	require.Equal(t, protocol.PathID(1337), frame.PathID)
	require.Equal(t, []AckRange{{Smallest: 90, Largest: 100}, {Smallest: 75, Largest: 80}}, frame.AckRanges)
	require.Zero(t, frame.ECT0)
	require.Zero(t, frame.ECT1)
	require.Zero(t, frame.ECNCE)
}

func TestParsePathACKECN(t *testing.T) {
	data := encodeVarInt(42)                         // path ID
	data = append(data, encodeVarInt(100)...)        // largest acked
	data = append(data, encodeVarInt(0)...)          // delay
	data = append(data, encodeVarInt(0)...)          // num blocks
	data = append(data, encodeVarInt(10)...)         // first ack block
	data = append(data, encodeVarInt(0x42)...)       // ECT(0)
	data = append(data, encodeVarInt(0x12345)...)    // ECT(1)
	data = append(data, encodeVarInt(0x12345678)...) // ECN-CE
	var frame AckFrame
	n, err := parseAckFrame(&frame, data, FrameTypePathAckECN, protocol.AckDelayExponent, protocol.Version1)
	require.NoError(t, err)
	require.Equal(t, len(data), n)
	require.True(t, frame.HasPathID)
	require.Equal(t, protocol.PathID(42), frame.PathID)
	require.Equal(t, []AckRange{{Smallest: 90, Largest: 100}}, frame.AckRanges)
	require.Equal(t, uint64(0x42), frame.ECT0)
	require.Equal(t, uint64(0x12345), frame.ECT1)
	require.Equal(t, uint64(0x12345678), frame.ECNCE)
}

func TestParsePathACKErrorOnEOF(t *testing.T) {
	for _, typ := range []FrameType{FrameTypePathAck, FrameTypePathAckECN} {
		data := encodeVarInt(0xdeadbeef)           // path ID
		data = append(data, encodeVarInt(1000)...) // largest acked
		data = append(data, encodeVarInt(0)...)    // delay
		data = append(data, encodeVarInt(1)...)    // num blocks
		data = append(data, encodeVarInt(100)...)  // first ack block
		data = append(data, encodeVarInt(98)...)   // gap
		data = append(data, encodeVarInt(50)...)   // ack block
		if typ == FrameTypePathAckECN {
			data = append(data, encodeVarInt(0x42)...)       // ECT(0)
			data = append(data, encodeVarInt(0x12345)...)    // ECT(1)
			data = append(data, encodeVarInt(0x12345678)...) // ECN-CE
		}
		var frame AckFrame
		n, err := parseAckFrame(&frame, data, typ, protocol.AckDelayExponent, protocol.Version1)
		require.NoError(t, err)
		require.Equal(t, len(data), n)
		for i := range data {
			var frame AckFrame
			_, err := parseAckFrame(&frame, data[:i], typ, protocol.AckDelayExponent, protocol.Version1)
			require.ErrorIs(t, err, io.EOF)
		}
	}
}

func TestWritePathACK(t *testing.T) {
	f := &AckFrame{
		AckRanges: []AckRange{{Smallest: 100, Largest: 1337}},
		PathID:    0xdecaf,
		HasPathID: true,
	}
	b, err := f.Append(nil, protocol.Version1)
	require.NoError(t, err)
	require.Len(t, b, int(f.Length(protocol.Version1)))
	expected := []byte{0x3e}
	expected = append(expected, encodeVarInt(0xdecaf)...) // path ID
	expected = append(expected, encodeVarInt(1337)...)    // largest acked
	expected = append(expected, 0)                        // delay
	expected = append(expected, encodeVarInt(0)...)       // num ranges
	expected = append(expected, encodeVarInt(1337-100)...)
	require.Equal(t, expected, b)
}

func TestWritePathACKECN(t *testing.T) {
	f := &AckFrame{
		AckRanges: []AckRange{{Smallest: 10, Largest: 2000}},
		ECT0:      13,
		ECT1:      37,
		ECNCE:     12345,
		PathID:    7,
		HasPathID: true,
	}
	b, err := f.Append(nil, protocol.Version1)
	require.NoError(t, err)
	require.Len(t, b, int(f.Length(protocol.Version1)))
	expected := []byte{0x3f}
	expected = append(expected, encodeVarInt(7)...)    // path ID
	expected = append(expected, encodeVarInt(2000)...) // largest acked
	expected = append(expected, 0)                     // delay
	expected = append(expected, encodeVarInt(0)...)    // num ranges
	expected = append(expected, encodeVarInt(2000-10)...)
	expected = append(expected, encodeVarInt(13)...)
	expected = append(expected, encodeVarInt(37)...)
	expected = append(expected, encodeVarInt(12345)...)
	require.Equal(t, expected, b)
}

func TestPathACKPathIDValues(t *testing.T) {
	for _, pathID := range []protocol.PathID{0, protocol.MaxPathID, quicvarint.Max} {
		for _, ecn := range []bool{false, true} {
			f := &AckFrame{
				AckRanges: []AckRange{{Smallest: 1000, Largest: 1200}, {Smallest: 1, Largest: 900}},
				DelayTime: 24 * time.Millisecond,
				PathID:    pathID,
				HasPathID: true,
			}
			if ecn {
				f.ECT0 = 1
				f.ECT1 = 2
				f.ECNCE = quicvarint.Max
			}
			checkMultipathFrameRoundTrip(t, f)
		}
	}
}

// The encoding of ACK frames doesn't change by the support for PATH_ACK frames.
func TestWriteACKGolden(t *testing.T) {
	f := &AckFrame{
		AckRanges: []AckRange{{Smallest: 100, Largest: 1337}},
		DelayTime: 18 * time.Millisecond,
	}
	b, err := f.Append(nil, protocol.Version1)
	require.NoError(t, err)
	require.Equal(t, "02453948ca0044d5", hex.EncodeToString(b))
	require.Len(t, b, int(f.Length(protocol.Version1)))

	f = &AckFrame{
		AckRanges: []AckRange{{Smallest: 5000, Largest: 5200}, {Smallest: 4000, Largest: 4500}, {Smallest: 1, Largest: 3000}},
		DelayTime: 25 * time.Millisecond,
		ECT0:      0x1234,
		ECT1:      1,
		ECNCE:     0x42,
	}
	b, err = f.Append(nil, protocol.Version1)
	require.NoError(t, err)
	require.Equal(t, "0354504c350240c841f241f443e64bb75234014042", hex.EncodeToString(b))
	require.Len(t, b, int(f.Length(protocol.Version1)))
}
