package quic

import (
	"slices"
	"testing"

	"github.com/AeonDave/mp-quic-go/internal/mocks"
	"github.com/AeonDave/mp-quic-go/internal/monotime"
	"github.com/AeonDave/mp-quic-go/internal/protocol"
	"github.com/AeonDave/mp-quic-go/internal/wire"
	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"
)

// With IETF Multipath QUIC, packet numbers are decoded in the packet number space of the path,
// and the nonce contains the path ID.
func TestUnpackShortHeaderPacketForPath(t *testing.T) {
	mockCtrl := gomock.NewController(t)
	connID := protocol.ParseConnectionID([]byte{1, 2, 3, 4, 5})
	cs := mocks.NewMockCryptoSetup(mockCtrl)
	unpacker := newPacketUnpacker(cs, connID.Len(), false)
	hdrRaw, err := wire.AppendShortHeader(nil, connID, 0x1337, protocol.PacketNumberLen2, protocol.KeyPhaseZero)
	require.NoError(t, err)
	opener := mocks.NewMockShortHeaderOpener(mockCtrl)
	opener.EXPECT().DecryptHeader(gomock.Any(), gomock.Any(), gomock.Any())
	cs.EXPECT().Get1RTTOpener().Return(opener, nil)
	opener.EXPECT().DecodePacketNumberForPath(protocol.PathID(3), protocol.PacketNumber(0x1337), protocol.PacketNumberLen2).Return(protocol.PacketNumber(0x21337))
	opener.EXPECT().OpenForPath(gomock.Any(), gomock.Any(), gomock.Any(), protocol.PathID(3), protocol.PacketNumber(0x21337), protocol.KeyPhaseZero, hdrRaw).Return([]byte("decrypted"), nil)
	pn, pnLen, kp, data, err := unpacker.UnpackShortHeader(monotime.Now(), append(hdrRaw, []byte("Lorem ipsum dolor sit amet")...), 3)
	require.NoError(t, err)
	require.Equal(t, protocol.PacketNumber(0x21337), pn)
	require.Equal(t, protocol.PacketNumberLen2, pnLen)
	require.Equal(t, protocol.KeyPhaseZero, kp)
	require.Equal(t, []byte("decrypted"), data)
}

// With IETF Multipath QUIC, every path has its own packet number space:
// packets received on other paths don't change how the packet numbers of path 0 are decoded.
func TestUnpackShortHeaderPacketNumbersPerPath(t *testing.T) {
	mockCtrl := gomock.NewController(t)
	connID := protocol.ParseConnectionID([]byte{1, 2, 3, 4, 5})
	cs := mocks.NewMockCryptoSetup(mockCtrl)
	unpacker := newPacketUnpacker(cs, connID.Len(), false)
	opener := mocks.NewMockShortHeaderOpener(mockCtrl)
	opener.EXPECT().DecryptHeader(gomock.Any(), gomock.Any(), gomock.Any()).AnyTimes()
	cs.EXPECT().Get1RTTOpener().Return(opener, nil).AnyTimes()
	unpack := func(pn protocol.PacketNumber, pnLen protocol.PacketNumberLen, pathID protocol.PathID) protocol.PacketNumber {
		t.Helper()
		data, err := wire.AppendShortHeader(nil, connID, pn, pnLen, protocol.KeyPhaseZero)
		require.NoError(t, err)
		pn, _, _, _, err = unpacker.UnpackShortHeader(monotime.Now(), append(data, make([]byte, 20)...), pathID)
		require.NoError(t, err)
		return pn
	}

	opener.EXPECT().Open(gomock.Any(), gomock.Any(), gomock.Any(), protocol.PacketNumber(1000), gomock.Any(), gomock.Any()).Return([]byte("foo"), nil)
	require.Equal(t, protocol.PacketNumber(1000), unpack(1000, protocol.PacketNumberLen2, 0))

	opener.EXPECT().DecodePacketNumberForPath(protocol.PathID(3), gomock.Any(), protocol.PacketNumberLen2).Return(protocol.PacketNumber(0x21337))
	opener.EXPECT().OpenForPath(gomock.Any(), gomock.Any(), gomock.Any(), protocol.PathID(3), protocol.PacketNumber(0x21337), gomock.Any(), gomock.Any()).Return([]byte("foo"), nil)
	require.Equal(t, protocol.PacketNumber(0x21337), unpack(0x21337, protocol.PacketNumberLen2, 3))

	opener.EXPECT().Open(gomock.Any(), gomock.Any(), gomock.Any(), protocol.PacketNumber(1001), gomock.Any(), gomock.Any()).Return([]byte("foo"), nil)
	require.Equal(t, protocol.PacketNumber(1001), unpack(1001, protocol.PacketNumberLen1, 0))
}

// The packet number space of the Initial packets continues when the version changes during compatible version
// negotiation: packet numbers of the new version are decoded relative to the largest packet number received so far.
func TestUnpackInitialPacketNumbersAfterVersionChange(t *testing.T) {
	const largestPN protocol.PacketNumber = 2138409609
	mockCtrl := gomock.NewController(t)
	cs := mocks.NewMockCryptoSetup(mockCtrl)
	unpacker := newPacketUnpacker(cs, 4, false)
	unpack := func(v protocol.Version, pn protocol.PacketNumber, pnLen protocol.PacketNumberLen, expected protocol.PacketNumber) {
		t.Helper()
		extHdr := &wire.ExtendedHeader{
			Header: wire.Header{
				Type:             protocol.PacketTypeInitial,
				Length:           protocol.ByteCount(pnLen) + 20,
				DestConnectionID: protocol.ParseConnectionID([]byte{0xde, 0xad, 0xbe, 0xef}),
				Version:          v,
			},
			PacketNumber:    pn,
			PacketNumberLen: pnLen,
		}
		data, err := extHdr.Append(nil, v)
		require.NoError(t, err)
		data = append(data, make([]byte, 20)...)
		hdr, _, _, err := wire.ParsePacket(data)
		require.NoError(t, err)
		opener := mocks.NewMockLongHeaderOpener(mockCtrl)
		cs.EXPECT().GetInitialOpener(v).Return(opener, nil)
		opener.EXPECT().DecryptHeader(gomock.Any(), gomock.Any(), gomock.Any())
		opener.EXPECT().Open(gomock.Any(), gomock.Any(), expected, gomock.Any()).Return([]byte("foo"), nil)
		packet, err := unpacker.UnpackLongHeader(hdr, data)
		require.NoError(t, err)
		require.Equal(t, expected, packet.hdr.PacketNumber)
	}

	unpack(protocol.Version1, largestPN, protocol.PacketNumberLen4, largestPN)
	unpack(protocol.Version2, largestPN+1, protocol.PacketNumberLen2, largestPN+1)
}

// An endpoint that sent the grease_quic_bit transport parameter accepts short header packets with the QUIC Bit set
// to 0 (section 3 of RFC 9287). The first byte, including the QUIC Bit, is part of the associated data of the AEAD.
func TestUnpackShortHeaderGreasedQUICBit(t *testing.T) {
	data, err := wire.AppendShortHeader(
		nil,
		protocol.ParseConnectionID([]byte{0xde, 0xad, 0xbe, 0xef}),
		1337,
		protocol.PacketNumberLen2,
		protocol.KeyPhaseZero,
	)
	require.NoError(t, err)
	data[0] &^= 0x40
	data = append(data, make([]byte, 2+16)...)

	t.Run("accepted", func(t *testing.T) {
		mockCtrl := gomock.NewController(t)
		cs := mocks.NewMockCryptoSetup(mockCtrl)
		unpacker := newPacketUnpacker(cs, 4, true)
		opener := mocks.NewMockShortHeaderOpener(mockCtrl)
		cs.EXPECT().Get1RTTOpener().Return(opener, nil)
		opener.EXPECT().DecryptHeader(gomock.Any(), gomock.Any(), gomock.Any())
		opener.EXPECT().Open(gomock.Any(), gomock.Any(), gomock.Any(), gomock.Any(), gomock.Any(), gomock.Any()).DoAndReturn(
			func(_, _ []byte, _ monotime.Time, _ protocol.PacketNumber, _ protocol.KeyPhaseBit, ad []byte) ([]byte, error) {
				require.Zero(t, ad[0]&0x40)
				return []byte("decrypted"), nil
			},
		)
		pn, _, _, payload, err := unpacker.UnpackShortHeader(monotime.Now(), slices.Clone(data), 0)
		require.NoError(t, err)
		require.Equal(t, protocol.PacketNumber(1337), pn)
		require.Equal(t, []byte("decrypted"), payload)
	})

	t.Run("rejected", func(t *testing.T) {
		mockCtrl := gomock.NewController(t)
		cs := mocks.NewMockCryptoSetup(mockCtrl)
		unpacker := newPacketUnpacker(cs, 4, false)
		opener := mocks.NewMockShortHeaderOpener(mockCtrl)
		cs.EXPECT().Get1RTTOpener().Return(opener, nil)
		opener.EXPECT().DecryptHeader(gomock.Any(), gomock.Any(), gomock.Any())
		_, _, _, _, err := unpacker.UnpackShortHeader(monotime.Now(), slices.Clone(data), 0)
		require.IsType(t, &headerParseError{}, err)
		require.ErrorContains(t, err, "not a QUIC packet")
	})
}
