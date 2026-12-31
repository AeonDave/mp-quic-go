package quic

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"maps"
	mrand "math/rand/v2"
	"net/netip"
	"slices"
	"testing"
	"time"

	"github.com/AeonDave/mp-quic-go/internal/ackhandler"
	"github.com/AeonDave/mp-quic-go/internal/handshake"
	"github.com/AeonDave/mp-quic-go/internal/mocks"
	"github.com/AeonDave/mp-quic-go/internal/monotime"
	"github.com/AeonDave/mp-quic-go/internal/protocol"
	"github.com/AeonDave/mp-quic-go/internal/qerr"
	"github.com/AeonDave/mp-quic-go/internal/udp"
	"github.com/AeonDave/mp-quic-go/internal/utils"
	"github.com/AeonDave/mp-quic-go/internal/wire"
	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"
)

// After compatible version negotiation, the client sends 0-RTT packets using its Chosen Version,
// and all other packets using the Negotiated Version (section 4.1 of RFC 9369).
func TestPack0RTTPacketUsingChosenVersion(t *testing.T) {
	mockCtrl := gomock.NewController(t)
	tp := newTestPacketPacker(t, mockCtrl, protocol.PerspectiveClient)
	tp.packer.zeroRTTVersion = protocol.Version1
	tp.sealingManager.EXPECT().GetInitialSealer().Return(newMockShortHeaderSealer(mockCtrl), nil)
	tp.sealingManager.EXPECT().Get0RTTSealer().Return(newMockShortHeaderSealer(mockCtrl), nil)
	tp.sealingManager.EXPECT().GetHandshakeSealer().Return(nil, handshake.ErrKeysNotYetAvailable)
	tp.sealingManager.EXPECT().Get1RTTSealer().Return(nil, handshake.ErrKeysNotYetAvailable)
	tp.ackFramer.EXPECT().GetAckFrame(protocol.EncryptionInitial, gomock.Any(), true).Return(
		&wire.AckFrame{AckRanges: []wire.AckRange{{Smallest: 1, Largest: 2}}},
	)
	tp.pnManager.EXPECT().PeekPacketNumber(protocol.PacketNumberSpaceInitial).Return(protocol.PacketNumber(0x24), protocol.PacketNumberLen2)
	tp.pnManager.EXPECT().PopPacketNumber(protocol.PacketNumberSpaceInitial).Return(protocol.PacketNumber(0x24))
	tp.pnManager.EXPECT().PeekPacketNumber(protocol.PacketNumberSpaceAppData).Return(protocol.PacketNumber(0x42), protocol.PacketNumberLen2)
	tp.pnManager.EXPECT().PopPacketNumber(protocol.PacketNumberSpaceAppData).Return(protocol.PacketNumber(0x42))
	cf := ackhandler.Frame{Frame: &wire.MaxDataFrame{MaximumData: 0x1337}}
	tp.framer.EXPECT().HasData().Return(true)
	expectAppendFrames(tp.framer, []ackhandler.Frame{cf}, nil)
	p, err := tp.packer.PackCoalescedPacket(false, 1250, monotime.Now(), protocol.Version2)
	require.NoError(t, err)
	require.NotNil(t, p)
	require.Len(t, p.longHdrPackets, 2)
	require.Equal(t, protocol.PacketTypeInitial, p.longHdrPackets[0].header.Type)
	require.Equal(t, protocol.Version2, p.longHdrPackets[0].header.Version)
	require.Equal(t, protocol.PacketType0RTT, p.longHdrPackets[1].header.Type)
	require.Equal(t, protocol.Version1, p.longHdrPackets[1].header.Version)

	// check the encoding of the packet types
	hdr, _, rest, err := wire.ParsePacket(p.buffer.Data)
	require.NoError(t, err)
	require.Equal(t, protocol.PacketTypeInitial, hdr.Type)
	require.Equal(t, protocol.Version2, hdr.Version)
	hdr, _, _, err = wire.ParsePacket(rest)
	require.NoError(t, err)
	require.Equal(t, protocol.PacketType0RTT, hdr.Type)
	require.Equal(t, protocol.Version1, hdr.Version)
}

// No packet is sent once the next packet number reaches the largest packet number (section 12.3 of RFC 9000).
func TestPackPacketNumberExhaustion(t *testing.T) {
	mockCtrl := gomock.NewController(t)
	tp := newTestPacketPacker(t, mockCtrl, protocol.PerspectiveServer)
	tp.pnManager.EXPECT().PeekPacketNumber(protocol.PacketNumberSpaceAppData).Return(protocol.MaxPacketNumber, protocol.PacketNumberLen4)
	tp.sealingManager.EXPECT().Get1RTTSealer().Return(newMockShortHeaderSealer(mockCtrl), nil)
	tp.framer.EXPECT().HasData().Return(true)
	tp.ackFramer.EXPECT().GetAckFrame(protocol.Encryption1RTT, gomock.Any(), false)
	expectAppendFrames(tp.framer, []ackhandler.Frame{{Frame: &wire.PingFrame{}}}, nil)
	_, err := tp.packer.AppendPacket(udp.GetPacketBuffer(), protocol.MaxByteCount, monotime.Now(), protocol.Version1)
	require.ErrorIs(t, err, errPacketNumbersExhausted)
}

// testObservedAddressSource is an observedAddressSource with an OBSERVED_ADDRESS frame due on path 0.
type testObservedAddressSource struct {
	frame   *wire.ObservedAddressFrame
	appends int
}

func (s *testObservedAddressSource) HasObservedAddress(id protocol.PathID) bool {
	return id == 0 && s.frame != nil
}

func (s *testObservedAddressSource) AppendObservedAddress(frames []ackhandler.Frame, id protocol.PathID, maxLen protocol.ByteCount, v protocol.Version) ([]ackhandler.Frame, protocol.ByteCount) {
	s.appends++
	if !s.HasObservedAddress(id) || s.frame.Length(v) > maxLen {
		return frames, 0
	}
	f := s.frame
	s.frame = nil
	return append(frames, ackhandler.Frame{Frame: f, Handler: emptyHandler{}}), f.Length(v)
}

// OBSERVED_ADDRESS frames are sent in 1-RTT packets. They are a reason to send a packet.
func TestPack1RTTPacketWithObservedAddress(t *testing.T) {
	mockCtrl := gomock.NewController(t)
	tp := newTestPacketPacker(t, mockCtrl, protocol.PerspectiveServer)
	f := &wire.ObservedAddressFrame{SequenceNumber: 1, Address: netip.MustParseAddrPort("192.0.2.1:443")}
	src := &testObservedAddressSource{frame: f}
	tp.packer.EnableAddressDiscovery(src)
	tp.pnManager.EXPECT().PeekPacketNumber(protocol.PacketNumberSpaceAppData).Return(protocol.PacketNumber(0x42), protocol.PacketNumberLen2)
	tp.pnManager.EXPECT().PopPacketNumber(protocol.PacketNumberSpaceAppData).Return(protocol.PacketNumber(0x42))
	tp.sealingManager.EXPECT().Get1RTTSealer().Return(newMockShortHeaderSealer(mockCtrl), nil)
	tp.framer.EXPECT().HasData()
	// an ACK is only added if one is queued, since the packet is sent anyway
	tp.ackFramer.EXPECT().GetAckFrame(protocol.Encryption1RTT, gomock.Any(), false)
	p, err := tp.packer.AppendPacket(udp.GetPacketBuffer(), protocol.MaxByteCount, monotime.Now(), protocol.Version1)
	require.NoError(t, err)
	require.Len(t, p.Frames, 1)
	require.Equal(t, f, p.Frames[0].Frame)
	require.Equal(t, 1, src.appends)

	// nothing else to send
	tp.pnManager.EXPECT().PeekPacketNumber(protocol.PacketNumberSpaceAppData).Return(protocol.PacketNumber(0x43), protocol.PacketNumberLen2)
	tp.sealingManager.EXPECT().Get1RTTSealer().Return(newMockShortHeaderSealer(mockCtrl), nil)
	tp.framer.EXPECT().HasData()
	tp.ackFramer.EXPECT().GetAckFrame(protocol.Encryption1RTT, gomock.Any(), true)
	_, err = tp.packer.AppendPacket(udp.GetPacketBuffer(), protocol.MaxByteCount, monotime.Now(), protocol.Version1)
	require.ErrorIs(t, err, errNothingToPack)
	require.Equal(t, 1, src.appends)
}

// OBSERVED_ADDRESS frames are never sent in 0-RTT packets.
func TestPack0RTTPacketWithoutObservedAddress(t *testing.T) {
	mockCtrl := gomock.NewController(t)
	tp := newTestPacketPacker(t, mockCtrl, protocol.PerspectiveClient)
	src := &testObservedAddressSource{frame: &wire.ObservedAddressFrame{Address: netip.MustParseAddrPort("192.0.2.1:443")}}
	tp.packer.EnableAddressDiscovery(src)
	tp.sealingManager.EXPECT().GetInitialSealer().Return(newMockShortHeaderSealer(mockCtrl), nil)
	tp.sealingManager.EXPECT().Get0RTTSealer().Return(newMockShortHeaderSealer(mockCtrl), nil)
	tp.sealingManager.EXPECT().GetHandshakeSealer().Return(nil, handshake.ErrKeysNotYetAvailable)
	tp.sealingManager.EXPECT().Get1RTTSealer().Return(nil, handshake.ErrKeysNotYetAvailable)
	tp.ackFramer.EXPECT().GetAckFrame(protocol.EncryptionInitial, gomock.Any(), true)
	tp.pnManager.EXPECT().PeekPacketNumber(protocol.PacketNumberSpaceAppData).Return(protocol.PacketNumber(0x42), protocol.PacketNumberLen2)
	tp.pnManager.EXPECT().PopPacketNumber(protocol.PacketNumberSpaceAppData).Return(protocol.PacketNumber(0x42))
	cf := ackhandler.Frame{Frame: &wire.MaxDataFrame{MaximumData: 0x1337}}
	tp.framer.EXPECT().HasData().Return(true)
	expectAppendFrames(tp.framer, []ackhandler.Frame{cf}, nil)
	p, err := tp.packer.PackCoalescedPacket(false, protocol.MaxByteCount, monotime.Now(), protocol.Version1)
	require.NoError(t, err)
	require.Len(t, p.longHdrPackets, 1)
	require.Equal(t, protocol.PacketType0RTT, p.longHdrPackets[0].header.Type)
	require.Len(t, p.longHdrPackets[0].frames, 1)
	require.Equal(t, cf.Frame, p.longHdrPackets[0].frames[0].Frame)
	require.Zero(t, src.appends)
}

func TestPackPathChallengeAndPathResponse(t *testing.T) {
	mockCtrl := gomock.NewController(t)
	tp := newTestPacketPacker(t, mockCtrl, protocol.PerspectiveServer)
	tp.pnManager.EXPECT().PeekPacketNumber(protocol.PacketNumberSpaceAppData).Return(protocol.PacketNumber(0x42), protocol.PacketNumberLen2)
	tp.pnManager.EXPECT().PopPacketNumber(protocol.PacketNumberSpaceAppData).Return(protocol.PacketNumber(0x42))
	tp.sealingManager.EXPECT().Get1RTTSealer().Return(newMockShortHeaderSealer(mockCtrl), nil)
	tp.framer.EXPECT().HasData().Return(true)
	tp.ackFramer.EXPECT().GetAckFrame(protocol.Encryption1RTT, gomock.Any(), false)
	frames := []ackhandler.Frame{
		{Frame: &wire.PathChallengeFrame{}},
		{Frame: &wire.PathResponseFrame{}},
		{Frame: &wire.DataBlockedFrame{}, Handler: emptyHandler{}},
	}
	expectAppendFrames(tp.framer, frames, nil)
	buffer := udp.GetPacketBuffer()
	p, err := tp.packer.AppendPacket(buffer, protocol.MaxByteCount, monotime.Now(), protocol.Version1)
	require.NoError(t, err)
	// PATH_CHALLENGE and PATH_RESPONSE frames don't have a handler, so they won't be retransmitted.
	// The order of the frames in the packet is random.
	require.ElementsMatch(t, frames, p.Frames)
	require.NotZero(t, buffer.Len())
}

// Datagrams containing PATH_RESPONSE frames are expanded to 1200 bytes (section 8.2.2 of RFC 9000),
// unless the anti-amplification limit doesn't allow this.
func TestPackPathResponsePadding(t *testing.T) {
	t.Run("1-RTT packet", func(t *testing.T) {
		buf := packPathResponsePacket(t, nil, protocol.MaxByteCount)
		require.Len(t, buf, protocol.MinInitialPacketSize)
	})
	t.Run("not larger than the maximum packet size", func(t *testing.T) {
		buf := packPathResponsePacket(t, nil, 1100)
		require.Len(t, buf, 1100)
	})
	t.Run("address validated", func(t *testing.T) {
		buf := packPathResponsePacket(t, func(protocol.PathID) protocol.ByteCount { return protocol.MaxByteCount }, protocol.MaxByteCount)
		require.Len(t, buf, protocol.MinInitialPacketSize)
	})
	t.Run("anti-amplification limit", func(t *testing.T) {
		var pathIDs []protocol.PathID
		buf := packPathResponsePacket(t, func(id protocol.PathID) protocol.ByteCount {
			pathIDs = append(pathIDs, id)
			return protocol.MinInitialPacketSize - 1
		}, protocol.MaxByteCount)
		require.Less(t, len(buf), 100)
		require.Equal(t, []protocol.PathID{0}, pathIDs)
	})
}

func packPathResponsePacket(t *testing.T, budget func(protocol.PathID) protocol.ByteCount, maxPacketSize protocol.ByteCount) []byte {
	t.Helper()
	mockCtrl := gomock.NewController(t)
	tp := newTestPacketPacker(t, mockCtrl, protocol.PerspectiveServer)
	tp.packer.amplificationBudget = budget
	tp.pnManager.EXPECT().PeekPacketNumber(protocol.PacketNumberSpaceAppData).Return(protocol.PacketNumber(0x42), protocol.PacketNumberLen2)
	tp.pnManager.EXPECT().PopPacketNumber(protocol.PacketNumberSpaceAppData).Return(protocol.PacketNumber(0x42))
	tp.sealingManager.EXPECT().Get1RTTSealer().Return(newMockShortHeaderSealer(mockCtrl), nil)
	tp.framer.EXPECT().HasData().Return(true)
	tp.ackFramer.EXPECT().GetAckFrame(protocol.Encryption1RTT, gomock.Any(), false)
	expectAppendFrames(tp.framer, []ackhandler.Frame{{Frame: &wire.PathResponseFrame{Data: [8]byte{1, 2, 3}}}}, nil)
	buffer := udp.GetPacketBuffer()
	p, err := tp.packer.AppendPacket(buffer, maxPacketSize, monotime.Now(), protocol.Version1)
	require.NoError(t, err)
	require.Equal(t, []ackhandler.Frame{{Frame: &wire.PathResponseFrame{Data: [8]byte{1, 2, 3}}}}, p.Frames)
	require.Equal(t, buffer.Len(), p.Length)
	return buffer.Data
}

// Packets without PATH_CHALLENGE and PATH_RESPONSE frames are not expanded.
func TestPackNoPaddingWithoutPathResponse(t *testing.T) {
	mockCtrl := gomock.NewController(t)
	tp := newTestPacketPacker(t, mockCtrl, protocol.PerspectiveServer)
	tp.pnManager.EXPECT().PeekPacketNumber(protocol.PacketNumberSpaceAppData).Return(protocol.PacketNumber(0x42), protocol.PacketNumberLen2)
	tp.pnManager.EXPECT().PopPacketNumber(protocol.PacketNumberSpaceAppData).Return(protocol.PacketNumber(0x42))
	tp.sealingManager.EXPECT().Get1RTTSealer().Return(newMockShortHeaderSealer(mockCtrl), nil)
	tp.framer.EXPECT().HasData().Return(true)
	tp.ackFramer.EXPECT().GetAckFrame(protocol.Encryption1RTT, gomock.Any(), false)
	expectAppendFrames(tp.framer, []ackhandler.Frame{{Frame: &wire.DataBlockedFrame{MaximumData: 1337}}}, nil)
	buffer := udp.GetPacketBuffer()
	_, err := tp.packer.AppendPacket(buffer, protocol.MaxByteCount, monotime.Now(), protocol.Version1)
	require.NoError(t, err)
	require.Less(t, buffer.Len(), protocol.ByteCount(100))
}

// A PATH_RESPONSE frame can be sent in a 1-RTT packet that is coalesced with a Handshake packet,
// for example when the server responds to a PATH_CHALLENGE frame received in a 0-RTT packet.
func TestPackCoalescedPathResponsePadding(t *testing.T) {
	t.Run("expanded", func(t *testing.T) {
		buf := packCoalescedPathResponsePacket(t, protocol.MaxByteCount)
		require.Len(t, buf, protocol.MinInitialPacketSize)
	})
	t.Run("anti-amplification limit", func(t *testing.T) {
		buf := packCoalescedPathResponsePacket(t, protocol.MinInitialPacketSize-1)
		require.Less(t, len(buf), 200)
	})
}

func packCoalescedPathResponsePacket(t *testing.T, budget protocol.ByteCount) []byte {
	t.Helper()
	mockCtrl := gomock.NewController(t)
	tp := newTestPacketPacker(t, mockCtrl, protocol.PerspectiveServer)
	tp.packer.amplificationBudget = func(protocol.PathID) protocol.ByteCount { return budget }
	tp.pnManager.EXPECT().PeekPacketNumber(protocol.PacketNumberSpaceHandshake).Return(protocol.PacketNumber(0x24), protocol.PacketNumberLen2)
	tp.pnManager.EXPECT().PopPacketNumber(protocol.PacketNumberSpaceHandshake).Return(protocol.PacketNumber(0x24))
	tp.pnManager.EXPECT().PeekPacketNumber(protocol.PacketNumberSpaceAppData).Return(protocol.PacketNumber(0x42), protocol.PacketNumberLen2)
	tp.pnManager.EXPECT().PopPacketNumber(protocol.PacketNumberSpaceAppData).Return(protocol.PacketNumber(0x42))
	tp.sealingManager.EXPECT().GetInitialSealer().Return(nil, handshake.ErrKeysDropped)
	tp.sealingManager.EXPECT().GetHandshakeSealer().Return(newMockShortHeaderSealer(mockCtrl), nil)
	tp.sealingManager.EXPECT().Get1RTTSealer().Return(newMockShortHeaderSealer(mockCtrl), nil)
	tp.framer.EXPECT().HasData().Return(true)
	tp.ackFramer.EXPECT().GetAckFrame(protocol.EncryptionHandshake, gomock.Any(), false)
	tp.ackFramer.EXPECT().GetAckFrame(protocol.Encryption1RTT, gomock.Any(), false)
	require.NoError(t, tp.cryptoStreamManager.Write(protocol.EncryptionHandshake, []byte("handshake")))
	expectAppendFrames(tp.framer, []ackhandler.Frame{{Frame: &wire.PathResponseFrame{Data: [8]byte{1, 2, 3}}}}, nil)
	p, err := tp.packer.PackCoalescedPacket(false, 1350, monotime.Now(), protocol.Version1)
	require.NoError(t, err)
	require.Len(t, p.longHdrPackets, 1)
	require.NotNil(t, p.shortHdrPacket)
	require.Equal(t, []ackhandler.Frame{{Frame: &wire.PathResponseFrame{Data: [8]byte{1, 2, 3}}}}, p.shortHdrPacket.Frames)
	return p.buffer.Data
}

func TestPackPathProbe(t *testing.T) {
	t.Run("expanded to 1200 bytes", func(t *testing.T) {
		testPackPathProbe(t, protocol.MaxByteCount, protocol.MinInitialPacketSize)
	})
	// The anti-amplification limit doesn't allow expanding the datagram to 1200 bytes (section 8.2.1 of RFC 9000).
	t.Run("limited by the anti-amplification limit", func(t *testing.T) {
		testPackPathProbe(t, 300, 300)
	})
}

func testPackPathProbe(t *testing.T, maxPacketSize, expectedSize protocol.ByteCount) {
	mockCtrl := gomock.NewController(t)
	tp := newTestPacketPacker(t, mockCtrl, protocol.PerspectiveServer)
	tp.sealingManager.EXPECT().Get1RTTSealer().Return(newMockShortHeaderSealer(mockCtrl), nil)
	tp.pnManager.EXPECT().PeekPacketNumber(protocol.PacketNumberSpaceAppData).Return(protocol.PacketNumber(0x43), protocol.PacketNumberLen2)
	tp.pnManager.EXPECT().PopPacketNumber(protocol.PacketNumberSpaceAppData).Return(protocol.PacketNumber(0x43))

	p, buf, err := tp.packer.PackPathProbe(
		protocol.ParseConnectionID([]byte{1, 2, 3, 4}),
		[]ackhandler.Frame{
			{Frame: &wire.PathChallengeFrame{Data: [8]byte{1, 2, 3, 4, 5, 6, 7, 8}}},
			{Frame: &wire.PathResponseFrame{Data: [8]byte{8, 7, 6, 5, 4, 3, 2, 1}}},
		},
		maxPacketSize,
		protocol.Version1,
	)
	require.NoError(t, err)
	require.Equal(t, protocol.PacketNumber(0x43), p.PacketNumber)
	require.Nil(t, p.Ack)
	require.Empty(t, p.StreamFrames)
	require.Len(t, p.Frames, 2)
	// the frame order is randomized
	frames := []wire.Frame{p.Frames[0].Frame, p.Frames[1].Frame}
	require.Contains(t, frames, &wire.PathChallengeFrame{Data: [8]byte{1, 2, 3, 4, 5, 6, 7, 8}})
	require.Contains(t, frames, &wire.PathResponseFrame{Data: [8]byte{8, 7, 6, 5, 4, 3, 2, 1}})
	require.Len(t, buf.Data, int(expectedSize))
	require.Equal(t, expectedSize, p.Length)
	require.True(t, p.IsPathProbePacket)
	require.False(t, p.IsPathMTUProbePacket)
}

func TestPackPathProbeTooLarge(t *testing.T) {
	mockCtrl := gomock.NewController(t)
	tp := newTestPacketPacker(t, mockCtrl, protocol.PerspectiveServer)
	tp.sealingManager.EXPECT().Get1RTTSealer().Return(newMockShortHeaderSealer(mockCtrl), nil)
	tp.pnManager.EXPECT().PeekPacketNumber(protocol.PacketNumberSpaceAppData).Return(protocol.PacketNumber(0x43), protocol.PacketNumberLen2)

	// 1 byte for the first byte, 4 bytes for the connection ID, 2 bytes for the packet number,
	// 9 bytes for the PATH_CHALLENGE frame, and 7 bytes for the AEAD overhead of the mock sealer
	_, _, err := tp.packer.PackPathProbe(
		protocol.ParseConnectionID([]byte{1, 2, 3, 4}),
		[]ackhandler.Frame{{Frame: &wire.PathChallengeFrame{Data: [8]byte{1, 2, 3, 4, 5, 6, 7, 8}}}},
		1+4+2+9+7-1,
		protocol.Version1,
	)
	require.ErrorIs(t, err, errNothingToPack)
}

// goldenSealer protects packets like the AEAD and the header protection of RFC 9001,
// using fixed keys, so that the packer output is deterministic.
type goldenSealer struct {
	aead cipher.AEAD
	iv   [12]byte
	hp   cipher.Block
}

var _ handshake.ShortHeaderSealer = &goldenSealer{}

func newGoldenSealer(t *testing.T, label byte) *goldenSealer {
	t.Helper()
	block, err := aes.NewCipher(bytes.Repeat([]byte{label}, 16))
	require.NoError(t, err)
	aead, err := cipher.NewGCM(block)
	require.NoError(t, err)
	hp, err := aes.NewCipher(bytes.Repeat([]byte{^label}, 16))
	require.NoError(t, err)
	s := &goldenSealer{aead: aead, hp: hp}
	for i := range s.iv {
		s.iv[i] = label + byte(i)
	}
	return s
}

func (s *goldenSealer) nonce(pathID protocol.PathID, pn protocol.PacketNumber) []byte {
	nonce := s.iv
	binary.BigEndian.PutUint32(nonce[:4], binary.BigEndian.Uint32(s.iv[:4])^uint32(pathID))
	binary.BigEndian.PutUint64(nonce[4:], binary.BigEndian.Uint64(s.iv[4:])^uint64(pn))
	return nonce[:]
}

func (s *goldenSealer) Seal(dst, src []byte, pn protocol.PacketNumber, ad []byte) []byte {
	return s.aead.Seal(dst, s.nonce(0, pn), src, ad)
}

func (s *goldenSealer) SealForPath(dst, src []byte, pathID protocol.PathID, pn protocol.PacketNumber, ad []byte) []byte {
	return s.aead.Seal(dst, s.nonce(pathID, pn), src, ad)
}

func (s *goldenSealer) EncryptHeader(sample []byte, firstByte *byte, pnBytes []byte) {
	var mask [16]byte
	s.hp.Encrypt(mask[:], sample)
	if *firstByte&0x80 > 0 {
		*firstByte ^= mask[0] & 0xf
	} else {
		*firstByte ^= mask[0] & 0x1f
	}
	for i := range pnBytes {
		pnBytes[i] ^= mask[i+1]
	}
}

func (s *goldenSealer) Overhead() int                  { return s.aead.Overhead() }
func (s *goldenSealer) KeyPhase() protocol.KeyPhaseBit { return protocol.KeyPhaseZero }

// goldenSealingManager returns the sealer of an encryption level, or the error set for it.
type goldenSealingManager struct {
	sealers map[protocol.EncryptionLevel]*goldenSealer
	errs    map[protocol.EncryptionLevel]error
}

func (m *goldenSealingManager) get(encLevel protocol.EncryptionLevel) (*goldenSealer, error) {
	if err, ok := m.errs[encLevel]; ok {
		return nil, err
	}
	return m.sealers[encLevel], nil
}

func (m *goldenSealingManager) GetInitialSealer() (handshake.LongHeaderSealer, error) {
	s, err := m.get(protocol.EncryptionInitial)
	if err != nil {
		return nil, err
	}
	return s, nil
}

func (m *goldenSealingManager) GetHandshakeSealer() (handshake.LongHeaderSealer, error) {
	s, err := m.get(protocol.EncryptionHandshake)
	if err != nil {
		return nil, err
	}
	return s, nil
}

func (m *goldenSealingManager) Get0RTTSealer() (handshake.LongHeaderSealer, error) {
	s, err := m.get(protocol.Encryption0RTT)
	if err != nil {
		return nil, err
	}
	return s, nil
}

func (m *goldenSealingManager) Get1RTTSealer() (handshake.ShortHeaderSealer, error) {
	s, err := m.get(protocol.Encryption1RTT)
	if err != nil {
		return nil, err
	}
	return s, nil
}

// goldenPacketNumberManager hands out consecutive packet numbers.
// 0-RTT and 1-RTT packets share a packet number space.
type goldenPacketNumberManager struct {
	next map[protocol.PacketNumberSpace]protocol.PacketNumber
}

func (m *goldenPacketNumberManager) PeekPacketNumber(space protocol.PacketNumberSpace) (protocol.PacketNumber, protocol.PacketNumberLen) {
	return m.PeekPacketNumberForPath(0, space)
}

func (m *goldenPacketNumberManager) PeekPacketNumberForPath(_ protocol.PathID, space protocol.PacketNumberSpace) (protocol.PacketNumber, protocol.PacketNumberLen) {
	return m.next[space], protocol.PacketNumberLen2
}

func (m *goldenPacketNumberManager) PopPacketNumber(space protocol.PacketNumberSpace) protocol.PacketNumber {
	return m.PopPacketNumberForPath(0, space)
}

func (m *goldenPacketNumberManager) PopPacketNumberForPath(_ protocol.PathID, space protocol.PacketNumberSpace) protocol.PacketNumber {
	pn := m.next[space]
	m.next[space]++
	return pn
}

func (m *goldenPacketNumberManager) GetAckFrequencyFrame(protocol.ByteCount, protocol.Version) (ackhandler.Frame, bool) {
	return ackhandler.Frame{}, false
}

// goldenAckFrameSource returns every queued ACK frame once.
type goldenAckFrameSource struct {
	acks map[protocol.EncryptionLevel]*wire.AckFrame
}

func (s *goldenAckFrameSource) GetAckFrame(encLevel protocol.EncryptionLevel, _ monotime.Time, _ bool) *wire.AckFrame {
	ack := s.acks[encLevel]
	delete(s.acks, encLevel)
	return ack
}

func (s *goldenAckFrameSource) GetAckFrameForPath(_ protocol.PathID, now monotime.Time, onlyIfQueued bool) *wire.AckFrame {
	return s.GetAckFrame(protocol.Encryption1RTT, now, onlyIfQueued)
}

func (s *goldenAckFrameSource) AckDuePaths(monotime.Time) []protocol.PathID { return nil }

// goldenFrameSource returns the queued frames in order.
type goldenFrameSource struct {
	controlFrames []ackhandler.Frame
	streamFrames  []ackhandler.StreamFrame
}

func (s *goldenFrameSource) HasData() bool {
	return len(s.controlFrames) > 0 || len(s.streamFrames) > 0
}

func (s *goldenFrameSource) AppendControlFrames(
	frames []ackhandler.Frame,
	maxLen protocol.ByteCount,
	_ monotime.Time,
	v protocol.Version,
) ([]ackhandler.Frame, protocol.ByteCount) {
	var length protocol.ByteCount
	for len(s.controlFrames) > 0 && s.controlFrames[0].Frame.Length(v) <= maxLen-length {
		length += s.controlFrames[0].Frame.Length(v)
		frames = append(frames, s.controlFrames[0])
		s.controlFrames = s.controlFrames[1:]
	}
	return frames, length
}

func (s *goldenFrameSource) AppendStreamFrames(
	frames []ackhandler.Frame,
	streamFrames []ackhandler.StreamFrame,
	maxLen protocol.ByteCount,
	v protocol.Version,
) ([]ackhandler.Frame, []ackhandler.StreamFrame, protocol.ByteCount) {
	var length protocol.ByteCount
	for len(s.streamFrames) > 0 && s.streamFrames[0].Frame.Length(v) <= maxLen-length {
		length += s.streamFrames[0].Frame.Length(v)
		streamFrames = append(streamFrames, s.streamFrames[0])
		s.streamFrames = s.streamFrames[1:]
	}
	return frames, streamFrames, length
}

// The output of the packer on a single-path connection must not change when multipath support is added.
// This test packs a fixed sequence of packets and compares them to the output of the packer before
// IETF Multipath QUIC was implemented. The digests of the "1-RTT" packets are those of the packer of quic-go v0.65.0,
// which packs DATAGRAM frames after control frames and retransmissions.
func TestPackSinglePathGolden(t *testing.T) {
	for _, pers := range []protocol.Perspective{protocol.PerspectiveClient, protocol.PerspectiveServer} {
		t.Run(pers.String(), func(t *testing.T) {
			got := packGoldenSinglePathPackets(t, pers)
			want := goldenSinglePathPackets[pers]
			var gotDigests []string
			for _, p := range got {
				sum := sha256.Sum256(p.data)
				gotDigests = append(gotDigests, fmt.Sprintf("%s %d %x", p.name, len(p.data), sum[:8]))
			}
			require.Equal(t, want, gotDigests)
		})
	}
}

type goldenPacket struct {
	name string
	data []byte
}

// name, length and the first 8 bytes of the SHA-256 hash of every packet
var goldenSinglePathPackets = map[protocol.Perspective][]string{
	protocol.PerspectiveClient: {
		"initial 1252 54de42a9aea5a853",
		"initial ack 1252 ea4e4b87aa7ee33c",
		"handshake and 1-RTT 188 3187014a5a755e28",
		"handshake 1252 89f7b2f70d0c05bc",
		"1-RTT 1318 e90356a252b7e748",
		"1-RTT ack 32 691beef6501d0db3",
		"1-RTT probe 29 f57bef2a19afa09b",
		"MTU probe 1400 afc70524eca6a3f5",
		"path probe 1200 ddf208a0c0f2d99b",
		"CONNECTION_CLOSE 40 65dd8959b48d3443",
		"application CONNECTION_CLOSE 34 a0e473903e616a1d",
	},
	protocol.PerspectiveServer: {
		"initial 1252 af1087ca2895478d",
		"initial ack 47 68eabe5607420164",
		"handshake and 1-RTT 188 6530d20039097758",
		"handshake 1252 89f7b2f70d0c05bc",
		"1-RTT 1318 872c2d7eb1cd879e",
		"1-RTT ack 32 1a12371e0cb2cf1e",
		"1-RTT probe 29 445366532517bff5",
		"MTU probe 1400 ac41101ba494945e",
		"path probe 1200 6be76d6af9a417ee",
		"CONNECTION_CLOSE 40 f05bb41f73af4302",
		"application CONNECTION_CLOSE 34 a1ec8b067bf3ebb7",
	},
}

func packGoldenSinglePathPackets(t *testing.T, pers protocol.Perspective) []goldenPacket {
	const maxPacketSize protocol.ByteCount = 1252
	now := monotime.Time(time.Hour)
	v := protocol.Version1
	destConnID := protocol.ParseConnectionID([]byte{0xde, 0xad, 0xbe, 0xef, 1, 2, 3, 4})
	srcConnID := protocol.ParseConnectionID([]byte{0xca, 0xfe, 5, 6})

	// The initial crypto stream doesn't scramble the server's data.
	initialStream := newInitialCryptoStream(false)
	handshakeStream := newCryptoStream()
	sealingManager := &goldenSealingManager{
		sealers: map[protocol.EncryptionLevel]*goldenSealer{
			protocol.EncryptionInitial:   newGoldenSealer(t, 1),
			protocol.EncryptionHandshake: newGoldenSealer(t, 2),
			protocol.Encryption0RTT:      newGoldenSealer(t, 3),
			protocol.Encryption1RTT:      newGoldenSealer(t, 4),
		},
		errs: map[protocol.EncryptionLevel]error{
			protocol.EncryptionHandshake: handshake.ErrKeysNotYetAvailable,
			protocol.Encryption1RTT:      handshake.ErrKeysNotYetAvailable,
		},
	}
	if pers == protocol.PerspectiveServer {
		sealingManager.errs[protocol.Encryption0RTT] = handshake.ErrKeysNotYetAvailable
	}
	pnManager := &goldenPacketNumberManager{next: map[protocol.PacketNumberSpace]protocol.PacketNumber{
		protocol.PacketNumberSpaceInitial:   0,
		protocol.PacketNumberSpaceHandshake: 0x10,
		protocol.PacketNumberSpaceAppData:   0x100,
	}}
	acks := &goldenAckFrameSource{acks: make(map[protocol.EncryptionLevel]*wire.AckFrame)}
	framer := &goldenFrameSource{}
	datagramQueue := newDatagramQueue(func() {}, utils.DefaultLogger, nil)
	packer := newPacketPacker(
		srcConnID,
		func() protocol.ConnectionID { return destConnID },
		&cryptoStreamManager{initialStream: initialStream, handshakeStream: handshakeStream, oneRTTStream: newCryptoStream()},
		pnManager,
		sealingManager,
		framer,
		acks,
		datagramQueue,
		pers,
		nil,
	)
	packer.rand = *mrand.New(mrand.NewPCG(1, 2))
	packer.SetMaxDatagramFrameSize(wire.MaxDatagramSize)
	if pers == protocol.PerspectiveClient {
		packer.SetToken([]byte("token"))
	}

	var packets []goldenPacket
	add := func(name string, data []byte) {
		packets = append(packets, goldenPacket{name: name, data: slices.Clone(data)})
	}
	stream := func(id protocol.StreamID, offset protocol.ByteCount, length int, dataLenPresent bool) ackhandler.StreamFrame {
		return ackhandler.StreamFrame{Frame: &wire.StreamFrame{
			StreamID:       id,
			Offset:         offset,
			Data:           bytes.Repeat([]byte{byte(id)}, length),
			DataLenPresent: dataLenPresent,
		}}
	}

	// Initial packet, coalesced with a 0-RTT packet for the client
	initialStream.Write(bytes.Repeat([]byte{'i'}, 400))
	acks.acks[protocol.EncryptionInitial] = &wire.AckFrame{AckRanges: []wire.AckRange{{Smallest: 0, Largest: 2}}, DelayTime: 3 * time.Millisecond}
	if pers == protocol.PerspectiveClient {
		framer.streamFrames = []ackhandler.StreamFrame{stream(0, 0, 50, true)}
	}
	p, err := packer.PackCoalescedPacket(false, maxPacketSize, now, v)
	require.NoError(t, err)
	add("initial", p.buffer.Data)

	// Initial ACK-only packet
	acks.acks[protocol.EncryptionInitial] = &wire.AckFrame{AckRanges: []wire.AckRange{{Smallest: 5, Largest: 7}, {Smallest: 0, Largest: 3}}}
	p, err = packer.PackCoalescedPacket(true, maxPacketSize, now, v)
	require.NoError(t, err)
	add("initial ack", p.buffer.Data)

	// Handshake packet with a retransmission, coalesced with a 1-RTT packet
	delete(sealingManager.errs, protocol.EncryptionHandshake)
	delete(sealingManager.errs, protocol.Encryption1RTT)
	sealingManager.errs[protocol.EncryptionInitial] = handshake.ErrKeysDropped
	sealingManager.errs[protocol.Encryption0RTT] = handshake.ErrKeysDropped
	(*cryptoStreamAckHandler)(&handshakeStream.baseCryptoStream).OnLost(&wire.CryptoFrame{Offset: 10, Data: bytes.Repeat([]byte{'r'}, 20)})
	acks.acks[protocol.EncryptionHandshake] = &wire.AckFrame{AckRanges: []wire.AckRange{{Smallest: 0x10, Largest: 0x12}}, DelayTime: time.Millisecond}
	acks.acks[protocol.Encryption1RTT] = &wire.AckFrame{AckRanges: []wire.AckRange{{Smallest: 0, Largest: 1}}, DelayTime: 2 * time.Millisecond}
	framer.controlFrames = []ackhandler.Frame{{Frame: &wire.MaxDataFrame{MaximumData: 0x1337}}}
	framer.streamFrames = []ackhandler.StreamFrame{stream(4, 100, 80, false)}
	p, err = packer.PackCoalescedPacket(false, maxPacketSize, now, v)
	require.NoError(t, err)
	add("handshake and 1-RTT", p.buffer.Data)
	handshakeStream.Write(bytes.Repeat([]byte{'h'}, 2300))
	p, err = packer.PackCoalescedPacket(false, maxPacketSize, now, v)
	require.NoError(t, err)
	add("handshake", p.buffer.Data)
	sealingManager.errs[protocol.EncryptionHandshake] = handshake.ErrKeysDropped

	// 1-RTT packets
	buf := udp.GetPacketBuffer()
	acks.acks[protocol.Encryption1RTT] = &wire.AckFrame{
		AckRanges: []wire.AckRange{{Smallest: 10, Largest: 20}, {Smallest: 2, Largest: 5}},
		DelayTime: 5 * time.Millisecond,
		ECT0:      3,
		ECT1:      0,
		ECNCE:     1,
	}
	require.NoError(t, datagramQueue.Add(&wire.DatagramFrame{DataLenPresent: true, Data: []byte("datagram")}))
	framer.controlFrames = []ackhandler.Frame{
		{Frame: &wire.NewConnectionIDFrame{
			SequenceNumber:      1,
			ConnectionID:        protocol.ParseConnectionID([]byte{9, 8, 7, 6}),
			StatelessResetToken: protocol.StatelessResetToken{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16},
		}},
		{Frame: &wire.ResetStreamFrame{StreamID: 8, ErrorCode: 42, FinalSize: 1000}},
		{Frame: &wire.PingFrame{}},
		{Frame: &wire.MaxStreamDataFrame{StreamID: 4, MaximumStreamData: 1000}},
	}
	framer.streamFrames = []ackhandler.StreamFrame{stream(0, 50, 100, true), stream(4, 180, 1100, false)}
	_, err = packer.AppendPacket(buf, maxPacketSize, now, v)
	require.NoError(t, err)
	_, err = packer.AppendPacket(buf, maxPacketSize, now, v)
	require.NoError(t, err)
	add("1-RTT", buf.Data)

	acks.acks[protocol.Encryption1RTT] = &wire.AckFrame{AckRanges: []wire.AckRange{{Smallest: 0, Largest: 30}}}
	_, buf, err = packer.PackAckOnlyPacket(maxPacketSize, now, v)
	require.NoError(t, err)
	add("1-RTT ack", buf.Data)

	p, err = packer.PackPTOProbePacket(protocol.Encryption1RTT, maxPacketSize, true, false, now, v)
	require.NoError(t, err)
	add("1-RTT probe", p.buffer.Data)

	_, buf, err = packer.PackMTUProbePacket(ackhandler.Frame{Frame: &wire.PingFrame{}}, 1400, v)
	require.NoError(t, err)
	add("MTU probe", buf.Data)

	pathProbeConnID := protocol.ParseConnectionID([]byte{5, 5, 5, 5})
	pathProbeFrames := []ackhandler.Frame{{Frame: &wire.PathChallengeFrame{Data: [8]byte{1, 2, 3, 4, 5, 6, 7, 8}}}}
	if pers == protocol.PerspectiveClient {
		_, buf, err = packer.PackPathProbePacket(pathProbeConnID, pathProbeFrames, v)
	} else {
		_, buf, err = packer.PackPathProbe(pathProbeConnID, pathProbeFrames, protocol.MinInitialPacketSize, v)
	}
	require.NoError(t, err)
	add("path probe", buf.Data)

	p, err = packer.PackConnectionClose(&qerr.TransportError{ErrorCode: qerr.ProtocolViolation, ErrorMessage: "violation"}, maxPacketSize, v)
	require.NoError(t, err)
	add("CONNECTION_CLOSE", p.buffer.Data)

	p, err = packer.PackApplicationClose(&qerr.ApplicationError{ErrorCode: 0x42, ErrorMessage: "bye"}, maxPacketSize, v)
	require.NoError(t, err)
	add("application CONNECTION_CLOSE", p.buffer.Data)
	return packets
}

// multipathAckFrameSource returns the PATH_ACK frames queued for every path once.
type multipathAckFrameSource struct {
	acks         map[protocol.PathID]*wire.AckFrame
	handshakeAck *wire.AckFrame // for the Handshake packet number space
}

func (s *multipathAckFrameSource) GetAckFrame(encLevel protocol.EncryptionLevel, now monotime.Time, onlyIfQueued bool) *wire.AckFrame {
	if encLevel == protocol.Encryption1RTT {
		return s.GetAckFrameForPath(0, now, onlyIfQueued)
	}
	if encLevel == protocol.EncryptionHandshake {
		return s.handshakeAck
	}
	return nil
}

func (s *multipathAckFrameSource) GetAckFrameForPath(pathID protocol.PathID, _ monotime.Time, _ bool) *wire.AckFrame {
	ack := s.acks[pathID]
	delete(s.acks, pathID)
	return ack
}

func (s *multipathAckFrameSource) AckDuePaths(monotime.Time) []protocol.PathID {
	return slices.Sorted(maps.Keys(s.acks))
}

// multipathPacketNumberManager hands out consecutive packet numbers for every path.
// Long header packets have their own packet number spaces, and are always sent on path 0.
type multipathPacketNumberManager struct {
	next       map[protocol.PathID]protocol.PacketNumber
	longHeader map[protocol.PacketNumberSpace]protocol.PacketNumber
}

func (m *multipathPacketNumberManager) PeekPacketNumber(space protocol.PacketNumberSpace) (protocol.PacketNumber, protocol.PacketNumberLen) {
	return m.PeekPacketNumberForPath(0, space)
}

func (m *multipathPacketNumberManager) PeekPacketNumberForPath(pathID protocol.PathID, space protocol.PacketNumberSpace) (protocol.PacketNumber, protocol.PacketNumberLen) {
	if space != protocol.PacketNumberSpaceAppData {
		m.checkLongHeaderPath(pathID, space)
		return m.longHeader[space], protocol.PacketNumberLen2
	}
	return m.next[pathID], protocol.PacketNumberLen2
}

func (m *multipathPacketNumberManager) PopPacketNumber(space protocol.PacketNumberSpace) protocol.PacketNumber {
	return m.PopPacketNumberForPath(0, space)
}

func (m *multipathPacketNumberManager) PopPacketNumberForPath(pathID protocol.PathID, space protocol.PacketNumberSpace) protocol.PacketNumber {
	if space != protocol.PacketNumberSpaceAppData {
		m.checkLongHeaderPath(pathID, space)
		m.longHeader[space]++
		return m.longHeader[space] - 1
	}
	pn := m.next[pathID]
	m.next[pathID]++
	return pn
}

func (m *multipathPacketNumberManager) checkLongHeaderPath(pathID protocol.PathID, space protocol.PacketNumberSpace) {
	if pathID != 0 {
		panic(fmt.Sprintf("packet number space %d used on path %d", space, pathID))
	}
}

func (m *multipathPacketNumberManager) GetAckFrequencyFrame(protocol.ByteCount, protocol.Version) (ackhandler.Frame, bool) {
	return ackhandler.Frame{}, false
}

// multipathPathFrameSource holds the frames that need to be sent on a path.
type multipathPathFrameSource struct {
	frames map[protocol.PathID][]ackhandler.Frame
}

func (s *multipathPathFrameSource) HasPathFrames(pathID protocol.PathID) bool {
	return len(s.frames[pathID]) > 0
}

func (s *multipathPathFrameSource) AppendPathFrames(frames []ackhandler.Frame, pathID protocol.PathID, maxLen protocol.ByteCount, v protocol.Version) ([]ackhandler.Frame, protocol.ByteCount) {
	var length protocol.ByteCount
	for len(s.frames[pathID]) > 0 && length+s.frames[pathID][0].Frame.Length(v) <= maxLen {
		length += s.frames[pathID][0].Frame.Length(v)
		frames = append(frames, s.frames[pathID][0])
		s.frames[pathID] = s.frames[pathID][1:]
	}
	return frames, length
}

// openGoldenShortHeaderPacket removes the packet protection applied by a goldenSealer.
// The nonce depends on the path ID.
func openGoldenShortHeaderPacket(t *testing.T, s *goldenSealer, data []byte, connIDLen int, pathID protocol.PathID) (protocol.PacketNumber, []byte) {
	t.Helper()
	data = slices.Clone(data)
	pnOffset := 1 + connIDLen
	var mask [16]byte
	s.hp.Encrypt(mask[:], data[pnOffset+4:pnOffset+4+16])
	data[0] ^= mask[0] & 0x1f
	pnLen := int(data[0]&0x3) + 1
	for i := range pnLen {
		data[pnOffset+i] ^= mask[i+1]
	}
	hdrLen, pn, _, _, err := wire.ParseShortHeader(data, connIDLen)
	require.NoError(t, err)
	payload, err := s.aead.Open(nil, s.nonce(pathID, pn), data[hdrLen:], data[:hdrLen])
	require.NoError(t, err, "decrypting packet for path %d", pathID)
	return pn, payload
}

// openGoldenLongHeaderPacket removes the packet protection applied by a goldenSealer.
func openGoldenLongHeaderPacket(t *testing.T, s *goldenSealer, hdr *wire.Header, data []byte) (protocol.PacketNumber, []byte) {
	t.Helper()
	data = slices.Clone(data)
	pnOffset := int(hdr.ParsedLen())
	var mask [16]byte
	s.hp.Encrypt(mask[:], data[pnOffset+4:pnOffset+4+16])
	data[0] ^= mask[0] & 0xf
	pnLen := int(data[0]&0x3) + 1
	for i := range pnLen {
		data[pnOffset+i] ^= mask[i+1]
	}
	extHdr, err := hdr.ParseExtended(data)
	require.NoError(t, err)
	hdrLen := extHdr.ParsedLen()
	payload, err := s.aead.Open(nil, s.nonce(0, extHdr.PacketNumber), data[hdrLen:], data[:hdrLen])
	require.NoError(t, err)
	return extHdr.PacketNumber, payload
}

type multipathTestPacker struct {
	packer         *packetPacker
	sealer         *goldenSealer
	sealingManager *goldenSealingManager
	pnManager      *multipathPacketNumberManager
	acks           *multipathAckFrameSource
	pathFrames     *multipathPathFrameSource
	framer         *goldenFrameSource
}

var multipathTestDestConnIDs = map[protocol.PathID]protocol.ConnectionID{
	0: protocol.ParseConnectionID([]byte{0, 0, 0, 0}),
	1: protocol.ParseConnectionID([]byte{1, 1, 1, 1}),
	2: protocol.ParseConnectionID([]byte{2, 2, 2, 2}),
}

func newMultipathTestPacker(t *testing.T) *multipathTestPacker {
	sealer := newGoldenSealer(t, 4)
	acks := &multipathAckFrameSource{acks: make(map[protocol.PathID]*wire.AckFrame)}
	pathFrames := &multipathPathFrameSource{frames: make(map[protocol.PathID][]ackhandler.Frame)}
	framer := &goldenFrameSource{}
	pnManager := &multipathPacketNumberManager{
		next:       map[protocol.PathID]protocol.PacketNumber{0: 0x100, 1: 0x200, 2: 0x300},
		longHeader: make(map[protocol.PacketNumberSpace]protocol.PacketNumber),
	}
	sealingManager := &goldenSealingManager{
		sealers: map[protocol.EncryptionLevel]*goldenSealer{protocol.Encryption1RTT: sealer},
		errs: map[protocol.EncryptionLevel]error{
			protocol.EncryptionInitial:   handshake.ErrKeysDropped,
			protocol.EncryptionHandshake: handshake.ErrKeysDropped,
			protocol.Encryption0RTT:      handshake.ErrKeysDropped,
		},
	}
	packer := newPacketPacker(
		protocol.ParseConnectionID([]byte{9, 9, 9, 9}),
		func() protocol.ConnectionID { return multipathTestDestConnIDs[0] },
		newCryptoStreamManager(protocol.PerspectiveServer),
		pnManager,
		sealingManager,
		framer,
		acks,
		newDatagramQueue(func() {}, utils.DefaultLogger, nil),
		protocol.PerspectiveServer,
		nil,
	)
	packer.EnableMultipath(func(id protocol.PathID) (protocol.ConnectionID, bool) {
		require.NotZero(t, id, "path 0 uses the connection ID of the connection ID manager")
		connID, ok := multipathTestDestConnIDs[id]
		return connID, ok
	}, pathFrames)
	return &multipathTestPacker{
		packer:         packer,
		sealer:         sealer,
		sealingManager: sealingManager,
		pnManager:      pnManager,
		acks:           acks,
		pathFrames:     pathFrames,
		framer:         framer,
	}
}

func appendFrames(t *testing.T, frames ...wire.Frame) []byte {
	t.Helper()
	var b []byte
	for _, f := range frames {
		var err error
		b, err = f.Append(b, protocol.Version1)
		require.NoError(t, err)
	}
	return b
}

func TestPackMultipathPacket(t *testing.T) {
	tp := newMultipathTestPacker(t)
	ack0 := &wire.AckFrame{AckRanges: []wire.AckRange{{Smallest: 1, Largest: 10}}, PathID: 0, HasPathID: true}
	ack1 := &wire.AckFrame{AckRanges: []wire.AckRange{{Smallest: 3, Largest: 4}}, PathID: 1, HasPathID: true}
	ack2 := &wire.AckFrame{AckRanges: []wire.AckRange{{Smallest: 0, Largest: 20}}, PathID: 2, HasPathID: true}
	tp.acks.acks = map[protocol.PathID]*wire.AckFrame{0: ack0, 1: ack1, 2: ack2}
	pathResponse := &wire.PathResponseFrame{Data: [8]byte{1, 2, 3, 4, 5, 6, 7, 8}}
	tp.pathFrames.frames[2] = []ackhandler.Frame{{Frame: pathResponse}}
	tp.framer.controlFrames = []ackhandler.Frame{{Frame: &wire.MaxDataFrame{MaximumData: 1000}}}

	buf := udp.GetPacketBuffer()
	p, err := tp.packer.AppendPacketForPath(2, buf, protocol.MaxPacketBufferSize, monotime.Now(), protocol.Version1)
	require.NoError(t, err)
	require.Equal(t, uint64(2), p.PathID)
	require.Equal(t, protocol.PacketNumber(0x300), p.PacketNumber)
	require.Equal(t, multipathTestDestConnIDs[2], p.DestConnID)
	// the PATH_ACK for the path the packet is sent on comes first, followed by the PATH_ACKs of the other paths
	require.Equal(t, ack2, p.Ack)
	require.Equal(t, []*wire.AckFrame{ack0, ack1}, p.ExtraAcks)
	require.Len(t, p.Frames, 2)
	require.Contains(t, []wire.Frame{p.Frames[0].Frame, p.Frames[1].Frame}, pathResponse)

	// the packet is sent to the path's connection ID, and the nonce contains the path ID
	connID, err := wire.ParseConnectionID(buf.Data, 4)
	require.NoError(t, err)
	require.Equal(t, multipathTestDestConnIDs[2], connID)
	pn, payload := openGoldenShortHeaderPacket(t, tp.sealer, buf.Data, 4, 2)
	require.Equal(t, protocol.PacketNumber(0x300), pn)
	require.True(t, bytes.HasPrefix(payload, appendFrames(t, ack2, ack0, ack1)))

	// The extension uses the nonce of RFC 9001 for path 0.
	tp.framer.controlFrames = []ackhandler.Frame{{Frame: &wire.PingFrame{}}}
	buf = udp.GetPacketBuffer()
	p, err = tp.packer.AppendPacket(buf, protocol.MaxPacketBufferSize, monotime.Now(), protocol.Version1)
	require.NoError(t, err)
	require.Zero(t, p.PathID)
	require.Equal(t, protocol.PacketNumber(0x100), p.PacketNumber)
	require.Nil(t, p.Ack)
	require.Empty(t, p.ExtraAcks)
	connID, err = wire.ParseConnectionID(buf.Data, 4)
	require.NoError(t, err)
	require.Equal(t, multipathTestDestConnIDs[0], connID)
	_, payload = openGoldenShortHeaderPacket(t, tp.sealer, buf.Data, 4, 0)
	// the packet number and the payload are padded to 4 bytes
	require.Equal(t, append([]byte{0}, appendFrames(t, &wire.PingFrame{})...), payload)
}

// Packing a packet for a path must not have an effect on the path of the packets packed afterwards,
// no matter if the packet could be packed.
func TestPathPackerCursorDoesNotLeak(t *testing.T) {
	const maxSize = protocol.MaxPacketBufferSize
	v := protocol.Version1
	now := monotime.Now()
	ping := ackhandler.Frame{Frame: &wire.PingFrame{}}
	calls := []struct {
		name string
		pack func(*packetPacker, protocol.PathID, protocol.ByteCount) error
	}{
		{"AppendPacketForPath", func(p *packetPacker, id protocol.PathID, size protocol.ByteCount) error {
			_, err := p.AppendPacketForPath(id, udp.GetPacketBuffer(), size, now, v)
			return err
		}},
		{"PackAckOnlyPacketForPath", func(p *packetPacker, id protocol.PathID, size protocol.ByteCount) error {
			_, _, err := p.PackAckOnlyPacketForPath(id, size, now, v)
			return err
		}},
		{"PackPTOProbePacketForPath", func(p *packetPacker, id protocol.PathID, size protocol.ByteCount) error {
			_, err := p.PackPTOProbePacketForPath(id, size, true, true, now, v)
			return err
		}},
		{"PackMTUProbePacketForPath", func(p *packetPacker, id protocol.PathID, size protocol.ByteCount) error {
			_, _, err := p.PackMTUProbePacketForPath(id, ping, size, v)
			return err
		}},
		{"PackConnectionCloseForPath", func(p *packetPacker, id protocol.PathID, size protocol.ByteCount) error {
			_, err := p.PackConnectionCloseForPath(id, &qerr.TransportError{ErrorCode: qerr.NoViablePathError}, size, v)
			return err
		}},
		{"PackApplicationCloseForPath", func(p *packetPacker, id protocol.PathID, size protocol.ByteCount) error {
			_, err := p.PackApplicationCloseForPath(id, &qerr.ApplicationError{ErrorCode: 42}, size, v)
			return err
		}},
		{"PackMultipathProbePacket", func(p *packetPacker, id protocol.PathID, size protocol.ByteCount) error {
			_, _, err := p.PackMultipathProbePacket(id, multipathTestDestConnIDs[id], []ackhandler.Frame{ping}, size, 0, now, v)
			return err
		}},
		{"PackPathPacket", func(p *packetPacker, id protocol.PathID, size protocol.ByteCount) error {
			_, _, err := p.PackPathPacket(id, []ackhandler.Frame{ping}, nil, size, v)
			return err
		}},
	}
	outcomes := []struct {
		name    string
		prepare func(*multipathTestPacker)
		pathID  protocol.PathID
		size    protocol.ByteCount
	}{
		{name: "success", pathID: 1, size: maxSize},
		{name: "nothing to pack", pathID: 1, size: maxSize, prepare: func(tp *multipathTestPacker) {
			clear(tp.acks.acks)
			tp.framer.controlFrames = nil
		}},
		{name: "no connection ID", pathID: 3, size: maxSize},
		{name: "packet numbers exhausted", pathID: 1, size: maxSize, prepare: func(tp *multipathTestPacker) {
			tp.pnManager.next[1] = protocol.MaxPacketNumber
		}},
		{name: "no keys", pathID: 1, size: maxSize, prepare: func(tp *multipathTestPacker) {
			tp.sealingManager.errs[protocol.Encryption1RTT] = handshake.ErrKeysNotYetAvailable
		}},
	}
	for _, call := range calls {
		for _, outcome := range outcomes {
			t.Run(call.name+", "+outcome.name, func(t *testing.T) {
				tp := newMultipathTestPacker(t)
				ack := func(id protocol.PathID) *wire.AckFrame {
					return &wire.AckFrame{AckRanges: []wire.AckRange{{Smallest: 1, Largest: 2}}, PathID: id, HasPathID: true}
				}
				tp.acks.acks[1] = ack(1)
				tp.acks.acks[2] = ack(2)
				tp.framer.controlFrames = []ackhandler.Frame{{Frame: &wire.MaxDataFrame{MaximumData: 1000}}}
				if outcome.prepare != nil {
					outcome.prepare(tp)
				}
				err := call.pack(tp.packer, outcome.pathID, outcome.size)
				if outcome.name == "success" {
					require.NoError(t, err)
				}
				delete(tp.sealingManager.errs, protocol.Encryption1RTT)
				clear(tp.acks.acks)

				check := func(p shortHeaderPacket, data []byte, expectedPN protocol.PacketNumber) {
					t.Helper()
					require.Zero(t, p.PathID)
					require.Equal(t, ack(0), p.Ack)
					require.Empty(t, p.ExtraAcks)
					require.Equal(t, multipathTestDestConnIDs[0], p.DestConnID)
					require.Equal(t, expectedPN, p.PacketNumber)
					pn, payload := openGoldenShortHeaderPacket(t, tp.sealer, data, 4, 0)
					require.Equal(t, expectedPN, pn)
					require.True(t, bytes.HasPrefix(payload, appendFrames(t, ack(0))))
				}
				tp.acks.acks[0] = ack(0)
				buf := udp.GetPacketBuffer()
				p, err := tp.packer.AppendPacket(buf, maxSize, now, v)
				require.NoError(t, err)
				check(p, buf.Data, 0x100)

				_ = call.pack(tp.packer, outcome.pathID, outcome.size)
				clear(tp.acks.acks)
				tp.acks.acks[0] = ack(0)
				cp, err := tp.packer.PackCoalescedPacket(true, maxSize, now, v)
				require.NoError(t, err)
				check(*cp.shortHdrPacket, cp.buffer.Data, 0x101)
			})
		}
	}
}

// Initial and Handshake packets don't belong to a path, even if the packet packed before was sent on one.
func TestPackerPathsLongHeaderPacketNumberSpaces(t *testing.T) {
	tp := newMultipathTestPacker(t)
	tp.pnManager.next[1] = 0x42
	tp.packer.selectPath(1)
	_, err := tp.packer.cryptoSetup.Get1RTTSealer()
	require.NoError(t, err)

	pn, _ := tp.packer.pnManager.PeekPacketNumber(protocol.PacketNumberSpaceAppData)
	require.Equal(t, protocol.PacketNumber(0x42), pn)
	for _, space := range []protocol.PacketNumberSpace{protocol.PacketNumberSpaceInitial, protocol.PacketNumberSpaceHandshake} {
		expected, _ := tp.pnManager.PeekPacketNumber(space)
		pn, _ := tp.packer.pnManager.PeekPacketNumber(space)
		require.Equal(t, expected, pn)
		require.Equal(t, expected, tp.packer.pnManager.PopPacketNumber(space))
	}
	require.Equal(t, protocol.PacketNumber(0x42), tp.packer.pnManager.PopPacketNumber(protocol.PacketNumberSpaceAppData))
}

// Every path has its own anti-amplification limit.
func TestPackMultipathPathResponsePaddingBudget(t *testing.T) {
	tp := newMultipathTestPacker(t)
	tp.packer.amplificationBudget = func(id protocol.PathID) protocol.ByteCount {
		if id == 1 {
			return protocol.MinInitialPacketSize - 1
		}
		return protocol.MinInitialPacketSize
	}
	for _, id := range []protocol.PathID{0, 1, 2} {
		response := ackhandler.Frame{Frame: &wire.PathResponseFrame{Data: [8]byte{1, 2, 3}}}
		tp.pathFrames.frames[id] = []ackhandler.Frame{response}
		buf := udp.GetPacketBuffer()
		p, err := tp.packer.AppendPacketForPath(id, buf, protocol.MaxPacketBufferSize, monotime.Now(), protocol.Version1)
		require.NoError(t, err)
		require.Equal(t, []ackhandler.Frame{response}, p.Frames)
		if id == 1 {
			require.Less(t, len(buf.Data), 100)
		} else {
			require.Len(t, buf.Data, protocol.MinInitialPacketSize)
		}
	}
}

// The PATH_ACK frames for other paths are only contained in the 1-RTT packet of a coalesced packet.
func TestPackMultipathCoalescedPacketExtraAcks(t *testing.T) {
	tp := newMultipathTestPacker(t)
	handshakeSealer := newGoldenSealer(t, 2)
	tp.sealingManager.sealers[protocol.EncryptionHandshake] = handshakeSealer
	delete(tp.sealingManager.errs, protocol.EncryptionHandshake)
	handshakeData := bytes.Repeat([]byte{'h'}, 100)
	tp.packer.cryptoStreamManager.handshakeStream.Write(handshakeData)
	handshakeAck := &wire.AckFrame{AckRanges: []wire.AckRange{{Smallest: 3, Largest: 5}}}
	tp.acks.handshakeAck = handshakeAck
	ack1 := &wire.AckFrame{AckRanges: []wire.AckRange{{Smallest: 0, Largest: 20}}, PathID: 1, HasPathID: true}
	tp.acks.acks[1] = ack1

	p, err := tp.packer.PackCoalescedPacket(false, protocol.MaxPacketBufferSize, monotime.Now(), protocol.Version1)
	require.NoError(t, err)
	require.Len(t, p.longHdrPackets, 1)
	require.Equal(t, handshakeAck, p.longHdrPackets[0].ack)
	hdr, data, rest, err := wire.ParsePacket(p.buffer.Data)
	require.NoError(t, err)
	_, payload := openGoldenLongHeaderPacket(t, handshakeSealer, hdr, data)
	require.Equal(t, appendFrames(t, handshakeAck, &wire.CryptoFrame{Data: handshakeData}), payload)

	require.NotNil(t, p.shortHdrPacket)
	require.Nil(t, p.shortHdrPacket.Ack)
	require.Equal(t, []*wire.AckFrame{ack1}, p.shortHdrPacket.ExtraAcks)
	_, payload = openGoldenShortHeaderPacket(t, tp.sealer, rest, 4, 0)
	require.Equal(t, appendFrames(t, ack1), payload)
}

// The 1-RTT packet of a coalesced packet uses the packet number space of the path.
func TestPackMultipathCoalescedPacket(t *testing.T) {
	tp := newMultipathTestPacker(t)
	tp.framer.controlFrames = []ackhandler.Frame{{Frame: &wire.MaxDataFrame{MaximumData: 1000}}}
	// The connection only packs coalesced packets for path 0, so there is no method that takes a path.
	tp.packer.selectPath(1)
	p, err := tp.packer.PackCoalescedPacket(false, protocol.MaxPacketBufferSize, monotime.Now(), protocol.Version1)
	require.NoError(t, err)
	require.Empty(t, p.longHdrPackets)
	require.NotNil(t, p.shortHdrPacket)
	require.Equal(t, uint64(1), p.shortHdrPacket.PathID)
	require.Equal(t, protocol.PacketNumber(0x200), p.shortHdrPacket.PacketNumber)
	require.Equal(t, multipathTestDestConnIDs[1], p.shortHdrPacket.DestConnID)
	pn, payload := openGoldenShortHeaderPacket(t, tp.sealer, p.buffer.Data, 4, 1)
	require.Equal(t, protocol.PacketNumber(0x200), pn)
	require.Equal(t, appendFrames(t, &wire.MaxDataFrame{MaximumData: 1000}), payload)
}

// Path probe packets use the packet number space of the path, and are sent to the given connection ID.
func TestPackMultipathPathProbePacket(t *testing.T) {
	tp := newMultipathTestPacker(t)
	connID := protocol.ParseConnectionID([]byte{5, 5, 5, 5})
	challenge := &wire.PathChallengeFrame{Data: [8]byte{1, 2, 3, 4, 5, 6, 7, 8}}
	// Path 0 is the only path that is probed using these packets, so there is no method that takes a path.
	tp.packer.selectPath(1)
	p, buf, err := tp.packer.PackPathProbe(connID, []ackhandler.Frame{{Frame: challenge}}, protocol.MinInitialPacketSize, protocol.Version1)
	require.NoError(t, err)
	require.True(t, p.IsPathProbePacket)
	require.Equal(t, uint64(1), p.PathID)
	require.Equal(t, protocol.PacketNumber(0x200), p.PacketNumber)
	require.Equal(t, connID, p.DestConnID)
	pn, payload := openGoldenShortHeaderPacket(t, tp.sealer, buf.Data, 4, 1)
	require.Equal(t, protocol.PacketNumber(0x200), pn)
	require.True(t, bytes.HasSuffix(payload, appendFrames(t, challenge)))
}

// Ack is the PATH_ACK frame of the path that the packet is sent on. If there is none, it is nil,
// and the PATH_ACK frames of the other paths are ExtraAcks, sent in ascending order of their path IDs.
func TestPackMultipathPacketAckSplit(t *testing.T) {
	ack := func(id protocol.PathID) *wire.AckFrame {
		return &wire.AckFrame{AckRanges: []wire.AckRange{{Smallest: 1, Largest: 10 + protocol.PacketNumber(id)}}, PathID: id, HasPathID: true}
	}
	for _, onlyAck := range []bool{false, true} {
		for _, tc := range []struct {
			name  string
			acks  []protocol.PathID
			own   *wire.AckFrame
			extra []*wire.AckFrame
		}{
			{name: "no ACK"},
			{name: "own path", acks: []protocol.PathID{1}, own: ack(1)},
			{name: "another path", acks: []protocol.PathID{0}, extra: []*wire.AckFrame{ack(0)}},
			{name: "two other paths", acks: []protocol.PathID{0, 2}, extra: []*wire.AckFrame{ack(0), ack(2)}},
			{name: "all paths", acks: []protocol.PathID{0, 1, 2}, own: ack(1), extra: []*wire.AckFrame{ack(0), ack(2)}},
		} {
			t.Run(fmt.Sprintf("%s, ACK-only: %t", tc.name, onlyAck), func(t *testing.T) {
				tp := newMultipathTestPacker(t)
				for _, id := range tc.acks {
					tp.acks.acks[id] = ack(id)
				}
				var p shortHeaderPacket
				buf := udp.GetPacketBuffer()
				var err error
				if onlyAck {
					p, buf, err = tp.packer.PackAckOnlyPacketForPath(1, protocol.MaxPacketBufferSize, monotime.Now(), protocol.Version1)
					if len(tc.acks) == 0 {
						require.ErrorIs(t, err, errNothingToPack)
						return
					}
				} else {
					tp.framer.controlFrames = []ackhandler.Frame{{Frame: &wire.MaxDataFrame{MaximumData: 1000}}}
					p, err = tp.packer.AppendPacketForPath(1, buf, protocol.MaxPacketBufferSize, monotime.Now(), protocol.Version1)
				}
				require.NoError(t, err)
				require.Equal(t, tc.own, p.Ack)
				require.Len(t, p.ExtraAcks, len(tc.extra))
				var frames []wire.Frame
				if tc.own != nil {
					frames = append(frames, tc.own)
				}
				for i, f := range tc.extra {
					require.Equal(t, f, p.ExtraAcks[i])
					frames = append(frames, f)
				}
				if !onlyAck {
					frames = append(frames, &wire.MaxDataFrame{MaximumData: 1000})
				}
				_, payload := openGoldenShortHeaderPacket(t, tp.sealer, buf.Data, 4, 1)
				require.Equal(t, appendFrames(t, frames...), payload)
			})
		}
	}
}

// PATH_ACK frames for other paths are only added if they fit.
func TestPackMultipathPacketExtraAcksDontFit(t *testing.T) {
	tp := newMultipathTestPacker(t)
	ack0 := &wire.AckFrame{AckRanges: []wire.AckRange{{Smallest: 1, Largest: 10}}, PathID: 0, HasPathID: true}
	ack1 := &wire.AckFrame{AckRanges: []wire.AckRange{{Smallest: 3, Largest: 4}}, PathID: 1, HasPathID: true}
	tp.acks.acks = map[protocol.PathID]*wire.AckFrame{0: ack0, 1: ack1}
	// The packet only has space for a single PATH_ACK frame.
	p, buf, err := tp.packer.PackAckOnlyPacket(40, monotime.Now(), protocol.Version1)
	require.NoError(t, err)
	require.LessOrEqual(t, buf.Len(), protocol.ByteCount(40))
	require.Equal(t, ack0, p.Ack)
	require.Empty(t, p.ExtraAcks)
	// the PATH_ACK for path 1 is still queued
	require.Contains(t, tp.acks.acks, protocol.PathID(1))

	// An ACK-only packet contains the PATH_ACK frames of all paths.
	p, buf, err = tp.packer.PackAckOnlyPacketForPath(2, protocol.MaxPacketBufferSize, monotime.Now(), protocol.Version1)
	require.NoError(t, err)
	require.Nil(t, p.Ack)
	require.Equal(t, []*wire.AckFrame{ack1}, p.ExtraAcks)
	_, payload := openGoldenShortHeaderPacket(t, tp.sealer, buf.Data, 4, 2)
	require.True(t, bytes.HasPrefix(payload, appendFrames(t, ack1)))
}

// Every 20th ACK-only packet sent on a path contains a PING frame. If the PATH_ACK frames of several paths fill the
// packet, the PING frame is sent in one of the next packets. The packet size never exceeds the maximum.
func TestPackMultipathAckOnlyPacketPing(t *testing.T) {
	const maxSize = 100
	ack := func(id protocol.PathID, numRanges int) *wire.AckFrame {
		f := &wire.AckFrame{PathID: id, HasPathID: true}
		for i := range numRanges {
			pn := protocol.PacketNumber(2 * (numRanges - i))
			f.AckRanges = append(f.AckRanges, wire.AckRange{Smallest: pn, Largest: pn})
		}
		return f
	}
	pack := func(t *testing.T, tp *multipathTestPacker, pathID protocol.PathID, acks ...*wire.AckFrame) shortHeaderPacket {
		t.Helper()
		for _, a := range acks {
			tp.acks.acks[a.PathID] = a
		}
		p, buf, err := tp.packer.PackAckOnlyPacketForPath(pathID, maxSize, monotime.Now(), protocol.Version1)
		require.NoError(t, err)
		require.LessOrEqual(t, buf.Len(), protocol.ByteCount(maxSize))
		return p
	}

	var numFull int
	for numRanges := 1; numRanges < 40; numRanges++ {
		tp := newMultipathTestPacker(t)
		for range protocol.MaxNonAckElicitingAcks {
			require.Empty(t, pack(t, tp, 0, ack(0, 1)).Frames)
		}
		// the number of ACK-only packets is counted per path
		require.Empty(t, pack(t, tp, 1, ack(1, 1)).Frames)

		p := pack(t, tp, 0, ack(0, 1), ack(1, numRanges))
		if len(p.Frames) == 0 {
			numFull++
			p = pack(t, tp, 0, ack(0, 1))
		}
		require.Equal(t, []ackhandler.Frame{{Frame: &wire.PingFrame{}}}, p.Frames)
		require.Empty(t, pack(t, tp, 0, ack(0, 1)).Frames)
	}
	require.NotZero(t, numFull)
}

func TestPackMultipathConnectionClose(t *testing.T) {
	tp := newMultipathTestPacker(t)
	p, err := tp.packer.PackConnectionCloseForPath(1, &qerr.TransportError{ErrorCode: qerr.NoViablePathError}, protocol.MaxPacketBufferSize, protocol.Version1)
	require.NoError(t, err)
	require.Empty(t, p.longHdrPackets)
	require.NotNil(t, p.shortHdrPacket)
	require.Equal(t, uint64(1), p.shortHdrPacket.PathID)
	require.Equal(t, protocol.PacketNumber(0x200), p.shortHdrPacket.PacketNumber)
	connID, err := wire.ParseConnectionID(p.buffer.Data, 4)
	require.NoError(t, err)
	require.Equal(t, multipathTestDestConnIDs[1], connID)
	_, payload := openGoldenShortHeaderPacket(t, tp.sealer, p.buffer.Data, 4, 1)
	require.Equal(t, appendFrames(t, &wire.ConnectionCloseFrame{ErrorCode: uint64(qerr.NoViablePathError)}), payload)
}

// While the Handshake keys are still available, a CONNECTION_CLOSE sent on path 1 is sent in a Handshake packet as well.
// Long header packets always belong to path 0: only the short header packet uses the connection ID, the packet number
// space and the nonce of path 1.
func TestPackMultipathConnectionCloseCoalesced(t *testing.T) {
	tp := newMultipathTestPacker(t)
	handshakeSealer := newGoldenSealer(t, 2)
	tp.sealingManager.sealers[protocol.EncryptionHandshake] = handshakeSealer
	delete(tp.sealingManager.errs, protocol.EncryptionHandshake)
	tp.pnManager.longHeader[protocol.PacketNumberSpaceHandshake] = 0x10

	p, err := tp.packer.PackConnectionCloseForPath(1, &qerr.TransportError{ErrorCode: qerr.NoViablePathError}, protocol.MaxPacketBufferSize, protocol.Version1)
	require.NoError(t, err)
	connClose := appendFrames(t, &wire.ConnectionCloseFrame{ErrorCode: uint64(qerr.NoViablePathError)})

	require.Len(t, p.longHdrPackets, 1)
	require.Equal(t, protocol.PacketNumber(0x10), p.longHdrPackets[0].header.PacketNumber)
	hdr, data, rest, err := wire.ParsePacket(p.buffer.Data)
	require.NoError(t, err)
	require.Equal(t, protocol.PacketTypeHandshake, hdr.Type)
	require.Equal(t, multipathTestDestConnIDs[0], hdr.DestConnectionID)
	pn, payload := openGoldenLongHeaderPacket(t, handshakeSealer, hdr, data)
	require.Equal(t, protocol.PacketNumber(0x10), pn)
	require.Equal(t, connClose, payload)

	require.NotNil(t, p.shortHdrPacket)
	require.Equal(t, uint64(1), p.shortHdrPacket.PathID)
	require.Equal(t, protocol.PacketNumber(0x200), p.shortHdrPacket.PacketNumber)
	require.Equal(t, multipathTestDestConnIDs[1], p.shortHdrPacket.DestConnID)
	connID, err := wire.ParseConnectionID(rest, 4)
	require.NoError(t, err)
	require.Equal(t, multipathTestDestConnIDs[1], connID)
	pn, payload = openGoldenShortHeaderPacket(t, tp.sealer, rest, 4, 1)
	require.Equal(t, protocol.PacketNumber(0x200), pn)
	require.Equal(t, connClose, payload)

	require.Equal(t, map[protocol.PacketNumberSpace]protocol.PacketNumber{protocol.PacketNumberSpaceHandshake: 0x11}, tp.pnManager.longHeader)
	require.Equal(t, map[protocol.PathID]protocol.PacketNumber{0: 0x100, 1: 0x201, 2: 0x300}, tp.pnManager.next)
}

// Packets validating a path of IETF Multipath QUIC carry the PATH_CHALLENGE and PATH_RESPONSE frames,
// and the PATH_ACK frame of the path. They are padded as requested.
func TestPackMultipathProbePacket(t *testing.T) {
	tp := newMultipathTestPacker(t)
	ack1 := &wire.AckFrame{AckRanges: []wire.AckRange{{Smallest: 0, Largest: 3}}, PathID: 1, HasPathID: true}
	ack2 := &wire.AckFrame{AckRanges: []wire.AckRange{{Smallest: 0, Largest: 7}}, PathID: 2, HasPathID: true}
	tp.acks.acks = map[protocol.PathID]*wire.AckFrame{1: ack1, 2: ack2}
	challenge := &wire.PathChallengeFrame{Data: [8]byte{1, 2, 3}}
	response := &wire.PathResponseFrame{Data: [8]byte{4, 5, 6}}

	p, buf, err := tp.packer.PackMultipathProbePacket(1, multipathTestDestConnIDs[1], []ackhandler.Frame{{Frame: challenge}, {Frame: response}}, 1500, 1200, monotime.Now(), protocol.Version1)
	require.NoError(t, err)
	require.True(t, p.IsPathProbePacket)
	require.Equal(t, uint64(1), p.PathID)
	require.Equal(t, protocol.PacketNumber(0x200), p.PacketNumber)
	require.Equal(t, multipathTestDestConnIDs[1], p.DestConnID)
	require.Equal(t, protocol.ByteCount(1200), p.Length)
	require.Equal(t, 1200, len(buf.Data))
	// only the PATH_ACK frame of this path is added
	require.Equal(t, ack1, p.Ack)
	require.Empty(t, p.ExtraAcks)
	require.Contains(t, tp.acks.acks, protocol.PathID(2))
	require.Len(t, p.Frames, 2)
	for _, f := range p.Frames {
		require.NotNil(t, f.Handler)
	}
	connID, err := wire.ParseConnectionID(buf.Data, 4)
	require.NoError(t, err)
	require.Equal(t, multipathTestDestConnIDs[1], connID)
	pn, payload := openGoldenShortHeaderPacket(t, tp.sealer, buf.Data, 4, 1)
	require.Equal(t, protocol.PacketNumber(0x200), pn)
	require.True(t, bytes.HasPrefix(payload, appendFrames(t, ack1)))

	// The packet isn't padded if the padding doesn't fit.
	p, buf, err = tp.packer.PackMultipathProbePacket(2, multipathTestDestConnIDs[2], []ackhandler.Frame{{Frame: challenge}}, 100, 1200, monotime.Now(), protocol.Version1)
	require.NoError(t, err)
	require.Equal(t, protocol.ByteCount(100), p.Length)
	require.Equal(t, 100, len(buf.Data))
	require.Equal(t, ack2, p.Ack)
	_, payload = openGoldenShortHeaderPacket(t, tp.sealer, buf.Data, 4, 2)
	require.True(t, bytes.HasPrefix(payload, appendFrames(t, ack2)))

	// without padding
	p, buf, err = tp.packer.PackMultipathProbePacket(0, multipathTestDestConnIDs[0], []ackhandler.Frame{{Frame: response}}, 1500, 0, monotime.Now(), protocol.Version1)
	require.NoError(t, err)
	require.Zero(t, p.PathID)
	require.Equal(t, multipathTestDestConnIDs[0], p.DestConnID)
	require.Nil(t, p.Ack)
	_, payload = openGoldenShortHeaderPacket(t, tp.sealer, buf.Data, 4, 0)
	require.Equal(t, appendFrames(t, response), payload)

	// The PATH_ACK frame is only added if it fits.
	tp.acks.acks[1] = ack1
	p, _, err = tp.packer.PackMultipathProbePacket(1, multipathTestDestConnIDs[1], []ackhandler.Frame{{Frame: challenge}}, 1+4+2+16+9+3, 0, monotime.Now(), protocol.Version1)
	require.NoError(t, err)
	require.Nil(t, p.Ack)
	require.Len(t, p.Frames, 1)

	// If the frames don't fit, nothing is packed, and no packet number is consumed.
	_, _, err = tp.packer.PackMultipathProbePacket(1, multipathTestDestConnIDs[1], []ackhandler.Frame{{Frame: challenge}}, 1+4+2+16+8, 0, monotime.Now(), protocol.Version1)
	require.ErrorIs(t, err, errNothingToPack)
	p, _, err = tp.packer.PackMultipathProbePacket(1, multipathTestDestConnIDs[1], []ackhandler.Frame{{Frame: challenge}}, 1500, 0, monotime.Now(), protocol.Version1)
	require.NoError(t, err)
	require.Equal(t, protocol.PacketNumber(0x202), p.PacketNumber)

	// A PATH_RESPONSE sent to another 4-tuple uses another connection ID of the path.
	otherConnID := protocol.ParseConnectionID([]byte{1, 1, 1, 2})
	p, buf, err = tp.packer.PackMultipathProbePacket(1, otherConnID, []ackhandler.Frame{{Frame: response}}, 1500, 0, monotime.Now(), protocol.Version1)
	require.NoError(t, err)
	require.Equal(t, otherConnID, p.DestConnID)
	connID, err = wire.ParseConnectionID(buf.Data, 4)
	require.NoError(t, err)
	require.Equal(t, otherConnID, connID)
	pn, payload = openGoldenShortHeaderPacket(t, tp.sealer, buf.Data, 4, 1)
	require.Equal(t, protocol.PacketNumber(0x203), pn)
	require.Equal(t, appendFrames(t, response), payload)
}

// Without IETF Multipath QUIC, the packet is packed for path 0.
func TestPackMultipathProbePacketWithoutMultipath(t *testing.T) {
	tp := newMultipathTestPacker(t)
	packer := newPacketPacker(
		protocol.ParseConnectionID([]byte{9, 9, 9, 9}),
		func() protocol.ConnectionID { return multipathTestDestConnIDs[0] },
		newCryptoStreamManager(protocol.PerspectiveServer),
		tp.pnManager,
		tp.sealingManager,
		tp.framer,
		tp.acks,
		newDatagramQueue(func() {}, utils.DefaultLogger, nil),
		protocol.PerspectiveServer,
		nil,
	)
	connID := protocol.ParseConnectionID([]byte{0, 0, 0, 1})
	response := &wire.PathResponseFrame{Data: [8]byte{4, 5, 6}}
	p, buf, err := packer.PackMultipathProbePacket(0, connID, []ackhandler.Frame{{Frame: response}}, 1500, 0, monotime.Now(), protocol.Version1)
	require.NoError(t, err)
	require.True(t, p.IsPathProbePacket)
	require.Zero(t, p.PathID)
	require.Equal(t, protocol.PacketNumber(0x100), p.PacketNumber)
	require.Equal(t, connID, p.DestConnID)
	sentTo, err := wire.ParseConnectionID(buf.Data, 4)
	require.NoError(t, err)
	require.Equal(t, connID, sentTo)
	pn, payload := openGoldenShortHeaderPacket(t, tp.sealer, buf.Data, 4, 0)
	require.Equal(t, protocol.PacketNumber(0x100), pn)
	require.Equal(t, appendFrames(t, response), payload)
}

// The PTO probe packets of every path ask for an immediate acknowledgment.
func TestPackMultipathPTOProbePacketWithImmediateAck(t *testing.T) {
	for pathID := range protocol.PathID(2) {
		tp := newMultipathTestPacker(t)
		p, err := tp.packer.PackPTOProbePacketForPath(pathID, protocol.MaxPacketBufferSize, true, true, monotime.Now(), protocol.Version1)
		require.NoError(t, err)
		require.NotNil(t, p.shortHdrPacket)
		require.Equal(t, uint64(pathID), p.shortHdrPacket.PathID)
		require.Equal(t, multipathTestDestConnIDs[pathID], p.shortHdrPacket.DestConnID)
		var frames []wire.Frame
		for _, f := range p.shortHdrPacket.Frames {
			frames = append(frames, f.Frame)
		}
		// the order of the frames in the packet is random
		require.ElementsMatch(t, []wire.Frame{&wire.PingFrame{}, &wire.ImmediateAckFrame{}}, frames)
	}
}

// A PTO probe packet that contains a PATH_RESPONSE frame is expanded to 1200 bytes (section 8.2.2 of RFC 9000).
func TestPackPTOProbePacketWithPathResponse(t *testing.T) {
	tp := newMultipathTestPacker(t)
	response := ackhandler.Frame{Frame: &wire.PathResponseFrame{Data: [8]byte{1, 2, 3}}}
	tp.framer.controlFrames = []ackhandler.Frame{response}
	p, err := tp.packer.PackPTOProbePacket(protocol.Encryption1RTT, protocol.MaxPacketBufferSize, true, false, monotime.Now(), protocol.Version1)
	require.NoError(t, err)
	require.Contains(t, p.shortHdrPacket.Frames, response)
	require.Equal(t, protocol.ByteCount(protocol.MinInitialPacketSize), p.buffer.Len())
}

// Packets are never sent on a path of IETF Multipath QUIC that the peer didn't provide a connection ID for.
func TestPackMultipathPacketWithoutConnectionID(t *testing.T) {
	tp := newMultipathTestPacker(t)
	tp.framer.controlFrames = []ackhandler.Frame{{Frame: &wire.PingFrame{}}}
	const pathID protocol.PathID = 3
	require.NotContains(t, multipathTestDestConnIDs, pathID)

	_, err := tp.packer.AppendPacketForPath(pathID, udp.GetPacketBuffer(), protocol.MaxPacketBufferSize, monotime.Now(), protocol.Version1)
	require.EqualError(t, err, "no connection ID available for path 3")
	_, err = tp.packer.PackPTOProbePacketForPath(pathID, protocol.MaxPacketBufferSize, true, false, monotime.Now(), protocol.Version1)
	require.EqualError(t, err, "no connection ID available for path 3")
	_, _, err = tp.packer.PackMTUProbePacketForPath(pathID, ackhandler.Frame{Frame: &wire.PingFrame{}}, 1300, protocol.Version1)
	require.EqualError(t, err, "no connection ID available for path 3")
	_, err = tp.packer.PackConnectionCloseForPath(pathID, &qerr.TransportError{ErrorCode: qerr.NoViablePathError}, protocol.MaxPacketBufferSize, protocol.Version1)
	require.EqualError(t, err, "no connection ID available for path 3")
	// no packet number was consumed
	require.NotContains(t, tp.pnManager.next, pathID)
	// the PING frame is still queued
	require.Len(t, tp.framer.controlFrames, 1)
}

// PackPathPacket packs a packet on a path that only carries the given frames, e.g. copies of frames sent on another
// path. The packet doesn't contain ACK frames.
func TestPackPathPacket(t *testing.T) {
	tp := newMultipathTestPacker(t)
	tp.acks.acks = map[protocol.PathID]*wire.AckFrame{1: {AckRanges: []wire.AckRange{{Smallest: 0, Largest: 3}}, PathID: 1, HasPathID: true}}
	maxData := &wire.MaxDataFrame{MaximumData: 1337}
	str := &wire.StreamFrame{StreamID: 4, Offset: 100, Data: []byte("foobar"), DataLenPresent: true}

	p, buf, err := tp.packer.PackPathPacket(1, []ackhandler.Frame{{Frame: maxData}}, []ackhandler.StreamFrame{{Frame: str}}, 1500, protocol.Version1)
	require.NoError(t, err)
	require.False(t, p.IsPathProbePacket)
	require.Equal(t, uint64(1), p.PathID)
	require.Equal(t, protocol.PacketNumber(0x200), p.PacketNumber)
	require.Equal(t, multipathTestDestConnIDs[1], p.DestConnID)
	require.Nil(t, p.Ack)
	require.Empty(t, p.ExtraAcks)
	require.Equal(t, []ackhandler.Frame{{Frame: maxData}}, p.Frames)
	require.Equal(t, []ackhandler.StreamFrame{{Frame: str}}, p.StreamFrames)
	require.Equal(t, protocol.ByteCount(len(buf.Data)), p.Length)
	pn, payload := openGoldenShortHeaderPacket(t, tp.sealer, buf.Data, 4, 1)
	require.Equal(t, protocol.PacketNumber(0x200), pn)
	require.Equal(t, appendFrames(t, maxData, str), payload)

	// a PING frame on path 0
	p, buf, err = tp.packer.PackPathPacket(0, []ackhandler.Frame{{Frame: &wire.PingFrame{}}}, nil, 1500, protocol.Version1)
	require.NoError(t, err)
	require.Zero(t, p.PathID)
	require.Equal(t, multipathTestDestConnIDs[0], p.DestConnID)
	_, payload = openGoldenShortHeaderPacket(t, tp.sealer, buf.Data, 4, 0)
	// the payload is padded, such that header protection can be applied
	require.True(t, bytes.HasSuffix(payload, appendFrames(t, &wire.PingFrame{})))

	_, _, err = tp.packer.PackPathPacket(1, nil, nil, 1500, protocol.Version1)
	require.ErrorIs(t, err, errNothingToPack)
	// the frames don't fit
	_, _, err = tp.packer.PackPathPacket(1, []ackhandler.Frame{{Frame: maxData}}, []ackhandler.StreamFrame{{Frame: str}}, 30, protocol.Version1)
	require.Error(t, err)
}

// Once the peer sent the grease_quic_bit transport parameter, the QUIC Bit of every packet is set to an unpredictable
// value (section 3.1 of RFC 9287). The first byte is part of the associated data of the AEAD.
func TestPackGreasedQUICBit(t *testing.T) {
	t.Run("short header", func(t *testing.T) {
		testPackGreasedQUICBit(t, func(t *testing.T, tp *testPacketPacker) []byte {
			tp.ackFramer.EXPECT().GetAckFrame(protocol.Encryption1RTT, gomock.Any(), true).Return(
				&wire.AckFrame{AckRanges: []wire.AckRange{{Smallest: 1, Largest: 10}}},
			)
			_, buffer, err := tp.packer.PackAckOnlyPacket(1300, monotime.Now(), protocol.Version1)
			require.NoError(t, err)
			require.False(t, wire.IsLongHeaderPacket(buffer.Data[0]))
			return buffer.Data
		})
	})
	t.Run("long header", func(t *testing.T) {
		testPackGreasedQUICBit(t, func(t *testing.T, tp *testPacketPacker) []byte {
			tp.ackFramer.EXPECT().GetAckFrame(protocol.EncryptionInitial, gomock.Any(), true).Return(
				&wire.AckFrame{AckRanges: []wire.AckRange{{Smallest: 1, Largest: 10}}},
			)
			p, err := tp.packer.PackCoalescedPacket(true, 1300, monotime.Now(), protocol.Version1)
			require.NoError(t, err)
			require.Len(t, p.longHdrPackets, 1)
			require.True(t, wire.IsLongHeaderPacket(p.buffer.Data[0]))
			// the packet can be parsed by an endpoint that sent the grease_quic_bit transport parameter
			hdr, _, rest, err := wire.ParsePacketWithGreasedQUICBit(p.buffer.Data)
			require.NoError(t, err)
			require.Equal(t, protocol.PacketTypeInitial, hdr.Type)
			require.Empty(t, rest)
			return p.buffer.Data
		})
	})
}

func testPackGreasedQUICBit(t *testing.T, pack func(*testing.T, *testPacketPacker) []byte) {
	mockCtrl := gomock.NewController(t)
	tp := newTestPacketPacker(t, mockCtrl, protocol.PerspectiveServer)
	var associatedData []byte
	sealer := mocks.NewMockShortHeaderSealer(mockCtrl)
	sealer.EXPECT().KeyPhase().Return(protocol.KeyPhaseZero).AnyTimes()
	sealer.EXPECT().Overhead().Return(16).AnyTimes()
	sealer.EXPECT().EncryptHeader(gomock.Any(), gomock.Any(), gomock.Any()).AnyTimes()
	sealer.EXPECT().Seal(gomock.Any(), gomock.Any(), gomock.Any(), gomock.Any()).DoAndReturn(
		func(_, src []byte, _ protocol.PacketNumber, ad []byte) []byte {
			associatedData = slices.Clone(ad)
			return append(src, make([]byte, 16)...)
		},
	).AnyTimes()
	tp.sealingManager.EXPECT().GetInitialSealer().Return(sealer, nil).AnyTimes()
	tp.sealingManager.EXPECT().Get1RTTSealer().Return(sealer, nil).AnyTimes()
	tp.pnManager.EXPECT().PeekPacketNumber(gomock.Any()).Return(protocol.PacketNumber(0x42), protocol.PacketNumberLen2).AnyTimes()
	tp.pnManager.EXPECT().PopPacketNumber(gomock.Any()).Return(protocol.PacketNumber(0x42)).AnyTimes()

	// without greasing, the QUIC Bit is always set
	for range 100 {
		data := pack(t, tp)
		require.NotZero(t, data[0]&0x40)
		require.Equal(t, data[0], associatedData[0])
	}

	tp.packer.EnableQUICBitGreasing()
	var numCleared int
	const numPackets = 200
	for range numPackets {
		data := pack(t, tp)
		require.Equal(t, data[0], associatedData[0])
		if data[0]&0x40 == 0 {
			numCleared++
		}
	}
	// The probability that the bit is set (or cleared) in every packet is 2^-200.
	require.NotZero(t, numCleared)
	require.Less(t, numCleared, numPackets)
}
