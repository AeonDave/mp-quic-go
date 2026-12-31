package quic

import (
	"github.com/AeonDave/mp-quic-go/internal/monotime"
	"github.com/AeonDave/mp-quic-go/internal/protocol"
	"github.com/AeonDave/mp-quic-go/internal/qerr"
	"github.com/AeonDave/mp-quic-go/internal/wire"
)

// A pathUnpacker unpacks the 1-RTT packets received on the paths of IETF Multipath QUIC.
// The methods of quic-go's unpacker interface unpack the packets of path 0.
type pathUnpacker interface {
	// AllowGreasedQUICBit accepts short header packets with the QUIC Bit set to 0 (RFC 9287).
	AllowGreasedQUICBit()
	// UnpackShortHeaderForPath is UnpackShortHeader for a packet received on a path.
	UnpackShortHeaderForPath(_ protocol.PathID, rcvTime monotime.Time, data []byte) (protocol.PacketNumber, protocol.PacketNumberLen, protocol.KeyPhaseBit, []byte, error)
}

// unpackerExtension is the state that this module adds to the packetUnpacker.
type unpackerExtension struct {
	// set if the grease_quic_bit transport parameter is sent (RFC 9287):
	// short header packets with the QUIC Bit set to 0 are accepted
	allowGreasedQUICBit bool
}

// AllowGreasedQUICBit accepts short header packets with the QUIC Bit set to 0 (RFC 9287).
func (u *packetUnpacker) AllowGreasedQUICBit() {
	u.allowGreasedQUICBit = true
}

func (e *unpackerExtension) parseShortHeader(data []byte, connIDLen int) (int, protocol.PacketNumber, protocol.PacketNumberLen, protocol.KeyPhaseBit, error) {
	if e.allowGreasedQUICBit {
		return wire.ParseShortHeaderWithGreasedQUICBit(data, connIDLen)
	}
	return wire.ParseShortHeader(data, connIDLen)
}

// UnpackShortHeaderForPath unpacks a 1-RTT packet received on a path of IETF Multipath QUIC.
// Packet numbers are decoded in the packet number space of the path, and the nonce contains the path ID
// (section 2.4 of draft-ietf-quic-multipath-21). The largest packet numbers of the paths other than path 0 are tracked
// by the ShortHeaderOpener.
func (u *packetUnpacker) UnpackShortHeaderForPath(pathID protocol.PathID, rcvTime monotime.Time, data []byte) (protocol.PacketNumber, protocol.PacketNumberLen, protocol.KeyPhaseBit, []byte, error) {
	if pathID == 0 {
		return u.UnpackShortHeader(rcvTime, data)
	}
	opener, err := u.cs.Get1RTTOpener()
	if err != nil {
		return 0, 0, 0, nil, err
	}
	l, pn, pnLen, kp, parseErr := u.unpackShortHeader(opener, data)
	// If the reserved bits are set incorrectly, the packet is still decrypted, as in unpackShortHeaderPacket.
	if parseErr != nil && parseErr != wire.ErrInvalidReservedBits {
		return 0, 0, 0, nil, &headerParseError{parseErr}
	}
	pn = opener.DecodePacketNumberForPath(pathID, pn, pnLen)
	decrypted, err := opener.OpenForPath(data[l:l], data[l:], rcvTime, pathID, pn, kp, data[:l])
	if err != nil {
		return 0, 0, 0, nil, err
	}
	if parseErr != nil {
		return 0, 0, 0, nil, parseErr
	}
	if len(decrypted) == 0 {
		return 0, 0, 0, nil, &qerr.TransportError{
			ErrorCode:    qerr.ProtocolViolation,
			ErrorMessage: "empty packet",
		}
	}
	return pn, pnLen, kp, decrypted, nil
}

// unpackShortHeader unpacks a 1-RTT packet received on a path. Without IETF Multipath QUIC, the path ID is 0.
func (c *Conn) unpackShortHeader(pathID protocol.PathID, p receivedPacket) (protocol.PacketNumber, protocol.PacketNumberLen, protocol.KeyPhaseBit, []byte, error) {
	if pathID == 0 {
		return c.unpacker.UnpackShortHeader(p.rcvTime, p.data)
	}
	return c.unpacker.UnpackShortHeaderForPath(pathID, p.rcvTime, p.data)
}
