package wire

// ParsePacketWithGreasedQUICBit is like ParsePacket, but also accepts packets with the QUIC Bit set to 0.
// It is used by endpoints that sent the grease_quic_bit transport parameter (RFC 9287).
func ParsePacketWithGreasedQUICBit(data []byte) (*Header, []byte, []byte, error) {
	return parsePacket(data, true)
}
