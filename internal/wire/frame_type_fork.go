package wire

// IsReservedFrameType says if a frame type is used by this QUIC implementation,
// including the frames of extensions that might not be negotiated on a connection.
// Such frame types can't be used for custom frames.
func IsReservedFrameType(t uint64) bool {
	switch ft := FrameType(t); {
	case ft.isValidRFC9000(), ft.IsDatagramFrameType():
		return true
	case ft == FrameTypeResetStreamAt, ft == FrameTypeAckFrequency, ft == FrameTypeImmediateAck:
		return true
	case ft.IsMultipathFrameType(), ft == FrameTypeAddAddress, ft.IsObservedAddressFrameType():
		return true
	default:
		return false
	}
}

// IsPathAckFrameType says if the frame type is a PATH_ACK frame of the multipath extension.
// PATH_ACK frames are parsed into an AckFrame, like ACK frames.
func (t FrameType) IsPathAckFrameType() bool {
	return t == FrameTypePathAck || t == FrameTypePathAckECN
}

// IsMultipathFrameType says if the frame type is defined by the multipath extension (draft-ietf-quic-multipath).
func (t FrameType) IsMultipathFrameType() bool {
	return t.IsPathAckFrameType() || (t >= FrameTypePathAbandon && t <= FrameTypePathCIDsBlocked)
}

// IsObservedAddressFrameType says if the frame type is an OBSERVED_ADDRESS frame of QUIC Address Discovery
// (draft-ietf-quic-address-discovery).
func (t FrameType) IsObservedAddressFrameType() bool {
	return t == FrameTypeObservedAddressIPv4 || t == FrameTypeObservedAddressIPv6
}
