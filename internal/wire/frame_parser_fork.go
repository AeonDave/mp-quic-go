package wire

// AllowUnknownFrameTypes enables parsing of frame types not known to quic-go.
func (p *FrameParser) AllowUnknownFrameTypes() {
	p.allowUnknownFrameTypes = true
}

// EnableMultipath enables parsing of the frames of the multipath extension (draft-ietf-quic-multipath).
// It needs to be called when advertising the initial_max_path_id transport parameter, before the peer's
// transport parameters are known, so that these frames are a PROTOCOL_VIOLATION in all packets other than
// 1-RTT packets (section 4 of the draft).
// In 1-RTT packets, they are accepted even if the peer didn't advertise the extension.
func (p *FrameParser) EnableMultipath() {
	p.supportsMultipath = true
}

// EnableAddAddress enables parsing of the ADD_ADDRESS frame.
// It is called once both endpoints advertised the address advertisement extension and IETF Multipath QUIC.
// The frame is only accepted in 1-RTT packets.
func (p *FrameParser) EnableAddAddress() {
	p.supportsAddAddress = true
}

// EnableObservedAddress enables parsing of the OBSERVED_ADDRESS frames of QUIC Address Discovery
// (draft-ietf-quic-address-discovery-01).
// It needs to be called when sending the address_discovery transport parameter, before the peer's transport
// parameters are known, so that these frames are a PROTOCOL_VIOLATION in Initial and Handshake packets.
// The frames are accepted in 0-RTT and 1-RTT packets.
func (p *FrameParser) EnableObservedAddress() {
	p.supportsObservedAddress = true
}

// IsKnownFrameType reports if the frame type is supported by the parser.
func (p *FrameParser) IsKnownFrameType(frameType FrameType) bool {
	return frameType.isValidRFC9000() ||
		(p.supportsDatagrams && frameType.IsDatagramFrameType()) ||
		(p.supportsResetStreamAt && frameType == FrameTypeResetStreamAt) ||
		(p.supportsAckFrequency && (frameType == FrameTypeAckFrequency || frameType == FrameTypeImmediateAck)) ||
		(p.supportsMultipath && frameType.IsMultipathFrameType()) ||
		(p.supportsAddAddress && frameType == FrameTypeAddAddress) ||
		(p.supportsObservedAddress && frameType.IsObservedAddressFrameType())
}
