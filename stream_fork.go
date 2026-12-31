package quic

func (s *Stream) hasLostControlFrame() bool {
	return s.sendStr.hasLostControlFrame() || s.receiveStr.hasLostControlFrame()
}
