package quic

// hasLostControlFrame says if a lost STOP_SENDING or MAX_STREAM_DATA frame is queued again.
func (s *ReceiveStream) hasLostControlFrame() bool {
	s.mutex.Lock()
	defer s.mutex.Unlock()

	s.dropObsoleteControlFrames()
	return (s.queuedStopSending && s.stopSendingLost) || (s.queuedMaxStreamData && s.maxStreamDataLost)
}
