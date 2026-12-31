package quic

import (
	"github.com/AeonDave/mp-quic-go/internal/ackhandler"
	"github.com/AeonDave/mp-quic-go/internal/protocol"
	"github.com/AeonDave/mp-quic-go/internal/wire"
)

// retireConnIDFrameGetter is implemented by the connIDManager,
// and by the pathConnIDManagers, which also retire the connection IDs of the other paths of the multipath extension.
type retireConnIDFrameGetter interface {
	HasRetireConnectionIDFrame() bool
	GetRetireConnectionIDFrame(protocol.ByteCount, protocol.Version) (ackhandler.Frame, bool)
	HasRetransmission() bool
}

// hasQueuedFrames says if any control frame other than PATH_RESPONSE frames and the frames of streams is queued.
// It must be called with the controlFrameMutex held.
func (f *framer) hasQueuedFrames() bool {
	return len(f.controlFrames) > 0 ||
		f.maxStreamsUniQueued || f.maxStreamsBidiQueued || f.maxDataQueued || f.dataBlockedQueued ||
		f.streamsBlockedUniQueued || f.streamsBlockedBidiQueued || f.newTokenQueued ||
		f.handshakeDoneQueued || f.pingQueued
}

// HasRetransmission says if a lost control frame is queued again.
// This includes the STOP_SENDING, MAX_STREAM_DATA and STREAM_DATA_BLOCKED frames queued by their streams.
// It doesn't include lost STREAM and RESET_STREAM frames,
// nor the frames queued using QueueControlFrameWithHandler.
func (f *framer) HasRetransmission() bool {
	if f.connIDManager.HasRetransmission() || f.connIDGenerator.HasRetransmission() {
		return true
	}

	f.controlFrameMutex.Lock()
	defer f.controlFrameMutex.Unlock()

	if f.retransmissionQueued && f.hasQueuedFrames() {
		return true
	}
	for _, str := range f.streamsWithControlFrames {
		if str.hasLostControlFrame() {
			return true
		}
	}
	return false
}

// QueueControlFrame queues a control frame. If the frame is lost, it is queued again.
func (f *framer) QueueControlFrame(frame wire.Frame) {
	f.QueueControlFrameWithHandler(frame, (*framerControlFrameHandler)(f))
}

// QueueControlFrameWithHandler queues a control frame.
// The handler is responsible for queueing the frame again if it is lost.
func (f *framer) QueueControlFrameWithHandler(frame wire.Frame, handler ackhandler.FrameHandler) {
	f.controlFrameMutex.Lock()
	defer f.controlFrameMutex.Unlock()

	f.queueControlFrame(ackhandler.Frame{Frame: frame, Handler: handler})
}

// queueControlFrame must be called with the controlFrameMutex held.
func (f *framer) queueControlFrame(frame ackhandler.Frame) {
	// This is a hack.
	if len(f.controlFrames) >= maxControlFrames {
		f.queuedTooManyControlFrames = true
		return
	}
	f.controlFrames = append(f.controlFrames, frame)
}

// QueuedTooManyControlFrames says if the control frame queue exceeded its maximum queue length.
// This is a hack.
// It is easier to implement than propagating an error return value in QueueControlFrame.
func (f *framer) QueuedTooManyControlFrames() bool {
	f.controlFrameMutex.Lock()
	defer f.controlFrameMutex.Unlock()

	return f.queuedTooManyControlFrames
}

// framerControlFrameHandler queues lost frames again.
type framerControlFrameHandler framer

var _ ackhandler.FrameHandler = &framerControlFrameHandler{}

func (f *framerControlFrameHandler) OnAcked(wire.Frame) {}

func (f *framerControlFrameHandler) OnLost(frame wire.Frame) {
	f.controlFrameMutex.Lock()
	defer f.controlFrameMutex.Unlock()

	(*framer)(f).queueControlFrame(ackhandler.Frame{Frame: frame, Handler: f})
	f.retransmissionQueued = true
}
