package quic

import (
	"sync"

	"github.com/AeonDave/mp-quic-go/internal/ackhandler"
	"github.com/AeonDave/mp-quic-go/internal/monotime"
	"github.com/AeonDave/mp-quic-go/internal/protocol"
	"github.com/AeonDave/mp-quic-go/internal/utils/minheap"
	"github.com/AeonDave/mp-quic-go/internal/utils/ringbuffer"
	"github.com/AeonDave/mp-quic-go/internal/wire"
	"github.com/AeonDave/mp-quic-go/quicvarint"
)

const (
	maxPathResponses = 256
	// The maximum number of PATH_RESPONSE frames sent in response to a single packet.
	// They fit into a datagram of 1200 bytes, even if the packet contains other frames.
	// The peer has no reason to send more PATH_CHALLENGE frames in a packet, so the excess ones are ignored.
	maxPathResponsesPerPacket = 100
	maxControlFrames          = 16 << 10
)

// sendState says what a stream can send after popping a STREAM frame.
type sendState uint8

const (
	// The stream has nothing to send, or is blocked on stream flow control.
	// It is queued again when it has data to send, or receives a MAX_STREAM_DATA frame.
	sendStateIdle sendState = iota
	// The stream has more data to send.
	sendStateReady
	// The stream has more data to send, but is blocked on connection flow control.
	sendStateConnBlocked
)

type streamFrameGetter interface {
	priority() (urgency int8, incremental bool, generation uint32)
	popStreamFrame(protocol.ByteCount, protocol.Version) (ackhandler.StreamFrame, ackhandler.Frame, sendState)
	popRetransmissionFrame(protocol.ByteCount, protocol.Version) (ackhandler.StreamFrame, bool)
}

type streamControlFrameGetter interface {
	getControlFrame(maxLen protocol.ByteCount, now monotime.Time, v protocol.Version) (_ ackhandler.Frame, ok, hasMore bool)
	// hasLostControlFrame says if a lost control frame is queued again, other than a RESET_STREAM frame.
	hasLostControlFrame() bool
}

// retireConnIDFrameGetter is implemented by the connIDManager,
// and by the pathConnIDManagers, which also retire the connection IDs of the other paths of the multipath extension.
type retireConnIDFrameGetter interface {
	HasRetireConnectionIDFrame() bool
	GetRetireConnectionIDFrame(protocol.ByteCount, protocol.Version) (ackhandler.Frame, bool)
	HasRetransmission() bool
}

// streamQueueEntry captures the stream's generation when it is queued.
// A mismatch with the current generation identifies an entry left behind by a priority change.
type streamQueueEntry struct {
	id         protocol.StreamID
	generation uint32
}

// queuedStream tracks the latest generation added to a scheduling queue,
// preventing duplicate and out-of-order notifications from queueing it again.
type queuedStream struct {
	streamFrameGetter
	generation uint32
}

type framer struct {
	mutex sync.Mutex

	activeStreams         map[protocol.StreamID]queuedStream
	retransmissionStreams map[protocol.StreamID]streamFrameGetter
	// Streams blocked on connection flow control aren't in any queue.
	// They are queued again when the connection's send window increases.
	connBlockedStreams map[protocol.StreamID]streamFrameGetter

	incrementalStreams    [8]ringbuffer.RingBuffer[streamQueueEntry]
	nonIncrementalStreams [8]minheap.Heap[protocol.StreamID, uint32 /* generation */]
	// If an urgency level contains both incremental and non-incremental streams,
	// we round-robin between incremental and non-incremental streams.
	lastSendWasIncremental [8]bool

	streamsWithControlFrames map[protocol.StreamID]streamControlFrameGetter
	// Retransmissions are not incremental: repair all lost data for the first queued stream.
	// New losses extend its batch, so A, B, A is repaired as A, A, B, delaying B.
	// The ring buffer provides FIFO scheduling while reusing its storage.
	retransmissionQueue [8]ringbuffer.RingBuffer[protocol.StreamID]

	controlFrameMutex sync.Mutex
	// The PATH_RESPONSE frames sent in response to the same packet are packed into the same packet.
	pathResponses    [][]*wire.PathResponseFrame
	numPathResponses int
	// Frames that aren't queued by any of the types below, e.g. frames of the multipath extension and custom frames.
	controlFrames              []ackhandler.Frame
	queuedTooManyControlFrames bool
	connFlowController         *connectionFlowController
	connIDManager              retireConnIDFrameGetter
	connIDGenerator            *connIDGenerator

	maxStreamsUni      protocol.StreamNum  // the latest MAX_STREAMS limit
	maxStreamsBidi     protocol.StreamNum  // the latest MAX_STREAMS limit
	streamsBlockedUni  protocol.StreamNum  // the stream limit of the latest STREAMS_BLOCKED update
	streamsBlockedBidi protocol.StreamNum  // the stream limit of the latest STREAMS_BLOCKED update
	newToken           *wire.NewTokenFrame // the latest NEW_TOKEN frame

	// The flags are grouped at the end, so they don't add padding.
	maxStreamsUniQueued      bool // a MAX_STREAMS frame needs to be sent
	maxStreamsBidiQueued     bool // a MAX_STREAMS frame needs to be sent
	maxDataQueued            bool // a MAX_DATA frame needs to be sent
	dataBlockedQueued        bool // a DATA_BLOCKED frame needs to be sent
	streamsBlockedUniQueued  bool // a STREAMS_BLOCKED frame needs to be sent
	streamsBlockedBidiQueued bool // a STREAMS_BLOCKED frame needs to be sent
	newTokenQueued           bool // a NEW_TOKEN frame needs to be sent
	handshakeDoneQueued      bool // a HANDSHAKE_DONE frame needs to be sent
	pingQueued               bool // a PING frame needs to be sent
	retransmissionQueued     bool // at least one of the queued control frames was lost, see HasRetransmission
}

func newFramer(
	connFlowController *connectionFlowController,
	connIDManager retireConnIDFrameGetter,
	connIDGenerator *connIDGenerator,
) *framer {
	return &framer{
		activeStreams:            make(map[protocol.StreamID]queuedStream),
		retransmissionStreams:    make(map[protocol.StreamID]streamFrameGetter),
		connBlockedStreams:       make(map[protocol.StreamID]streamFrameGetter),
		streamsWithControlFrames: make(map[protocol.StreamID]streamControlFrameGetter),
		connFlowController:       connFlowController,
		connIDManager:            connIDManager,
		connIDGenerator:          connIDGenerator,
	}
}

func (f *framer) HasData() bool {
	f.controlFrameMutex.Lock()
	hasControlFrames := len(f.streamsWithControlFrames) > 0 || len(f.pathResponses) > 0 || f.hasQueuedFrames()
	f.controlFrameMutex.Unlock()

	if hasControlFrames || f.connIDManager.HasRetireConnectionIDFrame() || f.connIDGenerator.HasNewConnectionIDFrame() {
		return true
	}

	f.mutex.Lock()
	defer f.mutex.Unlock()

	for urgency := range f.incrementalStreams {
		if !f.incrementalStreams[urgency].Empty() || !f.nonIncrementalStreams[urgency].Empty() ||
			!f.retransmissionQueue[urgency].Empty() {
			return true
		}
	}
	return false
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

// QueuePathResponse queues the PATH_RESPONSE frames sent in response to a packet.
func (f *framer) QueuePathResponse(frames ...*wire.PathResponseFrame) {
	f.controlFrameMutex.Lock()
	defer f.controlFrameMutex.Unlock()

	// Only queue up to maxPathResponses PATH_RESPONSE frames.
	// This limit should be high enough to never be hit in practice,
	// unless the peer is doing something malicious.
	frames = frames[:min(len(frames), maxPathResponses-f.numPathResponses)]
	if len(frames) == 0 {
		return
	}
	f.pathResponses = append(f.pathResponses, frames)
	f.numPathResponses += len(frames)
}

// UpdateStreamsBlocked sets the stream limit for a stream type.
// If blocked, it queues a STREAMS_BLOCKED frame, otherwise it drops a queued one.
func (f *framer) UpdateStreamsBlocked(t protocol.StreamType, limit protocol.StreamNum, blocked bool) {
	f.controlFrameMutex.Lock()
	defer f.controlFrameMutex.Unlock()

	switch t {
	case protocol.StreamTypeUni:
		f.streamsBlockedUni = limit
		f.streamsBlockedUniQueued = blocked
	case protocol.StreamTypeBidi:
		f.streamsBlockedBidi = limit
		f.streamsBlockedBidiQueued = blocked
	}
}

// QueueMaxStreams queues a MAX_STREAMS frame, replacing a queued limit for the same stream type.
func (f *framer) QueueMaxStreams(t protocol.StreamType, num protocol.StreamNum) {
	f.controlFrameMutex.Lock()
	defer f.controlFrameMutex.Unlock()

	switch t {
	case protocol.StreamTypeUni:
		f.maxStreamsUni = num
		f.maxStreamsUniQueued = true
	case protocol.StreamTypeBidi:
		f.maxStreamsBidi = num
		f.maxStreamsBidiQueued = true
	}
}

// QueueMaxData queues a MAX_DATA frame with the current connection-level limit.
func (f *framer) QueueMaxData() {
	f.controlFrameMutex.Lock()
	defer f.controlFrameMutex.Unlock()

	f.maxDataQueued = true
}

// QueueNewToken queues a NEW_TOKEN frame, replacing a queued token.
func (f *framer) QueueNewToken(token []byte) {
	f.controlFrameMutex.Lock()
	defer f.controlFrameMutex.Unlock()

	f.newToken = &wire.NewTokenFrame{Token: token}
	f.newTokenQueued = true
}

// QueueHandshakeDone queues a HANDSHAKE_DONE frame.
func (f *framer) QueueHandshakeDone() {
	f.controlFrameMutex.Lock()
	defer f.controlFrameMutex.Unlock()

	f.handshakeDoneQueued = true
}

// QueuePing queues a PING frame.
func (f *framer) QueuePing() {
	f.controlFrameMutex.Lock()
	defer f.controlFrameMutex.Unlock()

	f.pingQueued = true
}

// AppendStreamFrames appends STREAM frames, retransmitting lost STREAM data before sending new STREAM data.
// If a stream or the connection becomes blocked on flow control,
// the respective STREAM_DATA_BLOCKED or DATA_BLOCKED frame is appended to frames.
func (f *framer) AppendStreamFrames(
	frames []ackhandler.Frame,
	streamFrames []ackhandler.StreamFrame,
	maxLen protocol.ByteCount,
	v protocol.Version,
) ([]ackhandler.Frame, []ackhandler.StreamFrame, protocol.ByteCount) {
	var lastFrame ackhandler.StreamFrame
	var controlFrameLen, streamFrameLen protocol.ByteCount
	// set if a stream sent new data, or has data but is blocked on stream flow control
	var hasData bool
	f.mutex.Lock()
	// retransmit all lost STREAM data before sending new STREAM data
retransmissions:
	for urgency := range f.retransmissionQueue {
		bucket := &f.retransmissionQueue[urgency]
		for !bucket.Empty() && protocol.MinStreamFrameSize <= maxLen {
			id := bucket.PeekFront()
			str, ok := f.retransmissionStreams[id]
			if !ok {
				bucket.PopFront()
				continue
			}
			currentUrgency, _, _ := str.priority()
			if currentUrgency != int8(urgency) {
				bucket.PopFront()
				f.retransmissionQueue[currentUrgency].PushBack(id)
				continue
			}
			// For the last STREAM frame, we'll remove the DataLen field later.
			frameMaxLen := maxLen + protocol.ByteCount(quicvarint.Len(uint64(maxLen)))
			sf, hasMoreRetransmissions := str.popRetransmissionFrame(frameMaxLen, v)
			if !hasMoreRetransmissions {
				bucket.PopFront()
				delete(f.retransmissionStreams, id)
			}
			if sf.Frame == nil {
				// If the retransmission didn't fit, retry it in the next packet.
				if hasMoreRetransmissions {
					break retransmissions
				}
				continue
			}
			streamFrames = append(streamFrames, sf)
			maxLen -= sf.Frame.Length(v)
			lastFrame = sf
			streamFrameLen += sf.Frame.Length(v)
		}
	}
	// pop STREAM frames, until less than 128 bytes are left in the packet
	for urgency := range f.incrementalStreams {
		numActiveStreams := f.incrementalStreams[urgency].Len() + f.nonIncrementalStreams[urgency].Len()

		for range numActiveStreams {
			if protocol.MinStreamFrameSize > maxLen {
				break
			}
			sf, blocked := f.getNextStreamFrame(maxLen, int8(urgency), v)
			if sf.Frame != nil {
				streamFrames = append(streamFrames, sf)
				maxLen -= sf.Frame.Length(v)
				lastFrame = sf
				streamFrameLen += sf.Frame.Length(v)
				if sf.Frame.DataLen() > 0 {
					hasData = true
				}
			}
			// If the stream just became blocked on stream flow control,
			// it returns a STREAM_DATA_BLOCKED frame if that fits into the packet.
			if blocked.Frame != nil {
				hasData = true
				l := blocked.Frame.Length(v)
				frames = append(frames, blocked)
				maxLen -= l
				controlFrameLen += l
			}
		}
	}

	if blocked := f.maybeGetDataBlockedFrame(hasData); blocked != nil {
		l := blocked.Length(v)
		// In case it doesn't fit, queue it for the next packet.
		if maxLen >= l {
			frames = append(frames, ackhandler.Frame{Frame: blocked, Handler: (*framerDataBlockedHandler)(f)})
			controlFrameLen += l
		} else {
			f.controlFrameMutex.Lock()
			f.dataBlockedQueued = true
			f.controlFrameMutex.Unlock()
		}
	}

	f.mutex.Unlock()

	if lastFrame.Frame != nil {
		// account for the smaller size of the last STREAM frame
		streamFrameLen -= lastFrame.Frame.Length(v)
		lastFrame.Frame.DataLenPresent = false
		streamFrameLen += lastFrame.Frame.Length(v)
	}

	return frames, streamFrames, controlFrameLen + streamFrameLen
}

// maybeGetDataBlockedFrame must be called with the mutex held.
func (f *framer) maybeGetDataBlockedFrame(hasData bool) *wire.DataBlockedFrame {
	// Only report the connection as blocked if a stream has data to send.
	if !hasData && len(f.connBlockedStreams) == 0 {
		return nil
	}
	isBlocked, offset := f.connFlowController.IsNewlyBlocked()
	if !isBlocked {
		return nil
	}
	return &wire.DataBlockedFrame{MaximumData: offset}
}

func (f *framer) AppendControlFrames(
	frames []ackhandler.Frame,
	maxLen protocol.ByteCount,
	now monotime.Time,
	v protocol.Version,
) ([]ackhandler.Frame, protocol.ByteCount) {
	f.controlFrameMutex.Lock()
	defer f.controlFrameMutex.Unlock()

	var length protocol.ByteCount
	// add PATH_RESPONSEs first, but only pack the PATH_RESPONSEs sent in response to a single packet
	if len(f.pathResponses) > 0 {
		responses := f.pathResponses[0]
		for len(responses) > 0 {
			frameLen := responses[0].Length(v)
			if length+frameLen > maxLen {
				break
			}
			// Lost PATH_RESPONSE frames aren't retransmitted (RFC 9000, Section 13.3).
			frames = append(frames, ackhandler.Frame{Frame: responses[0]})
			length += frameLen
			responses = responses[1:]
			f.numPathResponses--
		}
		f.pathResponses[0] = responses
		if len(responses) == 0 {
			f.pathResponses = f.pathResponses[1:]
		}
	}

	if f.maxStreamsUniQueued {
		frame := &wire.MaxStreamsFrame{Type: protocol.StreamTypeUni, MaxStreamNum: f.maxStreamsUni}
		if frameLen := frame.Length(v); length+frameLen <= maxLen {
			frames = append(frames, ackhandler.Frame{Frame: frame, Handler: (*framerMaxStreamsHandler)(f)})
			length += frameLen
			f.maxStreamsUniQueued = false
		}
	}
	if f.maxStreamsBidiQueued {
		frame := &wire.MaxStreamsFrame{Type: protocol.StreamTypeBidi, MaxStreamNum: f.maxStreamsBidi}
		if frameLen := frame.Length(v); length+frameLen <= maxLen {
			frames = append(frames, ackhandler.Frame{Frame: frame, Handler: (*framerMaxStreamsHandler)(f)})
			length += frameLen
			f.maxStreamsBidiQueued = false
		}
	}
	if f.maxDataQueued {
		frame := &wire.MaxDataFrame{MaximumData: f.connFlowController.ReceiveWindow()}
		if frameLen := frame.Length(v); length+frameLen <= maxLen {
			frames = append(frames, ackhandler.Frame{Frame: frame, Handler: (*framerMaxDataHandler)(f)})
			length += frameLen
			f.maxDataQueued = false
		}
	}
	if f.dataBlockedQueued {
		frame := &wire.DataBlockedFrame{MaximumData: f.connFlowController.SendWindow()}
		if frameLen := frame.Length(v); length+frameLen <= maxLen {
			frames = append(frames, ackhandler.Frame{Frame: frame, Handler: (*framerDataBlockedHandler)(f)})
			length += frameLen
			f.dataBlockedQueued = false
		}
	}
	if f.streamsBlockedUniQueued {
		frame := &wire.StreamsBlockedFrame{Type: protocol.StreamTypeUni, StreamLimit: f.streamsBlockedUni}
		if frameLen := frame.Length(v); length+frameLen <= maxLen {
			frames = append(frames, ackhandler.Frame{Frame: frame, Handler: (*framerStreamsBlockedHandler)(f)})
			length += frameLen
			f.streamsBlockedUniQueued = false
		}
	}
	if f.streamsBlockedBidiQueued {
		frame := &wire.StreamsBlockedFrame{Type: protocol.StreamTypeBidi, StreamLimit: f.streamsBlockedBidi}
		if frameLen := frame.Length(v); length+frameLen <= maxLen {
			frames = append(frames, ackhandler.Frame{Frame: frame, Handler: (*framerStreamsBlockedHandler)(f)})
			length += frameLen
			f.streamsBlockedBidiQueued = false
		}
	}
	if f.newTokenQueued {
		if frameLen := f.newToken.Length(v); length+frameLen <= maxLen {
			frames = append(frames, ackhandler.Frame{Frame: f.newToken, Handler: (*framerNewTokenHandler)(f)})
			length += frameLen
			f.newTokenQueued = false
		}
	}
	if f.handshakeDoneQueued {
		frame := &wire.HandshakeDoneFrame{}
		if frameLen := frame.Length(v); length+frameLen <= maxLen {
			frames = append(frames, ackhandler.Frame{Frame: frame, Handler: (*framerHandshakeDoneHandler)(f)})
			length += frameLen
			f.handshakeDoneQueued = false
		}
	}
	for {
		frame, ok := f.connIDManager.GetRetireConnectionIDFrame(maxLen-length, v)
		if !ok {
			break
		}
		frames = append(frames, frame)
		length += frame.Frame.Length(v)
	}
	for {
		frame, ok := f.connIDGenerator.GetNewConnectionIDFrame(maxLen-length, v)
		if !ok {
			break
		}
		frames = append(frames, frame)
		length += frame.Frame.Length(v)
	}

	// add stream-related control frames
	for id, str := range f.streamsWithControlFrames {
	start:
		fr, ok, hasMore := str.getControlFrame(maxLen-length, now, v)
		if !hasMore {
			delete(f.streamsWithControlFrames, id)
		}
		if !ok {
			continue
		}
		frames = append(frames, fr)
		length += fr.Frame.Length(v)
		if hasMore {
			// It is rare that a stream has more than one control frame to queue.
			// We don't want to spawn another loop for just to cover that case.
			goto start
		}
	}

	for len(f.controlFrames) > 0 {
		frame := f.controlFrames[len(f.controlFrames)-1]
		frameLen := frame.Frame.Length(v)
		if length+frameLen > maxLen {
			break
		}
		frames = append(frames, frame)
		length += frameLen
		f.controlFrames = f.controlFrames[:len(f.controlFrames)-1]
	}
	if f.pingQueued {
		frame := &wire.PingFrame{}
		if frameLen := frame.Length(v); length+frameLen <= maxLen {
			// Lost PING frames don't need to be repaired (RFC 9000, Section 13.3).
			frames = append(frames, ackhandler.Frame{Frame: frame})
			length += frameLen
			f.pingQueued = false
		}
	}
	if !f.hasQueuedFrames() {
		f.retransmissionQueued = false
	}

	return frames, length
}

// QueuedTooManyControlFrames says if the control frame queue exceeded its maximum queue length.
// This is a hack.
// It is easier to implement than propagating an error return value in QueueControlFrame.
func (f *framer) QueuedTooManyControlFrames() bool {
	f.controlFrameMutex.Lock()
	defer f.controlFrameMutex.Unlock()

	return f.queuedTooManyControlFrames
}

func (f *framer) AddActiveStream(id protocol.StreamID, str streamFrameGetter) {
	f.mutex.Lock()
	defer f.mutex.Unlock()

	urgency, incremental, generation := str.priority()
	if activeStr, ok := f.activeStreams[id]; ok && activeStr.generation == generation {
		return
	}
	// A stream blocked on connection flow control is queued again,
	// since it might now have data that doesn't need flow control credit (e.g. a FIN).
	delete(f.connBlockedStreams, id)
	f.queueStream(id, str, urgency, incremental, generation)
}

// queueStream queues the stream.
// If the queue holds more than twice as many entries as there are active streams,
// it first removes the entries left behind by priority changes and removed streams.
// Otherwise, they'd only be discarded when popped, which doesn't happen while higher-urgency streams fill every packet.
func (f *framer) queueStream(id protocol.StreamID, str streamFrameGetter, urgency int8, incremental bool, generation uint32) {
	// at most one entry per active stream has its current generation
	maxLen := 2 * len(f.activeStreams)
	if incremental {
		queue := &f.incrementalStreams[urgency]
		if queue.Len() > maxLen {
			queue.DeleteFunc(func(e streamQueueEntry) bool { return f.isStale(e.id, e.generation) })
		}
		queue.PushBack(streamQueueEntry{id: id, generation: generation})
	} else {
		queue := &f.nonIncrementalStreams[urgency]
		if queue.Len() > maxLen {
			queue.DeleteFunc(f.isStale)
		}
		queue.Push(id, generation)
	}
	f.activeStreams[id] = queuedStream{streamFrameGetter: str, generation: generation}
}

func (f *framer) isStale(id protocol.StreamID, generation uint32) bool {
	str, ok := f.activeStreams[id]
	return !ok || str.generation != generation
}

func (f *framer) AddStreamWithRetransmission(id protocol.StreamID, str streamFrameGetter) {
	f.mutex.Lock()
	defer f.mutex.Unlock()

	urgency, _, _ := str.priority()
	if _, ok := f.retransmissionStreams[id]; ok {
		return
	}
	f.retransmissionQueue[urgency].PushBack(id)
	f.retransmissionStreams[id] = str
}

func (f *framer) AddStreamWithControlFrames(id protocol.StreamID, str streamControlFrameGetter) {
	f.controlFrameMutex.Lock()
	defer f.controlFrameMutex.Unlock()

	if _, ok := f.streamsWithControlFrames[id]; !ok {
		f.streamsWithControlFrames[id] = str
	}
}

// RemoveActiveStream is called when a stream completes.
func (f *framer) RemoveActiveStream(id protocol.StreamID) {
	f.mutex.Lock()
	defer f.mutex.Unlock()

	// We don't delete the stream from the ring buffers and heaps,
	// since we'd have to find it there first.
	// Instead, we check if the stream is still active when appending STREAM frames,
	// or when its queue is compacted.
	delete(f.activeStreams, id)
	delete(f.retransmissionStreams, id)
	delete(f.connBlockedStreams, id)
}

// UpdateSendWindow is called when the peer increases the connection-level flow control limit.
func (f *framer) UpdateSendWindow(offset protocol.ByteCount) {
	if !f.connFlowController.UpdateSendWindow(offset) {
		return
	}

	// The connection is no longer blocked on the limit of a queued DATA_BLOCKED frame.
	f.controlFrameMutex.Lock()
	f.dataBlockedQueued = false
	f.controlFrameMutex.Unlock()

	f.mutex.Lock()
	defer f.mutex.Unlock()

	for id, str := range f.connBlockedStreams {
		urgency, incremental, generation := str.priority()
		f.queueStream(id, str, urgency, incremental, generation)
	}
	clear(f.connBlockedStreams)
}

func (f *framer) UpdateStreamPriority(id protocol.StreamID) {
	f.mutex.Lock()
	defer f.mutex.Unlock()

	str, ok := f.activeStreams[id]
	if !ok {
		return
	}
	urgency, incremental, generation := str.priority()
	if str.generation != generation {
		// Leave the old queue entry in place. It will be discarded when it reaches
		// the front of that queue and no longer matches the stream's generation,
		// or when that queue is compacted.
		f.queueStream(id, str.streamFrameGetter, urgency, incremental, generation)
	}
}

func (f *framer) getNextStreamFrame(
	maxLen protocol.ByteCount,
	urgency int8,
	v protocol.Version,
) (ackhandler.StreamFrame, ackhandler.Frame) {
	if f.nonIncrementalStreams[urgency].Empty() || (!f.lastSendWasIncremental[urgency] && !f.incrementalStreams[urgency].Empty()) {
		return f.getNextIncrementalStreamFrame(maxLen, urgency, v)
	}
	return f.getNextNonIncrementalStreamFrame(maxLen, urgency, v)
}

func (f *framer) getNextIncrementalStreamFrame(
	maxLen protocol.ByteCount,
	urgency int8,
	v protocol.Version,
) (ackhandler.StreamFrame, ackhandler.Frame) {
	queue := &f.incrementalStreams[urgency]
	if queue.Empty() {
		return ackhandler.StreamFrame{}, ackhandler.Frame{}
	}
	entry := queue.PopFront()
	str, ok := f.activeStreams[entry.id]
	if !ok {
		return ackhandler.StreamFrame{}, ackhandler.Frame{}
	}
	_, _, generation := str.priority()
	if generation != entry.generation {
		return ackhandler.StreamFrame{}, ackhandler.Frame{}
	}

	frame, blocked, hasMoreData := f.popStreamFrame(entry.id, str, maxLen, v)
	if hasMoreData {
		queue.PushBack(entry)
	}
	f.lastSendWasIncremental[urgency] = true
	return frame, blocked
}

func (f *framer) getNextNonIncrementalStreamFrame(
	maxLen protocol.ByteCount,
	urgency int8,
	v protocol.Version,
) (ackhandler.StreamFrame, ackhandler.Frame) {
	queue := &f.nonIncrementalStreams[urgency]
	if queue.Empty() {
		return ackhandler.StreamFrame{}, ackhandler.Frame{}
	}
	id, queuedGeneration := queue.Peek()
	str, ok := f.activeStreams[id]
	if !ok {
		queue.Pop()
		return ackhandler.StreamFrame{}, ackhandler.Frame{}
	}
	_, _, generation := str.priority()
	if generation != queuedGeneration {
		queue.Pop()
		return ackhandler.StreamFrame{}, ackhandler.Frame{}
	}

	frame, blocked, hasMoreData := f.popStreamFrame(id, str, maxLen, v)
	if !hasMoreData {
		queue.Pop()
	}
	f.lastSendWasIncremental[urgency] = false
	return frame, blocked
}

func (f *framer) popStreamFrame(
	id protocol.StreamID,
	str queuedStream,
	maxLen protocol.ByteCount,
	v protocol.Version,
) (ackhandler.StreamFrame, ackhandler.Frame, bool) {
	// For the last STREAM frame, we'll remove the DataLen field later.
	// Therefore, we can pretend to have more bytes available when popping
	// the STREAM frame (which will always have the DataLen set).
	maxLen += protocol.ByteCount(quicvarint.Len(uint64(maxLen)))
	frame, blocked, state := str.popStreamFrame(maxLen, v)
	switch state {
	case sendStateIdle:
		delete(f.activeStreams, id)
	case sendStateReady:
		// the stream stays queued
	case sendStateConnBlocked:
		delete(f.activeStreams, id)
		f.connBlockedStreams[id] = str.streamFrameGetter
	}
	// Note that the frame.Frame can be nil:
	// * if the stream was canceled after it said it had data
	// * the remaining size doesn't allow us to add another STREAM frame
	// * if the stream is blocked on flow control
	return frame, blocked, state == sendStateReady
}

func (f *framer) Handle0RTTRejection() {
	f.mutex.Lock()
	defer f.mutex.Unlock()
	f.controlFrameMutex.Lock()
	defer f.controlFrameMutex.Unlock()

	for urgency := range f.incrementalStreams {
		f.incrementalStreams[urgency].Clear()
		f.nonIncrementalStreams[urgency].Clear()
		f.lastSendWasIncremental[urgency] = false
		f.retransmissionQueue[urgency].Clear()
	}
	clear(f.activeStreams)
	clear(f.retransmissionStreams)
	clear(f.connBlockedStreams)
	clear(f.streamsWithControlFrames)
	f.maxStreamsUni = 0
	f.maxStreamsBidi = 0
	f.maxStreamsUniQueued = false
	f.maxStreamsBidiQueued = false
	f.maxDataQueued = false
	f.dataBlockedQueued = false
	f.streamsBlockedUni = 0
	f.streamsBlockedBidi = 0
	f.streamsBlockedUniQueued = false
	f.streamsBlockedBidiQueued = false
}

type framerMaxStreamsHandler framer

var _ ackhandler.FrameHandler = &framerMaxStreamsHandler{}

func (f *framerMaxStreamsHandler) OnAcked(wire.Frame) {}

// OnLost queues the frame again, unless it was superseded by a newer limit.
func (f *framerMaxStreamsHandler) OnLost(frame wire.Frame) {
	msf := frame.(*wire.MaxStreamsFrame)
	f.controlFrameMutex.Lock()
	defer f.controlFrameMutex.Unlock()

	switch msf.Type {
	case protocol.StreamTypeUni:
		if msf.MaxStreamNum == f.maxStreamsUni {
			f.maxStreamsUniQueued = true
			f.retransmissionQueued = true
		}
	case protocol.StreamTypeBidi:
		if msf.MaxStreamNum == f.maxStreamsBidi {
			f.maxStreamsBidiQueued = true
			f.retransmissionQueued = true
		}
	}
}

type framerMaxDataHandler framer

var _ ackhandler.FrameHandler = &framerMaxDataHandler{}

func (f *framerMaxDataHandler) OnAcked(wire.Frame) {}

// OnLost queues the frame again, unless it was superseded by a newer limit.
func (f *framerMaxDataHandler) OnLost(frame wire.Frame) {
	f.controlFrameMutex.Lock()
	defer f.controlFrameMutex.Unlock()

	if frame.(*wire.MaxDataFrame).MaximumData == f.connFlowController.ReceiveWindow() {
		f.maxDataQueued = true
		f.retransmissionQueued = true
	}
}

type framerDataBlockedHandler framer

var _ ackhandler.FrameHandler = &framerDataBlockedHandler{}

func (f *framerDataBlockedHandler) OnAcked(wire.Frame) {}

// OnLost queues the frame again, unless the peer increased the limit since.
func (f *framerDataBlockedHandler) OnLost(frame wire.Frame) {
	f.controlFrameMutex.Lock()
	defer f.controlFrameMutex.Unlock()

	if frame.(*wire.DataBlockedFrame).MaximumData == f.connFlowController.SendWindow() {
		f.dataBlockedQueued = true
		f.retransmissionQueued = true
	}
}

type framerStreamsBlockedHandler framer

var _ ackhandler.FrameHandler = &framerStreamsBlockedHandler{}

func (f *framerStreamsBlockedHandler) OnAcked(wire.Frame) {}

// OnLost queues the frame again, unless the peer increased the limit since.
func (f *framerStreamsBlockedHandler) OnLost(frame wire.Frame) {
	sbf := frame.(*wire.StreamsBlockedFrame)
	f.controlFrameMutex.Lock()
	defer f.controlFrameMutex.Unlock()

	switch sbf.Type {
	case protocol.StreamTypeUni:
		if sbf.StreamLimit == f.streamsBlockedUni {
			f.streamsBlockedUniQueued = true
			f.retransmissionQueued = true
		}
	case protocol.StreamTypeBidi:
		if sbf.StreamLimit == f.streamsBlockedBidi {
			f.streamsBlockedBidiQueued = true
			f.retransmissionQueued = true
		}
	}
}

type framerNewTokenHandler framer

var _ ackhandler.FrameHandler = &framerNewTokenHandler{}

func (f *framerNewTokenHandler) OnAcked(wire.Frame) {}

// OnLost queues the frame again, unless it was superseded by a token for a new client address.
func (f *framerNewTokenHandler) OnLost(frame wire.Frame) {
	f.controlFrameMutex.Lock()
	defer f.controlFrameMutex.Unlock()

	if frame == f.newToken {
		f.newTokenQueued = true
		f.retransmissionQueued = true
	}
}

type framerHandshakeDoneHandler framer

var _ ackhandler.FrameHandler = &framerHandshakeDoneHandler{}

func (f *framerHandshakeDoneHandler) OnAcked(wire.Frame) {}

func (f *framerHandshakeDoneHandler) OnLost(wire.Frame) {
	f.controlFrameMutex.Lock()
	defer f.controlFrameMutex.Unlock()

	f.handshakeDoneQueued = true
	f.retransmissionQueued = true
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
