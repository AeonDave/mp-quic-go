package quic

import (
	"crypto/subtle"
	"fmt"
	"slices"

	"github.com/AeonDave/mp-quic-go/internal/ackhandler"
	"github.com/AeonDave/mp-quic-go/internal/protocol"
	"github.com/AeonDave/mp-quic-go/internal/qerr"
	"github.com/AeonDave/mp-quic-go/internal/utils"
	"github.com/AeonDave/mp-quic-go/internal/wire"
)

// maxRetiredConnIDs is the maximum number of retired connection IDs whose RETIRE_CONNECTION_ID frame wasn't acknowledged.
// With the multipath extension, the limit applies to every path.
const maxRetiredConnIDs = 32

type newConnID struct {
	SequenceNumber      uint64
	ConnectionID        protocol.ConnectionID
	StatelessResetToken protocol.StatelessResetToken
}

type connIDManager struct {
	// With the multipath extension, every path ID has its own connIDManager.
	pathID protocol.PathID
	// If set, connection IDs are retired using PATH_RETIRE_CONNECTION_ID frames.
	multipath bool
	// Always set for path 0. Other paths of the multipath extension don't have an
	// active connection ID until the first connection ID is used.
	hasActiveConnID bool

	queue []newConnID
	// the sequence number following the largest sequence number received from the peer
	nextSeq uint64

	highestUsedSequenceNumber uint64               // the highest sequence number taken from the queue
	pathProbing               map[pathID]newConnID // initialized lazily
	retireQueue               []uint64             // sequence numbers whose RETIRE_CONNECTION_ID frame needs to be sent
	retireInFlight            []uint64             // sequence numbers whose RETIRE_CONNECTION_ID frame wasn't acknowledged yet
	retransmissionQueued      bool                 // at least one of the frames in the retireQueue was lost

	handshakeComplete         bool
	activeSequenceNumber      uint64
	highestRetired            uint64 // the highest Retire Prior To value received
	activeConnectionID        protocol.ConnectionID
	activeStatelessResetToken *protocol.StatelessResetToken

	// We change the connection ID after sending on average
	// protocol.PacketsPerConnectionID packets. The actual value is randomized
	// hide the packet loss rate from on-path observers.
	rand                   utils.Rand
	packetsSinceLastChange uint32
	packetsPerConnectionID uint32

	addStatelessResetToken    func(protocol.StatelessResetToken)
	removeStatelessResetToken func(protocol.StatelessResetToken)

	closed bool
}

func newConnIDManager(
	initialDestConnID protocol.ConnectionID,
	addStatelessResetToken func(protocol.StatelessResetToken),
	removeStatelessResetToken func(protocol.StatelessResetToken),
) *connIDManager {
	return &connIDManager{
		hasActiveConnID:           true,
		nextSeq:                   1, // the initial connection ID has sequence number 0
		activeConnectionID:        initialDestConnID,
		addStatelessResetToken:    addStatelessResetToken,
		removeStatelessResetToken: removeStatelessResetToken,
		queue:                     make([]newConnID, 0, protocol.MaxActiveConnectionIDs),
	}
}

// AddFromPreferredAddress adds the connection ID from the preferred_address transport parameter,
// which has the sequence number 1 (section 18.2 of RFC 9000).
func (h *connIDManager) AddFromPreferredAddress(connID protocol.ConnectionID, resetToken protocol.StatelessResetToken) error {
	h.nextSeq = max(h.nextSeq, 2)
	return h.addConnectionID(1, connID, resetToken)
}

func (h *connIDManager) Add(f *wire.NewConnectionIDFrame) error {
	h.nextSeq = max(h.nextSeq, f.SequenceNumber+1)
	if err := h.add(f); err != nil {
		return err
	}
	// The active connection ID and the connection IDs used for probing paths count towards the limit,
	// see section 5.1.1 of RFC 9000.
	// With the multipath extension, the limit applies to every path.
	numActive := len(h.queue) + len(h.pathProbing)
	if h.hasActiveConnID {
		numActive++
	}
	if numActive > protocol.MaxActiveConnectionIDs {
		return &qerr.TransportError{ErrorCode: qerr.ConnectionIDLimitError}
	}
	if len(h.retireQueue)+len(h.retireInFlight) > maxRetiredConnIDs {
		return &qerr.TransportError{
			ErrorCode:    qerr.ConnectionIDLimitError,
			ErrorMessage: "too many unacknowledged RETIRE_CONNECTION_ID frames",
		}
	}
	return nil
}

func (h *connIDManager) add(f *wire.NewConnectionIDFrame) error {
	if h.hasActiveConnID && h.activeConnectionID.Len() == 0 {
		return &qerr.TransportError{
			ErrorCode:    qerr.ProtocolViolation,
			ErrorMessage: "received NEW_CONNECTION_ID frame but zero-length connection IDs are in use",
		}
	}
	// Retire Prior To is processed for reordered and retransmitted frames as well,
	// since the peer might have increased it after sending the original frame.
	if f.RetirePriorTo != 0 && h.pathProbing != nil {
		for id, entry := range h.pathProbing {
			if entry.SequenceNumber < f.RetirePriorTo {
				h.retire(entry.SequenceNumber)
				h.removeStatelessResetToken(entry.StatelessResetToken)
				delete(h.pathProbing, id)
			}
		}
	}
	// Retire elements in the queue.
	// Doesn't retire the active connection ID.
	if f.RetirePriorTo > h.highestRetired {
		var newQueue []newConnID
		for _, entry := range h.queue {
			if entry.SequenceNumber >= f.RetirePriorTo {
				newQueue = append(newQueue, entry)
			} else {
				h.retire(entry.SequenceNumber)
			}
		}
		h.queue = newQueue
		h.highestRetired = f.RetirePriorTo
	}

	// ignore retransmissions of connection IDs that are in use, either as the active connection ID or for a path
	if !h.isInUse(f.SequenceNumber) {
		// Connection IDs are taken from the queue in order.
		// Any other connection ID up to the highest one taken was either retired already,
		// or skipped because the NEW_CONNECTION_ID frame was reordered.
		// Send the RETIRE_CONNECTION_ID frame immediately.
		// Before a path of the multipath extension is used, no connection ID was taken from the queue.
		if (h.hasActiveConnID && f.SequenceNumber <= h.highestUsedSequenceNumber) || f.SequenceNumber < h.highestRetired {
			h.retire(f.SequenceNumber)
		} else if err := h.addConnectionID(f.SequenceNumber, f.ConnectionID, f.StatelessResetToken); err != nil {
			return err
		}
	}

	// Retire the active connection ID, if necessary.
	// If this frame's connection ID is in use or was retired, the peer might not have provided a new connection ID yet.
	// The active connection ID is then retired once it does.
	if h.hasActiveConnID && h.activeSequenceNumber < h.highestRetired && len(h.queue) > 0 {
		h.updateConnectionID()
	}
	return nil
}

// isInUse says if the connection ID with this sequence number is the active connection ID,
// or if it is used for probing a path.
func (h *connIDManager) isInUse(seq uint64) bool {
	if h.hasActiveConnID && seq == h.activeSequenceNumber {
		return true
	}
	for _, entry := range h.pathProbing {
		if entry.SequenceNumber == seq {
			return true
		}
	}
	return false
}

func (h *connIDManager) addConnectionID(seq uint64, connID protocol.ConnectionID, resetToken protocol.StatelessResetToken) error {
	// fast path: add to the end of the queue
	if len(h.queue) == 0 || h.queue[len(h.queue)-1].SequenceNumber < seq {
		h.queue = append(h.queue, newConnID{
			SequenceNumber:      seq,
			ConnectionID:        connID,
			StatelessResetToken: resetToken,
		})
		return nil
	}

	// slow path: insert in the middle
	for i, entry := range h.queue {
		if entry.SequenceNumber == seq {
			// see section 19.15 of RFC 9000
			if entry.ConnectionID != connID {
				return &qerr.TransportError{
					ErrorCode:    qerr.ProtocolViolation,
					ErrorMessage: fmt.Sprintf("received conflicting connection IDs for sequence number %d", seq),
				}
			}
			if entry.StatelessResetToken != resetToken {
				return &qerr.TransportError{
					ErrorCode:    qerr.ProtocolViolation,
					ErrorMessage: fmt.Sprintf("received conflicting stateless reset tokens for sequence number %d", seq),
				}
			}
			return nil
		}

		// insert at the correct position to maintain sorted order
		if entry.SequenceNumber > seq {
			h.queue = slices.Insert(h.queue, i, newConnID{
				SequenceNumber:      seq,
				ConnectionID:        connID,
				StatelessResetToken: resetToken,
			})
			return nil
		}
	}
	return nil // unreachable
}

func (h *connIDManager) updateConnectionID() {
	h.assertNotClosed()
	front := h.queue[0]
	h.queue = h.queue[1:]
	h.highestUsedSequenceNumber = front.SequenceNumber
	h.replaceActiveConnectionID(front)
	h.addStatelessResetToken(front.StatelessResetToken)
}

// replaceActiveConnectionID retires the active connection ID (if there is one), and makes c the active connection ID.
// It doesn't add the stateless reset token of c.
func (h *connIDManager) replaceActiveConnectionID(c newConnID) {
	if h.hasActiveConnID {
		h.retire(h.activeSequenceNumber)
		if h.activeStatelessResetToken != nil {
			h.removeStatelessResetToken(*h.activeStatelessResetToken)
		}
	}
	h.hasActiveConnID = true
	h.activeSequenceNumber = c.SequenceNumber
	h.activeConnectionID = c.ConnectionID
	h.activeStatelessResetToken = &c.StatelessResetToken
	h.packetsSinceLastChange = 0
	h.packetsPerConnectionID = protocol.PacketsPerConnectionID/2 + h.rand.Uint32N(protocol.PacketsPerConnectionID)
}

func (h *connIDManager) Close() {
	h.closed = true
	if h.activeStatelessResetToken != nil {
		h.removeStatelessResetToken(*h.activeStatelessResetToken)
	}
	for _, entry := range h.pathProbing {
		h.removeStatelessResetToken(entry.StatelessResetToken)
	}
	// With the multipath extension, the connIDManager of a path is closed when the path is abandoned.
	// No PATH_RETIRE_CONNECTION_ID frames are needed for an abandoned path
	// (section 3.4 of draft-ietf-quic-multipath-21).
	h.retireQueue = nil
}

// is called when the server performs a Retry
// and when the server changes the connection ID in the first Initial sent
func (h *connIDManager) ChangeInitialConnID(newConnID protocol.ConnectionID) {
	if h.activeSequenceNumber != 0 {
		panic("expected first connection ID to have sequence number 0")
	}
	h.activeConnectionID = newConnID
}

// is called when the server provides a stateless reset token in the transport parameters
func (h *connIDManager) SetStatelessResetToken(token protocol.StatelessResetToken) {
	h.assertNotClosed()
	if h.activeSequenceNumber != 0 {
		panic("expected first connection ID to have sequence number 0")
	}
	h.activeStatelessResetToken = &token
	h.addStatelessResetToken(token)
}

func (h *connIDManager) SentPacket() {
	h.packetsSinceLastChange++
}

// retire queues a RETIRE_CONNECTION_ID frame (or a PATH_RETIRE_CONNECTION_ID frame, with the multipath extension),
// unless one for this sequence number is queued or in flight,
// which happens when the peer retransmits a NEW_CONNECTION_ID frame for a retired connection ID.
func (h *connIDManager) retire(seq uint64) {
	if slices.Contains(h.retireQueue, seq) || slices.Contains(h.retireInFlight, seq) {
		return
	}
	h.retireQueue = append(h.retireQueue, seq)
}

func (h *connIDManager) HasRetireConnectionIDFrame() bool {
	return len(h.retireQueue) > 0
}

func (h *connIDManager) GetRetireConnectionIDFrame(maxLen protocol.ByteCount, v protocol.Version) (ackhandler.Frame, bool) {
	if len(h.retireQueue) == 0 {
		return ackhandler.Frame{}, false
	}
	seq := h.retireQueue[0]
	var f wire.Frame
	if h.multipath {
		f = &wire.PathRetireConnectionIDFrame{PathID: h.pathID, SequenceNumber: seq}
	} else {
		f = &wire.RetireConnectionIDFrame{SequenceNumber: seq}
	}
	if f.Length(v) > maxLen {
		return ackhandler.Frame{}, false
	}
	h.retireQueue = h.retireQueue[1:]
	if len(h.retireQueue) == 0 {
		h.retransmissionQueued = false
	}
	h.retireInFlight = append(h.retireInFlight, seq)
	return ackhandler.Frame{Frame: f, Handler: (*connIDManagerRetireHandler)(h)}, true
}

func (h *connIDManager) shouldUpdateConnID() bool {
	if !h.handshakeComplete {
		return false
	}
	// initiate the first change as early as possible (after handshake completion)
	// The first connection ID of other paths of the multipath extension was never used during the handshake.
	if h.pathID == 0 && len(h.queue) > 0 && h.activeSequenceNumber == 0 {
		return true
	}
	// For later changes, only change if
	// 1. The queue of connection IDs is filled more than 50%.
	// 2. We sent at least PacketsPerConnectionID packets
	return 2*len(h.queue) >= protocol.MaxActiveConnectionIDs &&
		h.packetsSinceLastChange >= h.packetsPerConnectionID
}

func (h *connIDManager) Get() protocol.ConnectionID {
	h.assertNotClosed()
	if h.shouldUpdateConnID() {
		h.updateConnectionID()
	}
	return h.activeConnectionID
}

func (h *connIDManager) SetHandshakeComplete() {
	h.handshakeComplete = true
}

// GetConnIDForPath retrieves a connection ID for a new path (i.e. not the active one).
// Once a connection ID is allocated for a path, it cannot be used for a different path.
// When called with the same pathID, it will return the same connection ID,
// unless the peer requested that this connection ID be retired.
func (h *connIDManager) GetConnIDForPath(id pathID) (protocol.ConnectionID, bool) {
	h.assertNotClosed()
	// if we're using zero-length connection IDs, we don't need to change the connection ID
	if h.hasActiveConnID && h.activeConnectionID.Len() == 0 {
		return h.activeConnectionID, true
	}

	if h.pathProbing == nil {
		h.pathProbing = make(map[pathID]newConnID)
	}
	entry, ok := h.pathProbing[id]
	if ok {
		return entry.ConnectionID, true
	}
	// A path of the multipath extension uses its first connection ID itself.
	if !h.hasActiveConnID {
		if len(h.queue) == 0 {
			return protocol.ConnectionID{}, false
		}
		h.updateConnectionID()
	}
	if len(h.queue) == 0 {
		return protocol.ConnectionID{}, false
	}
	front := h.queue[0]
	h.queue = h.queue[1:]
	h.pathProbing[id] = front
	h.highestUsedSequenceNumber = front.SequenceNumber
	h.addStatelessResetToken(front.StatelessResetToken)
	return front.ConnectionID, true
}

func (h *connIDManager) RetireConnIDForPath(pathID pathID) {
	entry, ok := h.pathProbing[pathID]
	if !ok {
		return
	}
	h.retire(entry.SequenceNumber)
	h.removeStatelessResetToken(entry.StatelessResetToken)
	delete(h.pathProbing, pathID)
}

// SwitchToPath is called when the connection switches to a path.
// The connection ID allocated to the path becomes the active connection ID,
// and the previously active connection ID is retired.
func (h *connIDManager) SwitchToPath(id pathID) {
	h.assertNotClosed()
	next, ok := h.pathProbing[id]
	if !ok {
		// The path doesn't have a connection ID if the connection switched away from it before,
		// or if the peer retired it (using Retire Prior To).
		// If there's no unused connection ID, there's no choice but to keep using the active one.
		if len(h.queue) > 0 {
			h.updateConnectionID()
		}
		return
	}
	delete(h.pathProbing, id)
	h.replaceActiveConnectionID(next)
}

func (h *connIDManager) IsActiveStatelessResetToken(token protocol.StatelessResetToken) bool {
	// The tokens are compared in constant time (section 10.3.1 of RFC 9000).
	if h.activeStatelessResetToken != nil {
		if subtle.ConstantTimeCompare(h.activeStatelessResetToken[:], token[:]) == 1 {
			return true
		}
	}
	if h.pathProbing != nil {
		for _, entry := range h.pathProbing {
			if subtle.ConstantTimeCompare(entry.StatelessResetToken[:], token[:]) == 1 {
				return true
			}
		}
	}
	return false
}

// Using the connIDManager after it has been closed can have disastrous effects:
// If the connection ID is rotated, a new entry would be inserted into the packet handler map,
// leading to a memory leak of the connection struct.
// See https://github.com/quic-go/quic-go/pull/4852 for more details.
func (h *connIDManager) assertNotClosed() {
	if h.closed {
		panic("connection ID manager is closed")
	}
}

type connIDManagerRetireHandler connIDManager

var _ ackhandler.FrameHandler = &connIDManagerRetireHandler{}

func (h *connIDManagerRetireHandler) OnAcked(f wire.Frame) {
	seq := retiredSequenceNumber(f)
	h.retireInFlight = slices.DeleteFunc(h.retireInFlight, func(s uint64) bool { return s == seq })
}

func (h *connIDManagerRetireHandler) OnLost(f wire.Frame) {
	seq := retiredSequenceNumber(f)
	h.retireInFlight = slices.DeleteFunc(h.retireInFlight, func(s uint64) bool { return s == seq })
	if h.closed {
		return
	}
	h.retireQueue = append(h.retireQueue, seq)
	h.retransmissionQueued = true
}
