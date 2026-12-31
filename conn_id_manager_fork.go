package quic

import (
	"sync"

	"github.com/AeonDave/mp-quic-go/internal/ackhandler"
	"github.com/AeonDave/mp-quic-go/internal/protocol"
	"github.com/AeonDave/mp-quic-go/internal/wire"
)

// resetTokenRunners registers the peer's stateless reset tokens with every Transport that the connection receives
// packets on, so that each of them recognizes a stateless reset sent to the connection (section 10.3.1 of RFC 9000).
type resetTokenRunners struct {
	mx      sync.Mutex
	runners []resetTokenRunner
	tokens  map[protocol.StatelessResetToken]struct{}
}

type resetTokenRunner struct {
	runner  connRunner
	handler packetHandler
}

func newResetTokenRunners(runner connRunner, handler packetHandler) *resetTokenRunners {
	return &resetTokenRunners{
		runners: []resetTokenRunner{{runner: runner, handler: handler}},
		tokens:  make(map[protocol.StatelessResetToken]struct{}),
	}
}

// AddRunner registers the stateless reset tokens with another Transport.
// The Transport passes the stateless resets to handler.
func (r *resetTokenRunners) AddRunner(runner connRunner, handler packetHandler) {
	r.mx.Lock()
	defer r.mx.Unlock()

	for _, rr := range r.runners {
		if rr.runner == runner {
			return
		}
	}
	r.runners = append(r.runners, resetTokenRunner{runner: runner, handler: handler})
	for token := range r.tokens {
		runner.AddResetToken(token, handler)
	}
}

func (r *resetTokenRunners) AddResetToken(token protocol.StatelessResetToken) {
	r.mx.Lock()
	defer r.mx.Unlock()

	r.tokens[token] = struct{}{}
	for _, rr := range r.runners {
		rr.runner.AddResetToken(token, rr.handler)
	}
}

func (r *resetTokenRunners) RemoveResetToken(token protocol.StatelessResetToken) {
	r.mx.Lock()
	defer r.mx.Unlock()

	delete(r.tokens, token)
	for _, rr := range r.runners {
		rr.runner.RemoveResetToken(token)
	}
}

// newPathConnIDManager creates the connIDManager for a path other than path 0 of the multipath extension.
// The first connection ID provided for the path is used when the path is used for the first time.
func newPathConnIDManager(
	id protocol.PathID,
	addStatelessResetToken func(protocol.StatelessResetToken),
	removeStatelessResetToken func(protocol.StatelessResetToken),
) *connIDManager {
	return &connIDManager{
		pathID:    id,
		multipath: true,
		// paths other than path 0 are only used after completion of the handshake
		handshakeComplete:         true,
		addStatelessResetToken:    addStatelessResetToken,
		removeStatelessResetToken: removeStatelessResetToken,
		queue:                     make([]newConnID, 0, protocol.MaxActiveConnectionIDs),
	}
}

// EnableMultipath makes the connIDManager retire connection IDs using PATH_RETIRE_CONNECTION_ID frames.
func (h *connIDManager) EnableMultipath() {
	h.multipath = true
}

// AddFromPreferredAddressForPath adds the connection ID from the preferred_address transport parameter,
// and allocates it for the path id, see GetConnIDForPath.
// The client uses it to migrate to the server's preferred address: this connection ID is provided
// to ensure that an unused connection ID is available for the migration (section 18.2 of RFC 9000).
func (h *connIDManager) AddFromPreferredAddressForPath(id pathID, connID protocol.ConnectionID, resetToken protocol.StatelessResetToken) {
	h.assertNotClosed()
	h.nextSeq = max(h.nextSeq, 2)
	if h.pathProbing == nil {
		h.pathProbing = make(map[pathID]newConnID)
	}
	h.pathProbing[id] = newConnID{
		SequenceNumber:      1,
		ConnectionID:        connID,
		StatelessResetToken: resetToken,
	}
	h.highestUsedSequenceNumber = max(h.highestUsedSequenceNumber, 1)
	h.addStatelessResetToken(resetToken)
}

// HasRetransmission says if a lost RETIRE_CONNECTION_ID frame is queued again.
func (h *connIDManager) HasRetransmission() bool {
	return h.retransmissionQueued && len(h.retireQueue) > 0
}

// get returns the connection ID to use, and false if the peer didn't provide one.
// This only happens for paths other than path 0 of the multipath extension,
// before the first connection ID for the path was received.
func (h *connIDManager) get() (protocol.ConnectionID, bool) {
	h.assertNotClosed()
	if !h.hasActiveConnID {
		if len(h.queue) == 0 {
			return protocol.ConnectionID{}, false
		}
		h.updateConnectionID()
	}
	return h.Get(), true
}

// HasConnIDForPath says if a connection ID can be used for a path (see GetConnIDForPath):
// a connection ID was already taken for the path, or an unused connection ID is available.
func (h *connIDManager) HasConnIDForPath(id pathID) bool {
	if h.hasActiveConnID && h.activeConnectionID.Len() == 0 {
		return true
	}
	if _, ok := h.pathProbing[id]; ok {
		return true
	}
	return len(h.queue) > 0
}

// UseConnIDForPath is called when the peer migrated to a path (see GetConnIDForPath).
// The connection ID used for this path becomes the active connection ID.
// The previously active connection ID is used for the path prevID from now on, which is the previously active path
// (section 9.3.3 of RFC 9000). It is retired if prevID is invalidPathID, or if the peer didn't provide a stateless
// reset token for it (this only applies to the peer's connection ID used during the handshake).
// This way, a connection ID is never used towards more than one remote address,
// or from more than one local address (section 9.5 of RFC 9000).
// It returns false if no connection ID is used for the path.
func (h *connIDManager) UseConnIDForPath(id, prevID pathID) bool {
	h.assertNotClosed()
	entry, ok := h.pathProbing[id]
	if !ok {
		return false
	}
	delete(h.pathProbing, id)
	if h.hasActiveConnID && prevID != invalidPathID && h.activeStatelessResetToken != nil {
		// The stateless reset token stays registered.
		h.pathProbing[prevID] = newConnID{
			SequenceNumber:      h.activeSequenceNumber,
			ConnectionID:        h.activeConnectionID,
			StatelessResetToken: *h.activeStatelessResetToken,
		}
		// not retired by replaceActiveConnectionID
		h.hasActiveConnID = false
	}
	// The stateless reset token was added when the connection ID was taken for the path.
	h.replaceActiveConnectionID(entry)
	return true
}

// pathConnIDManagers holds the connection IDs provided by the peer for all paths of the multipath extension.
// Every path ID has its own connIDManager, with its own sequence number space, Retire Prior To value and
// active_connection_id_limit (see sections 2.2 and 3.2 of draft-ietf-quic-multipath-21).
// Path 0 uses the connIDManager that is also used without the multipath extension.
type pathConnIDManagers struct {
	path0 *connIDManager
	// Other paths, created when the first PATH_NEW_CONNECTION_ID frame for the path is received,
	// or when the path is abandoned.
	paths map[protocol.PathID]*connIDManager
}

func newPathConnIDManagers(path0 *connIDManager) *pathConnIDManagers {
	return &pathConnIDManagers{path0: path0}
}

// EnableMultipath makes path 0 retire connection IDs using PATH_RETIRE_CONNECTION_ID frames.
func (m *pathConnIDManagers) EnableMultipath() {
	m.path0.EnableMultipath()
}

func (m *pathConnIDManagers) get(id protocol.PathID) (*connIDManager, bool) {
	if id == 0 {
		return m.path0, true
	}
	h, ok := m.paths[id]
	return h, ok
}

func (m *pathConnIDManagers) getOrCreate(id protocol.PathID) *connIDManager {
	if h, ok := m.get(id); ok {
		return h
	}
	if m.paths == nil {
		m.paths = make(map[protocol.PathID]*connIDManager)
	}
	h := newPathConnIDManager(
		id,
		m.path0.addStatelessResetToken,
		m.path0.removeStatelessResetToken,
	)
	m.paths[id] = h
	return h
}

// AddNewConnectionID handles a NEW_CONNECTION_ID frame.
// With the multipath extension, NEW_CONNECTION_ID frames provide connection IDs for path 0
// (see section 3.2 of draft-ietf-quic-multipath-21). They are ignored once path 0 was abandoned.
func (m *pathConnIDManagers) AddNewConnectionID(f *wire.NewConnectionIDFrame) error {
	if m.path0.closed {
		return nil
	}
	return m.path0.Add(f)
}

// Add handles a PATH_NEW_CONNECTION_ID frame.
// Frames for abandoned paths are ignored.
func (m *pathConnIDManagers) Add(f *wire.PathNewConnectionIDFrame) error {
	h := m.getOrCreate(f.PathID)
	if h.closed {
		return nil
	}
	return h.Add(&wire.NewConnectionIDFrame{
		SequenceNumber:      f.SequenceNumber,
		RetirePriorTo:       f.RetirePriorTo,
		ConnectionID:        f.ConnectionID,
		StatelessResetToken: f.StatelessResetToken,
	})
}

// Get returns the connection ID to use on a path.
// It returns false if the peer didn't provide a connection ID for the path, or if the path was abandoned.
func (m *pathConnIDManagers) Get(id protocol.PathID) (protocol.ConnectionID, bool) {
	h, ok := m.get(id)
	if !ok || h.closed {
		return protocol.ConnectionID{}, false
	}
	return h.get()
}

// GetConnIDForTuple returns a connection ID of a path for sending packets to another 4-tuple than the one the path
// uses. An endpoint must not use a connection ID from more than one local address, or towards more than one remote
// address (section 9.5 of RFC 9000), so every 4-tuple uses its own connection ID, which is never the path's
// active connection ID. slot identifies the 4-tuple, it is unique among the 4-tuples of the path.
// When called with the same slot, it returns the same connection ID, unless the peer requested that it be retired.
// It returns false if no unused connection ID is available, or if the path was abandoned.
func (m *pathConnIDManagers) GetConnIDForTuple(id protocol.PathID, slot pathID) (protocol.ConnectionID, bool) {
	h, ok := m.get(id)
	if !ok || h.closed {
		return protocol.ConnectionID{}, false
	}
	return h.GetConnIDForPath(slot)
}

// UseConnIDForTuple is called when a path migrated to a 4-tuple (see GetConnIDForTuple).
// The connection ID used for the 4-tuple becomes the path's active connection ID.
// The connection ID used by the path so far is used for the previously active 4-tuple, identified by prevSlot,
// or retired if prevSlot is invalidPathID (see connIDManager.UseConnIDForPath).
func (m *pathConnIDManagers) UseConnIDForTuple(id protocol.PathID, slot, prevSlot pathID) bool {
	h, ok := m.get(id)
	if !ok || h.closed {
		return false
	}
	return h.UseConnIDForPath(slot, prevSlot)
}

// RetireConnIDForTuple retires the connection ID used for a 4-tuple of a path.
func (m *pathConnIDManagers) RetireConnIDForTuple(id protocol.PathID, slot pathID) {
	if h, ok := m.get(id); ok && !h.closed {
		h.RetireConnIDForPath(slot)
	}
}

// HasConnID says if the peer provided a connection ID that can be used on a path.
// It returns false for abandoned paths.
func (m *pathConnIDManagers) HasConnID(id protocol.PathID) bool {
	h, ok := m.get(id)
	if !ok {
		return false
	}
	return !h.closed && (h.hasActiveConnID || len(h.queue) > 0)
}

// NextSequenceNumber returns the sequence number of the next connection ID that the peer is expected to issue for a path:
// the sequence number following the largest sequence number received for the path.
// This is the value sent in a PATH_CIDS_BLOCKED frame (see section 4.7 of draft-ietf-quic-multipath-21).
func (m *pathConnIDManagers) NextSequenceNumber(id protocol.PathID) uint64 {
	h, ok := m.get(id)
	if !ok {
		return 0
	}
	return h.nextSeq
}

// SentPacket is called when a packet is sent on a path.
func (m *pathConnIDManagers) SentPacket(id protocol.PathID) {
	if h, ok := m.get(id); ok && !h.closed {
		h.SentPacket()
	}
}

// AbandonPath treats all connection IDs that the peer provided for a path as retired,
// without sending any frames (see section 3.4 of draft-ietf-quic-multipath-21).
// Connection IDs provided for this path later are ignored.
func (m *pathConnIDManagers) AbandonPath(id protocol.PathID) {
	if h := m.getOrCreate(id); !h.closed {
		h.Close()
	}
}

// RemovePath removes the state of an abandoned path, once the path is closed.
// Frames for the path ID must not be passed to the pathConnIDManagers afterwards.
// The connIDManager of path 0 is kept (and closed).
func (m *pathConnIDManagers) RemovePath(id protocol.PathID) {
	h, ok := m.get(id)
	if !ok {
		return
	}
	if !h.closed {
		h.Close()
	}
	if id != 0 {
		delete(m.paths, id)
	}
}

// IsActiveStatelessResetToken says if the stateless reset token belongs to a connection ID
// that is in use on a path that was not abandoned.
func (m *pathConnIDManagers) IsActiveStatelessResetToken(token protocol.StatelessResetToken) bool {
	if !m.path0.closed && m.path0.IsActiveStatelessResetToken(token) {
		return true
	}
	for _, h := range m.paths {
		if !h.closed && h.IsActiveStatelessResetToken(token) {
			return true
		}
	}
	return false
}

// Close closes the connIDManagers of all paths.
func (m *pathConnIDManagers) Close() {
	if !m.path0.closed {
		m.path0.Close()
	}
	for _, h := range m.paths {
		if !h.closed {
			h.Close()
		}
	}
}

// HasRetireConnectionIDFrame says if a RETIRE_CONNECTION_ID or PATH_RETIRE_CONNECTION_ID frame needs to be sent for any path.
func (m *pathConnIDManagers) HasRetireConnectionIDFrame() bool {
	if m.path0.HasRetireConnectionIDFrame() {
		return true
	}
	for _, h := range m.paths {
		if h.HasRetireConnectionIDFrame() {
			return true
		}
	}
	return false
}

// HasRetransmission says if a lost RETIRE_CONNECTION_ID or PATH_RETIRE_CONNECTION_ID frame is queued again for any path.
func (m *pathConnIDManagers) HasRetransmission() bool {
	if m.path0.HasRetransmission() {
		return true
	}
	for _, h := range m.paths {
		if h.HasRetransmission() {
			return true
		}
	}
	return false
}

// GetRetireConnectionIDFrame returns the next RETIRE_CONNECTION_ID or PATH_RETIRE_CONNECTION_ID frame,
// starting with the path with the lowest path ID.
func (m *pathConnIDManagers) GetRetireConnectionIDFrame(maxLen protocol.ByteCount, v protocol.Version) (ackhandler.Frame, bool) {
	if m.path0.HasRetireConnectionIDFrame() {
		return m.path0.GetRetireConnectionIDFrame(maxLen, v)
	}
	// This is called for every packet, so it must not allocate.
	var next *connIDManager
	for _, h := range m.paths {
		if h.HasRetireConnectionIDFrame() && (next == nil || h.pathID < next.pathID) {
			next = h
		}
	}
	if next == nil {
		return ackhandler.Frame{}, false
	}
	return next.GetRetireConnectionIDFrame(maxLen, v)
}

// retiredSequenceNumber returns the sequence number of a RETIRE_CONNECTION_ID or PATH_RETIRE_CONNECTION_ID frame.
func retiredSequenceNumber(f wire.Frame) uint64 {
	if frame, ok := f.(*wire.PathRetireConnectionIDFrame); ok {
		return frame.SequenceNumber
	}
	return f.(*wire.RetireConnectionIDFrame).SequenceNumber
}
