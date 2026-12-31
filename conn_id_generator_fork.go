package quic

import (
	"errors"
	"maps"
	"slices"
	"time"

	"github.com/AeonDave/mp-quic-go/internal/protocol"
	"github.com/AeonDave/mp-quic-go/internal/wire"
)

// connIDLookup is implemented by the packet handler map of a Transport.
type connIDLookup interface {
	Get(protocol.ConnectionID) (packetHandler, bool)
}

// HasConnectionID says if the connection ID is used by a connection of any of the Transports.
func (cr connRunners) HasConnectionID(id protocol.ConnectionID) bool {
	for r := range cr {
		if l, ok := r.(connIDLookup); ok {
			if _, ok := l.Get(id); ok {
				return true
			}
		}
	}
	return false
}

// maxConnIDGenerationAttempts is the number of connection IDs generated to find one that is not in use yet.
const maxConnIDGenerationAttempts = 10

// generateUnusedConnID generates a connection ID that is not in use.
// A connection ID is never issued twice on a connection (section 5.1 of RFC 9000), and the connections of a Transport
// don't share connection IDs, since they share the stateless reset key (section 10.3.2 of RFC 9000).
// With the built-in generator, the connection IDs generated for a connection are all different (see
// connIDPermutation). Collisions with the connection IDs of other connections are rare, but not impossible for short
// connection IDs.
func generateUnusedConnID(generator ConnectionIDGenerator, inUse func(protocol.ConnectionID) bool) (protocol.ConnectionID, error) {
	for range maxConnIDGenerationAttempts {
		connID, err := generator.GenerateConnectionID()
		if err != nil {
			return protocol.ConnectionID{}, err
		}
		if connID.Len() == 0 || !inUse(connID) {
			return connID, nil
		}
	}
	return protocol.ConnectionID{}, errors.New("failed to generate an unused connection ID")
}

// connIDInUse says if a connection ID is used by this connection or by another connection of its Transports.
// The initial connection IDs are never issued again, even after they were retired and removed.
func (m *connIDGenerator) connIDInUse(connID protocol.ConnectionID) bool {
	if _, ok := m.pathOf[connID]; ok {
		return true
	}
	if slices.Contains(m.initialConnIDs, connID) {
		return true
	}
	return m.connRunners.HasConnectionID(connID)
}

// pathSrcConnIDs are the connection IDs issued for one path ID.
// With the multipath extension, every path ID has its own sequence number space, starting at 0
// (see section 3.2 of draft-ietf-quic-multipath-21).
type pathSrcConnIDs struct {
	nextSeq uint64 // sequence number of the next connection ID issued for this path
	// one more than the highest sequence number sent to the peer
	nextUnsentSeq uint64
	active        map[uint64]protocol.ConnectionID
	abandoned     bool // no more connection IDs are issued for an abandoned path
}

// IssuePreferredAddressConnID issues the connection ID sent in the preferred_address transport parameter
// (server only). It has the sequence number 1 (section 18.2 of RFC 9000), and, with IETF Multipath QUIC,
// belongs to path 0 (section 2.2 of draft-ietf-quic-multipath-21).
// It must be called before any other connection ID is issued.
func (m *connIDGenerator) IssuePreferredAddressConnID() (protocol.ConnectionID, protocol.StatelessResetToken, error) {
	if m.path0.nextSeq != 1 {
		panic("the connection ID of the preferred address has the sequence number 1")
	}
	connID, err := generateUnusedConnID(m.generator, m.connIDInUse)
	if err != nil {
		return protocol.ConnectionID{}, protocol.StatelessResetToken{}, err
	}
	m.path0.active[1] = connID
	m.path0.nextSeq++
	m.path0.nextUnsentSeq = m.path0.nextSeq // sent in the transport parameters
	m.pathOf[connID] = 0
	m.connRunners.AddConnectionID(connID)
	return connID, m.statelessResetter.GetStatelessResetToken(connID), nil
}

// EnableMultipath enables the multipath extension:
// From now on, connection IDs are issued in PATH_NEW_CONNECTION_ID frames, also for path 0,
// and one connection ID is issued for every unused path ID up to the smaller one of the
// local and the peer's maximum path ID.
func (m *connIDGenerator) EnableMultipath(localMaxPathID, peerMaxPathID protocol.PathID) error {
	m.multipath = true
	m.localMaxPathID = localMaxPathID
	m.peerMaxPathID = peerMaxPathID
	if err := m.TopUpPath(0); err != nil {
		return err
	}
	return m.issueForUnusedPaths()
}

// SetPeerMaxPathID is called when the peer increases its maximum path ID.
// It issues a connection ID for every path ID that can be used now.
func (m *connIDGenerator) SetPeerMaxPathID(maxPathID protocol.PathID) error {
	if maxPathID <= m.peerMaxPathID {
		return nil
	}
	m.peerMaxPathID = maxPathID
	return m.issueForUnusedPaths()
}

// IssueForUnusedPaths is called when the local maximum path ID increases.
// It issues a connection ID for every path ID that can be used now.
func (m *connIDGenerator) IssueForUnusedPaths(localMaxPathID protocol.PathID) error {
	m.localMaxPathID = max(m.localMaxPathID, localMaxPathID)
	return m.issueForUnusedPaths()
}

// issueForUnusedPaths issues one connection ID for every unused path ID up to the
// smaller one of the local and the peer's maximum path ID, starting with the lowest one,
// as recommended by section 3.2.1 of draft-ietf-quic-multipath-21.
// Connection IDs are never issued for path IDs larger than the peer's maximum path ID.
func (m *connIDGenerator) issueForUnusedPaths() error {
	if !m.multipath || m.generator.ConnectionIDLen() == 0 {
		return nil
	}
	maxPathID := min(m.localMaxPathID, m.peerMaxPathID, protocol.MaxPathID)
	for ; m.nextUnusedPathID <= maxPathID; m.nextUnusedPathID++ {
		id := m.nextUnusedPathID
		if m.abandonedUnused.Contains(id) {
			continue
		}
		if err := m.issueNewConnID(id, m.newPath(id)); err != nil {
			return err
		}
	}
	return nil
}

func (m *connIDGenerator) newPath(id protocol.PathID) *pathSrcConnIDs {
	if m.paths == nil {
		m.paths = make(map[protocol.PathID]*pathSrcConnIDs)
	}
	p := &pathSrcConnIDs{active: make(map[uint64]protocol.ConnectionID)}
	m.paths[id] = p
	return p
}

func (m *connIDGenerator) path(id protocol.PathID) *pathSrcConnIDs {
	if id == 0 {
		return &m.path0
	}
	return m.paths[id]
}

// TopUpPath issues connection IDs for a path until the peer has as many as its
// active_connection_id_limit allows, but not more than protocol.MaxIssuedConnectionIDs.
// It is a no-op for abandoned paths, and for path IDs that no connection ID was issued for yet.
func (m *connIDGenerator) TopUpPath(id protocol.PathID) error {
	if m.generator.ConnectionIDLen() == 0 {
		return nil
	}
	p := m.path(id)
	if p == nil || p.abandoned || p.nextSeq == 0 {
		return nil
	}
	return m.topUp(id, p)
}

// AbandonPath is called when a path is abandoned.
// No more connection IDs are issued for this path ID.
// The connection IDs issued for it stay valid until the path is removed, so that packets still in flight
// on the path are processed, and don't trigger stateless resets (section 3.4.2 of draft-ietf-quic-multipath-21).
// The path ID might be unused, in which case connection IDs will never be issued for it.
func (m *connIDGenerator) AbandonPath(id protocol.PathID) {
	if p := m.path(id); p != nil {
		p.abandoned = true
		return
	}
	// Path IDs below nextUnusedPathID without an entry were abandoned or removed before.
	if id >= m.nextUnusedPathID {
		m.abandonedUnused.Add(id)
	}
}

// RemovePath is called when an abandoned path is closed.
// The connection IDs issued for the path are removed right away.
func (m *connIDGenerator) RemovePath(id protocol.PathID) {
	p := m.path(id)
	if p == nil {
		// no connection ID was issued for this path ID
		m.AbandonPath(id)
		return
	}
	p.abandoned = true
	for _, seq := range slices.Sorted(maps.Keys(p.active)) {
		connID := p.active[seq]
		m.connRunners.RemoveConnectionID(connID)
		delete(m.pathOf, connID)
	}
	clear(p.active)
	m.newConnIDQueue = slices.DeleteFunc(m.newConnIDQueue, func(f wire.Frame) bool {
		pathID, _ := newConnIDFrameSequenceNumber(f)
		return pathID == id
	})
	if id != 0 {
		delete(m.paths, id)
	}
}

// NextSequenceNumber returns the sequence number of the next connection ID issued for a path.
func (m *connIDGenerator) NextSequenceNumber(id protocol.PathID) uint64 {
	if p := m.path(id); p != nil {
		return p.nextSeq
	}
	return 0
}

// PathForConnID returns the path ID of a connection ID issued for this connection.
// This includes connection IDs that the peer retired, until they are removed.
func (m *connIDGenerator) PathForConnID(connID protocol.ConnectionID) (protocol.PathID, bool) {
	id, ok := m.pathOf[connID]
	return id, ok
}

// HasRetransmission says if a lost NEW_CONNECTION_ID or PATH_NEW_CONNECTION_ID frame is queued again.
func (m *connIDGenerator) HasRetransmission() bool {
	return m.retransmissionQueued && len(m.newConnIDQueue) > 0
}

// ReplaceWithClosedPaths is ReplaceWithClosed for the multipath extension, with a packet containing the
// CONNECTION_CLOSE frame for every path that can be used for sending.
// The connection IDs of these paths are replaced with a closed connection that sends the path's packet.
// The connection IDs of all other paths, e.g. abandoned paths, are replaced with a closed connection that doesn't
// send anything: no packet is sent on an abandoned path, and a packet sent in response to a packet received on
// a path uses a connection ID of that path (sections 3.1 and 3.4 of draft-ietf-quic-multipath-21).
func (m *connIDGenerator) ReplaceWithClosedPaths(connClose map[protocol.PathID][]byte, expiry time.Duration) {
	connIDsByPath := make(map[protocol.PathID][]protocol.ConnectionID, len(connClose))
	var others []protocol.ConnectionID
	for _, connID := range m.allConnIDs() {
		if id, ok := m.pathOf[connID]; ok && connClose[id] != nil {
			connIDsByPath[id] = append(connIDsByPath[id], connID)
			continue
		}
		others = append(others, connID)
	}
	for _, id := range slices.Sorted(maps.Keys(connIDsByPath)) {
		m.connRunners.ReplaceWithClosed(connIDsByPath[id], connClose[id], expiry)
	}
	if len(others) > 0 {
		m.connRunners.ReplaceWithClosed(others, nil, expiry)
	}
}

// newConnIDFrameSequenceNumber returns the path ID and the sequence number of the connection ID issued by a
// NEW_CONNECTION_ID or PATH_NEW_CONNECTION_ID frame. NEW_CONNECTION_ID frames always refer to path 0.
func newConnIDFrameSequenceNumber(f wire.Frame) (protocol.PathID, uint64) {
	if frame, ok := f.(*wire.PathNewConnectionIDFrame); ok {
		return frame.PathID, frame.SequenceNumber
	}
	return 0, f.(*wire.NewConnectionIDFrame).SequenceNumber
}
