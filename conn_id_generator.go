package quic

import (
	"fmt"
	"slices"
	"time"

	"github.com/AeonDave/mp-quic-go/internal/ackhandler"
	"github.com/AeonDave/mp-quic-go/internal/monotime"
	"github.com/AeonDave/mp-quic-go/internal/protocol"
	"github.com/AeonDave/mp-quic-go/internal/qerr"
	"github.com/AeonDave/mp-quic-go/internal/utils"
	"github.com/AeonDave/mp-quic-go/internal/wire"
)

// The memory address of the Transport is used as the key.
// The value is the packetHandler that the connection's connection IDs are registered with on that Transport.
// This is a pathReceiver, except for the Transports that a server uses for its preferred address.
type connRunners map[connRunner]packetHandler

func (cr connRunners) AddConnectionID(id protocol.ConnectionID) {
	for r, h := range cr {
		r.Add(id, h)
	}
}

func (cr connRunners) RemoveConnectionID(id protocol.ConnectionID) {
	for r := range cr {
		r.Remove(id)
	}
}

func (cr connRunners) ReplaceWithClosed(ids []protocol.ConnectionID, b []byte, expiry time.Duration) {
	for r := range cr {
		r.ReplaceWithClosed(ids, b, expiry)
	}
}

// maxConnIDsToRetire is the maximum number of retired connection IDs that are kept until they expire.
// With the multipath extension, the limit applies to every path.
const maxConnIDsToRetire = 8 * protocol.MaxIssuedConnectionIDs

type connIDToRetire struct {
	t      monotime.Time
	connID protocol.ConnectionID
	pathID protocol.PathID
}

type connIDGenerator struct {
	// The built-in generator of the Transport is replaced by a connIDPermutation for every connection.
	// A ConnectionIDGenerator configured by the application is responsible for generating unique connection IDs.
	generator   ConnectionIDGenerator
	connRunners connRunners
	// The connection IDs chosen before the connection was created: the initial connection ID, and the server's
	// initial client destination connection ID.
	initialConnIDs []protocol.ConnectionID

	path0 pathSrcConnIDs
	// Paths other than path 0, only used with the multipath extension:
	// the path IDs below nextUnusedPathID that were not removed yet.
	paths map[protocol.PathID]*pathSrcConnIDs
	// Path IDs that were abandoned before a connection ID was issued for them.
	// No connection IDs are ever issued for them. The peer can abandon any number of unused path IDs over the
	// lifetime of the connection, so they are stored as ranges instead of allocating an entry in paths.
	abandonedUnused utils.PathIDSet
	// The path of every connection ID that is active or about to be retired.
	// The initial connection IDs belong to path 0.
	pathOf                  map[protocol.ConnectionID]protocol.PathID
	connIDsToRetire         []connIDToRetire      // sorted by t
	initialClientDestConnID protocol.ConnectionID // invalid for the client

	// the peer's active_connection_id_limit, applies to every path
	activeConnIDLimit uint64

	multipath        bool
	localMaxPathID   protocol.PathID
	peerMaxPathID    protocol.PathID
	nextUnusedPathID protocol.PathID // the lowest path ID that no connection ID was issued for yet

	statelessResetter *statelessResetter

	// NEW_CONNECTION_ID and PATH_NEW_CONNECTION_ID frames that need to be sent
	newConnIDQueue       []wire.Frame
	retransmissionQueued bool // at least one of the frames in the newConnIDQueue was lost
}

func newConnIDGenerator(
	runner connRunner,
	initialConnectionID protocol.ConnectionID,
	initialClientDestConnID protocol.ConnectionID, // invalid for the client
	statelessResetter *statelessResetter,
	handler *pathReceiver,
	generator ConnectionIDGenerator,
) *connIDGenerator {
	if g, ok := generator.(*protocol.DefaultConnectionIDGenerator); ok && g.ConnLen > 0 {
		generator = newConnIDPermutation(g.ConnLen)
	}
	m := &connIDGenerator{
		generator:      generator,
		initialConnIDs: []protocol.ConnectionID{initialConnectionID},
		path0: pathSrcConnIDs{
			nextSeq:       1,
			nextUnsentSeq: 1,
			active:        map[uint64]protocol.ConnectionID{0: initialConnectionID},
		},
		pathOf:            map[protocol.ConnectionID]protocol.PathID{initialConnectionID: 0},
		nextUnusedPathID:  1,
		statelessResetter: statelessResetter,
		connRunners:       connRunners{runner: handler},
	}
	m.initialClientDestConnID = initialClientDestConnID
	if initialClientDestConnID.Valid() {
		m.pathOf[initialClientDestConnID] = 0
		m.initialConnIDs = append(m.initialConnIDs, initialClientDestConnID)
	}
	return m
}

func (m *connIDGenerator) SetMaxActiveConnIDs(limit uint64) error {
	m.activeConnIDLimit = limit
	if m.generator.ConnectionIDLen() == 0 {
		return nil
	}
	// The active_connection_id_limit transport parameter is the number of
	// connection IDs the peer will store. This limit includes the connection ID
	// used during the handshake, and the one sent in the preferred_address
	// transport parameter (see IssuePreferredAddressConnID).
	return m.topUp(0, &m.path0)
}

// topUp issues connection IDs for a path until the peer has as many as its
// active_connection_id_limit allows, but not more than protocol.MaxIssuedConnectionIDs.
// With the multipath extension, the limit applies to every path.
func (m *connIDGenerator) topUp(id protocol.PathID, p *pathSrcConnIDs) error {
	for i := uint64(len(p.active)); i < min(m.activeConnIDLimit, protocol.MaxIssuedConnectionIDs); i++ {
		if err := m.issueNewConnID(id, p); err != nil {
			return err
		}
	}
	return nil
}

// Retire handles a RETIRE_CONNECTION_ID frame, which always refers to path 0.
func (m *connIDGenerator) Retire(seq uint64, sentWithDestConnID protocol.ConnectionID, expiry monotime.Time) error {
	return m.RetireForPath(0, seq, sentWithDestConnID, expiry)
}

// RetireForPath handles a PATH_RETIRE_CONNECTION_ID frame.
// Unless the path was abandoned, a new connection ID is issued for the path.
func (m *connIDGenerator) RetireForPath(id protocol.PathID, seq uint64, sentWithDestConnID protocol.ConnectionID, expiry monotime.Time) error {
	p := m.path(id)
	if p == nil || seq >= p.nextUnsentSeq {
		var errMsg string
		switch {
		case id == 0:
			errMsg = fmt.Sprintf("retired connection ID %d (highest sent: %d)", seq, p.nextUnsentSeq-1)
		case p == nil:
			errMsg = fmt.Sprintf("retired connection ID %d for path %d (none issued)", seq, id)
		case p.nextUnsentSeq == 0:
			errMsg = fmt.Sprintf("retired connection ID %d for path %d (none sent)", seq, id)
		default:
			errMsg = fmt.Sprintf("retired connection ID %d for path %d (highest sent: %d)", seq, id, p.nextUnsentSeq-1)
		}
		return &qerr.TransportError{
			ErrorCode:    qerr.ProtocolViolation,
			ErrorMessage: errMsg,
		}
	}
	connID, ok := p.active[seq]
	// We might already have deleted this connection ID, if this is a duplicate frame.
	if !ok {
		return nil
	}
	if connID == sentWithDestConnID {
		return &qerr.TransportError{
			ErrorCode:    qerr.ProtocolViolation,
			ErrorMessage: fmt.Sprintf("retired connection ID %d (%s), which was used as the Destination Connection ID on this packet", seq, connID),
		}
	}
	m.queueConnIDForRetiring(connID, expiry)

	delete(p.active, seq)
	// The peer retired the connection ID, so it received the NEW_CONNECTION_ID (or PATH_NEW_CONNECTION_ID) frame.
	// Don't retransmit it.
	m.newConnIDQueue = slices.DeleteFunc(m.newConnIDQueue, func(f wire.Frame) bool {
		pathID, s := newConnIDFrameSequenceNumber(f)
		return pathID == id && s == seq
	})
	// Don't issue a replacement for an abandoned path,
	// see section 4.5 of draft-ietf-quic-multipath-21.
	if p.abandoned {
		return nil
	}
	return m.issueNewConnID(id, p)
}

func (m *connIDGenerator) queueConnIDForRetiring(connID protocol.ConnectionID, expiry monotime.Time) {
	idx := slices.IndexFunc(m.connIDsToRetire, func(c connIDToRetire) bool {
		return c.t.After(expiry)
	})
	if idx == -1 {
		idx = len(m.connIDsToRetire)
	}
	id := m.pathOf[connID]
	m.connIDsToRetire = slices.Insert(m.connIDsToRetire, idx, connIDToRetire{t: expiry, connID: connID, pathID: id})
	m.limitConnIDsToRetire(id)
}

func (m *connIDGenerator) limitConnIDsToRetire(id protocol.PathID) {
	// Without a limit, a peer could grow this list indefinitely by retiring each connection ID
	// as soon as we issue it, while delaying its ACKs to inflate the PTO.
	// Removing the connection ID that expires first only means we stop routing its packets a bit earlier.
	first := -1 // the connection ID of this path that expires first
	var count int
	for i, c := range m.connIDsToRetire {
		if c.pathID != id {
			continue
		}
		if first == -1 {
			first = i
		}
		count++
	}
	if count <= maxConnIDsToRetire {
		return
	}
	connID := m.connIDsToRetire[first].connID
	m.connRunners.RemoveConnectionID(connID)
	delete(m.pathOf, connID)
	m.connIDsToRetire = slices.Delete(m.connIDsToRetire, first, first+1)
}

func (m *connIDGenerator) issueNewConnID(id protocol.PathID, p *pathSrcConnIDs) error {
	connID, err := generateUnusedConnID(m.generator, m.connIDInUse)
	if err != nil {
		return err
	}
	p.active[p.nextSeq] = connID
	m.pathOf[connID] = id
	m.connRunners.AddConnectionID(connID)
	if m.multipath {
		m.newConnIDQueue = append(m.newConnIDQueue, &wire.PathNewConnectionIDFrame{
			PathID:              id,
			SequenceNumber:      p.nextSeq,
			ConnectionID:        connID,
			StatelessResetToken: m.statelessResetter.GetStatelessResetToken(connID),
		})
	} else {
		m.newConnIDQueue = append(m.newConnIDQueue, &wire.NewConnectionIDFrame{
			SequenceNumber:      p.nextSeq,
			ConnectionID:        connID,
			StatelessResetToken: m.statelessResetter.GetStatelessResetToken(connID),
		})
	}
	p.nextSeq++
	return nil
}

func (m *connIDGenerator) HasNewConnectionIDFrame() bool {
	return len(m.newConnIDQueue) > 0
}

func (m *connIDGenerator) GetNewConnectionIDFrame(maxLen protocol.ByteCount, v protocol.Version) (ackhandler.Frame, bool) {
	if len(m.newConnIDQueue) == 0 {
		return ackhandler.Frame{}, false
	}
	f := m.newConnIDQueue[0]
	if f.Length(v) > maxLen {
		return ackhandler.Frame{}, false
	}
	m.newConnIDQueue = m.newConnIDQueue[1:]
	if len(m.newConnIDQueue) == 0 {
		m.retransmissionQueued = false
	}
	// The queued frames of removed paths were dropped, so the path exists.
	id, seq := newConnIDFrameSequenceNumber(f)
	p := m.path(id)
	p.nextUnsentSeq = max(p.nextUnsentSeq, seq+1)
	return ackhandler.Frame{Frame: f, Handler: (*connIDGeneratorNewConnIDHandler)(m)}, true
}

func (m *connIDGenerator) SetHandshakeComplete(connIDExpiry monotime.Time) {
	if m.initialClientDestConnID.Valid() {
		m.queueConnIDForRetiring(m.initialClientDestConnID, connIDExpiry)
		m.initialClientDestConnID = protocol.ConnectionID{}
	}
}

// IsInitialClientDestConnID reports whether the connection ID is the one the client used on its Initial packets.
// It returns false on the client, and once the handshake is complete.
// It also returns false if this endpoint selected the same connection ID for the connection: After a Retry with a
// zero-length Source Connection ID, all packets sent by the client have a zero-length Destination Connection ID.
func (m *connIDGenerator) IsInitialClientDestConnID(id protocol.ConnectionID) bool {
	return m.initialClientDestConnID.Valid() && m.initialClientDestConnID == id && m.path0.active[0] != id
}

func (m *connIDGenerator) RemoveRetiredConnIDs(now monotime.Time) {
	if len(m.connIDsToRetire) == 0 {
		return
	}
	for _, c := range m.connIDsToRetire {
		if c.t.After(now) {
			break
		}
		m.connRunners.RemoveConnectionID(c.connID)
		delete(m.pathOf, c.connID)
		m.connIDsToRetire = m.connIDsToRetire[1:]
	}
}

func (m *connIDGenerator) RemoveAll() {
	if m.initialClientDestConnID.Valid() {
		m.connRunners.RemoveConnectionID(m.initialClientDestConnID)
	}
	for _, connID := range m.path0.active {
		m.connRunners.RemoveConnectionID(connID)
	}
	for _, p := range m.paths {
		for _, connID := range p.active {
			m.connRunners.RemoveConnectionID(connID)
		}
	}
	for _, c := range m.connIDsToRetire {
		m.connRunners.RemoveConnectionID(c.connID)
	}
	clear(m.pathOf)
}

func (m *connIDGenerator) ReplaceWithClosed(connClose []byte, expiry time.Duration) {
	m.connRunners.ReplaceWithClosed(m.allConnIDs(), connClose, expiry)
}

// allConnIDs returns all connection IDs that are active or about to be retired.
func (m *connIDGenerator) allConnIDs() []protocol.ConnectionID {
	connIDs := make([]protocol.ConnectionID, 0, len(m.pathOf))
	if m.initialClientDestConnID.Valid() {
		connIDs = append(connIDs, m.initialClientDestConnID)
	}
	for _, connID := range m.path0.active {
		connIDs = append(connIDs, connID)
	}
	for _, p := range m.paths {
		for _, connID := range p.active {
			connIDs = append(connIDs, connID)
		}
	}
	for _, c := range m.connIDsToRetire {
		connIDs = append(connIDs, c.connID)
	}
	return connIDs
}

// Handler returns the pathReceiver that the connection IDs are registered with on the transport.
func (m *connIDGenerator) Handler(runner connRunner) (*pathReceiver, bool) {
	h, ok := m.connRunners[runner].(*pathReceiver)
	return h, ok
}

// AddConnRunner registers all connection IDs with the packetHandler on the transport.
// It returns false if the transport was already added.
func (m *connIDGenerator) AddConnRunner(runner connRunner, h packetHandler) bool {
	// The transport might have already been added earlier.
	// This happens for every PATH_CHALLENGE sent on the transport after the first one (including retransmissions),
	// and if the application migrates back to an old path.
	if _, ok := m.connRunners[runner]; ok {
		return false
	}
	m.connRunners[runner] = h
	if m.initialClientDestConnID.Valid() {
		runner.Add(m.initialClientDestConnID, h)
	}
	for _, connID := range m.path0.active {
		runner.Add(connID, h)
	}
	for _, p := range m.paths {
		for _, connID := range p.active {
			runner.Add(connID, h)
		}
	}
	return true
}

type connIDGeneratorNewConnIDHandler connIDGenerator

var _ ackhandler.FrameHandler = &connIDGeneratorNewConnIDHandler{}

func (m *connIDGeneratorNewConnIDHandler) OnAcked(wire.Frame) {}

// OnLost queues the frame for retransmission.
// If the peer already retired the connection ID, it received the frame, and nothing is queued.
// Nothing is queued for a path that was removed either.
func (m *connIDGeneratorNewConnIDHandler) OnLost(f wire.Frame) {
	id, seq := newConnIDFrameSequenceNumber(f)
	p := (*connIDGenerator)(m).path(id)
	if p == nil {
		return
	}
	if _, ok := p.active[seq]; ok {
		m.newConnIDQueue = append(m.newConnIDQueue, f)
		m.retransmissionQueued = true
	}
}
