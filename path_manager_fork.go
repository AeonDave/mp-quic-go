package quic

import (
	"net"
	"net/netip"
	"slices"

	"github.com/AeonDave/mp-quic-go/internal/ackhandler"
	"github.com/AeonDave/mp-quic-go/internal/monotime"
	"github.com/AeonDave/mp-quic-go/internal/protocol"
	"github.com/AeonDave/mp-quic-go/internal/udp"
	"github.com/AeonDave/mp-quic-go/internal/wire"
)

// A sentChallenge is a PATH_CHALLENGE frame sent to validate a path (or a 4-tuple, see tupleManager).
type sentChallenge struct {
	data [8]byte
	// The datagram containing the PATH_CHALLENGE couldn't be expanded to 1200 bytes, because of the
	// anti-amplification limit. Its PATH_RESPONSE only validates the peer's address, not the path MTU
	// (section 8.2.1 of RFC 9000).
	notExpanded bool
}

// pathChallenges are the PATH_CHALLENGE frames sent to validate a path.
// The peer might not respond to a PATH_CHALLENGE, e.g. if it doesn't have an unused connection ID because a
// NEW_CONNECTION_ID frame was lost, or the PATH_RESPONSE might be lost, while the packet containing the
// PATH_CHALLENGE was acknowledged.
// Therefore, another PATH_CHALLENGE is sent when a packet is received on the path, ignoring ACKs and loss,
// until a PATH_RESPONSE to any of them arrives.
// PATH_CHALLENGEs are not sent more frequently than an Initial packet would be: after a PTO, with exponential backoff
// (sections 8.2.1 and 9.4 of RFC 9000).
type pathChallenges struct {
	// The most recent one is at the end. The length is implicitly limited by the exponential backoff.
	sent      []sentChallenge
	nextProbe monotime.Time
}

// get returns the PATH_CHALLENGE with this data, or nil.
func (c *pathChallenges) get(data [8]byte) *sentChallenge {
	for i := range c.sent {
		if c.sent[i].data == data {
			return &c.sent[i]
		}
	}
	return nil
}

func (c *pathChallenges) isLast(data [8]byte) bool {
	return len(c.sent) > 0 && c.sent[len(c.sent)-1].data == data
}

func (c *pathChallenges) reset() {
	c.sent = c.sent[:0]
}

// retryDue says if another PATH_CHALLENGE should be sent now.
func (c *pathChallenges) retryDue(now monotime.Time) bool {
	return len(c.sent) > 0 && !now.Before(c.nextProbe)
}

// PathID returns the ID of an existing path, see HandlePacketOnLocalAddr.
func (pm *pathManager) PathID(remoteAddr net.Addr, local netip.Addr) (_ pathID, ok bool) {
	for _, p := range pm.paths {
		if addrsEqual(p.addr, remoteAddr) && p.local == local {
			return p.id, true
		}
	}
	return invalidPathID, false
}

// ChallengeNotExpanded is called when the datagram containing the PATH_CHALLENGE frame couldn't be expanded
// to 1200 bytes, because of the anti-amplification limit (section 8.2.1 of RFC 9000).
// Once the peer's address is validated, another PATH_CHALLENGE is sent in an expanded datagram (see PopDueChallenge),
// and the path is only validated once the response to that PATH_CHALLENGE is received.
func (pm *pathManager) ChallengeNotExpanded(data [8]byte) {
	for _, p := range pm.paths {
		if challenge := p.challenges.get(data); challenge != nil {
			challenge.notExpanded = true
			return
		}
	}
}

// AddrValidated says if the peer's address of a path was validated, see HandlePacketOnLocalAddr.
// Packets sent to a validated address are not limited by the anti-amplification limit.
func (pm *pathManager) AddrValidated(remoteAddr net.Addr, local netip.Addr) bool {
	for _, p := range pm.paths {
		if addrsEqual(p.addr, remoteAddr) && p.local == local {
			return p.addrValidated
		}
	}
	return false
}

// AddPreviousPath is called after the connection switched to a new path (see SwitchToPathOnLocalAddr),
// which removed all other paths. The previously active path is validated (section 9.3.3 of RFC 9000),
// see PopDueChallenge. If the validation succeeds, a non-probing packet received on that path makes the connection
// switch back to it.
// It returns the ID of the path, which identifies the connection ID used for it.
func (pm *pathManager) AddPreviousPath(addr net.Addr, local netip.Addr, info udp.PacketInfo, t monotime.Time) pathID {
	p := &path{
		id:             pm.nextPathID,
		addr:           addr,
		local:          local,
		info:           info,
		lastPacketTime: t,
		// The address was validated before.
		addrValidated: true,
		challengeDue:  true,
		previous:      true,
	}
	pm.nextPathID++
	pm.paths = append(pm.paths, p)
	return p.id
}

// ForgetNonProbing is called when a non-probing packet with a higher packet number than all those before was received,
// on any path. The connection doesn't switch to a path because of the non-probing packets received on it before.
func (pm *pathManager) ForgetNonProbing() {
	for _, p := range pm.paths {
		p.rcvdNonProbing = false
	}
}

// PopDueChallenge returns a PATH_CHALLENGE frame that needs to be sent on a path whose peer address was validated,
// together with the connection ID, the remote address and the packet info used for that path:
// the second PATH_CHALLENGE that validates the path MTU (see ChallengeNotExpanded), or the PATH_CHALLENGE that
// validates the previously active path (see AddPreviousPath).
// The datagram containing the frame needs to be expanded to at least 1200 bytes.
// Paths that no connection ID is available for are removed.
func (pm *pathManager) PopDueChallenge(now monotime.Time) (_ protocol.ConnectionID, _ net.Addr, _ udp.PacketInfo, _ ackhandler.Frame, ok bool) {
	for i := 0; i < len(pm.paths); i++ {
		p := pm.paths[i]
		if !p.challengeDue {
			continue
		}
		p.challengeDue = false
		connID, ok := pm.getConnID(p.id)
		if !ok {
			pm.logger.Debugf("skipping validation of path %s since no connection ID is available", p.addr)
			pm.paths = slices.Delete(pm.paths, i, i+1)
			pm.retireConnID(p.id)
			i--
			continue
		}
		f := ackhandler.Frame{
			Frame:   &wire.PathChallengeFrame{Data: p.challenges.add(now, pm.pto())},
			Handler: (*pathManagerAckHandler)(pm),
		}
		return connID, p.addr, p.info, f, true
	}
	return protocol.ConnectionID{}, nil, udp.PacketInfo{}, ackhandler.Frame{}, false
}

type pathManagerAckHandler pathManager

var _ ackhandler.FrameHandler = &pathManagerAckHandler{}

// Acknowledging the frame doesn't validate the path, only receiving the PATH_RESPONSE does.
// If the PATH_RESPONSE is lost, another PATH_CHALLENGE is sent, see pathChallenges.
func (pm *pathManagerAckHandler) OnAcked(f wire.Frame) {}

// Losing the frame doesn't remove a path that the peer probed, and doesn't reset the backoff.
// Only the previously active path is forgotten. The peer most likely can't use it anymore,
// and it would otherwise use up a connection ID until the next migration.
func (pm *pathManagerAckHandler) OnLost(f wire.Frame) {
	pc, ok := f.(*wire.PathChallengeFrame)
	if !ok {
		return
	}
	for i, path := range pm.paths {
		// A response to an earlier PATH_CHALLENGE can still be received.
		if path.previous && path.challenges.isLast(pc.Data) {
			pm.paths = slices.Delete(pm.paths, i, i+1)
			pm.retireConnID(path.id)
			break
		}
	}
}
