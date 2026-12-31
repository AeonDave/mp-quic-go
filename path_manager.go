package quic

import (
	"crypto/rand"
	"net"
	"net/netip"
	"slices"
	"time"

	"github.com/AeonDave/mp-quic-go/internal/ackhandler"
	"github.com/AeonDave/mp-quic-go/internal/monotime"
	"github.com/AeonDave/mp-quic-go/internal/protocol"
	"github.com/AeonDave/mp-quic-go/internal/udp"
	"github.com/AeonDave/mp-quic-go/internal/utils"
	"github.com/AeonDave/mp-quic-go/internal/wire"
)

type pathID int64

const invalidPathID pathID = -1

// Maximum number of paths to keep track of.
// If the peer probes another path (before the pathTimeout of an existing path expires),
// this probing attempt is ignored.
const maxPaths = 3

// If no packet is received for a path for pathTimeout,
// the path can be evicted when the peer probes another path.
// This prevents an attacker from churning through paths by duplicating packets and
// sending them with spoofed source addresses.
const pathTimeout = 5 * time.Second

// add generates a new PATH_CHALLENGE that is sent now.
func (c *pathChallenges) add(now monotime.Time, pto time.Duration) [8]byte {
	var data [8]byte
	rand.Read(data[:])
	c.nextProbe = now.Add(pto << len(c.sent))
	c.sent = append(c.sent, sentChallenge{data: data})
	return data
}

type path struct {
	id   pathID
	addr net.Addr
	// The local address that the packets were received on, if the server distinguishes local addresses,
	// see HandlePacketOnLocalAddr.
	local netip.Addr
	// the packet info used to send packets on this path
	info           udp.PacketInfo
	lastPacketTime monotime.Time
	challenges     pathChallenges
	// The peer's address was validated. The anti-amplification limit doesn't apply anymore.
	addrValidated bool
	// A PATH_CHALLENGE needs to be sent in a datagram of at least 1200 bytes, see PopDueChallenge.
	challengeDue bool
	// This is the previously active path, see AddPreviousPath.
	previous       bool
	validated      bool
	rcvdNonProbing bool
}

type pathManager struct {
	nextPathID pathID
	// ordered by lastPacketTime, with the most recently used path at the end
	paths []*path

	getConnID    func(pathID) (_ protocol.ConnectionID, ok bool)
	retireConnID func(pathID)
	pto          func() time.Duration

	logger utils.Logger
}

func newPathManager(
	getConnID func(pathID) (_ protocol.ConnectionID, ok bool),
	retireConnID func(pathID),
	pto func() time.Duration,
	logger utils.Logger,
) *pathManager {
	return &pathManager{
		paths:        make([]*path, 0, maxPaths+1),
		getConnID:    getConnID,
		retireConnID: retireConnID,
		pto:          pto,
		logger:       logger,
	}
}

// Returns a path challenge frame if one should be sent.
// May return nil.
// The path is created if GetOrCreatePath was not called for it before.
func (pm *pathManager) HandlePacket(
	remoteAddr net.Addr,
	t monotime.Time,
	pathChallenge *wire.PathChallengeFrame, // may be nil if the packet didn't contain a PATH_CHALLENGE
	isNonProbing bool,
) (_ protocol.ConnectionID, _ []ackhandler.Frame, shouldSwitch bool) {
	return pm.HandlePacketOnLocalAddr(remoteAddr, netip.Addr{}, udp.PacketInfo{}, t, pathChallenge, isNonProbing)
}

// HandlePacketOnLocalAddr is HandlePacket for a server that distinguishes the local addresses that packets are
// received on: the paths to the same remote address from different local addresses are different paths.
// A server with a preferred address uses it for the packets received on the preferred address (section 9.6 of
// RFC 9000), and the invalid address for all other packets.
// info is the packet info of the packet, which is used to send packets on a new path.
// If the path is not validated yet, the packet can trigger another PATH_CHALLENGE, see pathChallenges.
func (pm *pathManager) HandlePacketOnLocalAddr(
	remoteAddr net.Addr,
	local netip.Addr,
	info udp.PacketInfo,
	t monotime.Time,
	pathChallenge *wire.PathChallengeFrame, // may be nil if the packet didn't contain a PATH_CHALLENGE
	isNonProbing bool,
) (_ protocol.ConnectionID, _ []ackhandler.Frame, shouldSwitch bool) {
	id, _, ok := pm.GetOrCreatePathOnLocalAddr(remoteAddr, local, info, t)
	if !ok {
		return protocol.ConnectionID{}, nil, false
	}
	idx := slices.IndexFunc(pm.paths, func(p *path) bool { return p.id == id })
	p := pm.paths[idx]
	p.lastPacketTime = t
	if isNonProbing {
		p.rcvdNonProbing = true
	}
	if pm.logger.Debug() {
		pm.logger.Debugf("received packet for path %s, validated: %t", remoteAddr, p.validated)
	}
	shouldSwitch = p.validated && p.rcvdNonProbing
	if idx != len(pm.paths)-1 {
		// move the path to the end of the list
		pm.paths = slices.Delete(pm.paths, idx, idx+1)
		pm.paths = append(pm.paths, p)
	}
	// Nothing to send:
	// * the packet didn't contain a PATH_CHALLENGE, and
	// * the path does not need a probe (already validated, or still inside the backoff).
	// A PATH_CHALLENGE that is due is sent by PopDueChallenge.
	isFirstChallenge := len(p.challenges.sent) == 0
	sendChallenge := !p.validated && !p.challengeDue && (isFirstChallenge || p.challenges.retryDue(t))
	if pathChallenge == nil && !sendChallenge {
		return protocol.ConnectionID{}, nil, shouldSwitch
	}

	// If no connection ID is available, the next packet received on the path triggers the PATH_CHALLENGE.
	connID, ok := pm.getConnID(p.id)
	if !ok {
		pm.logger.Debugf("skipping validation of new path %s since no connection ID is available", remoteAddr)
		return protocol.ConnectionID{}, nil, shouldSwitch
	}

	frames := make([]ackhandler.Frame, 0, 2)
	// Probe an unvalidated path with a new PATH_CHALLENGE, see pathChallenges.
	if sendChallenge {
		if isFirstChallenge {
			pm.logger.Debugf("enqueueing PATH_CHALLENGE for new path %s", remoteAddr)
		} else {
			pm.logger.Debugf("enqueueing another PATH_CHALLENGE for path %s", remoteAddr)
		}
		frames = append(frames, ackhandler.Frame{
			Frame:   &wire.PathChallengeFrame{Data: p.challenges.add(t, pm.pto())},
			Handler: (*pathManagerAckHandler)(pm),
		})
	}
	if pathChallenge != nil {
		frames = append(frames, ackhandler.Frame{
			Frame:   &wire.PathResponseFrame{Data: pathChallenge.Data},
			Handler: emptyHandler{},
		})
	}
	return connID, frames, shouldSwitch
}

// GetOrCreatePath returns the ID of the path for the remote address, creating the path if necessary.
// It returns false if the path limit is reached.
func (pm *pathManager) GetOrCreatePath(remoteAddr net.Addr, t monotime.Time) (_ pathID, isNew, ok bool) {
	return pm.GetOrCreatePathOnLocalAddr(remoteAddr, netip.Addr{}, udp.PacketInfo{}, t)
}

// GetOrCreatePathOnLocalAddr is GetOrCreatePath for a server that distinguishes local addresses,
// see HandlePacketOnLocalAddr.
func (pm *pathManager) GetOrCreatePathOnLocalAddr(
	remoteAddr net.Addr,
	local netip.Addr,
	info udp.PacketInfo,
	t monotime.Time,
) (_ pathID, isNew, ok bool) {
	if id, ok := pm.PathID(remoteAddr, local); ok {
		return id, false, true
	}

	// new path while already at maxPaths
	if len(pm.paths) >= maxPaths {
		// ignore it if the oldest path received a packet within pathTimeout
		if pm.paths[0].lastPacketTime.Add(pathTimeout).After(t) {
			if pm.logger.Debug() {
				pm.logger.Debugf("received packet for previously unseen path %s, but already have %d paths", remoteAddr, len(pm.paths))
			}
			return invalidPathID, false, false
		}
		// evict the oldest path, if the last packet was received more than pathTimeout ago
		pm.retireConnID(pm.paths[0].id)
		pm.paths = pm.paths[1:]
	}

	p := &path{
		id:             pm.nextPathID,
		addr:           remoteAddr,
		local:          local,
		info:           info,
		lastPacketTime: t,
	}
	pm.nextPathID++
	pm.paths = append(pm.paths, p)
	return p.id, true, true
}

func (pm *pathManager) HandlePathResponseFrame(f *wire.PathResponseFrame) {
	for _, p := range pm.paths {
		// A response to any of the PATH_CHALLENGEs sent on the path validates the path.
		challenge := p.challenges.get(f.Data)
		if challenge == nil {
			continue
		}
		p.addrValidated = true
		notExpanded := challenge.notExpanded
		p.challenges.reset()
		if notExpanded {
			// Section 8.2.1 of RFC 9000: a second path validation, using a PATH_CHALLENGE in a datagram
			// of at least 1200 bytes, validates the path MTU.
			p.challengeDue = true
			pm.logger.Debugf("address %s validated, validating the path MTU", p.addr)
			break
		}
		// path validated
		p.validated = true
		pm.logger.Debugf("path %s validated", p.addr)
		break
	}
}

// SwitchToPath is called when the connection switches to a new path
func (pm *pathManager) SwitchToPath(addr net.Addr) {
	pm.SwitchToPathOnLocalAddr(addr, netip.Addr{})
}

// SwitchToPathOnLocalAddr is SwitchToPath for a server that distinguishes local addresses,
// see HandlePacketOnLocalAddr.
// It returns the ID of the path, which identifies the connection ID used for it.
func (pm *pathManager) SwitchToPathOnLocalAddr(addr net.Addr, local netip.Addr) (_ pathID, ok bool) {
	id := invalidPathID
	// retire all other paths
	for _, path := range pm.paths {
		if addrsEqual(path.addr, addr) && path.local == local {
			pm.logger.Debugf("switching to path %d (%s)", path.id, addr)
			id = path.id
			continue
		}
		pm.retireConnID(path.id)
	}
	clear(pm.paths)
	pm.paths = pm.paths[:0]
	return id, id != invalidPathID
}

func addrsEqual(addr1, addr2 net.Addr) bool {
	if addr1 == nil || addr2 == nil {
		return false
	}
	a1, ok1 := addr1.(*net.UDPAddr)
	a2, ok2 := addr2.(*net.UDPAddr)
	if ok1 && ok2 {
		return a1.IP.Equal(a2.IP) && a1.Port == a2.Port
	}
	return addr1.String() == addr2.String()
}
