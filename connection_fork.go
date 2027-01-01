package quic

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/AeonDave/mp-quic-go/internal/ackhandler"
	"github.com/AeonDave/mp-quic-go/internal/handshake"
	"github.com/AeonDave/mp-quic-go/internal/monotime"
	"github.com/AeonDave/mp-quic-go/internal/protocol"
	"github.com/AeonDave/mp-quic-go/internal/qerr"
	"github.com/AeonDave/mp-quic-go/internal/udp"
	"github.com/AeonDave/mp-quic-go/internal/utils"
	"github.com/AeonDave/mp-quic-go/internal/wire"
	"github.com/AeonDave/mp-quic-go/qlog"
	"github.com/AeonDave/mp-quic-go/quicvarint"
)

// connExtension is the state that this module adds to the Conn.
type connExtension struct {
	// Only set for the server: the length of the destination connection ID of the client's Initial packets
	// that carry the ClientHello. After a Retry, this is the source connection ID of the Retry.
	clientDestConnIDLen int
	// The client's Chosen Version, i.e. the version of the client's first flight. It is never modified.
	// Conn.version is the version in use: after compatible version negotiation (RFC 9368), the Negotiated Version.
	chosenVersion protocol.Version
	// Only set for the client: the versions that the client's first flight is compatible with,
	// other than the Chosen Version. The server can switch to one of them (compatible version negotiation).
	compatibleVersions []protocol.Version
	// Only used by the client: is the Negotiated Version known?
	knowsNegotiatedVersion bool

	multipathController         MultipathController
	multipathObserver           MultipathObserver
	extensionFrameHandler       ExtensionFrameHandler
	multipathDuplicationPolicy  *MultipathDuplicationPolicy
	multipathReinjectionManager *MultipathReinjectionManager
	// the paths that the next packets carrying retransmissions are sent on, see handlePendingReinjections
	reinjectionPathQueue   []protocol.PathID
	reinjectionQueueCounts map[protocol.PathID]int
	// the local addresses that paths were opened from, see maybeOpenAutoPaths
	autoPathsStarted bool
	autoAddedPaths   map[string]bool
	// the addresses advertised by the server that paths were opened to, see maybeOpenPathToAdvertisedAddr
	autoAdvertisedPaths map[netip.AddrPort]bool
	// the number of paths opened automatically, limited by Config.MaxPaths
	autoPathsOpened int
	// the controller set in the Config is used by this connection, and needs to be released when it's closed
	releaseMultipathControllerOnClose bool
	// passed to the multipath controller in the PathSelectionContext, set when IETF Multipath QUIC becomes active
	pathCongestionFunc func(PathID) (ByteCount, ByteCount, bool)
	// the local IP that the peer sends packets to on the primary path
	primaryLocalIP net.IP
	// The address that the peer used during the handshake.
	// For the client, it is the server address the connection was dialed to.
	peerHandshakeAddr net.Addr
	// the Transport used for the handshake (client only)
	handshakeTransport *Transport
	// If the client dialed an unspecified IP address (e.g. 0.0.0.0 or ::), the operating system chooses the
	// address that the packets are sent to, usually a loopback address. This is the source address of the first
	// packet received from the server that was processed, see isKnownServerAddr0.
	unspecifiedServerAddr net.Addr

	// Did we advertise the initial_max_path_id transport parameter of IETF Multipath QUIC?
	advertisedMultipath bool
	// The state of IETF Multipath QUIC. Only set if both endpoints advertised the extension.
	mp *multipathState
	// Did we advertise the add_address transport parameter of the address advertisement extension?
	advertisedAddAddress bool
	// The state of the address advertisement extension. Only set if both endpoints advertised the extension,
	// and IETF Multipath QUIC is used.
	addrAdv *addressAdvertisement
	// The address_discovery transport parameter we sent.
	advertisedAddressDiscovery wire.AddressDiscoveryMode
	// The state of QUIC Address Discovery. Only set if OBSERVED_ADDRESS frames are sent or received.
	addrDisc *addressDiscovery
	// errors that occurred when sending on the sendConn of a path of IETF Multipath QUIC
	pathWriteErrorsMx sync.Mutex
	pathWriteErrors   []pathWriteError
	// The path that LocalAddr, RemoteAddr and ConnectionStats refer to: path 0, until path 0 was abandoned
	// (IETF Multipath QUIC), or until the client switched to a new path (RFC 9000 connection migration).
	// It is set when the run loop starts. They refer to c.conn and c.rttStats as long as it is nil.
	primaryPath atomic.Pointer[primaryPath]
	// the paths returned by Paths (IETF Multipath QUIC)
	mpPaths atomic.Pointer[[]PathInfo]

	// The preferred address sent by the server (section 9.6 of RFC 9000), nil if none was sent.
	prefAddr *preferredAddrServer
	// The client's migration to the server's preferred address, nil if the client doesn't migrate.
	prefAddrMigration *preferredAddrMigration
	// The client migrated to the server's preferred address.
	migratedToPreferredAddr atomic.Bool

	// The largest packet number of the non-probing 1-RTT packets received (RFC 9000 connection migration, server only),
	// see probeClientPath.
	largestRcvdNonProbing protocol.PacketNumber

	// connection IDs provided by the peer for all paths, path 0 is the connIDManager
	peerConnIDs *pathConnIDManagers
	// registers the peer's stateless reset tokens with the Transports that the connection receives packets on
	resetTokenRunners *resetTokenRunners
	// receiver is the pathReceiver for the Transport that the connection was dialed or accepted on.
	receiver *pathReceiver
	// When the connection started processing the packets taken from the queue of received packets, see ackTime.
	// It is zero while processing packets that were queued because their keys weren't available yet.
	processingStartTime monotime.Time
}

// initExtension initializes the connExtension. The constructors call it right after creating the connIDManager:
// preSetup already uses the peerConnIDs, and the token store the chosenVersion.
// r is the pathReceiver for the Transport that the connection was dialed or accepted on.
// clientDestConnID is empty for the client.
func (c *Conn) initExtension(runner connRunner, r *pathReceiver, clientDestConnID protocol.ConnectionID) {
	c.receiver = r
	c.chosenVersion = c.version
	c.clientDestConnIDLen = clientDestConnID.Len()
	if c.perspective == protocol.PerspectiveClient {
		c.peerHandshakeAddr = c.conn.RemoteAddr()
		if tr, ok := runner.(*packetHandlerMap); ok {
			c.handshakeTransport = (*Transport)(tr)
		}
	}
	// The reset tokens need to be registered with all Transports, and not only with the runner.
	c.resetTokenRunners = newResetTokenRunners(runner, r)
	c.connIDManager.addStatelessResetToken = c.resetTokenRunners.AddResetToken
	c.connIDManager.removeStatelessResetToken = c.resetTokenRunners.RemoveResetToken
	c.peerConnIDs = newPathConnIDManagers(c.connIDManager)
	c.setupMultipath()
}

// extendTransportParameters adds the transport parameters of the extensions.
// The constructors call it before the parameters are logged and passed to the crypto setup.
// For the server, destConnID is the client's source connection ID. preferredAddr is nil for the client.
func (c *Conn) extendTransportParameters(params *wire.TransportParameters, srcConnID, destConnID protocol.ConnectionID, preferredAddr *serverPreferredAddr) {
	params.GreaseQUICBit = c.config.EnableQUICBitGreasing
	// The Available Versions of the server are its Fully Deployed Versions, those of the client are the versions that
	// its first flight is compatible with (section 3 of RFC 9368).
	if c.perspective == protocol.PerspectiveClient {
		params.VersionInformation.AvailableVersions = protocol.CompatibleVersions(c.config.Versions, c.chosenVersion)
		for _, v := range params.VersionInformation.AvailableVersions {
			if v != c.chosenVersion {
				c.compatibleVersions = append(c.compatibleVersions, v)
			}
		}
	}
	c.maybeAdvertiseMultipath(params, srcConnID, destConnID)
	c.maybeAdvertiseAddressAdvertisement(params)
	c.maybeAdvertiseAddressDiscovery(params)
	if c.perspective == protocol.PerspectiveServer {
		c.maybeAdvertisePreferredAddress(params, preferredAddr)
	}
}

// extendPacking configures the packer and the unpacker. The constructors call it once both were created.
func (c *Conn) extendPacking() {
	if c.perspective == protocol.PerspectiveServer {
		c.packer.SetAmplificationBudget(c.sentPacketHandler.AmplificationBudgetForPath)
	} else {
		c.packer.Set0RTTVersion(c.chosenVersion)
	}
	if c.config.EnableQUICBitGreasing {
		c.unpacker.AllowGreasedQUICBit()
	}
}

// useTicketFor0RTT returns the function that the server's crypto setup calls when a client uses a session ticket for
// 0-RTT. Without a cache, 0-RTT is rejected.
func useTicketFor0RTT(cache ZeroRTTReplayCache) func(handshake.SessionTicketID, time.Time) bool {
	if cache == nil {
		return nil
	}
	return cache.UseTicket
}

// isPotentialStatelessReset says if the first byte of a packet is the first byte of a stateless reset:
// a short header packet with the QUIC Bit set. If the grease_quic_bit transport parameter was sent,
// the peer might also set the QUIC Bit to 0 (section 3 of RFC 9287).
func (c *Conn) isPotentialStatelessReset(firstByte byte) bool {
	if c.config.EnableQUICBitGreasing {
		return !wire.IsLongHeaderPacket(firstByte)
	}
	return firstByte&0b11000000 == 0b01000000
}

// acceptsGreasedQUICBit says if the connection accepts packets with the QUIC Bit set to 0,
// since it sent the grease_quic_bit transport parameter (RFC 9287).
func (c *Conn) acceptsGreasedQUICBit() bool {
	return c.config.EnableQUICBitGreasing
}

var _ greasedQUICBitAcceptor = &Conn{}

// supportsMultipath says if IETF Multipath QUIC was negotiated.
// supportsMultipath, multipathActive and lastReceivedPathID are the only access of connection.go to Conn.mp, and don't
// lock: only the run loop and ConnectionState, which holds the connStateMutex, may call supportsMultipath.
func (c *Conn) supportsMultipath() bool {
	return c.mp != nil
}

// multipathActive says if IETF Multipath QUIC is used: it was negotiated, and the handshake completed.
// It must only be called on the run loop.
func (c *Conn) multipathActive() bool {
	return c.mp != nil && c.mp.active
}

// lastReceivedPathID returns the path that the last 1-RTT packet was received on, path 0 without IETF Multipath QUIC.
// It must only be called on the run loop.
func (c *Conn) lastReceivedPathID() protocol.PathID {
	if c.mp == nil {
		return 0
	}
	return c.mp.lastRcvdPathID
}

// ackTime returns the time that the ACK Delay of the acknowledgment of a packet received at rcvTime is measured from.
// Only delays that the endpoint controls are included (section 13.2.5 of RFC 9000). The time that the packet spent
// in the queue of received packets, before the connection started processing it, is part of the path's RTT.
// For packets that were queued because their keys weren't available yet, the buffering delay is included,
// since it can be large and is likely to be non-repeating.
func (c *Conn) ackTime(rcvTime monotime.Time) monotime.Time {
	if c.processingStartTime.After(rcvTime) {
		return c.processingStartTime
	}
	return rcvTime
}

// allowExtensionFrames passes frames of unknown types to the ExtensionFrameHandler, if one is configured.
// It is called once the frame parser was created.
func (c *Conn) allowExtensionFrames() {
	if c.config.ExtensionFrameHandler != nil {
		c.extensionFrameHandler = c.config.ExtensionFrameHandler
		c.frameParser.AllowUnknownFrameTypes()
	}
}

// closeOnTooManyControlFrames closes the connection if too many control frames are queued.
// It returns true if it did.
func (c *Conn) closeOnTooManyControlFrames() bool {
	if !c.framer.QueuedTooManyControlFrames() {
		return false
	}
	c.setCloseError(&closeError{err: &qerr.TransportError{ErrorCode: InternalError}})
	return true
}

// destroyOnError destroys the connection if err is not nil. It returns true if it did.
func (c *Conn) destroyOnError(err error) bool {
	if err == nil {
		return false
	}
	c.destroyImpl(err)
	return true
}

// newSendingCloseError returns the closeError for an error that occurred when sending packets.
// No more packets are sent once the packet numbers are exhausted (section 12.3 of RFC 9000), or the
// confidentiality limit of the AEAD was reached (section 6.6 of RFC 9001), not even a CONNECTION_CLOSE.
func newSendingCloseError(err error) *closeError {
	immediate := errors.Is(err, errPacketNumbersExhausted) || errors.Is(err, handshake.ErrConfidentialityLimitReached)
	return &closeError{err: err, immediate: immediate}
}

// handleReceivedPackets calls handlePackets, and records when the connection started processing the packets, see ackTime.
func (c *Conn) handleReceivedPackets() (wasProcessed bool, _ error) {
	if c.receivedPackets.Empty() {
		return false, nil
	}

	c.processingStartTime = monotime.Now()
	defer func() { c.processingStartTime = 0 }()
	return c.handlePackets()
}

// extendConnectionState sets the fields of the ConnectionState that only depend on this endpoint's configuration and the
// negotiated extensions. The caller holds the connStateMutex.
func (c *Conn) extendConnectionState() {
	c.connState.SupportsQUICBitGreasing.Local = c.config.EnableQUICBitGreasing
	c.connState.SupportsMultipath = c.supportsMultipath()
	c.connState.SupportsAddressAdvertisement = c.addressAdvertisementState() != nil
	if a := c.addressDiscoveryState(); a != nil {
		c.connState.SupportsAddressDiscovery.Send = a.send
		c.connState.SupportsAddressDiscovery.Receive = a.receive
	}
}

// primaryPathStats returns the RTT statistics and the congestion window that ConnectionStats reports.
// With IETF Multipath QUIC, they are those of the primary path.
// The congestion window of the primary path is 0 until multipath is active.
func (c *Conn) primaryPathStats() (_ *utils.RTTStats, congestionWindow uint64) {
	congestionWindow = c.connStats.PrimaryPathCongestionWindow.Load()
	if congestionWindow == 0 {
		congestionWindow = c.connStats.CongestionWindow.Load()
	}
	return c.primaryRTTStats(), congestionWindow
}

// pathValidationDeadline returns the earliest of deadline and the times when the next event of IETF Multipath QUIC, or of
// the client's migration to the preferred address, is due.
// It applies even if sending is blocked: path validation packets are not limited by congestion control.
func (c *Conn) pathValidationDeadline(deadline monotime.Time) monotime.Time {
	if c.mp != nil {
		if t := c.mp.nextTimeout(); !t.IsZero() && t.Before(deadline) {
			deadline = t
		}
	}
	if t := c.prefAddrMigration.timeout(); !t.IsZero() && t.Before(deadline) {
		deadline = t
	}
	return deadline
}

// restartPreferredAddrValidation is called when the client switched to a new local address.
// If the server's preferred address is being validated, it is validated again from that address
// (section 9.6.3 of RFC 9000).
func (c *Conn) restartPreferredAddrValidation(now monotime.Time) {
	if c.prefAddrMigration.validating() {
		c.startPreferredAddrValidation(now)
	}
}

// setHandshakeComplete informs the managers of the connection IDs that the handshake completed,
// and activates IETF Multipath QUIC if it was negotiated.
func (c *Conn) setHandshakeComplete(now monotime.Time) error {
	// The client only switches to a connection ID provided in a NEW_CONNECTION_ID frame once the handshake is
	// confirmed, i.e. once it stopped sending Initial and Handshake packets. Some servers drop long header packets
	// that don't use the connection ID chosen during the handshake.
	if c.perspective == protocol.PerspectiveServer {
		c.connIDManager.SetHandshakeComplete()
	}
	c.connIDGenerator.SetHandshakeComplete(now.Add(3 * c.maxPTO(false)))
	if c.mp == nil {
		return nil
	}
	return c.activateMultipath()
}

// handshakeValidatedClientAddr is called when the handshake completes, which validates the client's address
// (server only). IETF Multipath QUIC needs to know the validated addresses.
func (c *Conn) handshakeValidatedClientAddr() {
	if c.mp != nil {
		c.mp.validatedClientAddrs = []net.Addr{c.conn.RemoteAddr()}
	}
}

// receivedDatagram is called for every datagram, before its packets are processed.
// It returns false if the datagram is dropped.
func (c *Conn) receivedDatagram(
	rp receivedPacket,
	datagramPayloadChecksum qlog.DatagramPayloadChecksum, // only for logging
) bool {
	// A client discards packets from unknown server addresses (section 9 of RFC 9000).
	// With IETF Multipath QUIC, every path has its own server address, see multipathReceivePathID.
	if c.perspective == protocol.PerspectiveClient && len(rp.data) > 0 &&
		(!c.multipathActive() || wire.IsLongHeaderPacket(rp.data[0])) &&
		!c.isKnownServerAddr0(rp.remoteAddr) {
		if c.qlogger != nil {
			c.qlogger.RecordEvent(qlog.PacketDropped{
				Raw:                     qlog.RawInfo{Length: int(rp.Size()), PayloadLength: qlog.OmitLength},
				DatagramPayloadChecksum: datagramPayloadChecksum,
				Trigger:                 qlog.PacketDropUnexpectedPacket,
			})
		}
		c.logger.Debugf("Dropping packet (%d bytes) from unknown server address %s.", rp.Size(), rp.remoteAddr)
		rp.buffer.Decrement()
		rp.buffer.MaybeRelease()
		return false
	}
	// With IETF Multipath QUIC, the bytes of a datagram starting with a 1-RTT packet count for the path
	// that the packet was received on, see handleShortHeaderPacket.
	if c.mp == nil || len(rp.data) == 0 || wire.IsLongHeaderPacket(rp.data[0]) {
		c.sentPacketHandler.ReceivedBytes(rp.Size(), rp.rcvTime)
	}
	if c.primaryLocalIP == nil && rp.info.Addr.IsValid() && !c.handshakeComplete {
		c.primaryLocalIP = rp.info.Addr.Unmap().AsSlice()
	}
	return true
}

// parseLongHeaderPacket parses a long header packet. It accepts packets with the QUIC Bit set to 0 if the
// grease_quic_bit transport parameter was sent (RFC 9287).
func (c *Conn) parseLongHeaderPacket(data []byte) (*wire.Header, []byte, []byte, error) {
	if c.config.EnableQUICBitGreasing {
		return wire.ParsePacketWithGreasedQUICBit(data)
	}
	return wire.ParsePacket(data)
}

// processedDatagram is called when all packets of a datagram were processed.
// wasProcessed says if any of them was processed successfully.
// If it returns an error, the buffer of the datagram was released.
func (c *Conn) processedDatagram(rp receivedPacket, wasProcessed bool) error {
	// Stateless resets are sent as short header packets (see handleShortHeaderPacket), but any datagram ending in
	// a valid stateless reset token is a stateless reset, since other QUIC versions might use a long header
	// (section 10.3 of RFC 9000). The check is skipped if a packet of the datagram was processed (section 10.3.1).
	if !wasProcessed && len(rp.data) >= protocol.MinReceivedStatelessResetSize && wire.IsLongHeaderPacket(rp.data[0]) {
		if c.peerConnIDs.IsActiveStatelessResetToken(protocol.StatelessResetToken(rp.data[len(rp.data)-16:])) {
			rp.buffer.MaybeRelease()
			return &StatelessResetError{}
		}
	}

	if wasProcessed && c.perspective == protocol.PerspectiveClient && c.unspecifiedServerAddr == nil {
		if addr, ok := c.peerHandshakeAddr.(*net.UDPAddr); ok && addr.IP.IsUnspecified() {
			c.unspecifiedServerAddr = rp.remoteAddr
		}
	}
	return nil
}

// isOnOtherPath says if a 1-RTT packet was received on a path other than the current path of an RFC 9000 connection
// (server only), and returns the local address that identifies the path.
// A server that sent a preferred address distinguishes the paths from the preferred address.
// With IETF Multipath QUIC, every path migrates on its own, see handleMultipathPacketOnPath.
func (c *Conn) isOnOtherPath(p receivedPacket) (local netip.Addr, _ bool) {
	local = c.prefAddr.localAddr(p.info)
	return local, c.perspective == protocol.PerspectiveServer && !c.multipathActive() &&
		(!addrsEqual(p.remoteAddr, c.conn.RemoteAddr()) || local != c.prefAddr.currentLocalAddr())
}

// handledOnPath responds to the PATH_CHALLENGE frames of a 1-RTT packet, unless the packet was received by the server of an
// RFC 9000 connection, and handles the migration of the paths of IETF Multipath QUIC.
// It returns false if this wasn't done: the caller handles RFC 9000 connection migration.
// fromPreferredAddr says if the packet was received from the server's preferred address while the client validated it.
// The server validates the path from that address at the same time.
func (c *Conn) handledOnPath(
	p receivedPacket,
	pn protocol.PacketNumber,
	id protocol.PathID,
	fromPreferredAddr bool,
	isNonProbing bool,
	pathChallenges []*wire.PathChallengeFrame,
) (bool, error) {
	if fromPreferredAddr {
		return true, c.respondOnPreferredAddrPath(pathChallenges, p.rcvTime)
	}
	// With IETF Multipath QUIC, every path migrates on its own (section 3.1.2 of draft-ietf-quic-multipath-21).
	if c.multipathActive() {
		return true, c.handleMultipathPacketOnPath(c.mp.paths[id], p, pn, isNonProbing, pathChallenges)
	}
	// In RFC 9000, only the client can migrate between paths.
	if c.perspective == protocol.PerspectiveClient {
		// A PATH_CHALLENGE received on a path that the client probes is answered on that path.
		if ok, err := c.respondOnProbedPath(p, pathChallenges); ok || err != nil {
			return true, err
		}
		c.queuePathResponses(id, pathChallenges)
		return true, nil
	}
	if isNonProbing && pn > c.largestRcvdNonProbing {
		c.largestRcvdNonProbing = pn
		if c.pathManager != nil {
			c.pathManager.ForgetNonProbing()
		}
	}
	return false, nil
}

// probeClientPath handles a packet that the server of an RFC 9000 connection received on a path other than the current one:
// it answers the PATH_CHALLENGE frames and validates the path.
// It says if the packet makes the server switch to the path.
func (c *Conn) probeClientPath(
	p receivedPacket,
	pn protocol.PacketNumber,
	local netip.Addr,
	isNonProbing bool,
	pathChallenges []*wire.PathChallengeFrame,
	datagramPayloadChecksum qlog.DatagramPayloadChecksum, // only for logging
) (shouldSwitchPath bool, _ error) {
	// The client uses the path that the highest-numbered non-probing packet was received on (section 9.3 of RFC 9000).
	// The path manager must not remember a reordered one: a probing packet received later, e.g. the PATH_RESPONSE that
	// validates the previous path, would switch the connection back.
	isNonProbing = isNonProbing && pn == c.largestRcvdNonProbing
	// The PATH_RESPONSE frames are sent in probe packets right away.
	// The anti-amplification limit applies until the client's address is validated (section 8 of RFC 9000):
	// the packets sent in response to this datagram share 3 times its size.
	// Once the address is validated, a datagram of at least 1200 bytes can be sent (section 8.2.2 of RFC 9000).
	// The limit still applies to larger datagrams: the address might have been validated a while ago, e.g. that of
	// the previous path, and might be spoofed by an attacker now.
	budget := amplificationFactor * p.Size()
	if c.pathManager.AddrValidated(p.remoteAddr, local) {
		budget = max(budget, protocol.MinInitialPacketSize)
	}
	var probeConnID protocol.ConnectionID
	var frames []ackhandler.Frame
	for i := 0; i == 0 || i < len(pathChallenges); i++ {
		var pathChallenge *wire.PathChallengeFrame
		if i < len(pathChallenges) {
			pathChallenge = pathChallenges[i]
		}
		connID, fs, switchPath := c.pathManager.HandlePacketOnLocalAddr(p.remoteAddr, local, p.info, p.rcvTime, pathChallenge, isNonProbing)
		shouldSwitchPath = shouldSwitchPath || switchPath
		if len(fs) > 0 {
			probeConnID = connID
			frames = append(frames, fs...)
		}
	}
	if len(frames) > 0 && c.canSendPathProbeFrames(0, frames) {
		frames = c.observedAddrProbeFrame(frames, 0, rfc9000ObservationTuple(nil, p.remoteAddr))
		if err := c.sendPathProbes(probeConnID, frames, p.remoteAddr, p.info, budget, p.rcvTime, datagramPayloadChecksum); err != nil {
			return false, err
		}
	}
	return shouldSwitchPath, nil
}

// previousPath is the path that the server of an RFC 9000 connection switched away from, only used for logging.
type previousPath struct {
	id                    pathID // invalidPathID if the path is not validated
	localAddr, remoteAddr net.Addr
}

// switchToClientPath switches to the path that p was received on: it validates the previous path, uses the connection ID of
// the new path, and sends a new token if the client's address changed (server only, RFC 9000 connection migration).
func (c *Conn) switchToClientPath(p receivedPacket, local netip.Addr, id protocol.PathID) (previousPath, error) {
	prevAddr, prevLocal, prevInfo := c.conn.RemoteAddr(), c.prefAddr.currentLocalAddr(), sendConnInfo(c.conn)
	prevLocalAddr := c.conn.LocalAddr() // only for logging
	newID, ok := c.pathManager.SwitchToPathOnLocalAddr(p.remoteAddr, local)
	prevID := invalidPathID
	if c.prefAddr.isMigration(id, p.info) {
		// Packets received on the original address are dropped (section 9.6.2 of RFC 9000),
		// so the previous path is not validated.
		c.prefAddr.migrated(local)
		c.logger.Debugf("Migrated to the preferred address %s.", local)
	} else {
		// Section 9.3.3 of RFC 9000: the previously active path is validated.
		// This defends against an attacker that forwards packets from another address:
		// a non-probing packet received on the previous path switches the connection back.
		prevID = c.pathManager.AddPreviousPath(prevAddr, prevLocal, prevInfo, p.rcvTime)
	}
	// The connection ID used to validate the path was only used towards the new address (section 9.5 of RFC 9000).
	// The connection uses it from now on. The connection ID used so far is used to validate the previous path,
	// or retired if the previous path is not validated.
	if ok {
		c.connIDManager.UseConnIDForPath(newID, prevID)
	}
	c.observedAddrPathSwitched(0, rfc9000ObservationTuple(nil, p.remoteAddr))
	// The client's address doesn't change when the client only migrates to the server's preferred address.
	if !addrsEqual(p.remoteAddr, prevAddr) {
		token, err := c.tokenGenerator.NewToken(p.remoteAddr, c.rttStats.SmoothedRTT(), c.version)
		if err != nil {
			return previousPath{}, err
		}
		c.framer.QueueNewToken(token)
	}
	return previousPath{id: prevID, localAddr: prevLocalAddr, remoteAddr: prevAddr}, nil
}

// logPreviousPath assigns the previous path its own TupleID, which is used for validating it.
func (c *Conn) logPreviousPath(prev previousPath) {
	if prev.id != invalidPathID {
		c.qlogger.RecordEvent(tupleAssignedEvent(strconv.FormatInt(int64(prev.id), 10), prev.localAddr, prev.remoteAddr))
	}
}

// maybeSwitchVersion is called for every long header packet that was decrypted.
// The client learns the Negotiated Version from the first Initial packet using a different version.
func (c *Conn) maybeSwitchVersion(v protocol.Version) {
	if c.perspective == protocol.PerspectiveClient && v != c.version {
		c.switchVersion(v)
	}
}

// dropUnexpectedVersion logs that a packet was dropped, since it uses a version that is not expected.
func (c *Conn) dropUnexpectedVersion(
	p receivedPacket,
	pt qlog.PacketType,
	datagramPayloadChecksum qlog.DatagramPayloadChecksum, // only for logging
) {
	if c.qlogger != nil {
		connID, _ := wire.ParseConnectionID(p.data, c.srcConnIDLen)
		c.qlogger.RecordEvent(qlog.PacketDropped{
			Header: qlog.PacketHeader{
				PacketType:       pt,
				DestConnectionID: connID,
				PacketNumber:     protocol.InvalidPacketNumber,
			},
			Raw:                     qlog.RawInfo{Length: int(p.Size()), PayloadLength: qlog.OmitLength},
			DatagramPayloadChecksum: datagramPayloadChecksum,
			Trigger:                 qlog.PacketDropUnexpectedVersion,
		})
	}
	c.logger.Debugf("Dropping %s packet (%d bytes) with an unexpected version.", pt, p.Size())
}

// destroyOnInvalidRetry destroys the connection if the connection IDs of a Retry can't be used with IETF Multipath QUIC.
// It returns true if it did.
func (c *Conn) destroyOnInvalidRetry(hdr *wire.Header) bool {
	// The ClientHello sent in response to the Retry carries the initial_max_path_id transport parameter, and can't
	// be changed anymore. Endpoints advertising the parameter must not use zero-length connection IDs
	// (section 2.1 of draft-ietf-quic-multipath-21). The Destination Connection ID of the Retry is our Source
	// Connection ID. The server didn't create any state when sending the Retry, so the connection is closed
	// without sending a CONNECTION_CLOSE.
	if !c.advertisedMultipath || shouldAdvertiseMultipath(c.multipathController, hdr.DestConnectionID, hdr.SrcConnectionID) {
		return false
	}
	c.logger.Debugf("Received a Retry with a zero-length Source Connection ID, but advertised multipath support.")
	c.destroyImpl(&qerr.TransportError{
		ErrorCode:    qerr.ProtocolViolation,
		ErrorMessage: "Retry with a zero-length connection ID, but multipath was advertised",
	})
	return true
}

// handleUnknownFrame passes a frame that the frame parser doesn't know to the ExtensionFrameHandler.
// These frames are ack-eliciting and non-probing. data starts after the frame type, n is the length of the frame.
// handled is false for all other frames. An error is returned if the peer must not send the frame.
func (c *Conn) handleUnknownFrame(frameType wire.FrameType, data []byte, encLevel protocol.EncryptionLevel) (n int, handled bool, _ error) {
	if c.frameParser.IsKnownFrameType(frameType) {
		// The frame parser knows the frames of the multipath extension once we advertise the extension.
		// The peer must not send them unless it advertised the extension as well (section 2 of draft-ietf-quic-multipath).
		if frameType.IsMultipathFrameType() && c.mp == nil {
			return 0, false, &qerr.TransportError{
				ErrorCode:    qerr.ProtocolViolation,
				FrameType:    uint64(frameType),
				ErrorMessage: "multipath extension not negotiated",
			}
		}
		return 0, false, nil
	}
	if c.extensionFrameHandler == nil {
		return 0, false, &qerr.TransportError{
			ErrorCode:    qerr.FrameEncodingError,
			FrameType:    uint64(frameType),
			ErrorMessage: "unknown frame type",
		}
	}
	n, err := c.extensionFrameHandler.HandleFrame(ExtensionFrameContext{
		FrameType:       uint64(frameType),
		EncryptionLevel: encLevel,
		Version:         c.version,
		Data:            data,
	})
	if err != nil {
		return 0, false, err
	}
	if n <= 0 || n > len(data) {
		return 0, false, &qerr.TransportError{
			ErrorCode:    qerr.FrameEncodingError,
			FrameType:    uint64(frameType),
			ErrorMessage: "invalid custom frame length",
		}
	}
	return n, true, nil
}

// handleExtensionFrame handles the frames of IETF Multipath QUIC, the address advertisement extension and
// QUIC Address Discovery.
func (c *Conn) handleExtensionFrame(
	f wire.Frame,
	encLevel protocol.EncryptionLevel,
	destConnID protocol.ConnectionID,
	rcvTime monotime.Time,
) error {
	switch frame := f.(type) {
	case *wire.AddAddressFrame:
		return c.handleAddAddressFrame(frame)
	case *wire.ObservedAddressFrame:
		// The path of a 0-RTT packet is path 0.
		var pathID protocol.PathID
		if encLevel == protocol.Encryption1RTT {
			pathID = c.lastReceivedPathID()
		}
		return c.handleObservedAddressFrame(frame, pathID)
	default:
		if c.mp == nil {
			return &qerr.TransportError{
				ErrorCode:    qerr.ProtocolViolation,
				ErrorMessage: "multipath extension not negotiated",
			}
		}
		return c.handleMultipathFrame(f, destConnID, rcvTime)
	}
}

// receivedCryptoFrame is called for every CRYPTO frame, before it is handled.
// A CRYPTO frame sent by the server in an Initial packet indicates the Negotiated Version
// (section 4.1 of RFC 9369): the server only sends CRYPTO frames using the Negotiated Version.
func (c *Conn) receivedCryptoFrame(encLevel protocol.EncryptionLevel) {
	if c.perspective == protocol.PerspectiveClient && encLevel == protocol.EncryptionInitial {
		c.knowsNegotiatedVersion = true
	}
}

// queuePathResponses queues a PATH_RESPONSE frame for every PATH_CHALLENGE frame received in a packet
// (section 8.2.2 of RFC 9000), up to maxPathResponsesPerPacket.
// They are sent in a single packet: the datagram is expanded to 1200 bytes, so sending a datagram for every
// PATH_CHALLENGE frame would allow the peer to make us send many times the number of bytes it sent.
// With IETF Multipath QUIC, they are sent on the path that the packet was received on.
func (c *Conn) queuePathResponses(pathID protocol.PathID, pathChallenges []*wire.PathChallengeFrame) {
	if len(pathChallenges) == 0 {
		return
	}
	pathChallenges = pathChallenges[:min(len(pathChallenges), maxPathResponsesPerPacket)]
	if !c.multipathActive() {
		responses := make([]*wire.PathResponseFrame, 0, len(pathChallenges))
		for _, f := range pathChallenges {
			responses = append(responses, &wire.PathResponseFrame{Data: f.Data})
		}
		c.framer.QueuePathResponse(responses...)
	} else {
		responses := make([]ackhandler.Frame, 0, len(pathChallenges))
		for _, f := range pathChallenges {
			responses = append(responses, ackhandler.Frame{Frame: &wire.PathResponseFrame{Data: f.Data}})
		}
		c.mp.queuePathFrame(pathID, responses...)
	}
	c.scheduleSending()
}

// handlePathResponse handles a PATH_RESPONSE frame that validates the preferred address, or a path or 4-tuple of
// IETF Multipath QUIC. If it returns false, the frame is handled by the path managers of RFC 9000 connection migration.
func (c *Conn) handlePathResponse(f *wire.PathResponseFrame, rcvTime monotime.Time) (handled bool, _ error) {
	if c.perspective == protocol.PerspectiveClient && c.handlePreferredAddrPathResponse(f, rcvTime) {
		return true, nil
	}
	if c.mp != nil {
		if ok, err := c.handlePathValidationResponse(f, rcvTime); ok || err != nil {
			return ok, err
		}
		if c.mp.active {
			// The server validates the other 4-tuples of a path (section 3.1.2 of draft-ietf-quic-multipath-21).
			for _, id := range c.mp.pathIDs {
				if pm := c.mp.paths[id].migration; pm != nil {
					pm.HandlePathResponseFrame(f)
				}
			}
		}
		// This might be the response to a PATH_CHALLENGE sent to validate a path or a 4-tuple of a path,
		// received after the validation succeeded (or failed).
		if (c.mp.active || c.mp.sentPathChallenge) &&
			((c.perspective == protocol.PerspectiveClient && c.pathManagerOutgoing.Load() == nil) ||
				(c.perspective == protocol.PerspectiveServer && c.pathManager == nil)) {
			return true, nil
		}
	}
	return false, nil
}

// checkAckedPath checks the path of an ACK or PATH_ACK frame. ignored says that the frame is not processed.
func (c *Conn) checkAckedPath(frame *wire.AckFrame, frameType wire.FrameType, encLevel protocol.EncryptionLevel) (ignored bool, _ error) {
	if frame.HasPathID {
		if err := c.mp.checkPathID(frame.PathID, frameType); err != nil {
			return false, err
		}
		// Until the extension is active, only path 0 is used.
		if !c.mp.active && frame.PathID != 0 && !c.mp.isAbandoned(frame.PathID) {
			return false, &qerr.TransportError{
				ErrorCode:    qerr.ProtocolViolation,
				FrameType:    uint64(frameType),
				ErrorMessage: fmt.Sprintf("received PATH_ACK for path %d, which didn't send any packets", frame.PathID),
			}
		}
	}
	// PATH_ACK frames for abandoned paths are ignored (section 3.4.3 of draft-ietf-quic-multipath-21).
	// So are ACK frames, which acknowledge packets sent on path 0, once path 0 was abandoned.
	if c.mp != nil && encLevel == protocol.Encryption1RTT && c.mp.isAbandoned(frame.PathID) {
		return true, nil
	}
	return false, nil
}

// ackedOnMultipath updates the path that an ACK or PATH_ACK frame acknowledged packets on, including its Path MTU.
// It returns false if IETF Multipath QUIC is not active.
func (c *Conn) ackedOnMultipath(id protocol.PathID) bool {
	if !c.multipathActive() {
		return false
	}
	if path, ok := c.mp.paths[id]; ok {
		c.maybeUpdatePathMTU(path)
		c.multipathAckReceived(path)
	}
	return true
}

// replaceWithClosed is called after the CONNECTION_CLOSE for the error e was sent in the packet connClosePacket.
// With IETF Multipath QUIC, a CONNECTION_CLOSE is sent on the other paths as well. The closing state lasts for 3 times
// the largest PTO among all paths (section 2.6 of draft-ietf-quic-multipath-21).
func (c *Conn) replaceWithClosed(e error, connClosePacket []byte) {
	if c.multipathActive() {
		c.connIDGenerator.ReplaceWithClosedPaths(c.sendMultipathConnectionCloseOnOtherPaths(e, connClosePacket), 3*c.maxPTO(true))
		return
	}
	c.connIDGenerator.ReplaceWithClosed(connClosePacket, 3*c.maxPTO(true))
}

// qlogInitialMaxPathID returns the initial_max_path_id transport parameter, nil if it wasn't sent.
func qlogInitialMaxPathID(params *wire.TransportParameters) *protocol.PathID {
	if !params.HasInitialMaxPathID {
		return nil
	}
	return &params.InitialMaxPathID
}

// negotiateExtensions is called when the peer's transport parameters were checked and stored.
func (c *Conn) negotiateExtensions(params *wire.TransportParameters) error {
	// The QUIC Bit is only greased once the peer's transport parameters were processed,
	// and never based on the transport parameters of a previous connection (section 3.1 of RFC 9287).
	if c.config.EnableQUICBitGreasing && params.GreaseQUICBit {
		c.packer.EnableQUICBitGreasing()
	}
	if err := c.maybeNegotiateMultipath(params); err != nil {
		return err
	}
	c.maybeNegotiateAddressAdvertisement(params)
	c.maybeNegotiateAddressDiscovery(params)
	return nil
}

// expectedChosenVersion returns the Chosen Version that the peer has to send in its version_information.
// The client's Chosen Version is the version of its first flight, even if the server switched to a different version.
// The server's Chosen Version is the Negotiated Version.
func (c *Conn) expectedChosenVersion() protocol.Version {
	if c.perspective == protocol.PerspectiveServer {
		return c.chosenVersion
	}
	return c.version
}

// writePathProbe sends a probe packet from the Transport of a path (client only, RFC 9000 connection migration),
// and releases the buffer. Failing to send the packet (e.g. because the network is unreachable) must not close the
// connection. PATH_CHALLENGE frames will be declared lost.
func (c *Conn) writePathProbe(tr *Transport, buf *udp.PacketBuffer, addr net.Addr) {
	if _, err := tr.WriteTo(buf.Data, addr); err != nil {
		c.logger.Debugf("failed to send path probe packet: %s", err)
	}
	buf.Release()
}

// respondOnProbedPath answers PATH_CHALLENGE frames received on a path that isn't the active path (client only,
// RFC 9000 connection migration): a path added with AddPath, or the path used for the handshake, after the client
// switched away from it. The PATH_RESPONSE frames are sent on that path, i.e. from its Transport, using a connection ID
// not used on any other path (sections 8.2.2 and 9.5 of RFC 9000). If no such connection ID is available,
// the PATH_CHALLENGE frames are not answered.
// It returns false if the packet wasn't received on such a path.
func (c *Conn) respondOnProbedPath(p receivedPacket, challenges []*wire.PathChallengeFrame) (bool, error) {
	if len(challenges) == 0 || p.transport == nil {
		return false, nil
	}
	pm := c.pathManagerOutgoing.Load()
	if pm == nil {
		return false, nil
	}
	connID, isInactive, ok := pm.InactivePathConnID(p.transport)
	if !isInactive {
		return false, nil
	}
	// The response is sent directly, so enforce the send loop's limit on tracked packets.
	// It is not congestion controlled either, see CanSendPathProbe.
	if c.sentPacketHandler.SendMode(p.rcvTime) == ackhandler.SendNone || !c.sentPacketHandler.CanSendPathProbe(0) {
		return true, nil
	}
	if !ok {
		c.logger.Debugf("Not answering PATH_CHALLENGE frames on path from %s: no connection ID available.", p.transport.conn.LocalAddr())
		return true, nil
	}
	probe, buf, err := c.packer.PackPathProbe(connID, pathResponseFrames(challenges), protocol.MinInitialPacketSize, c.version)
	if err != nil {
		if err == errNothingToPack {
			c.logger.Debugf("Not answering PATH_CHALLENGE frames on path from %s: frames too large.", p.transport.conn.LocalAddr())
			return true, nil
		}
		return true, err
	}
	if c.logger.Debug() {
		c.logger.Debugf("sending path probe packet from %s", p.transport.conn.LocalAddr())
	}
	var tuple string
	if h, ok := c.connIDGenerator.Handler((*packetHandlerMap)(p.transport)); ok {
		tuple = strconv.FormatInt(int64(h.id), 10)
	}
	c.logShortHeaderPacketWithDatagramPayloadChecksum(probe, protocol.ECNNon, buf.Len(), false, 0, tuple)
	c.registerPackedShortHeaderPacket(probe, protocol.ECNNon, p.rcvTime)
	c.writePathProbe(p.transport, buf, p.remoteAddr)
	return true, nil
}

// pathResponseFrames returns the PATH_RESPONSE frames sent in response to the PATH_CHALLENGE frames of a packet,
// if they are sent in a probe packet right away (client only). Like for queuePathResponses, their number is limited to
// maxPathResponsesPerPacket, so that they fit into a single packet.
func pathResponseFrames(challenges []*wire.PathChallengeFrame) []ackhandler.Frame {
	challenges = challenges[:min(len(challenges), maxPathResponsesPerPacket)]
	frames := make([]ackhandler.Frame, 0, len(challenges))
	for _, ch := range challenges {
		frames = append(frames, ackhandler.Frame{Frame: &wire.PathResponseFrame{Data: ch.Data}, Handler: emptyHandler{}})
	}
	return frames
}

// receivePath returns the path that a 1-RTT packet was received on. It is called before the packet is decrypted.
// isNew says that the packet opens a new path, which is created by unpackedOnPath once the packet was decrypted.
// ok is false if the packet is dropped. Without IETF Multipath QUIC, the path is always path 0.
// If countBytes is set, the bytes of the datagram weren't counted yet. If isNew is set, the caller counts them if the
// packet can't be decrypted.
func (c *Conn) receivePath(
	destConnID protocol.ConnectionID,
	p receivedPacket,
	countBytes bool,
	datagramPayloadChecksum qlog.DatagramPayloadChecksum, // only for logging
) (_ protocol.PathID, isNew, ok bool) {
	if c.mp == nil {
		return 0, false, true
	}
	// The destination connection ID determines the path.
	id, isNew, dropReason := c.multipathReceivePathID(destConnID, p.remoteAddr)
	if countBytes {
		switch {
		case isNew:
			// The path is created after the packet was decrypted.
		case dropReason != "" || id == 0:
			c.sentPacketHandler.ReceivedBytes(p.Size(), p.rcvTime)
		case !pathUsesAddrs(c.pathSendConn(c.mp.paths[id]), p.remoteAddr, p.info):
			// Only datagrams received from the path's peer address increase the anti-amplification limit
			// for sending to that address (section 8 of RFC 9000).
			// Datagrams received from other 4-tuples only count for the connection statistics.
			c.sentPacketHandler.ReceivedBytes(p.Size(), p.rcvTime)
		default:
			c.sentPacketHandler.ReceivedBytesForPath(id, p.Size(), p.rcvTime)
		}
	}
	if dropReason != "" {
		if c.qlogger != nil {
			c.qlogger.RecordEvent(qlog.PacketDropped{
				Header: qlog.PacketHeader{
					PacketType:       qlog.PacketType1RTT,
					DestConnectionID: destConnID,
					PacketNumber:     protocol.InvalidPacketNumber,
				},
				Raw:                     qlog.RawInfo{Length: len(p.data), PayloadLength: qlog.OmitLength},
				DatagramPayloadChecksum: datagramPayloadChecksum,
				Trigger:                 dropReason,
			})
		}
		c.logger.Debugf("Dropping 1-RTT packet (%d bytes) with destination connection ID %s from %s: %s", p.Size(), destConnID, p.remoteAddr, dropReason)
		return 0, false, false
	}
	return id, isNew, true
}

// unpackedOnPath is called for every 1-RTT packet that was decrypted, before its frames are handled.
// It returns false if the packet is dropped.
func (c *Conn) unpackedOnPath(
	id protocol.PathID,
	isNew bool,
	destConnID protocol.ConnectionID,
	p receivedPacket,
	pn protocol.PacketNumber,
	datagramPayloadChecksum qlog.DatagramPayloadChecksum, // only for logging
) bool {
	if isNew {
		c.newServerPath(id, p)
		c.sentPacketHandler.ReceivedBytesForPath(id, p.Size(), p.rcvTime)
	}
	// Section 9.6.2 of RFC 9000: once the connection migrated to the server's preferred address,
	// packets received on the original address are dropped.
	if c.prefAddr.dropsPacket(id, p.info) {
		if c.qlogger != nil {
			c.qlogger.RecordEvent(qlog.PacketDropped{
				Header: qlog.PacketHeader{
					PacketType:       qlog.PacketType1RTT,
					DestConnectionID: destConnID,
					PacketNumber:     pn,
				},
				Raw:                     qlog.RawInfo{Length: int(p.Size()), PayloadLength: qlog.OmitLength},
				DatagramPayloadChecksum: datagramPayloadChecksum,
				Trigger:                 qlog.PacketDropUnexpectedPacket,
			})
		}
		c.logger.Debugf("Dropping packet %d received on the original address after migrating to the preferred address.", pn)
		return false
	}
	// RFC 9000 connection migration only applies to path 0.
	if id == 0 {
		c.largestRcvdAppData = max(c.largestRcvdAppData, pn)
	}
	if c.mp != nil {
		c.mp.lastRcvdPathID = id
		if path := c.mp.paths[id]; pn > path.largestRcvdPN {
			path.largestRcvdPN = pn
		}
	}
	return true
}

// isKnownServerAddr0 says if the client accepts packets from a server address on the path used for the handshake
// (section 9 of RFC 9000): the address that the client sent the handshake to, and the server's preferred address,
// once the client started validating it (section 9.6 of RFC 9000).
// If the client dialed an unspecified IP address, the address of the server is learned from the first packet.
// Only UDP addresses are compared. A net.PacketConn that reports other types of addresses might not report the
// address that the client sends to, so these packets are accepted.
func (c *Conn) isKnownServerAddr0(addr net.Addr) bool {
	udpAddr, ok := addr.(*net.UDPAddr)
	if !ok || udpAddr == nil {
		return true
	}
	handshakeAddr, ok := c.peerHandshakeAddr.(*net.UDPAddr)
	if !ok || addrsEqual(udpAddr, handshakeAddr) {
		return true
	}
	// If the client dialed an unspecified IP address, the server address is not known in advance.
	// Packets from the dialed port are accepted until the first packet was processed, and from then on only
	// packets from the address that packet was received from.
	if handshakeAddr.IP.IsUnspecified() {
		if c.unspecifiedServerAddr == nil {
			return udpAddr.Port == handshakeAddr.Port
		}
		if addrsEqual(udpAddr, c.unspecifiedServerAddr) {
			return true
		}
	}
	if m := c.prefAddrMigration; m != nil && m.state != preferredAddrPending && addrsEqual(udpAddr, m.addr) {
		return true
	}
	return false
}

// sendPathProbes sends PATH_CHALLENGE, PATH_RESPONSE and OBSERVED_ADDRESS frames to a client address in probe packets
// (server only, RFC 9000 connection migration). All frames are sent in a single packet, unless they don't fit.
// The packets sent share the budget of the anti-amplification limit.
// Frames that can't be sent are dropped: the path is validated once the next packet is received on it.
func (c *Conn) sendPathProbes(
	connID protocol.ConnectionID,
	frames []ackhandler.Frame,
	remoteAddr net.Addr,
	info udp.PacketInfo,
	budget protocol.ByteCount,
	now monotime.Time,
	datagramPayloadChecksum qlog.DatagramPayloadChecksum, // only for logging
) error {
	for len(frames) > 0 {
		n := len(frames)
		for {
			sent, ok, err := c.sendPathProbe(connID, frames[:n], remoteAddr, info, budget, now, datagramPayloadChecksum)
			if err != nil {
				return err
			}
			if ok {
				budget -= sent
				break
			}
			if n == 1 {
				pathProbeFramesNotSent(frames)
				return nil
			}
			n = (n + 1) / 2
		}
		frames = frames[n:]
	}
	return nil
}

// pathProbeFramesNotSent is called for frames that couldn't be sent in a probe packet.
func pathProbeFramesNotSent(frames []ackhandler.Frame) {
	for _, f := range frames {
		switch f.Frame.(type) {
		case *wire.PathChallengeFrame, *wire.ObservedAddressFrame:
			f.Handler.OnLost(f.Frame)
		}
	}
}

// sendPathProbe sends a packet with PATH_CHALLENGE and PATH_RESPONSE frames to a client address
// (server only, RFC 9000 connection migration). The datagram is expanded to 1200 bytes, unless the budget of the
// anti-amplification limit doesn't allow this (sections 8.2.1 and 8.2.2 of RFC 9000).
// It returns the size of the packet sent, and false if the frames don't fit into a packet.
func (c *Conn) sendPathProbe(
	connID protocol.ConnectionID,
	frames []ackhandler.Frame,
	remoteAddr net.Addr,
	info udp.PacketInfo,
	budget protocol.ByteCount,
	now monotime.Time,
	datagramPayloadChecksum qlog.DatagramPayloadChecksum, // only for logging
) (_ protocol.ByteCount, ok bool, _ error) {
	probe, buf, err := c.packer.PackPathProbe(connID, frames, min(budget, protocol.MinInitialPacketSize), c.version)
	if err != nil {
		if err != errNothingToPack {
			return 0, false, err
		}
		return 0, false, nil
	}
	if probe.Length < protocol.MinInitialPacketSize {
		for _, f := range frames {
			if f, ok := f.Frame.(*wire.PathChallengeFrame); ok {
				c.pathManager.ChallengeNotExpanded(f.Data)
			}
		}
	}
	c.logger.Debugf("sending path probe packet to %s", remoteAddr)
	// ECN is not used on unvalidated paths.
	ecn := c.sentPacketHandler.ECNMode(false)
	var tuple string
	if id, ok := c.pathManager.PathID(remoteAddr, c.prefAddr.localAddr(info)); ok {
		tuple = strconv.FormatInt(int64(id), 10)
	}
	c.logShortHeaderPacketWithDatagramPayloadChecksum(probe, ecn, buf.Len(), false, datagramPayloadChecksum, tuple)
	c.registerPackedShortHeaderPacket(probe, ecn, now)
	c.sendQueue.SendProbe(buf, remoteAddr, info)
	return probe.Length, true, nil
}

// sendDuePathChallenges sends the PATH_CHALLENGE frames that are due on paths whose client address was validated
// (server only, RFC 9000 connection migration): the second PATH_CHALLENGE that validates the path MTU, and the
// PATH_CHALLENGE that validates the previously active path after the client migrated.
func (c *Conn) sendDuePathChallenges(now monotime.Time) error {
	if c.pathManager == nil || !c.handshakeConfirmed {
		return nil
	}
	for {
		connID, addr, info, f, ok := c.pathManager.PopDueChallenge(now)
		if !ok {
			return nil
		}
		if err := c.sendPathProbes(connID, []ackhandler.Frame{f}, addr, info, protocol.MaxByteCount, now, 0); err != nil {
			return err
		}
	}
}

// handlePendingReinjections selects the paths for the lost frames that the reinjection policy reinjects.
// The frames are already queued for retransmission. The next packet carrying data is sent on the selected path.
func (c *Conn) handlePendingReinjections(now monotime.Time) {
	if c.multipathReinjectionManager == nil || c.mp == nil || !c.mp.active {
		return
	}
	pending := c.multipathReinjectionManager.GetPendingReinjections(now.ToTime())
	if len(pending) == 0 {
		return
	}
	for _, info := range pending {
		targetPath := c.selectReinjectionTarget(info)
		if targetPath != protocol.InvalidPathID {
			if ok, next := c.multipathReinjectionManager.canReinjectOnPath(targetPath, now.ToTime()); !ok {
				c.multipathReinjectionManager.deferReinjection(info, next)
				continue
			}
			if limit := c.multipathReinjectionManager.policy.GetMaxReinjectionQueuePerPath(); limit > 0 {
				if c.reinjectionQueueCounts == nil {
					c.reinjectionQueueCounts = make(map[protocol.PathID]int)
				}
				if c.reinjectionQueueCounts[targetPath] >= limit {
					delay := c.multipathReinjectionManager.policy.GetReinjectionDelay()
					c.multipathReinjectionManager.deferReinjection(info, now.ToTime().Add(delay))
					continue
				}
			}
		}
		info.TargetPathID = targetPath
		queued := hasRetransmittableFrames(info.Frames)
		if queued && targetPath != protocol.InvalidPathID {
			c.reinjectionPathQueue = append(c.reinjectionPathQueue, targetPath)
			if c.reinjectionQueueCounts == nil {
				c.reinjectionQueueCounts = make(map[protocol.PathID]int)
			}
			c.reinjectionQueueCounts[targetPath]++
		}
		c.multipathReinjectionManager.MarkReinjected(info.OriginalPathID, info.PacketNumber, targetPath)
		// Packet numbers are never reused, so this packet won't be reported lost again.
		c.multipathReinjectionManager.forgetPacket(info.OriginalPathID, info.PacketNumber)
	}
	c.scheduleSending()
}

// hasQueuedRetransmission says if a lost control frame or CRYPTO frame is queued for retransmission in a 1-RTT packet.
// It doesn't include lost STREAM and RESET_STREAM frames, see framer.HasRetransmission.
func (c *Conn) hasQueuedRetransmission() bool {
	return c.framer.HasRetransmission() || len(c.cryptoStreamManager.oneRTTStream.retransmissions) > 0
}

// hasRetransmittableFrames says if any of the frames of a lost packet will be retransmitted.
// The frames were already handed to their handler's OnLost by the loss detection (which queues them for retransmission).
// Calling OnLost a second time would retransmit them twice (and corrupt the send stream's state),
// so reinjection only selects the path that the retransmission is sent on.
func hasRetransmittableFrames(frames []ackhandler.Frame) bool {
	for _, frame := range frames {
		if frame.Frame != nil && frame.Handler != nil {
			return true
		}
	}
	return false
}

// reinjectionCandidatePaths returns the paths that lost frames can be reinjected on:
// the paths that data is sent on (see multipathDataPaths).
func (c *Conn) reinjectionCandidatePaths() []PathInfo {
	var usable []*mpPath
	for _, id := range c.mp.pathIDs {
		if path := c.mp.paths[id]; path.usable() {
			usable = append(usable, path)
		}
	}
	dataPaths := c.appendMultipathDataPaths(nil, usable)
	paths := make([]PathInfo, 0, len(dataPaths))
	for _, path := range dataPaths {
		paths = append(paths, c.mpPathInfo(path))
	}
	return paths
}

// reinjectionPathUsable says if lost frames can be reinjected on the path that they were lost on.
func (c *Conn) reinjectionPathUsable(pathID protocol.PathID) bool {
	path, ok := c.mp.paths[pathID]
	return ok && path.usable()
}

func (c *Conn) selectReinjectionTarget(info *PacketReinjectionInfo) protocol.PathID {
	if c.multipathController == nil || c.multipathReinjectionManager == nil {
		return protocol.InvalidPathID
	}
	policy := c.multipathReinjectionManager.policy
	if policy == nil {
		return protocol.InvalidPathID
	}
	paths := c.reinjectionCandidatePaths()
	if len(paths) == 0 {
		return protocol.InvalidPathID
	}

	candidates := make([]PathInfo, 0, len(paths))
	for _, path := range paths {
		if path.ID == protocol.InvalidPathID || path.RemoteAddr == nil {
			continue
		}
		if path.ID == info.OriginalPathID {
			continue
		}
		if !policy.IsPreferredPathForReinjection(path.ID) {
			continue
		}
		candidates = append(candidates, path)
	}

	candidateIDs := make(map[protocol.PathID]struct{}, len(candidates))
	for _, candidate := range candidates {
		candidateIDs[candidate.ID] = struct{}{}
	}

	if selector, ok := c.multipathController.(MultipathReinjectionTargetSelector); ok {
		ctx := ReinjectionTargetContext{
			Now:            time.Now(),
			OriginalPathID: info.OriginalPathID,
			Candidates:     slices.Clone(candidates),
			Packet:         info,
		}
		if pathID, ok := selector.SelectReinjectionTarget(ctx); ok && pathID != protocol.InvalidPathID {
			if _, ok := candidateIDs[pathID]; ok {
				return pathID
			}
			if pathID == info.OriginalPathID && policy.IsPreferredPathForReinjection(pathID) && c.reinjectionPathUsable(pathID) {
				return pathID
			}
		}
	}

	if len(candidates) == 0 {
		if info.OriginalPathID != protocol.InvalidPathID && policy.IsPreferredPathForReinjection(info.OriginalPathID) &&
			c.reinjectionPathUsable(info.OriginalPathID) {
			return info.OriginalPathID
		}
		return protocol.InvalidPathID
	}

	slices.SortFunc(candidates, func(a, b PathInfo) int {
		switch {
		case a.ID < b.ID:
			return -1
		case a.ID > b.ID:
			return 1
		default:
			return 0
		}
	})

	best := candidates[0]
	var bestRTT time.Duration
	if stats := c.sentPacketHandler.GetPathRTTStats(best.ID); stats != nil {
		bestRTT = stats.SmoothedRTT()
	}
	for _, candidate := range candidates[1:] {
		stats := c.sentPacketHandler.GetPathRTTStats(candidate.ID)
		if stats == nil {
			continue
		}
		rtt := stats.SmoothedRTT()
		if bestRTT == 0 || (rtt > 0 && rtt < bestRTT) {
			best = candidate
			bestRTT = rtt
		}
	}

	return best.ID
}

// sentPacketAcks returns the largest packet number acknowledged by the ACK frame of a 1-RTT packet,
// and the PATH_ACK frames contained in the packet (IETF Multipath QUIC).
func (c *Conn) sentPacketAcks(p *shortHeaderPacket) (protocol.PacketNumber, []ackhandler.PathAck) {
	if p.Ack == nil && len(p.ExtraAcks) == 0 {
		return protocol.InvalidPacketNumber, nil
	}
	if p.Ack != nil && !p.Ack.HasPathID {
		return p.Ack.LargestAcked(), nil
	}
	acks := c.mp.pathAcks[:0]
	if p.Ack != nil {
		acks = append(acks, ackhandler.PathAck{PathID: p.Ack.PathID, LargestAcked: p.Ack.LargestAcked()})
	}
	for _, ack := range p.ExtraAcks {
		acks = append(acks, ackhandler.PathAck{PathID: ack.PathID, LargestAcked: ack.LargestAcked()})
	}
	return protocol.InvalidPacketNumber, acks
}

// registerShortHeaderPathPacket registers a 1-RTT packet that isn't coalesced with other packets, if IETF Multipath
// QUIC is active. Otherwise, it returns false, and the packet is registered by quic-go's code.
func (c *Conn) registerShortHeaderPathPacket(p *shortHeaderPacket, ecn protocol.ECN, now monotime.Time) bool {
	if c.mp == nil || !c.mp.active {
		return false
	}
	// As in quic-go, STREAM frames are only considered for packets that are not coalesced.
	if !p.IsPathProbePacket && c.firstAckElicitingPacketAfterIdleSentTime.IsZero() && len(p.StreamFrames) > 0 {
		c.firstAckElicitingPacketAfterIdleSentTime = now
	}
	c.registerPathPacket(p, ecn, now)
	if p.IsPathProbePacket {
		return true
	}
	c.connIDSentPacket(p)
	if !p.IsPathMTUProbePacket && (len(p.StreamFrames) > 0 || p.IsAckEliciting()) {
		c.multipathSentPacket(protocol.PathID(p.PathID), now)
	}
	return true
}

// registerPathPacket registers a 1-RTT packet with the sent packet handler, if IETF Multipath QUIC is active.
// Otherwise, it returns false, and the packet is registered by quic-go's code.
func (c *Conn) registerPathPacket(p *shortHeaderPacket, ecn protocol.ECN, now monotime.Time) bool {
	if c.mp == nil || !c.mp.active {
		return false
	}
	largestAcked := protocol.InvalidPacketNumber
	var pathAcks []ackhandler.PathAck
	if !p.IsPathProbePacket {
		if c.firstAckElicitingPacketAfterIdleSentTime.IsZero() && p.IsAckEliciting() {
			c.firstAckElicitingPacketAfterIdleSentTime = now
		}
		largestAcked, pathAcks = c.sentPacketAcks(p)
	}
	c.sentPacketHandler.SentPacketForPath(
		now,
		p.PacketNumber,
		largestAcked,
		p.StreamFrames,
		p.Frames,
		protocol.Encryption1RTT,
		ecn,
		p.Length,
		p.IsPathMTUProbePacket,
		p.IsPathProbePacket,
		protocol.PathID(p.PathID),
		pathAcks...,
	)
	return true
}

// connIDSentPacket is called for every datagram sent, except for path probe packets,
// such that the connection ID used on the path is changed from time to time.
// p is the 1-RTT packet of the datagram, or nil if it only contains long header packets, which belong to path 0.
func (c *Conn) connIDSentPacket(p *shortHeaderPacket) {
	if p != nil && c.mp != nil && c.mp.active {
		c.peerConnIDs.SentPacket(protocol.PathID(p.PathID))
		return
	}
	c.connIDManager.SentPacket()
}

// sendMultipathClose sends the CONNECTION_CLOSE on the path that the last packet was received on.
// It is sent on the other paths as well, see sendMultipathConnectionCloseOnOtherPaths.
func (c *Conn) sendMultipathClose(e error) ([]byte, error) {
	id, ok := c.mp.closePathID()
	if !ok {
		return nil, errors.New("no path to send the CONNECTION_CLOSE on")
	}
	path := c.mp.paths[id]
	packet, err := c.packPathConnectionClose(e, c.pathMaxPacketSize(path), id)
	if err != nil {
		return nil, err
	}
	return packet.buffer.Data, c.sendMultipathConnectionClose(path, packet)
}

// packPathConnectionClose packs a packet containing a CONNECTION_CLOSE frame for the error on a path of
// IETF Multipath QUIC.
func (c *Conn) packPathConnectionClose(e error, maxPacketSize protocol.ByteCount, pathID protocol.PathID) (*coalescedPacket, error) {
	if transportErr, ok := errors.AsType[*qerr.TransportError](e); ok {
		return c.packer.PackConnectionCloseForPath(pathID, transportErr, maxPacketSize, c.version)
	}
	if applicationErr, ok := errors.AsType[*qerr.ApplicationError](e); ok {
		return c.packer.PackApplicationCloseForPath(pathID, applicationErr, maxPacketSize, c.version)
	}
	return c.packer.PackConnectionCloseForPath(pathID, &qerr.TransportError{
		ErrorCode:    qerr.InternalError,
		ErrorMessage: fmt.Sprintf("connection BUG: unspecified error type (msg: %s)", e.Error()),
	}, maxPacketSize, c.version)
}

// AddPath creates a new path that sends packets from the Transport's connection.
// Without IETF Multipath QUIC, the path can be used to migrate the connection (section 9 of RFC 9000).
// In this case, AddPath fails until the handshake completes.
// With IETF Multipath QUIC, it opens a new path of the connection when it is probed.
// If the client advertised IETF Multipath QUIC, whether the server supports it is only known once the handshake
// completed. A path added before is created when it is probed: [Path.Probe] waits for the handshake to complete.
// The Transport needs to stay open until the connection is closed: [Transport.Close] terminates the connection.
// If the server sent the disable_active_migration transport parameter, paths can only be added once the connection
// migrated to the server's preferred address (see [PreferredAddress]). With IETF Multipath QUIC, paths are opened to
// the server address that path 0 uses when the path is created.
func (c *Conn) AddPath(t *Transport) (*Path, error) {
	if c.perspective == protocol.PerspectiveServer {
		return nil, errors.New("server cannot initiate connection migration")
	}
	if c.waitForMultipathNegotiation() {
		if err := t.init(false); err != nil {
			return nil, err
		}
		return newDeferredPath(c, func() (*Path, error) { return c.addPath(t) }), nil
	}
	return c.addPath(t)
}

func (c *Conn) addPath(t *Transport) (*Path, error) {
	if c.mp == nil {
		return c.addSinglePath(t)
	}
	// With IETF Multipath QUIC, the path is opened to the server address of path 0.
	// c.conn is only replaced when migrating a connection that doesn't use multipath.
	remoteAddr := c.conn.RemoteAddr()
	// Section 2.2 of draft-ietf-quic-multipath-21: disable_active_migration only forbids opening paths to the
	// server's handshake address. Paths to the server's preferred address can be opened once path 0 migrated there.
	if c.peerParams.Load().DisableActiveMigration && peerAddrsEqual(remoteAddr, c.peerHandshakeAddr) {
		return nil, errors.New("server disabled active migration to its handshake address")
	}
	if err := t.init(false); err != nil {
		return nil, err
	}
	return c.newMultipathPath(func() sendConn {
		runner := (*packetHandlerMap)(t)
		// The connection ID determines the path of a packet. All packets are processed in the order they were received.
		c.connIDGenerator.AddConnRunner(runner, c.receiver)
		c.resetTokenRunners.AddRunner(runner, c.receiver)
		return newSendConn(t.conn, remoteAddr, udp.PacketInfo{}, c.logger)
	}), nil
}

type multipathEnabler interface {
	EnableMultipath()
}

type multipathPathRegistrar interface {
	RegisterPath(PathInfo)
}

type multipathPathValidator interface {
	ValidatePath(PathID)
}

type multipathPathStateUpdater interface {
	UpdatePathState(PathID, PathStateUpdate)
}

type packetObserverFanout struct {
	observers []ackhandler.PacketObserver
}

func (f *packetObserverFanout) OnPacketSent(ev ackhandler.PacketEvent) {
	for _, observer := range f.observers {
		observer.OnPacketSent(ev)
	}
}

func (f *packetObserverFanout) OnPacketAcked(ev ackhandler.PacketEvent) {
	for _, observer := range f.observers {
		observer.OnPacketAcked(ev)
	}
}

func (f *packetObserverFanout) OnPacketLost(ev ackhandler.PacketEvent) {
	for _, observer := range f.observers {
		observer.OnPacketLost(ev)
	}
}

type multipathReinjectionObserver struct {
	manager *MultipathReinjectionManager
}

func (o *multipathReinjectionObserver) OnPacketSent(ackhandler.PacketEvent) {}

func (o *multipathReinjectionObserver) OnPacketAcked(ev ackhandler.PacketEvent) {
	o.manager.OnPacketAcked(ev.PathID, ev.PacketNumber)
}

func (o *multipathReinjectionObserver) OnPacketLost(ev ackhandler.PacketEvent) {
	frames := make([]ackhandler.Frame, 0, len(ev.Frames)+len(ev.StreamFrames))
	for _, frame := range ev.Frames {
		if frame.Frame == nil {
			continue
		}
		frames = append(frames, frame)
	}
	for _, frame := range ev.StreamFrames {
		if frame.Frame == nil {
			continue
		}
		frames = append(frames, ackhandler.Frame{Frame: frame.Frame, Handler: frame.Handler})
	}
	// Copies of frames sent on another path (IETF Multipath QUIC) are not retransmitted.
	if !hasRetransmittableFrames(frames) {
		return
	}
	o.manager.OnPacketLost(ev.PathID, ev.PacketNumber, ev.EncryptionLevel, frames)
}

func (c *Conn) setupMultipath() {
	c.multipathController = c.selectMultipathController()
	if c.multipathController == nil {
		return
	}
	if c.config.MultipathDuplicationPolicy != nil {
		c.multipathDuplicationPolicy = c.config.MultipathDuplicationPolicy
	}
	if c.config.MultipathReinjectionPolicy != nil {
		c.multipathReinjectionManager = NewMultipathReinjectionManager(c.config.MultipathReinjectionPolicy)
	}
}

// setupMultipathObservers informs the multipath controller and the reinjection manager about the packets sent,
// acknowledged and lost. If the controller implements MultipathObserver, it receives the PathEvents.
// Otherwise, its methods OnPacketSent, OnPacketAcked, OnPacketLost and UpdatePathState are called,
// if it implements them. The connection detects paths that potentially failed (see notifyPathFailureState).
func (c *Conn) setupMultipathObservers() {
	if obs, ok := c.multipathController.(MultipathObserver); ok {
		c.multipathObserver = obs
	}
	if c.multipathObserver == nil {
		_, hasSent := c.multipathController.(interface {
			OnPacketSent(PathID, ByteCount)
		})
		_, hasAcked := c.multipathController.(interface {
			OnPacketAcked(PathID)
		})
		_, hasLost := c.multipathController.(interface {
			OnPacketLost(PathID)
		})
		_, hasUpdate := c.multipathController.(multipathPathStateUpdater)
		if hasSent || hasAcked || hasLost || hasUpdate {
			c.multipathObserver = &multipathControllerObserver{controller: c.multipathController}
		}
	}

	var observers []ackhandler.PacketObserver
	if c.multipathObserver != nil {
		observers = append(observers, &multipathPacketObserver{conn: c})
	}
	if c.multipathReinjectionManager != nil {
		observers = append(observers, &multipathReinjectionObserver{manager: c.multipathReinjectionManager})
	}
	if len(observers) == 0 {
		return
	}
	if len(observers) == 1 {
		c.sentPacketHandler.SetPacketObserver(observers[0])
	} else {
		c.sentPacketHandler.SetPacketObserver(&packetObserverFanout{observers: observers})
	}
}

func packetInfoFromPathInfo(path PathInfo) udp.PacketInfo {
	var ip net.IP
	switch addr := path.LocalAddr.(type) {
	case *net.UDPAddr:
		ip = addr.IP
	case *net.IPAddr:
		ip = addr.IP
	}
	if ip == nil {
		return udp.PacketInfo{}
	}
	parsed, ok := netip.AddrFromSlice(ip)
	parsed = parsed.Unmap()
	// For an unspecified local address (e.g. a socket bound to [::] or 0.0.0.0),
	// the kernel selects the source address. Passing it as packet info makes sendmsg fail.
	if !ok || parsed.IsUnspecified() {
		return udp.PacketInfo{}
	}
	info := udp.PacketInfo{Addr: parsed}
	if path.IfIndex > 0 {
		info.IfIndex = uint32(path.IfIndex)
	}
	return info
}

type multipathPacketObserver struct {
	conn *Conn
}

func (o *multipathPacketObserver) OnPacketSent(ev ackhandler.PacketEvent) {
	o.conn.multipathObserver.OnPacketSent(o.conn.toPathEvent(ev))
}

func (o *multipathPacketObserver) OnPacketAcked(ev ackhandler.PacketEvent) {
	o.conn.multipathObserver.OnPacketAcked(o.conn.toPathEvent(ev))
}

func (o *multipathPacketObserver) OnPacketLost(ev ackhandler.PacketEvent) {
	o.conn.multipathObserver.OnPacketLost(o.conn.toPathEvent(ev))
}

type multipathControllerObserver struct {
	controller MultipathController
}

func (o *multipathControllerObserver) OnPacketSent(ev PathEvent) {
	if ev.PathID == InvalidPathID || ev.IsPathProbe || ev.IsPathMTUProbe || !ev.AckEliciting {
		return
	}
	if sender, ok := o.controller.(interface {
		OnPacketSent(PathID, ByteCount)
	}); ok {
		sender.OnPacketSent(ev.PathID, ev.PacketSize)
	}
	if updater, ok := o.controller.(interface {
		UpdatePathState(PathID, PathStateUpdate)
	}); ok {
		if update, ok := congestionStateUpdate(ev); ok {
			updater.UpdatePathState(ev.PathID, update)
		}
	}
}

// congestionStateUpdate returns an update of the path's congestion window and bytes in flight.
func congestionStateUpdate(ev PathEvent) (PathStateUpdate, bool) {
	if ev.CongestionWindow == 0 {
		return PathStateUpdate{}, false
	}
	congestionLimited := ev.BytesInFlight >= ev.CongestionWindow
	return PathStateUpdate{
		CongestionWindow:  &ev.CongestionWindow,
		BytesInFlight:     &ev.BytesInFlight,
		CongestionLimited: &congestionLimited,
	}, true
}

func (o *multipathControllerObserver) OnPacketAcked(ev PathEvent) {
	if ev.PathID == InvalidPathID || ev.IsPathProbe || ev.IsPathMTUProbe || !ev.AckEliciting {
		return
	}
	if acked, ok := o.controller.(interface {
		OnPacketAcked(PathID)
	}); ok {
		acked.OnPacketAcked(ev.PathID)
	}
	if updater, ok := o.controller.(interface {
		UpdatePathState(PathID, PathStateUpdate)
	}); ok {
		// Acknowledgements don't validate a path, see section 8.2 of RFC 9000.
		// Paths are only validated by PATH_RESPONSE frames.
		update, hasUpdate := congestionStateUpdate(ev)
		if ev.SmoothedRTT > 0 {
			update.SmoothedRTT = &ev.SmoothedRTT
			update.RTTVar = &ev.RTTVar
			hasUpdate = true
		}
		if hasUpdate {
			updater.UpdatePathState(ev.PathID, update)
		}
	}
}

func (o *multipathControllerObserver) OnPacketLost(ev PathEvent) {
	if ev.PathID == InvalidPathID || ev.IsPathProbe || ev.IsPathMTUProbe || !ev.AckEliciting {
		return
	}
	if lost, ok := o.controller.(interface {
		OnPacketLost(PathID)
	}); ok {
		lost.OnPacketLost(ev.PathID)
	}
}

func (c *Conn) toPathEvent(ev ackhandler.PacketEvent) PathEvent {
	event := PathEvent{
		PathID:          ev.PathID,
		PacketNumber:    ev.PacketNumber,
		PacketSize:      ev.Length,
		EncryptionLevel: ev.EncryptionLevel,
		AckEliciting:    ev.IsAckEliciting,
		IsPathProbe:     ev.IsPathProbePacket,
		IsPathMTUProbe:  ev.IsPathMTUProbePacket,
		SentAt:          ev.SendTime.ToTime(),
		EventAt:         ev.EventTime.ToTime(),
	}
	// With IETF Multipath QUIC, packets carrying copies of frames sent on another path are registered with
	// sendingCopies set (see sendFrameCopies).
	if c.mp != nil && c.mp.sendingCopies {
		event.IsDuplicate = true
	}
	if stats := c.sentPacketHandler.GetPathRTTStats(ev.PathID); stats != nil {
		event.SmoothedRTT = stats.SmoothedRTT()
		event.RTTVar = stats.MeanDeviation()
	}
	if cwnd, bytesInFlight, ok := c.pathCongestion(ev.PathID); ok {
		event.CongestionWindow = cwnd
		event.BytesInFlight = bytesInFlight
	}
	return event
}

type rawFrame struct {
	frameType    uint64
	data         []byte
	ackEliciting bool
}

var _ wire.Frame = &rawFrame{}

func (f *rawFrame) Append(b []byte, _ protocol.Version) ([]byte, error) {
	b = quicvarint.Append(b, f.frameType)
	b = append(b, f.data...)
	return b, nil
}

func (f *rawFrame) Length(_ protocol.Version) protocol.ByteCount {
	return protocol.ByteCount(quicvarint.Len(f.frameType) + len(f.data))
}

func (f *rawFrame) AckEliciting() bool {
	return f.ackEliciting
}

type rawFrameHandler struct {
	conn       *Conn
	frame      *rawFrame
	onAcked    func()
	onLost     func()
	retransmit bool
}

var _ ackhandler.FrameHandler = &rawFrameHandler{}

func (h *rawFrameHandler) OnAcked(wire.Frame) {
	if h.onAcked != nil {
		h.onAcked()
	}
}

func (h *rawFrameHandler) OnLost(wire.Frame) {
	if h.onLost != nil {
		h.onLost()
	}
	if h.retransmit {
		h.conn.framer.QueueControlFrameWithHandler(h.frame, h)
		h.conn.scheduleSending()
	}
}

// QueueRawFrame queues a custom frame for sending.
// It returns an error if the frame type is used by QUIC or one of its extensions
// (including the multipath extensions), or doesn't fit into a varint.
func (c *Conn) QueueRawFrame(frame RawFrame) error {
	if frame.FrameType > quicvarint.Max {
		return fmt.Errorf("frame type %#x doesn't fit into a varint", frame.FrameType)
	}
	if wire.IsReservedFrameType(frame.FrameType) {
		return fmt.Errorf("frame type %#x is reserved", frame.FrameType)
	}
	data := append([]byte(nil), frame.Data...)
	rf := &rawFrame{
		frameType:    frame.FrameType,
		data:         data,
		ackEliciting: !frame.NonAckEliciting,
	}
	if frame.OnAcked != nil || frame.OnLost != nil || frame.RetransmitOnLoss {
		h := &rawFrameHandler{
			conn:       c,
			frame:      rf,
			onAcked:    frame.OnAcked,
			onLost:     frame.OnLost,
			retransmit: frame.RetransmitOnLoss,
		}
		c.framer.QueueControlFrameWithHandler(rf, h)
	} else {
		c.framer.QueueControlFrame(rf)
	}
	c.scheduleSending()
	return nil
}
