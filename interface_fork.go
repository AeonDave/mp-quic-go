package quic

import (
	"fmt"
	"net"
	"net/netip"
	"time"

	"github.com/AeonDave/mp-quic-go/internal/protocol"
)

// PathID identifies a network path.
type PathID = protocol.PathID

// InvalidPathID represents an unspecified path.
const InvalidPathID PathID = protocol.InvalidPathID

// PacketNumber is a QUIC packet number.
type PacketNumber = protocol.PacketNumber

// ByteCount is a QUIC byte count.
type ByteCount = protocol.ByteCount

// EncryptionLevel is the QUIC encryption level.
type EncryptionLevel = protocol.EncryptionLevel

// PathInfo describes a path used for sending.
type PathInfo struct {
	// ID is the path ID. Both endpoints use the same path ID for a path.
	ID         PathID
	LocalAddr  net.Addr
	RemoteAddr net.Addr
	IfIndex    int

	// State, Status and PeerStatus are only set for paths of IETF Multipath QUIC.
	State PathState
	// Status is the status set using [Path.SetStatus] or [Conn.SetPathStatus].
	Status PathStatus
	// PeerStatus is the status that the peer signaled for the path.
	PeerStatus PathStatus
	// ObservedAddr is the address that the peer observed for this endpoint on the path, using QUIC Address Discovery
	// (see Config.RequestObservedAddress). It is the zero value if the peer didn't report an address for the path.
	ObservedAddr netip.AddrPort
}

// isBackup says if the application or the peer marked the path as a backup path.
func (p *PathInfo) isBackup() bool {
	return p.Status == PathStatusBackup || p.PeerStatus == PathStatusBackup
}

// PathState is the state of a path of IETF Multipath QUIC.
type PathState uint8

const (
	// PathStateValidating means that the path is being validated (section 3.1 of draft-ietf-quic-multipath-21).
	// Only the frames needed to validate the path and acknowledgments are sent on it.
	PathStateValidating PathState = iota
	// PathStateActive means that the path was validated. It can be used for sending.
	PathStateActive
	// PathStateAbandoned means that the path was abandoned (section 3.4 of draft-ietf-quic-multipath-21).
	// No packets are sent on it anymore. Its state is kept for a while, since packets might still arrive on it.
	PathStateAbandoned
)

func (s PathState) String() string {
	switch s {
	case PathStateValidating:
		return "validating"
	case PathStateActive:
		return "active"
	case PathStateAbandoned:
		return "abandoned"
	default:
		return fmt.Sprintf("PathState(%d)", uint8(s))
	}
}

// PathStatus is the status of a path of IETF Multipath QUIC,
// see section 3.3 of draft-ietf-quic-multipath-21.
type PathStatus uint8

const (
	// PathStatusUnknown means that no status was set for the path.
	// The path is used like an available path.
	PathStatusUnknown PathStatus = iota
	// PathStatusAvailable means that the path can be used for sending.
	PathStatusAvailable
	// PathStatusBackup means that the path should only be used for sending if no available path can be used.
	PathStatusBackup
)

func (s PathStatus) String() string {
	switch s {
	case PathStatusUnknown:
		return "unknown"
	case PathStatusAvailable:
		return "available"
	case PathStatusBackup:
		return "backup"
	default:
		return fmt.Sprintf("PathStatus(%d)", uint8(s))
	}
}

// PathSelectionContext provides context for path selection.
type PathSelectionContext struct {
	Now               time.Time
	AckOnly           bool
	HasRetransmission bool
	BytesInFlight     ByteCount
	// PathCongestion returns the congestion window and the bytes in flight of a path.
	// ok is false if no packet was sent on the path yet.
	// A path whose congestion window is full should only be used for ACK-only packets and retransmissions.
	// It is nil if the information is not available.
	PathCongestion func(PathID) (congestionWindow, bytesInFlight ByteCount, ok bool)
	// Paths are the paths that the packet can be sent on, in ascending order of their path IDs:
	// the active paths that can send a packet now, i.e. that are neither congestion nor pacing limited.
	// Backup paths are only included if no other active path can be used (section 3.3 of
	// draft-ietf-quic-multipath-21), and paths that potentially failed only if no other active path is left.
	// If SelectPath returns a path that is not one of them, the connection selects the path itself.
	// The slice must not be retained after SelectPath returns.
	Paths []PathInfo
}

// AdvertisedAddress is an address that the peer advertised using the address advertisement extension
// (see Config.EnableAddressAdvertisement).
type AdvertisedAddress struct {
	// ID is the address ID chosen by the peer.
	// If the peer advertises another address for the same ID, it replaces the previous address.
	ID uint64
	// Addr is the address.
	Addr netip.AddrPort
}

// MultipathAddressObserver is an optional interface of a MultipathController.
// OnAddressAdvertised is called when the peer advertised a new address using the address advertisement extension
// (see Config.EnableAddressAdvertisement), or a new address for an address ID it advertised before.
// It is called from the connection's run loop, and must not block.
type MultipathAddressObserver interface {
	OnAddressAdvertised(AdvertisedAddress)
}

// MultipathController selects the paths of IETF Multipath QUIC that packets are sent on.
// Configuring a controller enables IETF Multipath QUIC (draft-ietf-quic-multipath-21).
//
// The connection opens, validates and closes the paths: the path of a received packet is identified by its
// connection ID. The connection calls SelectPath for every packet carrying data, passing the paths that can be used
// in the PathSelectionContext, and it informs the controller about the paths using the optional methods
// EnableMultipath, RegisterPath (when a path becomes active), ValidatePath, RemovePath (when a path is abandoned),
// UpdatePathState, OnPacketSent, OnPacketAcked and OnPacketLost (or the methods of [MultipathObserver]).
type MultipathController interface {
	SelectPath(PathSelectionContext) (PathInfo, bool)
}

// ReinjectionTargetContext provides context for selecting a reinjection target.
type ReinjectionTargetContext struct {
	Now            time.Time
	OriginalPathID PathID
	Candidates     []PathInfo
	Packet         *PacketReinjectionInfo
}

// MultipathReinjectionTargetSelector allows overriding reinjection target selection.
// Implement this on your MultipathController to customize reinjection path choice.
type MultipathReinjectionTargetSelector interface {
	SelectReinjectionTarget(ReinjectionTargetContext) (PathID, bool)
}

// MultipathScheduler provides advanced path scheduling capabilities.
// This is an optional extension to MultipathController.
type MultipathScheduler interface {
	MultipathController
	// GetScheduler returns the underlying PathScheduler if available.
	GetScheduler() PathScheduler
}

// MultipathObserver receives per-packet events with path information.
type MultipathObserver interface {
	OnPacketSent(PathEvent)
	OnPacketAcked(PathEvent)
	OnPacketLost(PathEvent)
}

// PathEvent reports a packet lifecycle event for a specific path.
type PathEvent struct {
	PathID          PathID
	PacketNumber    PacketNumber
	PacketSize      ByteCount
	EncryptionLevel EncryptionLevel
	AckEliciting    bool
	IsPathProbe     bool
	IsPathMTUProbe  bool
	IsDuplicate     bool // True if the packet duplicates frames sent on another path
	SentAt          time.Time
	EventAt         time.Time
	SmoothedRTT     time.Duration
	RTTVar          time.Duration
	// CongestionWindow and BytesInFlight of the path, if known
	CongestionWindow ByteCount
	BytesInFlight    ByteCount
}

// ExtensionFrameHandler allows parsing of custom frame types.
type ExtensionFrameHandler interface {
	HandleFrame(ctx ExtensionFrameContext) (int, error)
}

// ExtensionFrameContext provides context for a custom frame.
type ExtensionFrameContext struct {
	FrameType       uint64
	EncryptionLevel EncryptionLevel
	Version         Version
	Data            []byte // frame payload without the type varint
}

// MultipathCongestionControl is the congestion control algorithm used on multipath connections.
type MultipathCongestionControl uint8

const (
	// MultipathCongestionControlReno is the default: every path has its own congestion controller, the Reno
	// controller that quic-go uses for single-path connections (slow start, an increase of one datagram per window
	// in congestion avoidance, a multiplicative decrease of 0.7 as in CUBIC, and pacing).
	// The controllers are not coupled (section 5.3 of draft-ietf-quic-multipath-21).
	MultipathCongestionControlReno MultipathCongestionControl = iota
	// MultipathCongestionControlOLIA uses the coupled OLIA congestion controller.
	// Every path has its own controller, coupled to the controllers of the other paths,
	// and these controllers limit the sending rate.
	// The OLIA controller of path 0 takes over when the handshake completes,
	// continuing with the congestion window and the recovery state of the NewReno controller used until then.
	MultipathCongestionControlOLIA
)

// RawFrame represents a custom frame payload with optional callbacks.
type RawFrame struct {
	FrameType        uint64
	Data             []byte // payload without the frame type varint
	NonAckEliciting  bool
	RetransmitOnLoss bool
	OnAcked          func()
	OnLost           func()
}
