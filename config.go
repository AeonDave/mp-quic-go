package quic

import (
	"cmp"
	"fmt"
	"slices"
	"time"

	"github.com/AeonDave/mp-quic-go/internal/protocol"
	"github.com/AeonDave/mp-quic-go/quicvarint"
)

// Clone clones a Config.
func (c *Config) Clone() *Config {
	cc := *c
	return &cc
}

func (c *Config) handshakeTimeout() time.Duration {
	return 2 * c.HandshakeIdleTimeout
}

func (c *Config) maxRetryTokenAge() time.Duration {
	return c.handshakeTimeout()
}

func (c *Config) initialPacketSize() protocol.ByteCount {
	if c.InitialPacketSize == 0 {
		return protocol.InitialPacketSize
	}
	return protocol.ByteCount(c.InitialPacketSize)
}

// newPathPacketSize is the initial packet size used on a new path, and after a migration.
// The size used for the handshake might be too large for that path.
func (c *Config) newPathPacketSize() protocol.ByteCount {
	return protocol.ByteCount(cmp.Or(c.InitialPacketSize, protocol.MinInitialPacketSize))
}

func validateConfig(config *Config) error {
	if config == nil {
		return nil
	}
	// check that all QUIC versions are actually supported
	for _, v := range config.Versions {
		if !protocol.IsValidVersion(v) {
			return fmt.Errorf("invalid QUIC version: %s", v)
		}
	}
	if config.InitialVersion != 0 {
		versions := config.Versions
		if len(versions) == 0 {
			versions = protocol.SupportedVersions
		}
		if !slices.Contains(versions, config.InitialVersion) {
			return fmt.Errorf("initial QUIC version %s is not one of the versions (%s)", config.InitialVersion, versions)
		}
	}
	switch config.CongestionControl {
	case CongestionControlNewReno, CongestionControlPrague:
	default:
		return fmt.Errorf("invalid congestion control algorithm: %d", config.CongestionControl)
	}
	return nil
}

// populateConfig returns a copy of the quic.Config with default values set and out-of-range values clamped
// it may be called with nil
// InitialPacketSize keeps zero to distinguish the default from an explicit packet-size floor.
func populateConfig(config *Config) *Config {
	if config == nil {
		config = &Config{}
	}
	versions := config.Versions
	if len(versions) == 0 {
		versions = protocol.SupportedVersions
	}
	// leave enough room to double the timeout and add it to the current time without overflowing
	const maxTimeout = 1 << 61 // about 73 years
	handshakeIdleTimeout := protocol.DefaultHandshakeIdleTimeout
	if config.HandshakeIdleTimeout != 0 {
		handshakeIdleTimeout = min(config.HandshakeIdleTimeout, maxTimeout)
	}
	idleTimeout := protocol.DefaultIdleTimeout
	if config.MaxIdleTimeout != 0 {
		idleTimeout = min(config.MaxIdleTimeout, maxTimeout)
	}
	initialStreamReceiveWindow := config.InitialStreamReceiveWindow
	if initialStreamReceiveWindow == 0 {
		initialStreamReceiveWindow = protocol.DefaultInitialMaxStreamData
	}
	maxStreamReceiveWindow := min(config.MaxStreamReceiveWindow, quicvarint.Max)
	if maxStreamReceiveWindow == 0 {
		maxStreamReceiveWindow = protocol.DefaultMaxReceiveStreamFlowControlWindow
	}
	initialConnectionReceiveWindow := config.InitialConnectionReceiveWindow
	if initialConnectionReceiveWindow == 0 {
		initialConnectionReceiveWindow = protocol.DefaultInitialMaxData
	}
	maxConnectionReceiveWindow := min(config.MaxConnectionReceiveWindow, quicvarint.Max)
	if maxConnectionReceiveWindow == 0 {
		maxConnectionReceiveWindow = protocol.DefaultMaxReceiveConnectionFlowControlWindow
	}
	const maxStreams = 1 << 60
	maxIncomingStreams := min(config.MaxIncomingStreams, maxStreams)
	if maxIncomingStreams == 0 {
		maxIncomingStreams = protocol.DefaultMaxIncomingStreams
	} else if maxIncomingStreams < 0 {
		maxIncomingStreams = 0
	}
	maxIncomingUniStreams := min(config.MaxIncomingUniStreams, maxStreams)
	if maxIncomingUniStreams == 0 {
		maxIncomingUniStreams = protocol.DefaultMaxIncomingUniStreams
	} else if maxIncomingUniStreams < 0 {
		maxIncomingUniStreams = 0
	}
	initialPacketSize := min(config.InitialPacketSize, protocol.MaxPacketBufferSize)
	if initialPacketSize > 0 && initialPacketSize < protocol.MinInitialPacketSize {
		initialPacketSize = protocol.MinInitialPacketSize
	}
	// Configs returned by GetConfigForClient are not validated, so the limits are applied here.
	maxPaths := config.MaxPaths
	switch {
	case maxPaths == 0:
		maxPaths = 3 // default value
	case maxPaths < 0:
		maxPaths = 1
	case maxPaths > protocol.MaxMultipathPaths:
		maxPaths = protocol.MaxMultipathPaths
	}

	return &Config{
		GetConfigForClient:               config.GetConfigForClient,
		Versions:                         versions,
		versionsConfigured:               len(config.Versions) > 0,
		InitialVersion:                   config.InitialVersion,
		HandshakeIdleTimeout:             handshakeIdleTimeout,
		MaxIdleTimeout:                   idleTimeout,
		KeepAlivePeriod:                  config.KeepAlivePeriod,
		InitialStreamReceiveWindow:       initialStreamReceiveWindow,
		MaxStreamReceiveWindow:           maxStreamReceiveWindow,
		InitialConnectionReceiveWindow:   initialConnectionReceiveWindow,
		MaxConnectionReceiveWindow:       maxConnectionReceiveWindow,
		AllowConnectionWindowIncrease:    config.AllowConnectionWindowIncrease,
		MaxIncomingStreams:               maxIncomingStreams,
		MaxIncomingUniStreams:            maxIncomingUniStreams,
		RequireStreamCreditRelease:       config.RequireStreamCreditRelease,
		TokenStore:                       config.TokenStore,
		EnableDatagrams:                  config.EnableDatagrams,
		InitialPacketSize:                initialPacketSize,
		DisablePathMTUDiscovery:          config.DisablePathMTUDiscovery,
		EnableStreamResetPartialDelivery: config.EnableStreamResetPartialDelivery,
		CongestionControl:                config.CongestionControl,
		EnableQUICBitGreasing:            config.EnableQUICBitGreasing,
		RequestObservedAddress:           config.RequestObservedAddress,
		ProvideObservedAddress:           config.ProvideObservedAddress,
		MaxPaths:                         maxPaths,
		MultipathController:              config.MultipathController,
		MultipathControllerFactory:       config.MultipathControllerFactory,
		MultipathCongestionControl:       config.MultipathCongestionControl,
		MultipathDuplicationPolicy:       config.MultipathDuplicationPolicy,
		MultipathReinjectionPolicy:       config.MultipathReinjectionPolicy,
		MultipathAutoPaths:               config.MultipathAutoPaths,
		EnableAddressAdvertisement:       config.EnableAddressAdvertisement,
		MultipathAutoAdvertise:           config.MultipathAutoAdvertise,
		MultipathAutoAddrs:               config.MultipathAutoAddrs,
		ExtensionFrameHandler:            config.ExtensionFrameHandler,
		Allow0RTT:                        config.Allow0RTT,
		ZeroRTTReplayCache:               config.ZeroRTTReplayCache,
		Tracer:                           config.Tracer,
	}
}
