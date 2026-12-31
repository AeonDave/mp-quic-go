package wire

import (
	"fmt"
)

// AddressDiscoveryMode is the value of the address_discovery transport parameter of QUIC Address Discovery
// (draft-ietf-quic-address-discovery-01).
type AddressDiscoveryMode uint8

const (
	// AddressDiscoveryUnsupported means that the transport parameter is not sent.
	AddressDiscoveryUnsupported AddressDiscoveryMode = iota
	// AddressDiscoveryProvide (value 0): the endpoint provides address observations to the peer,
	// but doesn't want to receive any.
	AddressDiscoveryProvide
	// AddressDiscoveryReceive (value 1): the endpoint wants to receive address observations,
	// but doesn't provide any.
	AddressDiscoveryReceive
	// AddressDiscoveryProvideAndReceive (value 2): the endpoint wants to receive address observations,
	// and provides them to the peer.
	AddressDiscoveryProvideAndReceive
)

// Provides says if the endpoint is willing to provide address observations.
func (m AddressDiscoveryMode) Provides() bool {
	return m == AddressDiscoveryProvide || m == AddressDiscoveryProvideAndReceive
}

// Receives says if the endpoint wants to receive address observations.
func (m AddressDiscoveryMode) Receives() bool {
	return m == AddressDiscoveryReceive || m == AddressDiscoveryProvideAndReceive
}

func (m AddressDiscoveryMode) String() string {
	switch m {
	case AddressDiscoveryUnsupported:
		return "unsupported"
	case AddressDiscoveryProvide:
		return "provide"
	case AddressDiscoveryReceive:
		return "receive"
	case AddressDiscoveryProvideAndReceive:
		return "provide and receive"
	default:
		return fmt.Sprintf("AddressDiscoveryMode(%d)", uint8(m))
	}
}

func (v *VersionInformation) String() string {
	return fmt.Sprintf("{ChosenVersion: %s, AvailableVersions: %s}", v.ChosenVersion, v.AvailableVersions)
}
