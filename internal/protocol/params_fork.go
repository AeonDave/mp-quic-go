package protocol

// MaxMultipathPaths is the maximum number of paths that the OLIA congestion controller keeps track of.
// It is also the upper bound for Config.MaxPaths.
const MaxMultipathPaths = 64

// MaxAdvertisedAddresses is the maximum number of addresses that an endpoint advertises using the
// address advertisement extension (ADD_ADDRESS), and the maximum number of addresses advertised by the peer
// that an endpoint keeps track of.
const MaxAdvertisedAddresses = 16
