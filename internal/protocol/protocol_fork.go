package protocol

// A PathID identifies a network path for multipath QUIC.
type PathID uint64

// InvalidPathID represents an unspecified path.
const InvalidPathID PathID = ^PathID(0)

// MaxPathID is the largest path ID of the multipath extension.
// Path IDs are limited to 32 bits by the nonce calculation, see section 2.4 of draft-ietf-quic-multipath.
const MaxPathID PathID = 1<<32 - 1

// ConfidentialityLimitAES is the maximum number of packets that can be encrypted with one set of keys
// when using AEAD_AES_128_GCM or AEAD_AES_256_GCM, see section 6.6 of RFC 9001.
const ConfidentialityLimitAES = 1 << 23
