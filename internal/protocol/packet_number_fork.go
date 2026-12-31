package protocol

// MaxPacketNumber is the largest packet number (section 12.3 of RFC 9000).
// When the next packet number reaches it, the connection is closed without sending any further packets.
const MaxPacketNumber PacketNumber = 1<<62 - 1
