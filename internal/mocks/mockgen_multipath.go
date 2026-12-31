//go:build gomock || generate

package mocks

//go:generate sh -c "go tool mockgen -typed -build_flags=\"-tags=gomock\" -package mockackhandler -destination ackhandler/multipath_sent_packet_handler.go github.com/AeonDave/mp-quic-go/internal/ackhandler MultipathSentPacketHandler"
