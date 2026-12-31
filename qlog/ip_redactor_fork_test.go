package qlog

import (
	"context"
	"net/netip"
	"testing"

	"github.com/AeonDave/mp-quic-go/qlogwriter"
	"github.com/AeonDave/mp-quic-go/testutils/events"
	"github.com/stretchr/testify/require"
)

func TestRedactIPsInFrames(t *testing.T) {
	addAddress := &AddAddressFrame{AddressID: 3, SequenceNumber: 1, IPVersion: 4, Address: []byte{192, 0, 2, 1}, Port: 4433}
	observedAddress := &ObservedAddressFrame{SequenceNumber: 7, Address: netip.MustParseAddrPort("[2001:db8::1]:443")}

	for _, tc := range []struct {
		name  string
		event func([]Frame) qlogwriter.Event
		sent  bool
	}{
		{
			name:  "sent",
			event: func(fs []Frame) qlogwriter.Event { return PacketSent{Frames: fs} },
			sent:  true,
		},
		{
			name:  "received",
			event: func(fs []Frame) qlogwriter.Event { return PacketReceived{Frames: fs} },
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for _, redactLocal := range []bool{true, false} {
				var recorder events.Recorder
				producer := RedactIPs(
					func(context.Context, bool, ConnectionID) qlogwriter.Trace { return &events.Trace{Recorder: &recorder} },
					func(addr netip.AddrPort, isLocal bool) (string, bool) {
						return "redacted " + addr.String(), isLocal == redactLocal
					},
				)(context.Background(), true, ConnectionID{}).AddProducer()

				frames := []Frame{{Frame: &PingFrame{}}, {Frame: addAddress}, {Frame: observedAddress}}
				producer.RecordEvent(tc.event(frames))

				// ADD_ADDRESS announces an address of the sender, OBSERVED_ADDRESS reports the address of the receiver
				expected := []Frame{{Frame: &PingFrame{}}, {Frame: addAddress}, {Frame: observedAddress}}
				if tc.sent == redactLocal {
					expected[1].RedactedAddress = new("redacted 192.0.2.1:4433")
				} else {
					expected[2].RedactedAddress = new("redacted [2001:db8::1]:443")
				}
				require.Equal(t, []qlogwriter.Event{tc.event(expected)}, recorder.Events())
				// the frames passed to the recorder are not modified
				require.Equal(t, []Frame{{Frame: &PingFrame{}}, {Frame: addAddress}, {Frame: observedAddress}}, frames)
			}
		})
	}
}
