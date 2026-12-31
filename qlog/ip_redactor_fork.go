package qlog

import (
	"net/netip"
	"slices"
)

// redactFrames redacts the addresses in ADD_ADDRESS and OBSERVED_ADDRESS frames.
// The slice is copied before modifying it.
func (r *ipRedactingRecorder) redactFrames(fs []Frame, sent bool) []Frame {
	var copied bool
	for i, f := range fs {
		var addr netip.AddrPort
		var isLocal bool
		switch frame := f.Frame.(type) {
		case *AddAddressFrame: // announces an address of the sender
			ip, _ := netip.AddrFromSlice(frame.Address)
			addr = netip.AddrPortFrom(ip, frame.Port)
			isLocal = sent
		case *ObservedAddressFrame: // reports the address of the receiver
			addr = frame.Address
			isLocal = !sent
		}
		if !addr.IsValid() {
			continue
		}
		v, ok := r.redact(addr, isLocal)
		if !ok {
			continue
		}
		if !copied {
			fs = slices.Clone(fs)
			copied = true
		}
		fs[i].RedactedAddress = &v
	}
	return fs
}
