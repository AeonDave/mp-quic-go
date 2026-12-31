package http3

import (
	"errors"

	"github.com/AeonDave/mp-quic-go/quicvarint"
)

// A frameError is returned when a frame of a known type is malformed.
// The frame type is needed to determine the error code: frames that are not allowed on a stream
// are an error of type H3_FRAME_UNEXPECTED, whether they are malformed or not.
type frameError struct {
	Type uint64
	err  error
}

func (e *frameError) Error() string { return e.err.Error() }

func (e *frameError) Unwrap() error { return e.err }

// isControlStreamFrame says if err is a frameError for a frame type that is only allowed on the control stream.
func isControlStreamFrame(err error) bool {
	fe, ok := errors.AsType[*frameError](err)
	if !ok {
		return false
	}
	switch fe.Type {
	case 0x3, 0x4, 0x7, 0xd: // CANCEL_PUSH, SETTINGS, GOAWAY, MAX_PUSH_ID
		return true
	}
	return false
}

// errTruncatedSettings is returned when a SETTINGS frame ends inside a setting.
var errTruncatedSettings = errors.New("SETTINGS frame: inconsistent length")

// A settingsError is a semantic error in a SETTINGS frame.
// It is a connection error of type H3_SETTINGS_ERROR (section 7.2.4 of RFC 9114).
type settingsError struct {
	msg string
}

func (e *settingsError) Error() string { return "http3: SETTINGS error: " + e.msg }

// CANCEL_PUSH, section 7.2.3 of RFC 9114
type cancelPushFrame struct {
	PushID uint64
}

func (f *cancelPushFrame) Append(b []byte) []byte {
	b = quicvarint.Append(b, 0x3)
	b = quicvarint.Append(b, uint64(quicvarint.Len(f.PushID)))
	return quicvarint.Append(b, f.PushID)
}

// PUSH_PROMISE, section 7.2.5 of RFC 9114.
// Only the frame header is parsed.
type pushPromiseFrame struct {
	Length uint64
}

// MAX_PUSH_ID, section 7.2.7 of RFC 9114
type maxPushIDFrame struct {
	PushID uint64
}

func (f *maxPushIDFrame) Append(b []byte) []byte {
	b = quicvarint.Append(b, 0xd)
	b = quicvarint.Append(b, uint64(quicvarint.Len(f.PushID)))
	return quicvarint.Append(b, f.PushID)
}
