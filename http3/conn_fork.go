package http3

import (
	"errors"
	"fmt"
	"io"

	quic "github.com/AeonDave/mp-quic-go"
	"github.com/AeonDave/mp-quic-go/quicvarint"
)

// isCriticalStreamClosed says if an error returned when reading from a critical stream
// means that the peer closed the stream (section 6.2.1 of RFC 9114 and section 4.2 of RFC 9204).
// minUniStreams is the number of unidirectional streams that both endpoints need to allow:
// the control stream and the two QPACK streams (section 6.2 of RFC 9114).
const minUniStreams = 3

// checkUniStreams checks that the QUIC configuration allows the peer to open enough unidirectional streams.
func checkUniStreams(conf *quic.Config) error {
	if conf.MaxIncomingUniStreams < 0 || (conf.MaxIncomingUniStreams > 0 && conf.MaxIncomingUniStreams < minUniStreams) {
		return fmt.Errorf("http3: QUIC Config.MaxIncomingUniStreams must allow at least %d unidirectional streams", minUniStreams)
	}
	return nil
}

func isCriticalStreamClosed(err error) bool {
	_, isStreamError := errors.AsType[*quic.StreamError](err)
	return err == io.EOF || err == io.ErrUnexpectedEOF || isStreamError
}

// controlStreamErrorCode returns the error code for closing the connection
// when parsing a frame on the control stream failed.
func controlStreamErrorCode(err error) ErrCode {
	if _, ok := errors.AsType[*settingsError](err); ok {
		return ErrCodeSettingsError
	}
	if isCriticalStreamClosed(err) {
		return ErrCodeClosedCriticalStream
	}
	return ErrCodeFrameError
}

// handleQPACKEncoderStream reads the peer's QPACK encoder stream.
// We advertise a dynamic table capacity of 0 (the default value of SETTINGS_QPACK_MAX_TABLE_CAPACITY),
// so the only valid instruction is Set Dynamic Table Capacity with a capacity of 0 (section 4.3.1 of RFC 9204).
// Any other instruction either exceeds this capacity or refers to an entry that can't exist.
func (c *rawConn) handleQPACKEncoderStream(str *quic.ReceiveStream) {
	r := quicvarint.NewReader(str)
	for {
		b, err := r.ReadByte()
		if err != nil {
			c.handleQPACKStreamReadError(err)
			return
		}
		// Set Dynamic Table Capacity is encoded as 001 followed by a 5-bit prefix integer.
		// A capacity of 0 is encoded in a single byte.
		if b == 0b00100000 {
			continue
		}
		if b&0b11100000 == 0b00100000 && b&0b00011111 == 0b00011111 {
			// Read the rest of the capacity, so that a stream that ends inside the instruction
			// is treated as a closed critical stream.
			if err := skipPrefixedIntegerContinuation(r); err != nil && !errors.Is(err, errPrefixedIntegerTooLong) {
				c.handleQPACKStreamReadError(err)
				return
			}
		}
		c.CloseWithError(quic.ApplicationErrorCode(ErrCodeQPACKEncoderStreamError), "")
		return
	}
}

// handleQPACKDecoderStream reads the peer's QPACK decoder stream.
// Since our encoder never refers to the dynamic table, the only valid instruction is
// Stream Cancellation (section 4.4.2 of RFC 9204).
// A Section Acknowledgment or an Insert Count Increment is a connection error (sections 4.4.1 and 4.4.3).
func (c *rawConn) handleQPACKDecoderStream(str *quic.ReceiveStream) {
	r := quicvarint.NewReader(str)
	for {
		b, err := r.ReadByte()
		if err != nil {
			c.handleQPACKStreamReadError(err)
			return
		}
		// Stream Cancellation is encoded as 01 followed by a 6-bit prefix integer.
		if b&0b11000000 != 0b01000000 {
			c.CloseWithError(quic.ApplicationErrorCode(ErrCodeQPACKDecoderStreamError), "")
			return
		}
		if b&0b00111111 == 0b00111111 {
			if err := skipPrefixedIntegerContinuation(r); err != nil {
				if errors.Is(err, errPrefixedIntegerTooLong) {
					c.CloseWithError(quic.ApplicationErrorCode(ErrCodeQPACKDecoderStreamError), "")
					return
				}
				c.handleQPACKStreamReadError(err)
				return
			}
		}
	}
}

func (c *rawConn) handleQPACKStreamReadError(err error) {
	// Closure of either QPACK stream is a connection error (section 4.2 of RFC 9204).
	if isCriticalStreamClosed(err) {
		c.CloseWithError(quic.ApplicationErrorCode(ErrCodeClosedCriticalStream), "")
	}
}

var errPrefixedIntegerTooLong = errors.New("http3: QPACK prefixed integer too long")

// skipPrefixedIntegerContinuation reads the continuation bytes of a prefixed integer
// whose prefix bits are all set (section 4.1.1 of RFC 9204).
// Integers larger than 2^62 are rejected.
func skipPrefixedIntegerContinuation(r io.ByteReader) error {
	for range 9 {
		b, err := r.ReadByte()
		if err != nil {
			return err
		}
		if b&0x80 == 0 {
			return nil
		}
	}
	return errPrefixedIntegerTooLong
}

// pushPromiseErrorCode is the error code for closing the connection when a PUSH_PROMISE frame is received.
// A server must not receive PUSH_PROMISE frames (section 7.2.5 of RFC 9114).
// A client never sends a MAX_PUSH_ID frame, so the push ID of any PUSH_PROMISE frame is larger than
// the maximum push ID (section 4.6 of RFC 9114).
func (c *rawConn) pushPromiseErrorCode() ErrCode {
	if c.isClient {
		return ErrCodeIDError
	}
	return ErrCodeFrameUnexpected
}
