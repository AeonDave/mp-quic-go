package http3

import (
	"errors"

	quic "github.com/AeonDave/mp-quic-go"
)

// closeOnQPACKConnectionError closes the connection if err is a QPACK error that RFC 9204 requires
// to be treated as a connection error. It reports whether the connection was closed.
func (s *Stream) closeOnQPACKConnectionError(err error) bool {
	qpackErr, ok := errors.AsType[*qpackConnectionError](err)
	if ok {
		s.conn.CloseWithError(quic.ApplicationErrorCode(ErrCodeQPACKDecompressionFailed), qpackErr.Error())
	}
	return ok
}
