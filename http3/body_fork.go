package http3

import (
	"io"
)

// errTooLittleData is returned when the stream ends before the length given by the Content-Length header field
// (section 4.1.2 of RFC 9114). It is io.ErrUnexpectedEOF, the error returned by net/http in this case.
var errTooLittleData = io.ErrUnexpectedEOF
