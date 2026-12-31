package http3

import (
	"context"
	"errors"
	"io"
	"net/http"
	"sync"

	quic "github.com/AeonDave/mp-quic-go"
)

// Settingser allows waiting for and retrieving the peer's HTTP/3 settings.
type Settingser interface {
	// ReceivedSettings returns a channel that is closed once the peer's SETTINGS frame was received.
	// The settings can be obtained from [Settingser.Settings] after the channel is closed.
	ReceivedSettings() <-chan struct{}
	// Settings returns the settings received on this connection.
	// It is only valid to call this method after the channel returned by [Settingser.ReceivedSettings] is closed.
	Settings() *Settings
}

var errTooMuchData = errors.New("peer sent too much data")

// errTooLittleData is returned when the stream ends before the length given by the Content-Length header field
// (section 4.1.2 of RFC 9114). It is io.ErrUnexpectedEOF, the error returned by net/http in this case.
var errTooLittleData = io.ErrUnexpectedEOF

// The body is used in the requestBody (for a http.Request) and the responseBody (for a http.Response).
type body struct {
	str     *Stream
	trailer *http.Header // the Trailer field of the http.Request or http.Response

	remainingContentLength int64
	violatedContentLength  bool
	hasContentLength       bool
	isResponse             bool
}

func newBody(str *Stream, contentLength int64, trailer *http.Header) *body {
	b := &body{str: str, trailer: trailer}
	if contentLength >= 0 {
		b.hasContentLength = true
		b.remainingContentLength = contentLength
	}
	return b
}

func (r *body) StreamID() quic.StreamID { return r.str.StreamID() }

func (r *body) checkContentLengthViolation() error {
	if !r.hasContentLength {
		return nil
	}
	if r.remainingContentLength < 0 || r.remainingContentLength == 0 && r.str.hasMoreData() {
		if !r.violatedContentLength {
			r.str.CancelRead(quic.StreamErrorCode(ErrCodeMessageError))
			r.str.CancelWrite(quic.StreamErrorCode(ErrCodeMessageError))
			r.violatedContentLength = true
		}
		return errTooMuchData
	}
	return nil
}

func (r *body) Read(b []byte) (int, error) {
	if err := r.checkContentLengthViolation(); err != nil {
		return 0, err
	}
	if r.hasContentLength {
		b = b[:min(int64(len(b)), r.remainingContentLength)]
	}
	n, err := r.str.Read(b)
	r.remainingContentLength -= int64(n)
	// Reading can also fail after the trailers were received, e.g. on a frame following the trailers.
	if err != nil {
		if trailer := r.str.receivedTrailer(); trailer != nil {
			*r.trailer = trailer
		}
	}
	if err := r.checkContentLengthViolation(); err != nil {
		return n, err
	}
	// A message whose content is shorter than its Content-Length is malformed (section 4.1.2 of RFC 9114).
	if err == io.EOF && r.hasContentLength && r.remainingContentLength > 0 {
		// A server may still send a response to a malformed request (e.g. a 400), so only a malformed response
		// resets the stream. This matters if the client is still sending the request body.
		if r.isResponse && !r.violatedContentLength {
			r.str.CancelRead(quic.StreamErrorCode(ErrCodeMessageError))
			r.str.CancelWrite(quic.StreamErrorCode(ErrCodeMessageError))
			r.violatedContentLength = true
		}
		return n, errTooLittleData
	}
	return n, err
}

func (r *body) Close() error {
	r.str.CancelRead(quic.StreamErrorCode(ErrCodeRequestCanceled))
	return nil
}

type requestBody struct {
	body
	connCtx      context.Context
	rcvdSettings <-chan struct{}
	getSettings  func() *Settings
}

var _ io.ReadCloser = &requestBody{}

func newRequestBody(str *Stream, contentLength int64, trailer *http.Header, connCtx context.Context, rcvdSettings <-chan struct{}, getSettings func() *Settings) *requestBody {
	return &requestBody{
		body:         *newBody(str, contentLength, trailer),
		connCtx:      connCtx,
		rcvdSettings: rcvdSettings,
		getSettings:  getSettings,
	}
}

type hijackableBody struct {
	body body

	// only set for the http.Response
	// The channel is closed when the user is done with this response:
	// either when Read() errors, or when Close() is called.
	reqDone     chan<- struct{}
	reqDoneOnce sync.Once
}

var _ io.ReadCloser = &hijackableBody{}

func newResponseBody(str *Stream, contentLength int64, trailer *http.Header, done chan<- struct{}) *hijackableBody {
	b := newBody(str, contentLength, trailer)
	b.isResponse = true
	return &hijackableBody{
		body:    *b,
		reqDone: done,
	}
}

func (r *hijackableBody) Read(b []byte) (int, error) {
	n, err := r.body.Read(b)
	if err != nil {
		r.requestDone()
	}
	return n, err
}

func (r *hijackableBody) requestDone() {
	if r.reqDone != nil {
		r.reqDoneOnce.Do(func() {
			close(r.reqDone)
		})
	}
}

func (r *hijackableBody) Close() error {
	r.requestDone()
	// If the EOF was read, CancelRead() is a no-op.
	r.body.str.CancelRead(quic.StreamErrorCode(ErrCodeRequestCanceled))
	return nil
}
