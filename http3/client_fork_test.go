package http3

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	quic "github.com/AeonDave/mp-quic-go"
	"github.com/AeonDave/mp-quic-go/quicvarint"
	"github.com/quic-go/qpack"
	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"
)

// Responses to HEAD requests and 304 responses have no content, even if they have a Content-Length header
// (section 8.6 of RFC 9110).
func TestClientResponseWithoutContent(t *testing.T) {
	for _, tc := range []struct {
		method string
		status int
	}{
		{method: http.MethodHead, status: http.StatusOK},
		{method: http.MethodGet, status: http.StatusNotModified},
	} {
		t.Run(fmt.Sprintf("%s %d", tc.method, tc.status), func(t *testing.T) {
			clientConn, serverConn := newConnPair(t)
			req, err := http.NewRequest(tc.method, "http://quic-go.net", nil)
			require.NoError(t, err)

			errChan := make(chan error, 1)
			go func() {
				rsp, err := (&Transport{}).NewClientConn(clientConn).RoundTrip(req)
				if err != nil {
					errChan <- err
					return
				}
				body, err := io.ReadAll(rsp.Body)
				if err == nil && len(body) > 0 {
					err = fmt.Errorf("unexpected body: %q", body)
				}
				errChan <- err
			}()

			ctx, cancel := context.WithTimeout(context.Background(), time.Second)
			defer cancel()
			str, err := serverConn.AcceptStream(ctx)
			require.NoError(t, err)
			str.SetReadDeadline(time.Now().Add(time.Second))
			decodeHeader(t, str)

			mockCtrl := gomock.NewController(t)
			buf := &bytes.Buffer{}
			rstr := NewMockDatagramStream(mockCtrl)
			rstr.EXPECT().StreamID().Return(quic.StreamID(42)).AnyTimes()
			rstr.EXPECT().Write(gomock.Any()).Do(buf.Write).AnyTimes()
			rw := newResponseWriter(newStream(rstr, nil, nil, nil), nil, tc.method, nil)
			rw.Header().Set("Content-Length", "100")
			rw.WriteHeader(tc.status)
			rw.Flush()
			_, err = str.Write(buf.Bytes())
			require.NoError(t, err)
			require.NoError(t, str.Close())

			select {
			case err := <-errChan:
				require.NoError(t, err)
			case <-time.After(time.Second):
				t.Fatal("timeout")
			}
		})
	}
}

// Malformed responses MUST be treated as a stream error, see section 4.1.2 of RFC 9114.
// This also applies to malformed trailers.
func TestClientResponseTrailerValidation(t *testing.T) {
	for _, tt := range trailerValidationTests(t) {
		t.Run(tt.name, func(t *testing.T) {
			clientConn, serverConn := newConnPair(t)
			cc := (&Transport{MaxResponseHeaderBytes: tt.maxHeaderBytes}).NewClientConn(clientConn)
			// The request body stays incomplete: a RESET_STREAM frame is ignored once the entire request was received.
			body, bodyWriter := io.Pipe()
			defer bodyWriter.Close()
			errChan := make(chan error, 1)
			go func() {
				rsp, err := cc.RoundTrip(httptest.NewRequest(http.MethodPost, "http://quic-go.net", body))
				if err != nil {
					errChan <- err
					return
				}
				_, err = io.ReadAll(rsp.Body)
				errChan <- err
			}()

			ctx, cancel := context.WithTimeout(context.Background(), time.Second)
			defer cancel()
			str, err := serverConn.AcceptStream(ctx)
			require.NoError(t, err)
			rsp := encodeResponse(t, http.StatusOK)
			rsp = append(rsp, (&dataFrame{Length: 6}).Append(nil)...)
			rsp = append(rsp, []byte("foobar")...)
			_, err = str.Write(append(rsp, tt.trailer...))
			require.NoError(t, err)

			select {
			case err := <-errChan:
				require.Error(t, err)
			case <-time.After(time.Second):
				t.Fatal("timeout")
			}
			expectStreamWriteReset(t, str, quic.StreamErrorCode(tt.errCode))
			// wait for the RESET_STREAM frame to be received
			time.Sleep(scaleDuration(10 * time.Millisecond))
			expectStreamReadReset(t, str, quic.StreamErrorCode(tt.errCode))
		})
	}
}

// testClientResponseConnError sends the response, and expects the client to close the connection.
// The response body is read if the client receives the response headers.
func testClientResponseConnError(t *testing.T, rsp []byte, errCode ErrCode) (body []byte, trailer http.Header) {
	t.Helper()
	return testClientResponseConnErrorForRequest(t, httptest.NewRequest(http.MethodGet, "http://quic-go.net", nil), rsp, errCode)
}

func testClientResponseConnErrorForRequest(t *testing.T, req *http.Request, rsp []byte, errCode ErrCode) (body []byte, trailer http.Header) {
	t.Helper()

	clientConn, serverConn := newConnPair(t)
	cc := (&Transport{}).NewClientConn(clientConn)
	type result struct {
		body    []byte
		trailer http.Header
		err     error
	}
	resultChan := make(chan result, 1)
	go func() {
		rsp, err := cc.RoundTrip(req)
		if err != nil {
			resultChan <- result{err: err}
			return
		}
		body, err := io.ReadAll(rsp.Body)
		resultChan <- result{body: body, trailer: rsp.Trailer, err: err}
	}()

	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	str, err := serverConn.AcceptStream(ctx)
	require.NoError(t, err)
	_, err = str.Write(rsp)
	require.NoError(t, err)

	var res result
	select {
	case res = <-resultChan:
		require.Error(t, res.err)
	case <-time.After(time.Second):
		t.Fatal("timeout")
	}
	expectConnClosedByPeer(t, serverConn, errCode)
	return res.body, res.trailer
}

// Some QPACK decoding errors MUST be treated as a connection error,
// see sections 2.2.3, 3.1 and 4.5.1.1 of RFC 9204.
func TestClientResponseHeadersQPACKConnectionError(t *testing.T) {
	for _, tt := range qpackConnectionErrorTests {
		t.Run(tt.name, func(t *testing.T) {
			testClientResponseConnError(t, encodeHeadersFrame(tt.fieldSection), ErrCodeQPACKDecompressionFailed)
		})
	}
}

func TestClientResponseTrailersQPACKConnectionError(t *testing.T) {
	for _, tt := range qpackConnectionErrorTests {
		t.Run(tt.name, func(t *testing.T) {
			rsp := encodeResponse(t, http.StatusOK)
			rsp = append(rsp, getDataFrame([]byte("foobar"))...)
			rsp = append(rsp, encodeHeadersFrame(tt.fieldSection)...)
			body, _ := testClientResponseConnError(t, rsp, ErrCodeQPACKDecompressionFailed)
			require.Equal(t, []byte("foobar"), body)
		})
	}
}

// Once the CONNECT method has completed, only DATA frames are allowed on the stream.
// Receipt of a HEADERS frame MUST be treated as a connection error of type H3_FRAME_UNEXPECTED,
// see section 4.4 of RFC 9114.
func TestClientHeadersOnConnectStream(t *testing.T) {
	req, err := http.NewRequest(http.MethodConnect, "https://quic-go.net:443", nil)
	require.NoError(t, err)
	rsp := encodeResponse(t, http.StatusOK)
	rsp = append(rsp, getDataFrame([]byte("foobar"))...)
	rsp = append(rsp, encodeTrailerFrame(t, qpack.HeaderField{Name: "foo", Value: "bar"})...)
	body, trailer := testClientResponseConnErrorForRequest(t, req, rsp, ErrCodeFrameUnexpected)
	require.Equal(t, []byte("foobar"), body)
	require.Empty(t, trailer)
}

// A CONNECT request that failed is an ordinary request: the response can have trailers.
func TestClientTrailersAfterFailedConnect(t *testing.T) {
	clientConn, serverConn := newConnPair(t)
	cc := (&Transport{}).NewClientConn(clientConn)
	type result struct {
		status  int
		body    []byte
		trailer http.Header
		err     error
	}
	resultChan := make(chan result, 1)
	go func() {
		req, err := http.NewRequest(http.MethodConnect, "https://quic-go.net:443", nil)
		if err != nil {
			resultChan <- result{err: err}
			return
		}
		rsp, err := cc.RoundTrip(req)
		if err != nil {
			resultChan <- result{err: err}
			return
		}
		body, err := io.ReadAll(rsp.Body)
		resultChan <- result{status: rsp.StatusCode, body: body, trailer: rsp.Trailer, err: err}
	}()

	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	str, err := serverConn.AcceptStream(ctx)
	require.NoError(t, err)
	rsp := encodeResponse(t, http.StatusForbidden)
	rsp = append(rsp, getDataFrame([]byte("foobar"))...)
	rsp = append(rsp, encodeTrailerFrame(t, qpack.HeaderField{Name: "foo", Value: "bar"})...)
	_, err = str.Write(rsp)
	require.NoError(t, err)
	require.NoError(t, str.Close())

	select {
	case res := <-resultChan:
		require.NoError(t, res.err)
		require.Equal(t, http.StatusForbidden, res.status)
		require.Equal(t, []byte("foobar"), res.body)
		require.Equal(t, http.Header{"Foo": []string{"bar"}}, res.trailer)
	case <-time.After(time.Second):
		t.Fatal("timeout")
	}
}

// A field section that doesn't reference the dynamic table can use any value for the Base,
// see section 4.5.1.2 of RFC 9204.
func TestClientResponseHeadersNonZeroBase(t *testing.T) {
	fieldSection := encodeFieldSection(t, qpack.HeaderField{Name: ":status", Value: "418"})
	require.Equal(t, []byte{0x00, 0x00}, fieldSection[:2])
	fieldSection[1] = 0x05 // Sign 0, Delta Base 5
	rsp := testClientRequest(t, false, http.MethodGet, encodeHeadersFrame(fieldSection))
	require.Equal(t, http.StatusTeapot, rsp.StatusCode)
}

// A DATA or HEADERS frame after the trailing HEADERS frame MUST be treated
// as a connection error of type H3_FRAME_UNEXPECTED, see section 4.1 of RFC 9114.
func TestClientFramesAfterResponseTrailers(t *testing.T) {
	for _, tc := range []struct {
		name  string
		frame []byte
	}{
		{name: "DATA", frame: getDataFrame([]byte("foo"))},
		{name: "HEADERS", frame: encodeTrailerFrame(t, qpack.HeaderField{Name: "bar", Value: "baz"})},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rsp := encodeResponse(t, http.StatusOK)
			rsp = append(rsp, getDataFrame([]byte("foobar"))...)
			rsp = append(rsp, encodeTrailerFrame(t, qpack.HeaderField{Name: "foo", Value: "bar"})...)
			rsp = append(rsp, tc.frame...)
			body, trailer := testClientResponseConnError(t, rsp, ErrCodeFrameUnexpected)
			require.Equal(t, []byte("foobar"), body)
			require.Equal(t, http.Header{"Foo": []string{"bar"}}, trailer)
		})
	}
}

// appendPushPromiseFrame appends a PUSH_PROMISE frame with an empty field section.
func appendPushPromiseFrame(b []byte, pushID uint64) []byte {
	b = quicvarint.Append(b, 0x5)
	b = quicvarint.Append(b, uint64(quicvarint.Len(pushID)+2))
	b = quicvarint.Append(b, pushID)
	return append(b, 0, 0) // field section prefix
}

// The client never sends MAX_PUSH_ID, so a PUSH_PROMISE frame is a connection error of type H3_ID_ERROR
// (section 4.6 of RFC 9114). CANCEL_PUSH and MAX_PUSH_ID frames are only sent on the control stream
// (sections 7.2.3 and 7.2.7 of RFC 9114).
func TestClientPushFramesOnRequestStream(t *testing.T) {
	for _, tc := range []struct {
		name    string
		frame   []byte
		errCode ErrCode
	}{
		{name: "PUSH_PROMISE", frame: appendPushPromiseFrame(nil, 0), errCode: ErrCodeIDError},
		{name: "CANCEL_PUSH", frame: (&cancelPushFrame{PushID: 0}).Append(nil), errCode: ErrCodeFrameUnexpected},
		{name: "MAX_PUSH_ID", frame: (&maxPushIDFrame{PushID: 0}).Append(nil), errCode: ErrCodeFrameUnexpected},
		// A frame that is not allowed on the stream is unexpected, even if it is malformed.
		{name: "CANCEL_PUSH without payload", frame: []byte{0x3, 0x0}, errCode: ErrCodeFrameUnexpected},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Run("before HEADERS", func(t *testing.T) {
				testClientResponseConnError(t, append(tc.frame, encodeResponse(t, http.StatusOK)...), tc.errCode)
			})
			t.Run("in the body", func(t *testing.T) {
				rsp := encodeResponse(t, http.StatusOK)
				rsp = append(rsp, getDataFrame([]byte("foo"))...)
				rsp = append(rsp, tc.frame...)
				rsp = append(rsp, getDataFrame([]byte("bar"))...)
				body, _ := testClientResponseConnError(t, rsp, tc.errCode)
				require.Equal(t, []byte("foo"), body)
			})
		})
	}
}
