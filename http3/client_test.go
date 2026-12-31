package http3

import (
	"bytes"
	"compress/gzip"
	"context"
	"fmt"
	"io"
	mrand "math/rand/v2"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	quic "github.com/AeonDave/mp-quic-go"
	"github.com/AeonDave/mp-quic-go/http3/qlog"
	"github.com/AeonDave/mp-quic-go/qlogwriter"
	"github.com/AeonDave/mp-quic-go/quicvarint"
	"github.com/AeonDave/mp-quic-go/testutils/events"
	"github.com/quic-go/qpack"

	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"
)

func TestClientSettings(t *testing.T) {
	t.Run("enable datagrams", func(t *testing.T) {
		testClientSettings(t, true, nil)
	})
	t.Run("additional settings", func(t *testing.T) {
		testClientSettings(t, false, map[uint64]uint64{13: 37})
	})
}

func testClientSettings(t *testing.T, enableDatagrams bool, other map[uint64]uint64) {
	tr := &Transport{
		EnableDatagrams:    enableDatagrams,
		AdditionalSettings: other,
	}

	var eventRecorder events.Recorder
	clientConn, serverConn := newConnPair(t, withClientRecorder(&eventRecorder))
	cc := tr.NewClientConn(clientConn)
	require.Equal(t, clientConn.LocalAddr(), cc.LocalAddr())
	require.Equal(t, clientConn.RemoteAddr(), cc.RemoteAddr())

	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	str, err := serverConn.AcceptUniStream(ctx)
	require.NoError(t, err)

	str.SetReadDeadline(time.Now().Add(time.Second))
	typ, err := quicvarint.Read(quicvarint.NewReader(str))
	require.NoError(t, err)
	require.EqualValues(t, streamTypeControlStream, typ)
	fp := (&frameParser{r: str})
	f, err := fp.ParseNext(nil)
	require.NoError(t, err)
	require.IsType(t, &settingsFrame{}, f)
	settingsFrame := f.(*settingsFrame)
	require.Equal(t, settingsFrame.Datagram, enableDatagrams)
	require.Equal(t, settingsFrame.Other, other)

	datagramValue := int64(-1)
	if enableDatagrams {
		datagramValue = 1
	}
	require.Equal(t,
		[]qlogwriter.Event{
			qlog.FrameCreated{
				StreamID: str.StreamID(),
				Raw:      qlog.RawInfo{Length: 10, PayloadLength: qlog.OmitLength},
				Frame: qlog.Frame{
					Frame: qlog.SettingsFrame{
						MaxFieldSectionSize: defaultMaxResponseHeaderBytes,
						Datagram:            datagramValue,
						ExtendedConnect:     -1,
						Other:               other,
					},
				},
			},
		},
		filterQlogEventsForFrame(eventRecorder.Events(qlog.FrameCreated{}), qlog.SettingsFrame{}),
	)
	require.Equal(t,
		[]qlogwriter.Event{
			qlog.StreamTypeSet{
				Initiator:  qlog.InitiatorLocal,
				StreamID:   str.StreamID(),
				StreamType: qlog.StreamTypeControl,
			},
		},
		eventRecorder.Events(qlog.StreamTypeSet{}),
	)
}

func encodeResponse(t *testing.T, status int) []byte {
	t.Helper()

	mockCtrl := gomock.NewController(t)
	buf := &bytes.Buffer{}
	rstr := NewMockDatagramStream(mockCtrl)
	rstr.EXPECT().StreamID().Return(quic.StreamID(42)).AnyTimes()
	rstr.EXPECT().Write(gomock.Any()).DoAndReturn(buf.Write).AnyTimes()
	rw := newResponseWriter(newStream(rstr, nil, nil, nil), nil, http.MethodGet, nil)
	rw.WriteHeader(status)
	rw.Flush()
	return buf.Bytes()
}

func TestClientRequest(t *testing.T) {
	t.Run("GET", func(t *testing.T) {
		rsp := testClientRequest(t, false, http.MethodGet, encodeResponse(t, http.StatusTeapot))
		require.Equal(t, http.StatusTeapot, rsp.StatusCode)
		require.Equal(t, "HTTP/3.0", rsp.Proto)
		require.Equal(t, 3, rsp.ProtoMajor)
		require.NotNil(t, rsp.Request)
	})

	t.Run("GET 0-RTT", func(t *testing.T) {
		rsp := testClientRequest(t, true, http.MethodGet, encodeResponse(t, http.StatusOK))
		require.Equal(t, http.StatusOK, rsp.StatusCode)
	})

	t.Run("HEAD", func(t *testing.T) {
		rsp := testClientRequest(t, false, http.MethodHead, encodeResponse(t, http.StatusTeapot))
		require.Equal(t, http.StatusTeapot, rsp.StatusCode)
	})

	t.Run("HEAD 0-RTT", func(t *testing.T) {
		rsp := testClientRequest(t, true, http.MethodHead, encodeResponse(t, http.StatusOK))
		require.Equal(t, http.StatusOK, rsp.StatusCode)
	})
}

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

func testClientRequest(t *testing.T, use0RTT bool, method string, rspBytes []byte) *http.Response {
	clientConn, serverConn := newConnPair(t)

	reqMethod := method
	if use0RTT {
		switch method {
		case http.MethodGet:
			reqMethod = MethodGet0RTT
		case http.MethodHead:
			reqMethod = MethodHead0RTT
		}
	}
	req, err := http.NewRequest(reqMethod, "http://quic-go.net", nil)
	require.NoError(t, err)

	type result struct {
		rsp *http.Response
		err error
	}
	resultChan := make(chan result, 1)
	go func() {
		cc := (&Transport{}).NewClientConn(clientConn)
		rsp, err := cc.RoundTrip(req)
		resultChan <- result{rsp: rsp, err: err}
	}()

	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	str, err := serverConn.AcceptStream(ctx)
	require.NoError(t, err)
	str.SetReadDeadline(time.Now().Add(time.Second))

	hfs := decodeHeader(t, str)
	require.Equal(t, []string{method}, hfs[":method"])

	_, err = str.Write(rspBytes)
	require.NoError(t, err)

	var res result
	select {
	case res = <-resultChan:
		require.NoError(t, res.err)
	case <-time.After(time.Second):
		t.Fatal("timeout")
	}

	// make sure the http.Request.Method value was not modified
	if use0RTT {
		switch reqMethod {
		case MethodGet0RTT:
			require.Equal(t, req.Method, MethodGet0RTT)
		case MethodHead0RTT:
			require.Equal(t, req.Method, MethodHead0RTT)
		}
	}
	return res.rsp
}

func randomString(length int) string {
	const alphabet = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
	b := make([]byte, length)
	for i := range b {
		n := mrand.IntN(len(alphabet))
		b[i] = alphabet[n]
	}
	return string(b)
}

func TestClientRequestError(t *testing.T) {
	clientConn, serverConn := newConnPair(t)

	req, err := http.NewRequest(http.MethodGet, "http://quic-go.net", nil)
	require.NoError(t, err)
	for range 1000 {
		req.Header.Add(randomString(50), randomString(50))
	}

	type result struct {
		rsp *http.Response
		err error
	}
	resultChan := make(chan result, 1)
	go func() {
		cc := (&Transport{}).NewClientConn(clientConn)
		rsp, err := cc.RoundTrip(req)
		resultChan <- result{rsp: rsp, err: err}
	}()

	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	str, err := serverConn.AcceptStream(ctx)
	require.NoError(t, err)
	str.CancelRead(quic.StreamErrorCode(ErrCodeExcessiveLoad))

	_, err = str.Write(encodeResponse(t, http.StatusTeapot))
	require.NoError(t, err)

	var res result
	select {
	case res = <-resultChan:
		require.NoError(t, res.err)
		require.Equal(t, http.StatusTeapot, res.rsp.StatusCode)
	case <-time.After(time.Second):
		t.Fatal("timeout")
	}
}

func TestClientResponseValidation(t *testing.T) {
	t.Run("HEADERS frame too large", func(t *testing.T) {
		require.ErrorContains(t,
			testClientResponseValidation(t,
				&Transport{MaxResponseHeaderBytes: 1337},
				(&headersFrame{Length: 1338}).Append(nil),
				quic.StreamErrorCode(ErrCodeFrameError),
			),
			"http3: HEADERS frame too large",
		)
	})

	t.Run("invalid headers", func(t *testing.T) {
		headerBuf := &bytes.Buffer{}
		enc := qpack.NewEncoder(headerBuf)
		// not a valid response pseudo header
		require.NoError(t, enc.WriteField(qpack.HeaderField{Name: ":method", Value: "GET"}))
		require.NoError(t, enc.Close())
		b := (&headersFrame{Length: uint64(headerBuf.Len())}).Append(nil)
		b = append(b, headerBuf.Bytes()...)

		require.ErrorContains(t,
			testClientResponseValidation(t, &Transport{}, b, quic.StreamErrorCode(ErrCodeMessageError)),
			"invalid response pseudo header",
		)
	})
}

func testClientResponseValidation(t *testing.T, tr *Transport, rsp []byte, expectedReset quic.StreamErrorCode) error {
	clientConn, serverConn := newConnPair(t)

	cc := tr.NewClientConn(clientConn)
	errChan := make(chan error)
	go func() {
		_, err := cc.RoundTrip(httptest.NewRequest(http.MethodGet, "http://quic-go.net", nil))
		errChan <- err
	}()

	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	str, err := serverConn.AcceptStream(ctx)
	require.NoError(t, err)
	_, err = str.Write(rsp)
	require.NoError(t, err)

	select {
	case err := <-errChan:
		expectStreamWriteReset(t, str, expectedReset)
		// The client closes the stream after sending the request,
		// so we need to wait for the RESET_STREAM frame to be received.
		time.Sleep(scaleDuration(10 * time.Millisecond))
		expectStreamReadReset(t, str, expectedReset)
		return err
	case <-time.After(time.Second):
		t.Fatal("timeout")
	}
	panic("unreachable")
}

func TestClientRequestLengthLimit(t *testing.T) {
	clientConn, serverConn := newConnPair(t)

	cc := (&Transport{}).NewClientConn(clientConn)
	errChan := make(chan error)
	body := bytes.NewBufferString("request body")
	go func() {
		req := httptest.NewRequest(http.MethodPost, "http://quic-go.net", body)
		req.ContentLength = 8
		_, err := cc.RoundTrip(req)
		errChan <- err
	}()

	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	str, err := serverConn.AcceptStream(ctx)
	require.NoError(t, err)

	_, err = io.ReadAll(str)
	var strErr *quic.StreamError
	require.ErrorAs(t, err, &strErr)
	require.Equal(t, quic.StreamErrorCode(ErrCodeRequestCanceled), strErr.ErrorCode)

	_, err = str.Write(encodeResponse(t, http.StatusTeapot))
	require.NoError(t, err)

	select {
	case err := <-errChan:
		require.NoError(t, err)
	case <-time.After(time.Second):
		t.Fatal("timeout")
	}
}

func TestClientExtendedConnect(t *testing.T) {
	t.Run("enabled", func(t *testing.T) {
		testClientExtendedConnect(t, true)
	})

	t.Run("disabled", func(t *testing.T) {
		testClientExtendedConnect(t, false)
	})
}

func testClientExtendedConnect(t *testing.T, enabled bool) {
	clientConn, serverConn := newConnPair(t)

	cc := (&Transport{}).NewClientConn(clientConn)
	req, err := http.NewRequest(http.MethodConnect, "http://quic-go.net", nil)
	require.NoError(t, err)
	req.Proto = "connect"

	errChan := make(chan error)
	go func() {
		_, err := cc.RoundTrip(req)
		errChan <- err
	}()

	select {
	case <-errChan:
		t.Fatal("RoundTrip should have blocked until SETTINGS were received")
	case <-time.After(scaleDuration(10 * time.Millisecond)):
	}

	// now send the SETTINGS
	settingsStr, err := serverConn.OpenUniStream()
	require.NoError(t, err)
	settingsStr.SetWriteDeadline(time.Now().Add(time.Second))
	settingsFrame := &settingsFrame{ExtendedConnect: enabled}
	_, err = settingsStr.Write(settingsFrame.Append(quicvarint.Append(nil, streamTypeControlStream)))
	require.NoError(t, err)

	select {
	case <-cc.ReceivedSettings():
	case <-time.After(time.Second):
		t.Fatal("timeout waiting for settings")
	}
	settings := cc.Settings()
	require.Equal(t, enabled, settings.EnableExtendedConnect)

	if enabled {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		str, err := serverConn.AcceptStream(ctx)
		require.NoError(t, err)
		str.CancelRead(1337)
		str.CancelWrite(1337)
	}

	select {
	case err := <-errChan:
		if enabled {
			require.ErrorIs(t, err, &Error{Remote: true, ErrorCode: 1337})
		} else {
			require.EqualError(t, err, "http3: server didn't enable Extended CONNECT")
		}
	case <-time.After(time.Second):
		t.Fatal("timeout")
	}
}

func TestClientExtendedConnectCancelBeforeSettings(t *testing.T) {
	clientConn, _ := newConnPair(t)

	cc := (&Transport{}).NewClientConn(clientConn)
	ctx, cancel := context.WithCancel(context.Background())
	req, err := http.NewRequestWithContext(ctx, http.MethodConnect, "http://quic-go.net", nil)
	require.NoError(t, err)
	req.Proto = "connect"

	errChan := make(chan error)
	go func() {
		_, err := cc.RoundTrip(req)
		errChan <- err
	}()

	select {
	case <-errChan:
		t.Fatal("RoundTrip should have blocked until SETTINGS were received")
	case <-time.After(scaleDuration(10 * time.Millisecond)):
	}

	cancel()
	select {
	case err := <-errChan:
		require.ErrorIs(t, err, context.Canceled)
	case <-time.After(time.Second):
		t.Fatal("timeout")
	}
}

func TestClientRejectsDatagrams(t *testing.T) {
	clientConn, serverConn := newConnPair(t, withDatagrams())
	cc := (&Transport{EnableDatagrams: true}).NewClientConn(clientConn)
	controlStr, err := serverConn.OpenUniStream()
	require.NoError(t, err)
	_, err = controlStr.Write((&settingsFrame{Datagram: true}).Append(quicvarint.Append(nil, streamTypeControlStream)))
	require.NoError(t, err)

	str, err := cc.OpenRequestStream(context.Background())
	require.NoError(t, err)
	req, err := http.NewRequest(http.MethodGet, "https://quic-go.net", nil)
	require.NoError(t, err)
	require.NoError(t, str.SendRequestHeader(req))
	serverStr, err := serverConn.AcceptStream(context.Background())
	require.NoError(t, err)
	require.NoError(t, serverConn.SendDatagram(quicvarint.Append(nil, uint64(serverStr.StreamID()/4))))
	expectStreamWriteReset(t, serverStr, quic.StreamErrorCode(ErrCodeDatagramError))
}

func TestClient1xxHandling(t *testing.T) {
	t.Run("a few early hints", func(t *testing.T) {
		testClient1xxHandling(t, max1xxResponses, false)
	})
	t.Run("too many early hints", func(t *testing.T) {
		testClient1xxHandling(t, max1xxResponses+1, true)
	})
}

func testClient1xxHandling(t *testing.T, numEarlyHints int, tooMany bool) {
	var rspBuf bytes.Buffer
	rstr := NewMockDatagramStream(gomock.NewController(t))
	rstr.EXPECT().StreamID().Return(quic.StreamID(42)).AnyTimes()
	rstr.EXPECT().Write(gomock.Any()).DoAndReturn(rspBuf.Write).AnyTimes()
	rw := newResponseWriter(newStream(rstr, nil, nil, nil), nil, http.MethodGet, nil)
	rw.header.Add("Link", "foo")
	rw.header.Add("Link", "bar")
	for range numEarlyHints {
		rw.WriteHeader(http.StatusEarlyHints)
	}
	rw.WriteHeader(http.StatusOK)
	rw.Flush()
	rspBytes := rspBuf.Bytes()

	clientConn, serverConn := newConnPair(t)

	type result struct {
		rsp *http.Response
		err error
	}
	resultChan := make(chan result, 1)
	go func() {
		cc := (&Transport{}).NewClientConn(clientConn)
		rsp, err := cc.RoundTrip(httptest.NewRequest(http.MethodGet, "http://quic-go.net", nil))
		resultChan <- result{rsp: rsp, err: err}
	}()

	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	str, err := serverConn.AcceptStream(ctx)
	require.NoError(t, err)

	// request headers
	hfs := decodeHeader(t, str)
	require.Equal(t, hfs[":method"], []string{http.MethodGet})

	_, err = str.Write(rspBytes)
	require.NoError(t, err)

	var rsp *http.Response
	select {
	case res := <-resultChan:
		if tooMany {
			require.EqualError(t, res.err, "http3: too many 1xx informational responses")
			return
		}
		require.NoError(t, res.err)
		rsp = res.rsp
	case <-time.After(time.Second):
		t.Fatal("timeout")
	}

	require.Equal(t, []string{"foo", "bar"}, rsp.Header["Link"])
	require.Equal(t, http.StatusOK, rsp.StatusCode)
}

func TestClientGzip(t *testing.T) {
	var buf bytes.Buffer
	w := gzip.NewWriter(&buf)
	w.Write([]byte("foobar"))
	w.Close()
	gzippedFoobar := buf.Bytes()

	t.Run("gzipped", func(t *testing.T) {
		testClientGzip(t, gzippedFoobar, []byte("foobar"), false, true, http.MethodGet, http.StatusOK)
	})
	t.Run("not gzipped", func(t *testing.T) {
		testClientGzip(t, []byte("foobar"), []byte("foobar"), false, false, http.MethodGet, http.StatusOK)
	})
	t.Run("disable compression", func(t *testing.T) {
		testClientGzip(t, gzippedFoobar, gzippedFoobar, true, true, http.MethodGet, http.StatusOK)
	})
	t.Run("successful CONNECT", func(t *testing.T) {
		rsp := testClientGzip(t, gzippedFoobar, gzippedFoobar, false, true, http.MethodConnect, http.StatusOK)
		require.Equal(t, "gzip", rsp.Header.Get("Content-Encoding"))
	})
	t.Run("failed CONNECT", func(t *testing.T) {
		testClientGzip(t, gzippedFoobar, []byte("foobar"), false, true, http.MethodConnect, http.StatusBadRequest)
	})
}

func TestClientConnectIgnoresContentLength(t *testing.T) {
	var hdr bytes.Buffer
	enc := qpack.NewEncoder(&hdr)
	require.NoError(t, enc.WriteField(qpack.HeaderField{Name: ":status", Value: "200"}))
	require.NoError(t, enc.WriteField(qpack.HeaderField{Name: "content-length", Value: "3"}))

	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	clientConn, serverConn := newConnPair(t)
	go func() {
		str, err := serverConn.AcceptStream(ctx)
		if err != nil {
			return
		}
		str.Write(append((&headersFrame{Length: uint64(hdr.Len())}).Append(nil), hdr.Bytes()...))
		str.Write(getDataFrame([]byte("foobar")))
		// only DATA frames are allowed once the CONNECT method has completed
		writeTrailers(str, http.Header{"Foo": {"bar"}}, str.StreamID(), nil)
		str.Close()
	}()

	req := httptest.NewRequestWithContext(ctx, http.MethodConnect, "http://quic-go.net", nil)
	rsp, err := (&Transport{}).NewClientConn(clientConn).RoundTrip(req)
	require.NoError(t, err)
	body, err := io.ReadAll(rsp.Body)
	require.ErrorContains(t, err, "HEADERS frame received on a CONNECT stream")
	require.Equal(t, []byte("foobar"), body)
}

func testClientGzip(t *testing.T,
	data []byte,
	expectedRsp []byte,
	transportDisableCompression bool,
	responseAddContentEncoding bool,
	method string,
	status int,
) *http.Response {
	var rspBuf bytes.Buffer
	rstr := NewMockDatagramStream(gomock.NewController(t))
	rstr.EXPECT().StreamID().Return(quic.StreamID(42)).AnyTimes()
	rstr.EXPECT().Write(gomock.Any()).DoAndReturn(rspBuf.Write).AnyTimes()
	rw := newResponseWriter(newStream(rstr, nil, nil, nil), nil, http.MethodGet, nil)
	rw.WriteHeader(status)
	if responseAddContentEncoding {
		rw.header.Add("Content-Encoding", "gzip")
	}
	rw.Write(data)
	rw.Flush()

	clientConn, serverConn := newConnPair(t)

	type result struct {
		rsp *http.Response
		err error
	}
	resultChan := make(chan result)
	go func() {
		cc := (&Transport{DisableCompression: transportDisableCompression}).NewClientConn(clientConn)
		rsp, err := cc.RoundTrip(httptest.NewRequest(method, "http://quic-go.net", nil))
		resultChan <- result{rsp: rsp, err: err}
	}()

	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	str, err := serverConn.AcceptStream(ctx)
	require.NoError(t, err)

	// request headers
	str.SetReadDeadline(time.Now().Add(time.Second))
	hfs := decodeHeader(t, str)
	if transportDisableCompression {
		require.NotContains(t, hfs, "accept-encoding")
	} else {
		require.Equal(t, hfs["accept-encoding"], []string{"gzip"})
	}

	_, err = str.Write(rspBuf.Bytes())
	require.NoError(t, err)
	require.NoError(t, str.Close())

	var rsp *http.Response
	select {
	case res := <-resultChan:
		require.NoError(t, res.err)
		rsp = res.rsp
	case <-time.After(time.Second):
		t.Fatal("timeout")
	}

	require.Equal(t, status, rsp.StatusCode)
	body, err := io.ReadAll(rsp.Body)
	require.NoError(t, err)
	require.Equal(t, expectedRsp, body)
	return rsp
}

func TestClientRequestCancellation(t *testing.T) {
	clientConn, serverConn := newConnPair(t)

	requestCtx, requestCancel := context.WithCancel(context.Background())
	req, err := http.NewRequestWithContext(requestCtx, http.MethodGet, "http://quic-go.net", nil)
	require.NoError(t, err)

	type result struct {
		rsp *http.Response
		err error
	}
	resultChan := make(chan result)
	go func() {
		cc := (&Transport{}).NewClientConn(clientConn)
		rsp, err := cc.RoundTrip(req)
		resultChan <- result{rsp: rsp, err: err}
	}()

	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	str, err := serverConn.AcceptStream(ctx)
	require.NoError(t, err)

	_, err = str.Write(encodeResponse(t, http.StatusTeapot))
	require.NoError(t, err)

	select {
	case res := <-resultChan:
		require.NoError(t, res.err)
		require.Equal(t, http.StatusTeapot, res.rsp.StatusCode)
	case <-time.After(time.Second):
		t.Fatal("timeout")
	}
	requestCancel()

	expectStreamWriteReset(t, str, quic.StreamErrorCode(ErrCodeRequestCanceled))
}

func TestClientConnGoAway(t *testing.T) {
	t.Run("no active streams", func(t *testing.T) {
		testClientConnGoAway(t, false)
	})

	t.Run("active stream", func(t *testing.T) {
		testClientConnGoAway(t, true)
	})
}

func testClientConnGoAway(t *testing.T, withStream bool) {
	var clientEventRecorder events.Recorder
	clientConn, serverConn := newConnPair(t, withClientRecorder(&clientEventRecorder))

	cc := (&Transport{}).NewClientConn(clientConn)

	var str *RequestStream
	if withStream {
		s, err := cc.OpenRequestStream(context.Background())
		require.NoError(t, err)
		str = s
	}

	// server sends control stream with SETTINGS and GOAWAY
	b := quicvarint.Append(nil, streamTypeControlStream)
	b = (&settingsFrame{}).Append(b)
	b = (&goAwayFrame{StreamID: 8}).Append(b)
	controlStr, err := serverConn.OpenUniStream()
	require.NoError(t, err)
	_, err = controlStr.Write(b)
	require.NoError(t, err)

	// the connection should be closed after the stream is closed
	if withStream {
		select {
		case <-serverConn.Context().Done():
			t.Fatal("connection closed")
		case <-time.After(scaleDuration(10 * time.Millisecond)):
		}

		// GOAWAY allows the request that was already open to finish.
		str.Close()
		str.CancelRead(1337)
	}

	select {
	case <-serverConn.Context().Done():
		require.ErrorIs(t,
			context.Cause(serverConn.Context()),
			&quic.ApplicationError{Remote: true, ErrorCode: quic.ApplicationErrorCode(ErrCodeNoError)},
		)
	case <-time.After(time.Second):
		t.Fatal("timeout waiting for close")
	}

	expectedLen, expectedPayloadLen := expectedFrameLength(t, &goAwayFrame{StreamID: 8})
	require.Equal(t,
		[]qlogwriter.Event{
			qlog.FrameParsed{
				StreamID: controlStr.StreamID(),
				Raw:      qlog.RawInfo{PayloadLength: expectedPayloadLen, Length: expectedLen},
				Frame:    qlog.Frame{Frame: qlog.GoAwayFrame{StreamID: 8}},
			},
		},
		filterQlogEventsForFrame(clientEventRecorder.Events(qlog.FrameParsed{}), qlog.GoAwayFrame{StreamID: 8}),
	)
}

func TestClientConnGoAwayConcurrent(t *testing.T) {
	clientConn, serverConn := newConnPair(t, withServerBidiStreamLimit(2)) // allows streams 0 and 4

	cc := (&Transport{}).NewClientConn(clientConn)

	// peer sends control stream with SETTINGS, but not GOAWAY yet
	b := quicvarint.Append(nil, streamTypeControlStream)
	b = (&settingsFrame{}).Append(b)
	controlStr, err := serverConn.OpenUniStream()
	require.NoError(t, err)
	_, err = controlStr.Write(b)
	require.NoError(t, err)

	select {
	case <-serverConn.Context().Done():
		t.Fatal("connection closed")
	case <-time.After(scaleDuration(10 * time.Millisecond)):
	}

	// Consume both streams the server allows, but keep their receive sides open.
	for range 2 {
		str, err := cc.OpenRequestStream(context.Background())
		require.NoError(t, err)
		require.NoError(t, str.Close())
	}

	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	sstr0, err := serverConn.AcceptStream(ctx)
	require.NoError(t, err)
	require.Equal(t, quic.StreamID(0), sstr0.StreamID())
	sstr4, err := serverConn.AcceptStream(ctx)
	require.NoError(t, err)
	require.Equal(t, quic.StreamID(4), sstr4.StreamID())

	// Both of these calls will block in OpenStreamSync.
	errChan := make(chan error, 2)
	for range 2 {
		go func() {
			str, err := cc.OpenRequestStream(context.Background())
			if err == nil {
				str.Close()
			}
			errChan <- err
		}()
	}

	select {
	case <-errChan:
		t.Fatal("OpenStreamSync calls should have blocked")
	case <-time.After(scaleDuration(10 * time.Millisecond)):
	}

	// Send a GOAWAY with a stream ID higher than the next stream ID.
	b = (&goAwayFrame{StreamID: 12}).Append(nil)
	_, err = controlStr.Write(b)
	require.NoError(t, err)

	// The GOAWAY stream ID only applies to requests already in flight. Even though
	// stream 8 would be below the limit, no new request stream may be opened.
	for range 2 {
		select {
		case err := <-errChan:
			require.ErrorIs(t, err, errGoAway)
		case <-time.After(time.Second):
			t.Fatal("timeout")
		}
	}

	// The streams opened before GOAWAY are not canceled.
	buf := make([]byte, 1)
	_, err = sstr0.Read(buf)
	require.ErrorIs(t, err, io.EOF)
	_, err = sstr4.Read(buf)
	require.ErrorIs(t, err, io.EOF)

	// Complete stream 0 to free stream credit, while stream 4 keeps the connection alive.
	require.NoError(t, sstr0.Close())

	// Calls made after receiving GOAWAY fail even when stream credit is available.
	openCtx, openCancel := context.WithTimeout(context.Background(), time.Second)
	defer openCancel()
	_, err = cc.OpenRequestStream(openCtx)
	require.ErrorIs(t, err, errGoAway)

	// In particular, the client didn't open and cancel stream 8 behind the caller's back.
	noStreamCtx, noStreamCancel := context.WithTimeout(context.Background(), scaleDuration(10*time.Millisecond))
	defer noStreamCancel()
	_, err = serverConn.AcceptStream(noStreamCtx)
	require.ErrorIs(t, err, context.DeadlineExceeded)

	require.NoError(t, sstr4.Close())
}

func TestClientConnGoAwayFailures(t *testing.T) {
	t.Run("invalid frame", func(t *testing.T) {
		b := (&settingsFrame{}).Append(nil)
		// a GOAWAY frame with a payload that is longer than the stream ID
		b = quicvarint.Append(b, 0x7)
		b = quicvarint.Append(b, 2)
		b = append(b, 0, 0)
		testClientConnGoAwayFailures(t, b, nil, ErrCodeFrameError)
	})

	t.Run("second SETTINGS", func(t *testing.T) {
		b := (&settingsFrame{}).Append(nil)
		b = (&settingsFrame{}).Append(b)
		testClientConnGoAwayFailures(t, b, nil, ErrCodeFrameUnexpected)
	})

	// section 7.2.7 of RFC 9114
	t.Run("MAX_PUSH_ID", func(t *testing.T) {
		b := (&settingsFrame{}).Append(nil)
		b = (&maxPushIDFrame{PushID: 1}).Append(b)
		testClientConnGoAwayFailures(t, b, nil, ErrCodeFrameUnexpected)
	})

	// The client never sends MAX_PUSH_ID, so the push ID is larger than the maximum push ID,
	// see section 7.2.3 of RFC 9114.
	t.Run("CANCEL_PUSH", func(t *testing.T) {
		b := (&settingsFrame{}).Append(nil)
		b = (&cancelPushFrame{PushID: 0}).Append(b)
		testClientConnGoAwayFailures(t, b, nil, ErrCodeIDError)
	})

	// section 7.2.5 of RFC 9114: PUSH_PROMISE frames are sent on request streams
	t.Run("PUSH_PROMISE", func(t *testing.T) {
		b := (&settingsFrame{}).Append(nil)
		b = appendPushPromiseFrame(b, 0)
		testClientConnGoAwayFailures(t, b, nil, ErrCodeFrameUnexpected)
	})

	t.Run("not a GOAWAY", func(t *testing.T) {
		b := (&settingsFrame{}).Append(nil)
		// GOAWAY is the only allowed frame type after SETTINGS
		b = (&headersFrame{}).Append(b)
		testClientConnGoAwayFailures(t, b, nil, ErrCodeFrameUnexpected)
	})

	t.Run("stream closed before GOAWAY", func(t *testing.T) {
		testClientConnGoAwayFailures(t, (&settingsFrame{}).Append(nil), io.EOF, ErrCodeClosedCriticalStream)
	})

	t.Run("stream reset before GOAWAY", func(t *testing.T) {
		testClientConnGoAwayFailures(t,
			(&settingsFrame{}).Append(nil),
			&quic.StreamError{Remote: true, ErrorCode: 42},
			ErrCodeClosedCriticalStream,
		)
	})

	t.Run("invalid stream ID", func(t *testing.T) {
		data := (&settingsFrame{}).Append(nil)
		data = (&goAwayFrame{StreamID: 1}).Append(data)
		testClientConnGoAwayFailures(t, data, nil, ErrCodeIDError)
	})

	t.Run("increased stream ID", func(t *testing.T) {
		localConn, peerConn := newConnPair(t)

		cc := (&Transport{}).NewClientConn(localConn)

		// need an active stream so the connection doesn't close after the first GOAWAY
		_, err := cc.OpenRequestStream(context.Background())
		require.NoError(t, err)

		controlStr, err := peerConn.OpenUniStream()
		require.NoError(t, err)
		b := quicvarint.Append(nil, streamTypeControlStream)
		b = (&settingsFrame{}).Append(b)
		b = (&goAwayFrame{StreamID: 4}).Append(b)
		b = (&goAwayFrame{StreamID: 8}).Append(b)
		_, err = controlStr.Write(b)
		require.NoError(t, err)

		select {
		case <-peerConn.Context().Done():
			require.ErrorIs(t,
				context.Cause(peerConn.Context()),
				&quic.ApplicationError{Remote: true, ErrorCode: quic.ApplicationErrorCode(ErrCodeIDError)},
			)
		case <-time.After(time.Second):
			t.Fatal("timeout waiting for close")
		}
	})
}

func testClientConnGoAwayFailures(t *testing.T, data []byte, readErr error, expectedErr ErrCode) {
	localConn, peerConn := newConnPair(t)

	(&Transport{}).NewClientConn(localConn)

	controlStr, err := peerConn.OpenUniStream()
	require.NoError(t, err)
	_, err = controlStr.Write(quicvarint.Append(nil, streamTypeControlStream))
	require.NoError(t, err)

	switch readErr {
	case nil:
		_, err = controlStr.Write(data)
		require.NoError(t, err)
	case io.EOF:
		_, err = controlStr.Write(data)
		require.NoError(t, err)
		require.NoError(t, controlStr.Close())
	default:
		// make sure the stream type is received
		time.Sleep(scaleDuration(10 * time.Millisecond))
		controlStr.CancelWrite(1337)
	}

	select {
	case <-peerConn.Context().Done():
		require.ErrorIs(t,
			context.Cause(peerConn.Context()),
			&quic.ApplicationError{Remote: true, ErrorCode: quic.ApplicationErrorCode(expectedErr)},
		)
	case <-time.After(time.Second):
		t.Fatal("timeout waiting for close")
	}
}

func TestClientConnHandleBidirectionalStream(t *testing.T) {
	clientConn, serverConn := newConnPair(t)

	cc := (&Transport{}).NewClientConn(clientConn)

	str, err := clientConn.OpenStream()
	require.NoError(t, err)
	cc.HandleBidirectionalStream(str)

	select {
	case <-serverConn.Context().Done():
		require.ErrorIs(t,
			context.Cause(serverConn.Context()),
			&quic.ApplicationError{Remote: true, ErrorCode: quic.ApplicationErrorCode(ErrCodeStreamCreationError)},
		)
	case <-time.After(time.Second):
		t.Fatal("timeout waiting for connection close")
	}
}

func TestRawClientConnHandleUnidirectionalStream(t *testing.T) {
	clientConn, serverConn := newConnPair(t)

	cc := (&Transport{}).NewRawClientConn(clientConn)

	b := quicvarint.Append(nil, streamTypeControlStream)
	b = (&settingsFrame{}).Append(b)
	str, err := serverConn.OpenUniStream()
	require.NoError(t, err)
	_, err = str.Write(b)
	require.NoError(t, err)

	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	uniStr, err := clientConn.AcceptUniStream(ctx)
	require.NoError(t, err)

	done := make(chan struct{})
	go func() {
		defer close(done)
		cc.HandleUnidirectionalStream(uniStr)
	}()

	select {
	case <-cc.ReceivedSettings():
	case <-time.After(time.Second):
		t.Fatal("timeout waiting for settings")
	}
	require.NotNil(t, cc.Settings())
}

// Malformed responses MUST be treated as a stream error, see section 4.1.2 of RFC 9114.
// This also applies to malformed trailers.
func TestClientResponseTrailerValidation(t *testing.T) {
	for _, tt := range trailerValidationTests(t) {
		t.Run(tt.name, func(t *testing.T) {
			clientConn, serverConn := newConnPair(t)
			cc := (&Transport{MaxResponseHeaderBytes: tt.maxHeaderBytes}).NewClientConn(clientConn)
			errChan := make(chan error, 1)
			go func() {
				rsp, err := cc.RoundTrip(httptest.NewRequest(http.MethodGet, "http://quic-go.net", nil))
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
			// The client closes the stream after sending the request,
			// so we need to wait for the RESET_STREAM frame to be received.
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
