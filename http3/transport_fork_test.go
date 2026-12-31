package http3

import (
	"crypto/tls"
	"net/http"
	"net/http/httptest"
	"testing"

	quic "github.com/AeonDave/mp-quic-go"
	"github.com/stretchr/testify/require"
)

// The peer needs to be able to open at least 3 unidirectional streams (section 6.2 of RFC 9114).
func TestTransportQUICConfigUniStreams(t *testing.T) {
	for _, n := range []int64{-1, 1, 2} {
		tr := &Transport{QUICConfig: &quic.Config{MaxIncomingUniStreams: n}}
		req := httptest.NewRequest(http.MethodGet, "https://example.com", nil)
		_, err := tr.RoundTrip(req)
		require.EqualError(t, err, "http3: QUIC Config.MaxIncomingUniStreams must allow at least 3 unidirectional streams")
	}

	s := &Server{
		TLSConfig:  &tls.Config{},
		QUICConfig: &quic.Config{MaxIncomingUniStreams: 2},
	}
	_, err := s.setupListenerForConn(&tls.Config{}, nil)
	require.EqualError(t, err, "http3: QUIC Config.MaxIncomingUniStreams must allow at least 3 unidirectional streams")

	require.NoError(t, checkUniStreams(&quic.Config{}))
	require.NoError(t, checkUniStreams(&quic.Config{MaxIncomingUniStreams: 3}))
}
