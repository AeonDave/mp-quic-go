package self_test

import (
	"crypto/tls"
	"fmt"
	"io"
	"net/http"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	quic "github.com/AeonDave/mp-quic-go"
	"github.com/AeonDave/mp-quic-go/http3"
	"github.com/AeonDave/mp-quic-go/testutils/simnet"
	"github.com/stretchr/testify/require"
)

// A request sent in 0-RTT that the server rejects with a 425 (Too Early) response is retried after the handshake
// (section 4.2 of RFC 8470).
func TestHTTP0RTTTooEarly(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var early, late atomic.Uint32
		n := newTestNetworkWithSettings(t, simnet.NodeBiDiLinkSettings{Latency: 25 * time.Millisecond})
		mux := http.NewServeMux()
		mux.HandleFunc("/0rtt", func(w http.ResponseWriter, r *http.Request) {
			if !r.TLS.HandshakeComplete {
				early.Add(1)
				w.WriteHeader(http.StatusTooEarly)
				return
			}
			late.Add(1)
			io.WriteString(w, "foobar")
		})
		port := startHTTPServer(t, n.NewConn(), mux)

		tlsConf := getTLSClientConfigWithoutServerName()
		puts := make(chan string, 10)
		tlsConf.ClientSessionCache = newClientSessionCache(tls.NewLRUClientSessionCache(10), nil, puts)
		newTransport := func() *http3.Transport {
			return &http3.Transport{
				TLSClientConfig:    tlsConf,
				QUICConfig:         getQuicConfig(&quic.Config{MaxIdleTimeout: 10 * time.Second}),
				DisableCompression: true,
				Dial:               n.DialEarly,
			}
		}

		req, err := http.NewRequest(http3.MethodGet0RTT, fmt.Sprintf("https://localhost:%d/0rtt", port), nil)
		require.NoError(t, err)
		tr := newTransport()
		defer tr.Close()
		rsp, err := tr.RoundTrip(req)
		require.NoError(t, err)
		require.Equal(t, http.StatusOK, rsp.StatusCode)
		rsp.Body.Close()
		require.Zero(t, early.Load())
		select {
		case <-puts:
		case <-time.After(time.Second):
			t.Fatal("did not receive session ticket")
		}

		// the second request is sent in 0-RTT, rejected, and retried after the handshake
		tr2 := newTransport()
		defer tr2.Close()
		rsp, err = tr2.RoundTrip(req)
		require.NoError(t, err)
		require.Equal(t, http.StatusOK, rsp.StatusCode)
		data, err := io.ReadAll(rsp.Body)
		require.NoError(t, err)
		require.Equal(t, "foobar", string(data))
		require.Equal(t, uint32(1), early.Load())
		require.Equal(t, uint32(2), late.Load())
	})
}
