package handshake

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"fmt"
	"math/big"
	"net"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/AeonDave/mp-quic-go/internal/protocol"
	"github.com/AeonDave/mp-quic-go/internal/qerr"
	"github.com/AeonDave/mp-quic-go/internal/testdata"
	"github.com/AeonDave/mp-quic-go/internal/utils"
	"github.com/AeonDave/mp-quic-go/internal/wire"
	"github.com/AeonDave/mp-quic-go/qlog"
	"github.com/AeonDave/mp-quic-go/qlogwriter"
	"github.com/AeonDave/mp-quic-go/quicvarint"
	"github.com/AeonDave/mp-quic-go/testutils/events"

	"github.com/stretchr/testify/require"
)

type mockClientSessionCache struct {
	cache tls.ClientSessionCache
	puts  chan *tls.ClientSessionState
}

var _ tls.ClientSessionCache = &mockClientSessionCache{}

func newMockClientSessionCache() *mockClientSessionCache {
	return &mockClientSessionCache{
		puts:  make(chan *tls.ClientSessionState, 1),
		cache: tls.NewLRUClientSessionCache(1),
	}
}

func (m *mockClientSessionCache) Get(sessionKey string) (session *tls.ClientSessionState, ok bool) {
	return m.cache.Get(sessionKey)
}

func (m *mockClientSessionCache) Put(sessionKey string, cs *tls.ClientSessionState) {
	m.puts <- cs
	m.cache.Put(sessionKey, cs)
}

func getTLSConfigs() (clientConf, serverConf *tls.Config) {
	clientConf = &tls.Config{
		ServerName: "localhost",
		RootCAs:    testdata.GetRootCA(),
		NextProtos: []string{"crypto-setup"},
	}
	serverConf = testdata.GetTLSConfig()
	serverConf.NextProtos = []string{"crypto-setup"}
	return clientConf, serverConf
}

func TestErrorBeforeClientHelloGeneration(t *testing.T) {
	tlsConf := testdata.GetTLSConfig()
	tlsConf.InsecureSkipVerify = true
	tlsConf.NextProtos = []string{""}
	cl := NewCryptoSetupClient(
		protocol.ConnectionID{},
		&wire.TransportParameters{},
		tlsConf,
		false,
		utils.NewRTTStats(),
		nil,
		utils.DefaultLogger.WithPrefix("client"),
		protocol.Version1,
		nil,
		false,
	)

	err := cl.StartHandshake(context.Background())
	var terr *qerr.TransportError
	require.ErrorAs(t, err, &terr)
	require.Equal(t, uint64(0x100+0x50), uint64(terr.ErrorCode))
	require.ErrorContains(t, err, "tls: invalid NextProtos value")
}

func TestMessageReceivedAtWrongEncryptionLevel(t *testing.T) {
	var token protocol.StatelessResetToken
	server := NewCryptoSetupServer(
		protocol.ConnectionID{},
		&net.UDPAddr{IP: net.IPv6loopback, Port: 1234},
		&net.UDPAddr{IP: net.IPv6loopback, Port: 4321},
		&wire.TransportParameters{StatelessResetToken: &token},
		testdata.GetTLSConfig(),
		false,
		newTestTicketRegister().use,
		utils.NewRTTStats(),
		nil,
		utils.DefaultLogger.WithPrefix("server"),
		protocol.Version1,
		nil,
	)

	require.NoError(t, server.StartHandshake(context.Background()))

	fakeCH := append([]byte{typeClientHello, 0, 0, 6}, []byte("foobar")...)
	// wrong encryption level
	err := server.HandleMessage(fakeCH, protocol.EncryptionHandshake)
	require.ErrorContains(t, err, "tls: handshake data received at wrong level")
}

// The clientEvents and serverEvents contain all events that were not processed by the function,
// i.e. not EventWriteInitialData, EventWriteHandshakeData, EventHandshakeComplete.
func handshake(t *testing.T, client, server CryptoSetup) (clientEvents []Event, clientErr error, serverEvents []Event, serverErr error) {
	t.Helper()
	return handshakeWithEventHandler(t, client, server, nil)
}

// handshakeWithEventHandler runs the handshake.
// onEvent is called for the events that are not processed by the function, as soon as they occur.
func handshakeWithEventHandler(
	t *testing.T,
	client, server CryptoSetup,
	onEvent func(CryptoSetup, Event),
) (clientEvents []Event, clientErr error, serverEvents []Event, serverErr error) {
	t.Helper()
	require.NoError(t, client.StartHandshake(context.Background()))
	require.NoError(t, server.StartHandshake(context.Background()))

	var clientHandshakeComplete, serverHandshakeComplete bool

	for {
	clientLoop:
		for {
			ev := client.NextEvent()
			switch ev.Kind {
			case EventNoEvent:
				break clientLoop
			case EventWriteInitialData:
				serverErr = server.HandleMessage(ev.Data, protocol.EncryptionInitial)
				if serverErr != nil {
					return
				}
			case EventWriteHandshakeData:
				serverErr = server.HandleMessage(ev.Data, protocol.EncryptionHandshake)
				if serverErr != nil {
					return
				}
			case EventHandshakeComplete:
				clientHandshakeComplete = true
			default:
				if onEvent != nil {
					onEvent(client, ev)
				}
				clientEvents = append(clientEvents, ev)
			}
		}

	serverLoop:
		for {
			ev := server.NextEvent()
			switch ev.Kind {
			case EventNoEvent:
				break serverLoop
			case EventWriteInitialData:
				clientErr = client.HandleMessage(ev.Data, protocol.EncryptionInitial)
				if clientErr != nil {
					return
				}
			case EventWriteHandshakeData:
				clientErr = client.HandleMessage(ev.Data, protocol.EncryptionHandshake)
				if clientErr != nil {
					return
				}
			case EventHandshakeComplete:
				serverHandshakeComplete = true
				ticket, err := server.GetSessionTicket()
				require.NoError(t, err)
				if ticket != nil {
					require.NoError(t, client.HandleMessage(ticket, protocol.Encryption1RTT))
				}
			default:
				if onEvent != nil {
					onEvent(server, ev)
				}
				serverEvents = append(serverEvents, ev)
			}
		}

		if clientHandshakeComplete && serverHandshakeComplete {
			break
		}
	}
	return
}

func handshakeWithTLSConf(
	t *testing.T,
	clientConf, serverConf *tls.Config,
	clientRTTStats, serverRTTStats *utils.RTTStats,
	clientTransportParameters, serverTransportParameters *wire.TransportParameters,
	enable0RTT bool,
) (CryptoSetup /* client */, []Event /* more client events */, error, /* client error */
	CryptoSetup /* server */, []Event /* more server events */, error, /* server error */
) {
	t.Helper()
	return handshakeWithTicketRegister(
		t,
		clientConf, serverConf,
		clientRTTStats, serverRTTStats,
		clientTransportParameters, serverTransportParameters,
		enable0RTT,
		newTestTicketRegister().use,
	)
}

// A testTicketRegister records the session tickets used for 0-RTT, and allows using each ticket only once.
type testTicketRegister struct {
	mx     sync.Mutex
	issued map[SessionTicketID]time.Time
}

func newTestTicketRegister() *testTicketRegister {
	return &testTicketRegister{issued: make(map[SessionTicketID]time.Time)}
}

func (r *testTicketRegister) use(id SessionTicketID, issued time.Time) bool {
	r.mx.Lock()
	defer r.mx.Unlock()
	if _, ok := r.issued[id]; ok {
		return false
	}
	r.issued[id] = issued
	return true
}

func handshakeWithTicketRegister(
	t *testing.T,
	clientConf, serverConf *tls.Config,
	clientRTTStats, serverRTTStats *utils.RTTStats,
	clientTransportParameters, serverTransportParameters *wire.TransportParameters,
	enable0RTT bool,
	useTicketFor0RTT func(SessionTicketID, time.Time) bool,
) (CryptoSetup /* client */, []Event /* more client events */, error, /* client error */
	CryptoSetup /* server */, []Event /* more server events */, error, /* server error */
) {
	t.Helper()
	client := NewCryptoSetupClient(
		protocol.ConnectionID{},
		clientTransportParameters,
		clientConf,
		enable0RTT,
		clientRTTStats,
		nil,
		utils.DefaultLogger.WithPrefix("client"),
		protocol.Version1,
		nil,
		false,
	)

	if serverTransportParameters.StatelessResetToken == nil {
		var token protocol.StatelessResetToken
		serverTransportParameters.StatelessResetToken = &token
	}
	server := NewCryptoSetupServer(
		protocol.ConnectionID{},
		&net.UDPAddr{IP: net.IPv6loopback, Port: 1234},
		&net.UDPAddr{IP: net.IPv6loopback, Port: 4321},
		serverTransportParameters,
		serverConf,
		enable0RTT,
		useTicketFor0RTT,
		serverRTTStats,
		nil,
		utils.DefaultLogger.WithPrefix("server"),
		protocol.Version1,
		nil,
	)
	cEvents, cErr, sEvents, sErr := handshake(t, client, server)
	return client, cEvents, cErr, server, sEvents, sErr
}

func TestHandshake(t *testing.T) {
	clientConf, serverConf := getTLSConfigs()
	_, _, clientErr, _, _, serverErr := handshakeWithTLSConf(
		t,
		clientConf, serverConf,
		utils.NewRTTStats(), utils.NewRTTStats(),
		&wire.TransportParameters{ActiveConnectionIDLimit: 2}, &wire.TransportParameters{ActiveConnectionIDLimit: 2},
		false,
	)
	require.NoError(t, clientErr)
	require.NoError(t, serverErr)
}

func TestHelloRetryRequest(t *testing.T) {
	clientConf, serverConf := getTLSConfigs()
	serverConf.CurvePreferences = []tls.CurveID{tls.CurveP521}
	var helloRetryRequest bool
	serverConf.GetCertificate = func(info *tls.ClientHelloInfo) (*tls.Certificate, error) {
		helloRetryRequest = info.HelloRetryRequest
		return nil, nil
	}
	_, _, clientErr, _, _, serverErr := handshakeWithTLSConf(
		t,
		clientConf, serverConf,
		utils.NewRTTStats(), utils.NewRTTStats(),
		&wire.TransportParameters{ActiveConnectionIDLimit: 2}, &wire.TransportParameters{ActiveConnectionIDLimit: 2},
		false,
	)
	require.NoError(t, clientErr)
	require.NoError(t, serverErr)
	require.True(t, helloRetryRequest)
}

func TestWithClientAuth(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{},
		SignatureAlgorithm:    x509.PureEd25519,
		NotBefore:             time.Now(),
		NotAfter:              time.Now().Add(time.Hour),
		BasicConstraintsValid: true,
	}
	certDER, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, pub, priv)
	require.NoError(t, err)
	clientCert := tls.Certificate{
		PrivateKey:  priv,
		Certificate: [][]byte{certDER},
	}

	clientConf, serverConf := getTLSConfigs()
	clientConf.Certificates = []tls.Certificate{clientCert}
	serverConf.ClientAuth = tls.RequireAnyClientCert
	_, _, clientErr, _, _, serverErr := handshakeWithTLSConf(
		t,
		clientConf, serverConf,
		utils.NewRTTStats(), utils.NewRTTStats(),
		&wire.TransportParameters{ActiveConnectionIDLimit: 2}, &wire.TransportParameters{ActiveConnectionIDLimit: 2},
		false,
	)
	require.NoError(t, clientErr)
	require.NoError(t, serverErr)
}

func TestTransportParameters(t *testing.T) {
	clientConf, serverConf := getTLSConfigs()
	cTransportParameters := &wire.TransportParameters{ActiveConnectionIDLimit: 2, MaxIdleTimeout: 42 * time.Second}
	client := NewCryptoSetupClient(
		protocol.ConnectionID{},
		cTransportParameters,
		clientConf,
		false,
		utils.NewRTTStats(),
		nil,
		utils.DefaultLogger.WithPrefix("client"),
		protocol.Version1,
		nil,
		false,
	)

	var token protocol.StatelessResetToken
	sTransportParameters := &wire.TransportParameters{
		MaxIdleTimeout:          1337 * time.Second,
		StatelessResetToken:     &token,
		ActiveConnectionIDLimit: 2,
	}
	server := NewCryptoSetupServer(
		protocol.ConnectionID{},
		&net.UDPAddr{IP: net.IPv6loopback, Port: 1234},
		&net.UDPAddr{IP: net.IPv6loopback, Port: 4321},
		sTransportParameters,
		serverConf,
		false,
		newTestTicketRegister().use,
		utils.NewRTTStats(),
		nil,
		utils.DefaultLogger.WithPrefix("server"),
		protocol.Version1,
		nil,
	)

	clientEvents, cErr, serverEvents, sErr := handshake(t, client, server)
	require.NoError(t, cErr)
	require.NoError(t, sErr)
	var clientReceivedTransportParameters *wire.TransportParameters
	for _, ev := range clientEvents {
		if ev.Kind == EventReceivedTransportParameters {
			clientReceivedTransportParameters = ev.TransportParameters
		}
	}
	require.NotNil(t, clientReceivedTransportParameters)
	require.Equal(t, 1337*time.Second, clientReceivedTransportParameters.MaxIdleTimeout)

	var serverReceivedTransportParameters *wire.TransportParameters
	for _, ev := range serverEvents {
		if ev.Kind == EventReceivedTransportParameters {
			serverReceivedTransportParameters = ev.TransportParameters
		}
	}
	require.NotNil(t, serverReceivedTransportParameters)
	require.Equal(t, 42*time.Second, serverReceivedTransportParameters.MaxIdleTimeout)
}

func TestInvalidTransportParameters(t *testing.T) {
	clientConf, serverConf := getTLSConfigs()
	_, _, clientErr, _, _, serverErr := handshakeWithTLSConf(
		t,
		clientConf, serverConf,
		utils.NewRTTStats(), utils.NewRTTStats(),
		&wire.TransportParameters{ActiveConnectionIDLimit: 2, AckDelayExponent: protocol.MaxAckDelayExponent + 1},
		&wire.TransportParameters{ActiveConnectionIDLimit: 2},
		false,
	)
	require.NoError(t, clientErr)
	require.ErrorIs(t, serverErr, &qerr.TransportError{ErrorCode: qerr.TransportParameterError})
}

func TestNewSessionTicketAtWrongEncryptionLevel(t *testing.T) {
	clientConf, serverConf := getTLSConfigs()
	client, _, clientErr, _, _, serverErr := handshakeWithTLSConf(
		t,
		clientConf, serverConf,
		utils.NewRTTStats(), utils.NewRTTStats(),
		&wire.TransportParameters{ActiveConnectionIDLimit: 2}, &wire.TransportParameters{ActiveConnectionIDLimit: 2},
		false,
	)
	require.NoError(t, clientErr)
	require.NoError(t, serverErr)

	// inject an invalid session ticket
	b := append([]byte{uint8(typeNewSessionTicket), 0, 0, 6}, []byte("foobar")...)
	err := client.HandleMessage(b, protocol.EncryptionHandshake)
	require.ErrorContains(t, err, "tls: handshake data received at wrong level")
}

func TestHandlingNewSessionTicketFails(t *testing.T) {
	clientConf, serverConf := getTLSConfigs()
	client, _, clientErr, _, _, serverErr := handshakeWithTLSConf(
		t,
		clientConf, serverConf,
		utils.NewRTTStats(), utils.NewRTTStats(),
		&wire.TransportParameters{ActiveConnectionIDLimit: 2}, &wire.TransportParameters{ActiveConnectionIDLimit: 2},
		false,
	)
	require.NoError(t, clientErr)
	require.NoError(t, serverErr)

	// inject an invalid session ticket
	b := append([]byte{uint8(typeNewSessionTicket), 0, 0, 6}, []byte("foobar")...)
	err := client.HandleMessage(b, protocol.Encryption1RTT)
	require.IsType(t, &qerr.TransportError{}, err)
	require.True(t, err.(*qerr.TransportError).ErrorCode.IsCryptoError())
}

func TestSessionResumption(t *testing.T) {
	clientConf, serverConf := getTLSConfigs()
	csc := newMockClientSessionCache()
	clientConf.ClientSessionCache = csc
	client, _, clientErr, server, _, serverErr := handshakeWithTLSConf(
		t,
		clientConf, serverConf,
		utils.NewRTTStats(), utils.NewRTTStats(),
		&wire.TransportParameters{ActiveConnectionIDLimit: 2}, &wire.TransportParameters{ActiveConnectionIDLimit: 2},
		false,
	)
	require.NoError(t, clientErr)
	require.NoError(t, serverErr)
	select {
	case <-csc.puts:
	case <-time.After(time.Second):
		t.Fatal("didn't receive a session ticket")
	}
	require.False(t, server.ConnectionState().DidResume)
	require.False(t, client.ConnectionState().DidResume)

	clientRTTStats := utils.NewRTTStats()
	serverRTTStats := utils.NewRTTStats()
	client, _, clientErr, server, _, serverErr = handshakeWithTLSConf(
		t,
		clientConf, serverConf,
		clientRTTStats, serverRTTStats,
		&wire.TransportParameters{ActiveConnectionIDLimit: 2}, &wire.TransportParameters{ActiveConnectionIDLimit: 2},
		false,
	)
	require.NoError(t, clientErr)
	require.NoError(t, serverErr)
	select {
	case <-csc.puts:
	case <-time.After(time.Second):
		t.Fatal("didn't receive a session ticket")
	}
	require.True(t, server.ConnectionState().DidResume)
	require.True(t, client.ConnectionState().DidResume)
}

func TestSessionResumptionDisabled(t *testing.T) {
	clientConf, serverConf := getTLSConfigs()
	csc := newMockClientSessionCache()
	clientConf.ClientSessionCache = csc
	client, _, clientErr, server, _, serverErr := handshakeWithTLSConf(
		t,
		clientConf, serverConf,
		utils.NewRTTStats(), utils.NewRTTStats(),
		&wire.TransportParameters{ActiveConnectionIDLimit: 2}, &wire.TransportParameters{ActiveConnectionIDLimit: 2},
		false,
	)
	require.NoError(t, clientErr)
	require.NoError(t, serverErr)
	select {
	case <-csc.puts:
	case <-time.After(time.Second):
		t.Fatal("didn't receive a session ticket")
	}
	require.False(t, server.ConnectionState().DidResume)
	require.False(t, client.ConnectionState().DidResume)

	serverConf.SessionTicketsDisabled = true
	client, _, clientErr, server, _, serverErr = handshakeWithTLSConf(
		t,
		clientConf, serverConf,
		utils.NewRTTStats(), utils.NewRTTStats(),
		&wire.TransportParameters{ActiveConnectionIDLimit: 2}, &wire.TransportParameters{ActiveConnectionIDLimit: 2},
		false,
	)
	require.NoError(t, clientErr)
	require.NoError(t, serverErr)
	select {
	case <-csc.puts:
		t.Fatal("didn't expect to receive a session ticket")
	case <-time.After(25 * time.Millisecond):
	}
	require.False(t, server.ConnectionState().DidResume)
	require.False(t, client.ConnectionState().DidResume)
}

func Test0RTT(t *testing.T) {
	clientConf, serverConf := getTLSConfigs()
	csc := newMockClientSessionCache()
	clientConf.ClientSessionCache = csc
	const initialMaxData protocol.ByteCount = 1337
	client, _, clientErr, server, _, serverErr := handshakeWithTLSConf(
		t,
		clientConf, serverConf,
		utils.NewRTTStats(), utils.NewRTTStats(),
		&wire.TransportParameters{ActiveConnectionIDLimit: 2},
		&wire.TransportParameters{ActiveConnectionIDLimit: 2, InitialMaxData: initialMaxData},
		true,
	)
	require.NoError(t, clientErr)
	require.NoError(t, serverErr)
	select {
	case <-csc.puts:
	case <-time.After(time.Second):
		t.Fatal("didn't receive a session ticket")
	}
	require.False(t, server.ConnectionState().DidResume)
	require.False(t, client.ConnectionState().DidResume)

	serverRTTStats := utils.NewRTTStats()
	client, clientEvents, clientErr, server, serverEvents, serverErr := handshakeWithTLSConf(
		t,
		clientConf, serverConf,
		utils.NewRTTStats(), serverRTTStats,
		&wire.TransportParameters{ActiveConnectionIDLimit: 2},
		&wire.TransportParameters{ActiveConnectionIDLimit: 2, InitialMaxData: initialMaxData},
		true,
	)
	require.NoError(t, clientErr)
	require.NoError(t, serverErr)

	var tp *wire.TransportParameters
	for _, ev := range clientEvents {
		switch ev.Kind {
		case EventRestoredTransportParameters:
			tp = ev.TransportParameters
		}
	}
	require.NotNil(t, tp)
	require.Equal(t, initialMaxData, tp.InitialMaxData)

	var serverReceived0RTTKeys bool
	for _, ev := range serverEvents {
		switch ev.Kind {
		case EventReceived0RTTReadKeys:
			serverReceived0RTTKeys = true
		}
	}
	require.True(t, serverReceived0RTTKeys)

	require.True(t, server.ConnectionState().DidResume)
	require.True(t, client.ConnectionState().DidResume)
	require.True(t, server.ConnectionState().Used0RTT)
	require.True(t, client.ConnectionState().Used0RTT)

	// the server drops 0-RTT keys 3 PTOs after receiving the first 1-RTT packet
	server.DiscardInitialKeys()
	synctest.Test(t, func(t *testing.T) {
		_, err := server.Get1RTTOpener()
		require.NoError(t, err)
		time.Sleep(3 * serverRTTStats.PTO(true))
		_, err = server.Get0RTTOpener()
		require.NoError(t, err)
		time.Sleep(time.Nanosecond)
		_, err = server.Get0RTTOpener()
		require.ErrorIs(t, err, ErrKeysDropped)
	})
}

// 0-RTT is also accepted if the tls.Config used for the connection is returned by GetConfigForClient.
func Test0RTTGetConfigForClient(t *testing.T) {
	clientConf, serverConf := getTLSConfigs()
	csc := newMockClientSessionCache()
	clientConf.ClientSessionCache = csc
	serverConf.SetSessionTicketKeys([][32]byte{{1, 2, 3}})
	conf := serverConf.Clone()
	serverConf.GetConfigForClient = func(*tls.ClientHelloInfo) (*tls.Config, error) { return conf, nil }
	for i := range 2 {
		client, _, clientErr, server, _, serverErr := handshakeWithTLSConf(
			t,
			clientConf, serverConf,
			utils.NewRTTStats(), utils.NewRTTStats(),
			&wire.TransportParameters{ActiveConnectionIDLimit: 2},
			&wire.TransportParameters{ActiveConnectionIDLimit: 2},
			true,
		)
		require.NoError(t, clientErr)
		require.NoError(t, serverErr)
		select {
		case <-csc.puts:
		case <-time.After(time.Second):
			t.Fatal("didn't receive a session ticket")
		}
		require.Equal(t, i == 1, server.ConnectionState().DidResume)
		require.Equal(t, i == 1, server.ConnectionState().Used0RTT)
		require.Equal(t, i == 1, client.ConnectionState().Used0RTT)
	}
}

func Test0RTTReducedLimits(t *testing.T) {
	clientConf, serverConf := getTLSConfigs()
	csc := newMockClientSessionCache()
	clientConf.ClientSessionCache = csc
	clientParams := &wire.TransportParameters{ActiveConnectionIDLimit: 2}
	serverParams := &wire.TransportParameters{ActiveConnectionIDLimit: 2, InitialMaxData: 1337}
	_, _, clientErr, _, _, serverErr := handshakeWithTLSConf(
		t, clientConf, serverConf, utils.NewRTTStats(), utils.NewRTTStats(), clientParams, serverParams, true,
	)
	require.NoError(t, clientErr)
	require.NoError(t, serverErr)

	// make the client remember a higher limit than the server sends on resumption
	ticket, state, err := (<-csc.puts).ResumptionState()
	require.NoError(t, err)
	tp, err := decodeDataFromSessionState(findSessionStateExtraData(state.Extra), true)
	require.NoError(t, err)
	tp.InitialMaxData++
	b := quicvarint.Append(nil, clientSessionStateRevision)
	state.Extra = [][]byte{addSessionStateExtraPrefix(tp.MarshalForSessionTicket(b))}
	session, err := tls.NewResumptionState(ticket, state)
	require.NoError(t, err)
	csc.cache.Put(clientConf.ServerName, session)

	_, _, clientErr, _, _, _ = handshakeWithTLSConf(
		t, clientConf, serverConf, utils.NewRTTStats(), utils.NewRTTStats(), clientParams, serverParams, true,
	)
	require.ErrorIs(t, clientErr, &qerr.TransportError{ErrorCode: qerr.ProtocolViolation})
}

// A client that receives a single session ticket uses it for 0-RTT twice.
type replayingSessionCache struct {
	mx    sync.Mutex
	state *tls.ClientSessionState
}

func (c *replayingSessionCache) Get(string) (*tls.ClientSessionState, bool) {
	c.mx.Lock()
	defer c.mx.Unlock()
	return c.state, c.state != nil
}

func (c *replayingSessionCache) Put(_ string, state *tls.ClientSessionState) {
	c.mx.Lock()
	defer c.mx.Unlock()
	if c.state == nil {
		c.state = state
	}
}

// A server accepts 0-RTT only once per session ticket (section 9.2 of RFC 9001, section 8.1 of RFC 8446).
// A replayed ClientHello resumes the session without 0-RTT.
func Test0RTTReplay(t *testing.T) {
	clientConf, serverConf := getTLSConfigs()
	csc := &replayingSessionCache{}
	clientConf.ClientSessionCache = csc
	register := newTestTicketRegister()
	handshakeAndCheck := func(t *testing.T, useTicketFor0RTT func(SessionTicketID, time.Time) bool) (client, server CryptoSetup) {
		t.Helper()
		client, _, clientErr, server, _, serverErr := handshakeWithTicketRegister(
			t,
			clientConf, serverConf,
			utils.NewRTTStats(), utils.NewRTTStats(),
			&wire.TransportParameters{ActiveConnectionIDLimit: 2},
			&wire.TransportParameters{ActiveConnectionIDLimit: 2},
			true,
			useTicketFor0RTT,
		)
		require.NoError(t, clientErr)
		require.NoError(t, serverErr)
		return client, server
	}

	before := time.Now()
	_, server := handshakeAndCheck(t, register.use)
	require.False(t, server.ConnectionState().DidResume)
	require.Empty(t, register.issued)

	client, server := handshakeAndCheck(t, register.use)
	require.True(t, server.ConnectionState().Used0RTT)
	require.True(t, client.ConnectionState().Used0RTT)
	require.Len(t, register.issued, 1)
	for _, issued := range register.issued {
		require.WithinRange(t, issued, before.Add(-time.Microsecond), time.Now())
	}

	// the same session ticket is used again
	client, server = handshakeAndCheck(t, register.use)
	require.True(t, server.ConnectionState().DidResume)
	require.True(t, client.ConnectionState().DidResume)
	require.False(t, server.ConnectionState().Used0RTT)
	require.False(t, client.ConnectionState().Used0RTT)
	require.Len(t, register.issued, 1)

	// without a register, 0-RTT is rejected
	client, server = handshakeAndCheck(t, nil)
	require.True(t, server.ConnectionState().DidResume)
	require.False(t, server.ConnectionState().Used0RTT)
	require.False(t, client.ConnectionState().Used0RTT)
}

// Resuming a session only uses up the session ticket for 0-RTT if 0-RTT is accepted.
func TestResumptionWithout0RTTDoesntUseTicket(t *testing.T) {
	for _, tc := range []struct {
		name string
		// configures the connections that resume the session without using 0-RTT
		configure func(clientConf, serverConf *tls.Config) (clientEnables0RTT bool)
	}{
		{
			name:      "client doesn't offer 0-RTT",
			configure: func(_, _ *tls.Config) bool { return false },
		},
		{
			name: "client doesn't offer 0-RTT, GetConfigForClient",
			configure: func(_, serverConf *tls.Config) bool {
				conf := serverConf.Clone()
				serverConf.GetConfigForClient = func(*tls.ClientHelloInfo) (*tls.Config, error) { return conf, nil }
				return false
			},
		},
		{
			name: "different ALPN",
			configure: func(clientConf, serverConf *tls.Config) bool {
				clientConf.NextProtos = []string{"crypto-setup", "other"}
				serverConf.NextProtos = []string{"other"}
				return true
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			clientConf, serverConf := getTLSConfigs()
			serverConf.SetSessionTicketKeys([][32]byte{{1, 2, 3}})
			csc := newMockClientSessionCache()
			clientConf.ClientSessionCache = csc
			register := newTestTicketRegister()
			var ticket, sessionState []byte
			connect := func(t *testing.T, clientConf, serverConf *tls.Config, clientEnables0RTT bool) (client, server CryptoSetup) {
				t.Helper()
				if ticket != nil {
					// always use the first session ticket
					state, err := tls.ParseSessionState(sessionState)
					require.NoError(t, err)
					session, err := tls.NewResumptionState(ticket, state)
					require.NoError(t, err)
					csc.cache.Put(clientConf.ServerName, session)
				}
				client = NewCryptoSetupClient(
					protocol.ConnectionID{},
					&wire.TransportParameters{ActiveConnectionIDLimit: 2},
					clientConf,
					clientEnables0RTT,
					utils.NewRTTStats(),
					nil,
					utils.DefaultLogger.WithPrefix("client"),
					protocol.Version1,
					nil,
					false,
				)
				server = NewCryptoSetupServer(
					protocol.ConnectionID{},
					&net.UDPAddr{IP: net.IPv6loopback, Port: 1234},
					&net.UDPAddr{IP: net.IPv6loopback, Port: 4321},
					&wire.TransportParameters{ActiveConnectionIDLimit: 2, StatelessResetToken: &protocol.StatelessResetToken{}},
					serverConf,
					true,
					register.use,
					utils.NewRTTStats(),
					nil,
					utils.DefaultLogger.WithPrefix("server"),
					protocol.Version1,
					nil,
				)
				_, clientErr, _, serverErr := handshake(t, client, server)
				require.NoError(t, clientErr)
				require.NoError(t, serverErr)
				if ticket != nil {
					<-csc.puts // drop the new session ticket
				}
				return client, server
			}
			_, server := connect(t, clientConf, serverConf, true)
			require.False(t, server.ConnectionState().DidResume)
			firstTicket, state, err := (<-csc.puts).ResumptionState()
			require.NoError(t, err)
			ticket = firstTicket
			sessionState, err = state.Bytes()
			require.NoError(t, err)

			resumeClientConf, resumeServerConf := clientConf.Clone(), serverConf.Clone()
			clientEnables0RTT := tc.configure(resumeClientConf, resumeServerConf)
			for range 2 {
				client, server := connect(t, resumeClientConf, resumeServerConf, clientEnables0RTT)
				require.True(t, server.ConnectionState().DidResume)
				require.False(t, server.ConnectionState().Used0RTT)
				require.False(t, client.ConnectionState().Used0RTT)
				require.Empty(t, register.issued)
			}

			// the ticket can still be used for 0-RTT, but only once
			for i := range 2 {
				client, server := connect(t, clientConf, serverConf, true)
				require.True(t, server.ConnectionState().DidResume)
				require.Equal(t, i == 0, server.ConnectionState().Used0RTT)
				require.Equal(t, i == 0, client.ConnectionState().Used0RTT)
				require.Len(t, register.issued, 1)
			}
		})
	}
}

// crypto/tls only accepts 0-RTT for the first session ticket of the first ClientHello, and if the cipher suite is the
// same as on the connection that the ticket was issued on.
func TestSessionTicketNotAcceptedFor0RTT(t *testing.T) {
	tp := &wire.TransportParameters{ActiveConnectionIDLimit: 2}
	for _, tc := range []struct {
		name              string
		extensions        []uint16
		numTickets        int
		helloRetryRequest bool
		cipherSuite       uint16 // the handshake wasn't started, so the cipher suite of the connection is 0
		accepted          bool
	}{
		{name: "0-RTT", extensions: []uint16{extensionEarlyData}, numTickets: 1, accepted: true},
		{name: "0-RTT not offered", extensions: []uint16{quicTransportParametersExtension}, numTickets: 1},
		{name: "after a HelloRetryRequest", extensions: []uint16{extensionEarlyData}, numTickets: 1, helloRetryRequest: true},
		{name: "second ticket", extensions: []uint16{extensionEarlyData}, numTickets: 2},
		{name: "other cipher suite", extensions: []uint16{extensionEarlyData}, numTickets: 1, cipherSuite: tls.TLS_AES_128_GCM_SHA256},
	} {
		t.Run(tc.name, func(t *testing.T) {
			register := newTestTicketRegister()
			server := NewCryptoSetupServer(
				protocol.ConnectionID{},
				&net.UDPAddr{IP: net.IPv6loopback, Port: 1234},
				&net.UDPAddr{IP: net.IPv6loopback, Port: 4321},
				tp,
				testdata.GetTLSConfig(),
				true,
				register.use,
				utils.NewRTTStats(),
				nil,
				utils.DefaultLogger.WithPrefix("server"),
				protocol.Version1,
				nil,
			).(*cryptoSetup)
			conf, err := server.tlsConf.GetConfigForClient(&tls.ClientHelloInfo{Extensions: tc.extensions})
			require.NoError(t, err)
			require.Nil(t, conf)
			if tc.helloRetryRequest {
				require.NoError(t, server.handleEvent(tls.QUICEvent{Kind: tls.QUICWriteData, Level: tls.QUICEncryptionLevelInitial, Data: []byte("HRR")}))
			}
			for range tc.numTickets {
				_, err := server.tlsConf.UnwrapSession([]byte("ticket"), tls.ConnectionState{})
				require.NoError(t, err)
			}
			ticket := newSessionTicket(protocol.Version1, tp, time.Now())
			ticket.CipherSuite = tc.cipherSuite
			state := &tls.SessionState{EarlyData: true, Extra: [][]byte{addSessionStateExtraPrefix(ticket.Marshal())}}
			require.NoError(t, server.handleEvent(tls.QUICEvent{Kind: tls.QUICResumeSession, SessionState: state}))
			require.Equal(t, tc.accepted, state.EarlyData)
			if tc.accepted {
				require.Contains(t, register.issued, ticket.ID)
			} else {
				require.Empty(t, register.issued)
			}
		})
	}
}

func Test0RTTRejectionOnTransportParametersChanged(t *testing.T) {
	clientConf, serverConf := getTLSConfigs()
	csc := newMockClientSessionCache()
	clientConf.ClientSessionCache = csc
	const initialMaxData protocol.ByteCount = 1337
	client, _, clientErr, server, _, serverErr := handshakeWithTLSConf(
		t,
		clientConf, serverConf,
		utils.NewRTTStats(), utils.NewRTTStats(),
		&wire.TransportParameters{ActiveConnectionIDLimit: 2},
		&wire.TransportParameters{ActiveConnectionIDLimit: 2, InitialMaxData: initialMaxData},
		true,
	)
	require.NoError(t, clientErr)
	require.NoError(t, serverErr)
	select {
	case <-csc.puts:
	case <-time.After(time.Second):
		t.Fatal("didn't receive a session ticket")
	}
	require.False(t, server.ConnectionState().DidResume)
	require.False(t, client.ConnectionState().DidResume)

	var recorder events.Recorder
	client = NewCryptoSetupClient(
		protocol.ConnectionID{},
		&wire.TransportParameters{ActiveConnectionIDLimit: 2},
		clientConf,
		true,
		utils.NewRTTStats(),
		&recorder,
		utils.DefaultLogger.WithPrefix("client"),
		protocol.Version1,
		[]protocol.Version{protocol.Version1},
		false,
	)
	var token protocol.StatelessResetToken
	server = NewCryptoSetupServer(
		protocol.ConnectionID{},
		&net.UDPAddr{IP: net.IPv6loopback, Port: 1234},
		&net.UDPAddr{IP: net.IPv6loopback, Port: 4321},
		&wire.TransportParameters{ActiveConnectionIDLimit: 2, InitialMaxData: initialMaxData - 1, StatelessResetToken: &token},
		serverConf,
		true,
		func(SessionTicketID, time.Time) bool { return true },
		utils.NewRTTStats(),
		nil,
		utils.DefaultLogger.WithPrefix("server"),
		protocol.Version1,
		nil,
	)
	clientEvents, clientErr, _, serverErr := handshake(t, client, server)
	require.NoError(t, clientErr)
	require.NoError(t, serverErr)
	require.Equal(t,
		[]qlogwriter.Event{qlog.KeyDiscarded{KeyType: qlog.KeyTypeClient0RTT}},
		recorder.Events(qlog.KeyDiscarded{}),
	)

	var tp *wire.TransportParameters
	for _, ev := range clientEvents {
		switch ev.Kind {
		case EventRestoredTransportParameters:
			tp = ev.TransportParameters
		}
	}
	require.NotNil(t, tp)
	require.Equal(t, initialMaxData, tp.InitialMaxData)

	require.True(t, server.ConnectionState().DidResume)
	require.True(t, client.ConnectionState().DidResume)
	require.False(t, server.ConnectionState().Used0RTT)
	require.False(t, client.ConnectionState().Used0RTT)
}

func TestHandleQUICErrorEvent(t *testing.T) {
	cs := newCryptoSetup(
		protocol.ConnectionID{},
		&wire.TransportParameters{},
		utils.NewRTTStats(),
		nil,
		utils.DefaultLogger,
		protocol.PerspectiveClient,
		protocol.Version1,
	)
	alertErr := fmt.Errorf("handshake failed: %w", tls.AlertError(0x50))
	err := cs.handleEvent(tls.QUICEvent{Kind: tls.QUICErrorEvent, Err: alertErr})
	require.ErrorIs(t, err, alertErr)

	var transportErr *qerr.TransportError
	require.ErrorAs(t, wrapError(err), &transportErr)
	require.Equal(t, qerr.TransportErrorCode(0x100+0x50), transportErr.ErrorCode)
}

func TestEnableMultipath(t *testing.T) {
	t.Run("without HelloRetryRequest", func(t *testing.T) {
		testEnableMultipath(t, false)
	})
	t.Run("with HelloRetryRequest", func(t *testing.T) {
		testEnableMultipath(t, true)
	})
}

func testEnableMultipath(t *testing.T, helloRetryRequest bool) {
	clientConf, serverConf := getTLSConfigs()
	if helloRetryRequest {
		serverConf.CurvePreferences = []tls.CurveID{tls.CurveP521}
	}
	client := NewCryptoSetupClient(
		protocol.ConnectionID{},
		&wire.TransportParameters{ActiveConnectionIDLimit: 2},
		clientConf,
		false,
		utils.NewRTTStats(),
		nil,
		utils.DefaultLogger.WithPrefix("client"),
		protocol.Version1,
		nil,
		false,
	)
	var token protocol.StatelessResetToken
	server := NewCryptoSetupServer(
		protocol.ConnectionID{},
		&net.UDPAddr{IP: net.IPv6loopback, Port: 1234},
		&net.UDPAddr{IP: net.IPv6loopback, Port: 4321},
		&wire.TransportParameters{ActiveConnectionIDLimit: 2, StatelessResetToken: &token},
		serverConf,
		false,
		newTestTicketRegister().use,
		utils.NewRTTStats(),
		nil,
		utils.DefaultLogger.WithPrefix("server"),
		protocol.Version1,
		nil,
	)

	const maxPTO = 1337 * time.Millisecond
	var enabled []CryptoSetup
	_, clientErr, _, serverErr := handshakeWithEventHandler(t, client, server, func(cs CryptoSetup, ev Event) {
		// multipath is enabled when the peer's transport parameters are received
		if ev.Kind == EventReceivedTransportParameters {
			require.NoError(t, cs.EnableMultipath(func() time.Duration { return maxPTO }))
			enabled = append(enabled, cs)
		}
	})
	require.NoError(t, clientErr)
	require.NoError(t, serverErr)
	require.ElementsMatch(t, []CryptoSetup{client, server}, enabled)

	for _, cs := range []*cryptoSetup{client.(*cryptoSetup), server.(*cryptoSetup)} {
		require.Equal(t, cs.ConnectionState().CipherSuite, cs.suite.ID)
		require.True(t, cs.aead.multipath)
		require.Equal(t, maxPTO, cs.aead.pto())
	}
}

func TestEnableMultipathWithShortNonce(t *testing.T) {
	cs := newCryptoSetup(
		protocol.ConnectionID{},
		&wire.TransportParameters{},
		utils.NewRTTStats(),
		nil,
		utils.DefaultLogger,
		protocol.PerspectiveClient,
		protocol.Version1,
	)
	// a cipher suite with an 8-byte nonce
	suite := getCipherSuite(tls.TLS_AES_128_GCM_SHA256)
	suite.NonceLen = 8
	cs.suite = suite

	err := cs.EnableMultipath(func() time.Duration { return time.Second })
	var transportErr *qerr.TransportError
	require.ErrorAs(t, err, &transportErr)
	require.Equal(t, qerr.TransportParameterError, transportErr.ErrorCode)
	require.Equal(t, "cipher suite TLS_AES_128_GCM_SHA256 can't be used with multipath", transportErr.ErrorMessage)
	require.False(t, cs.aead.multipath)
}

func TestEnableMultipathBeforeCipherSuiteNegotiation(t *testing.T) {
	cs := newCryptoSetup(
		protocol.ConnectionID{},
		&wire.TransportParameters{},
		utils.NewRTTStats(),
		nil,
		utils.DefaultLogger,
		protocol.PerspectiveServer,
		protocol.Version1,
	)
	err := cs.EnableMultipath(func() time.Duration { return time.Second })
	var transportErr *qerr.TransportError
	require.ErrorAs(t, err, &transportErr)
	require.Equal(t, qerr.InternalError, transportErr.ErrorCode)
	require.False(t, cs.aead.multipath)
}

func newSessionTicketMessage(extensions []byte) []byte {
	body := []byte{0, 0, 0x1c, 0x20} // ticket_lifetime
	body = append(body, 1, 2, 3, 4)  // ticket_age_add
	body = append(body, 2, 0xa, 0xb) // ticket_nonce
	body = append(body, 0, 3, 1, 2, 3)
	body = append(body, byte(len(extensions)>>8), byte(len(extensions)))
	body = append(body, extensions...)
	return append([]byte{typeNewSessionTicket, 0, byte(len(body) >> 8), byte(len(body))}, body...)
}

func earlyDataExtension(maxEarlyDataSize uint32) []byte {
	b := []byte{0, extensionEarlyData, 0, 4}
	return binary.BigEndian.AppendUint32(b, maxEarlyDataSize)
}

// A post-handshake CertificateRequest is a PROTOCOL_VIOLATION (section 4.4 of RFC 9001).
func TestPostHandshakeCertificateRequest(t *testing.T) {
	h := &cryptoSetup{perspective: protocol.PerspectiveClient}
	msg := []byte{typeCertificateRequest, 0, 0, 4, 0, 0, 0, 0}
	// the message is split across two CRYPTO frames
	require.NoError(t, h.checkPostHandshakeMessages(msg[:3]))
	err := h.checkPostHandshakeMessages(msg[3:])
	var transportErr *qerr.TransportError
	require.ErrorAs(t, err, &transportErr)
	require.Equal(t, qerr.ProtocolViolation, transportErr.ErrorCode)
}

// The max_early_data_size of a NewSessionTicket is 0xffffffff, other values are a PROTOCOL_VIOLATION
// (section 4.6.1 of RFC 9001).
func TestNewSessionTicketEarlyDataSize(t *testing.T) {
	h := &cryptoSetup{perspective: protocol.PerspectiveClient}
	require.NoError(t, h.checkPostHandshakeMessages(newSessionTicketMessage(nil)))
	ticket := newSessionTicketMessage(earlyDataExtension(0xffffffff))
	for i := range ticket {
		require.NoError(t, h.checkPostHandshakeMessages(ticket[i:i+1]))
	}
	require.Nil(t, h.postHandshakeData)

	for _, size := range []uint32{0, 0x1337} {
		h := &cryptoSetup{perspective: protocol.PerspectiveClient}
		err := h.checkPostHandshakeMessages(newSessionTicketMessage(append([]byte{0, 0x2b, 0, 0}, earlyDataExtension(size)...)))
		var transportErr *qerr.TransportError
		require.ErrorAs(t, err, &transportErr)
		require.Equal(t, qerr.ProtocolViolation, transportErr.ErrorCode)
	}
}

func Test0RTTRejectionOnVersionMismatch(t *testing.T) {
	tp := &wire.TransportParameters{ActiveConnectionIDLimit: 2}
	server := NewCryptoSetupServer(
		protocol.ConnectionID{},
		&net.UDPAddr{IP: net.IPv6loopback, Port: 1234},
		&net.UDPAddr{IP: net.IPv6loopback, Port: 4321},
		tp,
		testdata.GetTLSConfig(),
		true,
		newTestTicketRegister().use,
		utils.NewRTTStats(),
		nil,
		utils.DefaultLogger.WithPrefix("server"),
		protocol.Version1,
		nil,
	).(*cryptoSetup)
	require.True(t, server.handleSessionTicket(newSessionTicket(protocol.Version1, tp, time.Now()).Marshal(), true))
	require.False(t, server.handleSessionTicket(newSessionTicket(protocol.Version2, tp, time.Now()).Marshal(), true))
}
