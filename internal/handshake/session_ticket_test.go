package handshake

import (
	"crypto/tls"
	"encoding/binary"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/AeonDave/mp-quic-go/internal/protocol"
	"github.com/AeonDave/mp-quic-go/internal/testdata"
	"github.com/AeonDave/mp-quic-go/internal/wire"
	"github.com/AeonDave/mp-quic-go/quicvarint"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestMarshalUnmarshalSessionTicket(t *testing.T) {
	ticket := &sessionTicket{
		Version: protocol.Version2,
		Parameters: &wire.TransportParameters{
			InitialMaxStreamDataBidiLocal:  1,
			InitialMaxStreamDataBidiRemote: 2,
			ActiveConnectionIDLimit:        10,
			MaxDatagramFrameSize:           20,
		},
	}
	var t2 sessionTicket
	require.NoError(t, t2.Unmarshal(ticket.Marshal()))
	require.Equal(t, protocol.Version2, t2.Version)
	require.EqualValues(t, 1, t2.Parameters.InitialMaxStreamDataBidiLocal)
	require.EqualValues(t, 2, t2.Parameters.InitialMaxStreamDataBidiRemote)
	require.EqualValues(t, 10, t2.Parameters.ActiveConnectionIDLimit)
	require.EqualValues(t, 20, t2.Parameters.MaxDatagramFrameSize)
}

func TestUnmarshalRefusesTooShortTicket(t *testing.T) {
	err := (&sessionTicket{}).Unmarshal([]byte{0, 0, 1})
	require.EqualError(t, err, "failed to read session ticket version")
	err = (&sessionTicket{}).Unmarshal(binary.BigEndian.AppendUint32(nil, uint32(protocol.Version1)))
	require.EqualError(t, err, "failed to read session ticket revision")
}

func TestUnmarshalRefusesUnknownRevision(t *testing.T) {
	b := binary.BigEndian.AppendUint32(nil, uint32(protocol.Version1))
	b = quicvarint.Append(b, 1337)
	err := (&sessionTicket{}).Unmarshal(b)
	require.EqualError(t, err, "unknown session ticket revision: 1337")
}

func TestUnmarshal0RTTRefusesInvalidTransportParameters(t *testing.T) {
	b := binary.BigEndian.AppendUint32(nil, uint32(protocol.Version1))
	b = quicvarint.Append(b, sessionTicketRevision)
	b = append(b, make([]byte, 16)...) // ID
	b = quicvarint.Append(b, 1234)     // issue time
	b = append(b, 0x13, 0x01)          // cipher suite
	b = quicvarint.Append(b, 0)        // length of the application protocol
	b = append(b, []byte("foobar")...)
	err := (&sessionTicket{}).Unmarshal(b)
	require.ErrorContains(t, err, "unmarshaling transport parameters from session ticket failed")
}

// Every session ticket has a random ID and the time it was issued, which are used to accept 0-RTT only once per
// ticket (section 8.1 of RFC 8446).
func TestSessionTicketIDAndIssueTime(t *testing.T) {
	params := &wire.TransportParameters{ActiveConnectionIDLimit: 2, MaxDatagramFrameSize: protocol.InvalidByteCount}
	now := time.Now()
	ticket := newSessionTicket(protocol.Version1, params, now)
	ticket.CipherSuite = tls.TLS_AES_256_GCM_SHA384
	ticket.ALPN = "proto"
	require.NotZero(t, ticket.ID)
	require.NotEqual(t, ticket.ID, newSessionTicket(protocol.Version1, params, now).ID)

	b := ticket.Marshal()
	var t2 sessionTicket
	require.NoError(t, t2.Unmarshal(b))
	require.Equal(t, ticket.ID, t2.ID)
	require.Equal(t, now.UnixMicro(), t2.Issued.UnixMicro())
	require.Equal(t, protocol.Version1, t2.Version)
	require.Equal(t, tls.TLS_AES_256_GCM_SHA384, t2.CipherSuite)
	require.Equal(t, "proto", t2.ALPN)

	// truncated tickets
	_, l, err := parseSessionTicketHeader(b)
	require.NoError(t, err)
	issuedLen := quicvarint.Len(uint64(now.UnixMicro()))
	require.EqualError(t, (&sessionTicket{}).Unmarshal(b[:l+16+issuedLen+1]), "failed to read the cipher suite of the session ticket")
	require.EqualError(t, (&sessionTicket{}).Unmarshal(b[:l+16+issuedLen+2]), "failed to read the application protocol of the session ticket")
	require.EqualError(t, (&sessionTicket{}).Unmarshal(b[:l+16+issuedLen+3+4]), "failed to read the application protocol of the session ticket")
	require.EqualError(t, (&sessionTicket{}).Unmarshal(b[:l+15]), "failed to read the session ticket ID")
	require.EqualError(t, (&sessionTicket{}).Unmarshal(b[:l+16]), "failed to read the issue time of the session ticket")
}

func TestSessionTicketVersion(t *testing.T) {
	for _, v := range []protocol.Version{protocol.Version1, protocol.Version2} {
		ticket := &sessionTicket{
			Version:    v,
			Parameters: &wire.TransportParameters{ActiveConnectionIDLimit: 2, MaxDatagramFrameSize: protocol.InvalidByteCount},
		}
		var t2 sessionTicket
		require.NoError(t, t2.Unmarshal(ticket.Marshal()))
		require.Equal(t, v, t2.Version)
	}

	// missing version
	_, _, err := parseSessionTicketHeader([]byte{0, 0, 1})
	require.EqualError(t, err, "failed to read session ticket version")
	// missing revision
	_, _, err = parseSessionTicketHeader([]byte{0, 0, 0, 1})
	require.EqualError(t, err, "failed to read session ticket revision")
	// tickets of a previous revision
	b := binary.BigEndian.AppendUint32(nil, uint32(protocol.Version1))
	_, _, err = parseSessionTicketHeader(quicvarint.Append(b, sessionTicketRevision-1))
	require.EqualError(t, err, fmt.Sprintf("unknown session ticket revision: %d", sessionTicketRevision-1))
	// Before revision 8, tickets started with the revision, followed by the version.
	b = quicvarint.Append(nil, 7)
	b = quicvarint.Append(b, uint64(protocol.Version1))
	require.Error(t, (&sessionTicket{}).Unmarshal(append(b, make([]byte, 100)...)))
}

func TestUnwrapSessionForVersion(t *testing.T) {
	extra := func(v protocol.Version) [][]byte {
		return [][]byte{addSessionStateExtraPrefix((&sessionTicket{
			Version:    v,
			Parameters: &wire.TransportParameters{ActiveConnectionIDLimit: 2, MaxDatagramFrameSize: protocol.InvalidByteCount},
		}).Marshal())}
	}
	for _, tc := range []struct {
		name     string
		extra    [][]byte
		accepted bool
	}{
		{name: "same version", extra: extra(protocol.Version2), accepted: true},
		{name: "other version", extra: extra(protocol.Version1)},
		{name: "no version", extra: [][]byte{addSessionStateExtraPrefix([]byte{1, 2, 3})}},
		{name: "previous revision", extra: [][]byte{addSessionStateExtraPrefix(
			quicvarint.Append(binary.BigEndian.AppendUint32(nil, uint32(protocol.Version2)), sessionTicketRevision-1),
		)}},
		{name: "no extra data"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			state := &tls.SessionState{Extra: tc.extra}
			var called bool
			unwrap := unwrapSessionForVersion(func(identity []byte, _ tls.ConnectionState) (*tls.SessionState, error) {
				called = true
				require.Equal(t, []byte("identity"), identity)
				return state, nil
			}, protocol.Version2)
			s, err := unwrap([]byte("identity"), tls.ConnectionState{})
			require.NoError(t, err)
			require.True(t, called)
			if tc.accepted {
				require.Same(t, state, s)
			} else {
				require.Nil(t, s)
			}
		})
	}

	t.Run("errors", func(t *testing.T) {
		unwrap := unwrapSessionForVersion(func([]byte, tls.ConnectionState) (*tls.SessionState, error) {
			return nil, assert.AnError
		}, protocol.Version2)
		_, err := unwrap(nil, tls.ConnectionState{})
		require.ErrorIs(t, err, assert.AnError)
	})
}

func TestRestrictSessionTicketsToVersionGetConfigForClient(t *testing.T) {
	var unwrapCalled bool
	withUnwrap := &tls.Config{
		UnwrapSession: func([]byte, tls.ConnectionState) (*tls.SessionState, error) {
			unwrapCalled = true
			return &tls.SessionState{}, nil
		},
	}
	withoutUnwrap := &tls.Config{}
	var returnConf *tls.Config
	conf := &tls.Config{
		GetConfigForClient: func(*tls.ClientHelloInfo) (*tls.Config, error) { return returnConf, nil },
	}
	restricted := restrictSessionTicketsToVersion(conf, protocol.Version1)
	require.NotSame(t, conf, restricted)
	require.Nil(t, conf.UnwrapSession)
	require.NotNil(t, restricted.UnwrapSession)

	// the UnwrapSession callback of a config returned by GetConfigForClient is wrapped
	returnConf = withUnwrap
	c, err := restricted.GetConfigForClient(&tls.ClientHelloInfo{})
	require.NoError(t, err)
	require.NotSame(t, withUnwrap, c)
	s, err := c.UnwrapSession(nil, tls.ConnectionState{})
	require.NoError(t, err)
	require.True(t, unwrapCalled)
	require.Nil(t, s) // no session ticket data of this module

	// Configs without an UnwrapSession callback are not modified, but the version is checked as well,
	// see TestSessionTicketVersionGetConfigForClientWithoutUnwrapSession.
	returnConf = withoutUnwrap
	c, err = restricted.GetConfigForClient(&tls.ClientHelloInfo{})
	require.NoError(t, err)
	require.NotSame(t, withoutUnwrap, c)
	require.NotNil(t, c.UnwrapSession)
	require.Nil(t, withoutUnwrap.UnwrapSession)

	// if the callback returns no config, the original config is used
	returnConf = nil
	c, err = restricted.GetConfigForClient(&tls.ClientHelloInfo{})
	require.NoError(t, err)
	require.Nil(t, c)
}

// The config returned by GetConfigForClient has no UnwrapSession callback. The session tickets are decrypted with the
// keys that crypto/tls uses: the keys set on the returned config, or otherwise the keys of the original config.
func TestSessionTicketVersionGetConfigForClientWithoutUnwrapSession(t *testing.T) {
	key1, key2 := [32]byte{1}, [32]byte{2}
	setSessionTicketKey := func(key [32]byte) func(*tls.Config) {
		//nolint:staticcheck // SA1019: the deprecated field still takes effect
		return func(c *tls.Config) { c.SessionTicketKey = key }
	}
	// The ticket is issued using the original config.
	for _, tc := range []struct {
		name string
		// the keys of the original config, automatically managed if not set
		originalKeys [][32]byte
		configure    func(*tls.Config)
		resumes      bool
	}{
		{name: "automatic keys", configure: func(*tls.Config) {}, resumes: true},
		{name: "keys of the original config", originalKeys: [][32]byte{key1}, configure: func(*tls.Config) {}, resumes: true},
		{name: "same SessionTicketKey", originalKeys: [][32]byte{key1}, configure: setSessionTicketKey(key1), resumes: true},
		{name: "same key, using SetSessionTicketKeys", originalKeys: [][32]byte{key1}, configure: func(c *tls.Config) { c.SetSessionTicketKeys([][32]byte{key2, key1}) }, resumes: true},
		// the config has its own keys: tickets of the original config must not be accepted
		{name: "other SessionTicketKey", originalKeys: [][32]byte{key1}, configure: setSessionTicketKey(key2)},
		{name: "other key, using SetSessionTicketKeys", originalKeys: [][32]byte{key1}, configure: func(c *tls.Config) { c.SetSessionTicketKeys([][32]byte{key2}) }},
		{name: "other SessionTicketKey, automatic keys", configure: setSessionTicketKey(key2)},
		{name: "other key, using SetSessionTicketKeys, automatic keys", configure: func(c *tls.Config) { c.SetSessionTicketKeys([][32]byte{key2}) }},
		{name: "session tickets disabled", originalKeys: [][32]byte{key1}, configure: func(c *tls.Config) { c.SessionTicketsDisabled = true }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			clientConf, serverConf := getTLSConfigs()
			if tc.originalKeys != nil {
				serverConf.SetSessionTicketKeys(tc.originalKeys)
			}
			clientConf.ClientSessionCache = &replayingSessionCache{}
			returnedConf := testdata.GetTLSConfig()
			returnedConf.NextProtos = serverConf.NextProtos
			tc.configure(returnedConf)
			var useReturnedConf bool
			serverConf.GetConfigForClient = func(*tls.ClientHelloInfo) (*tls.Config, error) {
				if !useReturnedConf {
					return nil, nil
				}
				return returnedConf, nil
			}
			connect := func(t *testing.T, version protocol.Version) (server CryptoSetup) {
				t.Helper()
				e := &versionNegotiationTestEndpoints{
					clientVersion:  version,
					clientVersions: []protocol.Version{version},
					clientConf:     clientConf,
					serverConf:     serverConf,
				}
				// the client uses the session ticket for all versions
				client, server := e.newEndpoints()
				_, clientErr, _, serverErr := handshake(t, client, server)
				require.NoError(t, clientErr)
				require.NoError(t, serverErr)
				require.Equal(t, client.ConnectionState().DidResume, server.ConnectionState().DidResume)
				return server
			}

			require.False(t, connect(t, protocol.Version2).ConnectionState().DidResume)
			useReturnedConf = true
			// The config is used for multiple connections.
			for range 2 {
				require.Equal(t, tc.resumes, connect(t, protocol.Version2).ConnectionState().DidResume)
				// a ticket of another version is rejected
				require.False(t, connect(t, protocol.Version1).ConnectionState().DidResume)
			}
			require.Nil(t, returnedConf.UnwrapSession)
		})
	}
}

type recordingSessionCache struct {
	mx    sync.Mutex
	cache map[string]*tls.ClientSessionState
	puts  chan string
}

func newRecordingSessionCache() *recordingSessionCache {
	return &recordingSessionCache{cache: make(map[string]*tls.ClientSessionState), puts: make(chan string, 10)}
}

func (c *recordingSessionCache) Get(key string) (*tls.ClientSessionState, bool) {
	c.mx.Lock()
	defer c.mx.Unlock()
	s, ok := c.cache[key]
	return s, ok
}

func (c *recordingSessionCache) Put(key string, state *tls.ClientSessionState) {
	c.mx.Lock()
	c.cache[key] = state
	c.mx.Unlock()
	c.puts <- key
}

func TestSessionTicketsScopedToVersion(t *testing.T) {
	newEndpoints := func(t *testing.T, cache tls.ClientSessionCache, chosen protocol.Version, serverPreferences []protocol.Version) (CryptoSetup, CryptoSetup) {
		clientConf, serverConf := getTLSConfigs()
		clientConf.ClientSessionCache = cache
		// all handshakes use the same session ticket key
		serverConf.SetSessionTicketKeys([][32]byte{{1, 2, 3}})
		e := &versionNegotiationTestEndpoints{
			clientVersion:     chosen,
			clientVersions:    []protocol.Version{chosen, protocol.Version2},
			clientVI:          &wire.VersionInformation{ChosenVersion: chosen, AvailableVersions: protocol.CompatibleVersions([]protocol.Version{chosen, protocol.Version2}, chosen)},
			serverPreferences: serverPreferences,
			serverVI:          &wire.VersionInformation{ChosenVersion: chosen, AvailableVersions: []protocol.Version{protocol.Version2, protocol.Version1}},
			enable0RTT:        true,
			clientConf:        clientConf,
			serverConf:        serverConf,
		}
		return e.newEndpoints()
	}
	handshakeAndGetTicket := func(t *testing.T, cache *recordingSessionCache, chosen protocol.Version, serverPreferences []protocol.Version) (client, server CryptoSetup, key string) {
		t.Helper()
		client, server = newEndpoints(t, cache, chosen, serverPreferences)
		_, clientErr, _, serverErr := handshakeFollowingVersion(t, client, server)
		require.NoError(t, clientErr)
		require.NoError(t, serverErr)
		select {
		case key = <-cache.puts:
		case <-time.After(time.Second):
			t.Fatal("didn't receive a session ticket")
		}
		return client, server, key
	}

	t.Run("version 1", func(t *testing.T) {
		cache := newRecordingSessionCache()
		_, _, key := handshakeAndGetTicket(t, cache, protocol.Version1, nil)
		// the key used by crypto/tls
		require.Equal(t, "localhost", key)
		client, server, _ := handshakeAndGetTicket(t, cache, protocol.Version1, nil)
		require.True(t, client.ConnectionState().DidResume)
		require.True(t, server.ConnectionState().DidResume)
	})

	t.Run("version 2", func(t *testing.T) {
		cache := newRecordingSessionCache()
		_, _, key := handshakeAndGetTicket(t, cache, protocol.Version2, nil)
		require.Equal(t, "localhost|quic-version=0x6b3343cf", key)
		client, server, _ := handshakeAndGetTicket(t, cache, protocol.Version2, nil)
		require.True(t, client.ConnectionState().DidResume)
		require.True(t, server.ConnectionState().DidResume)

		// the client doesn't use the ticket for a connection using version 1
		client, server, _ = handshakeAndGetTicket(t, cache, protocol.Version1, nil)
		require.False(t, client.ConnectionState().DidResume)
		require.False(t, server.ConnectionState().DidResume)
	})

	t.Run("after compatible version negotiation", func(t *testing.T) {
		cache := newRecordingSessionCache()
		client, _, key := handshakeAndGetTicket(t, cache, protocol.Version1, []protocol.Version{protocol.Version2, protocol.Version1})
		require.Equal(t, protocol.Version2, client.(*cryptoSetup).version)
		// the ticket belongs to the Negotiated Version
		require.Equal(t, "localhost|quic-version=0x6b3343cf", key)
		client, server, _ := handshakeAndGetTicket(t, cache, protocol.Version2, nil)
		require.True(t, client.ConnectionState().DidResume)
		require.True(t, server.ConnectionState().DidResume)
		require.True(t, client.ConnectionState().Used0RTT)
		require.True(t, server.ConnectionState().Used0RTT)
	})

	t.Run("server rejects tickets of other versions", func(t *testing.T) {
		cache := newRecordingSessionCache()
		_, _, key := handshakeAndGetTicket(t, cache, protocol.Version2, nil)
		// a client that uses the ticket of version 2 for version 1
		state, ok := cache.Get(key)
		require.True(t, ok)
		cache.Put("localhost", state)
		<-cache.puts
		client, server, _ := handshakeAndGetTicket(t, cache, protocol.Version1, nil)
		require.False(t, client.ConnectionState().DidResume)
		require.False(t, server.ConnectionState().DidResume)
		require.False(t, server.ConnectionState().Used0RTT)
	})
}
