package handshake

import (
	"bytes"
	"crypto/rand"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"time"

	"github.com/AeonDave/mp-quic-go/internal/protocol"
	"github.com/AeonDave/mp-quic-go/internal/wire"
	"github.com/AeonDave/mp-quic-go/quicvarint"
)

// Revision 6 is used by quic-go. Revision 7 started with the revision.
// Revision 8 didn't contain the cipher suite and the application protocol.
const sessionTicketRevision = 9

// A SessionTicketID identifies a session ticket issued by a server.
// It is used to accept 0-RTT only once per session ticket (see section 8.1 of RFC 8446).
type SessionTicketID [16]byte

type sessionTicket struct {
	// The QUIC version of the connection that the ticket was issued on.
	// Session tickets are specific to a QUIC version (section 5 of RFC 9369).
	Version protocol.Version
	// A random ID, and the time the ticket was issued (with microsecond precision).
	ID     SessionTicketID
	Issued time.Time
	// The cipher suite and the application protocol of the connection that the ticket was issued on.
	// 0-RTT is only accepted if they are the same (section 4.2.10 of RFC 8446).
	CipherSuite uint16
	ALPN        string
	Parameters  *wire.TransportParameters
}

func newSessionTicket(v protocol.Version, params *wire.TransportParameters, now time.Time) *sessionTicket {
	t := &sessionTicket{Version: v, Issued: now, Parameters: params}
	rand.Read(t.ID[:])
	return t
}

func (t *sessionTicket) Marshal() []byte {
	b := make([]byte, 0, 256)
	b = binary.BigEndian.AppendUint32(b, uint32(t.Version))
	b = quicvarint.Append(b, sessionTicketRevision)
	b = append(b, t.ID[:]...)
	b = quicvarint.Append(b, uint64(max(t.Issued.UnixMicro(), 0)))
	b = binary.BigEndian.AppendUint16(b, t.CipherSuite)
	b = quicvarint.Append(b, uint64(len(t.ALPN)))
	b = append(b, t.ALPN...)
	return t.Parameters.MarshalForSessionTicket(b)
}

func (t *sessionTicket) Unmarshal(b []byte) error {
	v, l, err := parseSessionTicketHeader(b)
	if err != nil {
		return err
	}
	b = b[l:]
	t.Version = v
	if len(b) < len(t.ID) {
		return errors.New("failed to read the session ticket ID")
	}
	b = b[copy(t.ID[:], b):]
	issued, l, err := quicvarint.Parse(b)
	if err != nil {
		return errors.New("failed to read the issue time of the session ticket")
	}
	b = b[l:]
	t.Issued = time.UnixMicro(int64(issued))
	if len(b) < 2 {
		return errors.New("failed to read the cipher suite of the session ticket")
	}
	t.CipherSuite = binary.BigEndian.Uint16(b)
	b = b[2:]
	alpnLen, l, err := quicvarint.Parse(b)
	if err != nil || alpnLen > uint64(len(b)-l) {
		return errors.New("failed to read the application protocol of the session ticket")
	}
	b = b[l:]
	t.ALPN = string(b[:alpnLen])
	b = b[alpnLen:]
	var tp wire.TransportParameters
	if err := tp.UnmarshalFromSessionTicket(b); err != nil {
		return fmt.Errorf("unmarshaling transport parameters from session ticket failed: %s", err.Error())
	}
	t.Parameters = &tp
	return nil
}

const extraPrefix = "quic-go1"

func addSessionStateExtraPrefix(b []byte) []byte {
	return append([]byte(extraPrefix), b...)
}

func findSessionStateExtraData(extras [][]byte) []byte {
	prefix := []byte(extraPrefix)
	for _, extra := range extras {
		if data, ok := bytes.CutPrefix(extra, prefix); ok {
			return data
		}
	}
	return nil
}

// parseSessionTicketHeader parses the QUIC version and the revision of a session ticket.
// It returns the number of bytes consumed.
func parseSessionTicketHeader(b []byte) (protocol.Version, int, error) {
	if len(b) < 4 {
		return 0, 0, errors.New("failed to read session ticket version")
	}
	v := protocol.Version(binary.BigEndian.Uint32(b))
	rev, l, err := quicvarint.Parse(b[4:])
	if err != nil {
		return 0, 0, errors.New("failed to read session ticket revision")
	}
	if rev != sessionTicketRevision {
		return 0, 0, fmt.Errorf("unknown session ticket revision: %d", rev)
	}
	return v, 4 + l, nil
}

// restrictSessionTicketsToVersion makes the server only resume sessions whose session ticket was issued on a
// connection using the QUIC version v, the version of the client's first flight (section 5 of RFC 9369).
// Other tickets are rejected, resulting in a full handshake.
//
// It returns a copy of the config, with an UnwrapSession callback that checks the version.
// The same applies to configs returned by the GetConfigForClient callback of the config.
func restrictSessionTicketsToVersion(conf *tls.Config, v protocol.Version) *tls.Config {
	// Workaround for https://github.com/golang/go/issues/60506.
	// This initializes the session tickets _before_ cloning the config.
	_, _ = conf.DecryptTicket(nil, tls.ConnectionState{})
	conf = conf.Clone()
	unwrap := conf.UnwrapSession
	if unwrap == nil {
		unwrap = conf.DecryptTicket
	}
	conf.UnwrapSession = unwrapSessionForVersion(unwrap, v)
	if gcfc := conf.GetConfigForClient; gcfc != nil {
		conf.GetConfigForClient = func(info *tls.ClientHelloInfo) (*tls.Config, error) {
			c, err := gcfc(info)
			if c != nil {
				c = c.Clone()
				unwrap := c.UnwrapSession
				if unwrap == nil {
					unwrap = decryptTicketForClientConfig(conf, c)
				}
				c.UnwrapSession = unwrapSessionForVersion(unwrap, v)
			}
			return c, err
		}
	}
	return conf
}

// decryptTicketForClientConfig returns an UnwrapSession callback that decrypts session tickets in the same way as
// crypto/tls does for a config returned by the GetConfigForClient callback of conf, if this config doesn't have an
// UnwrapSession callback: If session ticket keys were set on the returned config, only those keys are used.
// Otherwise, the keys of the original config are used. See the documentation of tls.Config.GetConfigForClient.
func decryptTicketForClientConfig(conf, returned *tls.Config) func([]byte, tls.ConnectionState) (*tls.SessionState, error) {
	return func(identity []byte, cs tls.ConnectionState) (*tls.SessionState, error) {
		if state, err := returned.DecryptTicket(identity, cs); err != nil || state != nil {
			if err == nil && !hasSessionTicketKeys(returned, cs, state) {
				return nil, nil
			}
			return state, err
		}
		state, err := conf.DecryptTicket(identity, cs)
		if err != nil || state == nil || hasSessionTicketKeys(returned, cs, state) {
			return nil, err
		}
		return state, nil
	}
}

// hasSessionTicketKeys says if session ticket keys were set on the config (using SessionTicketKey or
// SetSessionTicketKeys). crypto/tls doesn't export this. However, it only drops automatically managed keys,
// 7 days after they were created (see the documentation of tls.Config.SessionTicketKey).
// Any session state can be used for this check.
func hasSessionTicketKeys(conf *tls.Config, cs tls.ConnectionState, state *tls.SessionState) bool {
	ticket, err := conf.EncryptTicket(cs, state)
	if err != nil {
		return true
	}
	now := time.Now
	if conf.Time != nil {
		now = conf.Time
	}
	later := conf.Clone()
	later.Time = func() time.Time { return now().Add(30 * 24 * time.Hour) }
	s, err := later.DecryptTicket(ticket, cs)
	return err != nil || s != nil
}

func unwrapSessionForVersion(
	unwrap func([]byte, tls.ConnectionState) (*tls.SessionState, error),
	v protocol.Version,
) func([]byte, tls.ConnectionState) (*tls.SessionState, error) {
	return func(identity []byte, cs tls.ConnectionState) (*tls.SessionState, error) {
		state, err := unwrap(identity, cs)
		if err != nil || state == nil {
			return state, err
		}
		ticketVersion, _, err := parseSessionTicketHeader(findSessionStateExtraData(state.Extra))
		if err != nil || ticketVersion != v {
			// reject the ticket: the handshake continues without resumption
			return nil, nil
		}
		return state, nil
	}
}

// A versionedSessionCache stores the client's session tickets by the QUIC version of the connection that received
// them: Clients must not use a session ticket of one version to initiate a connection with another version
// (section 5 of RFC 9369).
// After compatible version negotiation, a ticket belongs to the Negotiated Version. It is used for connections that
// start with that version.
type versionedSessionCache struct {
	tls.ClientSessionCache
	cs *cryptoSetup
}

func (c *versionedSessionCache) Get(key string) (*tls.ClientSessionState, bool) {
	return c.ClientSessionCache.Get(versionedSessionCacheKey(key, c.cs.version))
}

func (c *versionedSessionCache) Put(key string, state *tls.ClientSessionState) {
	c.ClientSessionCache.Put(versionedSessionCacheKey(key, c.cs.version), state)
}

// versionedSessionCacheKey returns the cache key for a QUIC version.
// The key for QUIC version 1 is the key used by crypto/tls, as before tickets were scoped to versions.
func versionedSessionCacheKey(key string, v protocol.Version) string {
	if v == protocol.Version1 {
		return key
	}
	return fmt.Sprintf("%s|quic-version=%#x", key, uint32(v))
}
