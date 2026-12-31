package quic

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/sha256"
	"crypto/tls"
	"encoding/binary"
	"encoding/hex"
	"io"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/AeonDave/mp-quic-go/internal/handshake"
	"github.com/AeonDave/mp-quic-go/quicvarint"

	"github.com/stretchr/testify/require"
)

const wiretapConnIDLen = 4

// A wiretapConn records the datagrams sent on a socket.
type wiretapConn struct {
	*net.UDPConn

	mx        sync.Mutex
	datagrams [][]byte
}

func (c *wiretapConn) record(b []byte) {
	c.mx.Lock()
	defer c.mx.Unlock()
	c.datagrams = append(c.datagrams, bytes.Clone(b))
}

func (c *wiretapConn) WriteMsgUDP(b, oob []byte, addr *net.UDPAddr) (int, int, error) {
	c.record(b)
	return c.UDPConn.WriteMsgUDP(b, oob, addr)
}

func (c *wiretapConn) WriteTo(b []byte, addr net.Addr) (int, error) {
	c.record(b)
	return c.UDPConn.WriteTo(b, addr)
}

type wiretapKeyLog struct {
	mx  sync.Mutex
	buf bytes.Buffer
}

func (l *wiretapKeyLog) Write(b []byte) (int, error) {
	l.mx.Lock()
	defer l.mx.Unlock()
	return l.buf.Write(b)
}

func (l *wiretapKeyLog) Secret(t *testing.T, label string) []byte {
	t.Helper()
	l.mx.Lock()
	defer l.mx.Unlock()
	for line := range strings.SplitSeq(l.buf.String(), "\n") {
		if f := strings.Fields(line); len(f) == 3 && f[0] == label {
			secret, err := hex.DecodeString(f[2])
			require.NoError(t, err)
			return secret
		}
	}
	require.Fail(t, "secret not logged", label)
	return nil
}

func wiretapExpandLabel(t *testing.T, secret []byte, label string, length int) []byte {
	t.Helper()
	label = "tls13 " + label
	info := append([]byte{byte(length >> 8), byte(length), byte(len(label))}, label...)
	out, err := hkdf.Expand(sha256.New, secret, string(append(info, 0)), length)
	require.NoError(t, err)
	return out
}

// wiretapKeys are the 1-RTT keys of one direction.
// They are derived from the TLS key log, independently of internal/handshake.
type wiretapKeys struct {
	aeads            []cipher.AEAD // by key phase
	ivs              [][]byte      // by key phase
	headerProtection cipher.Block
}

func newWiretapKeys(t *testing.T, secret []byte) *wiretapKeys {
	t.Helper()
	hp, err := aes.NewCipher(wiretapExpandLabel(t, secret, "quic hp", 16))
	require.NoError(t, err)
	k := &wiretapKeys{headerProtection: hp}
	for range 64 {
		block, err := aes.NewCipher(wiretapExpandLabel(t, secret, "quic key", 16))
		require.NoError(t, err)
		aead, err := cipher.NewGCM(block)
		require.NoError(t, err)
		k.aeads = append(k.aeads, aead)
		k.ivs = append(k.ivs, wiretapExpandLabel(t, secret, "quic iv", 12))
		secret = wiretapExpandLabel(t, secret, "quic ku", 32)
	}
	return k
}

// A wiretapNonce identifies an AEAD key and nonce.
type wiretapNonce struct {
	phase        int
	pathID       uint32
	packetNumber uint64
}

// Open finds the key and nonce that a short header packet was sealed with.
// The packet is only attributed to a nonce if it can be authenticated.
func (k *wiretapKeys) Open(packet []byte) (wiretapNonce, bool) {
	const pnOffset = 1 + wiretapConnIDLen
	if len(packet) < pnOffset+4+16 {
		return wiretapNonce{}, false
	}
	p := bytes.Clone(packet)
	var mask [16]byte
	k.headerProtection.Encrypt(mask[:], p[pnOffset+4:pnOffset+20])
	p[0] ^= mask[0] & 0x1f
	pnLen := int(p[0]&3) + 1
	var truncated uint64
	for i := range pnLen {
		p[pnOffset+i] ^= mask[1+i]
		truncated = truncated<<8 | uint64(p[pnOffset+i])
	}
	hdr, ciphertext := p[:pnOffset+pnLen], p[pnOffset+pnLen:]
	for pathID := range uint32(3) {
		for phase := int(p[0]>>2) & 1; phase < len(k.aeads); phase += 2 {
			for pn := truncated; pn < 1<<15; pn += 1 << (8 * pnLen) {
				// RFC 10069, section 2.4: the path ID (32 bits), followed by the packet number (64 bits)
				var nonce [12]byte
				binary.BigEndian.PutUint32(nonce[:4], pathID)
				binary.BigEndian.PutUint64(nonce[4:], pn)
				for i, b := range k.ivs[phase] {
					nonce[i] ^= b
				}
				if _, err := k.aeads[phase].Open(nil, nonce[:], ciphertext, hdr); err == nil {
					return wiretapNonce{phase: phase, pathID: pathID, packetNumber: pn}, true
				}
			}
		}
	}
	return wiretapNonce{}, false
}

// wiretapShortHeaderPacket returns the short header packet of a datagram, skipping coalesced long header packets.
func wiretapShortHeaderPacket(t *testing.T, b []byte) []byte {
	t.Helper()
	for len(b) > 0 && b[0]&0x80 != 0 {
		isInitial := b[0]>>4&3 == 0
		offset := 5
		offset += 1 + int(b[offset])
		offset += 1 + int(b[offset])
		if isInitial {
			tokenLen, n, err := quicvarint.Parse(b[offset:])
			require.NoError(t, err)
			offset += n + int(tokenLen)
		}
		length, n, err := quicvarint.Parse(b[offset:])
		require.NoError(t, err)
		b = b[offset+n+int(length):]
	}
	if len(b) == 0 || b[0]&0x40 == 0 { // padding after the last long header packet
		return nil
	}
	return b
}

// checkNonceUniqueness checks that no two 1-RTT packets were sealed with the same key and nonce.
// It returns the number of packets and the last key phase for every path ID.
func checkNonceUniqueness(t *testing.T, conn *wiretapConn, keys *wiretapKeys) (packets, lastPhase map[uint32]int) {
	t.Helper()
	conn.mx.Lock()
	defer conn.mx.Unlock()

	packets = make(map[uint32]int)
	lastPhase = make(map[uint32]int)
	seen := make(map[wiretapNonce][]byte)
	for _, datagram := range conn.datagrams {
		packet := wiretapShortHeaderPacket(t, datagram)
		if packet == nil {
			continue
		}
		nonce, ok := keys.Open(packet)
		require.True(t, ok, "packet not sealed with a known key and nonce")
		if other, ok := seen[nonce]; ok {
			// sending the same datagram again, for example a CONNECTION_CLOSE, doesn't seal another packet
			require.Equal(t, other, packet, "nonce reused: %+v", nonce)
			continue
		}
		seen[nonce] = packet
		packets[nonce.pathID]++
		lastPhase[nonce.pathID] = max(lastPhase[nonce.pathID], nonce.phase)
	}
	return packets, lastPhase
}

// All paths use the same 1-RTT keys, and the packet numbers of every path start at 0.
// This test checks on the wire that the nonces of different paths never collide, including across key updates.
func TestMultipathNonceUniqueness(t *testing.T) {
	t.Run("without multipath", func(t *testing.T) { testMultipathNonceUniqueness(t, 1<<20, false, false) })
	t.Run("one path", func(t *testing.T) { testMultipathNonceUniqueness(t, 1<<20, true, false) })
	t.Run("two paths", func(t *testing.T) { testMultipathNonceUniqueness(t, 1<<20, true, true) })
	t.Run("two paths, closed early", func(t *testing.T) { testMultipathNonceUniqueness(t, 20000, true, true) })
}

func testMultipathNonceUniqueness(t *testing.T, size int, multipath, twoPaths bool) {
	t.Setenv("QUIC_GO_DISABLE_GSO", "true") // so that every write is a single datagram
	t.Cleanup(handshake.SetKeyUpdateInterval(200))

	listen := func(ip net.IP) *wiretapConn {
		conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: ip})
		require.NoError(t, err)
		t.Cleanup(func() { conn.Close() })
		return &wiretapConn{UDPConn: conn}
	}
	serverConn := listen(net.IPv4(127, 0, 0, 1))
	clientConn := listen(net.IPv4zero)
	serverTransport := &Transport{Conn: serverConn, ConnectionIDLength: wiretapConnIDLen}
	clientTransport := &Transport{Conn: clientConn, ConnectionIDLength: wiretapConnIDLen}

	newConfig := func() *Config {
		conf := &Config{Versions: []Version{Version1}}
		if multipath {
			conf.MultipathController = NewDefaultMultipathController(NewRoundRobinScheduler())
		}
		return conf
	}
	clientConfig := newConfig()
	if twoPaths {
		clientConfig.MultipathAutoPaths = true
		clientConfig.MultipathAutoAddrs = []net.IP{net.IPv4(127, 0, 0, 2)}
	}

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	ln, err := serverTransport.Listen(generateTLSConfig(), newConfig())
	require.NoError(t, err)
	serverErr := make(chan error, 1)
	go func() {
		serverErr <- func() error {
			conn, err := ln.Accept(ctx)
			if err != nil {
				return err
			}
			str, err := conn.AcceptStream(ctx)
			if err != nil {
				return err
			}
			if _, err := io.Copy(str, str); err != nil {
				return err
			}
			return str.Close()
		}()
	}()

	keyLog := &wiretapKeyLog{}
	tlsConf := generateTLSConfigWithServerName("localhost")
	tlsConf.KeyLogWriter = keyLog
	conn, err := clientTransport.Dial(ctx, serverConn.LocalAddr(), tlsConf, clientConfig)
	require.NoError(t, err)
	require.Equal(t, tls.TLS_AES_128_GCM_SHA256, conn.ConnectionState().TLS.CipherSuite)
	str, err := conn.OpenStreamSync(ctx)
	require.NoError(t, err)
	data := make([]byte, size)
	clientErr := make(chan error, 1)
	go func() {
		if _, err := str.Write(data); err != nil {
			clientErr <- err
			return
		}
		clientErr <- str.Close()
	}()
	require.NoError(t, str.SetReadDeadline(time.Now().Add(15*time.Second)))
	echoed, err := io.ReadAll(str)
	require.NoError(t, err)
	require.Len(t, echoed, size)
	require.NoError(t, <-clientErr)
	require.NoError(t, <-serverErr)
	require.NoError(t, conn.CloseWithError(0, ""))
	time.Sleep(scaleDuration(50 * time.Millisecond)) // the server can still send packets until it receives the CONNECTION_CLOSE
	require.NoError(t, clientTransport.Close())
	require.NoError(t, serverTransport.Close())

	for _, tc := range []struct {
		conn   *wiretapConn
		secret string
	}{
		{conn: clientConn, secret: "CLIENT_TRAFFIC_SECRET_0"},
		{conn: serverConn, secret: "SERVER_TRAFFIC_SECRET_0"},
	} {
		packets, lastPhase := checkNonceUniqueness(t, tc.conn, newWiretapKeys(t, keyLog.Secret(t, tc.secret)))
		t.Logf("%s: packets %v, last key phase %v (by path ID)", tc.secret, packets, lastPhase)
		require.NotZero(t, packets[0])
		if size < 1<<20 {
			continue
		}
		require.NotZero(t, lastPhase[0], "no key update on path 0")
		if twoPaths {
			require.NotZero(t, packets[1])
			require.NotZero(t, lastPhase[1], "no key update on path 1")
		}
	}
}
