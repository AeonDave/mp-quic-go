package quic

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/AeonDave/mp-quic-go/internal/ackhandler"
	"github.com/AeonDave/mp-quic-go/internal/handshake"
	"github.com/AeonDave/mp-quic-go/internal/mocks"
	mockackhandler "github.com/AeonDave/mp-quic-go/internal/mocks/ackhandler"
	"github.com/AeonDave/mp-quic-go/internal/monotime"
	"github.com/AeonDave/mp-quic-go/internal/protocol"
	"github.com/AeonDave/mp-quic-go/internal/qerr"
	"github.com/AeonDave/mp-quic-go/internal/udp"
	"github.com/AeonDave/mp-quic-go/internal/utils"
	"github.com/AeonDave/mp-quic-go/internal/wire"
	"github.com/AeonDave/mp-quic-go/qlog"
	"github.com/AeonDave/mp-quic-go/qlogwriter"
	"github.com/AeonDave/mp-quic-go/testutils/events"
	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"
)

func newClientTestConnectionWithSrcConnID(
	t *testing.T,
	mockCtrl *gomock.Controller,
	config *Config,
	enable0RTT bool,
	srcConnID protocol.ConnectionID,
	opts ...testConnectionOpt,
) *testConnection {
	if mockCtrl == nil {
		mockCtrl = gomock.NewController(t)
	}
	remoteAddr := &net.UDPAddr{IP: net.IPv4(1, 2, 3, 4), Port: 4321}
	localAddr := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 1234}
	connRunner := NewMockConnRunner(mockCtrl)
	sendConn := NewMockSendConn(mockCtrl)
	sendConn.EXPECT().capabilities().Return(udp.Capabilities{}).AnyTimes()
	sendConn.EXPECT().RemoteAddr().Return(remoteAddr).AnyTimes()
	sendConn.EXPECT().LocalAddr().Return(localAddr).AnyTimes()
	packer := NewMockPacker(mockCtrl)
	packer.EXPECT().SetMaxDatagramFrameSize(gomock.Any()).AnyTimes()
	b := make([]byte, 12)
	rand.Read(b)
	destConnID := protocol.ParseConnectionID(b)
	if config == nil {
		config = &Config{DisablePathMTUDiscovery: true}
	}
	conn := newClientConnection(
		context.Background(),
		sendConn,
		connRunner,
		destConnID,
		srcConnID,
		&protocol.DefaultConnectionIDGenerator{},
		newStatelessResetter(nil),
		populateConfig(config),
		&tls.Config{ServerName: "quic-go.net"},
		0,
		enable0RTT,
		false,
		nil,
		utils.DefaultLogger,
		protocol.Version1,
	)
	require.Nil(t, conn.testHooks)
	conn.packer = packer
	for _, opt := range opts {
		opt(conn.Conn)
	}
	return &testConnection{
		conn:       conn,
		connRunner: connRunner,
		sendConn:   sendConn,
		packer:     packer,
		destConnID: destConnID,
		srcConnID:  srcConnID,
	}
}

// A stateless reset received by the connection itself (and not by the Transport, as happens with a zero-length
// connection ID) closes the connection without sending any further packets (section 10.3.1 of RFC 9000).
func TestConnectionStatelessResetReceived(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		mockCtrl := gomock.NewController(t)
		unpacker := NewMockUnpacker(mockCtrl)
		var eventRecorder events.Recorder
		tc := newClientTestConnectionWithSrcConnID(t,
			mockCtrl,
			nil,
			false,
			protocol.ConnectionID{},
			connectionOptHandshakeConfirmed(),
			connectionOptUnpacker(unpacker),
			connectionOptTracer(&eventRecorder),
		)
		tc.conn.sentFirstPacket = true
		token := protocol.StatelessResetToken{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16}
		tc.connRunner.EXPECT().AddResetToken(token, gomock.Any())
		tc.conn.connIDManager.SetStatelessResetToken(token)

		unpacker.EXPECT().UnpackShortHeader(gomock.Any(), gomock.Any()).Return(
			protocol.PacketNumber(0), protocol.PacketNumberLen(0), protocol.KeyPhaseBit(0), nil, handshake.ErrDecryptionFailed,
		)
		// No packet is packed or sent: neither the packer nor the send conn expect any calls.
		tc.connRunner.EXPECT().RemoveResetToken(token)
		tc.connRunner.EXPECT().ReplaceWithClosed(gomock.Any(), nil, gomock.Any())

		errChan := make(chan error, 1)
		go func() { errChan <- tc.conn.run() }()

		data := make([]byte, 30)
		data[0] = 0b01000000
		copy(data[len(data)-16:], token[:])
		tc.conn.handlePacket(receivedPacket{
			remoteAddr: tc.remoteAddr,
			data:       data,
			buffer:     udp.GetPacketBuffer(),
			rcvTime:    monotime.Now(),
		})
		synctest.Wait()

		select {
		case err := <-errChan:
			var statelessResetErr *StatelessResetError
			require.ErrorAs(t, err, &statelessResetErr)
		default:
			t.Fatal("connection was not closed")
		}
		require.Equal(t,
			[]qlogwriter.Event{qlog.ConnectionClosed{Initiator: qlog.InitiatorRemote, Trigger: qlog.ConnectionCloseTriggerStatelessReset}},
			eventRecorder.Events(qlog.ConnectionClosed{}),
		)
	})
}

// Any datagram ending in a valid stateless reset token is a stateless reset, also if it starts with a long header
// that can't be processed (section 10.3 of RFC 9000).
func TestConnectionStatelessResetLongHeader(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		mockCtrl := gomock.NewController(t)
		tc := newClientTestConnectionWithSrcConnID(t,
			mockCtrl,
			nil,
			false,
			protocol.ConnectionID{},
			connectionOptHandshakeConfirmed(),
		)
		tc.conn.sentFirstPacket = true
		token := protocol.StatelessResetToken{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16}
		tc.connRunner.EXPECT().AddResetToken(token, gomock.Any())
		tc.conn.connIDManager.SetStatelessResetToken(token)

		// No packet is packed or sent: neither the packer nor the send conn expect any calls.
		tc.connRunner.EXPECT().RemoveResetToken(token)
		tc.connRunner.EXPECT().ReplaceWithClosed(gomock.Any(), nil, gomock.Any())

		errChan := make(chan error, 1)
		go func() { errChan <- tc.conn.run() }()

		data := make([]byte, 40)
		data[0] = 0xc0                                   // long header
		binary.BigEndian.PutUint32(data[1:], 0x1a2a3a4a) // unknown version
		copy(data[len(data)-16:], token[:])
		tc.conn.handlePacket(receivedPacket{
			remoteAddr: tc.remoteAddr,
			data:       data,
			buffer:     udp.GetPacketBuffer(),
			rcvTime:    monotime.Now(),
		})
		synctest.Wait()

		select {
		case err := <-errChan:
			var statelessResetErr *StatelessResetError
			require.ErrorAs(t, err, &statelessResetErr)
		default:
			t.Fatal("connection was not closed")
		}
	})
}

// The client only switches to a connection ID that the server provided in a NEW_CONNECTION_ID frame once the
// handshake is confirmed. Until then, it might still send Initial and Handshake packets, and some servers drop long
// header packets that don't use the connection ID chosen during the handshake.
func TestConnectionClientConnIDChangeAfterHandshakeConfirmation(t *testing.T) {
	mockCtrl := gomock.NewController(t)
	cs := mocks.NewMockCryptoSetup(mockCtrl)
	tc := newClientTestConnection(t, mockCtrl, nil, false, connectionOptCryptoSetup(cs))
	c := tc.conn.Conn
	c.peerParams.Store(&wire.TransportParameters{ActiveConnectionIDLimit: 2})
	tc.connRunner.EXPECT().AddResetToken(gomock.Any(), gomock.Any()).AnyTimes()
	tc.connRunner.EXPECT().RemoveResetToken(gomock.Any()).AnyTimes()
	newConnID := protocol.ParseConnectionID([]byte{1, 2, 3, 4})
	require.NoError(t, c.connIDManager.Add(&wire.NewConnectionIDFrame{
		SequenceNumber:      1,
		ConnectionID:        newConnID,
		StatelessResetToken: protocol.StatelessResetToken{1},
	}))

	require.NoError(t, c.handleHandshakeComplete(monotime.Now()))
	require.Equal(t, tc.destConnID, c.connIDManager.Get())

	cs.EXPECT().DiscardInitialKeys().AnyTimes()
	cs.EXPECT().SetHandshakeConfirmed()
	require.NoError(t, c.handleHandshakeConfirmed(monotime.Now()))
	require.Equal(t, newConnID, c.connIDManager.Get())
}

func TestConnectionClientDropsInvalidInitialPackets(t *testing.T) {
	t.Run("token", func(t *testing.T) {
		mockCtrl := gomock.NewController(t)
		var eventRecorder events.Recorder
		tc := newClientTestConnection(t, mockCtrl, nil, false, connectionOptTracer(&eventRecorder))

		// Initial packets sent by the server must have an empty token (section 17.2.2 of RFC 9000)
		p := getLongHeaderPacket(t,
			tc.remoteAddr,
			&wire.ExtendedHeader{
				Header: wire.Header{
					Type:             protocol.PacketTypeInitial,
					DestConnectionID: tc.srcConnID,
					SrcConnectionID:  tc.destConnID,
					Token:            []byte("token"),
					Length:           2,
					Version:          protocol.Version1,
				},
				PacketNumberLen: protocol.PacketNumberLen2,
			},
			nil,
		)
		wasProcessed, err := tc.conn.handleOnePacket(p, 1234, activePathID)
		require.NoError(t, err)
		require.False(t, wasProcessed)
		require.Equal(t,
			[]qlogwriter.Event{
				qlog.PacketDropped{
					Header: qlog.PacketHeader{
						PacketType:   qlog.PacketTypeInitial,
						PacketNumber: protocol.InvalidPacketNumber,
					},
					Raw:                     qlog.RawInfo{Length: int(p.Size()), PayloadLength: qlog.OmitLength},
					DatagramPayloadChecksum: 1234,
					Trigger:                 qlog.PacketDropUnexpectedPacket,
				},
			},
			eventRecorder.Events(qlog.PacketDropped{}),
		)
	})

	t.Run("source connection ID", func(t *testing.T) {
		mockCtrl := gomock.NewController(t)
		var eventRecorder events.Recorder
		tc := newClientTestConnection(t, mockCtrl, nil, false, connectionOptTracer(&eventRecorder))
		tc.conn.receivedFirstPacket = true
		tc.conn.handshakeDestConnID = tc.destConnID

		otherConnID := protocol.ParseConnectionID([]byte{1, 2, 3, 4, 5, 6, 7, 8})
		// once a packet was received, Initial packets with another source connection ID are dropped
		// (section 7.2 of RFC 9000)
		p := getLongHeaderPacket(t,
			tc.remoteAddr,
			&wire.ExtendedHeader{
				Header: wire.Header{
					Type:             protocol.PacketTypeInitial,
					DestConnectionID: tc.srcConnID,
					SrcConnectionID:  otherConnID,
					Length:           2,
					Version:          protocol.Version1,
				},
				PacketNumberLen: protocol.PacketNumberLen2,
			},
			nil,
		)
		wasProcessed, err := tc.conn.handleOnePacket(p, 1234, activePathID)
		require.NoError(t, err)
		require.False(t, wasProcessed)
		require.Equal(t,
			[]qlogwriter.Event{
				qlog.PacketDropped{
					Header: qlog.PacketHeader{
						PacketType:       qlog.PacketTypeInitial,
						DestConnectionID: tc.srcConnID,
						SrcConnectionID:  otherConnID,
						PacketNumber:     protocol.InvalidPacketNumber,
					},
					Raw:                     qlog.RawInfo{Length: int(p.Size()), PayloadLength: qlog.OmitLength},
					DatagramPayloadChecksum: 1234,
					Trigger:                 qlog.PacketDropUnexpectedSourceConnectionID,
				},
			},
			eventRecorder.Events(qlog.PacketDropped{}),
		)
	})
}

// When the packet numbers are exhausted, the connection is closed without sending any further packets,
// not even a CONNECTION_CLOSE (section 12.3 of RFC 9000).
func TestConnectionPacketNumberExhaustion(t *testing.T) {
	testConnectionStopSending(t, errPacketNumbersExhausted)
}

// When the confidentiality limit is reached and the keys can't be updated, the connection is closed without sending
// any further packets (section 6.6 of RFC 9001).
func TestConnectionConfidentialityLimitReached(t *testing.T) {
	testConnectionStopSending(t, handshake.ErrConfidentialityLimitReached)
}

func testConnectionStopSending(t *testing.T, packErr error) {
	synctest.Test(t, func(t *testing.T) {
		mockCtrl := gomock.NewController(t)
		tc := newClientTestConnection(t, mockCtrl, nil, false, connectionOptHandshakeConfirmed())
		tc.connRunner.EXPECT().Remove(gomock.Any()).AnyTimes()
		tc.packer.EXPECT().AppendPacket(gomock.Any(), gomock.Any(), gomock.Any(), gomock.Any()).Return(
			shortHeaderPacket{}, packErr,
		)
		// No CONNECTION_CLOSE is packed or sent: neither the packer nor the send conn expect any further calls.

		errChan := make(chan error, 1)
		go func() { errChan <- tc.conn.run() }()
		tc.conn.framer.QueuePing()
		tc.conn.scheduleSending()
		synctest.Wait()

		select {
		case err := <-errChan:
			require.ErrorIs(t, err, packErr)
		default:
			t.Fatal("connection was not closed")
		}
	})
}

// A client discards packets from server addresses other than the one it sent the handshake to (section 9 of RFC 9000).
func TestConnectionClientDropsPacketsFromUnknownServerAddress(t *testing.T) {
	mockCtrl := gomock.NewController(t)
	unpacker := NewMockUnpacker(mockCtrl)
	var eventRecorder events.Recorder
	tc := newClientTestConnection(t, mockCtrl, nil, false,
		connectionOptHandshakeConfirmed(),
		connectionOptUnpacker(unpacker),
		connectionOptTracer(&eventRecorder),
	)
	c := tc.conn.Conn
	unknownAddr := &net.UDPAddr{IP: net.IPv4(1, 2, 3, 4), Port: 4322}

	t.Run("1-RTT packet", func(t *testing.T) {
		eventRecorder.Clear()
		wasProcessed, err := c.handleOnePacket(getShortHeaderPacket(t, unknownAddr, tc.srcConnID, 1, []byte("foobar")), 0, activePathID)
		require.NoError(t, err)
		require.False(t, wasProcessed)
		require.Equal(t,
			[]qlogwriter.Event{qlog.PacketDropped{Raw: qlog.RawInfo{Length: 1 + tc.srcConnID.Len() + 2 + 6, PayloadLength: qlog.OmitLength}, Trigger: qlog.PacketDropUnexpectedPacket}},
			eventRecorder.Events(qlog.PacketDropped{}),
		)
	})

	t.Run("Handshake packet", func(t *testing.T) {
		eventRecorder.Clear()
		p := getLongHeaderPacket(t, unknownAddr, &wire.ExtendedHeader{
			Header: wire.Header{
				Type:             protocol.PacketTypeHandshake,
				DestConnectionID: tc.srcConnID,
				SrcConnectionID:  tc.destConnID,
				Length:           8,
				Version:          protocol.Version1,
			},
			PacketNumberLen: protocol.PacketNumberLen2,
		}, make([]byte, 6))
		wasProcessed, err := c.handleOnePacket(p, 0, activePathID)
		require.NoError(t, err)
		require.False(t, wasProcessed)
		require.Len(t, eventRecorder.Events(qlog.PacketDropped{}), 1)
	})

	// IPv4-mapped IPv6 addresses are equal to the corresponding IPv4 addresses
	t.Run("IPv4-mapped server address", func(t *testing.T) {
		eventRecorder.Clear()
		addr := &net.UDPAddr{IP: net.IPv4(1, 2, 3, 4).To16(), Port: 4321}
		require.Len(t, addr.IP, net.IPv6len)
		unpacker.EXPECT().UnpackShortHeader(gomock.Any(), gomock.Any()).Return(
			protocol.PacketNumber(2), protocol.PacketNumberLen2, protocol.KeyPhaseZero, []byte{1} /* PING */, nil,
		)
		wasProcessed, err := c.handleOnePacket(getShortHeaderPacket(t, addr, tc.srcConnID, 2, []byte("foobar")), 0, activePathID)
		require.NoError(t, err)
		require.True(t, wasProcessed)
		require.Empty(t, eventRecorder.Events(qlog.PacketDropped{}))
	})

	// A net.PacketConn that doesn't use UDP addresses might not report the server address.
	t.Run("address of another type", func(t *testing.T) {
		eventRecorder.Clear()
		unpacker.EXPECT().UnpackShortHeader(gomock.Any(), gomock.Any()).Return(
			protocol.PacketNumber(3), protocol.PacketNumberLen2, protocol.KeyPhaseZero, []byte{1} /* PING */, nil,
		)
		wasProcessed, err := c.handleOnePacket(getShortHeaderPacket(t, &mockAddr{str: "relay"}, tc.srcConnID, 3, []byte("foobar")), 0, activePathID)
		require.NoError(t, err)
		require.True(t, wasProcessed)
		require.Empty(t, eventRecorder.Events(qlog.PacketDropped{}))
	})
}

// With IETF Multipath QUIC, the client discards long header packets from unknown server addresses as well.
func TestConnectionClientDropsLongHeaderPacketsFromUnknownServerAddressMultipath(t *testing.T) {
	var eventRecorder events.Recorder
	tc := newIETFMultipathTestConnection(t, protocol.PerspectiveClient, 2, 2, true, connectionOptTracer(&eventRecorder))
	p := getLongHeaderPacket(t, &net.UDPAddr{IP: net.IPv4(1, 2, 3, 4), Port: 4322}, &wire.ExtendedHeader{
		Header: wire.Header{
			Type:             protocol.PacketTypeHandshake,
			DestConnectionID: tc.srcConnID,
			SrcConnectionID:  tc.destConnID,
			Length:           8,
			Version:          protocol.Version1,
		},
		PacketNumberLen: protocol.PacketNumberLen2,
	}, make([]byte, 6))
	wasProcessed, err := tc.conn.handleOnePacket(p, 0, activePathID)
	require.NoError(t, err)
	require.False(t, wasProcessed)
	require.Len(t, eventRecorder.Events(qlog.PacketDropped{}), 1)
}

// sourceRewritingConn reports a wrong source address for every third datagram received while rewrite is set.
type sourceRewritingConn struct {
	net.PacketConn
	addr    net.Addr
	rewrite atomic.Bool
	count   atomic.Int64
}

func (c *sourceRewritingConn) ReadFrom(b []byte) (int, net.Addr, error) {
	n, addr, err := c.PacketConn.ReadFrom(b)
	if err == nil && c.rewrite.Load() && c.count.Add(1)%3 == 0 {
		return n, c.addr, nil
	}
	return n, addr, err
}

// Packets that appear to come from another server address are discarded. The connection recovers from the loss.
func TestConnectionClientDropsPacketsFromUnknownServerAddressEndToEnd(t *testing.T) {
	serverTr := &Transport{Conn: newUDPConnLocalhost(t)}
	defer serverTr.Close()
	ln, err := serverTr.Listen(generateTLSConfig(), nil)
	require.NoError(t, err)
	defer ln.Close()
	clientConn := &sourceRewritingConn{
		PacketConn: newUDPConnLocalhost(t),
		addr:       &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: ln.Addr().(*net.UDPAddr).Port + 1},
	}
	clientTr := &Transport{Conn: clientConn}
	defer clientTr.Close()

	var recorder events.Recorder
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	conn, err := clientTr.Dial(ctx, ln.Addr(), generateTLSConfigWithServerName("localhost"), &Config{Tracer: multipathTestTracer(&recorder)})
	require.NoError(t, err)
	defer conn.CloseWithError(0, "")
	sconn, err := ln.Accept(ctx)
	require.NoError(t, err)
	defer sconn.CloseWithError(0, "")

	clientConn.rewrite.Store(true)
	data := make([]byte, 50_000)
	rand.Read(data)
	go func() {
		str, err := sconn.OpenUniStream()
		if err != nil {
			return
		}
		str.Write(data)
		str.Close()
	}()
	str, err := conn.AcceptUniStream(ctx)
	require.NoError(t, err)
	received, err := io.ReadAll(str)
	require.NoError(t, err)
	require.Equal(t, data, received)

	var dropped int
	for _, ev := range recorder.Events(qlog.PacketDropped{}) {
		if ev.(qlog.PacketDropped).Trigger == qlog.PacketDropUnexpectedPacket {
			dropped++
		}
	}
	require.NotZero(t, dropped)
}

// If the client dialed an unspecified IP address, the operating system chooses the server address.
// The client learns it from the first packet that is processed, and discards packets from other addresses after that.
func TestConnectionClientDialedUnspecifiedAddress(t *testing.T) {
	mockCtrl := gomock.NewController(t)
	unpacker := NewMockUnpacker(mockCtrl)
	var eventRecorder events.Recorder
	tc := newClientTestConnection(t, mockCtrl, nil, false,
		connectionOptHandshakeConfirmed(),
		connectionOptUnpacker(unpacker),
		connectionOptTracer(&eventRecorder),
	)
	c := tc.conn.Conn
	c.peerHandshakeAddr = &net.UDPAddr{IP: net.IPv6unspecified, Port: 4321}

	// before the first packet was processed, packets from other ports are discarded
	wasProcessed, err := c.handleOnePacket(getShortHeaderPacket(t, &net.UDPAddr{IP: net.IPv6loopback, Port: 4322}, tc.srcConnID, 1, []byte("foobar")), 0, activePathID)
	require.NoError(t, err)
	require.False(t, wasProcessed)
	require.Len(t, eventRecorder.Events(qlog.PacketDropped{}), 1)
	require.Nil(t, c.unspecifiedServerAddr)

	// a packet that can't be decrypted doesn't determine the server address
	eventRecorder.Clear()
	unpacker.EXPECT().UnpackShortHeader(gomock.Any(), gomock.Any()).Return(
		protocol.PacketNumber(0), protocol.PacketNumberLen(0), protocol.KeyPhaseBit(0), nil, handshake.ErrDecryptionFailed,
	)
	wasProcessed, err = c.handleOnePacket(getShortHeaderPacket(t, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 2), Port: 4321}, tc.srcConnID, 2, []byte("foobar")), 0, activePathID)
	require.NoError(t, err)
	require.False(t, wasProcessed)
	require.Nil(t, c.unspecifiedServerAddr)

	serverAddr := &net.UDPAddr{IP: net.IPv6loopback, Port: 4321}
	unpacker.EXPECT().UnpackShortHeader(gomock.Any(), gomock.Any()).Return(
		protocol.PacketNumber(3), protocol.PacketNumberLen2, protocol.KeyPhaseZero, []byte{1} /* PING */, nil,
	)
	wasProcessed, err = c.handleOnePacket(getShortHeaderPacket(t, serverAddr, tc.srcConnID, 3, []byte("foobar")), 0, activePathID)
	require.NoError(t, err)
	require.True(t, wasProcessed)
	require.Equal(t, serverAddr, c.unspecifiedServerAddr)

	unpacker.EXPECT().UnpackShortHeader(gomock.Any(), gomock.Any()).Return(
		protocol.PacketNumber(4), protocol.PacketNumberLen2, protocol.KeyPhaseZero, []byte{1} /* PING */, nil,
	)
	wasProcessed, err = c.handleOnePacket(getShortHeaderPacket(t, &net.UDPAddr{IP: net.IPv6loopback, Port: 4321}, tc.srcConnID, 4, []byte("foobar")), 0, activePathID)
	require.NoError(t, err)
	require.True(t, wasProcessed)

	// packets from other addresses are discarded now
	eventRecorder.Clear()
	wasProcessed, err = c.handleOnePacket(getShortHeaderPacket(t, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 2), Port: 4321}, tc.srcConnID, 5, []byte("foobar")), 0, activePathID)
	require.NoError(t, err)
	require.False(t, wasProcessed)
	require.Len(t, eventRecorder.Events(qlog.PacketDropped{}), 1)
}

// A client can dial the address of a listener on an unspecified IP address, e.g. "0.0.0.0:1234".
func TestConnectionClientDialUnspecifiedAddressEndToEnd(t *testing.T) {
	for _, multipath := range []bool{false, true} {
		t.Run(fmt.Sprintf("multipath: %t", multipath), func(t *testing.T) {
			t.Run("IPv4", func(t *testing.T) {
				testConnectionClientDialUnspecifiedAddressEndToEnd(t, "udp4", &net.UDPAddr{IP: net.IPv4zero}, "udp4", multipath)
			})
			t.Run("IPv6", func(t *testing.T) {
				testConnectionClientDialUnspecifiedAddressEndToEnd(t, "udp6", &net.UDPAddr{IP: net.IPv6unspecified}, "udp6", multipath)
			})
			// ListenAddr("0.0.0.0:0") and DialAddr use dual-stack sockets
			t.Run("dual-stack", func(t *testing.T) {
				testConnectionClientDialUnspecifiedAddressEndToEnd(t, "udp", &net.UDPAddr{IP: net.IPv4zero}, "", multipath)
			})
		})
	}
}

func testConnectionClientDialUnspecifiedAddressEndToEnd(t *testing.T, network string, addr *net.UDPAddr, clientNetwork string, multipath bool) {
	udpConn, err := net.ListenUDP(network, addr)
	if err != nil {
		t.Skipf("can't listen on %s: %s", addr, err)
	}
	newConfig := func() *Config {
		if !multipath {
			return nil
		}
		return &Config{MultipathControllerFactory: func() MultipathController { return NewDefaultMultipathController(nil) }}
	}
	serverTr := &Transport{Conn: udpConn}
	defer serverTr.Close()
	ln, err := serverTr.Listen(generateTLSConfig(), newConfig())
	require.NoError(t, err)
	defer ln.Close()
	require.True(t, ln.Addr().(*net.UDPAddr).IP.IsUnspecified())

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	var conn *Conn
	if clientNetwork == "" {
		conn, err = DialAddr(ctx, ln.Addr().String(), generateTLSConfigWithServerName("localhost"), newConfig())
	} else {
		clientConn, lerr := net.ListenUDP(clientNetwork, nil)
		require.NoError(t, lerr)
		clientTr := &Transport{Conn: clientConn}
		defer clientTr.Close()
		conn, err = clientTr.Dial(ctx, ln.Addr(), generateTLSConfigWithServerName("localhost"), newConfig())
	}
	require.NoError(t, err)
	defer conn.CloseWithError(0, "")
	sconn, err := ln.Accept(ctx)
	require.NoError(t, err)
	defer sconn.CloseWithError(0, "")
	require.Equal(t, multipath, conn.ConnectionState().SupportsMultipath)

	str, err := sconn.OpenUniStream()
	require.NoError(t, err)
	_, err = str.Write([]byte("foobar"))
	require.NoError(t, err)
	require.NoError(t, str.Close())
	rstr, err := conn.AcceptUniStream(ctx)
	require.NoError(t, err)
	data, err := io.ReadAll(rstr)
	require.NoError(t, err)
	require.Equal(t, []byte("foobar"), data)

	if multipath {
		path, err := conn.AddPathFromAddr(nil, ln.Addr())
		require.NoError(t, err)
		require.NoError(t, path.Probe(ctx))
	}
}

// A client that advertised the initial_max_path_id transport parameter can't use a zero-length connection ID
// after a Retry (section 2.1 of draft-ietf-quic-multipath-21).
func TestConnectionRetryZeroLengthConnIDMultipath(t *testing.T) {
	t.Run("multipath advertised", func(t *testing.T) {
		testConnectionRetryZeroLengthConnIDMultipath(t, true)
	})
	t.Run("multipath not advertised", func(t *testing.T) {
		testConnectionRetryZeroLengthConnIDMultipath(t, false)
	})
}

func testConnectionRetryZeroLengthConnIDMultipath(t *testing.T, advertisedMultipath bool) {
	mockCtrl := gomock.NewController(t)
	tc := newClientTestConnection(t, mockCtrl, nil, false)
	tc.conn.advertisedMultipath = advertisedMultipath

	retry := getRetryPacket(t, protocol.ZeroLengthConnectionID, tc.srcConnID, tc.destConnID, []byte("foobar"))
	if !advertisedMultipath {
		tc.packer.EXPECT().SetToken([]byte("foobar"))
	}
	wasProcessed, err := tc.conn.handleOnePacket(retry, 0, activePathID)
	require.NoError(t, err)
	require.Equal(t, !advertisedMultipath, wasProcessed)
	if !advertisedMultipath {
		require.Nil(t, tc.conn.closeErr.Load())
		require.True(t, tc.conn.receivedRetry)
		require.Zero(t, tc.conn.handshakeDestConnID.Len())
		return
	}
	// The server didn't create any state for the connection, so no CONNECTION_CLOSE is sent.
	closeErr := tc.conn.closeErr.Load()
	require.NotNil(t, closeErr)
	require.True(t, closeErr.immediate)
	require.ErrorIs(t, closeErr.err, &qerr.TransportError{ErrorCode: qerr.ProtocolViolation})
	require.False(t, tc.conn.receivedRetry)
	require.Equal(t, tc.destConnID, tc.conn.handshakeDestConnID)
	require.False(t, tc.conn.retrySrcConnID.Valid())
}

// If the PATH_RESPONSE is lost while the packet containing the PATH_CHALLENGE is acknowledged, the server sends
// another PATH_CHALLENGE when it receives packets on the path after a PTO (section 8.2.1 of RFC 9000).
// Otherwise, the path would never be validated, and the server would keep sending to the client's old address.
func TestConnectionPathValidationRetry(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		mockCtrl := gomock.NewController(t)
		unpacker := NewMockUnpacker(mockCtrl)
		tc := newServerTestConnection(
			t,
			mockCtrl,
			nil,
			false,
			connectionOptUnpacker(unpacker),
			connectionOptHandshakeConfirmed(),
			connectionOptRTT(time.Second),
		)
		require.NoError(t, tc.conn.handleTransportParameters(&wire.TransportParameters{
			MaxUDPPayloadSize:         1456,
			InitialSourceConnectionID: protocol.ZeroLengthConnectionID,
		}))
		// the client's address was validated during the handshake
		tc.conn.sentPacketHandler.ReceivedPacket(protocol.EncryptionHandshake, monotime.Now())

		// the client's NAT rebinds to a new address
		newRemoteAddr := &net.UDPAddr{IP: net.IPv4(192, 168, 1, 1), Port: 1234}
		errChan := make(chan error, 1)
		go func() { errChan <- tc.conn.run() }()

		var pathChallenges []*wire.PathChallengeFrame
		var sentPN protocol.PacketNumber
		expectPathChallenge := func() []any {
			return []any{
				tc.packer.EXPECT().PackPathProbe(gomock.Any(), gomock.Any(), gomock.Any(), gomock.Any()).DoAndReturn(
					func(_ protocol.ConnectionID, frames []ackhandler.Frame, maxSize protocol.ByteCount, _ protocol.Version) (shortHeaderPacket, *udp.PacketBuffer, error) {
						require.Len(t, frames, 1)
						pathChallenges = append(pathChallenges, frames[0].Frame.(*wire.PathChallengeFrame))
						sentPN++
						return shortHeaderPacket{PacketNumber: sentPN, IsPathProbePacket: true, Length: protocol.MinInitialPacketSize}, udp.GetPacketBuffer(), nil
					},
				),
				tc.sendConn.EXPECT().WriteTo(gomock.Any(), newRemoteAddr, udp.PacketInfo{}),
			}
		}
		start := monotime.Now()
		receivePacket := func(pn protocol.PacketNumber, payload []byte, rcvTime monotime.Time) {
			unpacker.EXPECT().UnpackShortHeader(gomock.Any(), gomock.Any()).Return(
				pn, protocol.PacketNumberLen2, protocol.KeyPhaseZero, payload, nil,
			)
			tc.conn.handlePacket(receivedPacket{
				data:       make([]byte, 400),
				buffer:     udp.GetPacketBuffer(),
				remoteAddr: newRemoteAddr,
				rcvTime:    rcvTime,
			})
			synctest.Wait()
		}
		tc.packer.EXPECT().AppendPacket(gomock.Any(), gomock.Any(), gomock.Any(), gomock.Any()).Return(
			shortHeaderPacket{}, errNothingToPack,
		).AnyTimes()

		ping := []byte{1} // PING frame
		gomock.InOrder(expectPathChallenge()...)
		receivePacket(10, ping, start)
		require.Len(t, pathChallenges, 1)

		// The PATH_RESPONSE is lost. Packets received before the PTO expires don't trigger another PATH_CHALLENGE.
		receivePacket(11, ping, start.Add(time.Second))
		require.Len(t, pathChallenges, 1)
		require.Equal(t, tc.remoteAddr, tc.conn.RemoteAddr())

		// the PTO is a few seconds
		gomock.InOrder(expectPathChallenge()...)
		receivePacket(12, ping, start.Add(time.Minute))
		require.Len(t, pathChallenges, 2)
		require.NotEqual(t, pathChallenges[0].Data, pathChallenges[1].Data)

		// the response to the second PATH_CHALLENGE validates the path, and the server migrates
		migrated := make(chan struct{})
		tc.sendConn.EXPECT().ChangeRemoteAddr(newRemoteAddr, gomock.Any()).Do(
			func(net.Addr, udp.PacketInfo) { close(migrated) },
		)
		// after migrating, the server validates the previous path (section 9.3.3 of RFC 9000)
		tc.packer.EXPECT().PackPathProbe(gomock.Any(), gomock.Any(), gomock.Any(), gomock.Any()).Return(
			shortHeaderPacket{PacketNumber: 3, IsPathProbePacket: true, Length: protocol.MinInitialPacketSize}, udp.GetPacketBuffer(), nil,
		)
		tc.sendConn.EXPECT().WriteTo(gomock.Any(), tc.remoteAddr, udp.PacketInfo{})
		payload, err := (&wire.PathResponseFrame{Data: pathChallenges[1].Data}).Append(nil, protocol.Version1)
		require.NoError(t, err)
		receivePacket(13, payload, start.Add(time.Minute+time.Second))
		select {
		case <-migrated:
		default:
			t.Fatal("should have migrated")
		}

		// test teardown
		tc.connRunner.EXPECT().Remove(gomock.Any()).AnyTimes()
		tc.conn.destroy(nil)
		synctest.Wait()
		select {
		case err := <-errChan:
			require.NoError(t, err)
		default:
			t.Fatal("should have shut down")
		}
	})
}

// recordingSendQueue records the destination address, the packet info and the ECN marking of the packets sent.
type recordingSendQueue struct {
	sent  []net.Addr
	infos []udp.PacketInfo // the packet info of each sent packet
	ecns  []protocol.ECN   // the ECN marking of each sent packet
}

var _ sender = &recordingSendQueue{}

func (q *recordingSendQueue) Send(p *udp.PacketBuffer, _ uint16, ecn protocol.ECN) {
	q.record(nil, udp.PacketInfo{}, ecn)
	p.Release()
}

func (q *recordingSendQueue) SendOnConn(p *udp.PacketBuffer, _ uint16, ecn protocol.ECN, conn sendConn) {
	q.record(conn.RemoteAddr(), udp.PacketInfo{}, ecn)
	p.Release()
}

func (q *recordingSendQueue) SendProbe(p *udp.PacketBuffer, addr net.Addr, info udp.PacketInfo) {
	q.record(addr, info, protocol.ECNUnsupported)
	p.Release()
}

func (q *recordingSendQueue) record(addr net.Addr, info udp.PacketInfo, ecn protocol.ECN) {
	q.sent = append(q.sent, addr)
	q.infos = append(q.infos, info)
	q.ecns = append(q.ecns, ecn)
}

func (q *recordingSendQueue) Run() error                 { return nil }
func (q *recordingSendQueue) WouldBlock() bool           { return false }
func (q *recordingSendQueue) Available() <-chan struct{} { return make(chan struct{}) }
func (q *recordingSendQueue) Close()                     {}

// receivePathChallenge makes the connection receive a 1-RTT packet containing a PATH_CHALLENGE.
func receivePathChallenge(t *testing.T, tc *testConnection, unpacker *MockUnpacker, data [8]byte, p receivedPacket) {
	t.Helper()
	payload, err := (&wire.PathChallengeFrame{Data: data}).Append(nil, protocol.Version1)
	require.NoError(t, err)
	unpacker.EXPECT().UnpackShortHeader(gomock.Any(), gomock.Any()).Return(
		tc.conn.largestRcvdAppData+1, protocol.PacketNumberLen2, protocol.KeyPhaseZero, payload, nil,
	)
	p.data = make([]byte, 10)
	p.buffer = udp.GetPacketBuffer()
	p.rcvTime = monotime.Now()
	processed, err := tc.conn.handleShortHeaderPacket(p, false, 0, activePathID)
	require.NoError(t, err)
	require.True(t, processed)
}

// The client can validate the current path at any time, see section 8.2 of RFC 9000.
func TestConnectionServerPathChallengeOnCurrentPath(t *testing.T) {
	mockCtrl := gomock.NewController(t)
	unpacker := NewMockUnpacker(mockCtrl)
	sendQueue := &recordingSendQueue{}
	tc := newServerTestConnection(t, mockCtrl, nil, false,
		connectionOptHandshakeConfirmed(),
		connectionOptSender(sendQueue),
		connectionOptUnpacker(unpacker),
	)
	challenge := [8]byte{1, 2, 3, 4, 5, 6, 7, 8}
	receivePathChallenge(t, tc, unpacker, challenge, receivedPacket{remoteAddr: tc.remoteAddr})
	// the PATH_RESPONSE is queued, and sent with the next packet on the current path
	require.Empty(t, sendQueue.sent)
	frames, _ := tc.conn.framer.AppendControlFrames(nil, protocol.MaxByteCount, monotime.Now(), protocol.Version1)
	require.Len(t, frames, 1)
	require.Equal(t, &wire.PathResponseFrame{Data: challenge}, frames[0].Frame)
}

// queuedPathResponses returns the data of the PATH_RESPONSE frames queued for path 0, in the order they are sent.
func queuedPathResponses(c *Conn) [][8]byte {
	var data [][8]byte
	for c.mp != nil && c.mp.HasPathFrames(0) {
		frames, _ := c.mp.AppendPathFrames(nil, 0, protocol.MaxByteCount, protocol.Version1)
		for _, f := range frames {
			data = append(data, f.Frame.(*wire.PathResponseFrame).Data)
		}
	}
	// The framer packs a single PATH_RESPONSE frame per packet.
	for {
		var found bool
		for _, f := range queuedFrames(c) {
			if pr, ok := f.Frame.(*wire.PathResponseFrame); ok {
				data = append(data, pr.Data)
				found = true
			}
		}
		if !found {
			return data
		}
	}
}

// Every PATH_CHALLENGE frame is answered, even if a packet contains multiple PATH_CHALLENGE frames
// (section 8.2.2 of RFC 9000).
func TestConnectionPathChallengesInOnePacket(t *testing.T) {
	for _, pers := range []protocol.Perspective{protocol.PerspectiveClient, protocol.PerspectiveServer} {
		t.Run(pers.String(), func(t *testing.T) {
			for _, mode := range []string{"without multipath", "IETF Multipath QUIC before activation", "IETF Multipath QUIC"} {
				t.Run(mode, func(t *testing.T) {
					mockCtrl := gomock.NewController(t)
					unpacker := NewMockUnpacker(mockCtrl)
					opts := []testConnectionOpt{connectionOptUnpacker(unpacker), connectionOptHandshakeConfirmed()}
					var tc *testConnection
					switch {
					case mode != "without multipath":
						tc = newIETFMultipathTestConnection(t, pers, 2, 2, mode == "IETF Multipath QUIC", opts...)
					case pers == protocol.PerspectiveClient:
						tc = newClientTestConnection(t, mockCtrl, nil, false, opts...)
					default:
						tc = newServerTestConnection(t, mockCtrl, nil, false, opts...)
					}
					c := tc.conn.Conn
					queuedFrames(c)

					var data []byte
					for _, f := range []wire.Frame{
						&wire.PathChallengeFrame{Data: [8]byte{1}},
						&wire.PingFrame{},
						&wire.PathChallengeFrame{Data: [8]byte{2}},
						&wire.PathChallengeFrame{Data: [8]byte{3}},
					} {
						var err error
						data, err = f.Append(data, protocol.Version1)
						require.NoError(t, err)
					}
					unpacker.EXPECT().UnpackShortHeader(gomock.Any(), gomock.Any()).Return(
						protocol.PacketNumber(1), protocol.PacketNumberLen2, protocol.KeyPhaseZero, data, nil,
					)
					// With IETF Multipath QUIC, the client drops packets from unknown server addresses.
					_, err := c.handleOnePacket(getShortHeaderPacket(t, c.conn.RemoteAddr(), tc.srcConnID, 1, []byte("encrypted")), 0, activePathID)
					require.NoError(t, err)

					// With IETF Multipath QUIC, the PATH_RESPONSE frames are sent on path 0.
					if mode == "IETF Multipath QUIC" {
						require.True(t, c.mp.HasPathFrames(0))
					}
					require.Equal(t, [][8]byte{{1}, {2}, {3}}, queuedPathResponses(c))
				})
			}
		})
	}
}

// PATH_CHALLENGE frames are allowed in 0-RTT packets (section 12.4 of RFC 9000).
func TestConnectionServerPathChallengeIn0RTTPacket(t *testing.T) {
	mockCtrl := gomock.NewController(t)
	unpacker := NewMockUnpacker(mockCtrl)
	tc := newServerTestConnection(t, mockCtrl, nil, false, connectionOptUnpacker(unpacker))
	c := tc.conn.Conn
	queuedFrames(c)

	var data []byte
	for _, f := range []wire.Frame{&wire.PathChallengeFrame{Data: [8]byte{1}}, &wire.PathChallengeFrame{Data: [8]byte{2}}} {
		var err error
		data, err = f.Append(data, protocol.Version1)
		require.NoError(t, err)
	}
	hdr := &wire.ExtendedHeader{
		Header: wire.Header{
			Type:             protocol.PacketType0RTT,
			DestConnectionID: tc.srcConnID,
			Version:          protocol.Version1,
			Length:           2,
		},
		PacketNumber:    1,
		PacketNumberLen: protocol.PacketNumberLen2,
	}
	unpacker.EXPECT().UnpackLongHeader(gomock.Any(), gomock.Any()).Return(&unpackedPacket{
		encryptionLevel: protocol.Encryption0RTT,
		hdr:             hdr,
		data:            data,
	}, nil)
	wasProcessed, err := c.handleOnePacket(getLongHeaderPacket(t, tc.remoteAddr, hdr, nil), 0, activePathID)
	require.NoError(t, err)
	require.True(t, wasProcessed)
	require.Equal(t, [][8]byte{{1}, {2}}, queuedPathResponses(c))
}

// The probe packet sent when the client probes a new path contains the PATH_RESPONSE.
// It must be sent on the path that the PATH_CHALLENGE was received on (see section 8.2.2 of RFC 9000),
// i.e. from the local address the packet was received on.
func TestConnectionServerPathProbeFromArrivalAddress(t *testing.T) {
	mockCtrl := gomock.NewController(t)
	unpacker := NewMockUnpacker(mockCtrl)
	sendQueue := &recordingSendQueue{}
	tc := newServerTestConnection(t, mockCtrl, nil, false,
		connectionOptHandshakeConfirmed(),
		connectionOptSender(sendQueue),
		connectionOptUnpacker(unpacker),
	)
	newRemoteAddr := &net.UDPAddr{IP: net.IPv4(192, 168, 1, 1), Port: 1234}
	localAddr := netip.MustParseAddr("127.0.0.2")
	var sentFrames []wire.Frame
	tc.packer.EXPECT().PackPathProbe(gomock.Any(), gomock.Any(), gomock.Any(), gomock.Any()).DoAndReturn(
		func(_ protocol.ConnectionID, frames []ackhandler.Frame, _ protocol.ByteCount, _ protocol.Version) (shortHeaderPacket, *udp.PacketBuffer, error) {
			for _, f := range frames {
				sentFrames = append(sentFrames, f.Frame)
			}
			return shortHeaderPacket{IsPathProbePacket: true, Frames: frames}, udp.GetPacketBuffer(), nil
		},
	)
	challenge := [8]byte{1, 2, 3, 4, 5, 6, 7, 8}
	receivePathChallenge(t, tc, unpacker, challenge, receivedPacket{remoteAddr: newRemoteAddr, info: udp.PacketInfo{Addr: localAddr}})
	require.Len(t, sentFrames, 2)
	require.IsType(t, &wire.PathChallengeFrame{}, sentFrames[0])
	require.Equal(t, &wire.PathResponseFrame{Data: challenge}, sentFrames[1])
	require.Equal(t, []net.Addr{newRemoteAddr}, sendQueue.sent)
	require.Equal(t, []udp.PacketInfo{{Addr: localAddr}}, sendQueue.infos)
	require.Equal(t, []protocol.ECN{protocol.ECNUnsupported}, sendQueue.ecns)
	// only a single PATH_RESPONSE is sent
	frames, _ := tc.conn.framer.AppendControlFrames(nil, protocol.MaxByteCount, monotime.Now(), protocol.Version1)
	require.Empty(t, frames)
	require.Equal(t, tc.remoteAddr, tc.conn.RemoteAddr())
}

// The server limits the probe packets sent to a new client address to 3 times the size of the datagram received,
// until the client's address is validated (sections 8 and 9.3 of RFC 9000). If the datagram containing the
// PATH_CHALLENGE couldn't be expanded to 1200 bytes, the path MTU is validated with a second PATH_CHALLENGE in an
// expanded datagram (section 8.2.1 of RFC 9000).
func TestConnectionServerPathProbeAmplificationLimit(t *testing.T) {
	mockCtrl := gomock.NewController(t)
	unpacker := NewMockUnpacker(mockCtrl)
	sendQueue := &recordingSendQueue{}
	tc := newServerTestConnection(t, mockCtrl, nil, false,
		connectionOptHandshakeConfirmed(),
		connectionOptSender(sendQueue),
		connectionOptUnpacker(unpacker),
	)
	newRemoteAddr := &net.UDPAddr{IP: net.IPv4(192, 168, 1, 1), Port: 1234}
	info := udp.PacketInfo{Addr: netip.MustParseAddr("127.0.0.2")}

	type probe struct {
		frames  []wire.Frame
		maxSize protocol.ByteCount
	}
	var probes []probe
	var pn protocol.PacketNumber
	tc.packer.EXPECT().PackPathProbe(gomock.Any(), gomock.Any(), gomock.Any(), gomock.Any()).DoAndReturn(
		func(_ protocol.ConnectionID, frames []ackhandler.Frame, maxSize protocol.ByteCount, _ protocol.Version) (shortHeaderPacket, *udp.PacketBuffer, error) {
			pr := probe{maxSize: maxSize}
			for _, f := range frames {
				pr.frames = append(pr.frames, f.Frame)
			}
			probes = append(probes, pr)
			pn++
			return shortHeaderPacket{PacketNumber: pn, IsPathProbePacket: true, Frames: frames, Length: min(maxSize, protocol.MinInitialPacketSize)}, udp.GetPacketBuffer(), nil
		},
	).AnyTimes()

	// The client probes a new path with a datagram of 10 bytes.
	receivePathChallenge(t, tc, unpacker, [8]byte{1, 2, 3, 4, 5, 6, 7, 8}, receivedPacket{remoteAddr: newRemoteAddr, info: info})
	require.Len(t, probes, 1)
	require.Equal(t, protocol.ByteCount(30), probes[0].maxSize)
	require.Len(t, probes[0].frames, 2)
	require.Contains(t, probes[0].frames, &wire.PathResponseFrame{Data: [8]byte{1, 2, 3, 4, 5, 6, 7, 8}})
	var challenge *wire.PathChallengeFrame
	for _, f := range probes[0].frames {
		if pc, ok := f.(*wire.PathChallengeFrame); ok {
			challenge = pc
		}
	}
	require.NotNil(t, challenge)
	require.NoError(t, tc.conn.sendDuePathChallenges(monotime.Now()))
	require.Len(t, probes, 1)

	// The PATH_RESPONSE validates the client's address, but not the path MTU.
	payload, err := (&wire.PathResponseFrame{Data: challenge.Data}).Append(nil, protocol.Version1)
	require.NoError(t, err)
	unpacker.EXPECT().UnpackShortHeader(gomock.Any(), gomock.Any()).Return(
		tc.conn.largestRcvdAppData+1, protocol.PacketNumberLen2, protocol.KeyPhaseZero, payload, nil,
	)
	_, err = tc.conn.handleShortHeaderPacket(receivedPacket{
		remoteAddr: newRemoteAddr,
		info:       info,
		data:       make([]byte, 10),
		buffer:     udp.GetPacketBuffer(),
		rcvTime:    monotime.Now(),
	}, false, 0, activePathID)
	require.NoError(t, err)
	require.Len(t, probes, 1)
	require.NoError(t, tc.conn.sendDuePathChallenges(monotime.Now()))
	require.Len(t, probes, 2)
	require.Equal(t, protocol.ByteCount(protocol.MinInitialPacketSize), probes[1].maxSize)
	require.Len(t, probes[1].frames, 1)
	require.IsType(t, &wire.PathChallengeFrame{}, probes[1].frames[0])
	require.NotEqual(t, challenge, probes[1].frames[0])
	require.Equal(t, []net.Addr{newRemoteAddr, newRemoteAddr}, sendQueue.sent)
	require.Equal(t, []udp.PacketInfo{info, info}, sendQueue.infos)

	// The anti-amplification limit doesn't apply to the validated address anymore.
	receivePathChallenge(t, tc, unpacker, [8]byte{8, 7, 6, 5, 4, 3, 2, 1}, receivedPacket{remoteAddr: newRemoteAddr, info: info})
	require.Len(t, probes, 3)
	require.Equal(t, protocol.ByteCount(protocol.MinInitialPacketSize), probes[2].maxSize)
	require.Equal(t, []wire.Frame{&wire.PathResponseFrame{Data: [8]byte{8, 7, 6, 5, 4, 3, 2, 1}}}, probes[2].frames)
	require.Equal(t, tc.remoteAddr, tc.conn.RemoteAddr())
}

// Every PATH_CHALLENGE frame received on a new path is answered, as far as the anti-amplification limit allows.
// The frames are sent in as few probe packets as possible.
func TestConnectionServerPathChallengesOnNewPath(t *testing.T) {
	mockCtrl := gomock.NewController(t)
	unpacker := NewMockUnpacker(mockCtrl)
	sendQueue := &recordingSendQueue{}
	tc := newServerTestConnection(t, mockCtrl, nil, false,
		connectionOptHandshakeConfirmed(),
		connectionOptSender(sendQueue),
		connectionOptUnpacker(unpacker),
	)
	newRemoteAddr := &net.UDPAddr{IP: net.IPv4(192, 168, 1, 1), Port: 1234}

	var probes [][]wire.Frame
	var maxSizes []protocol.ByteCount
	var pn protocol.PacketNumber
	tc.packer.EXPECT().PackPathProbe(gomock.Any(), gomock.Any(), gomock.Any(), gomock.Any()).DoAndReturn(
		func(_ protocol.ConnectionID, frames []ackhandler.Frame, maxSize protocol.ByteCount, _ protocol.Version) (shortHeaderPacket, *udp.PacketBuffer, error) {
			maxSizes = append(maxSizes, maxSize)
			// a packet of 100 bytes has room for 2 frames
			if maxSize < 100 || len(frames) > 2 {
				return shortHeaderPacket{}, nil, errNothingToPack
			}
			var probe []wire.Frame
			for _, f := range frames {
				probe = append(probe, f.Frame)
			}
			probes = append(probes, probe)
			pn++
			return shortHeaderPacket{PacketNumber: pn, IsPathProbePacket: true, Frames: frames, Length: 100}, udp.GetPacketBuffer(), nil
		},
	).AnyTimes()

	var data []byte
	for i := range 4 {
		var err error
		data, err = (&wire.PathChallengeFrame{Data: [8]byte{byte(i + 1)}}).Append(data, protocol.Version1)
		require.NoError(t, err)
	}
	unpacker.EXPECT().UnpackShortHeader(gomock.Any(), gomock.Any()).Return(
		protocol.PacketNumber(1), protocol.PacketNumberLen2, protocol.KeyPhaseZero, data, nil,
	)
	// 3 times 80 bytes allows two probe packets of 100 bytes
	_, err := tc.conn.handleShortHeaderPacket(receivedPacket{
		remoteAddr: newRemoteAddr,
		data:       make([]byte, 80),
		buffer:     udp.GetPacketBuffer(),
		rcvTime:    monotime.Now(),
	}, false, 0, activePathID)
	require.NoError(t, err)
	require.Equal(t, []protocol.ByteCount{240, 240, 240, 140, 140, 40}, maxSizes)
	require.Len(t, probes, 2)
	require.IsType(t, &wire.PathChallengeFrame{}, probes[0][0])
	require.Equal(t, &wire.PathResponseFrame{Data: [8]byte{1}}, probes[0][1])
	require.Equal(t, []wire.Frame{
		&wire.PathResponseFrame{Data: [8]byte{2}},
		&wire.PathResponseFrame{Data: [8]byte{3}},
	}, probes[1])
	require.Len(t, sendQueue.sent, 2)
}

// A datagram with many PATH_CHALLENGE frames received from a validated client address that isn't the current
// address (e.g. the previous path) is answered in as few probe packets as possible. The probe packets sent in response
// are limited to 3 times the size of the datagram, or 1200 bytes for small datagrams.
func TestConnectionServerPathChallengesFromValidatedAddress(t *testing.T) {
	mockCtrl := gomock.NewController(t)
	unpacker := NewMockUnpacker(mockCtrl)
	sendQueue := &recordingSendQueue{}
	tc := newServerTestConnection(t, mockCtrl, nil, false,
		connectionOptHandshakeConfirmed(),
		connectionOptSender(sendQueue),
		connectionOptUnpacker(unpacker),
	)
	c := tc.conn.Conn
	prevAddr := &net.UDPAddr{IP: net.IPv4(192, 168, 1, 1), Port: 1234}
	c.pathManager = newPathManager(c.connIDManager.GetConnIDForPath, c.connIDManager.RetireConnIDForPath, func() time.Duration { return time.Second }, c.logger)
	c.pathManager.AddPreviousPath(prevAddr, netip.Addr{}, udp.PacketInfo{}, monotime.Now())
	require.True(t, c.pathManager.AddrValidated(prevAddr, netip.Addr{}))

	// a packer that packs the frames into packets of at most maxSize bytes, expanded to 1200 bytes
	const overhead = 30
	var probeSizes []protocol.ByteCount
	var responses int
	var pn protocol.PacketNumber
	tc.packer.EXPECT().PackPathProbe(gomock.Any(), gomock.Any(), gomock.Any(), gomock.Any()).DoAndReturn(
		func(_ protocol.ConnectionID, frames []ackhandler.Frame, maxSize protocol.ByteCount, v protocol.Version) (shortHeaderPacket, *udp.PacketBuffer, error) {
			size := protocol.ByteCount(overhead)
			for _, f := range frames {
				size += f.Frame.Length(v)
			}
			if size > maxSize {
				return shortHeaderPacket{}, nil, errNothingToPack
			}
			size = max(size, min(maxSize, protocol.MinInitialPacketSize))
			for _, f := range frames {
				if _, ok := f.Frame.(*wire.PathResponseFrame); ok {
					responses++
				}
			}
			probeSizes = append(probeSizes, size)
			pn++
			return shortHeaderPacket{PacketNumber: pn, IsPathProbePacket: true, Frames: frames, Length: size}, udp.GetPacketBuffer(), nil
		},
	).AnyTimes()

	receive := func(numChallenges int, size protocol.ByteCount) {
		t.Helper()
		var data []byte
		for i := range numChallenges {
			var err error
			data, err = (&wire.PathChallengeFrame{Data: [8]byte{byte(i), byte(i >> 8)}}).Append(data, protocol.Version1)
			require.NoError(t, err)
		}
		unpacker.EXPECT().UnpackShortHeader(gomock.Any(), gomock.Any()).Return(
			c.largestRcvdAppData+1, protocol.PacketNumberLen2, protocol.KeyPhaseZero, data, nil,
		)
		_, err := c.handleShortHeaderPacket(receivedPacket{
			remoteAddr: prevAddr,
			data:       make([]byte, size),
			buffer:     udp.GetPacketBuffer(),
			rcvTime:    monotime.Now(),
		}, false, 0, activePathID)
		require.NoError(t, err)
	}

	// A datagram of 1250 bytes has room for 135 PATH_CHALLENGE frames.
	// They are answered in 2 packets: one packet only has room for 130 PATH_RESPONSE frames.
	receive(135, 1250)
	require.Equal(t, 135, responses)
	require.Len(t, probeSizes, 2)
	var sent protocol.ByteCount
	for _, s := range probeSizes {
		sent += s
	}
	require.LessOrEqual(t, sent, 3*protocol.ByteCount(1250))
	require.Len(t, sendQueue.sent, 2)

	// A small datagram is answered in a datagram of 1200 bytes (section 8.2.2 of RFC 9000).
	probeSizes = nil
	responses = 0
	receive(1, 50)
	require.Equal(t, []protocol.ByteCount{protocol.MinInitialPacketSize}, probeSizes)
	require.Equal(t, 1, responses)
	require.Equal(t, tc.remoteAddr, c.RemoteAddr())

	// If the packets are not acknowledged, their total size is limited by the congestion window.
	for range 100 {
		receive(135, 1250)
	}
	cwnd, _, ok := c.sentPacketHandler.PathCongestionState(0)
	require.True(t, ok)
	sent = 0
	for _, s := range probeSizes {
		sent += s
	}
	require.LessOrEqual(t, sent, cwnd+3*1250)
}

// After the client migrated, the server uses the connection ID it used to validate the new path,
// since the connection ID used so far was used towards the previous client address (section 9.5 of RFC 9000).
// It validates the previous path (section 9.3.3 of RFC 9000), using a connection ID that is only used for that path.
// A non-probing packet received on the previous path then switches the connection back.
func TestConnectionServerMigrationValidatesPreviousPath(t *testing.T) {
	mockCtrl := gomock.NewController(t)
	unpacker := NewMockUnpacker(mockCtrl)
	sendQueue := &recordingSendQueue{}
	tc := newServerTestConnection(t, mockCtrl, nil, false,
		connectionOptHandshakeConfirmed(),
		connectionOptSender(sendQueue),
		connectionOptUnpacker(unpacker),
	)
	c := tc.conn.Conn
	require.NoError(t, c.handleTransportParameters(&wire.TransportParameters{
		MaxUDPPayloadSize:         1456,
		InitialSourceConnectionID: protocol.ZeroLengthConnectionID,
	}))
	// the client's address was validated during the handshake
	c.sentPacketHandler.ReceivedPacket(protocol.EncryptionHandshake, monotime.Now())
	// the client uses a connection ID of non-zero length
	handshakeConnID := protocol.ParseConnectionID([]byte{9, 9, 9, 9})
	c.connIDManager = newConnIDManager(handshakeConnID, func(protocol.StatelessResetToken) {}, func(protocol.StatelessResetToken) {})
	c.peerConnIDs = newPathConnIDManagers(c.connIDManager)
	c.framer = newFramer(c.connFlowController, c.peerConnIDs, c.connIDGenerator)
	// the sendConn keeps track of the remote address
	rawConn := NewMockRawConn(mockCtrl)
	rawConn.EXPECT().LocalAddr().Return(&net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 1234}).AnyTimes()
	rawConn.EXPECT().Capabilities().Return(udp.Capabilities{}).AnyTimes()
	c.conn = newSendConn(rawConn, tc.remoteAddr, udp.PacketInfo{}, utils.DefaultLogger)
	connIDs := []protocol.ConnectionID{
		protocol.ParseConnectionID([]byte{1, 1, 1, 1}),
		protocol.ParseConnectionID([]byte{2, 2, 2, 2}),
		protocol.ParseConnectionID([]byte{3, 3, 3, 3}),
	}
	for i, connID := range connIDs {
		require.NoError(t, c.peerConnIDs.AddNewConnectionID(&wire.NewConnectionIDFrame{
			SequenceNumber:      uint64(i + 1),
			ConnectionID:        connID,
			StatelessResetToken: protocol.StatelessResetToken{byte(i + 1)},
		}))
	}
	require.Equal(t, handshakeConnID, c.connIDManager.Get())
	queuedFrames(c)

	type probe struct {
		connID protocol.ConnectionID
		frames []wire.Frame
	}
	var probes []probe
	var pn protocol.PacketNumber
	tc.packer.EXPECT().PackPathProbe(gomock.Any(), gomock.Any(), gomock.Any(), gomock.Any()).DoAndReturn(
		func(connID protocol.ConnectionID, frames []ackhandler.Frame, maxSize protocol.ByteCount, _ protocol.Version) (shortHeaderPacket, *udp.PacketBuffer, error) {
			pr := probe{connID: connID}
			for _, f := range frames {
				pr.frames = append(pr.frames, f.Frame)
			}
			probes = append(probes, pr)
			pn++
			return shortHeaderPacket{PacketNumber: pn, IsPathProbePacket: true, Frames: frames, Length: min(maxSize, protocol.MinInitialPacketSize)}, udp.GetPacketBuffer(), nil
		},
	).AnyTimes()
	challengeData := func(pr probe) [8]byte {
		for _, f := range pr.frames {
			if pc, ok := f.(*wire.PathChallengeFrame); ok {
				return pc.Data
			}
		}
		t.Fatal("no PATH_CHALLENGE")
		return [8]byte{}
	}
	var rcvPN protocol.PacketNumber
	receive := func(addr net.Addr, frames ...wire.Frame) {
		t.Helper()
		var payload []byte
		for _, f := range frames {
			var err error
			payload, err = f.Append(payload, protocol.Version1)
			require.NoError(t, err)
		}
		rcvPN++
		unpacker.EXPECT().UnpackShortHeader(gomock.Any(), gomock.Any()).Return(
			rcvPN, protocol.PacketNumberLen2, protocol.KeyPhaseZero, payload, nil,
		)
		_, err := c.handleShortHeaderPacket(receivedPacket{
			remoteAddr: addr,
			data:       make([]byte, 1000),
			buffer:     udp.GetPacketBuffer(),
			rcvTime:    monotime.Now(),
		}, false, 0, activePathID)
		require.NoError(t, err)
	}

	// the client sent this packet before migrating, but it is received later
	rcvPN++
	reorderedPN := rcvPN

	// the client migrates to a new address
	newRemoteAddr := &net.UDPAddr{IP: net.IPv4(192, 168, 1, 1), Port: 1234}
	receive(newRemoteAddr, &wire.PingFrame{})
	require.Len(t, probes, 1)
	require.Equal(t, connIDs[0], probes[0].connID)
	receive(newRemoteAddr, &wire.PingFrame{}, &wire.PathResponseFrame{Data: challengeData(probes[0])})
	require.Equal(t, newRemoteAddr, c.RemoteAddr())
	require.Equal(t, connIDs[0], c.connIDManager.Get())
	// The connection ID used during the handshake is retired: the client didn't provide a stateless reset token for
	// it. The previous path is validated using another connection ID.
	require.Contains(t, stripHandlers(queuedFrames(c)), ackhandler.Frame{Frame: &wire.RetireConnectionIDFrame{SequenceNumber: 0}})
	require.NoError(t, c.sendDuePathChallenges(monotime.Now()))
	require.Len(t, probes, 2)
	require.Equal(t, connIDs[1], probes[1].connID)
	require.Len(t, probes[1].frames, 1)
	require.Equal(t, []net.Addr{newRemoteAddr, tc.remoteAddr}, sendQueue.sent)

	// The reordered packet is not the highest-numbered non-probing packet (section 9.3 of RFC 9000):
	// the connection doesn't switch back, neither now nor when the previous path is validated.
	largestPN := rcvPN
	rcvPN = reorderedPN - 1
	receive(tc.remoteAddr, &wire.PingFrame{})
	rcvPN = largestPN
	require.Equal(t, newRemoteAddr, c.RemoteAddr())
	receive(tc.remoteAddr, &wire.PathResponseFrame{Data: challengeData(probes[1])})
	require.Equal(t, newRemoteAddr, c.RemoteAddr())

	// A non-probing packet received on the previous path switches the connection back.
	receive(tc.remoteAddr, &wire.PingFrame{})
	require.Equal(t, tc.remoteAddr, c.RemoteAddr())
	require.Equal(t, connIDs[1], c.connIDManager.Get())
	// The connection ID used on the new path is kept for validating that path, since the client provided
	// a stateless reset token for it.
	require.NotContains(t, stripHandlers(queuedFrames(c)), ackhandler.Frame{Frame: &wire.RetireConnectionIDFrame{SequenceNumber: 1}})
	require.NoError(t, c.sendDuePathChallenges(monotime.Now()))
	require.Len(t, probes, 3)
	require.Equal(t, connIDs[0], probes[2].connID)
	require.Equal(t, []net.Addr{newRemoteAddr, tc.remoteAddr, newRemoteAddr}, sendQueue.sent)

	// The client sends a non-probing packet from the other address, but returns before that path is validated.
	// The highest-numbered non-probing packet is received on the current path: the PATH_RESPONSE doesn't switch the path.
	receive(newRemoteAddr, &wire.PingFrame{})
	receive(tc.remoteAddr, &wire.PingFrame{})
	receive(newRemoteAddr, &wire.PathResponseFrame{Data: challengeData(probes[2])})
	require.Equal(t, tc.remoteAddr, c.RemoteAddr())
	receive(newRemoteAddr, &wire.PingFrame{})
	require.Equal(t, newRemoteAddr, c.RemoteAddr())

	// A probing packet can overtake the non-probing packet sent before it, which still is the highest-numbered one.
	require.NoError(t, c.sendDuePathChallenges(monotime.Now()))
	require.Len(t, probes, 4)
	rcvPN++
	receive(tc.remoteAddr, &wire.PathChallengeFrame{Data: [8]byte{1}})
	largestPN = rcvPN
	rcvPN -= 2
	receive(tc.remoteAddr, &wire.PingFrame{})
	rcvPN = largestPN
	require.Equal(t, newRemoteAddr, c.RemoteAddr())
	receive(tc.remoteAddr, &wire.PathResponseFrame{Data: challengeData(probes[3])})
	require.Equal(t, tc.remoteAddr, c.RemoteAddr())
}

// A PATH_CHALLENGE received on a path that the client probes is answered on that path (section 8.2.2 of RFC 9000):
// the PATH_RESPONSE is sent from the path's Transport, using the path's connection ID.
func TestConnectionClientPathChallengeOnProbedPath(t *testing.T) {
	mockCtrl := gomock.NewController(t)
	unpacker := NewMockUnpacker(mockCtrl)
	tc := newClientTestConnection(t, mockCtrl, nil, false, connectionOptHandshakeConfirmed(), connectionOptUnpacker(unpacker))
	require.NoError(t, tc.conn.handleTransportParameters(&wire.TransportParameters{
		InitialSourceConnectionID:       tc.destConnID,
		OriginalDestinationConnectionID: tc.destConnID,
	}))
	c := tc.conn.Conn
	tc.connRunner.EXPECT().AddResetToken(gomock.Any(), gomock.Any()).AnyTimes()
	pathConnID := protocol.ParseConnectionID([]byte{1, 2, 3, 4})
	_, err := c.handleFrame(&wire.NewConnectionIDFrame{SequenceNumber: 1, ConnectionID: pathConnID}, protocol.Encryption1RTT, tc.destConnID, monotime.Now())
	require.NoError(t, err)

	tr := &Transport{Conn: newUDPConnLocalhost(t)}
	defer tr.Close()
	path, err := c.AddPath(tr)
	require.NoError(t, err)
	serverConn := newUDPConnLocalhost(t)
	queuedFrames(c)

	receive := func(transport *Transport, data [8]byte) {
		t.Helper()
		payload, err := (&wire.PathChallengeFrame{Data: data}).Append(nil, protocol.Version1)
		require.NoError(t, err)
		unpacker.EXPECT().UnpackShortHeader(gomock.Any(), gomock.Any()).Return(
			c.largestRcvdAppData+1, protocol.PacketNumberLen2, protocol.KeyPhaseZero, payload, nil,
		)
		_, err = c.handleShortHeaderPacket(receivedPacket{
			remoteAddr: serverConn.LocalAddr(),
			data:       make([]byte, 1200),
			buffer:     udp.GetPacketBuffer(),
			rcvTime:    monotime.Now(),
			transport:  transport,
		}, false, 0, activePathID)
		require.NoError(t, err)
	}

	tc.packer.EXPECT().PackPathProbe(pathConnID, gomock.Any(), protocol.ByteCount(protocol.MinInitialPacketSize), protocol.Version1).DoAndReturn(
		func(_ protocol.ConnectionID, frames []ackhandler.Frame, _ protocol.ByteCount, _ protocol.Version) (shortHeaderPacket, *udp.PacketBuffer, error) {
			require.Equal(t, []ackhandler.Frame{{Frame: &wire.PathResponseFrame{Data: [8]byte{1, 2, 3}}, Handler: emptyHandler{}}}, frames)
			buf := udp.GetPacketBuffer()
			buf.Data = append(buf.Data, "path response"...)
			return shortHeaderPacket{PacketNumber: 1, IsPathProbePacket: true, Frames: frames, Length: buf.Len()}, buf, nil
		},
	)
	receive(tr, [8]byte{1, 2, 3})
	require.Empty(t, queuedFrames(c))
	serverConn.SetReadDeadline(time.Now().Add(time.Second))
	b := make([]byte, 100)
	n, addr, err := serverConn.ReadFrom(b)
	require.NoError(t, err)
	require.Equal(t, "path response", string(b[:n]))
	require.Equal(t, tr.Conn.LocalAddr(), addr)

	// a PATH_CHALLENGE received on the active path is answered on the active path
	receive(nil, [8]byte{4, 5, 6})
	require.Equal(t, []ackhandler.Frame{{Frame: &wire.PathResponseFrame{Data: [8]byte{4, 5, 6}}}}, queuedFrames(c))
	receive(&Transport{}, [8]byte{7, 8, 9})
	require.Equal(t, []ackhandler.Frame{{Frame: &wire.PathResponseFrame{Data: [8]byte{7, 8, 9}}}}, queuedFrames(c))

	// once the connection switched to the path, it is the active path
	c.pathManagerOutgoing.Load().paths[path.id].isValidated = true
	require.NoError(t, path.Switch())
	receive(tr, [8]byte{10, 11, 12})
	require.Equal(t, []ackhandler.Frame{{Frame: &wire.PathResponseFrame{Data: [8]byte{10, 11, 12}}}}, queuedFrames(c))
}

// The PATH_CHALLENGE frames of a packet received on a path that the client probes are answered in a single packet.
// The packets are limited to the congestion window, if they are not acknowledged.
func TestConnectionClientPathChallengeFloodOnProbedPath(t *testing.T) {
	mockCtrl := gomock.NewController(t)
	unpacker := NewMockUnpacker(mockCtrl)
	tc := newClientTestConnection(t, mockCtrl, nil, false, connectionOptHandshakeConfirmed(), connectionOptUnpacker(unpacker))
	require.NoError(t, tc.conn.handleTransportParameters(&wire.TransportParameters{
		InitialSourceConnectionID:       tc.destConnID,
		OriginalDestinationConnectionID: tc.destConnID,
	}))
	c := tc.conn.Conn
	tc.connRunner.EXPECT().AddResetToken(gomock.Any(), gomock.Any()).AnyTimes()
	_, err := c.handleFrame(&wire.NewConnectionIDFrame{SequenceNumber: 1, ConnectionID: protocol.ParseConnectionID([]byte{1, 2, 3, 4})}, protocol.Encryption1RTT, tc.destConnID, monotime.Now())
	require.NoError(t, err)
	tr := &Transport{Conn: newUDPConnLocalhost(t)}
	defer tr.Close()
	_, err = c.AddPath(tr)
	require.NoError(t, err)

	serverAddr := newUDPConnLocalhost(t).LocalAddr()
	var probes [][]ackhandler.Frame
	tc.packer.EXPECT().PackPathProbe(gomock.Any(), gomock.Any(), gomock.Any(), protocol.Version1).DoAndReturn(
		func(_ protocol.ConnectionID, frames []ackhandler.Frame, _ protocol.ByteCount, _ protocol.Version) (shortHeaderPacket, *udp.PacketBuffer, error) {
			probes = append(probes, frames)
			return newTestProbePacket(c, frames), udp.GetPacketBuffer(), nil
		},
	).AnyTimes()
	receive := func(pn protocol.PacketNumber, frames ...wire.Frame) {
		t.Helper()
		var payload []byte
		for _, f := range frames {
			payload, err = f.Append(payload, protocol.Version1)
			require.NoError(t, err)
		}
		unpacker.EXPECT().UnpackShortHeader(gomock.Any(), gomock.Any()).Return(pn, protocol.PacketNumberLen2, protocol.KeyPhaseZero, payload, nil)
		_, err = c.handleShortHeaderPacket(receivedPacket{
			remoteAddr: serverAddr,
			data:       make([]byte, 1200),
			buffer:     udp.GetPacketBuffer(),
			rcvTime:    monotime.Now(),
			transport:  tr,
		}, false, 0, activePathID)
		require.NoError(t, err)
	}
	receive(0, newTestPathChallenges(130)...)
	require.Len(t, probes, 1)
	require.Len(t, probes[0], maxPathResponsesPerPacket)
	for pn := range protocol.PacketNumber(100) {
		receive(pn+1, newTestPathChallenges(130)...)
	}
	cwnd, _, ok := c.sentPacketHandler.PathCongestionState(0)
	require.True(t, ok)
	require.LessOrEqual(t, len(probes), int(cwnd/protocol.MinInitialPacketSize)+1)
}

// After the client switched paths, the server validates the previous path (section 9.3.3 of RFC 9000).
// The client answers its PATH_CHALLENGE from the Transport used for the handshake (section 8.2.2 of RFC 9000),
// using a connection ID that wasn't used on any other path (section 9.5 of RFC 9000).
func TestConnectionClientPathChallengeOnHandshakePath(t *testing.T) {
	mockCtrl := gomock.NewController(t)
	unpacker := NewMockUnpacker(mockCtrl)
	tc := newClientTestConnection(t, mockCtrl, nil, false, connectionOptHandshakeConfirmed(), connectionOptUnpacker(unpacker))
	require.NoError(t, tc.conn.handleTransportParameters(&wire.TransportParameters{
		InitialSourceConnectionID:       tc.destConnID,
		OriginalDestinationConnectionID: tc.destConnID,
	}))
	c := tc.conn.Conn
	tc.connRunner.EXPECT().AddResetToken(gomock.Any(), gomock.Any()).AnyTimes()
	pathConnID := protocol.ParseConnectionID([]byte{1, 2, 3, 4})
	_, err := c.handleFrame(&wire.NewConnectionIDFrame{SequenceNumber: 1, ConnectionID: pathConnID}, protocol.Encryption1RTT, tc.destConnID, monotime.Now())
	require.NoError(t, err)

	handshakeTr := &Transport{Conn: newUDPConnLocalhost(t)}
	require.NoError(t, handshakeTr.init(false))
	defer handshakeTr.Close()
	c.handshakeTransport = handshakeTr
	tr := &Transport{Conn: newUDPConnLocalhost(t)}
	defer tr.Close()
	path, err := c.AddPath(tr)
	require.NoError(t, err)
	// take the connection ID of the path, as Path.Probe does
	connID, ok := c.connIDManager.GetConnIDForPath(path.id)
	require.True(t, ok)
	require.Equal(t, pathConnID, connID)
	serverConn := newUDPConnLocalhost(t)
	queuedFrames(c)

	receive := func(transport *Transport, data [8]byte) {
		t.Helper()
		payload, err := (&wire.PathChallengeFrame{Data: data}).Append(nil, protocol.Version1)
		require.NoError(t, err)
		unpacker.EXPECT().UnpackShortHeader(gomock.Any(), gomock.Any()).Return(
			c.largestRcvdAppData+1, protocol.PacketNumberLen2, protocol.KeyPhaseZero, payload, nil,
		)
		_, err = c.handleShortHeaderPacket(receivedPacket{
			remoteAddr: serverConn.LocalAddr(),
			data:       make([]byte, 1200),
			buffer:     udp.GetPacketBuffer(),
			rcvTime:    monotime.Now(),
			transport:  transport,
		}, false, 0, activePathID)
		require.NoError(t, err)
	}

	// before switching, the handshake Transport is used by the active path
	receive(handshakeTr, [8]byte{1, 2, 3})
	require.Equal(t, []ackhandler.Frame{{Frame: &wire.PathResponseFrame{Data: [8]byte{1, 2, 3}}}}, queuedFrames(c))

	c.pathManagerOutgoing.Load().paths[path.id].isValidated = true
	require.NoError(t, path.Switch())

	// Without an unused connection ID, the PATH_CHALLENGE is not answered.
	// It must not be answered on the active path.
	receive(handshakeTr, [8]byte{4, 5, 6})
	require.Empty(t, queuedFrames(c))

	newConnID := protocol.ParseConnectionID([]byte{5, 6, 7, 8})
	_, err = c.handleFrame(&wire.NewConnectionIDFrame{SequenceNumber: 2, ConnectionID: newConnID}, protocol.Encryption1RTT, tc.destConnID, monotime.Now())
	require.NoError(t, err)
	tc.packer.EXPECT().PackPathProbe(newConnID, gomock.Any(), protocol.ByteCount(protocol.MinInitialPacketSize), protocol.Version1).DoAndReturn(
		func(_ protocol.ConnectionID, frames []ackhandler.Frame, _ protocol.ByteCount, _ protocol.Version) (shortHeaderPacket, *udp.PacketBuffer, error) {
			require.Equal(t, []ackhandler.Frame{{Frame: &wire.PathResponseFrame{Data: [8]byte{7, 8, 9}}, Handler: emptyHandler{}}}, frames)
			buf := udp.GetPacketBuffer()
			buf.Data = append(buf.Data, "path response"...)
			return shortHeaderPacket{PacketNumber: 1, IsPathProbePacket: true, Frames: frames, Length: buf.Len()}, buf, nil
		},
	)
	receive(handshakeTr, [8]byte{7, 8, 9})
	require.Empty(t, queuedFrames(c))
	serverConn.SetReadDeadline(time.Now().Add(time.Second))
	b := make([]byte, 100)
	n, addr, err := serverConn.ReadFrom(b)
	require.NoError(t, err)
	require.Equal(t, "path response", string(b[:n]))
	require.Equal(t, handshakeTr.Conn.LocalAddr(), addr)

	// PATH_CHALLENGE frames received on the active path are answered on the active path
	receive(tr, [8]byte{10, 11, 12})
	require.Equal(t, []ackhandler.Frame{{Frame: &wire.PathResponseFrame{Data: [8]byte{10, 11, 12}}}}, queuedFrames(c))
}

// The client answers the PATH_CHALLENGE that the server sends to validate the previous path after the client switched
// paths (section 9.3.3 of RFC 9000) from the Transport used for the handshake (section 8.2.2 of RFC 9000).
func TestConnectionClientPathResponseOnHandshakePath(t *testing.T) {
	serverTr := &Transport{Conn: newUDPConnLocalhost(t)}
	defer serverTr.Close()
	ln, err := serverTr.Listen(generateTLSConfig(), nil)
	require.NoError(t, err)
	defer ln.Close()
	handshakeConn := &countingPacketConn{PacketConn: newUDPConnLocalhost(t)}
	tr1 := &Transport{Conn: handshakeConn}
	defer tr1.Close()
	pathConn := &holdingPacketConn{countingPacketConn: countingPacketConn{PacketConn: newUDPConnLocalhost(t)}}
	tr2 := &Transport{Conn: pathConn}
	defer tr2.Close()

	var recorder events.Recorder
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	conn, err := tr1.Dial(ctx, ln.Addr(), generateTLSConfigWithServerName("localhost"), &Config{Tracer: multipathTestTracer(&recorder)})
	require.NoError(t, err)
	defer conn.CloseWithError(0, "")
	sconn, err := ln.Accept(ctx)
	require.NoError(t, err)
	defer sconn.CloseWithError(0, "")
	path, err := conn.AddPath(tr2)
	require.NoError(t, err)
	require.NoError(t, path.Probe(ctx))
	// wait for the client to answer the server's PATH_CHALLENGE on the new path
	pathResponses := func(evs []qlogwriter.Event) int {
		var n int
		for _, ev := range evs {
			for _, f := range ev.(qlog.PacketSent).Frames {
				if _, ok := f.Frame.(*qlog.PathResponseFrame); ok {
					n++
				}
			}
		}
		return n
	}
	require.Eventually(t, func() bool { return pathResponses(recorder.Events(qlog.PacketSent{})) > 0 }, time.Second, time.Millisecond)

	// Hold back the packets sent on the new path, so that the server only switches to the path
	// once the client completed switching.
	pathConn.hold.Store(true)
	require.NoError(t, path.Switch())
	str, err := conn.OpenUniStream()
	require.NoError(t, err)
	_, err = str.Write([]byte("foobar"))
	require.NoError(t, err)
	require.NoError(t, str.Close())
	// The client only sends on the new path after it sent all packets queued for the previous path.
	require.Eventually(t, func() bool { return pathConn.numHeld() > 0 }, time.Second, time.Millisecond)
	written := handshakeConn.written.Load()
	sentEvents := len(recorder.Events(qlog.PacketSent{}))
	pathConn.release()

	// The server switches to the new path once it receives the stream data, and validates the previous path.
	rstr, err := sconn.AcceptUniStream(ctx)
	require.NoError(t, err)
	data, err := io.ReadAll(rstr)
	require.NoError(t, err)
	require.Equal(t, []byte("foobar"), data)
	// The PATH_RESPONSE frames are sent from the Transport used for the handshake.
	// The packet is logged before it is sent.
	require.Eventually(t, func() bool {
		responses := pathResponses(recorder.Events(qlog.PacketSent{})[sentEvents:])
		return responses > 0 && int(handshakeConn.written.Load()-written) >= responses
	}, 2*time.Second, time.Millisecond)
}

// After switching to a path added with AddPath, the client recognizes a stateless reset that the server sends on that
// path (section 10.3.1 of RFC 9000).
func TestConnectionClientStatelessResetOnNewPath(t *testing.T) {
	var serverKey StatelessResetKey
	rand.Read(serverKey[:])
	udpConn := newUDPConnLocalhost(t)
	serverConn := &droppingPacketConn{PacketConn: udpConn}
	serverTr := &Transport{Conn: serverConn, StatelessResetKey: &serverKey}
	defer serverTr.Close()
	ln, err := serverTr.Listen(generateTLSConfig(), nil)
	require.NoError(t, err)
	defer ln.Close()
	tr1 := &Transport{Conn: newUDPConnLocalhost(t)}
	defer tr1.Close()
	tr2 := &Transport{Conn: newUDPConnLocalhost(t)}
	defer tr2.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	conn, err := tr1.Dial(ctx, ln.Addr(), generateTLSConfigWithServerName("localhost"), nil)
	require.NoError(t, err)
	defer conn.CloseWithError(0, "")
	sconn, err := ln.Accept(ctx)
	require.NoError(t, err)
	path, err := conn.AddPath(tr2)
	require.NoError(t, err)
	require.NoError(t, path.Probe(ctx))
	require.NoError(t, path.Switch())
	// the server switches to the path once it receives a non-probing packet on it
	str, err := conn.OpenUniStream()
	require.NoError(t, err)
	_, err = str.Write([]byte("foobar"))
	require.NoError(t, err)
	require.Eventually(t, func() bool {
		return sconn.RemoteAddr().String() == tr2.Conn.LocalAddr().String()
	}, time.Second, time.Millisecond)

	// The server loses its state. A new Transport on the same address sends a stateless reset
	// when it receives a packet for the connection.
	serverConn.drop.Store(true)
	require.NoError(t, serverTr.Close())
	require.NoError(t, udpConn.Close())
	udpConn2, err := net.ListenUDP("udp", udpConn.LocalAddr().(*net.UDPAddr))
	require.NoError(t, err)
	serverTr2 := &Transport{Conn: udpConn2, StatelessResetKey: &serverKey}
	defer serverTr2.Close()
	ln2, err := serverTr2.Listen(generateTLSConfig(), nil)
	require.NoError(t, err)
	defer ln2.Close()

	_, err = str.Write(make([]byte, 100))
	require.NoError(t, err)
	select {
	case <-conn.Context().Done():
		require.ErrorIs(t, context.Cause(conn.Context()), &StatelessResetError{})
	case <-ctx.Done():
		t.Fatal("the client didn't recognize the stateless reset")
	}
}

// holdingPacketConn holds back the datagrams written while hold is set, until release is called.
type holdingPacketConn struct {
	countingPacketConn
	hold atomic.Bool

	mx   sync.Mutex
	held []heldDatagram
}

type heldDatagram struct {
	data []byte
	addr net.Addr
}

func (c *holdingPacketConn) WriteTo(b []byte, addr net.Addr) (int, error) {
	c.mx.Lock()
	if c.hold.Load() {
		c.held = append(c.held, heldDatagram{data: slices.Clone(b), addr: addr})
		c.mx.Unlock()
		return len(b), nil
	}
	c.mx.Unlock()
	return c.countingPacketConn.WriteTo(b, addr)
}

func (c *holdingPacketConn) numHeld() int {
	c.mx.Lock()
	defer c.mx.Unlock()
	return len(c.held)
}

func (c *holdingPacketConn) release() {
	c.mx.Lock()
	defer c.mx.Unlock()
	c.hold.Store(false)
	for _, d := range c.held {
		c.countingPacketConn.WriteTo(d.data, d.addr)
	}
	c.held = nil
}

// When switching to a new path, the client uses the connection ID it used for probing the path, which wasn't used on
// any other path, and retires the connection ID used so far (section 9.5 of RFC 9000).
func TestConnectionClientPathSwitchConnectionID(t *testing.T) {
	tc := newClientTestConnection(t, nil, nil, false, connectionOptHandshakeConfirmed(), connectionOptSender(&recordingSendQueue{}))
	require.NoError(t, tc.conn.handleTransportParameters(&wire.TransportParameters{
		InitialSourceConnectionID:       tc.destConnID,
		OriginalDestinationConnectionID: tc.destConnID,
	}))
	c := tc.conn.Conn
	c.applyTransportParameters()
	tc.connRunner.EXPECT().AddResetToken(gomock.Any(), gomock.Any()).AnyTimes()
	tc.connRunner.EXPECT().RemoveResetToken(gomock.Any()).AnyTimes()
	connIDs := []protocol.ConnectionID{
		protocol.ParseConnectionID([]byte{1, 1, 1, 1}),
		protocol.ParseConnectionID([]byte{2, 2, 2, 2}),
		protocol.ParseConnectionID([]byte{3, 3, 3, 3}),
	}
	for i, connID := range connIDs {
		_, err := c.handleFrame(&wire.NewConnectionIDFrame{
			SequenceNumber:      uint64(i + 1),
			ConnectionID:        connID,
			StatelessResetToken: protocol.StatelessResetToken{byte(i + 1)},
		}, protocol.Encryption1RTT, tc.destConnID, monotime.Now())
		require.NoError(t, err)
	}
	require.Equal(t, tc.destConnID, c.connIDManager.Get())
	queuedFrames(c)

	// probe and validate a path, as Path.Probe does
	addValidatedPath := func() (*Path, *Transport) {
		t.Helper()
		tr := &Transport{Conn: newUDPConnLocalhost(t)}
		t.Cleanup(func() { tr.Close() })
		path, err := c.AddPath(tr)
		require.NoError(t, err)
		pm := c.pathManagerOutgoing.Load()
		// The run loop isn't running, so the connection can't be closed when closing the Transport.
		pm.paths[path.id].enablePath = func(pathID) {}
		_, _, ok := pm.ResetValidation(path.id)
		require.True(t, ok)
		pm.EnqueueProbe(path.id)
		_, f, _, ok := pm.NextPathToProbe()
		require.True(t, ok)
		pm.HandlePathResponseFrame(&wire.PathResponseFrame{Data: f.Frame.(*wire.PathChallengeFrame).Data})
		return path, tr
	}
	switchToPath := func(path *Path, expectedTr *Transport) {
		t.Helper()
		require.NoError(t, path.Switch())
		id, tr, ok := c.pathManagerOutgoing.Load().ApplyPathChanges(c.connIDManager.HasConnIDForPath)
		require.True(t, ok)
		// switching to a new path closes the send queue of the previous path
		c.connIDManager.SwitchToPath(id)
		c.switchToNewPath(tr, monotime.Now())
		require.Same(t, expectedTr, tr)
		require.Equal(t, tr.Conn.LocalAddr(), c.LocalAddr())
	}
	defer func() { c.sendQueue.Close() }()

	path1, tr1 := addValidatedPath()
	switchToPath(path1, tr1)
	require.Equal(t, connIDs[0], c.connIDManager.Get())
	require.Equal(t, []ackhandler.Frame{{Frame: &wire.RetireConnectionIDFrame{SequenceNumber: 0}}}, stripHandlers(queuedFrames(c)))

	path2, tr2 := addValidatedPath()
	switchToPath(path2, tr2)
	require.Equal(t, connIDs[1], c.connIDManager.Get())
	require.Equal(t, []ackhandler.Frame{{Frame: &wire.RetireConnectionIDFrame{SequenceNumber: 1}}}, stripHandlers(queuedFrames(c)))

	// Switching back to the first path uses a new connection ID:
	// the one used for probing that path was used on that path.
	switchToPath(path1, tr1)
	require.Equal(t, connIDs[2], c.connIDManager.Get())
	require.Equal(t, []ackhandler.Frame{{Frame: &wire.RetireConnectionIDFrame{SequenceNumber: 2}}}, stripHandlers(queuedFrames(c)))

	// No unused connection ID is left. Switching back to the second path is delayed,
	// since the connection ID used on the first path must not be used from another local address.
	require.NoError(t, path2.Switch())
	pm := c.pathManagerOutgoing.Load()
	_, _, ok := pm.ApplyPathChanges(c.connIDManager.HasConnIDForPath)
	require.False(t, ok)
	require.Equal(t, connIDs[2], c.connIDManager.Get())
	_, err := c.handleFrame(&wire.NewConnectionIDFrame{
		SequenceNumber:      4,
		ConnectionID:        protocol.ParseConnectionID([]byte{4, 4, 4, 4}),
		StatelessResetToken: protocol.StatelessResetToken{4},
	}, protocol.Encryption1RTT, tc.destConnID, monotime.Now())
	require.NoError(t, err)
	id, tr, ok := pm.ApplyPathChanges(c.connIDManager.HasConnIDForPath)
	require.True(t, ok)
	c.connIDManager.SwitchToPath(id)
	c.switchToNewPath(tr, monotime.Now())
	require.Same(t, tr2, tr)
	require.Equal(t, tr2.Conn.LocalAddr(), c.LocalAddr())
	require.Equal(t, protocol.ParseConnectionID([]byte{4, 4, 4, 4}), c.connIDManager.Get())
	require.Equal(t, []ackhandler.Frame{{Frame: &wire.RetireConnectionIDFrame{SequenceNumber: 3}}}, stripHandlers(queuedFrames(c)))
}

// The client answers the PATH_CHALLENGE that the server sends when the client probes a new path on that path.
func TestConnectionClientPathResponseOnProbedPath(t *testing.T) {
	serverTr := &Transport{Conn: newUDPConnLocalhost(t)}
	defer serverTr.Close()
	ln, err := serverTr.Listen(generateTLSConfig(), nil)
	require.NoError(t, err)
	defer ln.Close()
	tr1 := &Transport{Conn: newUDPConnLocalhost(t)}
	defer tr1.Close()
	pathConn := &countingPacketConn{PacketConn: newUDPConnLocalhost(t)}
	tr2 := &Transport{Conn: pathConn}
	defer tr2.Close()

	var recorder events.Recorder
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	conn, err := tr1.Dial(ctx, ln.Addr(), generateTLSConfigWithServerName("localhost"), &Config{Tracer: multipathTestTracer(&recorder)})
	require.NoError(t, err)
	defer conn.CloseWithError(0, "")
	path, err := conn.AddPath(tr2)
	require.NoError(t, err)
	require.NoError(t, path.Probe(ctx))

	// All packets sent on the path are probe packets: those with the client's PATH_CHALLENGE frames,
	// and those with the PATH_RESPONSE frames.
	probePackets := func() (challenges, responses int) {
		for _, ev := range recorder.Events(qlog.PacketSent{}) {
			for _, f := range ev.(qlog.PacketSent).Frames {
				switch f.Frame.(type) {
				case *qlog.PathChallengeFrame:
					challenges++
				case *qlog.PathResponseFrame:
					responses++
				}
			}
		}
		return challenges, responses
	}
	require.Eventually(t, func() bool {
		challenges, responses := probePackets()
		return responses > 0 && int(pathConn.written.Load()) == challenges+responses
	}, time.Second, time.Millisecond)
}

// countingPacketConn counts the datagrams written.
type countingPacketConn struct {
	net.PacketConn
	written atomic.Int64
}

func (c *countingPacketConn) WriteTo(b []byte, addr net.Addr) (int, error) {
	c.written.Add(1)
	return c.PacketConn.WriteTo(b, addr)
}

// LocalAddr, RemoteAddr and ConnectionState can be called while the connection switches to a new path.
// This test is only meaningful with the race detector.
func TestConnectionMigrationConcurrentAddressAccess(t *testing.T) {
	serverTr := &Transport{Conn: newUDPConnLocalhost(t)}
	defer serverTr.Close()
	ln, err := serverTr.Listen(generateTLSConfig(), nil)
	require.NoError(t, err)
	defer ln.Close()
	tr1 := &Transport{Conn: newUDPConnLocalhost(t)}
	defer tr1.Close()
	tr2 := &Transport{Conn: newUDPConnLocalhost(t)}
	defer tr2.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	conn, err := tr1.Dial(ctx, ln.Addr(), generateTLSConfigWithServerName("localhost"), nil)
	require.NoError(t, err)
	defer conn.CloseWithError(0, "")
	path, err := conn.AddPath(tr2)
	require.NoError(t, err)
	require.NoError(t, path.Probe(ctx))

	done := make(chan struct{})
	switched := make(chan struct{})
	go func() {
		defer close(done)
		for {
			_ = conn.RemoteAddr().String()
			_ = conn.ConnectionState()
			if conn.LocalAddr().String() == tr2.Conn.LocalAddr().String() {
				close(switched)
				return
			}
			select {
			case <-ctx.Done():
				return
			default:
			}
		}
	}()
	require.NoError(t, path.Switch())
	select {
	case <-switched:
	case <-ctx.Done():
		t.Fatal("timeout waiting for the connection to switch to the new path")
	}
	<-done
	require.Equal(t, ln.Addr().String(), conn.RemoteAddr().String())
}

// AddPath can be called while the connection switches to a new path.
// This test is only meaningful with the race detector.
func TestConnectionMigrationConcurrentAddPath(t *testing.T) {
	serverTr := &Transport{Conn: newUDPConnLocalhost(t)}
	defer serverTr.Close()
	ln, err := serverTr.Listen(generateTLSConfig(), nil)
	require.NoError(t, err)
	defer ln.Close()
	tr1 := &Transport{Conn: newUDPConnLocalhost(t)}
	defer tr1.Close()
	tr2 := &Transport{Conn: newUDPConnLocalhost(t)}
	defer tr2.Close()
	tr3 := &Transport{Conn: newUDPConnLocalhost(t)}
	defer tr3.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	conn, err := tr1.Dial(ctx, ln.Addr(), generateTLSConfigWithServerName("localhost"), nil)
	require.NoError(t, err)
	defer conn.CloseWithError(0, "")
	path, err := conn.AddPath(tr2)
	require.NoError(t, err)
	require.NoError(t, path.Probe(ctx))

	done := make(chan struct{})
	switched := make(chan struct{})
	go func() {
		defer close(done)
		for {
			p, err := conn.AddPath(tr3)
			if err != nil {
				t.Errorf("adding path failed: %v", err)
				return
			}
			if p == nil {
				t.Error("expected a path")
				return
			}
			if conn.LocalAddr().String() == tr2.Conn.LocalAddr().String() {
				close(switched)
				return
			}
			select {
			case <-ctx.Done():
				return
			default:
			}
		}
	}()
	require.NoError(t, path.Switch())
	select {
	case <-switched:
	case <-ctx.Done():
		t.Fatal("timeout waiting for the connection to switch to the new path")
	}
	<-done
}

// The ACK Delay only includes delays that the endpoint controls (section 13.2.5 of RFC 9000).
// The time that a packet spent in the queue of received packets is part of the RTT.
func TestConnectionAckDelayExcludesQueueingDelay(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		mockCtrl := gomock.NewController(t)
		unpacker := NewMockUnpacker(mockCtrl)
		tc := newServerTestConnection(t, mockCtrl, nil, false,
			connectionOptHandshakeConfirmed(),
			connectionOptUnpacker(unpacker),
		)
		c := tc.conn.Conn
		rcvTime := monotime.Now()
		unpacker.EXPECT().UnpackShortHeader(gomock.Any(), gomock.Any()).Return(
			protocol.PacketNumber(1), protocol.PacketNumberLen2, protocol.KeyPhaseZero, []byte{1} /* PING */, nil,
		)
		p := getShortHeaderPacket(t, tc.remoteAddr, tc.srcConnID, 1, []byte("foobar"))
		p.rcvTime = rcvTime
		tc.conn.handlePacket(p)
		// the packet waits in the queue for 20ms before the connection processes it
		time.Sleep(20 * time.Millisecond)
		processed, err := c.handleReceivedPackets()
		require.NoError(t, err)
		require.True(t, processed)
		// the idle timeout is still based on the time the packet was received
		require.Equal(t, rcvTime, c.lastPacketReceivedTime)

		time.Sleep(5 * time.Millisecond)
		ack := c.receivedPacketHandler.GetAckFrame(protocol.Encryption1RTT, monotime.Now(), false)
		require.NotNil(t, ack)
		require.Equal(t, 5*time.Millisecond, ack.DelayTime)
	})
}

// Packets that were queued because their keys weren't available yet include the buffering delay
// in the ACK Delay (section 13.2.5 of RFC 9000).
func TestConnectionAckTime(t *testing.T) {
	tc := newServerTestConnection(t, nil, nil, false)
	c := tc.conn.Conn
	now := monotime.Now()
	require.Equal(t, now, c.ackTime(now))
	c.processingStartTime = now.Add(time.Millisecond)
	require.Equal(t, now.Add(time.Millisecond), c.ackTime(now))
	require.Equal(t, now.Add(2*time.Millisecond), c.ackTime(now.Add(2*time.Millisecond)))
	// packets taken from the queue of undecryptable packets
	c.processingStartTime = 0
	require.Equal(t, now, c.ackTime(now))
}

// The constructors configure the packer and the unpacker for the extensions.
// newServerTestConnection and newClientTestConnection replace the packer, so this test calls the constructors.
func TestConnectionConstructorsConfigurePacking(t *testing.T) {
	remoteAddr := &net.UDPAddr{IP: net.IPv4(1, 2, 3, 4), Port: 4321}
	localAddr := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 1234}
	destConnID := protocol.ParseConnectionID([]byte{1, 2, 3, 4, 5, 6, 7, 8})
	srcConnID := protocol.ParseConnectionID([]byte{8, 7, 6, 5})

	newSendConn := func(t *testing.T) *MockSendConn {
		sendConn := NewMockSendConn(gomock.NewController(t))
		sendConn.EXPECT().capabilities().Return(udp.Capabilities{}).AnyTimes()
		sendConn.EXPECT().RemoteAddr().Return(remoteAddr).AnyTimes()
		sendConn.EXPECT().LocalAddr().Return(localAddr).AnyTimes()
		return sendConn
	}
	newServer := func(t *testing.T, config *Config) *Conn {
		ctx, cancel := context.WithCancelCause(context.Background())
		return newConnection(
			ctx,
			cancel,
			newSendConn(t),
			NewMockConnRunner(gomock.NewController(t)),
			destConnID,
			protocol.ConnectionID{},
			destConnID,
			protocol.ParseConnectionID([]byte{1, 1, 1, 1}),
			srcConnID,
			&protocol.DefaultConnectionIDGenerator{ConnLen: srcConnID.Len()},
			newStatelessResetter(nil),
			populateConfig(config),
			&tls.Config{},
			handshake.NewTokenGenerator(handshake.TokenProtectorKey{}),
			false,
			0,
			nil,
			nil,
			utils.DefaultLogger,
			protocol.Version1,
		).Conn
	}
	newClient := func(t *testing.T, config *Config) *Conn {
		return newClientConnection(
			context.Background(),
			newSendConn(t),
			NewMockConnRunner(gomock.NewController(t)),
			destConnID,
			srcConnID,
			&protocol.DefaultConnectionIDGenerator{ConnLen: srcConnID.Len()},
			newStatelessResetter(nil),
			populateConfig(config),
			&tls.Config{ServerName: "quic-go.net"},
			0,
			false,
			false,
			nil,
			utils.DefaultLogger,
			protocol.Version1,
		).Conn
	}

	t.Run("server", func(t *testing.T) {
		c := newServer(t, nil)
		packer := c.packer.(*packetPacker)
		// The packer uses the anti-amplification limit of the connection.
		require.NotNil(t, packer.amplificationBudget)
		require.Zero(t, packer.amplificationBudget(0))
		c.sentPacketHandler.ReceivedBytes(100, monotime.Now())
		require.Equal(t, protocol.ByteCount(300), packer.amplificationBudget(0))
		// The server doesn't send 0-RTT packets.
		require.Zero(t, packer.zeroRTTVersion)
	})

	t.Run("client", func(t *testing.T) {
		c := newClient(t, nil)
		packer := c.packer.(*packetPacker)
		require.Nil(t, packer.amplificationBudget)
		// The server might switch to version 2. 0-RTT packets still use the Chosen Version.
		require.Equal(t, protocol.Version1, packer.get0RTTVersion(protocol.Version2))
	})

	for _, greasing := range []bool{true, false} {
		t.Run(fmt.Sprintf("greasing the QUIC Bit: %t", greasing), func(t *testing.T) {
			config := &Config{EnableQUICBitGreasing: greasing}
			require.Equal(t, greasing, newServer(t, config).unpacker.(*packetUnpacker).allowGreasedQUICBit)
			require.Equal(t, greasing, newClient(t, config).unpacker.(*packetUnpacker).allowGreasedQUICBit)
		})
	}
}

// Both endpoints send the grease_quic_bit transport parameter if it is enabled in the Config.
func TestConnectionSendsGreaseQUICBitTransportParameter(t *testing.T) {
	for _, tc := range []struct{ client, server bool }{{true, false}, {false, true}} {
		t.Run(fmt.Sprintf("client: %t, server: %t", tc.client, tc.server), func(t *testing.T) {
			conn, sconn := dialLocalhost(t, &Config{EnableQUICBitGreasing: tc.client}, &Config{EnableQUICBitGreasing: tc.server})
			require.Equal(t, tc.server, conn.ConnectionState().SupportsQUICBitGreasing.Remote)
			require.Equal(t, tc.client, sconn.ConnectionState().SupportsQUICBitGreasing.Remote)
		})
	}
}

// The server only switches to another version if the application configured the versions (and their order).
func TestConnectionServerPreferredVersions(t *testing.T) {
	for _, tc := range []struct {
		name     string
		client   []Version
		server   []Version
		expected Version
	}{
		{name: "version 2 preferred", client: []Version{Version1, Version2}, server: []Version{Version2, Version1}, expected: Version2},
		{name: "not configured, chosen version 1", client: []Version{Version1, Version2}, expected: Version1},
		{name: "not configured, chosen version 2", client: []Version{Version2, Version1}, expected: Version2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			conn, sconn := dialLocalhost(t, &Config{Versions: tc.client}, &Config{Versions: tc.server})
			require.Equal(t, tc.expected, conn.ConnectionState().Version)
			require.Equal(t, tc.expected, sconn.ConnectionState().Version)
		})
	}
}

// dialLocalhost returns both sides of a connection on the loopback interface.
func dialLocalhost(t *testing.T, clientConf, serverConf *Config) (client, server *Conn) {
	t.Helper()
	newTransport := func() *Transport {
		udpConn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		require.NoError(t, err)
		tr := &Transport{Conn: udpConn}
		t.Cleanup(func() {
			tr.Close()
			udpConn.Close()
		})
		return tr
	}
	ln, err := newTransport().Listen(generateTLSConfig(), serverConf)
	require.NoError(t, err)
	t.Cleanup(func() { ln.Close() })
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	client, err = newTransport().Dial(ctx, ln.Addr(), generateTLSConfigWithServerName("localhost"), clientConf)
	require.NoError(t, err)
	t.Cleanup(func() { client.CloseWithError(0, "") })
	server, err = ln.Accept(ctx)
	require.NoError(t, err)
	t.Cleanup(func() { server.CloseWithError(0, "") })
	return client, server
}

// With IETF Multipath QUIC, every datagram counts once for the connection statistics.
func TestMultipathReceivedBytesCountedOnce(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		tc := newMPPathTestConn(t, protocol.PerspectiveServer, 3, 3)
		c := tc.conn.Conn
		received := func() uint64 { return c.connStats.BytesReceived.Load() }
		require.NoError(t, c.peerConnIDs.Add(newTestPathNewConnectionIDFrame(1, 0)))
		addr := &net.UDPAddr{IP: net.IPv4(1, 2, 3, 4), Port: 5678}

		// path 0
		before := received()
		_, err := tc.receivePacket(t, 0, tc.remoteAddr, udp.PacketInfo{}, 100, &wire.PingFrame{})
		require.NoError(t, err)
		require.Equal(t, before+100, received())

		// a packet that opens a new path
		pathConn := newMockPathConn(tc.mockCtrl, addr, udp.Capabilities{})
		tc.sendConn.EXPECT().newPathConn(addr, udp.PacketInfo{}).Return(pathConn)
		before = received()
		_, err = tc.receivePacket(t, 1, addr, udp.PacketInfo{}, 200, &wire.PingFrame{})
		require.NoError(t, err)
		require.Equal(t, before+200, received())

		// a packet for an unknown connection ID
		before = received()
		p := getShortHeaderPacket(t, addr, protocol.ParseConnectionID(make([]byte, c.srcConnIDLen)), 0, make([]byte, 50))
		size := uint64(p.Size())
		_, err = c.handleOnePacket(p, 0, activePathID)
		require.NoError(t, err)
		require.Equal(t, before+size, received())

		// a packet that is too short for a connection ID
		before = received()
		p = getShortHeaderPacket(t, tc.remoteAddr, protocol.ConnectionID{}, 0, nil)
		p.data = p.data[:1]
		_, err = c.handleOnePacket(p, 0, activePathID)
		require.NoError(t, err)
		require.Equal(t, before+1, received())

		// The bytes of a coalesced packet were counted when the first packet of the datagram was handled.
		before = received()
		p = getShortHeaderPacket(t, tc.remoteAddr, tc.connIDForPath(t, 0), 0, make([]byte, 50))
		tc.unpacker.EXPECT().UnpackShortHeader(gomock.Any(), gomock.Any()).Return(protocol.PacketNumber(10), protocol.PacketNumberLen2, protocol.KeyPhaseZero, []byte{0x1}, nil)
		processed, err := c.handleShortHeaderPacket(p, true, 0, activePathID)
		require.NoError(t, err)
		require.True(t, processed)
		require.Equal(t, before, received())
	})
}

// The packet numbers of the other paths don't affect RFC 9000 connection migration, which only applies to path 0.
func TestMultipathLargestReceivedPacketNumber(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		tc := newMPPathTestConn(t, protocol.PerspectiveServer, 3, 3)
		c := tc.conn.Conn
		require.NoError(t, c.peerConnIDs.Add(newTestPathNewConnectionIDFrame(1, 0)))
		addr := &net.UDPAddr{IP: net.IPv4(1, 2, 3, 4), Port: 5678}
		tc.sendConn.EXPECT().newPathConn(addr, udp.PacketInfo{}).Return(newMockPathConn(tc.mockCtrl, addr, udp.Capabilities{}))
		tc.nextPN = map[protocol.PathID]protocol.PacketNumber{0: 5, 1: 100}
		_, err := tc.receivePacket(t, 0, tc.remoteAddr, udp.PacketInfo{}, 100, &wire.PingFrame{})
		require.NoError(t, err)
		_, err = tc.receivePacket(t, 1, addr, udp.PacketInfo{}, 100, &wire.PingFrame{})
		require.NoError(t, err)
		require.Equal(t, protocol.PacketNumber(5), c.largestRcvdAppData)
		require.Equal(t, protocol.PacketNumber(5), c.mp.paths[0].largestRcvdPN)
		require.Equal(t, protocol.PacketNumber(100), c.mp.paths[1].largestRcvdPN)
	})
}

// Registering a 1-RTT packet does the same with and without IETF Multipath QUIC, except that the connection ID used on
// the packet's path is changed from time to time, and that packets are passed to the path failure detector.
func TestConnectionRegisterSentShortHeaderPacket(t *testing.T) {
	ping := []ackhandler.Frame{{Frame: &wire.PingFrame{}, Handler: emptyHandler{}}}
	stream := []ackhandler.StreamFrame{{Frame: &wire.StreamFrame{Data: []byte("foobar")}}}
	for _, tc := range []struct {
		name      string
		packet    shortHeaderPacket
		coalesced bool
		// is the packet the first ack-eliciting packet sent after idle?
		firstAckEliciting bool
		usesConnID        bool
		detectFailure     bool
	}{
		{name: "PING", packet: shortHeaderPacket{Frames: ping}, firstAckEliciting: true, usesConnID: true, detectFailure: true},
		{name: "STREAM", packet: shortHeaderPacket{StreamFrames: stream}, firstAckEliciting: true, usesConnID: true, detectFailure: true},
		{name: "not ack-eliciting", usesConnID: true},
		{name: "MTU probe", packet: shortHeaderPacket{Frames: ping, IsPathMTUProbePacket: true}, firstAckEliciting: true, usesConnID: true},
		{name: "path probe", packet: shortHeaderPacket{Frames: ping, IsPathProbePacket: true}},
		{name: "coalesced, PING", packet: shortHeaderPacket{Frames: ping}, coalesced: true, firstAckEliciting: true, usesConnID: true},
		// as in quic-go, only the control frames are considered
		{name: "coalesced, STREAM", packet: shortHeaderPacket{StreamFrames: stream}, coalesced: true, usesConnID: true},
	} {
		for _, multipath := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s, multipath: %t", tc.name, multipath), func(t *testing.T) {
				var conn *testConnection
				var pathID protocol.PathID
				if multipath {
					pathID = 1
					conn = newIETFMultipathTestConnection(t, protocol.PerspectiveServer, 3, 3, true)
					require.NoError(t, conn.conn.peerConnIDs.Add(newTestPathNewConnectionIDFrame(1, 0)))
					conn.conn.mp.addPath(1, conn.sendConn).state = mpPathActive
				} else {
					conn = newServerTestConnection(t, nil, nil, false)
				}
				c := conn.conn.Conn
				sph := mockackhandler.NewMockMultipathSentPacketHandler(gomock.NewController(t))
				c.sentPacketHandler = sph
				c.firstAckElicitingPacketAfterIdleSentTime = 0
				pathConnIDs, ok := c.peerConnIDs.get(pathID)
				require.True(t, ok)
				pathSent, path0Sent := pathConnIDs.packetsSinceLastChange, c.connIDManager.packetsSinceLastChange

				p := tc.packet
				p.PathID = uint64(pathID)
				p.PacketNumber = 5
				p.Length = 100
				now := monotime.Now()
				if multipath {
					sph.EXPECT().SentPacketForPath(now, p.PacketNumber, protocol.InvalidPacketNumber, p.StreamFrames, p.Frames, protocol.Encryption1RTT, protocol.ECT0, p.Length, p.IsPathMTUProbePacket, p.IsPathProbePacket, pathID)
				} else {
					sph.EXPECT().SentPacket(now, p.PacketNumber, protocol.InvalidPacketNumber, p.StreamFrames, p.Frames, protocol.Encryption1RTT, protocol.ECT0, p.Length, p.IsPathMTUProbePacket, p.IsPathProbePacket)
				}
				if tc.coalesced {
					conn.sendConn.EXPECT().Write(gomock.Any(), gomock.Any(), protocol.ECT0)
					require.NoError(t, c.sendPackedCoalescedPacket(&coalescedPacket{buffer: getTestPacketBuffer(100), shortHdrPacket: &p}, protocol.ECT0, now))
				} else {
					c.registerPackedShortHeaderPacket(p, protocol.ECT0, now)
				}

				require.Equal(t, tc.firstAckEliciting, !c.firstAckElicitingPacketAfterIdleSentTime.IsZero())
				if tc.usesConnID {
					pathSent++
					if !multipath {
						path0Sent++
					}
				}
				require.Equal(t, pathSent, pathConnIDs.packetsSinceLastChange)
				require.Equal(t, path0Sent, c.connIDManager.packetsSinceLastChange)
				if multipath {
					require.Equal(t, tc.detectFailure, !c.mp.failures.deadline(pathID).IsZero())
				}
			})
		}
	}

	// Long header packets belong to path 0.
	t.Run("long header packet", func(t *testing.T) {
		conn := newIETFMultipathTestConnection(t, protocol.PerspectiveServer, 3, 3, true)
		c := conn.conn.Conn
		sent := c.connIDManager.packetsSinceLastChange
		conn.sendConn.EXPECT().Write(gomock.Any(), gomock.Any(), protocol.ECNNon)
		require.NoError(t, c.sendPackedCoalescedPacket(&coalescedPacket{buffer: getTestPacketBuffer(100)}, protocol.ECNNon, monotime.Now()))
		require.Equal(t, sent+1, c.connIDManager.packetsSinceLastChange)
	})
}

// The CONNECTION_CLOSE sent on a path is limited to the maximum packet size of that path.
func TestMultipathConnectionClosePacketSize(t *testing.T) {
	for _, tc := range []struct {
		name string
		err  error
		code qerr.TransportErrorCode // for errors sent as a QUIC transport error
	}{
		{name: "transport error", err: &qerr.TransportError{ErrorCode: qerr.FlowControlError}, code: qerr.FlowControlError},
		{name: "application error", err: &qerr.ApplicationError{ErrorCode: 42}},
		{name: "unspecified error", err: errors.New("test"), code: qerr.InternalError},
	} {
		t.Run(tc.name, func(t *testing.T) {
			conn := newIETFMultipathTestConnection(t, protocol.PerspectiveServer, 3, 3, true, connectionOptHandshakeConfirmed())
			c := conn.conn.Conn
			pathConn := newMockPathConn(gomock.NewController(t), conn.remoteAddr, udp.Capabilities{})
			path := c.mp.addPath(1, pathConn)
			path.state = mpPathActive
			c.mp.lastRcvdPathID = 1
			c.sentPacketHandler.AddPath(1, true)
			require.NotEqual(t, c.maxPacketSize(), c.pathMaxPacketSize(path))

			buf := getTestPacketBuffer(10)
			packet := &coalescedPacket{buffer: buf, shortHdrPacket: &shortHeaderPacket{PathID: 1}}
			if tc.code != 0 {
				conn.packer.EXPECT().PackConnectionCloseForPath(protocol.PathID(1), gomock.Any(), c.pathMaxPacketSize(path), protocol.Version1).DoAndReturn(
					func(_ protocol.PathID, e *qerr.TransportError, _ protocol.ByteCount, _ protocol.Version) (*coalescedPacket, error) {
						require.Equal(t, tc.code, e.ErrorCode)
						return packet, nil
					},
				)
			} else {
				conn.packer.EXPECT().PackApplicationCloseForPath(protocol.PathID(1), tc.err, c.pathMaxPacketSize(path), protocol.Version1).Return(packet, nil)
			}
			pathConn.EXPECT().Write(buf.Data, uint16(0), gomock.Any())
			data, err := c.sendConnectionClose(tc.err)
			require.NoError(t, err)
			require.Equal(t, buf.Data, data)
		})
	}
}

// The peer's stateless reset tokens are registered with, and removed from, all Transports of the connection.
func TestConnectionResetTokensOnAllTransports(t *testing.T) {
	for _, pers := range []protocol.Perspective{protocol.PerspectiveClient, protocol.PerspectiveServer} {
		t.Run(pers.String(), func(t *testing.T) {
			var tc *testConnection
			if pers == protocol.PerspectiveClient {
				tc = newClientTestConnection(t, nil, nil, false)
			} else {
				tc = newServerTestConnection(t, nil, nil, false)
			}
			c := tc.conn.Conn
			otherRunner := NewMockConnRunner(gomock.NewController(t))
			c.resetTokenRunners.AddRunner(otherRunner, c.receiver)

			token := protocol.StatelessResetToken{1, 2, 3}
			tc.connRunner.EXPECT().AddResetToken(token, gomock.Any())
			otherRunner.EXPECT().AddResetToken(token, gomock.Any())
			c.connIDManager.SetStatelessResetToken(token)
			tc.connRunner.EXPECT().RemoveResetToken(token)
			otherRunner.EXPECT().RemoveResetToken(token)
			c.connIDManager.Close()
		})
	}
}

// The run loop closes the connection if too many control frames are queued.
func TestConnectionTooManyControlFrames(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		tc := newClientTestConnection(t, nil, nil, false, connectionOptHandshakeConfirmed())
		tc.connRunner.EXPECT().Remove(gomock.Any()).AnyTimes()
		tc.packer.EXPECT().AppendPacket(gomock.Any(), gomock.Any(), gomock.Any(), gomock.Any()).Return(shortHeaderPacket{}, errNothingToPack).AnyTimes()
		errChan := make(chan error, 1)
		go func() { errChan <- tc.conn.run() }()
		synctest.Wait()
		for range maxControlFrames + 1 {
			tc.conn.framer.QueueControlFrame(&wire.PingFrame{})
		}
		tc.conn.scheduleSending()
		synctest.Wait()

		select {
		case err := <-errChan:
			require.ErrorIs(t, err, &qerr.TransportError{ErrorCode: qerr.InternalError})
		default:
			tc.conn.destroy(nil)
			t.Fatal("connection was not closed")
		}
	})
}

// The time that a packet spent in the queue of received packets is not part of the ACK Delay, whether the run loop
// processes the packet right away, or is woken up by it.
func TestConnectionRunLoopAckDelayExcludesQueueingDelay(t *testing.T) {
	const queueingDelay = 20 * time.Millisecond
	for _, wakeUp := range []bool{false, true} {
		t.Run(fmt.Sprintf("wake up: %t", wakeUp), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				// The clock of the bubble starts in the year 2000, so a monotime.Time would be negative. Here, it needs to be
				// positive, as it always is outside of tests: the zero value of processingStartTime must be in the past.
				time.Sleep(100 * 365 * 24 * time.Hour)
				require.Positive(t, monotime.Now())
				mockCtrl := gomock.NewController(t)
				unpacker := NewMockUnpacker(mockCtrl)
				tc := newServerTestConnection(t, mockCtrl, nil, false,
					connectionOptHandshakeConfirmed(),
					connectionOptUnpacker(unpacker),
				)
				c := tc.conn.Conn
				tc.connRunner.EXPECT().Remove(gomock.Any()).AnyTimes()
				tc.packer.EXPECT().AppendPacket(gomock.Any(), gomock.Any(), gomock.Any(), gomock.Any()).Return(shortHeaderPacket{}, errNothingToPack).AnyTimes()
				unpacker.EXPECT().UnpackShortHeader(gomock.Any(), gomock.Any()).Return(
					protocol.PacketNumber(1), protocol.PacketNumberLen2, protocol.KeyPhaseZero, []byte{1} /* PING */, nil,
				)
				time.Sleep(queueingDelay)
				p := getShortHeaderPacket(t, tc.remoteAddr, tc.srcConnID, 1, []byte("foobar"))
				p.rcvTime = monotime.Now().Add(-queueingDelay)

				errChan := make(chan error, 1)
				if wakeUp {
					go func() { errChan <- c.run() }()
					synctest.Wait()
				}
				tc.conn.handlePacket(p)
				if !wakeUp {
					go func() { errChan <- c.run() }()
				}
				synctest.Wait()

				ack := c.receivedPacketHandler.GetAckFrame(protocol.Encryption1RTT, monotime.Now(), false)
				tc.conn.destroy(nil)
				synctest.Wait()
				require.NoError(t, <-errChan)
				require.NotNil(t, ack)
				require.Zero(t, ack.DelayTime)
			})
		})
	}
}

// The run loop handles the events of IETF Multipath QUIC once multipath is active, and closes the connection if this fails.
func TestMultipathRunLoopEvents(t *testing.T) {
	for _, active := range []bool{false, true} {
		t.Run(fmt.Sprintf("active: %t", active), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				tc := newIETFMultipathTestConnection(t, protocol.PerspectiveServer, 2, 2, active)
				c := tc.conn.Conn
				tc.packer.EXPECT().PackCoalescedPacket(gomock.Any(), gomock.Any(), gomock.Any(), gomock.Any()).Return(nil, nil).AnyTimes()
				tc.packer.EXPECT().AppendPacket(gomock.Any(), gomock.Any(), gomock.Any(), gomock.Any()).Return(shortHeaderPacket{}, errNothingToPack).AnyTimes()
				// no path is left
				c.mp.paths[0].state = mpPathAbandoned

				errChan := make(chan error, 1)
				go func() { errChan <- c.run() }()
				synctest.Wait()
				c.scheduleSending()
				synctest.Wait()
				if active {
					select {
					case err := <-errChan:
						require.ErrorIs(t, err, &qerr.TransportError{ErrorCode: qerr.NoViablePathError})
					default:
						tc.conn.destroy(nil)
						t.Fatal("connection was not closed")
					}
					return
				}
				require.Empty(t, errChan)
				tc.conn.destroy(nil)
				synctest.Wait()
				require.NoError(t, <-errChan)
			})
		})
	}
}

// The run loop closes the connection if probing the preferred address fails.
func TestConnectionRunLoopPreferredAddressError(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		mockCtrl := gomock.NewController(t)
		tc := newClientTestConnection(t, mockCtrl, nil, false, connectionOptHandshakeConfirmed())
		c := tc.conn.Conn
		tc.connRunner.EXPECT().AddResetToken(gomock.Any(), gomock.Any()).AnyTimes()
		tc.connRunner.EXPECT().RemoveResetToken(gomock.Any()).AnyTimes()
		tc.connRunner.EXPECT().Remove(gomock.Any()).AnyTimes()
		require.NoError(t, c.handleTransportParameters(&wire.TransportParameters{
			OriginalDestinationConnectionID: tc.destConnID,
			InitialSourceConnectionID:       tc.destConnID,
			PreferredAddress: &wire.PreferredAddress{
				IPv4:         netip.MustParseAddrPort("192.0.2.1:443"),
				ConnectionID: protocol.ParseConnectionID([]byte{0xa, 0xb, 0xc, 0xd}),
			},
		}))
		c.applyTransportParameters()
		c.maybeMigrateToPreferredAddr(monotime.Now())
		require.True(t, c.prefAddrMigration.validating())
		packErr := errors.New("pack error")
		tc.packer.EXPECT().PackPathProbe(gomock.Any(), gomock.Any(), gomock.Any(), gomock.Any()).Return(shortHeaderPacket{}, nil, packErr)
		tc.packer.EXPECT().AppendPacket(gomock.Any(), gomock.Any(), gomock.Any(), gomock.Any()).Return(shortHeaderPacket{}, errNothingToPack).AnyTimes()

		errChan := make(chan error, 1)
		go func() { errChan <- c.run() }()
		synctest.Wait()
		select {
		case err := <-errChan:
			require.ErrorIs(t, err, packErr)
		default:
			tc.conn.destroy(nil)
			t.Fatal("connection was not closed")
		}
	})
}

type startedSendQueue struct {
	recordingSendQueue
	started chan struct{}
}

func (q *startedSendQueue) Run() error {
	close(q.started)
	return nil
}

// When the run loop switches to a new path, it uses the connection ID that the path was probed with.
// The switch is delayed as long as no connection ID is available for the path.
func TestConnectionRunLoopPathSwitchConnectionID(t *testing.T) {
	t.Run("connection ID available", func(t *testing.T) { testConnectionRunLoopPathSwitchConnectionID(t, true) })
	t.Run("no connection ID available", func(t *testing.T) { testConnectionRunLoopPathSwitchConnectionID(t, false) })
}

func testConnectionRunLoopPathSwitchConnectionID(t *testing.T, hasConnID bool) {
	sendQueue := &startedSendQueue{started: make(chan struct{})}
	tc := newClientTestConnection(t, nil, nil, false, connectionOptHandshakeConfirmed(), connectionOptSender(sendQueue))
	c := tc.conn.Conn
	require.NoError(t, c.handleTransportParameters(&wire.TransportParameters{
		InitialSourceConnectionID:       tc.destConnID,
		OriginalDestinationConnectionID: tc.destConnID,
	}))
	c.applyTransportParameters()
	tc.connRunner.EXPECT().AddResetToken(gomock.Any(), gomock.Any()).AnyTimes()
	tc.connRunner.EXPECT().RemoveResetToken(gomock.Any()).AnyTimes()
	tc.connRunner.EXPECT().Remove(gomock.Any()).AnyTimes()
	// The packer is called in every iteration of the run loop, after switching to a new path.
	iterations := make(chan struct{})
	stopped := make(chan struct{})
	tc.packer.EXPECT().AppendPacket(gomock.Any(), gomock.Any(), gomock.Any(), gomock.Any()).DoAndReturn(
		func(*udp.PacketBuffer, protocol.ByteCount, monotime.Time, protocol.Version) (shortHeaderPacket, error) {
			select {
			case iterations <- struct{}{}:
			case <-stopped:
			}
			return shortHeaderPacket{}, errNothingToPack
		},
	).AnyTimes()
	connID := protocol.ParseConnectionID([]byte{1, 1, 1, 1})
	require.NoError(t, c.peerConnIDs.AddNewConnectionID(&wire.NewConnectionIDFrame{SequenceNumber: 1, ConnectionID: connID}))

	tr := &Transport{Conn: newUDPConnLocalhost(t)}
	defer tr.Close()
	path, err := c.AddPath(tr)
	require.NoError(t, err)
	pm := c.pathManagerOutgoing.Load()
	pm.paths[path.id].enablePath = func(pathID) {}
	_, _, ok := pm.ResetValidation(path.id)
	require.True(t, ok)
	pm.EnqueueProbe(path.id)
	_, f, _, ok := pm.NextPathToProbe()
	require.True(t, ok)
	pm.HandlePathResponseFrame(&wire.PathResponseFrame{Data: f.Frame.(*wire.PathChallengeFrame).Data})
	if !hasConnID {
		c.connIDManager.RetireConnIDForPath(path.id)
	}

	errChan := make(chan error, 1)
	go func() { errChan <- c.run() }()
	<-sendQueue.started
	require.NoError(t, path.Switch())
	// The first iteration might have started before the call to Switch, the second one didn't.
	for range 2 {
		c.scheduleSending()
		<-iterations
	}
	close(stopped)
	tc.conn.destroy(nil)
	require.NoError(t, <-errChan)
	if hasConnID {
		require.Equal(t, tr.Conn.LocalAddr(), c.LocalAddr())
		require.Equal(t, connID, c.connIDManager.activeConnectionID)
	} else {
		require.NotEqual(t, tr.Conn.LocalAddr(), c.LocalAddr())
		require.Equal(t, tc.destConnID, c.connIDManager.activeConnectionID)
	}
}

// If the packer returns one of these errors, the server doesn't send a CONNECTION_CLOSE either:
// the mock packer fails the test if it is asked to pack one.
func TestConnectionServerStopsSending(t *testing.T) {
	for _, packErr := range []error{errPacketNumbersExhausted, handshake.ErrConfidentialityLimitReached} {
		t.Run(packErr.Error(), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				tc := newServerTestConnection(t, nil, nil, false, connectionOptHandshakeConfirmed())
				// the client's address was validated during the handshake
				tc.conn.sentPacketHandler.ReceivedPacket(protocol.EncryptionHandshake, monotime.Now())
				tc.connRunner.EXPECT().Remove(gomock.Any()).AnyTimes()
				tc.packer.EXPECT().AppendPacket(gomock.Any(), gomock.Any(), gomock.Any(), gomock.Any()).Return(shortHeaderPacket{}, packErr)
				errChan := make(chan error, 1)
				go func() { errChan <- tc.conn.run() }()
				tc.conn.scheduleSending()
				synctest.Wait()
				require.Len(t, errChan, 1)
				require.ErrorIs(t, <-errChan, packErr)
			})
		})
	}
}

// ConnectionStats returns the congestion window of the primary path once multipath is active.
func TestConnectionStatsPrimaryPathCongestionWindow(t *testing.T) {
	c := newServerTestConnection(t, nil, nil, false).conn.Conn
	c.connStats.CongestionWindow.Store(1000)
	require.Equal(t, uint64(1000), c.ConnectionStats().CongestionWindow)
	c.connStats.PrimaryPathCongestionWindow.Store(2000)
	require.Equal(t, uint64(2000), c.ConnectionStats().CongestionWindow)
}

// Long header packets with the QUIC Bit set to 0 are only processed if the grease_quic_bit transport parameter was sent.
func TestConnectionLongHeaderGreasedQUICBit(t *testing.T) {
	for _, greasing := range []bool{true, false} {
		t.Run(fmt.Sprintf("greasing: %t", greasing), func(t *testing.T) {
			mockCtrl := gomock.NewController(t)
			unpacker := NewMockUnpacker(mockCtrl)
			tc := newServerTestConnection(t, mockCtrl,
				&Config{EnableQUICBitGreasing: greasing, DisablePathMTUDiscovery: true},
				false,
				connectionOptUnpacker(unpacker),
			)
			p := getLongHeaderPacket(t, tc.remoteAddr, &wire.ExtendedHeader{
				Header: wire.Header{
					Type:             protocol.PacketTypeHandshake,
					DestConnectionID: tc.srcConnID,
					Version:          protocol.Version1,
					Length:           10,
				},
				PacketNumberLen: protocol.PacketNumberLen2,
			}, make([]byte, 8))
			p.data[0] &^= 0x40
			if greasing {
				unpacker.EXPECT().UnpackLongHeader(gomock.Any(), gomock.Any()).Return(nil, handshake.ErrDecryptionFailed)
			}
			processed, err := tc.conn.handleOnePacket(p, 0, activePathID)
			require.NoError(t, err)
			require.False(t, processed)
		})
	}
}

// Between the exchange of the transport parameters and the completion of the handshake, IETF Multipath QUIC is negotiated,
// but not active: the bytes of a 1-RTT packet are counted once, and the packet is logged without a path ID.
func TestMultipathNegotiatedReceive1RTTPacket(t *testing.T) {
	mockCtrl := gomock.NewController(t)
	unpacker := NewMockUnpacker(mockCtrl)
	var eventRecorder events.Recorder
	tc := newIETFMultipathTestConnection(t, protocol.PerspectiveServer, 2, 2, false,
		connectionOptUnpacker(unpacker),
		connectionOptTracer(&eventRecorder),
	)
	c := tc.conn.Conn
	var pn protocol.PacketNumber
	unpacker.EXPECT().UnpackShortHeader(gomock.Any(), gomock.Any()).DoAndReturn(
		func(monotime.Time, []byte) (protocol.PacketNumber, protocol.PacketNumberLen, protocol.KeyPhaseBit, []byte, error) {
			pn++
			return pn, protocol.PacketNumberLen2, protocol.KeyPhaseZero, []byte{1} /* PING */, nil
		},
	).Times(2)
	for i := range 2 {
		eventRecorder.Clear()
		if i == 1 {
			activateMultipathTestConnection(t, tc)
		}
		before := c.connStats.BytesReceived.Load()
		p := getShortHeaderPacket(t, tc.remoteAddr, tc.srcConnID, 1, []byte("encrypted"))
		processed, err := c.handleOnePacket(p, 0, activePathID)
		require.NoError(t, err)
		require.True(t, processed)
		require.Equal(t, before+uint64(p.Size()), c.connStats.BytesReceived.Load())
		received := eventRecorder.Events(qlog.PacketReceived{})
		require.Len(t, received, 1)
		require.Equal(t, i == 1, received[0].(qlog.PacketReceived).Header.HasPathID)
	}
}

// When a server switches to a new path, the previous path is assigned a TupleID, which is used for validating it.
func TestConnectionServerMigrationLogsPreviousPath(t *testing.T) {
	mockCtrl := gomock.NewController(t)
	unpacker := NewMockUnpacker(mockCtrl)
	var eventRecorder events.Recorder
	tc := newServerTestConnection(t, mockCtrl, nil, false,
		connectionOptHandshakeConfirmed(),
		connectionOptSender(&recordingSendQueue{}),
		connectionOptUnpacker(unpacker),
		connectionOptTracer(&eventRecorder),
	)
	c := tc.conn.Conn
	require.NoError(t, c.handleTransportParameters(&wire.TransportParameters{
		MaxUDPPayloadSize:         1456,
		InitialSourceConnectionID: protocol.ZeroLengthConnectionID,
	}))
	c.sentPacketHandler.ReceivedPacket(protocol.EncryptionHandshake, monotime.Now())
	localAddr := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 1234}
	rawConn := NewMockRawConn(mockCtrl)
	rawConn.EXPECT().LocalAddr().Return(localAddr).AnyTimes()
	rawConn.EXPECT().Capabilities().Return(udp.Capabilities{}).AnyTimes()
	c.conn = newSendConn(rawConn, tc.remoteAddr, udp.PacketInfo{}, utils.DefaultLogger)

	var challenge [8]byte
	tc.packer.EXPECT().PackPathProbe(gomock.Any(), gomock.Any(), gomock.Any(), gomock.Any()).DoAndReturn(
		func(_ protocol.ConnectionID, frames []ackhandler.Frame, _ protocol.ByteCount, _ protocol.Version) (shortHeaderPacket, *udp.PacketBuffer, error) {
			for _, f := range frames {
				if pc, ok := f.Frame.(*wire.PathChallengeFrame); ok {
					challenge = pc.Data
				}
			}
			return newTestProbePacket(c, frames), udp.GetPacketBuffer(), nil
		},
	).AnyTimes()
	newRemoteAddr := &net.UDPAddr{IP: net.IPv4(192, 168, 1, 1), Port: 1234}
	require.True(t, receiveTestPacket(t, c, unpacker, newRemoteAddr, udp.PacketInfo{}, 1, &wire.PingFrame{}))
	eventRecorder.Clear()
	require.True(t, receiveTestPacket(t, c, unpacker, newRemoteAddr, udp.PacketInfo{}, 2, &wire.PingFrame{}, &wire.PathResponseFrame{Data: challenge}))
	require.Equal(t, newRemoteAddr, c.RemoteAddr())
	require.Equal(t,
		[]qlogwriter.Event{
			tupleAssignedEvent("", localAddr, newRemoteAddr),
			tupleAssignedEvent("1", localAddr, tc.remoteAddr),
		},
		eventRecorder.Events(qlog.TupleAssigned{}),
	)
}

// A packet that uses an unexpected version is dropped and logged.
func TestConnectionDropsPacketWithUnexpectedVersion(t *testing.T) {
	var eventRecorder events.Recorder
	tc := newServerTestConnection(t, nil, nil, false, connectionOptTracer(&eventRecorder))
	p := getShortHeaderPacket(t, tc.remoteAddr, tc.srcConnID, 1, []byte("foobar"))
	wasQueued, err := tc.conn.handleUnpackError(handshake.ErrUnexpectedVersion, p, qlog.PacketTypeHandshake, 42)
	require.NoError(t, err)
	require.False(t, wasQueued)
	require.Equal(t,
		[]qlogwriter.Event{qlog.PacketDropped{
			Header: qlog.PacketHeader{
				PacketType:       qlog.PacketTypeHandshake,
				DestConnectionID: tc.srcConnID,
				PacketNumber:     protocol.InvalidPacketNumber,
			},
			Raw:                     qlog.RawInfo{Length: int(p.Size()), PayloadLength: qlog.OmitLength},
			DatagramPayloadChecksum: 42,
			Trigger:                 qlog.PacketDropUnexpectedVersion,
		}},
		eventRecorder.Events(qlog.PacketDropped{}),
	)
}

// The transport parameters of the extensions are part of the event logged when transport parameters are restored.
func TestConnectionLogsRestoredExtensionParameters(t *testing.T) {
	var eventRecorder events.Recorder
	tc := newClientTestConnection(t, nil, nil, false, connectionOptTracer(&eventRecorder))
	restore := func(params *wire.TransportParameters) qlog.ParametersRestored {
		eventRecorder.Clear()
		params.ActiveConnectionIDLimit = 2
		params.MaxDatagramFrameSize = protocol.InvalidByteCount
		tc.conn.restoreTransportParameters(params)
		restored := eventRecorder.Events(qlog.ParametersRestored{})
		require.Len(t, restored, 1)
		return restored[0].(qlog.ParametersRestored)
	}
	ev := restore(&wire.TransportParameters{AddressDiscovery: wire.AddressDiscoveryProvide, HasInitialMaxPathID: true, InitialMaxPathID: 3})
	require.Equal(t, qlogAddressDiscovery(wire.AddressDiscoveryProvide), ev.AddressDiscovery)
	require.NotNil(t, ev.AddressDiscovery)
	require.NotNil(t, ev.InitialMaxPathID)
	require.EqualValues(t, 3, *ev.InitialMaxPathID)
	require.Nil(t, restore(&wire.TransportParameters{InitialMaxPathID: 3}).InitialMaxPathID)
}

// The server only sends the PATH_CHALLENGE frames that are due once the handshake is confirmed.
func TestConnectionServerDuePathChallengesHandshakeConfirmed(t *testing.T) {
	tc := newServerTestConnection(t, nil, nil, false, connectionOptSender(&recordingSendQueue{}))
	c := tc.conn.Conn
	c.pathManager = newPathManager(
		func(pathID) (protocol.ConnectionID, bool) { return protocol.ConnectionID{}, true },
		func(pathID) {},
		func() time.Duration { return time.Second },
		utils.DefaultLogger,
	)
	addr := &net.UDPAddr{IP: net.IPv4(192, 168, 1, 1), Port: 1234}
	c.pathManager.AddPreviousPath(addr, netip.Addr{}, udp.PacketInfo{}, monotime.Now())
	tc.packer.EXPECT().PackCoalescedPacket(gomock.Any(), gomock.Any(), gomock.Any(), gomock.Any()).Return(nil, nil).AnyTimes()
	tc.packer.EXPECT().AppendPacket(gomock.Any(), gomock.Any(), gomock.Any(), gomock.Any()).Return(shortHeaderPacket{}, errNothingToPack).AnyTimes()
	require.NoError(t, c.triggerSending(monotime.Now()))

	c.handshakeComplete = true
	c.handshakeConfirmed = true
	tc.packer.EXPECT().PackPathProbe(gomock.Any(), gomock.Any(), gomock.Any(), gomock.Any()).DoAndReturn(
		func(_ protocol.ConnectionID, frames []ackhandler.Frame, _ protocol.ByteCount, _ protocol.Version) (shortHeaderPacket, *udp.PacketBuffer, error) {
			return newTestProbePacket(c, frames), udp.GetPacketBuffer(), nil
		},
	)
	require.NoError(t, c.triggerSending(monotime.Now()))
}

// An OBSERVED_ADDRESS frame received in a 0-RTT packet is about path 0, one received in a 1-RTT packet is about the path
// that the packet was received on.
func TestMultipathObservedAddressFramePath(t *testing.T) {
	tc := newIETFMultipathTestConnection(t, protocol.PerspectiveServer, 2, 2, true)
	c := tc.conn.Conn
	c.config.RequestObservedAddress = true
	c.advertisedAddressDiscovery = wire.AddressDiscoveryReceive
	c.maybeNegotiateAddressDiscovery(&wire.TransportParameters{AddressDiscovery: wire.AddressDiscoveryProvide})
	require.NotNil(t, c.addrDisc)
	c.addrDisc.addPath(1)
	c.mp.lastRcvdPathID = 1

	addr := netip.MustParseAddrPort("192.0.2.1:443")
	_, err := c.handleFrame(&wire.ObservedAddressFrame{SequenceNumber: 1, Address: addr}, protocol.Encryption0RTT, tc.srcConnID, monotime.Now())
	require.NoError(t, err)
	observed, ok := c.addrDisc.observedAddr(0)
	require.True(t, ok)
	require.Equal(t, addr, observed)
	_, ok = c.addrDisc.observedAddr(1)
	require.False(t, ok)

	_, err = c.handleFrame(&wire.ObservedAddressFrame{SequenceNumber: 1, Address: addr}, protocol.Encryption1RTT, tc.srcConnID, monotime.Now())
	require.NoError(t, err)
	observed, ok = c.addrDisc.observedAddr(1)
	require.True(t, ok)
	require.Equal(t, addr, observed)
}

// The frames of IETF Multipath QUIC are a protocol violation if the extension wasn't negotiated.
func TestMultipathFramesNotNegotiated(t *testing.T) {
	c := newServerTestConnection(t, nil, nil, false).conn.Conn
	for _, f := range []wire.Frame{
		&wire.PathAbandonFrame{},
		&wire.PathStatusFrame{},
		&wire.PathNewConnectionIDFrame{},
		&wire.PathRetireConnectionIDFrame{},
		&wire.MaxPathIDFrame{},
		&wire.PathsBlockedFrame{},
		&wire.PathCIDsBlockedFrame{},
	} {
		_, err := c.handleFrame(f, protocol.Encryption1RTT, protocol.ConnectionID{}, monotime.Now())
		require.ErrorIs(t, err, &qerr.TransportError{ErrorCode: qerr.ProtocolViolation})
	}
}

// If multipath can't be activated when the handshake completes, the error closes the connection.
func TestMultipathActivationError(t *testing.T) {
	tc := newIETFMultipathTestConnection(t, protocol.PerspectiveServer, 2, 2, false)
	c := tc.conn.Conn
	c.connIDGenerator.generator = &failingConnIDGenerator{ConnectionIDGenerator: c.connIDGenerator.generator, fail: true}
	tc.packer.EXPECT().EnableMultipath(gomock.Any(), gomock.Any())
	require.EqualError(t, c.handleHandshakeComplete(monotime.Now()), "no connection ID")
}

// A controller set in the Config can be used by another connection once the connection was closed.
func TestMultipathControllerReleasedOnClose(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		config := &Config{MultipathController: NewDefaultMultipathController(NewRoundRobinScheduler()), DisablePathMTUDiscovery: true}
		tc := newServerTestConnection(t, nil, config, false)
		require.Same(t, config.MultipathController, tc.conn.MultipathController())
		tc.connRunner.EXPECT().Remove(gomock.Any()).AnyTimes()
		errChan := make(chan error, 1)
		go func() { errChan <- tc.conn.run() }()
		synctest.Wait()
		tc.conn.destroy(nil)
		synctest.Wait()
		require.NoError(t, <-errChan)

		tc2 := newServerTestConnection(t, nil, config, false)
		defer tc2.conn.releaseMultipath()
		require.Same(t, config.MultipathController, tc2.conn.MultipathController())
	})
}

// When the client switches to a new path, it sends an OBSERVED_ADDRESS frame on that path.
func TestConnectionPathSwitchSendsObservedAddress(t *testing.T) {
	tc := newClientTestConnection(t, nil, nil, false, connectionOptHandshakeConfirmed(), connectionOptSender(&recordingSendQueue{}))
	c := tc.conn.Conn
	require.NoError(t, c.handleTransportParameters(&wire.TransportParameters{
		InitialSourceConnectionID:       tc.destConnID,
		OriginalDestinationConnectionID: tc.destConnID,
	}))
	c.addrDisc, _ = newTestAddressDiscovery(map[protocol.PathID]netip.AddrPort{0: netip.MustParseAddrPort("192.0.2.1:443")})
	c.addrDisc.addPath(0)
	_, ok := appendObservedAddress(t, c.addrDisc, 0)
	require.True(t, ok)
	require.False(t, c.addrDisc.HasObservedAddress(0))

	tr := &Transport{Conn: newUDPConnLocalhost(t)}
	require.NoError(t, tr.init(false))
	defer tr.Close()
	c.switchToNewPath(tr, monotime.Now())
	defer c.sendQueue.Close()
	require.True(t, c.addrDisc.HasObservedAddress(0))
}

// The buffer of a datagram is released if the datagram was a stateless reset.
func TestConnectionStatelessResetReleasesBuffer(t *testing.T) {
	tc := newClientTestConnectionWithSrcConnID(t, nil, nil, false, protocol.ConnectionID{}, connectionOptHandshakeConfirmed())
	token := protocol.StatelessResetToken{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16}
	tc.connRunner.EXPECT().AddResetToken(token, gomock.Any())
	tc.conn.connIDManager.SetStatelessResetToken(token)

	// The datagram looks like a 0-RTT packet, which the client drops.
	data := []byte{0xd0, 0, 0, 0, 1 /* version */, 0, 0 /* connection ID lengths */, 40 /* length */}
	data = append(data, make([]byte, 24)...)
	data = append(data, token[:]...)
	// Putting back a buffer that doesn't have the size of the buffers in the pool panics.
	buffer := udp.GetPacketBuffer()
	buffer.Data = make([]byte, 0, 1)
	require.PanicsWithValue(t, "putPacketBuffer called with packet of wrong size!", func() {
		tc.conn.handleOnePacket(receivedPacket{remoteAddr: tc.remoteAddr, data: data, buffer: buffer, rcvTime: monotime.Now()}, 0, activePathID)
	})
}
