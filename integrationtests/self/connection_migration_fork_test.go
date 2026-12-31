package self_test

import (
	"context"
	"io"
	"net"
	"testing"
	"time"

	quic "github.com/AeonDave/mp-quic-go"
	"github.com/stretchr/testify/require"
)

// The client migrates to a Transport whose connection can't set the ECN bits, since it isn't a *net.UDPConn.
// The packets sent on the new path don't use ECN.
func TestConnectionMigrationToConnWithoutECN(t *testing.T) {
	ln, err := quic.ListenAddr("localhost:0", getTLSConfig(), getQuicConfig(nil))
	require.NoError(t, err)
	defer ln.Close()

	tr1 := &quic.Transport{Conn: newUDPConnLocalhost(t)}
	defer tr1.Close()
	// hide the methods of the *net.UDPConn that are used to set the ECN bits
	tr2 := &quic.Transport{Conn: struct{ net.PacketConn }{newUDPConnLocalhost(t)}}
	defer tr2.Close()

	ctx, cancel := context.WithTimeout(context.Background(), scaleDuration(5*time.Second))
	defer cancel()
	conn, err := tr1.Dial(ctx, ln.Addr(), getTLSClientConfig(), getQuicConfig(nil))
	require.NoError(t, err)
	defer conn.CloseWithError(0, "")
	sconn, err := ln.Accept(ctx)
	require.NoError(t, err)
	defer sconn.CloseWithError(0, "")

	transfer := func(t *testing.T) {
		t.Helper()
		str, err := conn.OpenUniStream()
		require.NoError(t, err)
		_, err = str.Write(PRData)
		require.NoError(t, err)
		require.NoError(t, str.Close())
		sstr, err := sconn.AcceptUniStream(ctx)
		require.NoError(t, err)
		data, err := io.ReadAll(sstr)
		require.NoError(t, err)
		require.Equal(t, PRData, data)
	}

	transfer(t)
	path, err := conn.AddPath(tr2)
	require.NoError(t, err)
	require.NoError(t, path.Probe(ctx))
	require.NoError(t, path.Switch())
	transfer(t)
	require.Equal(t, tr2.Conn.LocalAddr(), conn.LocalAddr())
	transfer(t)
}
