package fips

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"

	quic "github.com/AeonDave/mp-quic-go"
)

func multipathEnabled() bool { return os.Getenv(helperMultipathEnv) == "true" }

// quicConfig returns the config of an endpoint.
// With IETF Multipath QUIC, the packets are sent on the paths in turn.
func quicConfig(perspective string) *quic.Config {
	if !multipathEnabled() {
		return nil
	}
	newController := func() quic.MultipathController {
		return quic.NewDefaultMultipathController(quic.NewRoundRobinScheduler())
	}
	if perspective == "client" {
		return &quic.Config{MultipathController: newController()}
	}
	return &quic.Config{MultipathControllerFactory: newController}
}

// openSecondPath opens a path of IETF Multipath QUIC from a second UDP socket,
// and then asks the server to send the data by opening a stream.
func openSecondPath(ctx context.Context, conn *quic.Conn) error {
	if !conn.ConnectionState().SupportsMultipath {
		return errors.New("multipath not negotiated")
	}
	udpConn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		return err
	}
	tr := &quic.Transport{Conn: udpConn}
	// The Transport is closed after the connection: closing it destroys the connection.
	context.AfterFunc(conn.Context(), func() { tr.Close() })
	path, err := conn.AddPath(tr)
	if err != nil {
		return err
	}
	if err := path.Probe(ctx); err != nil {
		return fmt.Errorf("probing the second path failed: %w", err)
	}
	str, err := conn.OpenUniStream()
	if err != nil {
		return err
	}
	return str.Close()
}
