# mp-quic-go: QUIC with Multipath Support

`github.com/AeonDave/mp-quic-go` is [quic-go](https://github.com/quic-go/quic-go) with Multipath QUIC
([RFC 10069](https://datatracker.ietf.org/doc/html/rfc10069)): one connection sends data on several network paths at
the same time and uses the bandwidth of all of them. If a path fails, the connection continues on the others.

- **Base**: the master branch of quic-go at
  [16bb361e](https://github.com/quic-go/quic-go/commit/16bb361e) (2027-01-01), after v0.67.0. The API is that of
  quic-go, extended with multipath configuration and types. HTTP/3 is in the package `http3`, as in quic-go.
- **Opt-in**: multipath is used if both endpoints configure a multipath controller. Otherwise, a connection is a
  standard single-path QUIC connection, and works with other QUIC implementations.
- **Status**: v0.1.4 is the first release of this module with this implementation. Its multipath performance was only
  measured on a simulated network. Read the [known limits](#known-limits) before you use it.

> [!WARNING]
> Don't use v0.1.1 to v0.1.3 with a `MultipathController`: these versions encrypt different packets with the same key
> and nonce, so an attacker on the network can learn about the data and forge packets. They are retracted. The
> [migration notes](CHANGELOG.md#migrating-from-v013) describe the upgrade.

## Installation

Go 1.26 or later is required.

```bash
go get github.com/AeonDave/mp-quic-go@latest
```

The version numbers are those of this module, not of quic-go. The [changelog](CHANGELOG.md) names the version of quic-go
that a release is based on. Before v1.0.0, every release can change the API.

To switch from quic-go, replace the import paths. The last element of the module path is not the package name, so name
the import:

```go
import (
	quic "github.com/AeonDave/mp-quic-go"
	"github.com/AeonDave/mp-quic-go/http3"
)
```

## Quick Start

This program runs a server and a client. The client opens a second path from another UDP socket, and uploads 8 MiB over
both paths:

```go
package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"io"
	"log"
	"math/big"
	"net"
	"time"

	quic "github.com/AeonDave/mp-quic-go"
)

func check(err error) {
	if err != nil {
		log.Fatal(err)
	}
}

// listenUDP opens a UDP socket. On a host with several networks, use the local address of a different network for
// every path.
func listenUDP() *net.UDPConn {
	conn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	check(err)
	return conn
}

func main() {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	// A controller belongs to one connection, so the server creates one for every connection.
	ln, err := quic.Listen(listenUDP(), serverTLSConfig(), &quic.Config{
		MultipathControllerFactory: func() quic.MultipathController {
			return quic.NewDefaultMultipathController(quic.NewRoundRobinScheduler())
		},
	})
	check(err)
	go func() {
		conn, err := ln.Accept(ctx)
		check(err)
		str, err := conn.AcceptStream(ctx)
		check(err)
		n, err := io.Copy(io.Discard, str)
		check(err)
		fmt.Fprintf(str, "received %d bytes", n)
		str.Close()
	}()

	controller := quic.NewDefaultMultipathController(quic.NewRoundRobinScheduler())
	clientTLS := &tls.Config{InsecureSkipVerify: true, NextProtos: []string{"example"}} // only for this example
	conn, err := quic.Dial(ctx, listenUDP(), ln.Addr(), clientTLS, &quic.Config{MultipathController: controller})
	check(err)
	if !conn.ConnectionState().SupportsMultipath {
		log.Fatal("the server doesn't support multipath: the connection uses a single path")
	}

	// Open the second path. Probe returns once the path was validated.
	path, err := conn.AddPath(&quic.Transport{Conn: listenUDP()})
	check(err)
	check(path.Probe(ctx))

	str, err := conn.OpenStreamSync(ctx)
	check(err)
	_, err = str.Write(make([]byte, 8<<20))
	check(err)
	check(str.Close())
	reply, err := io.ReadAll(str)
	check(err)
	fmt.Println("server:", string(reply))
	for id, stats := range controller.GetStatistics() {
		fmt.Printf("path %d: %d bytes sent\n", id, stats.BytesSent)
	}
	conn.CloseWithError(0, "")
}

func serverTLSConfig() *tls.Config {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	check(err)
	template := &x509.Certificate{SerialNumber: big.NewInt(1)}
	cert, err := x509.CreateCertificate(rand.Reader, template, template, pub, priv)
	check(err)
	return &tls.Config{
		Certificates: []tls.Certificate{{Certificate: [][]byte{cert}, PrivateKey: priv}},
		NextProtos:   []string{"example"},
	}
}
```

Only the client opens paths. `Config.MaxPaths` limits how many paths are used at the same time, including the path of
the handshake. The default is 3.

[example/multipath](example/multipath) is a longer version of this program (`go run ./example/multipath`).
[docs/MULTIPATH_EXAMPLES.md](docs/MULTIPATH_EXAMPLES.md) shows how to open paths from all local addresses, set the path
status, write a controller and use the policies below.

## Schedulers, Congestion Control and Policies

A scheduler selects the path of every packet that carries data, among the paths whose congestion controller allows
sending. Pass it to `NewDefaultMultipathController`:

| Scheduler | Selects |
|---|---|
| `NewRoundRobinScheduler()` | the path that it selected least often |
| `NewLowLatencyScheduler()` (the default, if you pass nil) | the path with the lowest RTT |
| `NewMinRTTScheduler(bias)` | a weighted combination of RTT (bias 1) and load balancing (bias 0) |

For other strategies, implement `PathScheduler` or `MultipathController`.

Every path has its own congestion controller:

| Setting | Congestion control |
|---|---|
| none | NewReno on every path, not coupled. Two paths that share a bottleneck can take about twice the share of a single connection |
| `Config.MultipathCongestionControl: MultipathCongestionControlOLIA` | OLIA, which couples the paths. It is designed to take the share of a single connection on a shared bottleneck |
| `Config.CongestionControl: CongestionControlPrague` | Prague on every path, not coupled. Experimental, and ignored if OLIA is selected |

Two policies are disabled by default:

- `Config.MultipathDuplicationPolicy` sends copies of selected frames, for example of one stream, on other paths.
- `Config.MultipathReinjectionPolicy` selects the path on which lost frames are retransmitted. It can also send the
  frames of a path whose probe timeout expired on another path.

Paths can be marked as backup paths with `Path.SetStatus`: data is only sent on them if no other path can be used.
`MultiSocketManager` sends from several local addresses and follows changes of the network interfaces.

## Measured Results

Measured in January 2027 on commit 49733818, on a simulated network with a virtual clock. Nothing was measured on real
networks. The test program is not part of this repository, and `go test` doesn't check these numbers.

**Aggregation**: 10 MB sent in one direction over two links of 20 Mbit/s with an RTT of 20 ms, no packet loss. Median of
5 runs, in Mbit/s:

| Congestion control | One path, upload | Two paths, upload | One path, download | Two paths, download |
|---|---|---|---|---|
| NewReno | 19.4 | 38.6 | 19.3 | 38.4 |
| OLIA | 18.1 | 36.1 | 18.1 | 35.9 |

The table shows the round robin scheduler. The other schedulers were within 1% of it.

**Links that differ**: 20 MB downloaded over a link of 20 Mbit/s with an RTT of 20 ms and one of 10 Mbit/s with an RTT
of 100 ms. NewReno reached 27.5 to 27.9 Mbit/s. OLIA reached 26.2 to 26.5 Mbit/s if the handshake used the faster link,
and 22.9 Mbit/s if it used the slower one.

**Failover**: during a transfer over two links of 10 Mbit/s with an RTT of 20 ms, one link dropped all packets for 1, 5,
15 or 35 seconds. In the 48 runs, the longest interruption for the receiver was 0.50 to 0.57 seconds, and the transfer
continued on the other path.

## Known Limits

- **Interoperability**: multipath was only tested with one other implementation,
  [picoquic](https://github.com/private-octopus/picoquic), last in January 2027. The QUIC interop runner, which tests
  connections with a single path against several implementations, was last run in October 2026, before quic-go v0.64.1
  and everything after it was merged. [docs/COMPLIANCE.md](docs/COMPLIANCE.md#conformance-tests) has the results.
- **Recovery of a path**: a path that works again after an outage can stay unused for up to about the length of the
  outage, since it is probed with exponential backoff. In the failover runs above, it took up to 29 seconds after an
  outage of 35 seconds.
- **Shrinking path MTU**: if the MTU of a path gets smaller than the packets sent on it, this is not detected. With two
  paths, the transfer continues on the other path. With a single path, it stalls.
- **Acknowledgments**: packets that only contain acknowledgments are sent on the path that they acknowledge, so that
  the failure of one path doesn't affect the others. On some setups with different links and OLIA, this costs
  throughput: with round robin and the handshake on the slower link, the download above reaches 22.9 Mbit/s, and 26.0
  Mbit/s if the scheduler selects the path of these packets.
- **Failed paths are not closed**: the scheduler avoids them, and the application decides when to call `Path.Close`.
- **CPU usage**: generic segmentation offload (GSO) is only used while a single path can be used.

## Security and Standards

`TestMultipathNonceUniqueness` decrypts the packets of connections with one and two paths on the wire, and checks that
no nonce is used twice. Report vulnerabilities as described in [SECURITY.md](SECURITY.md).

[docs/COMPLIANCE.md](docs/COMPLIANCE.md) lists the MUST statements of the implemented RFCs and drafts with the code and
the tests that cover them, the SHOULD and MAY statements that are not followed, and the results of the conformance
tests. h3spec and the picoquic tests were last run in January 2027, and the QUIC interop runner in October 2026.

Besides multipath, this module adds to quic-go:

- [Compatible version negotiation](docs/VERSION_NEGOTIATION.md) between QUIC versions 1 and 2
  ([RFC 9368](https://datatracker.ietf.org/doc/html/rfc9368))
- [Persistent congestion](docs/LOSS_RECOVERY.md)
  ([RFC 9002, section 7.6](https://datatracker.ietf.org/doc/html/rfc9002#section-7.6))
- The [server's preferred address](docs/PREFERRED_ADDRESS.md)
  ([RFC 9000, section 9.6](https://datatracker.ietf.org/doc/html/rfc9000#section-9.6))
- [QUIC Address Discovery](docs/ADDRESS_DISCOVERY.md) (draft-ietf-quic-address-discovery-01), for example to learn the
  address that a NAT assigned to a path
- [Greasing the QUIC Bit](docs/GREASE_QUIC_BIT.md) ([RFC 9287](https://datatracker.ietf.org/doc/html/rfc9287))
- Protection against the replay of 0-RTT data: a session ticket is accepted for 0-RTT only once
- Address advertisement between endpoints that use this module, see
  [docs/MP_QUIC_README.md](docs/MP_QUIC_README.md#address-advertisement-add_address)

The features of quic-go are also available, among them HTTP/3, datagrams, path MTU discovery and
[stream resets with partial delivery](docs/RELIABLE_STREAM_RESET.md). For use in FIPS 140-3 environments, see
[FIPS140.md](FIPS140.md).

## Documentation

- [Multipath QUIC in mp-quic-go](docs/MP_QUIC_README.md): negotiation, paths, controllers, qlog and the decisions where
  the RFC leaves a choice
- [Multipath examples](docs/MULTIPATH_EXAMPLES.md)
- [Connection migration](docs/CONNECTION_MIGRATION.md) without multipath
- [Changelog](CHANGELOG.md), with the migration notes
- API reference: `go doc -all github.com/AeonDave/mp-quic-go`, or
  [pkg.go.dev](https://pkg.go.dev/github.com/AeonDave/mp-quic-go) for the released versions
- [quic-go documentation](https://quic-go.net/docs/), for everything that is not about multipath

Use [qvis-react](https://qvis-react.vercel.app) ([source](https://github.com/mjoras/qvis-react)) to view qlog files. The
original qvis doesn't read the current qlog format.

## Development

quic-go's files stay as close to quic-go as possible: they mostly contain one-line calls, and the code behind them is in
files that only exist in this module, such as `multipath_*.go` and `*_fork.go`. A script prepares the merge of a new
quic-go version. [docs/MAINTAINING.md](docs/MAINTAINING.md) describes the structure, the steps of a sync and the checks.

```bash
go test ./...                # all tests
go test -run Multipath ./... # multipath tests only

# interoperability with picoquic (needs Docker and Linux)
go test -tags picoquic -count=1 ./interop/multipath/...
```

## Credits

- The IETF Multipath QUIC implementation is by Relihan Myburgh ([qoke](https://github.com/qoke)). It replaced the
  multipath protocol that AeonDave had added to quic-go in v0.1.1 to v0.1.3.
- The QUIC and HTTP/3 implementation is by the [quic-go](https://github.com/quic-go/quic-go) authors.

## License

The code is licensed under the MIT license. The logo and brand assets are excluded from the MIT license.
See [assets/LICENSE.md](assets/LICENSE.md) for the full usage policy and details.