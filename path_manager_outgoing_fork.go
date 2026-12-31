package quic

import (
	"context"
	"errors"
	"fmt"
	"sync"

	"github.com/AeonDave/mp-quic-go/internal/protocol"
)

// ID returns the path ID of a path of IETF Multipath QUIC.
// It returns false until the path was opened by [Path.Probe], and for paths that are not paths of
// IETF Multipath QUIC, i.e. if IETF Multipath QUIC was not negotiated.
func (p *Path) ID() (PathID, bool) {
	if p.deferred != nil {
		path := p.deferred.resolved()
		if path == nil {
			return 0, false
		}
		return path.ID()
	}
	if p.mp == nil {
		return 0, false
	}
	return p.mp.pathID()
}

// SetStatus sets the status of the path, and signals it to the peer
// (see section 3.3 of draft-ietf-quic-multipath-21).
// Data is only sent on a backup path if no other path can be used. The peer is asked to do the same.
// The status can be set before the path is probed: it is then sent together with the frames validating the path.
// It is only supported for paths of IETF Multipath QUIC.
func (p *Path) SetStatus(status PathStatus) error {
	if p.deferred != nil {
		return p.deferred.setStatus(status)
	}
	if p.mp == nil {
		return errors.New("path status requires IETF Multipath QUIC")
	}
	return p.mp.SetStatus(status)
}

// A deferredPath is a path that a client added before completion of the handshake, after it advertised
// IETF Multipath QUIC. Whether it is a path of IETF Multipath QUIC or a path used for connection migration
// (RFC 9000) depends on the server's transport parameters. This is resolved by Path.Probe, once the handshake
// completed.
type deferredPath struct {
	handshakeComplete <-chan struct{}
	connDone          <-chan struct{}
	// creates the path, once the handshake completed
	newPath func() (*Path, error)

	mx     sync.Mutex
	path   *Path
	err    error
	closed bool
	status PathStatus // the status set before the path was resolved
}

func newDeferredPath(c *Conn, newPath func() (*Path, error)) *Path {
	return &Path{deferred: &deferredPath{
		handshakeComplete: c.HandshakeComplete(),
		connDone:          c.Context().Done(),
		newPath:           newPath,
	}}
}

// resolve waits for the handshake to complete, and creates the path.
func (d *deferredPath) resolve(ctx context.Context) (*Path, error) {
	select {
	case <-d.handshakeComplete:
	case <-ctx.Done():
		return nil, context.Cause(ctx)
	case <-d.connDone:
		return nil, ErrPathClosed
	}
	d.mx.Lock()
	defer d.mx.Unlock()

	if d.closed {
		return nil, ErrPathClosed
	}
	if d.path == nil && d.err == nil {
		d.path, d.err = d.newPath()
		if d.err == nil && d.path.mp != nil && d.status != PathStatusUnknown {
			if err := d.path.mp.SetStatus(d.status); err != nil {
				d.path, d.err = nil, err
			}
		}
	}
	return d.path, d.err
}

// resolved returns the path, if it was already created.
func (d *deferredPath) resolved() *Path {
	d.mx.Lock()
	defer d.mx.Unlock()

	return d.path
}

// errUnresolved returns the error returned by a method of a path that wasn't created yet.
func (d *deferredPath) errUnresolved(err error) error {
	d.mx.Lock()
	defer d.mx.Unlock()

	if d.closed {
		return ErrPathClosed
	}
	return err
}

// setStatus sets the status of the path. If the path wasn't created yet, the status is applied when it is created,
// if it is a path of IETF Multipath QUIC.
func (d *deferredPath) setStatus(status PathStatus) error {
	if status != PathStatusAvailable && status != PathStatusBackup {
		return fmt.Errorf("invalid path status: %s", status)
	}
	d.mx.Lock()
	path := d.path
	if path == nil {
		defer d.mx.Unlock()
		if d.closed {
			return ErrPathClosed
		}
		d.status = status
		return nil
	}
	d.mx.Unlock()
	return path.SetStatus(status)
}

func (d *deferredPath) close() error {
	d.mx.Lock()
	path := d.path
	if path == nil {
		d.closed = true
		d.mx.Unlock()
		return nil
	}
	d.mx.Unlock()
	return path.Close()
}

// handshakePathID is the ID of the path used for the handshake.
// Paths added with AddPath use IDs starting at 1.
const handshakePathID pathID = 0

// InactivePathConnID returns the connection ID used to answer a PATH_CHALLENGE received on the Transport tr,
// if tr isn't the Transport of the active path. The PATH_RESPONSE is sent from tr, using a connection ID that isn't
// used on any other path (sections 8.2.2 and 9.5 of RFC 9000).
// This is the connection ID of a path added with AddPath that uses tr (the one added first, if multiple paths use tr).
// After the client switched away from the path used for the handshake, PATH_CHALLENGE frames can arrive on the
// Transport used for the handshake, e.g. when the server validates the previous path (section 9.3.3 of RFC 9000).
// They are answered using a new connection ID, since the connection ID used before was retired.
// isInactive is false if tr is the Transport of the active path, or a Transport unknown to the path manager.
// ok is false if no connection ID is available for the path.
func (pm *pathManagerOutgoing) InactivePathConnID(tr *Transport) (_ protocol.ConnectionID, isInactive, ok bool) {
	pm.mx.Lock()
	defer pm.mx.Unlock()

	if tr == pm.activeTransport() {
		return protocol.ConnectionID{}, false, false
	}
	id := invalidPathID
	for pID, p := range pm.paths {
		if p.tr != tr {
			continue
		}
		if id == invalidPathID || pID < id {
			id = pID
		}
	}
	if id == invalidPathID && tr == pm.handshakeTransport {
		id = handshakePathID
	}
	if id == invalidPathID {
		return protocol.ConnectionID{}, false, false
	}
	connID, ok := pm.getConnID(id)
	return connID, true, ok
}

// activeTransport returns the Transport of the active path.
// It must be called with the mutex held.
func (pm *pathManagerOutgoing) activeTransport() *Transport {
	if pm.activePath == handshakePathID {
		return pm.handshakeTransport
	}
	if p, ok := pm.paths[pm.activePath]; ok {
		return p.tr
	}
	return nil
}
