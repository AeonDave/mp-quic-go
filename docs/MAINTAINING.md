# Maintaining mp-quic-go

This module is a fork of [quic-go](https://github.com/quic-go/quic-go) with the module path
`github.com/AeonDave/mp-quic-go`. It is maintained independently, and merges quic-go releases, or commits of its
master branch, from time to time.
This document describes how to do that.

## Overview

The upstream history is merged as is: the quic-go commits keep the module path `github.com/quic-go/quic-go`.
A sync therefore consists of two commits:

1. A mechanical commit on top of the quic-go release, which rewrites the module path.
2. A merge of that commit into the development branch, which resolves the conflicts with the changes made
   by this module.

`scripts/sync-upstream.sh` creates both (see [Syncing with quic-go](#syncing-with-quic-go)). It merges using the last
merged quic-go commit, with the module path rewritten, as the merge base. That commit is named in
`scripts/upstream-commit`, and its mechanical commit in `scripts/upstream-base`.

Each row of the table lists the parent of the sync's mechanical commit, which is the merge base of the next sync:

| quic-go release | Merge base for the next sync            | Mechanical commit | Merge commit |
|-----------------|-----------------------------------------|-------------------|--------------|
| v0.63.0         | 29cb6ff5 (between v0.58.0 and v0.59.0)  | -                 | 8de27086     |
| v0.64.1         | ed905167                                | bf71c28f          | f6acadbc     |
| v0.65.0         | aa265c3f                                | 83a3d86f          | ea78ddb1     |
| v0.66.0         | d08d8667                                | a9d0c403          | 837fe79e     |
| v0.67.0         | a5535ff8                                | cd506cb6          | bb6aa3c3     |
| master 20b2c26e | 20b2c26e                                | 38756a9a          | 9e5c12e1     |

v0.63.0 was merged in Relihan Myburgh's fork, and is in this repository as the single commit 8de27086. Add a row for
every sync.

## Files

The following files are maintained by this module, and conflicts are resolved in favor of this module's version
(taking over relevant upstream changes by hand):

- `README.md`, `SECURITY.md`, `CHANGELOG.md`, `FUZZING.md`, `docs/` and `FIPS140.md` (which describes the packet
  protection of multipath connections in addition to the text of quic-go)
- the multipath code (`multipath*.go`, `multi_socket_manager.go`, the frames of the multipath and address
  advertisement extensions in `internal/wire`, `example/multipath` and their tests)
- the `*_fork.go` and `*_fork_test.go` files (see [Footprint](#footprint))

The quic-go contribution policy and the quic-go issue and pull request templates describe the processes of the
quic-go project. They are not part of this module, and are removed in the merge when quic-go adds or changes them.
All other files, including the CI workflows and the fuzzing scripts, are taken from quic-go, with the module path
rewritten, except for the CI changes that are needed because this repository has none of quic-go's secrets, runners or
storage:

- `clusterfuzz-coverage.yml`, `clusterfuzz-lite-batch.yml`, `clusterfuzz-lite-prune.yml` and `codspeed.yml` (in
  `.github/workflows`) are removed. Remove them again when quic-go changes them.
- `clusterfuzz-lite-pr.yml` runs without corpus storage.
- `build-interop-docker.yml` builds the image, without logging in or pushing.

Most of the core files (`connection.go`, `packet_packer.go`, `internal/ackhandler`,
`internal/handshake`, `internal/wire`, ...) are changed by this module; the sections below describe how.

## Footprint

Every line that this module changes in a quic-go file can conflict in the next sync. `scripts/footprint.sh` counts
those changes: hunks, added and deleted lines of every quic-go `.go` file, compared with the commit in
`scripts/upstream-base`, and the number and size of the files that this module added. Test files are listed, but not
enforced, and generated mocks are not counted. The script measures the tracked files of the work tree (`git add` new
files to include them), or the revision given as an argument.

```sh
scripts/footprint.sh --check    # fails if a file grew beyond scripts/footprint.baseline
scripts/footprint.sh --update   # rewrites the baseline
```

A file fails the check if it has more hunks or more deleted lines than the baseline records, or if it is changed but
not listed. CI runs `--check` (`.github/workflows/footprint.yml`). Run it before and after every sync. A change that
lowers the footprint updates the baseline in the same commit. Before raising the baseline, check whether the new code
can go into a file of this module, leaving a one-line hook in the quic-go file.

New code of this module never goes into a quic-go file, except as a one-line call. Declarations that this module adds
next to the code of `x.go` belong in `x_fork.go` of the same package, and its tests of `x_test.go` in
`x_fork_test.go`. A declaration stays in the quic-go file when moving it would delete more of quic-go's lines, as with
a function that wraps a quic-go body. The additions to `interop/server/main.go` stay in that file as well, because
`interop/Dockerfile` compiles it on its own. Where this document or [COMPLIANCE.md](COMPLIANCE.md) names `x.go`, look
for the declaration in `x_fork.go` as well.

`scripts/upstream-base` changes with each sync. The mechanical commit it names is only reachable through the merge
commit of the sync, so don't squash or rebase a sync.

## Multipath changes to the core files

The multipath code keeps the structure of quic-go, so that upstream changes can be applied to it. Without IETF
Multipath QUIC, path 0 is the only path, and the multipath branches are not taken.

### Access to `Conn.mp`

`Conn.mp` is nil until multipath is negotiated. `maybeNegotiateMultipath` assigns it once, on the run loop and under
`connStateMutex`, when the peer's transport parameters are received, which is before `handshakeCompleteChan` is
closed. Restored 0-RTT transport parameters don't assign it.

The run loop reads it without a lock. Any other goroutine reads it only if one of these applies:

- it holds `connStateMutex` (`ConnectionState`, via `supportsMultipath`);
- it saw `handshakeCompleteChan` closed (`ClosePath`, `SetPathStatus`, `deferredPath.resolve`, and `AddPath` and
  `AddPathFromAddr` after `waitForMultipathNegotiation`);
- the connection didn't advertise multipath, so that it is never assigned (`waitForMultipathNegotiation` returns
  false right away; `advertisedMultipath` is only set while the connection is constructed).

`connection.go` never accesses `Conn.mp`. It uses three functions in `connection_fork.go`:

- `supportsMultipath`: multipath was negotiated. This already applies before the handshake completes.
- `multipathActive`: multipath was negotiated, and the handshake completed (`activateMultipath`). Run loop only.
- `lastReceivedPathID`: the path that the last 1-RTT packet was received on. Run loop only.

They don't take a lock, so the rules above apply to their callers. `ConnectionState` calls `supportsMultipath` while
holding `connStateMutex`; a function that locks the mutex itself would deadlock there.

A `Path` keeps the pointer it got when it was created (`mpPathHandle.mp`).

The fields of `multipathState` belong to the run loop. Other goroutines don't access them: they post an `mpRequest`
(`postRequest`, which takes its own lock), or read the snapshot that `Conn.Paths` returns (`mpPaths`).

### Conn

The fields that this module adds to the `Conn` are in `connExtension` (`connection_fork.go`), which the `Conn` embeds
with one line. Fields of an embedded struct can't be set in a composite literal of the `Conn`, so the constructors and
the tests assign them afterwards, or use `connExtension{...}`. The struct has no exported fields or methods, since they
would become part of the API of the `Conn`. Two of quic-go's own fields have another type: `sentPacketHandler` and
`receivedPacketHandler` use the `Multipath...` types of `internal/ackhandler`.

The following functions call this module's code through hooks. After a conflict in one of them, take quic-go's version
and insert the calls again. The rows of a function are in the order of the calls. "Or return" means that the function
returns at this point, depending on the result of the hook. The table doesn't list changes within a line of quic-go,
such as `c.maxPTO` instead of `c.rttStats.PTO`, additional arguments, or `pathChallenges` instead of `pathChallenge`.
`git diff $(cat scripts/upstream-base) -- connection.go` shows them all.

| Function | Hook | Position |
|---|---|---|
| `newConnection`, `newClientConnection` | `s.initExtension(runner, &w.pathReceiver, clientDestConnID)` (client: `protocol.ConnectionID{}`) | right after `s.connIDManager` is created, before `preSetup` and the use of the token store |
| | `s.extendTransportParameters(params, srcConnID, destConnID, preferredAddr)` (client: `nil`) | after the last change to `params`, before `qlogTransportParameters` |
| | `s.extendPacking()` | after `s.packer` and `s.unpacker` are created |
| `newConnection` | `useTicketFor0RTT(conf.zeroRTTReplayCache)`, `conf.serverPreferredVersions()` | arguments of `NewCryptoSetupServer` |
| `newClientConnection` | `s.config.Versions`, `hasNegotiatedVersion` | arguments of `NewCryptoSetupClient` |
| `preSetup` | `c.allowExtensionFrames()` | after `c.frameParser` is created |
| `run` | `defer c.releaseMultipath()`, `c.primaryPath.CompareAndSwap(...)` | before the timer is created |
| | `c.closeOnTooManyControlFrames()`, or leave the loop | first statement of the loop |
| | `c.handleReceivedPackets()` | instead of both calls of `c.handlePackets()` |
| | `c.multipathActive() && c.destroyOnError(c.handleMultipathEvents(now))`, or leave the loop | after the loss detection timeout, before the keep-alive |
| | `c.destroyOnError(c.handlePreferredAddrTimers(now))`, or leave the loop | after `RemoveRetiredConnIDs`, before the path changes are applied |
| | `pm.ApplyPathChanges(c.connIDManager.HasConnIDForPath)` | the argument delays the switch until a connection ID is available for the path |
| | `newSendingCloseError(err)` | argument of `setCloseError`, if `triggerSending` fails |
| `ConnectionState` | `c.extendConnectionState()` | before `RequireStreamCreditRelease`. `SupportsQUICBitGreasing.Remote` is set with the other `Remote` fields |
| `ConnectionStats` | `rttStats, congestionWindow := c.primaryPathStats()` | first statement. The composite literal uses these variables |
| `maybeResetTimer` | `deadline = c.pathValidationDeadline(deadline)` | after the ACK and loss detection timers, before the check for a blocked connection |
| `switchToNewPath` | `c.primaryPath.Store(...)`, `c.observedAddrPathSwitched(...)` | after `c.mtuDiscoverer.Reset` |
| | `c.restartPreferredAddrValidation(now)` | last statement |
| `handleHandshakeComplete` | `c.setHandshakeComplete(now)`, or return the error | instead of both calls of `SetHandshakeComplete` |
| | `c.maybeStartAutoPaths()` | client: after `applyTransportParameters` |
| | `c.handshakeValidatedClientAddr()` | server: before `QueueHandshakeDone` |
| | `c.maybeAdvertiseLocalAddrs()` | server: after `QueueHandshakeDone` |
| `handleHandshakeConfirmed` | `c.connIDManager.SetHandshakeComplete()` | after `SetHandshakeConfirmed` (the client only changes the connection ID now) |
| | `c.maybeMigrateToPreferredAddr(now)`, `c.maybeStartAutoPaths()` | last statements |
| `handleOnePacket` | `c.receivedDatagram(rp, datagramPayloadChecksum)`, or return `false, nil` | first statement, instead of `c.sentPacketHandler.ReceivedBytes` |
| | `c.parseLongHeaderPacket(p.data)` | instead of `wire.ParsePacket` |
| | `!c.acceptsVersion(hdr)` | instead of comparing the version |
| | `c.processedDatagram(rp, wasProcessed)`, or return the error | after the loop. If it returns an error, it released the buffer |
| `handleShortHeaderPacket` | `mpPathID, newPath, ok := c.receivePath(destConnID, p, countBytes, datagramPayloadChecksum)` | after the connection ID is parsed, before the packet is decrypted. If `ok` is false, return `false, nil` |
| | `c.unpackShortHeader(mpPathID, p)` | instead of `c.unpacker.UnpackShortHeader` |
| | `c.unpackedOnPath(mpPathID, newPath, destConnID, p, pn, datagramPayloadChecksum)` | after the error handling of the decryption, instead of the assignment to `largestRcvdAppData`. If it returns false, return `false, nil` |
| | `local, checkPath := c.isOnOtherPath(p)` | instead of the assignment to `checkPath` |
| | `c.handledOnPath(...)`, or return `true, err` | after `handleUnpackedShortHeaderPacket`, instead of `handlePathChallengeFrame`. `fromPreferredAddr` is determined before the frames are handled, since they might complete the validation of the preferred address |
| | `c.queuePathResponses(mpPathID, pathChallenges)` | before returning because `checkPath` is false |
| | `shouldSwitchPath, err := c.probeClientPath(...)` | instead of `c.pathManager.HandlePacket` and sending the probe packet |
| | `prev, err := c.switchToClientPath(p, local, mpPathID)` | instead of the calls of `SwitchToPath` and of sending the token, before the RTT statistics are reset |
| | `c.logPreviousPath(prev)` | after the `TupleAssigned` event of the active path |
| `handleLongHeaderPacket` | `c.maybeSwitchVersion(hdr.Version)` | after the error handling of the decryption |
| `handleUnpackError` | `c.dropUnexpectedVersion(p, pt, datagramPayloadChecksum)` | `case handshake.ErrUnexpectedVersion`, which returns `false, nil` |
| `handleRetryPacket` | `c.destroyOnInvalidRetry(hdr)`, or return `false` | after the integrity tag was checked |
| `handleUnpackedLongHeaderPacket` | `c.queuePathResponses(0, pathChallenges)` | after `handleFrames` |
| `handleFrames` | `n, handled, err := c.handleUnknownFrame(frameType, data, encLevel)` | after the PADDING frames, before `IsFrameTypeAckEliciting` |
| `handleFrame` | `c.handleExtensionFrame(f, encLevel, destConnID, rcvTime)` | `case` with the frames of the extensions |
| | `HandleImmediateAckFrameForPath(c.lastReceivedPathID())` | instead of `HandleImmediateAckFrame()` |
| `handleCryptoFrame` | `c.receivedCryptoFrame(encLevel)` | first statement |
| `handlePathResponseFrame` | `c.handlePathResponse(f, rcvTime)`, or return the error | first statement |
| `handleAckFrame` | `c.checkAckedPath(frame, frameType, encLevel)`, or return the error | first statement |
| | `!c.ackedOnMultipath(frame.PathID) &&` | condition of the Path MTU update, before the check of `c.mtuDiscoverer` |
| | `return c.cryptoStreamHandler.SetLargest1RTTAckedForPath(...)` | before `SetLargest1RTTAcked`, if `c.supportsMultipath()` |
| `handleCloseError` | `c.replaceWithClosed(e, connClosePacket)` | last statement, instead of `ReplaceWithClosed`. The remote close also applies to a stateless reset |
| `restoreTransportParameters` | `qlogAddressDiscovery(...)`, `qlogInitialMaxPathID(params)` | fields of the `ParametersRestored` event |
| `handleTransportParameters` | `c.checkMultipathTransportParameters(params)`, or return the error | after `checkTransportParameters` |
| | `c.negotiateExtensions(params)`, or return the error | after `SetMaxDatagramFrameSize`, before the parameters are applied |
| `checkVersionInformation` | `c.expectedChosenVersion()` | instead of `c.version`, when comparing the peer's Chosen Version |
| `triggerSending` | `return c.triggerSendingMultipath(now)` | first statement, if `c.multipathActive() && c.handshakeConfirmed` |
| | `c.sendDuePathChallenges(now)`, or return the error | before `SendMode`: probe packets are not congestion controlled |
| `sendPackets` | `c.observedAddrProbeFrame(...)` | frames of the path probe packet |
| | `c.writePathProbe(tr, buf, c.conn.RemoteAddr())` | instead of `tr.WriteTo` |
| `registerPackedShortHeaderPacket` | `c.registerShortHeaderPathPacket(&p, ecn, now)` | first statement. If it returns true, return |
| `sendPackedCoalescedPacket` | `&& !c.registerPathPacket(p, ecn, now)` | condition of the block that registers `packet.shortHdrPacket` |
| | `c.connIDSentPacket(packet.shortHdrPacket)` | instead of `c.connIDManager.SentPacket()` |
| `sendConnectionClose` | `return c.sendMultipathClose(e)` | first statement, if `c.multipathActive()` |

`handleShortHeaderPacket` also counts the received bytes in the two cases that `receivePath` can't handle: when the
connection ID can't be parsed (`countBytes`), and when a packet that would open a new path can't be decrypted
(`newPath`).

`handlePackets` is the same as in quic-go: `handleReceivedPackets` wraps it. In the same way, quic-go's `AddPath` is called
`addSinglePath`, and the exported `AddPath` is in `connection_fork.go`. quic-go's `handlePathChallengeFrame` was removed,
since `handledOnPath` and `probeClientPath` answer the PATH_CHALLENGE frames. Apply changes that quic-go makes to it there.

Hooks that replace quic-go code contain the replaced calls. If quic-go changes that code, change the hook as well:
`primaryPathStats`, `setHandshakeComplete`, `receivedDatagram`, `parseLongHeaderPacket`, `probeClientPath`,
`switchToClientPath`, `replaceWithClosed` and `writePathProbe`.

Five changes in `connection.go` still add more than 3 lines in one place:

| Function | Reason |
|---|---|
| `handleShortHeaderPacket` (`receivePath`, `unpackShortHeader`) | Two hooks that follow each other. They can't be merged: `receivePath` drops packets without an error, while an error of `unpackShortHeader` goes to quic-go's error handling, which also checks for a stateless reset |
| `handleFrames` (`handleUnknownFrame`) | The result changes three local variables (`isAckEliciting`, `isNonProbing`, `data`) and continues the loop, which only the function itself can do |
| `handleAckFrame` (`checkAckedPath`) | The hook has 3 lines. The fourth is the signature above it, which also takes the frame type |
| `checkVersionInformation` (signature) | Not a hook. The parameter is a pointer, and the comment above it explains why the function accepts a missing parameter |
| `ConnectionStats` (RTT statistics) | One changed line for each of the 4 RTT values, which come from the primary path |

Apart from the hooks and two links in comments, the constructors only differ from quic-go in the `preferredAddr`
parameter, the pointer type of `VersionInformation`, the key of the token store, and in calling
`NewMultipathSentPacketHandler` instead of `NewSentPacketHandler`. `initExtension` replaces the callbacks that quic-go
passes to `newConnIDManager`, so that reset tokens are registered with all Transports. `extendPacking` uses the methods
`SetAmplificationBudget`, `Set0RTTVersion` and `AllowGreasedQUICBit` of the `packer` and `unpacker` interfaces, and not
type assertions: if quic-go changes the packer, the hook doesn't compile, instead of failing at run time.

Without IETF Multipath QUIC, sent packets are registered by quic-go's code, using `SentPacket`. If quic-go changes what
`registerPackedShortHeaderPacket` or `sendPackedCoalescedPacket` do for a 1-RTT packet, make the same change to
`registerShortHeaderPathPacket` or `registerPathPacket`. This includes when
`firstAckElicitingPacketAfterIdleSentTime` is set: quic-go considers STREAM frames only for packets that are not
coalesced. The same applies to `sendConnectionClose` and `packPathConnectionClose`.

Removing a call from the table of hooks fails a test of the root package, with two exceptions. Without
`primaryPath.CompareAndSwap` in `run`, the tests only fail with `-race`. No test fails without `maybeStartAutoPaths` in
`handleHandshakeComplete`: it only opens paths once the handshake is confirmed, and `handleHandshakeConfirmed` calls it
again. For a new hook, add a test that fails without it.

### internal/ackhandler

Methods with a quic-go name keep quic-go's signature and refer to path 0. The variant that takes a path is called
`<name>ForPath`. `interfaces.go` is the same as in quic-go. `MultipathSentPacketHandler` (`multipath_interfaces.go`)
embeds `SentPacketHandler` and adds the methods of this module; its mock is generated by
`internal/mocks/mockgen_multipath.go`. The interfaces of the packer (see
[Packer and unpacker](#packer-and-unpacker)) work the same way.

Loss recovery runs one instance of quic-go's `sentPacketHandler` per path, with quic-go's sent packet history and
packet number generator. The `multipathSentPacketHandler` (`multipath_sent_packet_handler.go`) owns these instances
and is what the connection uses, with and without IETF Multipath QUIC (`NewMultipathSentPacketHandler`). Path 0 also
handles the Initial, Handshake and 0-RTT packets. The instances of all other paths have no Initial and Handshake packet
number space (`initialPackets`, `handshakePackets` and `handshakePNs` are nil), and start with
`peerCompletedAddressValidation` set. `ReceivedAck` passes an ACK to the path in the frame's `PathID` (0 for ACK
frames).

A change of quic-go to loss recovery is merged into `sent_packet_handler.go` and applies to every path. The file only
differs from quic-go's in the field `hooks` and these calls, which do nothing if `hooks` is nil:

| Call | Where | Used for |
|---|---|---|
| `hooks.packetNewlyAcked` | `detectAndRemoveAckedPackets`, after the `ignorePacketsBelow` callback | the callback for the PATH_ACK frames in the packet, and the persistent congestion detector, which must know the acknowledged packets before losses are detected |
| `hooks.packetAcked` | `receivedAck`, first call in the loop over the acknowledged packets | the packet observer |
| `hooks.packetLost` | `detectLostPathProbes`, before the frames are declared lost | the packet observer |
| `hooks.packetLost` | `detectLostPackets`, after `hist.DeclareLost` | the packet observer and the persistent congestion detector |
| `hooks.lossDetectionDone` | last statement of `detectLostPackets` | detecting persistent congestion, and the expired path probe packets of all paths |

`packet.go` has the field `pathAcks` (the PATH_ACK frames in the packet), which `getPacket` resets.

After merging a change of `sent_packet_handler.go`, check:

- `multipath_sent_path.go`, which contains the code that depends on how the `sentPacketHandler` works internally
  (`multipath_sent_packet_handler.go` only reads and sets some of its fields).
  `abandon` and `declareOutstandingLost` declare packets lost, `packetDistance` computes the packet threshold like
  `detectLostPackets`, and `newAdditionalSentPath` creates the state of a path that never had a handshake.
- the rules for state that quic-go keeps once per connection, and that the paths share. The
  `multipathSentPacketHandler` is responsible for them:

| State | Rule |
|---|---|
| `handshakeConfirmed` | set on path 0 by `DropPackets`, and copied to all paths then, and to every path created later |
| `peerCompletedAddressValidation` | belongs to path 0. On a client, a 1-RTT ACK for any path sets it |
| `peerAddressValidated`, `bytesReceived`, `bytesSent` | the anti-amplification limit applies per path. On path 0, it is the limit of the handshake |
| `alarm` | every path has its own. `updateAlarm` recomputes all of them and selects the earliest; `OnLossDetectionTimeout` handles the path it belongs to |
| max_ack_delay in `rttStats` | copied from path 0 when a path is created |
| `connStats` | shared. `CongestionWindow` is written by every path; `reportCongestionWindow` restores the window of the primary path (`SetPrimaryPath`) afterwards |
| `ackFrequency` | of path 0, with the smallest threshold of all paths |
| `qlogger` | the `pathRecorder` adds the path ID to `packet_lost` events, and drops the events of other paths that don't name a path. Timer events are logged by `updateAlarm` |

If quic-go adds a field that is not about a single packet number space, decide which of these rules it needs. The
history of path 0 also contains the Initial and Handshake packets: code for the packets of a path uses
`appDataHistory`.

Methods of the `multipathSentPacketHandler` that quic-go doesn't have:

- the methods for paths: `AddPath`, `AbandonPath`, `RemovePath`, `SetPathAddressValidated`, the `...ForPath`
  variants of existing methods, `NextProbePath`, `MaxPTO`, `AmplificationBudgetForPath`, `OutstandingPackets`,
  `DeclareOutstandingLost`, `PathCongestionState`, `GetPathRTTStats`, `CanSendPathProbe` and `ECNModeForPath`.
  `SentPacketForPath` also takes the PATH_ACK frames contained in the packet.
- the congestion window of the primary path (`SetPrimaryPath`), which `Conn.ConnectionStats` returns.
- the packet observer (`PacketObserver`, `PacketEvent`) and the congestion control factory, used by the multipath
  controllers and the OLIA congestion controller. Without IETF Multipath QUIC, the calls go to path 0.

Other files:

- `multipath_packet.go`: `PathAck`, `PacketEvent` and `PacketObserver`.
- `persistent_congestion.go`: see [below](#persistent-congestion).
- `received_packet_handler.go` is the same as in quic-go. `MultipathReceivedPacketHandler`
  (`multipath_received_packet_handler.go`) embeds quic-go's `ReceivedPacketHandler`, which tracks the packets of path
  0, and has one of quic-go's trackers for every other path (`paths`, with their IDs in `pathIDs`). `closedPaths` are
  the removed paths, whose packets are ignored. An abandoned path acknowledges every packet right away
  (`receivedPath.abandoned`).
  The wrapper redefines the methods of quic-go that need to know about paths, even if they are called for path 0:
  `ReceivedPacket` and `IsPotentiallyDuplicate` (abandoned and removed paths), `GetAckFrame` (PATH_ACK frames),
  `GetAlarmTimeout` and `HandleAckFrequencyFrame` (all paths). When quic-go adds a method to its handler or changes
  one, check whether the wrapper needs to redefine it. Nothing fails to compile if it is missing: the method of the
  embedded handler is used, and only sees path 0.
- `received_packet_tracker.go`: the only changes are those to `GetAckFrame` and `IgnoreBelow`, which fix ACK frames
  without ACK ranges (see [Changes for standards compliance](#changes-for-standards-compliance)).
- ACK frequency (not enabled yet in quic-go, see `enableAckFrequency`): ACK_FREQUENCY frames don't name a path. The
  `MultipathReceivedPacketHandler` applies them to the trackers of all paths, and new trackers start with the values of
  path 0 (`newTracker`, which copies every field that quic-go's `HandleAckFrequencyFrame` sets).
  `HandleImmediateAckFrameForPath` takes the path ID that the frame was received on. `GetAckFrequencyFrame` requests
  the smallest `AckElicitingThreshold` of all paths.
- `ecn.go`: every path has its own `ecnTracker`. quic-go's `MigratedPath` starts ECN validation again after the path
  migrated, once the old network path drained.
- `ack_eliciting.go`: PATH_ACK frames are not ack-eliciting, and frames that implement `AckEliciting() bool` (the raw
  frames of `Conn.QueueRawFrame`) decide themselves.
- The other files (`received_packet_history.go`, `sent_packet_history.go`, `lost_packet_tracker.go`,
  `packet_number_generator.go`, ...) are those of quic-go.

The tests of quic-go keep their calls and mock expectations. `sent_packet_handler_test.go` and
`sent_packet_history_test.go` use quic-go's `NewSentPacketHandler`, without the hooks. Tests added by this module are in
`*_multipath_test.go`, `multipath_*_test.go`, `*_fork_test.go` and `*persistent_congestion_test.go`, except for a few
cases next to quic-go's in `ack_eliciting_test.go` and `received_packet_history_test.go`.
`multipath_single_path_test.go` tests the additions for connections with a single path. The multipath tests access the
state of the handler through `multipath_helpers_test.go`.

When the per-path instances of the `sentPacketHandler` replaced this module's own handler, a differential test
compared both with random operations. It was removed afterwards. Commit 8c75708c is the last one that has it:
`internal/ackdiff` (the test), `internal/ackold` (the previous handler) and `internal/ackhandler/harness_skip.go`. For
another large change to loss recovery, restore the test from there, and freeze the current handler as the reference.

### Packer and unpacker

The methods of quic-go's `packer` and `unpacker` interfaces keep quic-go's signature, and work on path 0. The methods
that take a path are in `pathPacker` and `pathUnpacker`, which these interfaces embed. They are declared in
`packet_packer_fork.go` and `packet_unpacker_fork.go`. `packetNumberManager` and `ackFrameSource` embed an interface
from `packet_packer_fork.go` as well.

quic-go's code in `packet_packer.go` doesn't know which path it packs a packet for. `EnableMultipath` replaces its
sources of the 1-RTT sealer, the packet numbers, the ACK frames and the connection ID by the adapters in `packerPaths`.
The `...ForPath` methods select the path, call quic-go's method, and select path 0 again before they return.
The selected path only applies once the 1-RTT sealer was requested: the long header packets of the same datagram
belong to path 0. Connections that don't use multipath don't have the adapters. Code outside of
`packet_packer_fork.go` must only use the methods of `pathPacker`, and not rely on how a path is selected.

The adapters cost about 43 ns per packet on connections that use multipath, which was accepted in exchange for keeping
quic-go's code.

The remaining changes to `packet_packer.go` are calls to functions in `packet_packer_fork.go`:

- `composeAckOnlyPacket`, `hasPathFrames` and `appendPathFrames` add the PATH_ACK frames of other paths, the frames
  bound to a path and OBSERVED_ADDRESS frames. `ownAck` and `appendAcks` separate the ACK of the packet's path from
  the PATH_ACK frames of other paths. If there is no ACK for the packet's path, `payload.ack` is the first of the
  other ones, so that quic-go's checks for `pl.ack == nil` are still correct.
- `pathValidationPadding` is the padding of packets with PATH_CHALLENGE and PATH_RESPONSE frames.
- `hasSpaceForPing` checks that the PING added to every 20th ACK-only packet fits.
- `finishHeader` checks for the largest packet number, and greases the QUIC Bit.
- `get0RTTVersion` is the version of 0-RTT packets, which `appendLongHeaderPacket` takes from the header.

### Connection migration

`path_manager.go`, the path manager of RFC 9000 connection migration, is quic-go's file, with these changes
(see [CONNECTION_MIGRATION.md](CONNECTION_MIGRATION.md)):

- Paths are identified by the local address as well (`path.local`), for the server's preferred address (see below).
  `HandlePacket` and `SwitchToPath` are quic-go's methods, and call `HandlePacketOnLocalAddr` and
  `SwitchToPathOnLocalAddr` with the invalid address. The same applies to `GetOrCreatePath` and
  `GetOrCreatePathOnLocalAddr`. Changes of quic-go to these methods go to the `...OnLocalAddr` variants. `HandlePacketOnLocalAddr` also takes the packet info, which is used to send to the path.
- The anti-amplification limit and the second path validation (section 8.2.1): `AddrValidated`,
  `ChallengeNotExpanded`, `PopDueChallenge` and the fields `addrValidated`, `sentChallenge.notExpanded` and
  `challengeDue`.
  `HandlePathResponseFrame` only validates the path once a PATH_CHALLENGE in a datagram of 1200 bytes was answered.
- The validation of the previous path after a migration (section 9.3.3): `AddPreviousPath`. If its PATH_CHALLENGE is
  lost, that path is removed (`path.previous`). Like in quic-go, all other paths are kept.
- PATH_CHALLENGE retries (section 8.2.1): as in quic-go, a packet received on a path that is not validated triggers
  another PATH_CHALLENGE, with exponential backoff. quic-go starts at 100 ms. Here, the backoff starts at the PTO,
  since the timer must not be more aggressive than that (section 9.4): `newPathManager` takes a function that returns
  the PTO. The PATH_CHALLENGE frames sent on a path are stored as `pathChallenges`, which the `tupleManager`
  (see below) uses as well.

In `connection_fork.go`, the server answers every PATH_CHALLENGE frame of a packet (`probeClientPath`),
limits the probe packets by the anti-amplification limit (`sendPathProbe`), sends the due PATH_CHALLENGE frames
(`sendDuePathChallenges`, called by `triggerSending`), and switches to the connection ID of the new path
(`switchToClientPath`, `UseConnIDForPath`). Probe packets that only contain PATH_RESPONSE frames are not sent if the outstanding path probe
packets fill the congestion window (`canSendPathProbeFrames`, `MultipathSentPacketHandler.CanSendPathProbe`); the client's
`respondOnProbedPath` and `respondOnPreferredAddrPath` have the same limit. `queuePathResponses` and
`pathResponseFrames` answer up to `maxPathResponsesPerPacket` PATH_CHALLENGE frames of a packet, and the framer packs
the PATH_RESPONSE frames sent in response to a packet into a single packet (quic-go: one PATH_RESPONSE frame per
packet). `PackPathProbe` is `PackPathProbePacket` with a maximum packet size. The packer expands 1-RTT packets with
PATH_CHALLENGE or PATH_RESPONSE frames to 1200 bytes (`pathValidationPadding`).

`path_manager_outgoing.go`, the client's path manager, is quic-go's file, with two additions: `InactivePathConnID`
returns the connection ID of the path that a PATH_CHALLENGE received on a `Transport` is answered on
(`respondOnProbedPath`; the `Transport` records itself in `receivedPacket.transport`), and `ApplyPathChanges` takes a
function that delays the switch until a connection ID is available for the path (`connIDManager.HasConnIDForPath`).
`switchToNewPath` passes on to `MigratedPath` whether ECN can be used on the new connection.

With IETF Multipath QUIC, a server validates the 4-tuples of each path with a `tupleManager`
(`multipath_tuple_manager.go`), which is derived from the path manager. When quic-go changes the path manager, check
whether the change applies to the tuple manager as well. Unlike the path manager, it also evicts a 4-tuple that no
packet was received from for `pathTimeout` when no connection ID of the path is left for a new 4-tuple: retiring its
connection ID makes the client provide a new one.

quic-go registers a `pathReceiver` on every `Transport` of a connection, and queues the packets in a
`receivedPacketQueue` together with the `pathReceiver` they were received by. Here, `connRunners` maps every
`Transport` to a `packetHandler` instead, since the Transports of the server's preferred address register a
`preferredAddrPacketHandler`.

The TupleIDs of the qlog (`qlog.TupleAssigned`, and the `Tuple` of packets) are assigned in `connection_logging.go`:
`activeTupleID` for sent packets, `receivedTupleID` for received packets, and `multipathProbeTupleID` for the 4-tuples
of a `tupleManager` (`tupleManager.TupleID`). `qlog.RedactIPs` needs to handle every event and frame that contains an
address, including the frames of the extensions (`redactFrames`).

New paths, and paths after a migration, start with `Config.newPathPacketSize` (1200 bytes, unless
`Config.InitialPacketSize` is set), as quic-go does after a migration. `Config.InitialPacketSize` is 0 if the
application didn't set it: use `Config.initialPacketSize` for the packet size of the handshake.

### Server's preferred address

The server's preferred address (section 9.6 of RFC 9000, [PREFERRED_ADDRESS.md](PREFERRED_ADDRESS.md)) is
implemented in `preferred_address.go`. It changes these core files:

- `transport.go` and `server.go`: `Transport.PreferredAddress`, validated in `createServer`. `newServer`, the
  `newConn` function of the server and `newConnection` take the `*serverPreferredAddr` (nil without a preferred
  address) as an additional parameter. Calls added by quic-go need it.
- `send_conn.go`: the local address of a `sconn` is part of the `remoteAddrInfo`, and follows the packet info passed to
  `ChangeRemoteAddr`. A connection that sends from multiple sockets (`preferredAddrConn`) selects the local address
  (`localAddrSelector`).
- `conn_id_generator.go`: `IssuePreferredAddressConnID` issues the connection ID with sequence number 1.
- `conn_id_manager.go`: `AddFromPreferredAddressForPath` keeps that connection ID for the client's migration.
- `connection.go`: the server distinguishes the path from the preferred address (`isOnOtherPath`), and drops
  packets received on the original address after the migration (`unpackedOnPath`). The client's migration is driven by
  `handlePreferredAddrTimers` (run loop, see also `pathValidationDeadline`), `handlePathResponse` and
  `handleHandshakeConfirmed`. `addSinglePath` allows migration after the client migrated to the preferred address,
  even if the server sent `disable_active_migration`.

## Control frames and retransmissions

quic-go v0.67.0 removed the framer's generic queue for control frames and the retransmission queue: every frame type is
queued, and queued again when it is lost, by the type that owns its state. This module adds to that:

- `framer.go`: `QueueControlFrame` and `QueueControlFrameWithHandler` are kept for the frames of the extensions and of
  `Conn.QueueRawFrame`. Without a handler, a lost frame is queued again. The number of queued frames is still limited
  (`QueuedTooManyControlFrames`).
- `framer.go`: `HasRetransmission` says if a lost control frame is queued. The reinjection policy only selects a path
  while this is the case. For the frames queued by their stream (STOP_SENDING, MAX_STREAM_DATA and
  STREAM_DATA_BLOCKED), it asks the streams (`hasLostControlFrame`). Lost STREAM and RESET_STREAM frames are not
  included. Lost control frames are packed before DATAGRAM frames, on every path.
- `conn_id_manager.go` and `conn_id_generator.go`: with IETF Multipath QUIC, the queued frames are
  PATH_NEW_CONNECTION_ID and PATH_RETIRE_CONNECTION_ID frames. Every path has its own `connIDManager`, and therefore
  its own queue and its own limit of unacknowledged frames (`maxRetiredConnIDs`). `pathConnIDManagers` implements the
  framer's `retireConnIDFrameGetter` for all paths. The limit of retired connection IDs that are kept until they expire
  (`limitConnIDsToRetire`) applies per path as well.

## Congestion control

`Config.CongestionControl` (NewReno or Prague) applies to every path, unless `Config.MultipathCongestionControl`
selects a coupled controller. The `ecnTracker` of a path only uses ECT(1) if the controller of the path is Prague. When
a coupled controller replaces the controller of path 0 after the handshake, its `ecnTracker` is replaced as well
(`replaceController`).

## Persistent congestion

Persistent congestion (section 7.6 of RFC 9002, [LOSS_RECOVERY.md](LOSS_RECOVERY.md)) applies to all connections:

- `internal/congestion`: `SendAlgorithm.OnPersistentCongestion`, implemented by the `renoSender` (and by
  `OLIACongestionControl`). It resets quic-go's state for undoing window reductions after a spurious loss.
  `OnSpuriousLoss` doesn't do anything in `OLIACongestionControl`.
- `internal/ackhandler/persistent_congestion.go`: the `persistentCongestionDetector` of a path. It keeps the packet
  numbers acknowledged since the first packet in the history, the packets declared lost since the last detection, and
  the packets whose frames were retransmitted in a PTO probe packet (`packetProbed`). quic-go removes the latter from
  its history, but their loss can still establish persistent congestion. A migration or a Retry doesn't reset this
  state: only packets sent after the first RTT sample count, and the next sample is taken after either of them.
- `internal/ackhandler/multipath_sent_path.go`: `detectPersistentCongestion` runs after every loss detection
  (`hooks.lossDetectionDone`). It declares probed packets lost with the thresholds of `detectLostPackets`, and takes
  the time of the first RTT sample.

An ACK for a packet that was already declared lost doesn't prevent persistent congestion.

When quic-go changes the thresholds in `detectLostPackets`, change `detectPersistentCongestion` and
`packetDistance` as well. If quic-go implements persistent congestion, use quic-go's code and remove the detector.

## Changes for standards compliance

[COMPLIANCE.md](COMPLIANCE.md) maps every MUST statement of the implemented RFCs and drafts to the code. Where quic-go
didn't meet a requirement, this module changed quic-go's code. When merging a quic-go release, keep these changes, and
replace them with quic-go's code if quic-go fixes the same problem:

- `conn_id_generator.go`: `generateUnusedConnID` generates connection IDs until it finds one that the connection
  and the connection's Transports don't use (RFC 9000, sections 5.1 and 10.3.2). `server.go` (the server's connection
  ID) and `transport.go` (`doDial`, `AddWithConnID`) use it as well. `newConnIDGenerator` replaces the built-in
  generator by a `connIDPermutation` (`conn_id_permutation.go`) for every connection, so that a connection never
  issues a connection ID twice, and never issues its initial connection IDs (`initialConnIDs`).
- `internal/handshake`: session tickets contain an ID, the issue time, the cipher suite and the application protocol
  (ALPN) (`sessionTicket`, revision 9); `handleSessionTicket` only accepts 0-RTT if the cipher suite and the
  application protocol didn't change (RFC 8446, section 4.2.10), and only once per ticket, using the
  `ZeroRTTReplayCache` (`zero_rtt_replay.go`) passed to `NewCryptoSetupServer` (RFC 9001, section 9.2). `transport.go`
  (`createServer`) creates the default cache, `server.go` passes it on to the configs returned by `GetConfigForClient`.
- `internal/ackhandler/received_packet_tracker.go`: no ACK frame is generated when all packets were removed from the
  history (`GetAckFrame`, `IgnoreBelow`); quic-go v0.63.0 panics in `AckFrame.Length`. This also affects connections
  that don't use multipath, so both changes are candidates for a pull request to quic-go
  (test: `TestAppDataReceivedPacketTrackerIgnoreBelowReorderedPacket`).
- `closed_conn.go`: the CONNECTION_CLOSE packets of a closed connection are limited to 3 times the bytes received,
  per address (section 10.2.1). `ReplaceWithClosed` passes the packet size.
- `stateless_reset.go` and `transport.go`: the Transport stores the stateless reset tokens as HMAC values
  (`resetTokenMap`), and also checks long header packets (`maybeHandleStatelessReset`); `conn_id_manager.go`
  compares tokens in constant time; `connection.go` checks long header packets that couldn't be processed
  (`processedDatagram`) (section 10.3).
- `connection.go`: the run loop closes the connection without sending when the packer returns `errPacketNumbersExhausted` or
  `handshake.ErrConfidentialityLimitReached` (`newSendingCloseError`).
- `packet_packer_fork.go`: `errPacketNumbersExhausted` (section 12.3). `internal/handshake/updatable_aead.go`: the
  confidentiality limit (`ConfidentialityLimitReached`, RFC 9001, section 6.6), checked by `Get1RTTSealer`.
- `internal/handshake`: `checkPostHandshakeMessages` (post-handshake CertificateRequest and max_early_data_size,
  RFC 9001, sections 4.4 and 4.6.1); `negotiateVersionFromClientHello` reads the first ClientHello of every
  connection, and rejects a legacy_session_id (section 8.4).
- `internal/wire/frame_parser.go`: DATAGRAM frames without support are a PROTOCOL_VIOLATION (RFC 9221).
  `ResetStreamFrame.IsResetStreamAt` records the frame type for `receive_stream.go`.
- `http3`: `Stream.Close` resets a stream whose last frame is still incomplete after a failed write
  (`Stream.incompleteFrame`; quic-go only does this for DATA frames), an informational response header that
  was only written partially is completed first (`responseWriter.informationalBuf`), the
  Content-Length check of short bodies (`body.Read`: as in quic-go, the error is `io.ErrUnexpectedEOF`; here, a short
  response also resets the stream), oversized trailers reset the stream with H3_EXCESSIVE_LOAD (`Stream.readTrailer`),
  `checkUniStreams`,
  `rawConn.sendDatagram` waits for the SETTINGS, and the client retries 0-RTT requests rejected with 425.
  `checkFieldSection` rewrites a non-zero Delta Base to 0 for the qpack decoder (RFC 9204, section 4.5.1.2).
- The HTTP/3 control stream, SETTINGS, push frame and QPACK stream rules of the earlier fixes (see the changelog).

Update COMPLIANCE.md when a change affects a requirement: the tables are maintained by hand. Keep the function
and test names in it valid; a renamed function is easy to miss.

## Rewriting the module path

`scripts/sync-upstream.sh` applies these rules to the quic-go commits:

- In `.go` files, the root `go.mod` and `.golangci.yml`, `github.com/quic-go/quic-go` is rewritten, except in links
  (`https://github.com/quic-go/quic-go/...`), so that references to quic-go issues, pull requests and wiki pages keep
  working.
- Imports of the root package are named `quic`, since the last element of the import path (`mp-quic-go`) differs
  from the package name. goimports requires the explicit name.
- `gofmt` sorts the imports again, since the import paths sort differently.
- `integrationtests/upstream` is not rewritten: it tests against the real quic-go.

Other files that name the module path (the CI workflows, the `go.mod` files of the integration tests, the Dockerfile
of the interop tests, the fuzzing scripts) were changed by hand. A merge keeps those changes, but a module path that
quic-go adds to such a file needs to be rewritten in the merge commit.

The mechanical commits up to 38756a9a followed different rules: they also rewrote the links, and didn't name the
imports of the root package. Both were corrected afterwards, so against 38756a9a these corrections count as changes to
quic-go files. Expect the footprint to drop with the first sync done with the script: when the script was added, 91
quic-go non-test files differed from 38756a9a, and 73 from 20b2c26e rewritten by the current rules. Until that sync, the script notes that the rules changed since 38756a9a.

To backport a single quic-go commit between syncs:

```sh
git format-patch -1 --stdout <commit> |
  perl -pe 's{(?<!://)github\.com/quic-go/quic-go(?![\w-])}{github.com/AeonDave/mp-quic-go}g' |
  git am -3
```

If the commit adds imports of the root package, name them `quic` and run `gofmt` afterwards.

Note backported fixes in `CHANGELOG.md` with the quic-go pull request number, so that the upstream version can be
used when the release containing the fix is merged.

## Syncing with quic-go

The script needs git 2.40 or later, perl, gofmt and a clean work tree. It runs on Linux and in Git Bash. Add the
remote once, then run the script on the branch that receives the sync, with a release tag, `upstream/master` or a
commit hash:

```sh
git remote add upstream https://github.com/quic-go/quic-go
git switch next
scripts/sync-upstream.sh vX.Y.Z
```

It rewrites the last merged and the new quic-go commit by the rules above, commits the second tree as the mechanical
commit (with the quic-go commit as its parent), and merges it into `HEAD`, with the first tree as the merge base. The
result is left in the index and the work tree, with `MERGE_HEAD` set, and `scripts/upstream-base` and
`scripts/upstream-commit` updated. The script fetches only from the `upstream` remote, doesn't add quic-go's tags to
this repository (which has its own), and never pushes. `git merge --abort` undoes the merge.

For a release, check that the commit in `scripts/upstream-commit` is the one that
`git ls-remote upstream 'refs/tags/vX.Y.Z^{}'` prints. Then:

1. Resolve the conflicts. Read the messages of git that the script prints as well: some conflicts leave no unmerged
   file, for example when quic-go splits a directory to which this module added files, and `git commit` doesn't stop
   for them. Files that this module removed (see [Files](#files)) stay removed when quic-go changes them,
   and files that quic-go deleted are deleted unless this module's changes to them are still needed. For code:
   - Keep the multipath behavior, and adapt it to the upstream changes. Upstream changes that don't conflict can
     still break the multipath code, so read the quic-go release notes and the diff of the core files
     (`connection.go`, `packet_packer.go`, `framer.go`, `send_queue.go`, `send_conn.go`,
     `internal/ackhandler`, `internal/wire`).
   - If `internal/ackhandler/received_packet_handler.go` changed, check that `MultipathReceivedPacketHandler` still
     redefines every method that needs to know about paths (see [internal/ackhandler](#internalackhandler)).
   - If `packet_packer.go` changed, check that every function that packs a 1-RTT packet for a `...ForPath` method still
     requests the 1-RTT sealer before it peeks the packet number, and before it asks for the connection ID and the ACK
     frame, and that long header packets are built before that request. The adapters of the packer rely on this order
     (see [Packer and unpacker](#packer-and-unpacker)). quic-go's `PackPathProbePacket` peeks the packet number first,
     which is fine since it only packs packets for path 0. `TestPackMultipath*`, `TestPathPackerCursorDoesNotLeak` and
     `TestPackSinglePathGolden` fail if it changes for the existing functions. A new function needs a `...ForPath`
     method and a test.
   - Use the upstream version of fixes that were backported, and remove duplicate code that git merged twice.
     A useful check is to compare this module's changes to the merge base before and after the merge, file by
     file.
   - Update `go.mod`: use the upstream Go version and dependency versions, unless this module needs a newer one.
2. Look for module paths that the merge added to other files, and rewrite them:
   `git diff --cached -U0 | grep -E '^\+.*github\.com/quic-go/quic-go'`.
3. Run the checks below, and fix the problems they find. Changes that are needed to make the merged tree build and
   pass the tests belong to the merge commit. Unrelated fixes are separate commits after the merge.
4. Commit the merge with `git commit`, with the subject `merge quic-go vX.Y.Z`, and describe how the conflicts were
   resolved.
5. Run `scripts/footprint.sh --check`, review the files it reports, and commit the result of
   `scripts/footprint.sh --update`.
6. Update the upstream base in `README.md` and `CHANGELOG.md`, and add a row to the table above.

## Checks

Before committing the merge:

```sh
go build ./...
go vet ./...
go test -count=1 ./...
go test -race -count=1 . ./internal/ackhandler ./internal/wire ./internal/handshake ./http3
golangci-lint run ./...
for os in windows darwin freebsd openbsd solaris; do GOOS=$os golangci-lint run ./...; done
(cd integrationtests/fips && go mod tidy -diff && go test ./...)
(cd integrationtests/upstream && go mod tidy -diff && go test ./...)
(cd integrationtests/gomodvendor && go mod tidy -diff)
go mod tidy -diff
go list ./... | grep -v '/internal/ackhandler$' | xargs go fix -diff
go fix -diff -slicesbackward=false ./internal/ackhandler
.github/workflows/go-generate.sh
go tool gcassert ./...
scripts/footprint.sh --check
scripts/test.sh
```

`TestFrameParserAllocs` is skipped under the race detector, since the race instrumentation allocates.

`integrationtests/upstream` runs mp-quic-go against the upstream release that it is based on. Update the
`github.com/quic-go/quic-go` version in its `go.mod` to vX.Y.Z. After a sync with the master branch, it stays at
the last release.

The multipath tests of `integrationtests/self` (`multipath_test.go`, and `multipath_linux_test.go` using
127.0.0.2) transfer data over two paths with packet loss, key updates, path abandonment and NAT rebinding. Also run
the picoquic interop tests, which need Docker (see [interop/multipath/README.md](../interop/multipath/README.md)):

```sh
go test -tags picoquic -count=1 ./interop/multipath/...
```

## Conformance tests

Before a release, and after merging a quic-go release, run the conformance tests below, and update the results in
[COMPLIANCE.md](COMPLIANCE.md#conformance-tests). On shared hosts, run them through the host's CPU policy tool.

### QUIC interop runner

The [QUIC interop runner](https://github.com/quic-interop/quic-interop-runner) tests the endpoints in
`interop/client` and `interop/server` against other implementations. Build the image from the repository (the
Dockerfile reads the commit with `git`, so build from a checkout):

```sh
docker build -f interop/Dockerfile -t mp-quic-go-interop:latest .
```

Add the implementation to the runner's `implementations_quic.json`:

```json
"mp-quic-go": {"image": "mp-quic-go-interop:latest", "url": "https://github.com/AeonDave/mp-quic-go", "role": "both"}
```

Then run all test cases against the other implementations in both roles, and against upstream quic-go for
comparison:

```sh
python3 run.py -d -s mp-quic-go -c mp-quic-go,quic-go,ngtcp2,quiche,picoquic,msquic
python3 run.py -d -s quic-go,ngtcp2,quiche,picoquic,msquic -c mp-quic-go
```

The runner needs Docker with IPv6 and the ns-3 network simulator image. On hosts where the simulator can't forward
traffic between the Docker networks (for example with `br_netfilter` and the raw table rules of Docker 29), the
results in COMPLIANCE.md describe the single-bridge setup that was used instead. Compare failures with the public
results at https://interop.seemann.io: run the same pair with upstream quic-go in place of mp-quic-go.

### h3spec

[h3spec](https://github.com/kazu-yamamoto/h3spec) checks the HTTP/3 and QUIC error handling of a server:

```sh
go build -o server ./example
./server -bind 127.0.0.1:4433 -cert cert.pem -key key.pem &
h3spec 127.0.0.1 4433 -n
```

The 0-RTT test case only runs against a server that accepts 0-RTT (`http3.Server` with `quic.Config.Allow0RTT`).

### Multipath interoperability

The picoquic tests above cover IETF Multipath QUIC, QUIC version 2, the preferred address, address discovery,
greasing the QUIC Bit and RESET_STREAM_AT, in both roles. picoquic's public server (`test.privateoctopus.com:4433`)
negotiates multipath as well: open a second path from another local address or port, and check that data arrives on
both paths (`Conn.Paths`), that `PATH_STATUS_BACKUP` moves the data to the other path, and that `PATH_ABANDON`
is answered.

Mixed versions: run a transfer between a client and a server built from this version and from the previous release
(in both roles). Peers of v0.2.x don't negotiate multipath with this version, and the connection must work on a
single path.

### Fuzzing

The fuzz targets are native Go fuzz tests:

```sh
go test -run '^FuzzFrames$' -fuzz '^FuzzFrames$' -fuzztime=5m ./internal/wire
```

The targets are `FuzzFrames`, `FuzzHeaderParser` and `FuzzTransportParameters` (`internal/wire`), `FuzzHandshake`
and `FuzzClientHelloTransportParameters` (`internal/handshake`), `FuzzFrameParser`, `FuzzHeaderParsing`,
`FuzzCheckFieldSection` and `FuzzParsePriority` (`http3`), `FuzzFrameSorter` and `FuzzFindSNI` (root package), and
`FuzzEncoder` (`qlogwriter/jsontext`). Commit the inputs of crashes found as regression tests (`testdata/fuzz`).
[FUZZING.md](../FUZZING.md) describes the ClusterFuzzLite setup.
