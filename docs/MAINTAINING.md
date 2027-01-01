# Maintaining mp-quic-go

This module is a fork of [quic-go](https://github.com/quic-go/quic-go) with the module path
`github.com/AeonDave/mp-quic-go`. It is maintained independently, and merges quic-go's releases or master branch from
time to time. This document describes:

- [how to merge quic-go](#syncing-with-quic-go), with a [checklist](#merge-checklist)
- [which files carry hooks](#files-and-hooks), and where the code behind them lives
- [the changes to quic-go that are not about multipath](#changes-that-are-not-about-multipath), and when they can be
  dropped
- [the checks](#checks), the [conformance tests](#conformance-tests) and [how to release a version](#releases)

The rule behind all of it: quic-go's files stay as close to quic-go as possible. They contain one-line calls (hooks),
and the code behind them is in files that only exist in this module.

## Syncing with quic-go

quic-go's commits are merged as they are, with the module path `github.com/quic-go/quic-go`. A sync creates two commits:

1. a mechanical commit on top of the quic-go commit, which rewrites the module path
2. a merge of the mechanical commit, which resolves the conflicts with this module's changes

`scripts/sync-upstream.sh` prepares both. It uses the last merged quic-go commit (`scripts/upstream-commit`), rewritten
by the same rules, as the merge base. `scripts/upstream-base` names the mechanical commit of the last sync, which
`scripts/footprint.sh` compares with. It is only reachable through the merge commit, so never squash or rebase a sync.

The script needs git 2.40 or later, perl, gofmt and a clean work tree, and runs on Linux and in Git Bash.

### Steps

1. Add the remote (once), and create a branch for the sync:

   ```sh
   git remote add upstream https://github.com/quic-go/quic-go
   git switch -c sync-quic-go master
   ```

2. Run the script with `upstream/master`, a release tag or a commit hash. It fetches from `upstream` if necessary,
   doesn't add quic-go's tags to this repository (which has its own), and never pushes.

   ```sh
   scripts/sync-upstream.sh upstream/master
   ```

   The merge is now in the index and the work tree. `git merge --abort` undoes it. For a release, compare
   `scripts/upstream-commit` with the output of `git ls-remote upstream 'refs/tags/vX.Y.Z^{}'`.
3. Resolve the conflicts, using the [merge checklist](#merge-checklist), and `git add` the files. Also read the messages
   of git that the script prints: some conflicts leave no unmerged file, e.g. if quic-go splits a directory to which
   this module added files, and `git commit` doesn't stop for them.
4. Rewrite the module paths that the merge added to files that the script doesn't rewrite:

   ```sh
   git diff --cached -U0 | grep -E '^\+.*github\.com/quic-go/quic-go'
   ```

5. Run the [checks](#checks). Changes that are needed to build the merged tree and to pass the tests belong to the
   merge commit. Other fixes are separate commits after the merge.
6. Run `scripts/footprint.sh --check`, look at the files it reports, and then run `scripts/footprint.sh --update`.
7. Update the quic-go version in `README.md` and `CHANGELOG.md`, describe there what changes for users, and add a row
   to the [table of syncs](#previous-syncs).
8. `git add` these files, and `git commit`. The script prepared the subject (`merge quic-go vX.Y.Z`). Describe in the
   body how the conflicts were resolved.

The workflow `.github/workflows/upstream-sync.yml` tries steps 1 and 2 every week, and can be started manually. Its job
summary lists the new commits of quic-go's master branch and the conflicted files, or the result of the build and the
tests if there are no conflicts. It doesn't push anything, and always succeeds.

### Merge checklist

For every conflict: take quic-go's version, and insert the hooks again. The tables in
[Files and hooks](#files-and-hooks) list them with their positions. If quic-go changed code that this module moved or
replaced, make the same change there.

Changes that merge without a conflict can break this module as well. Read the diff of quic-go for the files below, even
if they have no conflicts:

| If quic-go changed | Check |
|---|---|
| a function that `connection.go` calls hooks in | the hooks are still at the positions listed [below](#connectiongo) |
| calls that a hook replaces | the hook contains the same calls: `primaryPathStats`, `setHandshakeComplete`, `receivedDatagram`, `parseLongHeaderPacket`, `probeClientPath`, `switchToClientPath`, `replaceWithClosed` and `writePathProbe` |
| `handlePathChallengeFrame` in `connection.go` (removed here) | `handledOnPath` and `probeClientPath` answer the PATH_CHALLENGE frames instead |
| `AddPath` in `connection.go` | it is called `addSinglePath` here. The exported `AddPath` is in `connection_fork.go` |
| how `registerPackedShortHeaderPacket` or `sendPackedCoalescedPacket` register a 1-RTT packet, or when `firstAckElicitingPacketAfterIdleSentTime` is set | `registerShortHeaderPathPacket` and `registerPathPacket` do the same for multipath connections. quic-go considers STREAM frames only for packets that are not coalesced |
| `sendProbePacket` | `sendMultipathPTOProbe`, `sendMultipathPing` and `requestsImmediateAck` in `multipath_send.go` |
| `sendConnectionClose` | `sendMultipathClose` and `packPathConnectionClose` |
| `newConnection`, `newServer` or their callers | they take the `*serverPreferredAddr` as an additional parameter |
| `internal/ackhandler/sent_packet_handler.go` | `multipath_sent_path.go`, which depends on how the `sentPacketHandler` works internally. If quic-go added a field that is not about a single packet number space, decide which rule for [shared state](#state-shared-by-the-paths) applies to it |
| the qlog events of `SentPacket`, or when `SentPacket` or `ReceivedAck` update the alarm | `SentPacketForPath` logs the events of `SentPacket` itself, and `updateAlarmAfter` relies on the alarm that was set |
| the loss thresholds in `detectLostPackets` | `detectPersistentCongestion` and `packetDistance` in `multipath_sent_path.go` |
| `internal/ackhandler/received_packet_handler.go` | `MultipathReceivedPacketHandler` redefines every method that needs to know about paths. Nothing fails to compile if one is missing: quic-go's method is used, and only sees path 0 |
| the fields set by `HandleAckFrequencyFrame` in `received_packet_tracker.go` | `newTracker` copies them to new paths |
| `packet_packer.go` | every function that packs a 1-RTT packet for a `...ForPath` method requests the 1-RTT sealer before it peeks the packet number, and before it asks for the connection ID and the ACK frame. Long header packets are built before that request. The [adapters](#packet_packergo-and-packet_unpackergo) rely on this order. `TestPackMultipath*`, `TestPathPackerCursorDoesNotLeak` and `TestPackSinglePathGolden` cover the existing functions. A new function needs a `...ForPath` method and a test |
| who owns the slices and frames of a packet | `multipath_copies.go` and the tests that record packets don't keep them longer than allowed |
| `path_manager.go` | the `...OnLocalAddr` variants, and the `tupleManager` (`multipath_tuple_manager.go`), which is derived from the path manager |
| the frames queued by `framer.go` | a lost frame sets `retransmissionQueued` (see [Control frames](#control-frames-and-connection-ids)) |
| qlog events or frames with an address | `qlog.RedactIPs` and `redactFrames` handle them |
| anything named in the [ledger](#changes-that-are-not-about-multipath) | the change can be dropped, or has to be adapted |
| code named in [COMPLIANCE.md](COMPLIANCE.md) | the tables are maintained by hand: keep the function and test names valid |

For files that are not code:

- Files maintained by this module keep this module's version. Take over relevant changes of quic-go by hand.
  - `README.md`, `SECURITY.md`, `CHANGELOG.md`, `FUZZING.md`, `docs/`
  - `FIPS140.md`, which also describes the packet protection of multipath connections
- Files that this module removed stay removed when quic-go changes them: the contribution policy, the issue and pull
  request templates, and the workflows `clusterfuzz-coverage.yml`, `clusterfuzz-lite-batch.yml`,
  `clusterfuzz-lite-prune.yml` and `codspeed.yml`, which need quic-go's secrets, runners or storage.
- Files that quic-go deleted are deleted, unless this module still needs its changes to them.
- All other workflows are quic-go's, with these changes: `clusterfuzz-lite-pr.yml` runs without corpus storage,
  `build-interop-docker.yml` doesn't log in or push, and `integration.yml` also runs the tests with multipath.
  `footprint.yml` and `upstream-sync.yml` belong to this module.
- `go.mod`: use quic-go's Go version and dependency versions, unless this module needs a newer one. Keep the
  `retract` directive.
- `integrationtests/upstream` runs this module against the quic-go release that it is based on. Update the version of
  `github.com/quic-go/quic-go` in its `go.mod` after merging a release. After merging the master branch, it stays at the
  last release.

If a fix was backported before, use quic-go's version, and remove code that git merged twice.

### Rewriting the module path

The script applies these rules to quic-go's commits:

- In `.go` files, the root `go.mod` and `.golangci.yml`, `github.com/quic-go/quic-go` is rewritten, except in links
  (`https://github.com/quic-go/quic-go/...`), so that references to issues and pull requests keep working.
- Imports of the root package are named `quic`, since the last element of the import path (`mp-quic-go`) differs from
  the package name. goimports requires the explicit name.
- `gofmt` sorts the imports again.
- `integrationtests/upstream` is not rewritten, since it tests against the real quic-go.

Other files that name the module path (workflows, the `go.mod` files of the integration tests, the Dockerfile of the
interop tests, the fuzzing scripts) were changed by hand. A merge keeps those changes, but doesn't rewrite new lines.

### Backporting a single commit

```sh
git format-patch -1 --stdout <commit> |
  perl -pe 's{(?<!://)github\.com/quic-go/quic-go(?![\w-])}{github.com/AeonDave/mp-quic-go}g' |
  git am -3
```

If the commit adds imports of the root package, name them `quic` and run `gofmt` afterwards. Note the quic-go pull
request number in `CHANGELOG.md`, so that quic-go's version is used when it is merged.

### Previous syncs

The parent of a sync's mechanical commit is the merge base of the next sync:

| quic-go release | Merge base for the next sync            | Mechanical commit |
|-----------------|-----------------------------------------|-------------------|
| v0.63.0         | 29cb6ff5 (between v0.58.0 and v0.59.0)  | -                 |
| v0.64.1         | ed905167                                | bf71c28f          |
| v0.65.0         | aa265c3f                                | 83a3d86f          |
| v0.66.0         | d08d8667                                | a9d0c403          |
| v0.67.0         | a5535ff8                                | cd506cb6          |
| master 20b2c26e | 20b2c26e                                | 38756a9a          |
| master 479ebeee | 479ebeee                                | 5371e20f          |
| master f3988fff | f3988fff                                | 17e6924d          |
| master 2793464a | 2793464a                                | 027680cd          |
| master 16bb361e | 16bb361e                                | 2fccf857          |

v0.63.0 was merged in Relihan Myburgh's fork, and is in this repository as the single commit 8de27086.

### How much work a sync is

The number of conflicts was measured by merging the same changes of quic-go with the script, once into the version
before this module's code was moved out of quic-go's files (e3c48f2c), and once into the current structure. The
changes are quic-go branches that were not merged at the time, and, for branches that quic-go had already merged, the
revert of the merged commit. The larger changes at the end are reverts of the 5 commits from 2026 that changed the
most lines in `sent_packet_handler.go`, `packet_packer.go` and `connection.go`, except for commits that added or removed
files that conflict with the revert. Other conflicts of the revert itself were resolved in favor of the revert. All
changes were applied to quic-go 20b2c26e first.

Each cell contains the conflicted files and the conflict hunks. Tests include generated mocks.

| Change | Before: code | Before: tests | Now: code | Now: tests |
|---|---|---|---|---|
| two-step-path-validation | 3 / 13 | 4 / 12 | 2 / 10 | 1 / 1 |
| limit-path-probe-amplification | 3 / 11 | 4 / 12 | 2 / 8 | 1 / 1 |
| reuse-stream-frames-slice | 4 / 4 | 0 / 0 | 0 / 0 (1) | 0 / 0 |
| shrink-small-stream-frame-buffers | 0 / 0 | 0 / 0 | 0 / 0 | 0 / 0 |
| client-address-validation-0rtt-ack | 0 / 0 | 1 / 2 | 0 / 0 | 0 / 0 |
| frame-sorter-in-order-fifo | 0 / 0 | 0 / 0 | 0 / 0 | 0 / 0 |
| crypto-frame-no-copy | 0 / 0 | 0 / 0 | 0 / 0 | 0 / 0 |
| ack-frequency-config (b71fcda5) (2) | 1 / 4 | 1 / 2 | 1 / 3 | 0 / 0 |
| send-ack-frequency-frames and pack-ack-frequency-frames (revert of 9a996ac1) (2) | 2 / 2 | 3 / 3 | 1 / 2 | 1 / 1 |
| calculate-ack-eliciting-threshold (revert of 374c9b82) (3) | 1 / 1 | 0 / 0 | 1 / 1 | 0 / 0 |
| send-after-undecryptable-packets (revert of 20b2c26e) | 0 / 0 | 0 / 0 | 0 / 0 | 0 / 0 |
| revert of d05f943b (packet number spaces) (3) | 3 / 52 | 2 / 8 | 1 / 2 | 0 / 0 |
| revert of 2d093f1a (datagram checksums in the qlog) (3) | 2 / 8 | 0 / 0 | 2 / 7 | 0 / 0 |
| revert of 6dfb89eb (priority of control frames) (3) | 1 / 1 | 1 / 2 | 0 / 0 | 0 / 0 |
| revert of f69a8c53 (CRYPTO retransmissions) | 2 / 5 | 1 / 1 | 2 / 4 | 0 / 0 |
| revert of c839256a (type for packet number spaces) (3) | 5 / 26 | 5 / 74 | 2 / 2 | 0 / 0 |
| Sum of the hunks | 127 | 116 | 39 | 3 |

- The code conflicts that disappeared were in `sent_packet_handler.go` (55 hunks before, 2 now) and `packet_packer.go`
  (28 before, 4 now). `connection.go` improved little (21 before, 17 now), and `path_manager.go`,
  `connection_logging.go` and `reno_sender.go` not at all.
- (1) The new structure is worse in one respect: fewer conflicts also mean fewer hints. This branch merges and compiles,
  but the `sentPacketHandler` then clears the slice of STREAM frames, which frame duplication reads after the packet was
  registered. Duplication stops working, and 5 tests of `multipath_copies_test.go` fail. Before, conflicts in 4 files
  pointed there. So always run the tests, also if there are no conflicts.
- The other quic-go branches that merge without conflicts, and the revert of 20b2c26e, pass the tests.
- (2) These rows were measured before quic-go 479ebeee was merged, which contains the first change, and conflicts with
  the second.
- (3) quic-go itself doesn't compile after this revert, so only the conflicts were counted. This includes the
  revert of 6dfb89eb, which has none.
- The table doesn't show changes that are needed in this module's own files after a merge.

## Files and hooks

New code of this module never goes into a quic-go file, except as a one-line call. Declarations that belong to the code
of `x.go` are in `x_fork.go` of the same package, and tests that belong to `x_test.go` are in `x_fork_test.go`. Where
this document or COMPLIANCE.md names `x.go`, look for the declaration in `x_fork.go` as well. Two exceptions: a
declaration stays in the quic-go file if moving it would delete more of quic-go's lines, as with a function that wraps a
quic-go body, and `interop/server/main.go` contains its additions, because `interop/Dockerfile` compiles it on its own.

### Footprint

Every line that this module changes in a quic-go file can conflict in the next sync. `scripts/footprint.sh` counts the
changed hunks, and the added and deleted lines, of every quic-go `.go` file, compared with `scripts/upstream-base`. Test
files are listed, but not enforced, and generated mocks are not counted. It measures the tracked files of the work tree
(`git add` new files to include them), or the revision given as an argument.

```sh
scripts/footprint.sh --check    # fails if a file has more hunks or deleted lines than scripts/footprint.baseline
scripts/footprint.sh --update   # rewrites the baseline
```

CI runs `--check` (`.github/workflows/footprint.yml`). Update the baseline in the commit that changes the footprint.
Before raising it, check whether the new code can go into a file of this module.

### Overview

"Ledger" refers to [the changes that are not about multipath](#changes-that-are-not-about-multipath).

| quic-go files | Hooks and changes for multipath | Code behind them |
|---|---|---|
| `connection.go` | [table of hooks](#connectiongo) | `connection_fork.go`, `multipath_connection.go`, `multipath_events.go`, `multipath_path.go`, `multipath_send.go`, `multipath_failure_detector.go`, `multipath_auto_paths.go`, `multipath_address.go` |
| `internal/ackhandler/sent_packet_handler.go`, `packet.go` | [calls of `hooks`](#internalackhandler) | `multipath_sent_packet_handler.go`, `multipath_sent_path.go`, `multipath_interfaces.go`, `multipath_packet.go`, `persistent_congestion.go` |
| `internal/ackhandler/ack_eliciting.go` | PATH_ACK frames are not ack-eliciting, and frames that implement `AckEliciting() bool` (the raw frames of `Conn.QueueRawFrame`) decide themselves | |
| `packet_packer.go`, `packet_unpacker.go` | [calls for PATH_ACK and other frames of a path](#packet_packergo-and-packet_unpackergo) | `packet_packer_fork.go`, `packet_unpacker_fork.go` |
| `internal/handshake/updatable_aead.go`, `cipher_suite.go`, `aead.go` | keys, nonces (`ivForPath`) and key updates per path | in these files |
| `internal/handshake/token_generator.go` | tokens that are valid for several addresses of a client | in this file |
| `conn_id_manager.go`, `conn_id_generator.go` | [connection IDs per path](#control-frames-and-connection-ids) | `conn_id_manager_fork.go`, `conn_id_generator_fork.go` |
| `framer.go`, `receive_stream.go`, `send_stream.go` | [queue for the frames of the extensions, lost control frames](#control-frames-and-connection-ids) | `framer_fork.go`, `receive_stream_fork.go`, `send_stream_fork.go`, `stream_fork.go`, `streams_map_fork.go` |
| `path_manager_outgoing.go` | a `Path` can be a path of IETF Multipath QUIC (`Path.mp`), or be added before the handshake completes (`Path.deferred`) | `path_manager_outgoing_fork.go`, `multipath_path.go` |
| `path_manager.go` | ledger. The 4-tuples of a multipath path are handled by the `tupleManager`, which is derived from it | `path_manager_fork.go`, `multipath_tuple_manager.go` |
| `send_conn.go`, `send_queue.go` | a `sendConn` for each path, and sending on it (`SendOnConn`) | `send_conn_fork.go`, `send_queue_fork.go` |
| `internal/congestion/reno_sender.go` | `AckElicitingThreshold` and the state of a controller are shared with OLIA | `reno_sender_fork.go`, `interface_fork.go`, `multipath_olia.go`, `multipath_congestion.go` |
| `internal/wire/ack_frame.go`, `frame_parser.go`, `frame_type.go`, `log.go`, `transport_parameters.go` | frames and transport parameters of the extensions | `internal/wire/path_*_frame.go`, `max_path_id_frame.go`, `paths_blocked_frame.go`, `add_address_frame.go` and the `*_fork.go` files |
| `config.go`, `interface.go`, `errors.go`, `internal/qerr/error_codes.go` | configuration and API | `interface_fork.go`, `config_fork.go`, `multipath.go`, `multipath_controller.go`, `multipath_scheduler.go` |
| `transport.go`, `server.go` | the client's Transports use non-zero-length connection IDs for multipath. Otherwise ledger | `transport_fork.go`, `server_fork.go` |
| `qlog/event.go`, `frame.go`, `ip_redactor.go`, `packet_header.go` and `types.go`, `connection_logging.go` | frames, transport parameters, path IDs and tuple IDs | `qlog/*_fork.go`, `connection_logging_fork.go` |
| `internal/utils/connstats.go` | the congestion window of the primary path | `multipath_sent_packet_handler.go` |
| `internal/udp/packet_info_other.go` | `IfIndex`, which the other platforms already have | |
| `interop/client/main.go`, `interop/server/main.go` | none. Test cases of the interop runner for ECN, QUIC version 2 and the preferred address | in these files |
| `http3` | none, only ledger | `http3/*_fork.go`, `http3/qpack.go` |

Without IETF Multipath QUIC, path 0 is the only path, and the multipath branches are not taken.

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

### connection.go

The fields that this module adds to the `Conn` are in `connExtension` (`connection_fork.go`), which the `Conn` embeds
with one line. Fields of an embedded struct can't be set in a composite literal of the `Conn`, so the constructors and
the tests assign them afterwards, or use `connExtension{...}`. The struct has no exported fields or methods, since they
would become part of the API of the `Conn`. Two of quic-go's own fields have another type: `sentPacketHandler` and
`receivedPacketHandler` use the `Multipath...` types of `internal/ackhandler`.

After a conflict in one of the following functions, take quic-go's version and insert the calls again. The rows of a
function are in the order of the calls. "Or return" means that the function returns at this point, depending on the
result of the hook. The table doesn't list changes within a line of quic-go, such as `c.maxPTO` instead of
`c.rttStats.PTO`, additional arguments, or `pathChallenges` instead of `pathChallenge`.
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

Five changes in `connection.go` still add more than 3 lines in one place:

| Function | Reason |
|---|---|
| `handleShortHeaderPacket` (`receivePath`, `unpackShortHeader`) | Two hooks that follow each other. They can't be merged: `receivePath` drops packets without an error, while an error of `unpackShortHeader` goes to quic-go's error handling, which also checks for a stateless reset |
| `handleFrames` (`handleUnknownFrame`) | The result changes three local variables (`isAckEliciting`, `isNonProbing`, `data`) and continues the loop, which only the function itself can do |
| `handleAckFrame` (`checkAckedPath`) | The hook has 3 lines. The fourth is the signature above it, which also takes the frame type |
| `checkVersionInformation` (signature) | Not a hook. The parameter is a pointer, and the comment above it explains why the function accepts a missing parameter |
| `ConnectionStats` (RTT statistics) | One changed line for each of the 4 RTT values, which come from the primary path |

Apart from the hooks, the constructors only differ from quic-go in the `preferredAddr` parameter, the pointer type of
`VersionInformation`, the key of the token store, and in calling `NewMultipathSentPacketHandler` instead of
`NewSentPacketHandler`. `initExtension` replaces the callbacks that quic-go passes to `newConnIDManager`, so that reset
tokens are registered with all Transports. `extendPacking` uses the methods `SetAmplificationBudget`, `Set0RTTVersion`
and `AllowGreasedQUICBit` of the `packer` and `unpacker` interfaces, and not type assertions: if quic-go changes the
packer, the hook doesn't compile, instead of failing at run time.

Removing a call from the table of hooks fails a test of the root package, with two exceptions. Without
`primaryPath.CompareAndSwap` in `run`, the tests only fail with `-race`. No test fails without `maybeStartAutoPaths` in
`handleHandshakeComplete`: it only opens paths once the handshake is confirmed, and `handleHandshakeConfirmed` calls it
again. For a new hook, add a test that fails without it.

### internal/ackhandler

Methods with a quic-go name keep quic-go's signature and refer to path 0. The variant that takes a path is called
`<name>ForPath`. `interfaces.go` is quic-go's. `MultipathSentPacketHandler` (`multipath_interfaces.go`) embeds
`SentPacketHandler` and adds the methods of this module. Its mock is generated by
`internal/mocks/mockgen_multipath.go`.

#### Sent packets

The connection always uses the `multipathSentPacketHandler` (`NewMultipathSentPacketHandler`), with and without IETF
Multipath QUIC. It owns one instance of quic-go's `sentPacketHandler` per path. Path 0 also handles the Initial,
Handshake and 0-RTT packets. The instances of the other paths have no Initial and Handshake packet number space
(`initialPackets`, `handshakePackets` and `handshakePNs` are nil), and start with `peerCompletedAddressValidation` set.
`ReceivedAck` passes an ACK to the path in the frame's `PathID` (0 for ACK frames).

So a change of quic-go to loss recovery is merged into `sent_packet_handler.go`, and applies to every path. The file
only differs from quic-go's in the field `hooks` and these calls, which do nothing if `hooks` is nil:

| Call | Where | Used for |
|---|---|---|
| `hooks.packetNewlyAcked` | `detectAndRemoveAckedPackets`, after the `ignorePacketsBelow` callback | the callback for the PATH_ACK frames in the packet, and the persistent congestion detector, which must know the acknowledged packets before losses are detected |
| `hooks.packetAcked` | `receivedAck`, first call in the loop over the acknowledged packets | the packet observer |
| `hooks.packetLost` | `detectLostPathProbes`, before the frames are declared lost | the packet observer |
| `hooks.packetLost` | `detectLostPackets`, after `hist.DeclareLost` | the packet observer and the persistent congestion detector |
| `hooks.lossDetectionDone` | last statement of `detectLostPackets` | detecting persistent congestion, and the expired path probe packets of all paths |

`packet.go` has the field `pathAcks` (the PATH_ACK frames in the packet), which `getPacket` resets.

`multipath_sent_path.go` contains the code that depends on the internals of the `sentPacketHandler`: `abandon` and
`declareOutstandingLost` declare packets lost, `packetDistance` computes the packet threshold like `detectLostPackets`,
and `newAdditionalSentPath` creates the state of a path that never had a handshake. The history of path 0 also contains
the Initial and Handshake packets, so code for the packets of a path uses `appDataHistory`.

The packet observer (`PacketObserver`, `PacketEvent`) and the congestion control factory are used by the multipath
controllers and OLIA. Without IETF Multipath QUIC, the observer is called for path 0.

#### State shared by the paths

The `multipathSentPacketHandler` is responsible for the state that quic-go keeps once per connection:

| State | Rule |
|---|---|
| `handshakeConfirmed` | set on path 0 by `DropPackets`, and copied to all paths then, and to every path created later |
| `peerCompletedAddressValidation` | belongs to path 0. On a client, an ACK for a Handshake packet or for any other path sets it, but not an ACK for path 0, which might only acknowledge 0-RTT packets |
| `peerAddressValidated`, `bytesReceived`, `bytesSent` | the anti-amplification limit applies per path. On path 0, it is the limit of the handshake |
| `alarm` | every path has its own. `updateAlarm` recomputes all of them and selects the earliest; `OnLossDetectionTimeout` handles the path it belongs to. After a packet was sent or acknowledged on a path, `updateAlarmAfter` uses the alarm that the path's `sentPacketHandler` just set |
| `ackedPackets` | a buffer, only used while an ACK is processed. All paths use the one of the `multipathSentPacketHandler` (`receivedAckWithBuffer`) |
| max_ack_delay in `rttStats` | copied from path 0 when a path is created |
| `connStats` | shared. `CongestionWindow` is written by every path; `reportCongestionWindow` restores the window of the primary path (`SetPrimaryPath`) afterwards |
| `ackFrequency` | of path 0, with the smallest threshold of all paths |
| `qlogger` | the `pathRecorder` adds the path ID to `packet_lost` events, and drops the events of other paths that don't name a path. Timer events are logged by `updateAlarm`. `SentPacketForPath` calls quic-go's `SentPacket` without a `qlogger`, since the metrics and the timer are all that it logs, and logs the metrics itself. If quic-go logs anything else there, it has to be logged there as well |

#### Received packets

`received_packet_handler.go` is quic-go's. `MultipathReceivedPacketHandler` (`multipath_received_packet_handler.go`)
embeds quic-go's `ReceivedPacketHandler`, which tracks the packets of path 0, and has one of quic-go's trackers for
every other path (`paths`, with their IDs in `pathIDs`). `closedPaths` are the removed paths, whose packets are ignored.
An abandoned path acknowledges every packet right away (`receivedPath.abandoned`).

It redefines the methods of quic-go that need to know about paths, even if they are called for path 0: `ReceivedPacket`
and `IsPotentiallyDuplicate` (abandoned and removed paths), `GetAckFrame` (PATH_ACK frames), `GetAlarmTimeout` and
`HandleAckFrequencyFrame` (all paths).

#### ACK frequency and ECN

The environment variable `QUIC_GO_ENABLE_ACK_FREQUENCY` enables the ACK frequency extension. ACK_FREQUENCY frames don't
name a path:

- Received values are applied to the trackers of all paths, and new trackers start with the values of path 0
  (`newTracker`). `HandleImmediateAckFrameForPath` takes the path that the IMMEDIATE_ACK frame was received on.
- `GetAckFrequencyFrame` requests the smallest `AckElicitingThreshold` of all paths. A path that isn't used stays in
  slow start, and asks for an ACK for every second packet. An unused backup path therefore keeps the peer from
  reducing the number of ACKs.

Every path has its own `ecnTracker`. `Config.CongestionControl` (NewReno or Prague) applies to every path, unless
`Config.MultipathCongestionControl` selects a coupled controller. A path only uses ECT(1) if its controller is Prague.
When a coupled controller replaces the controller of path 0 after the handshake, the `ecnTracker` is replaced as well
(`replaceController`).

#### Tests

quic-go's tests keep their calls and mock expectations. `sent_packet_handler_test.go` and
`sent_packet_history_test.go` use quic-go's `NewSentPacketHandler`, without the hooks. The tests of this module are in
`*_multipath_test.go`, `multipath_*_test.go`, `*_fork_test.go` and `*persistent_congestion_test.go`, except for a few
cases next to quic-go's in `ack_eliciting_test.go` and `received_packet_history_test.go`. The multipath tests access
the state of the handler through `multipath_helpers_test.go`.

For a large change to loss recovery, there was a differential test that compares two implementations with random
operations. Commit 8c75708c is the last one that has it: restore `internal/ackdiff` (the test), `internal/ackold` (the
reference) and `internal/ackhandler/harness_skip.go` from there, and use the handler before the change as the reference.

### packet_packer.go and packet_unpacker.go

The methods of quic-go's `packer` and `unpacker` interfaces keep quic-go's signature, and work on path 0. The methods
that take a path are in `pathPacker` and `pathUnpacker`, which these interfaces embed. `packetNumberManager` and
`ackFrameSource` embed an interface from `packet_packer_fork.go` as well.

quic-go's code doesn't know which path it packs a packet for. `EnableMultipath` replaces its sources of the 1-RTT
sealer, the packet numbers, the ACK frames and the connection ID by the adapters in `packerPaths`. The `...ForPath`
methods select the path, call quic-go's method, and select path 0 again before they return. The selected path only
applies once the 1-RTT sealer was requested: the long header packets of the same datagram belong to path 0. Code outside
of `packet_packer_fork.go` must only use the methods of `pathPacker`, and not rely on how a path is selected. The
adapters cost about 43 ns per packet. Connections that don't use multipath don't have them.

The remaining changes to `packet_packer.go` are calls to functions in `packet_packer_fork.go`:

- `composeAckOnlyPacket`, `hasPathFrames` and `appendPathFrames` add the PATH_ACK frames of other paths, the frames
  bound to a path and OBSERVED_ADDRESS frames. `ownAck` and `appendAcks` separate the ACK of the packet's path from
  the PATH_ACK frames of other paths. If there is no ACK for the packet's path, `payload.ack` is the first of the
  other ones, so that quic-go's checks for `pl.ack == nil` are still correct.
- `pathValidationPadding` is the padding of packets with PATH_CHALLENGE and PATH_RESPONSE frames.
- `hasSpaceForPing` checks that the PING added to every 20th ACK-only packet fits.
- `finishHeader` checks for the largest packet number, and greases the QUIC Bit.
- `get0RTTVersion` is the version of 0-RTT packets, which `appendLongHeaderPacket` takes from the header.

### Control frames and connection IDs

In quic-go, the type that owns the state of a frame queues it, and queues it again when it is lost. This module adds:

- `QueueControlFrame` and `QueueControlFrameWithHandler` (`framer_fork.go`) for the frames of the extensions and of
  `Conn.QueueRawFrame`. Without a handler, a lost frame is queued again. The number of queued frames is limited
  (`QueuedTooManyControlFrames`).
- `HasRetransmission` says if a lost control frame is queued. The reinjection policy only selects a path while this is
  the case. For the frames queued by their stream (STOP_SENDING, MAX_STREAM_DATA and STREAM_DATA_BLOCKED), it asks the
  streams (`hasLostControlFrame`). Lost STREAM and RESET_STREAM frames are not included.
- With IETF Multipath QUIC, the connection ID frames are PATH_NEW_CONNECTION_ID and PATH_RETIRE_CONNECTION_ID frames.
  Every path has its own `connIDManager`, and therefore its own queue and its own limits of retired connection IDs
  (`maxRetiredConnIDs`, `limitConnIDsToRetire`). `pathConnIDManagers` implements the framer's `retireConnIDFrameGetter`
  for all paths.

### Transports, tuple IDs and packet sizes

- quic-go registers a `pathReceiver` on every `Transport` of a connection. Here, `connRunners` maps every `Transport` to
  a `packetHandler`, since the Transports of the server's preferred address register a `preferredAddrPacketHandler`.
- The TupleIDs of the qlog (`qlog.TupleAssigned`, and the `Tuple` of packets) are assigned in
  `connection_logging_fork.go`: `activeTupleID` for sent packets, `receivedTupleID` for received packets, and
  `multipathProbeTupleID` for the 4-tuples of a `tupleManager`.
- New paths, and paths after a migration, start with `Config.newPathPacketSize` (1200 bytes, unless
  `Config.InitialPacketSize` is set). `Config.InitialPacketSize` is 0 if the application didn't set it: use
  `Config.initialPacketSize` for the packet size of the handshake.
- The `tupleManager` also evicts a 4-tuple that no packet was received from for `pathTimeout` when no connection ID of
  the path is left for a new 4-tuple. Retiring its connection ID makes the client provide a new one.

## Changes that are not about multipath

These changes also apply to connections that don't use multipath. Keep them when merging quic-go, until the condition in
the last column is met. Then use quic-go's code, and remove the entry, the code and the tests that only cover it.
Entries with a configuration option also change `config.go` and `interface.go`, and entries with a transport parameter
also change `transport_parameters.go` and `qlog/event.go`. [COMPLIANCE.md](COMPLIANCE.md) maps the requirements of the
RFCs to the code and the tests.

| Change | Files | Can be dropped when quic-go |
|---|---|---|
| HTTP/3 fixes (RFC 9114, RFC 9204, RFC 9297, RFC 8470), see below | `http3/body.go`, `client.go`, `conn.go`, `error_codes.go`, `frames.go`, `response_writer.go`, `server.go`, `server_conn.go`, `stream.go`, `transport.go`, `qpack.go` and `*_fork.go` | fixes the same problem. Every fix can be dropped on its own |
| Connection migration ([CONNECTION_MIGRATION.md](CONNECTION_MIGRATION.md)): anti-amplification limit and second validation of a path (RFC 9000, 8.2.1), validation of the previous path (9.3.3), answering every PATH_CHALLENGE frame, new connection ID after a migration | `path_manager.go`, `path_manager_outgoing.go`, `path_manager_fork.go`, `framer.go`, `conn_id_manager_fork.go`, `connection_fork.go` | implements the same. Its branches `limit-path-probe-amplification` and `two-step-path-validation` cover the limit and the second validation, but not the rest |
| The client only accepts packets from known server addresses (RFC 9000, 9) | `connection_fork.go` (`receivedDatagram`, `isKnownServerAddr0`) | drops these packets |
| Server's preferred address ([PREFERRED_ADDRESS.md](PREFERRED_ADDRESS.md)) | `preferred_address.go`, `transport.go`, `server.go`, `send_conn.go`, `send_conn_fork.go`, `conn_id_generator_fork.go`, `conn_id_manager_fork.go`, `connection_fork.go` | supports it for the server and the client. `Transport.PreferredAddress` is public API of this module |
| Persistent congestion ([LOSS_RECOVERY.md](LOSS_RECOVERY.md)) | `internal/ackhandler/persistent_congestion.go`, `multipath_sent_path.go`, `internal/congestion/interface.go`, `reno_sender_fork.go`, `hybrid_slow_start.go` | detects persistent congestion (issue 1691) |
| Compatible version negotiation ([VERSION_NEGOTIATION.md](VERSION_NEGOTIATION.md)) | `version_negotiation.go`, `internal/handshake/version_negotiation.go`, `crypto_setup.go`, `session_ticket.go`, `internal/protocol/version_fork.go`, `config.go`, `server.go`, `server_fork.go`, `transport.go`, `connection.go` | implements RFC 9368 beyond validating the `version_information` transport parameter. `Config.InitialVersion` is public API of this module |
| Greasing the QUIC Bit ([GREASE_QUIC_BIT.md](GREASE_QUIC_BIT.md)) | `internal/wire/header.go`, `short_header.go`, `header_fork.go`, `short_header_fork.go`, `transport_parameters.go`, `packet_packer_fork.go`, `packet_unpacker_fork.go`, `transport.go`, `transport_fork.go`, `server.go`, `closed_conn_fork.go` | implements RFC 9287. `Config.EnableQUICBitGreasing` is public API of this module |
| Address discovery ([ADDRESS_DISCOVERY.md](ADDRESS_DISCOVERY.md)) | `address_discovery.go`, `internal/wire/observed_address_frame.go`, `frame.go`, `frame_parser.go`, `transport_parameters.go`, `packet_packer_fork.go` | implements the draft, on every path if multipath is used |
| 0-RTT replay cache, and checks of the cipher suite and ALPN for 0-RTT (RFC 9001, 9.2, and RFC 8446, 4.2.10) | `zero_rtt_replay.go`, `internal/handshake/session_ticket.go`, `crypto_setup.go`, `transport.go`, `server.go` | accepts a session ticket for 0-RTT only once, and makes the same checks. `Config.ZeroRTTReplayCache` is public API of this module |
| Unique connection IDs (RFC 9000, 5.1 and 10.3.2) | `conn_id_permutation.go`, `conn_id_generator.go`, `conn_id_generator_fork.go`, `server.go`, `transport.go` | never issues a connection ID twice, and checks that the connection's Transports don't use it |
| Workaround for `MigratedPath`, which removes path probe packets while iterating over them, and misses some | `internal/ackhandler/multipath_sent_path.go` (`migrated` calls `removePathProbes` first) | iterates over a copy, or clears the list. Test: `TestSentPacketHandlerMigratedPathWithPathProbes` |
| Two fixes for ACK frames without ACK ranges, which quic-go v0.63.0 panics on | `internal/ackhandler/received_packet_tracker.go` (`GetAckFrame` and `IgnoreBelow`) | doesn't generate an ACK frame if all packets were removed from the history. Both are candidates for a pull request. Test: `TestAppDataReceivedPacketTrackerIgnoreBelowReorderedPacket` |
| Limited CONNECTION_CLOSE packets of a closed connection (RFC 9000, 10.2.1) | `closed_conn.go` | limits them to 3 times the received bytes, per address |
| Stateless resets: long header packets, tokens compared in constant time (RFC 9000, 10.3) | `stateless_reset_fork.go`, `transport.go`, `conn_id_manager.go`, `connection_fork.go` (`processedDatagram`) | does the same |
| Closing the connection when packet numbers are exhausted (RFC 9000, 12.3), and at the confidentiality limit (RFC 9001, 6.6) | `packet_packer_fork.go`, `internal/handshake/updatable_aead.go`, `connection_fork.go` (`newSendingCloseError`) | enforces both limits |
| Checks of post-handshake messages and of the ClientHello (RFC 9001, 4.4, 4.6.1 and 8.4) | `internal/handshake/crypto_setup.go`, `internal/handshake/version_negotiation.go` | makes the same checks |
| Connection ID errors: PROTOCOL_VIOLATION for conflicting frames, and the limit includes the connection IDs in use (RFC 9000, 19.15 and 5.1.1) | `conn_id_manager.go` | does the same |
| DATAGRAM frames without support are a PROTOCOL_VIOLATION (RFC 9221) | `internal/wire/frame_parser.go` | does the same |
| Reliable stream resets ([RELIABLE_STREAM_RESET.md](RELIABLE_STREAM_RESET.md)): the error code must not change, flow control | `internal/wire/reset_stream_frame.go`, `receive_stream.go`, `send_stream.go`, `send_stream_fork.go` | does the same |
| Custom frames (`Conn.QueueRawFrame`, `Config.ExtensionFrameHandler`) | `connection_fork.go`, `framer_fork.go`, `interface.go` | never, they are public API of this module |

Details that matter when merging:

- **HTTP/3**: `Stream.Close` resets a stream whose last frame is still incomplete after a failed write
  (`Stream.incompleteFrame`; quic-go only does this for DATA frames). An informational response header that was only
  written partially is completed first (`responseWriter.informationalBuf`). A response shorter than its Content-Length
  also resets the stream (`body.Read`; the error is `io.ErrUnexpectedEOF`, as in quic-go). Oversized trailers reset the
  stream with H3_EXCESSIVE_LOAD (`Stream.readTrailer`). `checkUniStreams` rejects configs that don't allow the peer's
  unidirectional streams. `rawConn.sendDatagram` waits for the SETTINGS. The client retries 0-RTT requests rejected with
  425. `checkFieldSection` rewrites a non-zero Delta Base to 0 for the qpack decoder (RFC 9204, 4.5.1.2). The control
  stream, SETTINGS, push frame and QPACK stream rules are in `conn_fork.go` and `frames_fork.go`.
- **Connection migration, server**: paths are identified by the local address as well (`path.local`). `HandlePacket`,
  `SwitchToPath` and `GetOrCreatePath` are quic-go's methods, and call the `...OnLocalAddr` variants with the invalid
  address. Changes of quic-go go to the variants. `HandlePathResponseFrame` only validates a path once a PATH_CHALLENGE
  in a datagram of 1200 bytes was answered (`ChallengeNotExpanded`, `PopDueChallenge`). The backoff of PATH_CHALLENGE
  retries starts at the PTO (section 9.4), and not at 100 ms as in quic-go. If the PATH_CHALLENGE for the previous path
  is lost, that path is removed (`AddPreviousPath`). Like in quic-go, all other paths are kept.
- **Connection migration, packets**: the framer packs the PATH_RESPONSE frames sent in response to a packet into a
  single packet, up to `maxPathResponsesPerPacket` (quic-go: one per packet). Packets that only contain PATH_RESPONSE
  frames are not sent if the outstanding path probe packets fill the congestion window (`canSendPathProbeFrames`,
  `CanSendPathProbe`). This also applies to `respondOnProbedPath` and `respondOnPreferredAddrPath`. The packer expands
  1-RTT packets with PATH_CHALLENGE or PATH_RESPONSE frames to 1200 bytes (`pathValidationPadding`).
- **Connection migration, client**: `InactivePathConnID` returns the connection ID of the path that a PATH_CHALLENGE
  received on a `Transport` is answered on (the `Transport` records itself in `receivedPacket.transport`).
  `ApplyPathChanges` takes a function that delays the switch until a connection ID is available for the path.
- **Preferred address**: `Transport.PreferredAddress` is validated in `createServer`. The local address of a `sconn` is
  part of the `remoteAddrInfo`, and a connection that sends from multiple sockets (`preferredAddrConn`) selects it
  (`localAddrSelector`). `IssuePreferredAddressConnID` issues the connection ID with sequence number 1, and
  `AddFromPreferredAddressForPath` keeps it for the client's migration, which is driven by `handlePreferredAddrTimers`,
  `handlePathResponse` and `handleHandshakeConfirmed`. The server distinguishes the paths by their local address
  (`isOnOtherPath`), and drops packets received on the original address after the migration (`unpackedOnPath`).
- **Persistent congestion**: the `persistentCongestionDetector` of a path keeps the packet numbers acknowledged since
  the first packet in the history, the packets declared lost since the last detection, and the packets whose frames were
  retransmitted in a PTO probe packet (`packetProbed`). quic-go removes the latter from its history, but their loss can
  still establish persistent congestion. `detectPersistentCongestion` runs after every loss detection. A migration or a
  Retry doesn't reset the state, because only packets sent after the first RTT sample count, and the next sample is
  taken after either of them. An ACK for a packet that was already declared lost doesn't prevent persistent congestion.
  `OnPersistentCongestion` resets quic-go's state for undoing window reductions after a spurious loss.
- **Session tickets** (`sessionTicket`, revision 9) contain an ID, the issue time, the cipher suite and the application
  protocol. `createServer` creates the default replay cache, and `server.go` passes it on to the configs returned by
  `GetConfigForClient`.
- **Unique connection IDs**: `newConnIDGenerator` replaces the built-in generator by a `connIDPermutation` for every
  connection, which also never issues the initial connection IDs (`initialConnIDs`). `generateUnusedConnID` is also used
  for the server's connection ID and in `doDial`.

## Checks

Before committing a merge, after `git add` (`go-generate.sh` compares the work tree with the index):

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

If quic-go changed the ACK frequency extension, also run the tests with `QUIC_GO_ENABLE_ACK_FREQUENCY=true`, including
`go test ./integrationtests/self -args -multipath=both`.

`TestFrameParserAllocs` is skipped under the race detector, since the race instrumentation allocates.

The multipath tests of `integrationtests/self` (`multipath_test.go`, and `multipath_linux_test.go` using
127.0.0.2) transfer data over two paths with packet loss, key updates, path abandonment and NAT rebinding. Also run
the picoquic interop tests, which need Docker (see [interop/multipath/README.md](../interop/multipath/README.md)):

```sh
go test -tags picoquic -count=1 ./interop/multipath/...
```

## Conformance tests

Before a release, and after merging a quic-go release, run the conformance tests below, and update the results in
[COMPLIANCE.md](COMPLIANCE.md#conformance-tests).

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
(in both roles). Peers of v0.1.1 to v0.1.3 and of v0.2.x don't negotiate multipath with this version, and the connection
must work on a single path.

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

## Releases

The version numbers are those of this module, not of quic-go. Go only accepts versions with three elements
(`vMAJOR.MINOR.PATCH`): a tag like `v0.1.4.1` is not a version, and `@latest` ignores it. A release continues the
numbers of this module's tags. v0.2.0 to v0.3.0 are releases of Relihan Myburgh's fork, and have no tags here.

1. Run the [checks](#checks) and the [conformance tests](#conformance-tests).
2. In `CHANGELOG.md`, replace the heading "Unreleased" by the version and the date. Update the status in `README.md`.
3. Push the commit, and wait for CI to pass. The module proxy keeps the first commit it saw for a version forever, so a
   tag must never be moved: fix mistakes in another release, and retract the broken one in its `go.mod`.
4. Tag the commit, and push only this tag (`git push origin refs/tags/vX.Y.Z`). Never use `--tags`: a clone that
   fetched quic-go's tags would publish them as versions of this module. Then create the release on GitHub.
