# Control socket

The daemon serves a Unix socket. The shim, `k7d` itself, and any other
language speak this socket. The wire types live in `k7d-proto`; this
page is the contract for a client that does not link that crate.

Generated artifacts, checked in and regenerated from those types:

| Path | What it is |
|------|------------|
| `proto/k7d-control-request.schema.json` | JSON Schema for every request |
| `proto/k7d-control-response.schema.json` | JSON Schema for every reply, including `error` |
| `proto/fixtures/<op>.json` | One golden request and success reply per op |

A fixture is JSON with three fields: `read_only`, `request`, and
`reply`. Parse it. Object key order is not part of the contract.
`cargo test -p k7d-proto --features schema` fails when a type changes
and these files were not regenerated.

## Path

The default path is `/run/k7d/k7d.sock`. `K7D_SOCKET` overrides it for
both the daemon and a client. The daemon creates the parent directory
at mode `0750` and the socket at mode `0660`. `K7D_ALLOWED_UIDS`, when
set to a comma-separated uid list, rejects any other peer. Unset, any
uid that can connect is accepted.

## Framing

Framing is one JSON object per line, UTF-8, terminated by `\n`. No length prefix.
A connection carries as many request/response pairs as the client
wants: write one request line, read one response line, repeat. Blank
lines are ignored. A line that is not a request is answered with
`error` and the connection stays open.

`tree_watch` is the exception. Its first reply is `tree_watching`.
Every later line on that connection is a `tree_event`, until the
client closes. Do not send another request on a watch connection.

## Handshake

A client should start with `hello`:

```json
{"op": "hello", "proto": "k7d-control", "version": 4}
```

The daemon answers with the protocol version it speaks and its own
crate version:

```json
{"status": "hello", "proto": "k7d-control", "version": 4, "daemon_version": "0.12.0"}
```

`version` is the protocol. `daemon_version` is the daemon build. A
client accepts the protocol version it was built for and one version
older, and refuses anything else. The refusal names both versions. The
daemon applies the same rule to the `hello` it receives. A client that
never sends `hello` still works.

## Errors

Every failure is a reply, not a closed connection:

```json
{"status": "error", "message": "no such VM: vm-1"}
```

`message` is human-readable text. There is no error code. A transport
failure (short write, empty read) is the client's own error; the daemon
did not produce a reply.

## sandbox_post_fork

`sandbox_post_fork` names one sandbox by exactly one of `sandbox_id`
or `pod_uid`. It runs in that guest and the reply is sent only after
the guest has finished:

- reseed the kernel RNG from fresh host entropy;
- write a new `/etc/machine-id`;
- regenerate every `/etc/ssh/ssh_host_*_key` the guest already has
  (a guest with none is left alone);
- run `/etc/k7d/post-fork.d/*` and send a gratuitous ARP.

A second call does that work again and succeeds. It does not replay
the first reply. A frozen sandbox is refused; resume it first.

`fork_vm` does none of this. A fork keeps its source's RNG state,
machine id, and SSH host keys until the caller sends
`sandbox_post_fork`. A rollout that wants byte-identical forks does
not send it.

## Read-only

These ops do not change daemon state. Anything not listed is a write.
`reattach_sandbox` is a write: a dead guest is torn down.

- `auto_warp_status`
- `capabilities`
- `doctor`
- `dump_serial`
- `hello`
- `list_vms`
- `lookup_sandbox`
- `ping`
- `pool_status`
- `sandbox_snapshot_list`
- `tree_list`
- `tree_nodes`
- `tree_watch`
- `usage`
- `vm_status`

`tree_watch` does not mutate. It keeps the connection, as described
under framing.

Each fixture records the same fact as `read_only`.

## Usage

`usage` reads one sandbox, or every sandbox when both `sandbox_id` and
`pod_uid` are omitted. Exactly one of those names selects a sandbox.
Both set is an error. An unknown id is an error. A VM with no sandbox
id is not listed.

Each row has `private_memory_bytes`, `shared_memory_bytes`,
`cpu_time_ns`, and `state` (`running` or `paused`). Private memory is
resident guest RAM that is not shared with a keyframe file. A cold
boot is entirely private. Shared memory is resident guest RAM still
shared with a keyframe. KSM pages count as private. `cpu_time_ns` is
cumulative vCPU user and system time, not a percent.

## Snapshot export

`capabilities` reports `snapshot-export: true` on both backends.
A snapshot can be copied without a dense dump, then restored and
forked on the target. `fork-cross-node`, `replicate`, and `migrate`
stay false.

`snapshot_export`, `snapshot_import`, and `snapshot_export_release`
are writes. The daemon writes the flattened view under
`/var/lib/k7d/exports/<snapshot id>` (or `$K7D_EXPORT_ROOT`) and
registers an imported snapshot. The export root is owned by `k7d`,
mode 0750; group `k7d` is the read grant for the caller that copies
the hold. It does not take credentials and it
does not open a network connection. `k7d-snapshot-mover` pushes and
pulls the bundle. Deleting a snapshot while that directory exists is
refused until `snapshot_export_release`.

A `snapshot_export` for a snapshot whose export is still running waits
for that export and returns its result. A request for a snapshot that
already has a hold returns that hold's manifest. So a caller that
times out can retry without starting a second copy. When a copy
cannot be a reflink, it keeps holes: the export root is not always on
the reflink filesystem.

A cache name such as `walk-<hash>.erofs` does not identify the bytes,
and a pod's shim image slots live under `/tmp/k7d-shim-<id>/`, which
only the exporting node has. The hold's `vm_state.json` and `fc.json`
name every read-only image as `/var/lib/k7d/images/<sha256>.erofs`
(`docker-payload-<sha256>.erofs` for the Docker payload), the sha256
of its bytes. `snapshot_import` reuses a cache file of that name only
when its sha256 matches, and refuses one that does not rather than
replace it. It installs every image the target's cache lacks from the
bundle, and points each writable Firecracker drive at the imported
snapshot's directory. The image cache is owned by `k7d`, mode 0750,
so the daemon can add images; images the shim built stay root's. The
jail paths Firecracker records, `/img/<name>` and `/disk/<name>`, are
the same on every node. A hold
exported before this change keeps the exporter's names and has to be
exported again.

The bundle config records the encoding that was used. The shared
values are zstd level 3, raw chunks as
`application/vnd.k7d.chunk.v1`, zstd chunks as
`application/vnd.k7d.chunk.v1+zstd`, and the HMAC in the OCI
annotation `org.k7d.bundle.hmac`. The config descriptor uses the OCI
type `application/vnd.oci.image.config.v1+json`. Flags override those
values; a pull whose flags disagree with the config is an error. The
chunk cache defaults to 20% of the filesystem that holds it.

## Replication

`replicate_copy`, `replicate_restore`, and `replicate_fork` copy a
snapshot into another directory on this host and fork it there. `src`
(or `dir`) is one VM when it contains `memory.bin`, or a cluster of
those directories. A cluster is that same loop, once per VM.

The daemon writes `host-stamp.json` into the snapshot directory when
the snapshot is taken. That file is the source CPU profile and the
VMM version (`kvm:<KVM_GET_API_VERSION>` or
`firecracker:<release>`, with the `v` from `firecracker --version`).
`replicate_copy` and `replicate_restore` read it from the snapshot.
The daemon measures the target itself: the same CPU profile it
publishes, and the KVM API version or the Firecracker release named
by the snapshot's stamp. Those stamps stay out of the request.
The copy is refused before any payload byte is read unless both
profiles are `AuthenticAMD`, the same family, the same `k7d-bundle`
profile, and the same VMM version. Intel to AMD is refused, and so is
Intel to Intel. The profile hash is the guest-visible CPUID leaves
and the XSAVE mask after host APIC ids are cleared (leaf 1 `ebx`
bits 31:24, leaf `0xB` and `0x1F` `edx`, leaf `0x8000001E` `eax` and
`ebx`). Two hosts that differ only in those ids match.

`src` must be inside the snapshot store
(`/var/lib/k7d/disks/snapshots`, or `$K7D_SNAPSHOT_ROOT`). `dst` and
`dir` must be inside `/var/lib/k7d/replicate-staging` (or
`$K7D_REPLICATE_STAGING`). A path with `..`, a symlink whose target
leaves that root, or an absolute path outside it is refused.

The daemon does not open a network connection. `replicate_copy`
writes a sparse tree into the staging directory on this host. k7
copies that directory onto the other node's staging directory. The
pair test did this by mounting the other node's staging directory
with `sshfs -o reconnect,cache=no` and copying into the mount, so
only chunks the target lacked crossed the network. The other node's
`replicate_restore` registers the tree. k7 copies a snapshot into
another node's store.

A directory with `memory.bin` is a keyframe. A directory with only
`delta.pack` is a delta: the copy is refused, before the pack is
written, when the target has no `memory.bin` for that pack's K7DL
generation (`gen-<id>/memory.bin` or `keyframe.id`). A keyframe in
the same copy is written first and satisfies the delta. The pack is
not expanded into a dense `memory.bin`. Chunks come from
`k7d-bundle`. A chunk the destination already has is not written.
Holes are not written. Disk ranges come from the extent map: an
extent that still shares the destination's physical address is not
read.

`replicate_restore` is that copy into the snapshot store, one `snap-`
id per VM. If member k of a cluster fails, the `snap-` ids this call
already published are removed. `replicate_fork` calls `fork_vm` on
each of those ids, in order, and stops at the first error. With
`sandbox_id`, `pod_uid`, `pod_namespace`, and `pod_netns` (one
snapshot only) the fork is registered as that pod's sandbox. The
caller then runs `sandbox_post_fork`. A fork that skips it keeps the
source's CRNG state and machine-id.

A pod resumed from a snapshot never boots fresh. k7 marks the
replacement pod `k7.katakate.org/resume: <keyframe id>` (next to
`k7.katakate.org/fork-of`), and the shim forks that imported keyframe
at sandbox Create and adopts the container already running in the
guest. containerd forwards the key because the `k7` and `k7-fc`
runtime blocks list it in `pod_annotations`; `install.sh --with-k3s`
adds it to an existing block. The pod therefore exists before the
fork call: `replicate_fork` for that sandbox, that snapshot, and that
pod UID returns the VM the shim forked, and a retry returns it again.
If the sandbox already runs any other VM (one booted fresh, or a fork
of a different snapshot), `replicate_fork` refuses it and names the
annotation. `k7.katakate.org/resume` cannot be combined with
`fork-source-vm`, `fork-source-cluster`, or `cluster-id`.
`k7-replicate copy` and `k7-replicate restore` are the same functions
from the command line. The command reads `host-stamp.json` and the
daemon's `/run/k7d/cpu_profile.json`, and measures the VMM version
itself.
