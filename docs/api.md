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
{"op": "hello", "proto": "k7d-control", "version": 3}
```

The daemon answers with the protocol version it speaks and its own
crate version:

```json
{"status": "hello", "proto": "k7d-control", "version": 3, "daemon_version": "0.11.0"}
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
- `vm_status`

`tree_watch` does not mutate. It keeps the connection, as described
under framing.

Each fixture records the same fact as `read_only`.

## Snapshot export

`snapshot_export`, `snapshot_import`, and `snapshot_export_release`
are writes. The daemon writes the flattened view under
`/var/lib/k7d/exports/<snapshot id>` (or `$K7D_EXPORT_ROOT`) and
registers an imported snapshot. It does not take credentials and it
does not open a network connection. `k7d-snapshot-mover` pushes and
pulls the bundle. Deleting a snapshot while that directory exists is
refused until `snapshot_export_release`.

The bundle config records the encoding that was used. The shared
values are zstd level 3, raw chunks as
`application/vnd.k7d.chunk.v1`, zstd chunks as
`application/vnd.k7d.chunk.v1+zstd`, and the HMAC in the OCI
annotation `org.k7d.bundle.hmac`. The config descriptor uses the OCI
type `application/vnd.oci.image.config.v1+json`. Flags override those
values; a pull whose flags disagree with the config is an error. The
chunk cache defaults to 20% of the filesystem that holds it.
