# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.12.0] — 2026-12-29

### Breaking

- The control protocol stays version 4. Version 3 is still
  accepted, so a 0.11.0 client and k7 0.x still connect. Version 2
  is two behind and is refused.

### Changed (breaking)

- A 0.11.0 client that sends `create_vm` with no `backend` used to
  get native and now gets Firecracker. Virtiofs is refused. The guest
  has no host vsock CID. Live dilation follows the Firecracker path.
  Native stays available by `backend: native`, the annotation, or
  RuntimeClass `k7`. On k3s the CRI does not stamp the handler and
  RuntimeClass `k7` has no ConfigPath, so that empty shim signal stays
  native. RuntimeClass `k7-fc` is the field `firecracker`. A sandbox
  record or a snapshot that omits `backend` stays native. Native is
  one trust domain per host: every VM shares the daemon process.
- `K7D_POOL_BACKEND` defaults to `firecracker`, so a create that omits
  `backend` is served from the pool. An operator who set
  `K7D_POOL_SIZE` and relied on the native default must set
  `K7D_POOL_BACKEND=native`. A native create misses a firecracker-only
  pool and cold-boots.

### Added

- A native guest booted without vsock keeps CID 0. The helper listens
  on vsock only when a virtio-vsock device (id 19) is present;
  `/dev/vsock` alone is the protocol family and is not a device.
  Otherwise it listens on COM2. After a restore-swap, reconnecting
  that guest no longer waits for the boot marker the old serial
  buffer took with it. The new UART has RX interrupts turned back
  on, so the ping wakes the helper instead of timing out as
  `Vsock { cid: 0 }`.
- `replicate_fork` takes `sandbox_id`, `pod_uid`, `pod_namespace`, and
  `pod_netns` and passes them to `fork_from_snapshot`, the same way the
  upgrade handoff does. Omit them and the call still decodes. The
  control protocol stays 4, and version 3 is still accepted.
- `sandbox_post_fork` runs in one guest after `fork_vm`: reseed the
  CRNG, write a new `/etc/machine-id`, regenerate SSH host keys the
  guest already has, run `/etc/k7d/post-fork.d/*`, and send a
  gratuitous ARP. `fork_vm` itself still leaves the fork
  byte-identical.
- `usage` reports one sandbox, or every sandbox when both names are
  omitted. Each row has `private_memory_bytes`,
  `shared_memory_bytes`, `cpu_time_ns`, and `state` (`running` or
  `paused`). Keyframe-shared bytes are resident file pages, including
  a file mapped by only one process.
- A Firecracker snapshot restores on the version that wrote it.
  `pins.env` `REVOKED` stops start, restore, and fork. `k7d
  firecracker gc` removes a version only when it is not the default
  and nothing is using it.
- A sandbox snapshot survives pod teardown. `StopVm` drops the VM and
  leaves the snapshot. Only an explicit delete, or a budget refusal
  at creation, removes it.

### Fixed

- Usage of a Firecracker sandbox with more than 3 GiB of memory: k7d counts
  both parts of its memory. Before, the call failed, and k7 could not move
  such a sandbox to another node.
- A sandbox can have 32 GiB of snapshots by default, not 16 GiB, so a 10 GiB
  sandbox can have a snapshot and also be suspended.
- A command without a terminal goes on when a snapshot or a live fork
  cuts its connection into the guest: `kubectl exec` and the CRI connect
  again and lose no output and no input. A terminal session still ends.
- `kubectl exec -i` and `kubectl cp` into a sandbox did not work: a command
  without a terminal got no input, its output arrived only when it ended, and
  output that is not UTF-8 text was changed. Input and output are now passed on
  as they come, byte for byte.
- About one pod in 300 started ten seconds late: a helper program that ended at
  once was reaped before the shim could wait for it, and the first attempt
  failed. The same race could hide that a helper had failed. The shim now waits
  for its own helpers only.
- A native sandbox could stop answering some time after a snapshot, a
  suspend or a fork, and so could every fork of it: a console write that was in
  progress at the snapshot never continued, and the guest agent blocked
  when the console buffer was full. The restored console now continues it.
- The release has `k7d-snapshot-mover`, which copies an exported snapshot to
  and from S3 or an OCI registry. Its new `delete` command removes one.
- Export and import of a snapshot no longer read and hash the empty parts of
  its disk, so a mostly empty disk is copied much sooner.
- `k7d-snapshot-mover delete` works with S3 servers that write characters as
  numeric references in their object lists.
- A native snapshot, suspend or fork no longer ends the sandbox on a kernel
  that refuses to write back a CPU register it reported itself, as
  OpenShift's kernel does on AMD Zen 2.
- A native guest no longer stops during boot when k7d runs inside a VM. KVM
  sometimes left the guest's timer interrupt undelivered; k7d now notices
  and makes KVM deliver it.
- On Ubuntu and Debian, a system update no longer restarts k7d, which
  ended every running VM: the installer tells `needrestart` to leave it.
- A Firecracker point that was cut short, by an error or a daemon
  crash, no longer leaves the next one incomplete: the next point is
  Full. A restarted daemon keeps the last whole point.
- On containerd, a snapshot could not be restored after its pod was
  deleted: it named image files in the pod's shim directory, which goes
  away with the pod. A snapshot now keeps its own copy of them. A fork
  can also be forked or snapshotted after its source pod is gone.
- `sandbox_pause` takes the pod in the request (`pod`), and reads the
  probes from it. It used to need `kubectl` on the node and a kubeconfig
  that uid `k7d` can read, so it failed on a worker node and on a k3s
  server with the default file mode. Without `pod` it still does that.
- With stock containerd or RKE2, a `k7-fc` pod failed with "hostPath /
  unsupported PVC volumes are disabled", because the pod's own
  `/dev/shm` directory was taken for a user hostPath. Their sandbox
  directories are now recognized, as those of k3s and CRI-O were.
- On a first install, `/var/lib/k7d/trees` stayed off the reflink disk
  because the daemon, now uid `k7d`, cannot create the link itself.
  Every snapshot keyframe was a full memory copy. `install.sh` creates
  the link. It also stops when `mkfs.xfs` is missing and warns when
  `mkfs.erofs` is.
- A native `sandbox_snapshot` failed after the memory dump with
  `KVM_GET_API_VERSION: Invalid argument`. The host stamp's ioctl
  omitted its argument; the kernel requires that argument to be 0
  and returns `EINVAL` otherwise. The snapshot was thrown away and
  the caller's snapshot object stayed empty.
- The snapshot content digest walks extents and hashes fixed-size
  blocks of the logical bytes. An all-zero block is the same marker
  whether it is a hole or written zeros, so the digest follows the
  content. The prefix is `sha256-v2:`. A digest stored by rc1 or rc2
  uses `sha256:` and is not compared with it. Hashing an 8 GiB
  sparse scratch disk as a solid run of zeros took longer than the
  caller's snapshot deadline, so the snapshot object stayed empty
  while the daemon still published the copy and later retries
  filled the per-sandbox budget.
- `install.sh` snapshots live sandboxes before it restarts k7d and the
  new process forks them back under the same sandbox ids. A restart
  of the running daemon drops every VM, including Firecracker, and
  deletes the reattach records, so lookup, exec, and rollback all
  failed after an upgrade from 0.11.0. The checkpoint is taken by the
  new binary against the daemon that is still serving, which is what
  makes it work when that daemon is 0.11.0. Native rollback of a
  sandbox restored that way retargets the snapshot's writable disks
  at the files the restored VM has; the captured paths name a scratch
  image the previous process deleted. One snapshot that cannot be
  restored is written to `handoff.failed.json` and the daemon still
  serves; a checkpoint that aborts deletes the snapshots it already
  took. The guest that comes back is the checkpoint, not the instant
  of the restart: guests are not paused across that gap, and the
  `k7d.upgrade=handoff` snapshots are left in place because the
  restored sandbox maps them. Pausing for the gap, and removing those
  snapshots, are follow-ups.
  `upgrade_from_0_11_0_keeps_live_sandboxes` passed in 71.52s on
  `#406` at `0d4ab61d`, exit 0. The public v0.11.0 tarball sha256
  is `1c7f38b3491f63645164c93f46c1ca8e487470ee5ab82958170d60941bc738a4`.
  `PASS upgrade 0.11.0 -> this tree`.
- `install.sh --with-k3s` no longer treats the `Do NOT add
  BinaryName` comment as a `BinaryName` key, so a second run can
  finish on a template that already has both runtime blocks.
- Firecracker rollback no longer deletes the sandbox when the
  persistent TAP is already in the pod netns. The live TAP is parked,
  the replacement is loaded first, and a failed reattach puts the
  running VM back.
- A cold snapshot no longer injects `TRANSPORT_RESET` into a source
  that keeps running. The event goes to the restored VM.
- `serde_json` is 1.0.157 and `pin-project-lite` is 0.2.19.

- A Firecracker sandbox was lost in an upgrade from 0.11.0 on newer
  kernels. The kernel reports a link name that is already taken in
  two different wordings, and the restore recognised only one.
- On an Intel CPU with two kinds of core, a node could refuse its own
  snapshot with `cpu profile mismatch`. The profile is now always read
  on the lowest-numbered allowed CPU.
- A snapshot delete that stopped halfway made every new snapshot fail.
  Startup now removes what such a delete left.
- A daemon that stopped during keyframe cleanup could later delete the
  first keyframe while a suspended node still needed it.
- Resume finds the memory generation of a suspended tree node when the
  node it was forked from was prepared later.
- A snapshot cannot be deleted while `tree_adopt_cluster` holds a VM
  that was restored from it.
- `prepare_fork_source` removes its directory when it fails. It used
  to leave up to the guest's RAM size in `TMPDIR`.
- `snapshot_export` keeps sparse files sparse when source and target
  are on different filesystems, and accepts the shim's image slots.
- `snapshot_import` names cached images by the sha256 of their bytes,
  so an image that another node built differently no longer collides.
- A pod with the annotation `k7.katakate.org/resume` starts from that
  snapshot. The shim used to boot it fresh.
- `install.sh` no longer stops when the running daemon lists a sandbox
  whose record is gone.

### Security

- k7d and `install.sh` set the owner of state directories through an
  open descriptor and do not follow links there. Before, uid `k7d`
  could make root change the owner of another path.

### Changed

- The crate and `packaging/install.sh` are version 0.12.0.

## [0.11.0] — 2026-12-04

### Breaking

- A Firecracker snapshot records the Firecracker version that wrote it
  (`firecracker_version` in `fc.json`). Load refuses a snapshot whose
  version is not the running Firecracker, and a snapshot with no
  stamp. The error names both versions (a missing stamp is the word
  `missing`) and says the snapshot must be re-created. Snapshots
  written by k7d 0.10.x have no stamp, so they do not load on 0.11.0.
  A v1.16.2 vmstate does not load on v1.18.0 (`PUT /snapshot/load`
  returns HTTP 400, `bitcode error`); this check refuses it first.

### Fixed

- CRI-O docker on OpenShift `restricted-v2`. v0.10.0 A1 never became
  Ready: `runc exec` inherited the container uid and could not create
  `/usr/local/lib/docker` (CHALLENGES #339). The guest kernel also sets
  `CONFIG_TUN=y`, which Kathará's vde plugin needs.

### Added

- In-guest Docker on CRI-O, for A1, A2, A3, and A4 only. Tested on
  single-node OKD 4.22 in a VM with nested QEMU KVM, 48 GiB and
  12 vCPU, not bare metal. Each pod was admitted with SCC
  `restricted-v2`. A2 ran Kathará 3.8.4. A3 ran Batfish with a 29Gi
  limit and a 25600 MiB heap, not 32 GiB. The guest Docker engine was
  29.10.1. The 0.11.0 tarball is
  `k7d-v0.11.0-x86_64-linux.tar.gz`, sha256
  `1c7f38b3491f63645164c93f46c1ca8e487470ee5ab82958170d60941bc738a4`.
  On that tarball, the same nested disk: A1 passed in 186s
  (`restricted-v2`, guest MemTotal 4098160 KiB), A2 passed in 135s,
  A3 passed in 135s, and A4 is that same `restricted-v2` admission.
- `post_fork` agent op and `AgentClient::post_fork`.
  Each fix-up runs only when asked, so RL forks stay byte-identical:
  - It credits 64 bytes of host entropy and re-keys the guest CRNG
    (`RNDADDENTROPY` + `RNDRESEEDCRNG`). Without this, two forks of one
    VM read the same `/dev/urandom` bytes. Measured on both backends.
  - It sets the hostname.
  - It writes a fresh `/etc/machine-id`.
  - It regenerates every `/etc/ssh/ssh_host_*_key`, and fails loudly
    without `ssh-keygen`.

  Every call runs the executables in `/etc/k7d/post-fork.d/` and sends a
  gratuitous ARP for each IPv4 address on an up interface.
  `PostFork::tenant` asks for everything.
- Agent token. A guest booted with `k7d.agent_token=<hex>` on its kernel
  cmdline refuses any connection whose first line is not
  `{"type":"auth","token":…}`. `AgentClient::authenticate` presents the
  token and presents it again after a Firecracker vsock reset.
  `k7d::api::new_agent_token` makes one. Every native VM gets one at
  `Vm::build` when the cmdline does not already carry one. The agent
  accepts only the host's vsock CID, hides the token from
  `/proc/cmdline`, and `post_fork` calls `rotate_token` so a fork does
  not keep its source's token. The host copy is
  `/run/k7d/agent-tokens/<cid>` mode `0600`, which `connect_vsock` reads.

### Changed

- Guest pins for 0.11.0. Each digest is the one the upstream release
  publishes.
  - Guest kernel stays 6.12.10. 6.12.120 is deferred to 0.11.1.
    On AMD-0, `test_fork_creates_independent_copy` reconnected to the
    source on 6.12.10 (5/5) and timed out on 6.12.120 (5/5,
    `Agent(Timeout)`). The tarball sha256 recorded for 6.12.10 is
    `4a516e5ed748537a73cb42ec47fbbeb6df8b1298e8892c29c0e91de79095b297`.
  - Firecracker and jailer default to v1.18.0 (was v1.16.2). Archive
    sha256
    `1ac8eec866dd5eea14efecf6323e22b23eea24054545338a5b34bc5bca6623cd`,
    firecracker
    `b33f46cd6d88834cf6a4f8d184f08f219809c636236bffd286d233a60602a2ba`,
    jailer
    `ddadbaa15b5c942271a83b7040ca7259c8ccf92a9e08d44cce0b86fa407ba460`.
    A Full snapshot written by v1.16.2 does not load on v1.18.0:
    `PUT /snapshot/load` returns HTTP 400 (`bitcode error`). v1.18.0
    does not migrate that snapshot.
  - Guest runc 1.6.0. sha256
    `84da88622bbfa6dcccf52262ef52e81847ff5831190be71fdc7db1358bd199a4`
    (was 1.2.5).
  - Docker static engine 29.10.1 (was 27.5.1), tarball sha256
    `061642059fa7f2ed9b2f04a327a951cff4249585cf04b2661c2a6539197c9962`.
    Compose 5.8.1 (was 2.32.4), sha256
    `cf2713394ca63900da5d00e0be12045634cea93a504e1ab2f2ae24eed7f2d359`.
    buildx 0.39.1 (was 0.20.0), sha256
    `903090816da68f8bc1a2ff5346dd163a5adacfce4548d003c75df42cd47a9bf4`.
    iptables stays 1.8.11 nft.
- The release tarball ships the pinned Firecracker and jailer next to
  `fc-pins.env` (a copy of `guest/fc/pins.env`). `install.sh` checks
  those digests and installs the binaries. `--with-crio` and
  `--with-k3s` stop if either binary is missing or does not match the pin.
- Live forks keep the clock they were captured at (`frozen`): native
  warm and batch forks, and Firecracker batch and cluster forks.
  Restores of a stored snapshot, `tree_resume`, and rollbacks to an old
  point stay `wall`. A Firecracker child of a source that stayed paused
  since its last point is `wall`, so it does not wake behind its source.
- Firecracker v1.18.0 is the default backend for sandboxes
  (`docs/backends.md`). It gives each VM its own jail, its code has been
  audited, and only the jail can open its vsock socket. A snapshot
  written by v1.16.2 does not load on v1.18.0 (`PUT /snapshot/load`
  returns HTTP 400, `bitcode error`). Native stays the
  backend for trusted fleets. The `VmConfig.backend` serde default is
  unchanged in this release. 0.12.0 changes a new create: omitting
  `backend` is Firecracker. A 0.11.0 record that omits it stays native.

### Security

- Bug #67 is closed on the native backend. The daemon passes an agent
  token to every native VM, and the agent refuses a vsock connection
  that does not present it. Firecracker guests were not in this bug:
  their vsock is a socket inside the jail.

## [0.10.0] — 2026-11-22

k7d runs on OpenShift. The shim is a CRI-O `vm` runtime, a guest's
virtio devices can sit on a PCI bus, and a single-node OKD 4.22 boots
inside a k7d VM from its installed disk.

### Added

- CRI-O support: `packaging/install.sh --with-crio` registers `k7` and
  `k7-fc` as CRI-O `vm` runtimes (`/etc/crio/crio.conf.d/50-k7.conf`)
  and installs the shim a second time as `containerd-shim-k7-v2`, the
  name CRI-O 1.32–1.36 require. On OpenShift the shim drops SELinux
  labels (the guest has no LSM), refuses non-zero `hugepageLimits`, and
  joins a delegated `crio-<id>.scope` so `cpuset` stays enabled on the
  QoS slice. Proven on single-node OKD 4.22 (CRI-O 1.35.5) for both
  `k7` and `k7-fc`.
- `VmConfig.transport`: `mmio` (default) or `pci`, k7d's own legacy PCI
  bus with one virtio-pci function per device, for guest kernels built
  without `CONFIG_VIRTIO_MMIO` (RHCOS, CentOS Stream CoreOS). Native
  backend only; `k7d-fc` refuses it. k7d can boot a `coreos-installer`
  disk from the disk itself by reading its GRUB/BLS entries
  (`k7d::bls`), without firmware or a GRUB binary. On that path a
  single-node OKD 4.22 installs itself and reaches node `Ready`.
- `tree_resume` takes `clock`: `wall` (default) wakes the guest at real
  now, `frozen` leaves out the time the snapshot spent at rest. The
  response reports `at_rest_ms`, and a `wall` resume after more than
  about a day logs that cluster certificates may have expired.

### Changed

- The root README is a short, neutral project overview.
- The size claim is measured, not estimated: `make loc` counts code per
  design bucket from a manifest that fails on unlisted files, and
  `make loc-firecracker` applies the same rules to Firecracker. The
  README's "under 30k lines for the VMM and shim" becomes ~8k for the
  machine and ~13k with live fork and the clock owner.
- `vm.rs` and `network.rs` are split by concern (`vm/{mod,clock,fork_ops}.rs`,
  `network/{mod,virtio_net}.rs`). Pure moves; module paths are unchanged.

## [0.9.0] — 2026-10-07

Warm-forked pod sandboxes keep their network. Every host-bridge
network gets its own network namespace, so a fork and its live source
have egress at the same time.

### Fixed

- Warm forks of pod-backed sandboxes (k7d and k7d-fc) lost their
  network: the fork's NIC was missing (native) or sat outside the fork
  pod's netns (Firecracker), which could also bypass the pod's network
  policy. `fork_vm` takes the fork pod's netns from the shim and gives
  the fork its own bridge with a TAP at the source's `vm_index`, attached
  into the fork pod netns with NAT. A pod-backed fork with no netns
  fails loudly (CHALLENGES #283).
- A second `tree_suspend` on a parked node returns `BadState` instead of
  "node not found" (CHALLENGES #286).
- `set_dilation` matches the longest tree id, then the single guest of a
  one-VM tree (CHALLENGES #287).
- Per-VM CPU samples read the vCPU thread's own task stat instead of the
  whole process, which clamped every node to 100% (CHALLENGES #293).

### Changed

- One network namespace per host-bridge network. Each
  `k7-br-<id>` bridge moves into `/run/netns/k7-br-<id>` behind a `/30`
  uplink veth from `198.18.0.0/15`; guests keep `10.200.0.0/24`. Two
  networks with the same guest IP (a fork and its source) both have
  egress. Pod-backed sandboxes never build the netns. Startup and the
  orphan sweep reap stale `k7-br-*` netns (CHALLENGES #283, #284).

### Added

- `set_dilation_policy` and a per-VM CPU tick sample for the k7view
  observer (fork N children, dilation ladder presets, live CPU).

## [0.8.0] — 2026-09-28

Cluster keyframes pause for the residual, not the guest's RAM. A tree
can opt into a dilation policy and into KSM. The fake-GPU fixture
grows a count, per-GPU DCGM series, device IDs, and Kueue flavors.

### Added

- Coordinated cluster keyframe: `tree_adopt_cluster`,
  `tree_create_cluster`, and in-tree children cut every native member
  at one instant. Live pre-copy writes RAM while the guest runs, so
  the pause is the residual rather than guest RAM. An adopted root
  keyframe can be refreshed into a new generation. `TreeCreated`
  reports `pause_ns` and `max_pause_ns`.
- Opt-in per-tree dilation policy (`fixed` / `down` / `track`) with
  caller knobs for window, saturated, quiet, cadence, and ladder.
  The default stays `fixed` and starts no loop. Intel live
  `SetDilation` re-arms in-flight LAPIC timers (VMX preemption timer).
- Opt-in per-tree KSM (`ksm: true` on `tree_create_cluster` /
  `tree_adopt_cluster`, off by default, inherited by forks). Guest
  RAM is marked mergeable after the guest is running. Same-tenant
  hosts only; k7d does not start `ksmd`.
- Resume applies the checkpoint's own dirty delta.
- Fake GPU fixture: `FAKE_GPU_COUNT` (default 2), `Allocate` sets
  `NVIDIA_VISIBLE_DEVICES` to the kubelet-assigned `fake-gpu-N` IDs,
  one DCGM series per device, product and topology labels with Kueue
  flavors `fake-h100` / `fake-l40s`, and a RayJob on digest-pinned
  `rayproject/ray:2.47.1-py311`. Mock only.
- `tree_drop` tears a tree down. `list_vms` / `vm_status` stay the
  sandbox registry; adopted members are reached through
  `tree_nodes.live_guest_cids`.

### Fixed

- Close log-bridge FIFOs so a fork source can tear down.
- `stop_vm` on an id adopted into a tree errors and does not free
  tree disks. `tree_prune` of the root and `tree_drop` release the
  broker pins for those ids.

## [0.7.0] — 2026-09-19

Privilege separation: a node broker (root) and a VM broker (uid `k7d`).
Intel warm-fork carries CET/XSS. Firecracker jail integrity and disk
reclaim.

### Added

- Privilege separation: node broker (root) / VM broker (uid `k7d`);
  `net.*`, `virtiofsd.spawn`, pinned-descriptor, and `fc.*` verbs;
  `K7D_PRIVSEP` on by default.
- Exec helpers from a pre-seccomp spawner; smaller daemon seccomp filter.
- Measured capability bounding set and `ProtectSystem=strict`.
- Standalone Firecracker pods survive a VM-broker restart
  (`K7D_VM_BROKER_RESTART`).
- README k7d vs k7d-fc comparison table.

### Fixed

- Intel hosts: carry IA32_XSS / CET / SSP across warm fork; auto-warp
  on lapic-deadline guests.
- `k7d.service` 226/NAMESPACE on join nodes before kubelet exists.
- Firecracker jail integrity: CLOEXEC fds, `0700` staging, `O_PATH`
  hostPath, k7d-fc resume→exec.
- Reclaim the disk tier: sweep test trees, GC base images, fail loud
  on ENOSPC.

## [0.6.0] — 2026-09-12

A second VMM: stock Firecracker under the jailer (`k7-fc`), plus
dockerd as an agent-supervised guest service. Shim and guest
confinement tighten; forks refuse a missed virtio park.

### Added

- Firecracker engine: boot the k7d guest on stock Firecracker + jailer,
  CRI pods on RuntimeClass `k7-fc` (ConfigPath, PodOverhead), Diff
  snapshot → reflinked base → LoadSnapshot fork, cluster fork,
  suspend/resume, warm pool, and CRI exec / kube Ready.
- `dockerd` as an agent-supervised guest service (overlay2 on a
  per-sandbox virtio-blk disk; forkable). The release tarball ships
  the payload under `docker/` (`install.sh` → `/usr/local/share/k7d/docker`).

### Fixed

- Pass OCI confinement through to guest runc; do not follow symlinks
  under virtiofs hostPath shares; data-disk exclusivity, socket mode,
  and bounded agent lines.
- Validate virtqueue geometry at the guest→host boundary; refuse a
  fork when a virtio worker misses the 200ms park.
- `Kill(SIGTERM)` reports the real exit code.
- Pool `compatible()` sees dilation and `data_disks`; `create_vm`
  fails when a requested CNI attach cannot complete; Firecracker live
  lookups cover data disks, serial dump, and tree members;
  `evict_subtree` reaps parked disk clones.

## [0.5.0] — 2026-09-06

The public tree now ships the gym and the carried KVM dilation patch.
Ubuntu TreeFork hunts stay up across a daemon crash, a held apiserver
session, and a Redis write in flight. Scenario packs get a scripted
runtime.

### Added

- Public publish tree includes `gym/` and `utils/kvm-dilation/` (carried
  KVM continuous ×N dilation patch plus install/revert).
- `make helm-pin` installs the pinned helm v3.16.4 used by Ubuntu
  Cilium/Tetragon bring-up.
- Scenario pack format and a scripted gym runtime.
- Held Ubuntu apiserver watch and ClusterIP TCP across TreeFork.
- Rehydrate an Ubuntu tree after `k7d` is killed with SIGKILL.
- Redis mid-write Ubuntu TreeFork hunt.

## [0.4.0] — 2026-09-03

Guest time warp sits next to warm fork: a cluster can jump idle wall
clock, dilate KVM time, and still snapshot and fork. Mid-tree forks
take O(divergence) reflink keyframes. A host-enforced network jail
contains a rogue agent, and the gym can fork, prepare, and score a
live red-vs-blue match.

### Added

- Guest time warp: lockstep forward jump (`WarpClock`), auto-warp of
  idle wall time, continuous KVM dilation (validated at N=8),
  bidirectional N, adaptive N on a paused cluster, snapshot/fork of a
  dilated VM, and fork at a different N than the source.
- Two-arm time-warp benchmark: 1.83× wall-clock at zero fidelity delta;
  dilation-N sweep as a fidelity-cost curve; ×8 dilated fork-tree clip.
- Reflink keyframes: O(divergence) fork points down the tree; inherit
  an ancestor keyframe so a mid-tree prepare is not required.
- Gym: `POST /env/{id}/fork`, `POST /env/{id}/prepare` (memory.bin, no
  new VM), AutoWarp jump | micro | dilate on `POST /lease`,
  `GYM_SCOREBOARD=grpo`, live red-vs-blue self-play, relay soak harvest.
- Dual-child Ubuntu cluster write isolation, and rollback after a dirty
  child.
- Rogue-agent network jail: egress policy, host lockdown, per-TAP
  anti-spoof, conntrack/rate caps, AppArmor deny `AF_VSOCK`.
- Fake GPU + DCGM fixture on Ubuntu k3s, then JobSet, TrainJob /
  Kubeflow Trainer, Kueue, KubeRay, and Soft-RoCE — each then forked.
- `k7d doctor` (CLI + `{"op":"doctor"}`): `/dev/kvm`,
  `/dev/vhost-vsock`, `/dev/net/tun`, cgroup v2.
- `k7d quickstart`: busybox 3-node tree, 4 forks, both fork clocks
  (~105 ms CI guest / ~1.1 s Ubuntu k3s+Cilium+Tetragon).
- k7view fork-tree videos with a real no-fork baseline; blog #7.

### Fixed

- Unprivileged Ubuntu pod exec under `k7-deny-vsock`.
- Host rpcbind/NFS listening on `0.0.0.0:111` (Portmapper reports).
- Gym returning 502 on a downed Tetragon API instead of scoring it.
- Live mid-tree `/fork` documented as 23 s; measured 0.51 s.

### Changed

- README: Mermaid diagrams, time-warp section, both fork clocks in the
  hero table; asciinema hero GIF dropped.
- TreeFork budgets asserted on daemon `latency_ns`.
- Public sanitizer widened; public markdown no longer carries spec ids
  or leftover HN wording.
- Fixture plots stamped synthetic, not trained.

## [0.3.0] — 2026-08-23

Ubuntu 24.04 is now a first-class guest: a three-node k3s cluster boots
on bare VMs, takes Cilium, Tetragon, and Longhorn, and still warm-forks.
A gym checks out those nodes, a tree jailer contains them, and an MCP demo
plus live viewer show a cluster-fork incident end to end.

### Added

- Ubuntu 24.04 guests on `create_vm`, then k3s on those nodes and a warm
  fork of the running cluster.
- Cilium 1.16.10 and Tetragon 1.7.0 on the Ubuntu cluster, with
  fork-and-diff of Tetragon events.
- Longhorn on Ubuntu nodes, plus persistent data disks that survive a
  warm fork as reflink-CoW copies.
- Single-node gym: checkout, act, score, TTL reap; a v0 fault catalog
  (inject / contain / restore); a gym router with sticky groups and
  drain; Tetragon scoreboard and reset arm.
- k7d MCP server and an incident demo (fork, inspect, remediate), with
  k7view as a live observer for cluster-fork trees.
- Tree jailer: virtiofsd sandbox, nft net jail, per-tree cgroup, and
  daemon seccomp (enforce by default).
- Checkpoint policy: restore-chain cap, incoming eviction, disk guard.
- Fork-under-load correctness checks and dirty-page divergence plots.

### Fixed

- Guest NAT egress collapsing to ~50 KB/s.
- vhost-vsock ring pages were missing from the warm-fork dirty set, so
  a child could boot from a stale `used.idx`.

### Changed

- Ubuntu bare-VM is the exclusive gym / GRPO substrate. The tiny
  busybox guest and nested-runc inner-k3s stay in CI.

## [0.2.2] — 2026-08-19

Inner-cluster fidelity and guest-kernel work. Add-ons survive a warm fork,
Cilium can replace kube-proxy inside the guest cluster, and the guest grows
iSCSI/NFS plus eBPF plumbing.

### Added

- CoreDNS, ServiceLB + Traefik, local-path PVCs, metrics-server, and
  NetworkPolicy proven across a warm fork on inner-k3s.
- HPA scale-up with post-fork divergence, an etcd datastore profile, and
  ArgoCD GitOps on a forked cluster, plus an add-on support matrix.
- Guest kernel: Cilium eBPF datapath and Longhorn v1 iSCSI/NFS, with BTF.
- iSCSI + NFSv4 guest userspace, checked against a real target.
- Cilium as the inner CNI (kube-proxy replaced), riding a warm fork.
- Guest-kernel hooks for kprobes, ftrace, and BPF LSM.

### Fixed

- A ~1% unreachable warm fork (`vcpu_events` + net TX kick) and an fd leak.
- Shared-cluster integration tests no longer collide; stranded host
  resources are swept.
- The test suite runs one VM-booting binary at a time so a failure names
  the binary.

### Changed

- The VMM+shim size claim is now ≤30k LOC (was ≤25k).

## [0.2.1] — 2026-08-16

Patch release. `k7d --version` on a machine with a running daemon no longer
takes down that daemon's control socket.

### Fixed

- **`k7d --version` used to start a second daemon that stole the live
  control socket and deleted it on exit.** `main()` parsed only `--socket`
  and fell through to the serve path for everything else, and `serve()`
  opened by unconditionally unlinking whatever sat at the socket path — so
  an informational flag displaced the running daemon's socket and left a
  unit that reported `active` with no socket for any shim to reach.
  `--version`/`-V`/`--help`/`-h` now answer and exit before anything else,
  and `serve()` probes the path with a connect first: a live listener is
  `AddrInUse` and a refusal to start, not a silent displacement.
- The test suite runs one integration-test binary at a time (enumerated
  from `cargo metadata`), so a failure names the binary and VM-booting
  tests no longer compete across binaries.

## [0.2.0] — 2026-08-16

Second release. Bigger guests boot, container writes land on a real disk
instead of guest RAM, a restored guest knows what time it is, and an idle
vCPU costs ~1% of a core rather than 100%.

### Added

- **Writable storage on a host disk (`k7d.katakate.org/scratch-size`).** A
  container's overlay upper now lives on a sparse ext4 image attached as a
  read-write virtio-blk device (default 8 GiB) instead of a RAM-backed
  layer. Writable capacity is no longer tied to the pod's memory limit, and
  filling it gives the writer `ENOSPC` instead of guest-wide memory
  pressure. A warm fork gets a reflink-CoW copy, isolated from parent and
  siblings; the image is unlinked with the VM.
- **Per-container ephemeral-storage limits
  (`k7d.katakate.org/container-scratch-size`).** A `name=size` list over
  Kubernetes container names, e.g. `builder=2Gi,logger=64Mi`, gives each
  named container its own image so an overrun stays that container's
  problem. Opt-in: each image spends one of the VM's virtio-MMIO device
  slots, and a pod using it is served by fork rather than the warm pool.
- Guest ephemeral-storage usage accounting over the agent protocol.
- `packaging/install.sh` for installing the daemon, shim, and guest
  artifacts from a release tarball.

### Fixed

- **Guests of 4 GiB and larger now boot.** Guest RAM is split across the
  32-bit MMIO hole instead of overlapping the device window.
- **A restored guest knows the wall clock.** The guest is given kvmclock and
  the host a way to re-base it, so a VM resumed from a snapshot hours later
  no longer reports a date from 1999 — which broke TLS certificate
  validation for anything the guest fetched.
- **An idle vCPU no longer costs a full host core.** The guest uses the
  haltpoll cpuidle governor with a 200 µs window, bringing an idle vCPU to
  roughly 1% of a core.
- The daemon alone chooses which guest kernel and initramfs a VM boots, and
  refuses to create a VM without them rather than guessing.
- OCI cgroup mounts are translated to guest cgroup2 with Kata-like
  namespace nesting, and guest IPv6 is enabled.
- Pause/resume, fork-source adoption, teardown, and stats fixes found while
  integrating the k7 backend.

## [0.1.0] — 2026-08-11

First public release.

### Added

- k7d daemon: KVM microVM runtime with CoW warm fork (~5 ms single-VM)
- Live multi-VM Kubernetes cluster fork (~105 ms for the 3-node CI fixture)
- Snapshot trees: `tree_create` / `tree_fork_batch` / `tree_protect` /
  `tree_prune` / `tree_rollback` / `tree_auto_evict` over `/run/k7d/k7d.sock`
- `containerd-shim-k7-v1` and `runtimeClassName: k7` (logs, exec/PTY,
  volumes, multi-container, init containers, multi-vCPU)
- Guest agent, kernel, and initramfs build pipeline
- Release tarball + `packaging/install.sh` (`make release`, optional `--with-k3s`)
- Kani proofs on selected unsafe / arithmetic paths; Aeneas→Lean proofs
  for the tree budget / eviction model
- `examples/cluster-tree-search` GRPO-shaped demo client

### Known limitations

- Config file (`/etc/k7d/config.toml`) not yet shipped
- Cross-node fork not supported (host-local trees)
- Sibling-fork isolation is weaker than one-jailed-process-per-VM models —
  see `SECURITY.md`
- No formal security audit yet
