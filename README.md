# k7d

Sandboxed Kubernetes clusters. Fork · Rewind · Fast-forward.

[![ci](https://github.com/Katakate/k7d/actions/workflows/ci.yml/badge.svg)](https://github.com/Katakate/k7d/actions/workflows/ci.yml)
[![docs](https://img.shields.io/badge/docs-k7d.org-blue)](https://k7d.org/k7d)
[![release](https://img.shields.io/github/v/release/Katakate/k7d)](https://github.com/Katakate/k7d/releases)
[![license](https://img.shields.io/badge/license-Apache%202.0-blue.svg)](LICENSE)
[![verification](https://img.shields.io/badge/verified-Kani%20%2F%20Aeneas-informational.svg)](#verification)

<p align="center">
  <img src="assets/brand/png/k7d-social-1280x640.png" alt="k7d: sandboxed Kubernetes clusters. Fork, rewind, fast-forward." width="800">
</p>

k7d is a microVM runtime and fork engine. It boots a VM or a cluster once, then forks the running system: memory, disks, IPs, TLS sessions, and TCP. On the native backend, forks share memory until they diverge. A daemon manages forks as a tree under a RAM and disk budget (`fork_batch`, `rollback`, `protect`, `prune`, `auto_evict`). Guest-clock control compresses waiting. The default backend is native (`k7`). `k7-fc` is stock Firecracker, one jailed process per VM.

A budget below is what the named test asserts. A typical is what that run recorded in [LATENCY_BUDGETS.md](LATENCY_BUDGETS.md). Firecracker rows measured on a debug build are marked as such.

## What it is for

Any workflow that needs many copies of a running system from the same cut.

- **RL environments and agent evaluation.** Forks start from the same etcd revision, the same caches, and the same half-finished reconcile. A trainer-side client is in [`examples/cluster-tree-search/`](examples/cluster-tree-search/); the gym and MCP server are in [`gym/`](gym/) and [`examples/k7d-mcp/`](examples/k7d-mcp/).
- **Runtime security testing.** Run one attack in N copies. `test_ubuntu_tetragon_fork_event_diff` forks an Ubuntu k3s cluster with Cilium and Tetragon and diffs the events.
- **Platform and scheduler testing.** Fork a cluster that already has mock GPUs, Kueue, JobSet, KubeRay, RayJob, or Kubeflow Trainer. The proving tests are `test_ubuntu_ml_*` under [`crates/k7d/tests/`](crates/k7d/tests/). Forking several clusters as one unit is tested: `test_ubuntu_two_clusters_one_network_fork`, `test_ubuntu_multikueue_storm_fork` (MultiKueue), and `test_ubuntu_clustermesh_fork` (Cilium Cluster Mesh).
- **Agent sandboxes.** `test_agent_sandbox_k7` and `test_agent_sandbox_k7_fc` run a pod as a k7d VM through `runtimeClassName: k7` or `k7-fc`. A native warm fork of a small guest is about 5 ms (`test_fork_warm_under_50ms`). For Kubernetes-orchestrated sandboxes with a Python SDK, see [Katakate k7](https://github.com/Katakate/k7).

On the native backend, k7d owns the guest clock. Only waiting is compressible. Compute does not speed up. Lockstep jumps are `test_warp_clock_moves_a_live_cluster_in_lockstep`. A recorded `warp_bench` (native, 3-node Ubuntu k3s, one bare-metal node, three runs per arm) measured 1.83× wall time on the jump-only arm, with a fidelity delta of zero. Continuous dilation needs the carried KVM patch: `test_dilation_single_vm_runs_guest_time_8x` asserts that guest clocks advance at 8× wall. Firecracker refuses warp and dilation (`test_fc_tree_refuses_suspend_and_dilation`).

## Quickstart

Requirements: Linux x86_64 with KVM (`/dev/kvm`), `/dev/vhost-vsock`, `/dev/net/tun`, cgroup v2. No arm64 build yet.

```bash
git clone https://github.com/Katakate/k7d && cd k7d
sudo ./scripts/quickstart.sh
```

This checks the host, fetches the release tarball and guest images, starts the daemon, boots a 3-node busybox cluster, forks it four times, and prints the measured clocks.

```bash
k7d doctor       # host checks, no daemon
k7d quickstart   # 3-node cluster + 4 forks against a running daemon
```

To build from source: Rust and Docker, then `make release`. To run Kubernetes pods as k7d VMs, see [HACKING.md](HACKING.md).

## How it works

A fork pauses the set of VMs together, drains in-flight virtio I/O, and resumes both sides from that cut. Each network lives in its own netns. The fork replays the source's IPs and MACs on a new bridge and takes a new vsock CID. The source keeps its CID. Memory and disks are copy-on-write. The daemon is split into a root node broker and a VM broker running as uid `k7d` (`K7D_PRIVSEP` defaults on).

Lean checks the snapshot-tree model, not the VMM. `verif/Verif/TreeEviction.lean` proves which nodes the eviction policy may pick, that the RAM loop terminates, and that it stops under budget or with only protected live nodes. Kani checks selected `unsafe` and address-arithmetic harnesses. Neither is a proof of the fork or of the guest. The bugs behind keeping addresses, TLS, and TCP are in [CHALLENGES.md](CHALLENGES.md). Architecture is on the [docs site](https://k7d.org/k7d).

## Backends

Native keeps every VM of a tree in one process: a fork is a memory copy, cross-VM operations stay in-process, and the VMM is code this repository can change. Firecracker gives each VM a jail and audited code. The default is native, because Firecracker is not at parity on the rows below. The choice is the serde default of `VmConfig.backend`. There is no separate decision record.

### Today

| | Native `k7` (default) | Firecracker `k7-fc` |
|---|---|---|
| Process | one process for the tree | stock Firecracker under its jailer, one VM each |
| Warm fork | ~5 ms typical, minimal guest, budget 50 ms. `test_fork_warm_under_50ms` | debug build, 256 MiB busybox: `fork_batch` of one child, 190 ms (budget 500 ms). `test_fc_tree_latency_table` |
| Cluster fork | yes; see Measured | debug build, 3 × 256 MiB busybox: ~0.67 s. `test_fc_cluster_fork_ping_and_skew_p99`. Ubuntu k3s on Firecracker: not yet tested |
| Shared guest RAM | copy-on-write until a page is written | default is one reflink per child, and that does not share page cache. Opt-in `fc_shared_load_mem` hard-links the point file. `test_a_shared_load_mem_fork_child_maps_the_parents_point_under_the_split` checks the inode. No test asserts an smaps figure |
| Guest clock | warp and dilation | unsupported. Create fails |
| virtiofs | yes | unsupported. Create fails |
| virtio PCI, RHCOS, OKD as the guest | yes. `test_pci_boot_fork_resume`, `test_rhcos_4_22_live_boots_on_virtio_pci_and_forks`, `test_okd_single_node_comes_up_on_virtio_pci_and_runs_a_pod` (single-node OKD 4.22) | `transport=pci` unsupported |
| Several clusters as one fork, KubeVirt | not yet tested | not yet tested |

## Measured

Native, except the last two rows. Hosts are bare-metal x86_64 bare metal. The 2026-08-07 minimal-guest write-up used a Ryzen 5 3600, 6 cores, 64 GiB, NVMe ([benchmark note](docs/blog/2026-08-07-k7d-cluster-fork-benchmark.md)). Later dates are the ones [LATENCY_BUDGETS.md](LATENCY_BUDGETS.md) records. Full tables live there.

| What | Guest | Typical | Budget the test asserts | Test |
|---|---|---|---|---|
| Warm fork, under 25% dirty | minimal CI guest, 256 MiB | ~5 ms | 50 ms | `test_fork_warm_under_50ms` |
| 3-node inner k3s, with load churn | busybox | ~104 ms (2026-08-08) | 1 s | `test_inner_k3s_cluster_warm_fork_no_restart` |
| 50 × 3-VM cluster-tree batch, net jail on | minimal | ~3.85 s, ~77 ms each (2026-08-24) | 20 s | `test_cluster_tree_fork_batch_50` |
| Ubuntu k3s, 3 × 2 GiB, flannel | Ubuntu 24.04 | 488 ms (2026-08-19) | 1 s | `test_ubuntu_k3s_cluster_warm_fork_no_restart` |
| Same cluster plus Cilium 1.16.10 | Ubuntu | 416 ms (2026-08-19) | 1 s | `test_ubuntu_cilium_datapath_fork` |
| Same cluster plus Tetragon 1.7.0 | Ubuntu | 453 ms in the suite, 551 ms isolated | 1 s | `test_ubuntu_tetragon_fork_event_diff` |
| One Ubuntu node, 2 GiB | Ubuntu 24.04 | ~112 ms (2026-08-18) | 250 ms | `test_ubuntu_guest_warm_fork` |
| Firecracker `fork_batch` of one child, debug build | busybox, 256 MiB, Firecracker 1.16.1 | 190 ms (2026-09-08) | 500 ms | `test_fc_tree_latency_table` |
| Firecracker 3-member cluster fork, debug build | busybox, 256 MiB each | ~0.67 s | recorded, no tight ceiling | `test_fc_cluster_fork_ping_and_skew_p99` |

Older notes say ~1.1 s for Ubuntu k3s with Cilium and Tetragon, and ~4.1 s for the 50-cluster batch. Those are not the current rows. The Tetragon and Cilium lines above replace the 1.1 s figure. The 4.1 s figure is the pre-reflink baseline; the 2026-08-24 row replaces it.

## Supported

Inside a forked cluster on the native backend, with a proving test in [`crates/k7d/tests/`](crates/k7d/tests/): k3s with N nodes, Flannel or Cilium, CoreDNS, Ingress, PVCs, NetworkPolicy, HPA, embedded etcd, ArgoCD, Longhorn, Tetragon, and a mock-GPU fixture (device plugin, per-pod DCGM, Kueue, JobSet, KubeRay, RayJob, Kubeflow Trainer, soft-RoCE).

Not supported today: `hostNetwork: true` sandboxes (the shim refuses them), nested `hostNetwork` workloads in the inner-k3s fixture, a fork that spans hosts, and non-x86_64 hosts. Firecracker gaps are in the table above.

## Verification

```bash
make kani
make verif-gen verif-build
```

## Size

Counted by `make loc` on this tree: non-blank, non-comment lines outside test and Kani modules. The manifest fails if a file is not listed.

| | Lines |
|---|---:|
| Machine: vCPU, KVM, boot, virtio-MMIO and PCI, blk / net / vsock, memory layout, snapshot | 7,831 |
| Live copy-on-write fork | 2,490 |
| Clock owner (warp, dilation) | 1,800 |
| virtio-fs | 752 |
| **VMM** | **12,873** |
| Daemon: snapshot tree, control plane, privilege separation, Firecracker backend, host networking and storage | 26,114 |
| Shim | 4,426 |
| Guest agent | 2,235 |

`make loc-firecracker` was last run for the #329 size claim, against Firecracker `cc88013` (November 2026). It is not re-run here (`reference/firecracker` is not in this checkout). That run counted about 30k lines for Firecracker's matching machine, roughly 3.8 times k7d's machine, out of about 71k in the whole Firecracker tree. Part of the difference is scope. k7d uses the kernel's vhost-vsock where Firecracker has a 2.3k-line userspace device (without it the ratio was about 3.5). k7d's PCI bus is legacy INTx, with no MSI-X or PCIe, and those Firecracker files were left out of the count. k7d has no ACPI, balloon, rate limiter, device metrics, or aarch64. Firecracker is independently audited. k7d's own VMM is not.

## Security

Native is one trust domain per host: every VM of a tree shares the process. Firecracker is a jail per VM (uid, chroot, pid namespace, cgroup, Firecracker's seccomp). Sharing page cache (`fc_shared_load_mem`) and KSM are opt-in and same-tenant only. Both are cross-VM side channels. Turning KSM off does not close the others. There is no external audit of k7d's own VMM. See [SECURITY.md](SECURITY.md).

In-guest Docker on CRI-O was tested on single-node OKD 4.22 in a VM with nested QEMU KVM, not bare metal. A3 used a 29Gi limit and a 25600 MiB heap, not 32 GiB.

## Learn more

- Documentation: [k7d.org/k7d](https://k7d.org/k7d)
- Backends: [Backends](https://k7d.org/k7d/concepts/backends)
- Demos and recordings: [docs/demo/](docs/demo/README.md)
- Design notes on building k7d: [beci.me/blog](https://beci.me/blog)
- Contributing: [CONTRIBUTING.md](CONTRIBUTING.md)

## License

Apache-2.0. See [LICENSE](LICENSE).
