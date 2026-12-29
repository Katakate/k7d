# k7d

[![ci](https://github.com/Katakate/k7d/actions/workflows/ci.yml/badge.svg)](https://github.com/Katakate/k7d/actions/workflows/ci.yml)
[![release](https://img.shields.io/github/v/release/Katakate/k7d)](https://github.com/Katakate/k7d/releases)
[![docs](https://img.shields.io/badge/docs-k7d.org-blue)](https://k7d.org/k7d)
[![license](https://img.shields.io/badge/license-Apache%202.0-blue.svg)](LICENSE)

**Fork running computer systems.**

Copy a live VM, or a whole Kubernetes cluster, with its memory, disks and
open connections. Try something different in each copy, and go back to any
fork you kept.

k7d runs microVMs on a Linux host with KVM, and forks them while they run.
By default each VM is a stock Firecracker process in its own jail. k7d adds
what Firecracker does not have: it forks a running VM, or a whole collection
of connected VMs, at one instant. The copies keep their IP addresses and open
connections, and k7d keeps the tree of forks inside a memory and disk budget.
A collection can be one cluster, such as a Kubernetes or OpenShift cluster, or
several clusters connected as one fleet.

k7d can also speed up the guest clock, so the time a system spends waiting
passes faster than real time, without changing what it computes.

<p align="center">
  <img src="assets/brand/png/k7d-social-1280x640.png" alt="k7d" width="800">
</p>

## Two ways to use it

**On its own.** The k7d daemon runs on the host. Your program talks to it
over a local socket, or through the Python client or MCP server. You boot a VM
or a collection of VMs once, then fork it as many times as you need. You can
roll back to any fork, protect it, or prune it. This is the way to use it for
RL environments, agent evaluations, and running one attack in many identical
copies of a system.

**Inside Kubernetes, as a RuntimeClass.** Like Kata Containers, k7d runs each
pod in its own microVM through a containerd shim. Unlike Kata, it can pause,
resume, snapshot and fork a running pod, replicate its snapshots to other
nodes, and run Docker inside the VM without Docker-in-Docker. Use it to wrap
plain Kubernetes pods (`runtimeClassName: k7-fc`), or as the runtime under
[agent-sandbox](https://github.com/kubernetes-sigs/agent-sandbox) sandboxes.
A pod keeps its pod IP, logs and exec, and nothing else in the cluster
changes. The RuntimeClass alone gives you the microVM and Docker inside it.
To snapshot, fork, suspend and replicate sandboxes through Kubernetes
objects, use [k7](https://github.com/Katakate/k7). k7 builds on agent-sandbox
and adds snapshot, fork, sandbox groups and egress policy as Kubernetes
resources, on the same k7d daemon.

## What it does

### Fork running systems

A fork pauses every VM of a collection together, takes one consistent cut of
memory, disks and devices, and resumes the source and its copies from it.
Memory and disks are copy-on-write, so a fork costs only what the copies
change afterwards. Each copy gets its own network namespace with the same
addresses as the source, so the machines inside still find each other, and
TLS sessions and TCP connections carry on.

<img src="assets/readme/cut-dark.png" alt="Forking several VMs as one cut: pause every vCPU together, drain the virtio queues, read dirty pages and CPU state, clone memory and disks, create the new network, re-arm the clocks, resume." width="100%">

A fork is an exact copy, so it has the same kernel random state, machine ID
and SSH host keys as its source. Before a copy faces other users or the
network, call `sandbox_post_fork` on it: it gets fresh randomness, a new
machine ID and new SSH host keys.

### Manage the forks as a tree

Forks are nodes in a tree that the daemon tracks. You can protect a node,
roll back to it, prune a branch, or let k7d evict the oldest unprotected
leaves when the tree reaches its memory or disk budget. This is what a
trainer or a search over agent actions needs: many branches from the same
state, without running out of memory.

<img src="assets/readme/sharing-dark.png" alt="One fork tree: children map the nearest keyframe MAP_PRIVATE and copy pages on write; other nodes store a delta of the pages changed since the nearest keyframe; disks are reflinks." width="100%">

Forks share memory and disks with their ancestors in three ways. Running
forks of the same snapshot map its memory with `MAP_PRIVATE`, so they read
the same pages from the host page cache. A page becomes private to one fork
only when that fork writes to it. Down the tree, k7d does not chain deltas.
A snapshot is either a keyframe, which is a full memory image, or a delta,
which holds only the pages that changed since the nearest keyframe above it.
Restoring a snapshot reads one keyframe and at most one delta. A new keyframe
is a reflink copy of the nearest keyframe above it, with the changed pages
written in, so keyframes along a branch share their unchanged blocks. Every
fork's disk is a reflink of its parent's disk, so the two share blocks until
one of them writes. On Firecracker, sibling forks share the page cache only
when the opt-in shared memory load is on.

### Isolate untrusted code

Each Firecracker VM runs under Firecracker's jailer, with its own user,
filesystem root, process namespace, cgroup and system-call filter. The
daemon itself is split in two: an unprivileged process that reads everything
coming from pods and guests, and a small root process with no outside
connection that does the privileged work. Each tree of VMs gets its own
firewall rules. The guest agent only accepts a client that presents its
current token, and each fork gets a new one.

<img src="assets/readme/isolation-dark.png" alt="Isolation layers around one sandbox: the k7d service split into a root node broker and an unprivileged VM broker; one jail per VM with its own uid, chroot, pid namespace, cgroup and seccomp filter; the KVM virtual machine; the guest agent with a token; and a network jail per tree." width="100%">

### Run Kubernetes pods as microVMs

The containerd shim turns a pod into a microVM on the node. The pod keeps its
pod IP, logs and exec. Containers run inside the guest.

With the annotation `k7d.katakate.org/docker: "true"`, the guest agent also
runs a Docker daemon in the guest, next to the pod's container and not inside
it. The pod can build and run images without Docker-in-Docker and without
privileges, and a fork of the pod's VM keeps the Docker containers running.

<img src="assets/readme/docker-in-vm-dark.png" alt="The guest agent is PID 1 in the pod's VM and starts dockerd as its child. The pod's container reaches dockerd through a shared socket. The containers Docker starts are guest processes that the cluster's containerd never sees." width="100%">

### Speed up the guest clock

Waiting in the guest, such as timeouts, retries and backoff, passes faster
than real time. Computation runs at its normal speed.

<img src="assets/readme/kvm-dark.png" alt="Time dilation: k7d sets a factor N on the VM, KVM multiplies the hardware TSC multiplier of Intel and AMD CPUs by N so the guest clock runs N times faster, and KVM scales kvmclock and its emulated timers to match." width="100%">

### Prove the part that deletes things

The code that manages the fork tree is translated from Rust into Lean with
Aeneas. The following is proven about that translated code, not about a
separate model of it:

- It never fails on a valid tree, except when a list would grow past its
  maximum length.
- The tree stays a tree. Adding a fork or changing a fork's state keeps one
  parent per fork and no cycles, so every fork leads back to a root.
- The RAM in use is exactly the sum over running forks, and the VM and fork
  counts are exact.
- The soft RAM limit never exceeds the hard RAM budget. If a disk write does
  not fit the budget, no larger write fits either.
- Protecting a fork also protects all its ancestors, which it needs in order
  to be restored.
- RAM eviction picks the least recently used fork it is allowed to evict. It
  finds nothing only when no fork is allowed.
- Disk cleanup never deletes a branch that still has a running or suspended
  fork below it.
- The RAM eviction loop always ends. When it ends, the tree is under its RAM
  and count budgets, or every fork still running is protected.
- Restoring a keyframe reads no delta. Restoring a fork just below a keyframe
  reads exactly one, however deep it sits in the tree.
- A delta file reads back exactly what was written. A delta written against a
  different keyframe is refused, and one written against the right keyframe
  is accepted.

A wrong eviction would silently delete the branch a trainer or a search is
working from. The rest of k7d, including the VMM, is tested, not proven.

### Choose the VMM

Firecracker is the default, for its jail per VM and its independently audited
code. k7d also has its own VMM for trusted workloads, such as RL rollouts and
evals of your own code: it forks in a few milliseconds and can share host
folders with the guest. The fork, tree, network and Kubernetes
features are the same on both.

## Getting started

You need an x86_64 Linux host with KVM and the packages `xfsprogs` and
`erofs-utils`.

```bash
git clone https://github.com/Katakate/k7d && cd k7d
sudo ./scripts/quickstart.sh
```

This checks the host, installs the latest release, starts the daemon, boots a
small three-node cluster and forks it.

- [Documentation](https://k7d.org/k7d)
- [Architecture](https://k7d.org/concepts/architecture)
- [Running pods as microVMs](https://k7d.org/guides/runtime-class)
- [Agent sandboxes with k7](https://github.com/Katakate/k7)
- [Benchmarks](https://k7d.org/deep-dives/benchmarks)
- [Building from source](HACKING.md)

## Releases

Releases are published on [GitHub](https://github.com/Katakate/k7d/releases)
as a tarball with the daemon, the shim, the guest agent and the guest images.
Each release has notes on what changed and how to upgrade, and is tested to
restore snapshots taken with the release before it.

Only x86_64 hosts are supported today.

## Security

Report vulnerabilities as described in [SECURITY.md](SECURITY.md), which also
explains what each VMM isolates and what it does not.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md). Design notes on building k7d are on
[beci.me/blog](https://beci.me/blog).

## License

Apache-2.0. See [LICENSE](LICENSE).
