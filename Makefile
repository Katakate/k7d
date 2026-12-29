.PHONY: build build-agent build-mover build-guest-kernel build-guest-rootfs \
       build-docker-payload \
       test test-latency test-integration test-crio-okd lint fmt-check deny bench warp-bench check gym-test \
       proto-schema \
       dilation-test dilation-fork-test dilation-fc-test dilation-install dilation-revert \
       remote-dilation-test remote-dilation-fork-test remote-dilation-fc-test \
       fc-warp-test remote-fc-warp-test \
       remote-dilation-install remote-dilation-revert \
       paper \
       helm-pin k7d-mcp-deps k7d-mcp-test k7view-test \
       miri fuzz kani kani-harness verif-gen verif-build \
       rsync remote-check remote-build remote-test-integration remote-test-crio-okd remote-bench \
       remote-warp-bench remote-warp-bench-dilated \
       remote-install-rust remote-miri remote-fuzz remote-kani \
       remote-install-verif remote-verif remote-release reference release \
       node-reclaim remote-node-reclaim

REFERENCE_DIR := reference
REMOTE_DIR := /root/k7d
K7D_VERSION := $(shell sed -n 's/^version = "\(.*\)"/\1/p' Cargo.toml | head -1)
RELEASE_NAME := k7d-v$(K7D_VERSION)-x86_64-linux
RELEASE_TGZ := dist/$(RELEASE_NAME).tar.gz

# --- Serialized test-binary runner (used by test / test-integration) ---
# `cargo test -- --test-threads=1` only serializes tests *within* one
# binary; cargo still runs the many test binaries in crates/*/tests/
# concurrently, so several VMs boot at once and fork/vsock tests miss
# their deadlines (CHALLENGES.md #76). Run one test binary at a time,
# enumerated from cargo metadata so a new tests/*.rs file is picked up
# without a Makefile edit. $(1) is extra libtest args (e.g. --ignored).
define run_test_binaries
set -e; \
targets="$$(cargo metadata --no-deps --format-version 1 \
  | jq -r '.packages[] | .name as $$p | .targets[] | select(.kind[] == "test") \
      | select(.test) | "\($$p) \(.name)"')"; \
[ -n "$$targets" ] || { echo "no test targets found in cargo metadata" >&2; exit 1; }; \
echo "$$targets" | { failed=""; while read -r pkg name; do \
  echo "==> test binary: $$name (package $$pkg)"; \
  feat=""; \
  if [ "$$pkg" = "k7d-proto" ]; then feat="--features schema"; fi; \
  cargo test -p "$$pkg" $$feat --test "$$name" -- $(1) --test-threads=1 \
    </dev/null \
    || { echo "FAILED test binary: $$name (package $$pkg)" >&2; failed="$$failed $$name"; }; \
done; \
[ -z "$$failed" ] || { echo "FAILED test binaries:$$failed" >&2; exit 1; }; }
endef

# --- SSH setup (used by all remote-* targets) ---
# Source utils/ssh-setup.sh to get SSH_OPTS, NODE, SSH_PRIVKEY
define ssh_setup
source utils/ssh-setup.sh && \
[[ -n "$${_SSH_TMPDIR:-}" ]] && trap "rm -rf '$$_SSH_TMPDIR'" EXIT;
endef

# --- Local targets (formatting only -- rust-vmm crates are Linux-only) ---

fmt-check:
	cargo fmt --check

# MLSys 2027 paper skeleton. Local only — no KVM.
paper:
	$(MAKE) -C paper/mlsys2027 pdf

# --- Targets that run ON the node (require Linux + KVM) ---

build:
	cargo build --release

build-agent:
	cargo build --release --target x86_64-unknown-linux-musl -p k7-agent

# Static, so that the k7 driver container can run it too.
build-mover:
	cargo build --release --target x86_64-unknown-linux-musl -p k7d-bundle --features net --bin k7d-snapshot-mover

build-guest-kernel:
	cd guest/kernel && ./build.sh

build-guest-rootfs:
	cd guest/rootfs && ./build.sh

build-docker-payload:
	cd guest/docker && ./build.sh

deny:
	cargo deny check

lint:
	cargo fmt --check
	cargo deny check
	cargo clippy -- -D warnings

# Rebuild the guest agent + initramfs before testing so the
# suite never runs against a stale guest (rsync excludes the initramfs
# artifact; both builds are no-op-fast when nothing changed).
test: build-agent build-guest-rootfs
	# Cluster leftovers are reaped by the orphan sweep (age-gated
	# `k7-test-run` selector). A cluster-wide `kubectl delete` here
	# would kill a concurrent suite's live pods and kube-system.
	-pkill -9 virtiofsd 2>/dev/null
	-pkill -9 -f containerd-shim-k7-v1 2>/dev/null
	-mount | awk '/k7d-shim/ {print $$3}' | sort -ru | xargs -r umount -l 2>/dev/null
	-rm -rf /tmp/k7d-shim-* /tmp/k7d-virtiofs-* /tmp/k7d-fork-* 2>/dev/null
	sleep 2
	cargo test --workspace --lib --bins -- --test-threads=1
	@$(call run_test_binaries,)
	cargo test --workspace --doc

# The microbenchmark binary alone. `make test` still runs it.
# `--test-threads=1` stays; do not raise it. CI's latency job uses this
# target with `K7_LATENCY_BUDGET` unset, so a miss fails the job.
test-latency: build-agent build-guest-rootfs
	cargo test -p k7d --test test_latency -- --test-threads=1

test-integration:
	@$(call run_test_binaries,--ignored)

# OKD CRI-O docker proof. Not part of `make check` (see Cargo.toml).
# K7_CRIO_LABEL names the results row (default v0.10.0).
# K7_CRIO_TGZ installs that tarball; otherwise K7_CRIO_URL is fetched
# (default: the public v0.10.0 release).
test-crio-okd:
	K7_CRIO_LABEL="$(K7_CRIO_LABEL)" K7_CRIO_TGZ="$(K7_CRIO_TGZ)" K7_CRIO_URL="$(K7_CRIO_URL)" \
	  cargo test -p k7d --test test_crio_docker_okd -- --test-threads=1 --nocapture

remote-test-crio-okd:
	@bash utils/remote-run.sh test-crio-okd \
	  "make test-crio-okd K7_CRIO_LABEL='$(K7_CRIO_LABEL)' K7_CRIO_TGZ='$(K7_CRIO_TGZ)' K7_CRIO_URL='$(K7_CRIO_URL)'"

bench:
	cargo bench

# The two-arm time-warp benchmark (baseline vs
# `AutoWarp { jump }`), three runs per arm from a fresh 3-node Ubuntu
# k3s cluster each. Deliberately not part of `make check`: ~10 minutes
# of guest time per run plus a cluster bring-up. ARMS=a runs only the
# baseline (which is how its runtime was measured in the first place).
warp-bench:
	cargo bench -p k7d --bench warp_bench -- $(if $(ARMS),--arms=$(ARMS),)

# The dilation validation. Needs the carried KVM patch
# loaded (`utils/kvm-dilation/install.sh`); fails loudly on stock
# modules rather than skipping. Kept out of `make check` for that
# reason — see the `[[test]] test = false` note in crates/k7d/Cargo.toml.
dilation-test: build-agent
	bash utils/kvm-dilation/state.sh
	cargo test -p k7d --test test_dilation -- --test-threads=1 --nocapture

# Only the fork / snapshot / cluster-fork tests of the
# dilation suite (minutes), without the N sweep (hours).
dilation-fork-test: build-agent
	bash utils/kvm-dilation/state.sh
	cargo test -p k7d --test test_dilation test_dilation_fork -- --test-threads=1 --nocapture

# k7-fc dilation (stock Firecracker, foreign VM fd) next to the native
# rate, live-set and fork checks the same patch carries (minutes).
dilation-fc-test: build-agent
	bash utils/kvm-dilation/state.sh
	cargo test -p k7d --test test_dilation test_dilation_firecracker -- --test-threads=1 --nocapture
	cargo test -p k7d --test test_dilation test_dilation_single_vm -- --test-threads=1 --nocapture
	cargo test -p k7d --test test_dilation test_dilation_live_set_is_refused -- --test-threads=1 --nocapture
	cargo test -p k7d --test test_dilation test_dilation_fork -- --test-threads=1 --nocapture
	cargo test -p k7d --test test_fc_tree test_fc_tree_refuses_suspend_and_gates_dilation -- --test-threads=1 --nocapture

# In-place warp on Firecracker (minutes). Same patch, same bracket.
fc-warp-test: build-agent
	bash utils/kvm-dilation/state.sh
	cargo test -p k7d --test test_fc_warp -- --test-threads=1 --nocapture

# Load / unload the patched modules on the node. Install builds them
# first if needed; revert must be run before any other spec's suite.
dilation-install:
	bash utils/kvm-dilation/install.sh

dilation-revert:
	bash utils/kvm-dilation/revert.sh

# Pure-Python gym unit tests (no KVM). The Rust integration test in
# crates/k7d/tests/test_gym.rs covers the HTTP+k7d path and does not
# duplicate these.
#
# k7d-mcp-test is the Python path: stub MCP round-trip (no
# KVM) plus one Ubuntu Cilium+Tetragon smoke (needs the live daemon).
# PEP 668: Ubuntu 24.04 refuses system-site pip. Keep the venv off
# the rsync tree so --delete cannot wipe the wheels.
# Pinned helm v3.16.4 at /usr/local/lib/k7d-helm/ — Cilium/Tetragon
# on the Ubuntu gym / MCP path. Same pin as ubuntu_helm.rs. Root.
helm-pin:
	bash utils/install-helm.sh

K7D_MCP_VENV := /var/lib/k7d/mcp-venv
k7d-mcp-deps:
	@if [ ! -x "$(K7D_MCP_VENV)/bin/python" ]; then \
	  python3 -m venv "$(K7D_MCP_VENV)" 2>/dev/null \
	    || { apt-get install -y python3-venv python3-pip && python3 -m venv "$(K7D_MCP_VENV)"; }; \
	fi
	$(K7D_MCP_VENV)/bin/pip install -q -r examples/k7d-mcp/requirements.txt

k7d-mcp-test: k7d-mcp-deps
	cd examples/k7d-mcp && $(K7D_MCP_VENV)/bin/python -m unittest discover -s tests -v

gym-test: k7d-mcp-test k7view-test
	cd gym && python3 -m unittest discover -s tests -v

# k7view observer unit tests (pure Python, no KVM)
k7view-test:
	python3 examples/k7view/test_store.py
	python3 examples/k7view/test_probe.py
	python3 examples/k7view/test_actions.py

# The published control-socket schema. No KVM. Fails when a k7d-proto
# type changed and proto/ was not regenerated (K7D_UPDATE_PROTO=1).
proto-schema:
	cargo clippy -p k7d-proto --features schema --all-targets -- -D warnings
	cargo test -p k7d-proto --features schema -- --test-threads=1

# Required CI runs this with `K7_LATENCY_BUDGET=log` (a budget miss is
# logged, not a failure). Unset, a miss still fails the test.
check: lint proto-schema build-agent gym-test test

miri:
	# Miri runs on pure unit tests only — integration tests touch KVM, the
	# filesystem, virtiofsd, etc. and trip Miri's isolation. The pure unit
	# tests in `tree_model` and similar pure modules are what Miri can
	# meaningfully check.
	cargo +nightly miri test --lib -p k7d -- tree_model

# Every target, under the VM broker's uid rather than root's: after
# privilege separation the process these parsers actually run in is uid
# k7d with an empty capability set, and the script asserts that before
# it fuzzes.
fuzz:
	bash utils/fuzz-as-vm-broker.sh 150 \
	    agent_protocol blk_request broker_paths control_request

kani:
	cargo kani -p k7d

kani-harness:
	cargo kani -p k7d --harness $(HARNESS)

# --- Aeneas / Lean verification ---

# Regenerate Verif/TreeModel.lean from crates/k7d/src/tree_model.rs via
# Charon + Aeneas. Honors $$HOME/aeneas/{bin/aeneas,charon/bin/charon} if
# present (the layout produced by `make remote-install-verif`).
verif-gen:
	@CHARON_BIN="$${CHARON:-$$HOME/aeneas/charon/bin/charon}"; \
	AENEAS_BIN="$${AENEAS:-$$HOME/aeneas/bin/aeneas}"; \
	$(MAKE) -C verif gen CHARON="$$CHARON_BIN" AENEAS="$$AENEAS_BIN"
	@# Fail loudly on new Aeneas axioms before lake build
	@bash utils/check-verif-axioms.sh

# Run the Lean theorems against the regenerated model.
verif-build:
	$(MAKE) -C verif build

# Release tarball in the official layout (matches the katakate/k7d
# GitHub release artifact): a k7d-v<version>-x86_64-linux/ directory
# with the binaries, guest kernel/initramfs, docker payload, and
# install.sh. The runtime boots guest/rootfs/initramfs.cpio.gz (there
# is no rootfs.img — container rootfs erofs images are built at
# runtime); runc.amd64 is included as an extra so nodes without a host
# runc still work (the shim's tools-image lookup includes
# /opt/k7d/runc.amd64). `docker/` is the guest dockerd payload.
# `firecracker-<ver>`, `jailer-<ver>`, `fc-pins.env` and `fc-known.env`
# are the pinned upstream binaries and every version k7d has pinned.
# The checksums are guest/fc/pins.env, copied as-is.
#
# Run ON a Linux/KVM host, or via `make remote-release`.
release: build build-agent build-mover build-guest-kernel build-guest-rootfs build-docker-payload
	@test -f guest/kernel/vmlinux || { echo "missing guest/kernel/vmlinux" >&2; exit 1; }
	@test -f guest/rootfs/initramfs.cpio.gz || { echo "missing guest/rootfs/initramfs.cpio.gz" >&2; exit 1; }
	@test -f guest/rootfs/runc.amd64 || { echo "missing guest/rootfs/runc.amd64" >&2; exit 1; }
	@test -x guest/docker/payload/bin/dockerd || { echo "missing guest/docker/payload/bin/dockerd" >&2; exit 1; }
	@test -x target/release/k7d || { echo "missing target/release/k7d" >&2; exit 1; }
	@test -x target/release/containerd-shim-k7-v1 || { echo "missing shim binary" >&2; exit 1; }
	@test -x target/x86_64-unknown-linux-musl/release/k7-agent || { echo "missing k7-agent binary" >&2; exit 1; }
	rm -rf "dist/$(RELEASE_NAME)"
	mkdir -p "dist/$(RELEASE_NAME)"
	cp target/release/k7d "dist/$(RELEASE_NAME)/"
	cp target/release/containerd-shim-k7-v1 "dist/$(RELEASE_NAME)/"
	cp target/x86_64-unknown-linux-musl/release/k7-agent "dist/$(RELEASE_NAME)/"
	cp target/x86_64-unknown-linux-musl/release/k7d-snapshot-mover "dist/$(RELEASE_NAME)/"
	cp guest/kernel/vmlinux "dist/$(RELEASE_NAME)/"
	cp guest/rootfs/initramfs.cpio.gz "dist/$(RELEASE_NAME)/"
	cp guest/rootfs/runc.amd64 "dist/$(RELEASE_NAME)/"
	cp -a guest/docker/payload "dist/$(RELEASE_NAME)/docker"
	bash packaging/stage-firecracker.sh "dist/$(RELEASE_NAME)"
	install -m 755 packaging/install.sh "dist/$(RELEASE_NAME)/install.sh"
	install -m 755 packaging/install-firecracker-release.sh "dist/$(RELEASE_NAME)/install-firecracker-release.sh"
	install -m 644 packaging/k7d.service.in "dist/$(RELEASE_NAME)/k7d.service.in"
	install -m 755 packaging/k7d-mount-disks.sh "dist/$(RELEASE_NAME)/k7d-mount-disks"
	install -m 644 packaging/k7d-account.sh "dist/$(RELEASE_NAME)/k7d-account.sh"
	install -m 644 packaging/60-k7d.rules "dist/$(RELEASE_NAME)/60-k7d.rules"
	install -m 755 scripts/quickstart.sh "dist/$(RELEASE_NAME)/quickstart.sh"
	tar -C dist -czf "$(RELEASE_TGZ)" "$(RELEASE_NAME)"
	@echo "==> $(RELEASE_TGZ)"
	@tar -tzf "$(RELEASE_TGZ)"

# --- Remote targets (rsync + run on the build host via SSH) ---

# Every long-running remote target goes through utils/remote-run.sh: it
# rsyncs, starts the command detached from the SSH connection (nohup
# setsid, output to a log on the node), streams that log back, and exits
# with the remote command's own exit code. A dropped connection no longer
# SIGHUPs the run mid-suite — re-running the same target reattaches to
# the run in flight. See CHALLENGES.md #64.

rsync:
	@bash utils/rsync-to-node.sh

remote-check:
	@bash utils/remote-run.sh check "make check"

# Same marker rule and keep-count as the automatic sweep / image GC.
# Reports df before and after. No extra powers.
node-reclaim:
	@bash utils/node-reclaim.sh

remote-node-reclaim:
	@bash utils/remote-run.sh node-reclaim "make node-reclaim"

remote-build:
	@bash utils/remote-run.sh build "make build"

remote-test-integration:
	@bash utils/remote-run.sh test-integration "make test-integration"

# Build the tarball on the node, then fetch it back to ./dist.
remote-release:
	@bash utils/remote-run.sh release "make release"
	@bash -c '$(ssh_setup) \
	mkdir -p dist && \
	rsync -az -e "ssh $${SSH_OPTS[*]}" \
	  "$$NODE:$(REMOTE_DIR)/$(RELEASE_TGZ)" "$(RELEASE_TGZ)" && \
	echo "==> fetched $(RELEASE_TGZ)"'

remote-bench:
	@bash utils/remote-run.sh bench "make bench"

remote-warp-bench:
	@bash utils/remote-run.sh warp-bench "make warp-bench ARMS=$(ARMS)"

# The dilated benchmark arms (C and D): the patch goes on,
# the arms run, and the node goes back to stock whatever they did.
remote-warp-bench-dilated:
	@bash utils/remote-run.sh warp-bench-cd \
	  'make dilation-install && (make warp-bench ARMS=$(if $(ARMS),$(ARMS),c,d); rc=$$?; make dilation-revert; exit $$rc)'

# Dilation validation on the node: build + load the patched KVM modules, run
# the dilation suite, and put the node back on stock modules whatever
# the suite did. Never leave a node patched — every other spec's
# `remote-check` runs on stock (`utils/kvm-dilation/revert.sh`).
remote-dilation-test:
	@bash utils/remote-run.sh dilation \
	  'make dilation-install && (make dilation-test; rc=$$?; make dilation-revert; exit $$rc)'

# The fork tests alone, same install/revert bracket.
remote-dilation-fork-test:
	@bash utils/remote-run.sh dilation-fork \
	  'make dilation-install && (make dilation-fork-test; rc=$$?; make dilation-revert; exit $$rc)'

remote-dilation-fc-test:
	@bash utils/remote-run.sh dilation-fc \
	  'make dilation-install && (make dilation-fc-test; rc=$$?; make dilation-revert; exit $$rc)'

remote-fc-warp-test:
	@bash utils/remote-run.sh fc-warp \
	  'make dilation-install && (make fc-warp-test; rc=$$?; make dilation-revert; exit $$rc)'

remote-dilation-install:
	@bash utils/remote-run.sh dilation-install "make dilation-install"

remote-dilation-revert:
	@bash utils/remote-run.sh dilation-revert "make dilation-revert"

remote-miri:
	@bash utils/remote-run.sh miri "make miri"

remote-fuzz:
	@bash utils/remote-run.sh fuzz "make fuzz"

remote-kani:
	@bash utils/remote-run.sh kani "make kani"

remote-install-rust:
	@bash -c '$(ssh_setup) \
	echo "==> Installing Rust toolchain on $$NODE" && \
	ssh "$${SSH_OPTS[@]}" "$$NODE" \
	  "curl --proto =https --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y && \
	   source ~/.cargo/env && \
	   rustup target add x86_64-unknown-linux-musl"'

# --- Aeneas / Charon / Lean install on the node (Step 2) ---
#
# Idempotent: re-running on a partially-installed node just no-ops the
# bits that are already there. After a node reset, run this once before
# `make remote-verif`.
#
# Installs:
#   * apt deps (opam, ocaml-base toolchain, gmp, m4, pkg-config, ...)
#   * an OCaml 5.3.0 opam switch + the Aeneas package list
#   * Charon (cloned by `aeneas/Makefile`'s `setup-charon` target, built
#     against rustup's nightly)
#   * Aeneas itself (built with `make` in ~/aeneas)
#   * elan + the Lean toolchain pinned in `verif/lean-toolchain`
#
# The script is intentionally chatty so progress is visible in the
# tmux pane this is launched from.
#
# Aeneas rev pin: the node checkout and
# `verif/lakefile.toml` must reference the SAME commit —
#   044c73b72171670cbe3a245ee7bccc4d626f0113
# `install-aeneas.sh` reads it from AENEAS_REV; bump both together.
remote-install-verif:
	@bash utils/remote-run.sh install-verif "bash $(REMOTE_DIR)/utils/install-aeneas.sh"

# remote-run.sh sources ~/.elan/env and puts ~/aeneas/{bin,charon/bin}
# on PATH for every run, so verif needs no extra environment here.
remote-verif:
	@bash utils/remote-run.sh verif "make verif-gen && make verif-build"

# --- Reference repos (for agent exploration, not tracked in git) ---

reference: $(REFERENCE_DIR)/cloud-hypervisor $(REFERENCE_DIR)/firecracker $(REFERENCE_DIR)/kata-containers $(REFERENCE_DIR)/firecracker-containerd $(REFERENCE_DIR)/containerd-cloudhypervisor $(REFERENCE_DIR)/zeroboot $(REFERENCE_DIR)/virtiofsd $(REFERENCE_DIR)/cubesandbox

$(REFERENCE_DIR)/cloud-hypervisor:
	git clone --depth 1 https://github.com/cloud-hypervisor/cloud-hypervisor.git $@

$(REFERENCE_DIR)/firecracker:
	git clone --depth 1 https://github.com/firecracker-microvm/firecracker.git $@

$(REFERENCE_DIR)/kata-containers:
	git clone --depth 1 https://github.com/kata-containers/kata-containers.git $@

$(REFERENCE_DIR)/firecracker-containerd:
	git clone --depth 1 https://github.com/firecracker-microvm/firecracker-containerd.git $@

$(REFERENCE_DIR)/containerd-cloudhypervisor:
	git clone --depth 1 https://github.com/devigned/containerd-cloudhypervisor.git $@

$(REFERENCE_DIR)/zeroboot:
	git clone --depth 1 https://github.com/zerobootdev/zeroboot.git $@

$(REFERENCE_DIR)/virtiofsd:
	git clone --depth 1 https://gitlab.com/virtio-fs/virtiofsd.git $@

$(REFERENCE_DIR)/cubesandbox:
	git clone --depth 1 https://github.com/tencentcloud/CubeSandbox.git $@

# Rust code per design bucket (VMM core / fork / clock / daemon / shim).
# Pure Python, runs locally. Fails on any .rs file the manifest misses.
.PHONY: loc loc-firecracker
loc:
	python3 utils/loc.py --max-replicate 2000

# The same count over Firecracker's matching core (README "Size").
loc-firecracker: $(REFERENCE_DIR)/firecracker
	python3 utils/loc.py --firecracker $(REFERENCE_DIR)/firecracker
