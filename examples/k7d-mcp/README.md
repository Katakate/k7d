# k7d MCP - SRE with a time machine

stdio MCP server that wraps the k7d cluster-fork tree. A client
diagnoses a live Ubuntu Cilium+Tetragon incident by forking
hypotheses, scoring Tetragon diffs, protecting winners, and pruning
losers under a real `TreeBudget`.

k7d itself stays a Unix-socket daemon. This process is a node-local
sidecar.

## Tools

| Tool | Wraps |
|---|---|
| `tree_status` | `tree_list` + `tree_nodes` (usage + budget) |
| `fork_batch(node_id, n)` | `tree_fork_batch` |
| `branch_exec(node_id, member, cmd)` | guest-agent exec on one member |
| `tetragon_diff(node_id)` | Tetragon event-stream diff vs source |
| `protect` / `prune` / `rollback` | the tree verbs |

Every call appends one JSONL line (ts, tool, args, latency, usage).
`plots.py` reads that log.

## Client

On the KVM host, after `scenario_incident.py` has printed a tree id
(or you brought one up yourself):

```bash
# pin the Ubuntu gym host from the environment - do not walk K7_NODE_IPS
export K7_NODE_IP="${K7_NODE_IP:?set K7_NODE_IP to the Ubuntu gym host}"
unset K7_NODE_IPS

# Ubuntu 24.04 is PEP 668 - use the host venv, not system pip
make helm-pin          # pinned helm v3.16.4 → /usr/local/lib/k7d-helm/
make k7d-mcp-deps
# or: python3 -m venv /var/lib/k7d/mcp-venv && /var/lib/k7d/mcp-venv/bin/pip install -r examples/k7d-mcp/requirements.txt
```

Point an MCP client at `examples/k7d-mcp/server.py` over stdio. No
remote transport, no auth. Set `K7D_TREE_ID` and `K7D_CERTS_DIR` in
that client's env.

`examples/k7d-mcp/agent_codex.py` is the non-scripted launcher. A run
exits unless `OPENROUTER_MODEL` is set; `--model` overrides that
variable. It also needs `OPENROUTER_API_KEY`, or the key file the
viewer helper already reads.

Cilium and Tetragon install through that pinned helm. A host
`helm` of any other version is ignored. First Ubuntu image build is
`guest/ubuntu/build-node-image.sh` (content-keyed cache under
`/var/lib/k7d/disks/base-images`).

## Harness

```bash
# needs a running k7d, make helm-pin, and the Ubuntu node image
# CI: everything but the model
python3 examples/k7d-mcp/scenario_incident.py --policy scripted --both-arms

# same incident, no forks (blast-radius baseline)
python3 examples/k7d-mcp/scenario_incident.py --policy scripted --no-fork

# non-scripted launcher (examples/k7d-mcp/agent_codex.py)
# a run exits unless OPENROUTER_MODEL is set, or --model is passed

python3 examples/k7d-mcp/plots.py --dir examples/k7d-mcp/logs --out examples/k7d-mcp/plots
```

`--policy scripted` injects a catalog incident (`relay` by default - 
a miner Deployment plus a host-side systemd path-unit reseed the
pre-fork inspect battery cannot name. Also `sleeper` / `hydra` /
`cryptominer` / `lateral`), forks two hypotheses,
remediates on a fork, then replays on the source. Teardown always
`prune`+`drop`s the tree.

Guest is the Ubuntu image via `gym/ubuntu.py`. Never
`K7D_KERNEL`/`K7D_INITRD` (those are the busybox RuntimeClass pair).

## Tests

`make gym-test` (and therefore `make remote-check`) runs:

- MCP round-trip against `gym/stub.py --k7d-socket` (every tool +
  error paths)
- one Ubuntu end-to-end smoke on the node: fork n=2, `branch_exec`,
  `tetragon_diff`, prune, zero residue
