# docs/

Product and architecture docs live on the Mintlify site:

**https://k7d.org/k7d**

Source: the [`Katakate/docs`](https://github.com/Katakate/docs) repo (`k7d/`). Do not reintroduce in-tree architecture/concepts guides here - they drift from the daemon-era stack.

This directory only keeps repo-local assets referenced by the README:

| Path | Purpose |
|------|---------|
| `api.md` | Control-socket contract: path, framing, errors, read-only ops |
| `backends.md` | Backend selection (annotation / `k7-fc` / `VmConfig`) and feature matrix |
| `resuming-a-lab-after-a-long-pause.md` | What to do when a resumed lab's certificates have expired |
| `assets/` | Agent-run videos, GIF highlights, and their JSONL transcripts for the README |
| `demo/` | Tiny explainer for the frontier-agent run (`agent.html`) |
| `blog/` | Benchmark write-up and the frontier-agent post linked from the README |
