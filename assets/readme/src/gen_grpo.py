import os, sys
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
from common import *

W, H = 1160, 700
o = f'<svg viewBox="0 0 {W} {H}" role="img" aria-label="Tree GRPO on a live cluster using k7d MCP verbs: protect the root, fork_batch it into a group, run steps with branch_exec, rollback a branch that broke the cluster, fork_batch again mid-rollout so siblings share the state after step 2, score them, protect the best and prune the rest. Because siblings share a state, the reward gap belongs to one step.">'
o += defs(['k', 'a', 'x', 'r'])

# ---------- top: one reward for the whole rollout ----------
o += box(20, 16, 1120, 104, 'var(--r)', 'var(--rf)', rx=12, sw=2, dash='6 5')
o += text(40, 46, '✗ without fork: one reward for the whole rollout', 16, c='var(--r)')
xs = [60, 200, 340, 480]
o += box(40, 64, 70, 34, 'var(--k)', 'var(--kf)', rx=8, sw=2) + text(75, 86, 'start', 13, 800, 'var(--ink)', 'middle', mono=True)
for i, x in enumerate([170, 290, 410]):
    o += line(x - 50, 81, x - 8, 81, 'var(--x)', 2.5)
    o += cell(x - 6, 70, 22, 'b')
    o += text(x + 5, 116, '?', 15, 800, 'var(--r)', 'middle')
    o += text(x + 5, 62, f'step {i + 1}', 12, 700, 'var(--mute)', 'middle', mono=True)
o += line(426, 81, 470, 81, 'var(--x)', 2.5)
s, _ = pill(476, 68, 'r = 0.2', 'var(--ink)'); o += s
o += text(600, 87, '→ which step was wrong?', 15, 800, 'var(--r)', mono=True)

# ---------- main tree ----------
COL = {1: 320, 2: 520, 3: 760}
RX = 860
o += text(COL[1], 158, 'step 1', 14, 800, 'var(--ink)', 'middle', mono=True)
o += text(COL[2], 158, 'step 2', 14, 800, 'var(--ink)', 'middle', mono=True)
o += text(COL[3], 158, 'step 3', 14, 800, 'var(--ink)', 'middle', mono=True)
o += text(RX + 38, 158, 'reward', 14, 800, 'var(--ink)', 'middle', mono=True)
for c in (1, 2, 3):
    o += text(COL[c], 176, 'branch_exec', 12, 700, 'var(--mute)', 'middle', mono=True)

def node(x, y, k='b'):
    return cell(x - 11, y - 11, 22, k)
def reward(y, r, c='var(--ink)'):
    s, _ = pill(RX, y - 13, r, c); return s

RY = 400
o += box(30, RY - 24, 92, 48, 'var(--k)', 'var(--kf)', rx=10)
o += text(76, RY + 6, 'root', 15, 800, 'var(--ink)', 'middle', mono=True)
s, _ = pill(76, RY + 34, 'protect(root)', 'var(--g)', 'middle'); o += s
F0 = 160
o += line(122, RY, F0 - 7, RY, 'var(--x)', 2.5)
o += f'<circle cx="{F0}" cy="{RY}" r="8" fill="var(--k)"/>'
s, _ = pill(20, RY - 70, 'fork_batch(root, 3)', 'var(--k)'); o += s

A, B, C = 230, 400, 556
for y, k in ((A, 'b'), (B, 'b'), (C, 'b')):
    o += path(f'M{F0 + 8} {RY} C{F0 + 70} {RY},{COL[1] - 90} {y},{COL[1] - 16} {y}', 'var(--k)', 3, mk='k')
o += text(COL[1] - 48, A + 5, 'A', 15, 800, 'var(--ink)', 'end')
o += text(COL[1] - 48, B - 12, 'B', 15, 800, 'var(--ink)', 'end')
o += text(COL[1] - 48, C + 30, 'C', 15, 800, 'var(--ink)', 'end')

# A: straight through
o += node(COL[1], A) + line(COL[1] + 12, A, COL[2] - 12, A, 'var(--x)', 2.5) + node(COL[2], A)
o += line(COL[2] + 12, A, COL[3] - 12, A, 'var(--x)', 2.5) + node(COL[3], A)
o += line(COL[3] + 12, A, RX - 6, A, 'var(--x)', 2.5) + reward(A, '0.6')
o += text(COL[2], A + 30, 'v = 0.6', 12.5, 700, 'var(--mute)', 'middle', mono=True)

# B: step 2, then fork mid-rollout
o += node(COL[1], B) + line(COL[1] + 12, B, COL[2] - 12, B, 'var(--x)', 2.5) + node(COL[2], B)
o += text(COL[2], B + 32, 'v = 0.57', 12.5, 700, 'var(--mute)', 'middle', mono=True)
F2 = 600
o += line(COL[2] + 12, B, F2 - 7, B, 'var(--x)', 2.5)
o += f'<circle cx="{F2}" cy="{B}" r="8" fill="var(--k)"/>'
s, _ = pill(F2 - 70, B - 112, 'fork_batch(B, 3)', 'var(--k)'); o += s
o += line(F2, B - 86, F2, B - 12, 'var(--k)', 1.5, dash='3 4')
leaves = [(B - 80, '0.9', 'g'), (B, '0.3', 'b'), (B + 80, '0.5', 'b')]
for y, r, k in leaves:
    o += path(f'M{F2 + 8} {B} C{F2 + 60} {B},{COL[3] - 80} {y},{COL[3] - 16} {y}', 'var(--k)', 3, mk='k')
    o += node(COL[3], y) + line(COL[3] + 12, y, RX - 6, y, 'var(--x)', 2.5) + reward(y, r)
s, _ = pill(RX + 66, B - 93, 'protect', 'var(--g)'); o += s
s, _ = pill(RX + 66, B - 13, 'prune', 'var(--r)'); o += s
s, _ = pill(RX + 66, B + 67, 'prune', 'var(--r)'); o += s
# credit bracket for B's group
bx = RX + 156
o += path(f'M{bx} {B - 98} h10 V{B + 98} h-10', 'var(--k)', 2.5)
o += text(bx + 20, B - 30, 'same state', 13.5, 800, 'var(--k)', mono=True)
o += text(bx + 20, B - 12, 'after step 2', 13.5, 800, 'var(--k)', mono=True)
o += text(bx + 20, B + 14, 'gap = the', 13.5, 800, 'var(--k)', mono=True)
o += text(bx + 20, B + 32, 'step-3 action', 13.5, 800, 'var(--k)', mono=True)

# C: breaks the cluster at step 2, rollback, retry
o += node(COL[1], C)
o += line(COL[1] + 12, C + 4, COL[2] - 12, C + 40, 'var(--x)', 2.5)
o += node(COL[2], C + 44, 'r')
o += text(COL[2] + 22, C + 50, 'cluster broken', 12.5, 700, 'var(--r)', mono=True)
o += path(f'M{COL[2] - 14} {C + 56} C{COL[2] - 80} {C + 80},{COL[1] + 30} {C + 60},{COL[1] + 4} {C + 14}', 'var(--a)', 3, dash='6 5', mk='a')
s, _ = pill(COL[2] + 22, C + 62, 'rollback(C)', 'var(--a)'); o += s
o += line(COL[1] + 12, C, COL[2] - 12, C, 'var(--x)', 2.5) + node(COL[2], C)
o += text(COL[2] + 4, C - 18, 'retry', 12.5, 700, 'var(--a)', 'middle', mono=True)
o += line(COL[2] + 12, C, COL[3] - 12, C, 'var(--x)', 2.5) + node(COL[3], C)
o += line(COL[3] + 12, C, RX - 6, C, 'var(--x)', 2.5) + reward(C, '0.2')
s, _ = pill(RX + 66, C - 13, 'prune', 'var(--r)'); o += s

# step-1 credit
o += text(30, 500, 'step-1 credit:', 13.5, 800, 'var(--k)', mono=True)
o += text(30, 520, 'v(A) vs v(B) vs v(C)', 13.5, 800, 'var(--k)', mono=True)

o += pills(30, 664, ['fork mid-rollout → a reward for each step', 'advantage = r − mean(siblings)', 'tree_status: budget, live VMs'], 'var(--k)')
o += '</svg>'

html = page('Tree GRPO on k7d',
            'Diagram of tree GRPO on a live Kubernetes cluster driven by k7d MCP verbs: protect the root, fork_batch into a group, branch_exec each step, rollback a branch that broke the cluster, fork_batch again mid-rollout, score, protect the best and prune the rest. Forking mid-rollout gives each step its own credit, because siblings share the same state.',
            'Tree GRPO on a live cluster', '', o, sid='grpo')
os.makedirs(os.path.join(HERE, 'grpo'), exist_ok=True)
open(os.path.join(HERE, 'grpo', 'index.html'), 'w').write(html)
