import os, sys
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
from common import *

W, H = 1160, 600
o = f'<svg viewBox="0 0 {W} {H}" role="img" aria-label="A live cluster is forked into control copies that do nothing and attack copies that run the attack. Tetragon events from each copy are normalized. What differs between controls is the noise floor. What appears in every attack copy, and not in the source or the noise, is the attack shape.">'
o += defs(['k', 'r', 'v', 'x'])

o += text(240, 34, '① normalize every event:', 14, 800, 'var(--ink)')
o += pills(452, 16, ['drop timestamp · pid · tid · pod UID'], 'var(--mute)')

S = 22; G = 6; X0 = 240; N = 14
rows = [('src', 90, 'k', {5}, set()),
        ('c1', 160, 'x', {2}, set()), ('c2', 200, 'x', {8}, set()), ('c3', 240, 'x', {11}, set()),
        ('x1', 320, 'r', {6}, {4, 9}), ('x2', 360, 'r', {1}, {4, 9}), ('x3', 400, 'r', {12}, {4, 9})]
# cluster + fork
o += box(20, 220, 92, 52, 'var(--k)', 'var(--kf)', rx=10)
o += text(66, 252, 'cluster', 15, 800, 'var(--ink)', 'middle', mono=True)
FX, FY = 136, 246
o += line(112, FY, FX - 7, FY, 'var(--x)', 2.5)
o += f'<circle cx="{FX}" cy="{FY}" r="8" fill="var(--k)"/>'
o += text(FX, FY + 28, 'fork', 13, 800, 'var(--k)', 'middle', mono=True)
for n, y, c, jit, atk in rows:
    col = {'k': 'var(--k)', 'x': 'var(--x)', 'r': 'var(--r)'}[c]
    fill = {'k': 'var(--kf)', 'x': 'var(--xf)', 'r': 'var(--rf)'}[c]
    o += path(f'M{FX + 8} {FY} C{FX + 30} {FY},{FX + 20} {y},{168} {y}', 'var(--x)', 2)
    o += box(170, y - 15, 52, 30, col, fill, rx=8, sw=2)
    o += text(196, y + 5, n, 13.5, 800, 'var(--ink)', 'middle', mono=True)
    for i in range(N):
        k = 'r' if i in atk else ('j' if i in jit else 'b')
        o += cell(X0 + i * (S + G), y - S / 2, S, k)
o += text(X0, 130, 'controls: same cut, do nothing', 13, 700, 'var(--mute)', mono=True)
o += text(X0, 290, 'attack copies: same cut, run the attack', 13, 700, 'var(--r)', mono=True)
o += text(X0, 66, 'source stream (baseline)', 13, 700, 'var(--k)', mono=True)

XE = X0 + N * (S + G)  # stream end
# brackets
o += path(f'M{XE + 6} 146 h10 V254 h-10', 'var(--v)', 2.5)
o += path(f'M{XE + 6} 306 h10 V414 h-10', 'var(--r)', 2.5)
# noise box
NB = (700, 120, 440, 150)
o += box(*NB, 'var(--v)', 'var(--vf)', rx=12)
o += num(724, 148, '2', 'var(--v)')
o += text(746, 154, 'noise floor', 17)
o += text(724, 184, 'what changes between identical copies', 13.5, 700, 'var(--v)', mono=True)
for i in range(4):
    o += cell(724 + i * 30, 204, 22, 'j')
o += text(850, 220, 'from c1–c3 and src', 13, 700, 'var(--mute)', mono=True)
o += path(f'M{XE + 16} 200 H{NB[0] - 4}', 'var(--v)', 3, mk='v')
# attack box
AB = (700, 316, 440, 170)
o += box(*AB, 'var(--r)', 'var(--rf)', rx=12)
o += num(724, 344, '3', 'var(--r)')
o += text(746, 350, 'attack shape', 17)
o += text(724, 380, 'in every attack copy', 13.5, 700, 'var(--r)', mono=True)
o += text(724, 400, '− source − noise floor', 13.5, 700, 'var(--r)', mono=True)
o += cell(724, 420, 22, 'r') + text(756, 437, 'exec /tmp/nodecheck', 13.5, 700, 'var(--ink)', mono=True)
o += cell(724, 452, 22, 'r') + text(756, 469, 'open /dev/zero', 13.5, 700, 'var(--ink)', mono=True)
o += path(f'M{XE + 16} 360 H{AB[0] - 4}', 'var(--r)', 3, mk='r')
# subtract arrow noise -> attack
o += path(f'M1040 {NB[1] + NB[3]} V{AB[1] - 4}', 'var(--v)', 3, mk='v')
o += text(1052, 300, 'subtract', 13.5, 800, 'var(--v)', mono=True)

o += pills(20, 520, ['same cut → same history until the attack', 'more controls → tighter noise floor'], 'var(--k)')
o += pills(20, 556, ['∩ over attack copies drops one-off races', 'kernel view: kprobe, LSM, exec'], 'var(--r)')
o += '</svg>'

html = page('Attack shapes from forks',
            'Diagram of finding the kernel-level shape of an attack: fork a live cluster with Tetragon into control copies and attack copies at the same cut, normalize events by dropping timestamps, pids, tids and pod UIDs, take what differs between controls as the noise floor, and keep what appears in every attack copy minus the source and the noise.',
            'Finding an attack’s shape with forks', '', o, sid='tetra')
os.makedirs(os.path.join(HERE, 'tetra'), exist_ok=True)
open(os.path.join(HERE, 'tetra', 'index.html'), 'w').write(html)
