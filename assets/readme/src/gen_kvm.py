import os, sys
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
from common import *

W, H = 1160, 690
o = f'<svg viewBox="0 0 {W} {H}" role="img" aria-label="The k7d VMM sets a dilation factor N on the VM file descriptor. Patched KVM multiplies the TSC scaling ratio it already programs by N, so the hardware TSC multiplier on Intel and AMD makes the guest TSC tick N times per host tick. KVM then keeps its own clocks in step: kvmclock scales by N and is pinned at the change so it bends without jumping, emulated timers divide their intervals by N, and a live change pauses every vCPU and rewrites the TSC offset.">'
o += defs(['k', 'g', 'a', 'v', 'x'])

# Row A: who sets what
o += box(20, 24, 300, 150, 'var(--k)', 'var(--kf)')
o += num(46, 52, '1', 'var(--k)')
o += text(68, 58, 'k7d native VMM', 17)
o += pills(40, 74, ['KVM_SET_DEVICE_ATTR'], 'var(--k)')
o += pills(40, 106, ["VM fd · 'dila'"], 'var(--k)')
o += pills(40, 138, ['FACTOR = N'], 'var(--k)')
o += line(322, 99, 370, 99, 'var(--k)', 3, mk='k')

o += box(374, 24, 340, 150, 'var(--v)', 'var(--vf)')
o += num(400, 52, '2', 'var(--v)')
o += text(422, 58, 'KVM (patched)', 17)
o += text(396, 96, 'ratio = guest kHz / host kHz', 14, 700, 'var(--ink)', mono=True)
o += text(396, 124, '      × N', 18, 800, 'var(--v)', mono=True)
o += text(396, 156, 'same path as KVM_SET_TSC_KHZ', 13, 700, 'var(--mute)', mono=True)
o += line(716, 99, 764, 99, 'var(--v)', 3, mk='v')

o += box(768, 24, 372, 150, 'var(--g)', 'var(--gf)')
o += num(794, 52, '3', 'var(--g)')
o += text(816, 58, 'CPU · existing knob', 17)
o += pills(788, 80, ['Intel VMX TSC scaling'], 'var(--g)')
o += pills(788, 114, ['AMD TSC ratio MSR'], 'var(--g)')
o += text(788, 160, 'hardware TSC multiplier', 13, 700, 'var(--mute)', mono=True)

# Row B: ticks
X0, X1 = 190, 1130
o += text(20, 238, 'host TSC', 14, 800, 'var(--x)', mono=True)
o += text(20, 290, 'guest TSC', 14, 800, 'var(--g)', mono=True)
o += line(X0, 232, X1, 232, 'var(--x)', 2)
o += line(X0, 284, X1, 284, 'var(--g)', 2)
step = 60
x = X0
while x <= X1:
    o += line(x, 220, x, 244, 'var(--x)', 2.5)
    x += step
x = X0
while x <= X1:
    big = (x - X0) % step == 0
    o += line(x, 272 if big else 276, x, 296 if big else 292, 'var(--g)', 2.5 if big else 2)
    x += step / 4
o += path(f'M{X0} 310 v8 H{X0 + step} v-8', 'var(--a)', 2.5)
o += text(X0 + step / 2, 338, '1 host tick → N guest ticks  (N = 4)', 14, 800, 'var(--a)', 'start', mono=True, halo=True) if False else text(X0 + step + 14, 322, '1 host tick → N guest ticks   (here N = 4)', 14, 800, 'var(--a)', mono=True)

# Row C: what KVM keeps in step
o += text(20, 382, 'KVM keeps its own clocks on the same N', 15, 800, 'var(--ink)')
CY, CH, CW = 398, 240, 362
cards = [(20, 'k'), (20 + CW + 17, 'a'), (20 + 2 * (CW + 17), 'v')]

# card 1: kvmclock
cx = cards[0][0]
o += box(cx, CY, CW, CH, 'var(--k)', 'var(--kf)')
o += num(cx + 26, CY + 28, 'a', 'var(--k)')
o += text(cx + 48, CY + 34, 'kvmclock', 17)
o += pills(cx + 160, CY + 16, ['pvclock scale × N'], 'var(--k)')
# chart
ox, oy, cw, ch = cx + 44, CY + 210, 290, 140
o += line(ox, oy, ox + cw, oy, 'var(--x)', 2, mk='x')
o += line(ox, oy, ox, oy - ch, 'var(--x)', 2, mk='x')
o += text(ox + cw, oy + 22, 'wall time', 12.5, 700, 'var(--mute)', 'end', mono=True)
o += text(ox + 10, oy - ch + 8, 'guest time', 12.5, 700, 'var(--mute)', mono=True)
px, py = ox + 150, oy - 40
o += line(ox, oy, px, py, 'var(--k)', 3.5)
o += line(px, py, px + 50, py - 96, 'var(--k)', 3.5)
o += line(px, py, px + 120, py - 32, 'var(--x)', 2, dash='5 5')
o += f'<circle cx="{px}" cy="{py}" r="6" fill="var(--a)"/>'
o += line(px, py + 8, px, oy, 'var(--a)', 1.5, dash='3 3')
o += text(px, oy + 22, 'set N', 12.5, 800, 'var(--a)', 'middle', mono=True)
o += text(px + 58, py - 70, 'slope N', 12.5, 800, 'var(--k)', mono=True)
o += text(ox + 50, oy - 34, 'slope 1', 12.5, 800, 'var(--k)', mono=True)
o += text(px + 18, py + 4, 'bends, no jump', 12.5, 800, 'var(--a)', mono=True, halo=True)

# card 2: timers
cx = cards[1][0]
o += box(cx, CY, CW, CH, 'var(--a)', 'var(--af)')
o += num(cx + 26, CY + 28, 'b', 'var(--a)')
o += text(cx + 48, CY + 34, 'emulated timers', 17)
o += pills(cx + 20, CY + 52, ['LAPIC', 'TSC deadline', 'PIT'], 'var(--a)')
bx = cx + 24
o += text(bx, CY + 116, 'guest asks for', 13, 700, 'var(--mute)', mono=True)
o += f'<rect x="{bx}" y="{CY + 124}" width="312" height="22" rx="5" fill="var(--g)"/>'
o += text(bx + 156, CY + 140, '4 ms guest time', 13, 800, '#fff', 'middle', mono=True)
o += text(bx, CY + 178, 'host hrtimer fires after', 13, 700, 'var(--mute)', mono=True)
o += f'<rect x="{bx}" y="{CY + 186}" width="78" height="22" rx="5" fill="var(--x)"/>'
o += text(bx + 39, CY + 202, '1 ms', 13, 800, '#fff', 'middle', mono=True)
o += text(bx + 96, CY + 202, 'interval ÷ N', 15, 800, 'var(--a)', mono=True)

# card 3: live change
cx = cards[2][0]
o += box(cx, CY, CW, CH, 'var(--v)', 'var(--vf)')
o += num(cx + 26, CY + 28, 'c', 'var(--v)')
o += text(cx + 48, CY + 34, 'change N on a live VM', 17)
rows = [('all vCPUs paused', 'else -EBUSY'),
        ('TSC offset rewritten', 'guest TSC: no step'),
        ('armed LAPIC timers', 'period × old / new')]
yy = CY + 66
for a, b in rows:
    o += pills(cx + 20, yy, [a], 'var(--v)')
    o += text(cx + 32, yy + 48, '→ ' + b, 13, 700, 'var(--ink)', mono=True)
    yy += 58

o += pills(20, 656, ['N = 1 … 64', 'N = 1 is stock KVM'], 'var(--k)')
o += pills(370, 656, ['stock kernel: KVM_HAS_DEVICE_ATTR → -ENOTTY', 'no multiplier → -EOPNOTSUPP'], 'var(--x)')
o += '</svg>'

html = page('KVM time dilation',
            'Diagram of the k7d KVM patch for the native backend: the VMM sets a factor N on the VM fd, KVM multiplies the TSC scaling ratio by N so the Intel or AMD hardware TSC multiplier runs the guest TSC N times faster, and KVM keeps kvmclock, emulated timers and live changes in step.',
            'Time dilation: one hardware knob, ×N', '', o, sid='kvm')
os.makedirs(os.path.join(HERE, 'kvm'), exist_ok=True)
open(os.path.join(HERE, 'kvm', 'index.html'), 'w').write(html)
