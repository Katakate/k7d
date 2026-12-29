import os, sys
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
from common import *

W, H = 1160, 1440
o = f'<svg viewBox="0 0 {W} {H}" role="img" aria-label="Timeline of a k7d cluster fork in eleven steps, each with what k7d does, the kernel interfaces it uses, and why.">'
o += defs(['k', 'g', 'x'])

P0, P1 = 250, 900
LY = [84, 104, 124]
FYS = [164, 184, 204]
o += f'<rect x="{P0}" y="62" width="{P1 - P0}" height="86" rx="8" fill="var(--xf)" stroke="var(--line)"/>'
o += text((P0 + P1) / 2, 56, 'all VMs stopped', 13.5, 800, 'var(--mute)', 'middle', mono=True)
for y in LY:
    o += line(40, y, P0, y, 'var(--g)', 4)
    o += line(P0, y, P1, y, 'var(--x)', 4, dash='2 7', op=.8)
    o += line(P1, y, 1120, y, 'var(--g)', 4)
for y0, y1 in zip(LY, FYS):
    o += path(f'M{P1} {y0} C{P1 + 50} {y0},{P1 + 40} {y1},{P1 + 100} {y1} H1120', 'var(--g)', 4)
o += text(40, 66, 'cluster of 3 VMs', 13, 700, 'var(--g)', mono=True)
o += text(1120, 66, 'source', 13, 700, 'var(--g)', 'end', mono=True)
o += text(1120, 230, 'fork', 13, 700, 'var(--g)', 'end', mono=True)

C = {'mem': 'var(--a)', 'dev': 'var(--t)', 'clk': 'var(--v)', 'net': 'var(--g)', 'cpu': 'var(--k)', 'sec': 'var(--r)', 'fc': 'var(--mute)'}
steps = [
    ('1', 'Prepare', 'mem', 'The VMs record each memory page that they change.',
     ['KVM_MEM_LOG_DIRTY_PAGES', 'on each memory slot', 'device write tracking'],
     'The copy then includes only the changed pages. This keeps the stop short.', 200),
    ('2', 'Stop all VMs', 'cpu', 'All VMs stop at the same time.',
     ['native: all vCPU threads', 'stop in lockstep', 'Firecracker: PATCH /vm', 'Paused, in parallel'],
     'No copy then has a message that its sender did not send.', 272),
    ('3', 'Hold the queues', 'dev', 'Each device completes the request that it started. Other requests stay in the queue.',
     ['virtio-blk: park', 'virtio-net: park', 'virtiofs: drain to empty'],
     'No block is half written. Both clusters do the queued requests later.', 350),
    ('4', 'Changed pages', 'mem', 'We read the pages that the processors changed. We add the pages that the devices changed.',
     ['KVM_GET_DIRTY_LOG', 'KVM_CLEAR_DIRTY_LOG', '+ device DMA bitmap', '+ vhost-vsock ring pages'],
     'The copy has all the changes. No change is lost.', 430),
    ('5', 'Processor state', 'cpu', 'We record the registers, the interrupts and the timers of each processor.',
     ['KVM_GET_REGS / SREGS', 'KVM_GET_XSAVE / XCRS', 'KVM_GET_MSRS / LAPIC', 'KVM_GET_VCPU_EVENTS', 'KVM_GET_IRQCHIP / PIT2'],
     'The copy starts again at the same instruction.', 510),
    ('6', 'Copy memory', 'mem', 'The copy maps the snapshot file as private memory. We write only the changed pages into it.',
     ['mmap(MAP_PRIVATE)', 'of the snapshot file', 'memcpy of changed pages', 'then copy on write'],
     'Pages that no VM changes stay shared in RAM.', 590),
    ('7', 'Disks', 'dev', 'We make a new disk file that uses the same blocks as the old file.',
     ['ioctl(FICLONE)', 'on the reflink XFS volume', 'root, scratch, data disks'],
     'The disk and the memory show the same moment. No data is copied.', 670),
    ('8', 'Network', 'net', 'We make a new network for the copy. The VMs keep the same IP and MAC addresses.',
     ['new bridge k7-br-…', 'new network namespace', 'one TAP for each VM', 'nftables table k7jail-…', 'new vsock CID'],
     'The two clusters do not interfere. The VMs see no change.', 750),
    ('9', 'Clocks', 'clk', 'We set each guest clock to its last value plus the stop time. We write the timer deadlines again.',
     ['KVM_SET_CLOCK', 'KVM_KVMCLOCK_CTRL', 'MSR IA32_TSC_DEADLINE', 'KVM_SET_PIT2'],
     'Time does not go back. The LAPIC and PIT timers fire again.', 830),
    ('10', 'Start again', 'net', 'Both clusters start again. The devices do the queued requests.',
     ['virtio-blk, virtio-net:', 'queued requests replayed', 'vsock: transport reset', 'TCP: lost frames resent'],
     'Input and output continue from where they stopped.', P1),
    ('11', 'New secrets, on request', 'sec', 'sandbox_post_fork gives a copy new random data, a new identity and new keys.',
     ['RNDADDENTROPY', 'RNDRESEEDCRNG', 'new /etc/machine-id', 'new SSH host keys', 'new agent token'],
     'Without this call, the copies share secrets.', 1010),
]
fc = ('FC', 'On Firecracker', 'fc', 'Firecracker records and loads the VM state itself. The jailer starts each copy in its own jail.',
      ['PATCH /vm Paused', 'PUT /snapshot/create Diff', 'FICLONE of the memory file', 'PUT /snapshot/load'],
      'The cut is the same. Each VM gets its own jail.', None)

def wrap(t, n=34):
    out, cur = [], ''
    for w in t.split():
        if cur and len(cur) + 1 + len(w) > n:
            out.append(cur); cur = w
        else:
            cur = (cur + ' ' + w).strip()
    out.append(cur); return out

AY = 262
o += line(40, AY, 1120, AY, 'var(--line)', 2)
for n, t, cat, what, uses, why, x in steps:
    c = C[cat]
    ty = 214 if n == '11' else 150
    o += line(x, ty, x, AY - 13, c, 2, dash='3 4')
    o += num(x, AY, n, c, 12)

CW, CH, GX, GY = 271, 368, 12, 16
for i, (n, t, cat, what, uses, why, _) in enumerate(steps + [fc]):
    c = C[cat]
    x = 20 + (i % 4) * (CW + GX)
    y = 300 + (i // 4) * (CH + GY)
    o += box(x, y, CW, CH, c, 'var(--bg)' if cat != 'fc' else 'var(--xf)', rx=12, sw=2, dash='6 5' if cat == 'fc' else '')
    if cat == 'fc':
        o += logo('firecracker', x + 12, y + 14)[0]
        o += text(x + 46, y + 32, t, 16, 800)
    else:
        o += num(x + 24, y + 26, n, c, 13)
        o += text(x + 46, y + 32, t, 16, 800)
    o += text(x + 16, y + 62, 'WHAT WE DO', 11, 800, c)
    ly = y + 82
    for l in wrap(what):
        o += text(x + 16, ly, l, 13.5, 600, 'var(--ink)'); ly += 19
    ly = y + 160
    o += text(x + 16, ly, 'WITH', 11, 800, c); ly += 20
    for l in uses:
        o += text(x + 16, ly, l, 12.5, 700, c, mono=True); ly += 19
    ly = y + 296
    o += text(x + 16, ly, 'WHY', 11, 800, c); ly += 20
    for l in wrap(why):
        o += text(x + 16, ly, l, 13.5, 600, 'var(--mute)'); ly += 19
o += '</svg>'

html = page('One cut across VMs',
            'Chronological diagram of a k7d cluster fork in eleven steps, each with what k7d does, the kernel interfaces it uses, and why.',
            'Forking many VMs as one cut', '', o, sid='cut')
os.makedirs(os.path.join(HERE, 'cut'), exist_ok=True)
open(os.path.join(HERE, 'cut', 'index.html'), 'w').write(html)
