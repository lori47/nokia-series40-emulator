"""Audit sig114 sleep-list timer delivery (RM-561).

Wraps idle_trace (BT_OK + optional DSP_HS) and logs, from FROM insns:
- sig_timer f04ed78a for sig 0x114/0x115/0x129 (+ adjusted units at insert)
- insertion f04ed67c(entry, units) for those entries, with both list chains
- catch-up f04ef184 entry (sig129 expiry / wakeup) with sleep-list chain,
  freecnt globals ab16c/abac0, be94 state byte; chain again at next
  scheduler f04ef28e entry (post-catch-up state)
- deliver f04eeeb0(entry) for 114/115/129
- wakeup f0482ac0, WD sig_recv lr f044bd7d
Chains: normal head [0xd80abebc], sleep head [0xd80abec0], node +0 next,
+8 delta ticks, +0xc period units, +0x10 owner, +0x11 flags, +0x12 state,
+0x14 sig id.
Run: TIMER=1 FREECNT=1 TICK_INSNS=250 QUIET=1 BT_OK=1 DSP_HS=1 \
     PRINT_FROM=999999999 ../.venv/bin/python -u sig114_trace.py 105000000
"""
import os, struct, sys
import idle_trace as it
import boot
from unicorn import *
from unicorn.arm_const import *

FROM = int(os.environ.get('FROM', '60000000'))
WATCH = {0x114, 0x115, 0x129}
pending_post = [False]

def chain(uc, head_va):
    out, node, seen = [], it.u32(uc, head_va), set()
    while node and node != 0xffffffff and node not in seen and len(out) < 16:
        seen.add(node)
        b = it.rd(uc, node, 0x18)
        if len(b) < 0x18:
            break
        w = struct.unpack('<6I', b)
        out.append(f"{w[5] & 0xffff:#x}:d={w[2]} p={w[3]} own={b[0x10]:#x} "
                   f"fl={b[0x11]:#x} st={b[0x12]}")
        node = w[0]
    return ' -> '.join(out) if out else '(empty)'

def snap(uc, tag):
    print(f"S114 {it.approx[0]} {tag} be94={it.rd(uc, 0xd80abe94, 1).hex()} "
          f"ab16c={it.u32(uc, 0xd80ab16c)} abac0={it.u32(uc, 0xd80abac0)} "
          f"tmrper={it.u32(uc, 0xd80ab168)} freecnt~{it.approx[0] // 250}\n"
          f"  normal: {chain(uc, 0xd80abebc)}\n"
          f"  sleep : {chain(uc, 0xd80abec0)}", flush=True)

def install(uc):
    def sig_timer(u, a, s, d):
        r0, r1 = u.reg_read(UC_ARM_REG_R0), u.reg_read(UC_ARM_REG_R1)
        if it.approx[0] >= FROM and r0 in WATCH:
            print(f"S114 {it.approx[0]} sig_timer sig={r0:#x} units={r1} "
                  f"lr={u.reg_read(UC_ARM_REG_LR):#010x}", flush=True)
            snap(u, 'pre-insert')
    uc.hook_add(UC_HOOK_CODE, sig_timer, begin=0xf04ed78a, end=0xf04ed78b)

    def insert(u, a, s, d):
        ent, units = u.reg_read(UC_ARM_REG_R0), u.reg_read(UC_ARM_REG_R1)
        sid = struct.unpack('<H', it.rd(u, ent + 0x14, 2) or b'\0\0')[0]
        if it.approx[0] >= FROM and sid in WATCH:
            print(f"S114 {it.approx[0]} insert sig={sid:#x} units_adj={units} "
                  f"ent={ent:#010x} lr={u.reg_read(UC_ARM_REG_LR):#010x}", flush=True)
            snap(u, 'insert-entry')
    uc.hook_add(UC_HOOK_CODE, insert, begin=0xf04ed67c, end=0xf04ed67d)

    def catchup(u, a, s, d):
        if it.approx[0] >= FROM:
            snap(u, f"catchup f04ef184 lr={u.reg_read(UC_ARM_REG_LR):#010x}")
            pending_post[0] = True
    uc.hook_add(UC_HOOK_CODE, catchup, begin=0xf04ef184, end=0xf04ef185)

    def sched(u, a, s, d):
        if pending_post[0] and it.approx[0] >= FROM:
            pending_post[0] = False
            snap(u, 'post-catchup (next sched)')
    uc.hook_add(UC_HOOK_CODE, sched, begin=0xf04ef28e, end=0xf04ef28f)

    def deliver(u, a, s, d):
        ent = u.reg_read(UC_ARM_REG_R0)
        sid = struct.unpack('<H', it.rd(u, ent + 0x14, 2) or b'\0\0')[0]
        if it.approx[0] >= FROM and sid in WATCH | {0xf6, 0xe5}:
            b = it.rd(u, ent, 0x18)
            print(f"S114 {it.approx[0]} deliver sig={sid:#x} ent={ent:#010x} "
                  f"delta={struct.unpack_from('<I', b, 8)[0]} st={b[0x12]} "
                  f"lr={u.reg_read(UC_ARM_REG_LR):#010x}", flush=True)
    uc.hook_add(UC_HOOK_CODE, deliver, begin=0xf04eeeb0, end=0xf04eeeb1)

    def wakeup(u, a, s, d):
        if it.approx[0] >= FROM:
            snap(u, f"wakeup f0482ac0 lr={u.reg_read(UC_ARM_REG_LR):#010x}")
    uc.hook_add(UC_HOOK_CODE, wakeup, begin=0xf0482ac0, end=0xf0482ac1)

    def wd_recv(u, a, s, d):
        if it.approx[0] >= FROM and u.reg_read(UC_ARM_REG_LR) == 0xf044bd7d:
            snap(u, 'WD sig_recv entry')
    uc.hook_add(UC_HOOK_CODE, wd_recv, begin=0xf04ee752, end=0xf04ee753)

_prev_uc = boot.Uc
def _make(arch, mode):
    uc = _prev_uc(arch, mode)
    orig = uc.emu_start
    def start(begin, until, timeout=0, count=0):
        install(uc)
        return orig(begin, until, timeout=timeout, count=count)
    uc.emu_start = start
    return uc
boot.Uc = _make

if __name__ == '__main__':
    n = int(sys.argv[1]) if len(sys.argv) > 1 else 105000000
    st = boot.run(boot.default_cfg(), n, verbose=False)
    print(f"S114TRACE stop={st['stop']} approx={it.approx[0]} pc={st['pc']:#010x}")
    it.snapshot(st['uc'])
