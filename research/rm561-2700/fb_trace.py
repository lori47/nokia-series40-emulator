"""Trace LCD framebuffer source for RM-561 boot (separate from boot.py).

Static analysis (see report): word-writer f021facc, caller loop f0220e80,
source VA 0xd806ed58 (SDRAM VA 0xd8000000 -> PA 0x18100000, so PA
0x1816ed58), 19200 calls x 3 words = 320*240*3 bytes.
This script imports boot.run but patches boot.Uc to add hooks:
  - entry regs/LR for f021facc / f021fa18 / f021fa90 / f0220d50 / f0220998
  - all writes to framebuffer PA range (who fills it, with what, when)
  - LCD MMIO writes aggregated by (offset, PC)
Run: QUIET=1 ../.venv/bin/python fb_trace.py [max_insns]
"""
import struct, sys, collections, os
import boot
from unicorn import *
from unicorn.arm_const import *

FB_VA = 0xd806ed58
FB_PA = int(os.environ.get('FB_PA', '0x1806ed58'), 0)  # override after xlate check
FB_LEN = 19200 * 12          # 0x38400 = 320*240*3
LCD_PA = 0x20022200

approx = [0]
stats = {
    'facc_n': 0, 'facc_lr': collections.Counter(), 'facc_r1': collections.Counter(),
    'facc_r0_first': None, 'facc_r0_last': None, 'facc_samples': [],
    'fa18_n': 0, 'fa18_lr': collections.Counter(), 'fa18_r1': collections.Counter(),
    'fa90_cmds': [], 'd50': [], 'win': [], 'fb56_n': 0,
    'fbw_n': 0, 'fbw_pc': collections.Counter(), 'fbw_val': collections.Counter(),
    'fbw_first_by_pc': {}, 'fbw_last': None, 'fbw_after_frame_pc': collections.Counter(),
    'fbw_other_samples': [],
    'lcd_pc': collections.Counter(), 'lcd_val10': collections.Counter(),
    'lcd_val14': collections.Counter(),
    'first_facc_approx': None,
}
REGS = [UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_R3,
        UC_ARM_REG_R4, UC_ARM_REG_R5, UC_ARM_REG_R6, UC_ARM_REG_R7,
        UC_ARM_REG_SP, UC_ARM_REG_LR]

def regs(uc):
    return [uc.reg_read(r) for r in REGS]

def xlate(uc, va):
    l1 = int.from_bytes(uc.mem_read(0x18000000 + ((va >> 20) * 4), 4), 'little')
    if l1 & 3 == 2:
        return (l1 & ~0xfffff) | (va & 0xfffff)
    if l1 & 3 == 1:
        e = int.from_bytes(uc.mem_read((l1 & ~0x3ff) + (((va >> 12) & 0xff) * 4), 4), 'little')
        return (e & ~0xfff) | (va & 0xfff) if e & 3 else None
    if l1 & 3 == 3:
        e = int.from_bytes(uc.mem_read((l1 & ~0xfff) + (((va >> 10) & 0x3ff) * 4), 4), 'little')
        return (e & ~0x3ff) | (va & 0x3ff) if e & 3 else None
    return None

def read_va(uc, va, n):
    out = b''
    while n > 0:
        pa = xlate(uc, va)
        if pa is None:
            break
        chunk = min(n, 0x1000 - (va & 0xfff))
        out += bytes(uc.mem_read(pa, chunk)); va += chunk; n -= chunk
    return out

def install_hooks(self):
    if True:
        def hook_block(uc, address, size, data):
            approx[0] += size // 2
        self.hook_add(UC_HOOK_BLOCK, hook_block)

        def hook_facc(uc, address, size, data):
            r = regs(uc)
            stats['facc_n'] += 1
            stats['facc_lr'][r[9]] += 1
            stats['facc_r1'][r[1]] += 1
            if stats['facc_r0_first'] is None:
                stats['facc_r0_first'] = r[0]
                stats['first_facc_approx'] = approx[0]
                pa = xlate(uc, r[0])
                print(f"FBTRACE first facc approx={approx[0]} r0={r[0]:#010x} pa={pa and hex(pa)} "
                      f"r1={r[1]} lr={r[9]:#010x} sp={r[8]:#010x} src12={read_va(uc, r[0], 12).hex()} "
                      f"stack={read_va(uc, r[8], 32).hex()}", flush=True)
            stats['facc_r0_last'] = r[0]
            if stats['facc_n'] in (2, 3, 9600, 19200) or stats['facc_n'] % 4800 == 0:
                stats['facc_samples'].append((stats['facc_n'], approx[0], r[0], r[1], r[9], r[8]))
        self.hook_add(UC_HOOK_CODE, hook_facc, begin=0xf021facc, end=0xf021facd)

        def hook_fa18(uc, address, size, data):
            r = regs(uc)
            stats['fa18_n'] += 1
            stats['fa18_lr'][r[9]] += 1
            stats['fa18_r1'][r[1]] += 1
        self.hook_add(UC_HOOK_CODE, hook_fa18, begin=0xf021fa18, end=0xf021fa19)

        def hook_fa90(uc, address, size, data):
            if len(stats['fa90_cmds']) < 60:
                stats['fa90_cmds'].append((approx[0], uc.reg_read(UC_ARM_REG_R0),
                                            uc.reg_read(UC_ARM_REG_LR)))
        self.hook_add(UC_HOOK_CODE, hook_fa90, begin=0xf021fa90, end=0xf021fa91)

        def hook_d50(uc, address, size, data):
            r = regs(uc)
            stats['d50'].append((approx[0], r[0], r[9], r[8]))
            print(f"FBTRACE d50 entry approx={approx[0]} r0={r[0]:#x} lr={r[9]:#010x} sp={r[8]:#010x}", flush=True)
        self.hook_add(UC_HOOK_CODE, hook_d50, begin=0xf0220d50, end=0xf0220d51)

        def hook_win(uc, address, size, data):
            r = regs(uc)
            if len(stats['win']) < 20:
                stats['win'].append((approx[0], r[0], r[1], r[2], r[3], r[9]))
        self.hook_add(UC_HOOK_CODE, hook_win, begin=0xf0220998, end=0xf0220999)

        def hook_fb56(uc, address, size, data):
            stats['fb56_n'] += 1
        self.hook_add(UC_HOOK_CODE, hook_fb56, begin=0xf021fb56, end=0xf021fb57)

        def hook_fbw(uc, access, address, size, value, data):
            if not (FB_PA <= address < FB_PA + FB_LEN):
                return True
            pc = uc.reg_read(UC_ARM_REG_PC)
            stats['fbw_n'] += 1
            stats['fbw_pc'][pc] += 1
            key = (size, value if value in (0, 0xff, 0xffff, 0xffffff, 0xffffffff) else 'other')
            stats['fbw_val'][key] += 1
            if key[1] == 'other' and len(stats['fbw_other_samples']) < 20:
                stats['fbw_other_samples'].append((approx[0], pc, address, size, value))
            if pc not in stats['fbw_first_by_pc']:
                r = regs(uc)
                stats['fbw_first_by_pc'][pc] = (approx[0], address, size, value, r)
                print(f"FBTRACE fb-write first-by-pc approx={approx[0]} pc={pc:#010x} pa={address:#010x} "
                      f"size={size} val={value:#x} regs={[hex(x) for x in r]}", flush=True)
            stats['fbw_last'] = (approx[0], pc, address, size, value)
            if stats['first_facc_approx'] is not None and approx[0] > stats['first_facc_approx']:
                stats['fbw_after_frame_pc'][pc] += 1
            return True
        self.hook_add(UC_HOOK_MEM_WRITE, hook_fbw, begin=FB_PA - 0x100, end=FB_PA + FB_LEN + 0x100)

        def hook_lcd(uc, access, address, size, value, data):
            pc = uc.reg_read(UC_ARM_REG_PC)
            stats['lcd_pc'][(address - LCD_PA, pc)] += 1
            if address == LCD_PA + 0x10:
                stats['lcd_val10'][value] += 1
            if address == LCD_PA + 0x14:
                stats['lcd_val14'][value] += 1
            return True
        self.hook_add(UC_HOOK_MEM_WRITE, hook_lcd, begin=LCD_PA, end=LCD_PA + 0x20)

_RealUc = Uc
def _make_uc(arch, mode):
    uc = _RealUc(arch, mode)
    orig_start = uc.emu_start
    def emu_start(begin, until, timeout=0, count=0):
        install_hooks(uc)
        return orig_start(begin, until, timeout=timeout, count=count)
    uc.emu_start = emu_start
    return uc
boot.Uc = _make_uc

if __name__ == '__main__':
    n = int(sys.argv[1]) if len(sys.argv) > 1 else 72000000
    st = boot.run(boot.default_cfg(), n, verbose=False)
    uc = st['uc']
    print(f"FBTRACE stop={st['stop']} approx={approx[0]} pc={st['pc']:#010x} sp={st['sp']:#010x}")
    print(f"FBTRACE facc n={stats['facc_n']} lr={[(hex(k), v) for k, v in stats['facc_lr'].items()]} "
          f"r1={dict(stats['facc_r1'])} r0_first={stats['facc_r0_first'] and hex(stats['facc_r0_first'])} "
          f"r0_last={stats['facc_r0_last'] and hex(stats['facc_r0_last'])} first_approx={stats['first_facc_approx']}")
    print(f"FBTRACE facc_samples={[(i, a, hex(r0), r1, hex(lr), hex(sp)) for i, a, r0, r1, lr, sp in stats['facc_samples']]}")
    print(f"FBTRACE fa18 n={stats['fa18_n']} lr={[(hex(k), v) for k, v in stats['fa18_lr'].most_common(10)]} r1={dict(stats['fa18_r1'])}")
    print(f"FBTRACE fa90 cmds={[(a, hex(c), hex(lr)) for a, c, lr in stats['fa90_cmds']]}")
    print(f"FBTRACE d50={[(a, hex(r0), hex(lr), hex(sp)) for a, r0, lr, sp in stats['d50']]}")
    print(f"FBTRACE win0998={[(a, hex(r0), hex(r1), hex(r2), hex(r3), hex(lr)) for a, r0, r1, r2, r3, lr in stats['win']]}")
    print(f"FBTRACE fb56 n={stats['fb56_n']}")
    print(f"FBTRACE fbw n={stats['fbw_n']} by_pc={[(hex(k), v) for k, v in stats['fbw_pc'].most_common(20)]}")
    print(f"FBTRACE fbw vals={[(s, hex(v) if isinstance(v, int) else v, c) for (s, v), c in stats['fbw_val'].most_common(20)]}")
    print(f"FBTRACE fbw other_samples={[(a, hex(pc), hex(pa), s, hex(v)) for a, pc, pa, s, v in stats['fbw_other_samples']]}")
    print(f"FBTRACE fbw last={stats['fbw_last'] and (stats['fbw_last'][0], hex(stats['fbw_last'][1]), hex(stats['fbw_last'][2]), stats['fbw_last'][3], hex(stats['fbw_last'][4]))}")
    print(f"FBTRACE fbw after_frame_by_pc={[(hex(k), v) for k, v in stats['fbw_after_frame_pc'].most_common(20)]}")
    print(f"FBTRACE lcd by_off_pc={[(hex(o), hex(pc), c) for (o, pc), c in stats['lcd_pc'].most_common(30)]}")
    print(f"FBTRACE lcd val10 top={[(hex(k), v) for k, v in stats['lcd_val10'].most_common(10)]} distinct={len(stats['lcd_val10'])}")
    print(f"FBTRACE lcd val14={[(hex(k), v) for k, v in stats['lcd_val14'].most_common(10)]} distinct={len(stats['lcd_val14'])}")
    pa = xlate(uc, FB_VA)
    print(f"FBTRACE fb_va={FB_VA:#010x} xlate_pa={pa and hex(pa)}")
    fb = bytes(uc.mem_read(FB_PA, FB_LEN))
    print(f"FBTRACE fb_final unique_bytes={collections.Counter(fb).most_common(10)} first32={fb[:32].hex()} last32={fb[-32:].hex()}")
    print(f"FBTRACE fb_guard_before={bytes(uc.mem_read(FB_PA-64, 64)).hex()}")
    print(f"FBTRACE fb_guard_after={bytes(uc.mem_read(FB_PA+FB_LEN, 64)).hex()}")
