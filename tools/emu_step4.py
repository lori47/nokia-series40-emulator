#!/usr/bin/env python3
"""Step 4: Unicorn ARM skeleton for RM-709 early segments (0xa1200 PRIMAPP,
0xa6400 PASUBTOC). Loads a user-supplied segment at candidate bases, maps
64MB RAM at 0x80000000 + 16MB at 0x08000000, logs every access outside
code/RAM as candidate MMIO (on-demand zero/0xff pages so polls proceed).
Metadata + first-instruction disassembly only; no firmware content written.
Requires: .venv with unicorn + capstone.
Usage: .venv/bin/python emu_step4.py <your-firmware-file>
"""
import collections, json, struct, sys
from capstone import Cs, CS_ARCH_ARM, CS_MODE_ARM, CS_MODE_THUMB
from unicorn import Uc, UC_ARCH_ARM, UC_MODE_ARM, UC_HOOK_CODE, UC_HOOK_MEM_UNMAPPED, UC_HOOK_MEM_READ, UC_HOOK_MEM_WRITE, UcError
from unicorn.arm_const import UC_ARM_REG_PC, UC_ARM_REG_SP, UC_ARM_REG_LR, UC_ARM_REG_CPSR
from inspect_firmware import parse_bb5

RAM1, RAM1_SZ = 0x80000000, 64*1024*1024
RAM2, RAM2_SZ = 0x08000000, 16*1024*1024
SENTINEL = 0xDEAD0000

def segment(b, bb, flash):
    """Contiguous payload run starting at flash addr."""
    out, expect = b'', flash
    for x in bb['blocks']:
        if x['type'] == 'data' and x['flash_addr'] == expect:
            out += b[x['offset']+x['header_size']:x['offset']+x['header_size']+x['payload_size']]
            expect += x['payload_size']
    return out

def disasm(code, base, n=24):
    md = Cs(CS_ARCH_ARM, CS_MODE_ARM); out = []
    for ins in md.disasm(code[:4*n], base):
        out.append(f"{ins.address:#010x}: {ins.mnemonic} {ins.op_str}")
    return out

def run(code, flash, base, fill=0x00, max_insn=300000, timer_stub=False):
    uc = Uc(UC_ARCH_ARM, UC_MODE_ARM)
    try:
        from unicorn.arm_const import UC_CPU_ARM_926
        uc.ctl_set_cpu_model(UC_CPU_ARM_926)
        cpu = 'ARM926'
    except Exception as e:
        cpu = f'default ({e})'
    mapped = []
    def map_range(addr, size):
        a = addr & ~0xFFF; s = ((addr+size-a)+0xFFF) & ~0xFFF
        for m, ms in mapped:
            if a >= m and a+s <= m+ms: return
        uc.mem_map(a, s); mapped.append((a, s))
    map_range(RAM1, RAM1_SZ); map_range(RAM2, RAM2_SZ)
    map_range(base, max(len(code), 0x1000))
    uc.mem_write(base, code)
    uc.reg_write(UC_ARM_REG_SP, 0x80010000)
    uc.reg_write(UC_ARM_REG_LR, SENTINEL)
    trace, mmio, accesses = [], collections.Counter(), []
    pc_hist, last, ext_pages = collections.Counter(), collections.deque(maxlen=20), collections.Counter()
    state = {'n': 0, 'stop': 'max_insn', 'last_pc': None, 'same': 0}
    def in_known(a):
        return (base <= a < base+len(code)) or (RAM1 <= a < RAM1+RAM1_SZ) or (RAM2 <= a < RAM2+RAM2_SZ)
    def hook_code(uc, addr, size, _):
        state['n'] += 1; pc_hist[addr] += 1; last.append(addr)
        if addr == SENTINEL:
            state['stop'] = 'returned to sentinel LR'; uc.emu_stop(); return
        if addr == state['last_pc']:
            state['same'] += 1
            if state['same'] > 20000:
                state['stop'] = f'self-loop/poll at {addr:#x}'; uc.emu_stop(); return
        else:
            state['last_pc'], state['same'] = addr, 0
        if len(trace) < 60:
            thumb = uc.reg_read(UC_ARM_REG_CPSR) & 0x20
            md = Cs(CS_ARCH_ARM, CS_MODE_THUMB if thumb else CS_MODE_ARM)
            raw = uc.mem_read(addr, size)
            ins = next(md.disasm(bytes(raw), addr), None)
            trace.append(f"{addr:#010x}{'T' if thumb else ' '}: {ins.mnemonic} {ins.op_str}" if ins else f"{addr:#010x}: ?")
    def hook_unmapped(uc, access, addr, size, value, _):
        mmio[addr & ~0xFFF] += 1
        if len(accesses) < 80:
            accesses.append({'addr': hex(addr), 'size': size, 'write': access == 17,
                             'value': hex(value) if value else '0x0', 'pc': hex(uc.reg_read(UC_ARM_REG_PC))})
        page = addr & ~0xFFF
        try:
            uc.mem_map(page, 0x1000)
            if fill: uc.mem_write(page, bytes([fill])*0x1000)
            mapped.append((page, 0x1000))
        except UcError:
            state['stop'] = f'unmappable access {addr:#x}'; return False
        return True
    def hook_rw(uc, access, addr, size, value, _):
        if timer_stub and access == 16 and addr in (0x08830114, 0x0883011c):
            cur = struct.unpack('<I', uc.mem_read(addr, 4))[0]
            uc.mem_write(addr, struct.pack('<I', (cur | 1) if addr == 0x08830114 else (cur + 0x100) & 0xffffffff))
        if not (base <= addr < base+len(code)):
            ext_pages[(addr & ~0xFFFF, access == 17)] += 1
        if not in_known(addr):
            mmio[addr & ~0xFFF] += 1
            if len(accesses) < 80:
                accesses.append({'addr': hex(addr), 'size': size, 'write': access == 17,
                                 'value': hex(value), 'pc': hex(uc.reg_read(UC_ARM_REG_PC))})
    uc.hook_add(UC_HOOK_CODE, hook_code)
    uc.hook_add(UC_HOOK_MEM_UNMAPPED, hook_unmapped)
    uc.hook_add(UC_HOOK_MEM_READ | UC_HOOK_MEM_WRITE, hook_rw)
    err = None
    try:
        uc.emu_start(base, SENTINEL, count=max_insn)
    except UcError as e:
        err = str(e); state['stop'] = f'error: {e}'
    return {'segment_flash': hex(flash), 'load_base': hex(base), 'fill': hex(fill), 'cpu': cpu,
            'instructions': state['n'], 'stop': state['stop'], 'error': err,
            'final_pc': hex(uc.reg_read(UC_ARM_REG_PC)), 'final_sp': hex(uc.reg_read(UC_ARM_REG_SP)),
            'mmio_pages': {hex(k): v for k, v in mmio.most_common(30)},
            'first_mmio_accesses': accesses[:40], 'trace_first60': trace,
            'pc_top': [[hex(k), v] for k, v in pc_hist.most_common(10)],
            'last_pcs': [hex(x) for x in last],
            'external_pages_64k': {f'{hex(k[0])}/{"w" if k[1] else "r"}': v for k, v in ext_pages.most_common(20)}}

if __name__ == '__main__':
    path = sys.argv[1]
    b = open(path, 'rb').read(); bb = parse_bb5(b)
    results = []
    for flash in (0xa1200, 0xa6400):
        code = segment(b, bb, flash)
        print(f"\n=== segment flash {flash:#x} len {len(code)}")
        for line in disasm(code, flash): print(' ', line)
        for base in (flash, 0x80000000, 0x08000000):
            if base == 0x80000000 and flash == 0xa6400: pass
            for fill in (0x00, 0xFF):
                r = run(code, flash, base, fill)
                results.append(r)
                print(f" base {base:#010x} fill {fill:#04x}: {r['instructions']} insn, stop={r['stop']}, "
                      f"pc={r['final_pc']} sp={r['final_sp']} mmio_pages={r['mmio_pages']}")
                for a in r['first_mmio_accesses'][:12]: print('   MMIO', a)
    for flash in (0xa1200, 0xa6400):
        code = segment(b, bb, flash)
        r = run(code, flash, flash, 0x00, max_insn=3000000); r['deep'] = True; results.append(r)
        r2 = run(code, flash, flash, 0x00, max_insn=2000000, timer_stub=True); r2['timer_stub'] = True; results.append(r2)
        print(f"TIMER-STUB {flash:#x}: {r2['instructions']} insn pc={r2['final_pc']} pc_top={r2['pc_top'][:4]} ext={r2['external_pages_64k']}")
        print(f"DEEP {flash:#x}: {r['instructions']} insn stop={r['stop']} pc={r['final_pc']} sp={r['final_sp']}")
        print(' pc_top', r['pc_top']); print(' last', r['last_pcs'])
        print(' mmio', r['mmio_pages'], r['first_mmio_accesses'][:15])
        print(' external64k', r['external_pages_64k'])
    json.dump(results, open('reports/rm709-08.75-step4.json', 'w'), indent=2)
    with open('reports/rm709-08.75-step4.txt', 'w') as f:
        for r in results:
            f.write(f"\nsegment {r['segment_flash']} base {r['load_base']} fill {r['fill']} cpu {r['cpu']}\n"
                    f" {r['instructions']} insn stop={r['stop']} pc={r['final_pc']} sp={r['final_sp']}\n"
                    f" mmio_pages={r['mmio_pages']}\n")
            for a in r['first_mmio_accesses']: f.write(f"  MMIO {a}\n")
            f.write(f"  pc_top={r['pc_top']} last={r['last_pcs']}\n  external64k={r['external_pages_64k']}\n")
            for t in r['trace_first60']: f.write(f"  {t}\n")
    print('\nwrote reports/rm709-08.75-step4.txt/.json')
