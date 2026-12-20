"""Trace what RM-561 idle/UI waits on after BT_OK activation.

Combines: BT_OK HLE (f01bf98c->0, BT_OK=0 disables), optional DSP MDI
handshake + D2M ring ISI injection (DSP_HS=1, D2M_MSGS=hex,hex,...;
default msg 12007cda000400000000 = media 0x12/resource 0xda, the pair
f0453676 special-cases to send signal 0x10e), generic IRQ injection
(IRQ_INJECT=num@insn,num@insn), signal/timer/resource/ISI/MTC hooks,
CBUS/ADC aggregates, MMIO aggregate after MMIO_FROM, PC histogram after
HIST_FROM, and final snapshots of signal table (VA 0xd80ac5ac, 0x18/entry),
task table (0xd80ac048, 0x14/entry), sleep state, DSP rings, framebuffer.

Run: TIMER=1 FREECNT=1 TICK_INSNS=250 QUIET=1 BT_OK=1 \
     ../.venv/bin/python -u idle_trace.py 90000000
     ... DSP_HS=1 idle_trace.py 120000000   # + handshake/D2M ready msg
"""
import struct, sys, os, collections
import boot
from unicorn import *
from unicorn.arm_const import *
from common import image, BASE
_, MCUSW = image("MCUSW")

approx = [0]
counts = collections.Counter(); last_ev = {}
pc_hist = collections.Counter(); sp_hist = collections.Counter()
cbus = collections.Counter(); cbus_last = {}
adc = collections.Counter(); adc_last = {}
mmio = collections.Counter(); mmio_last = {}
HIST_FROM = int(os.environ.get('HIST_FROM', '70000000'))
PRINT_FROM = int(os.environ.get('PRINT_FROM', '59000000'))
MMIO_FROM = int(os.environ.get('MMIO_FROM', '70000000'))
M2D_PA = 0x08003800; D2M_PA = 0x08003c00
MSGS = [bytes.fromhex(x) for x in
        os.environ.get('D2M_MSGS', '12007cda000400000000').split(',') if x]
DELAY = int(os.environ.get('D2M_DELAY', '1000000'))
GAP = int(os.environ.get('D2M_GAP', '2000000'))
# D2M_GAP_LIST=a,b,c: gap after D2M msg0,msg1,... (env-gated; default
# D2M_GAP for every gap). Lets e.g. MTC18/1 be delayed until after the
# f3/energy stage while ready/MON/MTC01 keep the merged 400k spacing.
GAP_LIST = [int(x) for x in os.environ.get('D2M_GAP_LIST', '').split(',') if x]
def gap_after(i):
    return GAP_LIST[i] if i < len(GAP_LIST) else GAP
IRQ_INJECT = []
for part in os.environ.get('IRQ_INJECT', '').split(','):
    if '@' in part:
        n, at = part.split('@'); IRQ_INJECT.append([int(n), int(at), False])

def xlate(uc, va):
    # Proper ARM926 L1/L2 decode, DEFAULT since 2026-12-20
    # (was env XLATE_FIX, now no-op; see boot.py xlate_va).
    l1 = int.from_bytes(uc.mem_read(0x18000000 + ((va >> 20) * 4), 4), 'little')
    if l1 & 3 == 2:
        if l1 & (1 << 18): return (l1 & 0xff000000) | (va & 0xffffff)
        return (l1 & ~0xfffff) | (va & 0xfffff)
    if l1 & 3 == 1:
        e = int.from_bytes(uc.mem_read((l1 & ~0x3ff) + (((va >> 12) & 0xff) * 4), 4), 'little')
        if e & 3 == 1: return (e & ~0xffff) | (va & 0xffff)
        return (e & ~0xfff) | (va & 0xfff) if e & 3 else None
    if l1 & 3 == 3:
        e = int.from_bytes(uc.mem_read((l1 & ~0xfff) + (((va >> 10) & 0x3ff) * 4), 4), 'little')
        if e & 3 == 1: return (e & ~0xffff) | (va & 0xffff)
        if e & 3 == 2: return (e & ~0xfff) | (va & 0xfff)
        return (e & ~0x3ff) | (va & 0x3ff) if e & 3 else None
    return None

def rd(uc, va, n):
    if BASE <= va < BASE + len(MCUSW):
        return MCUSW[va - BASE:va - BASE + n]
    out = b''
    while n > 0:
        pa = xlate(uc, va)
        if pa is None: return out
        chunk = min(n, 0x400 - (va & 0x3ff))  # tiny-page safe
        try: out += bytes(uc.mem_read(pa, chunk))
        except Exception: return out
        va += chunk; n -= chunk
    return out

def u32(uc, va):
    b = rd(uc, va, 4)
    return struct.unpack('<I', b)[0] if len(b) == 4 else None

def cstr(uc, va, n=120):
    return rd(uc, va, n).split(b'\0')[0].decode('latin1', 'replace')

HOOKS = [
    # OS signals / timers / resources
    ('sig_send_ecd08', 0xf04ecd08), ('sig_send_ed4ba', 0xf04ed4ba),
    ('sig_timer_ed78a', 0xf04ed78a), ('resource_edc7a', 0xf04edc7a),
    ('sig_recv_ee752', 0xf04ee752), ('sig_ec048', 0xf04ec048),
    ('sig_ebf24', 0xf04ebf24), ('task_cur_ecc8a', 0xf04ecc8a),
    # ISI / DSP MDI
    ('isi_proc_3676', 0xf0453676), ('isi_route_5f54', 0xf0455f54),
    ('isi_ch6_36de', 0xf04536de), ('isi_send_665a', 0xf045665a),
    ('isi_send_5cd4', 0xf0455cd4), ('isi_dispatch_1a594a', 0xf01a594a),
    ('mdi_init_3c24', 0xf0453c24), ('dsp_start_4400', 0xf0454400),
    ('hs_stage1_3bf8', 0xf0453bf8), ('hs_stage2_3b74', 0xf0453b74),
    ('irq19_drain_3aa4', 0xf0453aa4), ('d2m_send_da_6044', 0xf0456044),
    ('srv_task_608a', 0xf045608a),
    # MTC / idle / sleep
    ('mtc_task_b74a', 0xf044b74a), ('mtc_startup_b890', 0xf044b890),
    ('mtc_idle_be9a', 0xf044be9a), ('mtc_sleepchk_b71c', 0xf044b71c),
    ('mtc_sleepchk_b6fc', 0xf044b6fc), ('sleep_cbs_6006', 0xf0456006),
    ('sleep_flags_9a3b6', 0xf029a3b6), ('sleep_9a298', 0xf029a298),
    ('mtc_dereg_9eb6', 0xf0449eb6), ('mtc_reg_9f4a', 0xf0449f4a),
    ('hw_reset_9a208', 0xf029a208),
    # timers
    ('tmr36_submit_1d40', 0xf03d1d40), ('tmr44_set_82b08', 0xf0482b08),
    ('tmr44_handler_829b6', 0xf04829b6), ('tmr36_handler_1caf', 0xf03d1caf),
    # BT activation tail
    ('bt_b09c', 0xf032b09c), ('bt_activate_a714', 0xf032a714),
    ('bt_setstate_c066', 0xf032c066), ('bt_send_c6f8', 0xf032c6f8),
    # LCD flush entry (any redraw?)
    ('lcd_seq_220d50', 0xf0220d50), ('lcd_flush_221074', 0xf0221074),
]
QUIET_HOOKS = {'mtc_idle_be9a', 'mtc_sleepchk_b71c', 'mtc_sleepchk_b6fc',
               'sleep_cbs_6006', 'sleep_flags_9a3b6', 'sleep_9a298',
               'task_cur_ecc8a', 'tmr44_set_82b08', 'tmr44_handler_829b6'}

def install(uc):
    hs = {'start': None, 'stage': 0, 'pending': 0, 'sent': 0, 'next': None,
          'm2d': 0, 'fb': 0, 'fb_nonff': 0, 't1': 0, 'react': [], 'reacted': set(),
          'large': 0, 'wake': collections.Counter()}
    install.hs = hs

    def block(u, address, size, data):
        approx[0] += size // 2
        if approx[0] >= HIST_FROM:
            pc_hist[address] += size // 2
            if approx[0] % 100000 < size // 2:
                sp_hist[u.reg_read(UC_ARM_REG_SP)] += 1
        # DSP handshake / D2M injection state machine
        if os.environ.get('DSP_HS') and hs['start'] is not None:
            if hs['stage'] >= 2:
                try: u.mem_write(D2M_PA, struct.pack('<I', 0x55555555))
                except Exception: pass
            if hs['stage'] == 0 and approx[0] > hs['start'] + 1000000:
                if inject(u, 23): hs['stage'] = 1; hs['t1'] = approx[0]
            elif hs['stage'] == 1 and approx[0] > hs['t1'] + 2000000:
                if inject(u, 23):
                    hs['stage'] = 2; hs['next'] = approx[0] + DELAY
                    print(f"IDLE {approx[0]} DSP stage2 hdr={hdr(u):#010x} "
                          f"m2d={bytes(u.mem_read(M2D_PA, 36)).hex()} "
                          f"d2m={bytes(u.mem_read(D2M_PA, 36)).hex()}", flush=True)
            elif hs['stage'] == 2 and hs['sent'] < len(MSGS) and approx[0] > hs['next']:
                if send_msg(u, MSGS[hs['sent']]):
                    hs['next'] = approx[0] + gap_after(hs['sent']); hs['sent'] += 1
                else:  # e.g. large-cell base unmapped / I-bit: retry after GAP, no spam
                    hs['next'] = approx[0] + GAP
                    hs['send_fail'] = hs.get('send_fail', 0) + 1
                    if hs['send_fail'] >= 6:  # e.g. halt loop with I-bit set: give up
                        print(f"IDLE {approx[0]} D2M give up msg={MSGS[hs['sent']].hex()}", flush=True)
                        hs['sent'] += 1; hs['send_fail'] = 0
        if hs['react'] and approx[0] > hs['react'][0][0]:
            if send_msg(u, hs['react'][0][1]):
                print(f"IDLE {approx[0]} REACT sent {hs['react'][0][1].hex()}", flush=True)
                hs['react'].pop(0)
            else:
                hs['react'][0] = (approx[0] + int(os.environ.get('REACT_RETRY', str(GAP))), hs['react'][0][1])
        for ent in IRQ_INJECT:
            if not ent[2] and approx[0] > ent[1]:
                if inject(u, ent[0]): ent[2] = True
        # SIM_INJECT_AT/SIM_INJECT_MSG=hex[,hex...]: labelled D2M
        # injection(s) at/after insn (env-gated, default off).
        if os.environ.get('SIM_INJECT_MSG') and not hs.get('sim_inj_done') \
                and approx[0] >= int(os.environ.get('SIM_INJECT_AT', '130500000')):
            hs['sim_inj_done'] = 1
            for _m in os.environ['SIM_INJECT_MSG'].split(','):
                if _m:
                    hs['react'].append((approx[0] + 1000, bytes.fromhex(_m)))
                    print(f"IDLE {approx[0]} SIM_INJECT queued {_m}", flush=True)
        # INJECT2_AT/INJECT2_MSG: second labelled D2M injection
        # point (env-gated, default off), e.g. SIM res09 indications
        # after group21 startupApplication reaches substate 0xb.
        # KBD_PRESS=idx@at,hold[;idx@at,hold]: labelled keypad press
        # model (env-gated, default off). Press edge: GPIO status bit
        # PA 0x20031d8c (sense bit7+sense) + IRQ200 via inject(),
        # deferred while CPSR I-bit or INTC global mask (PA 0x40000090
        # synced by boot.py INTC_MASK model) -- never inject into the
        # scheduler critical section (394.3M INTR4 lesson). Conduction
        # during scan: hook at f01774ea below forces sense read 0 for
        # the pressed idx while held. idx=sense*5+drive (see report).
        for _kp in hs.get('kbd_press', []):
            if approx[0] >= _kp[1] and approx[0] < _kp[1] + _kp[2] and not (hs.get('kbd_handler_seen',0) > _kp[1]) and approx[0] >= _kp[5]:
                _masked = False
                try:
                    _masked = bool(struct.unpack('<I', u.mem_read(0x40000090, 4))[0])
                except Exception:
                    pass
                if _masked or (u.reg_read(UC_ARM_REG_CPSR) & 0x80):
                    if not _kp[4]:
                        _kp[4] = 1
                        print(f"IDLE {approx[0]} KBD_PRESS idx={_kp[0]} deferred masked={_masked}", flush=True)
                else:
                    _sense = _kp[0] // 5
                    try:
                        _st = struct.unpack('<I', u.mem_read(0x20031d8c, 4))[0]
                        u.mem_write(0x20031d8c, struct.pack('<I', _st | (1 << (7 + _sense))))
                        _en = struct.unpack('<I', u.mem_read(0x20031d90, 4))[0]
                    except Exception:
                        _en = None
                    if inject(u, 200):
                        _kp[3] += 1; _kp[5] = approx[0] + 2000000
                        print(f"IDLE {approx[0]} KBD_PRESS idx={_kp[0]} IRQ200 gpio_en={_en and hex(_en)} keystruct={rd(u, 0xd803c606, 24).hex()}", flush=True)
        if os.environ.get('INJECT2_MSG') and not hs.get('inj2_done') \
                and approx[0] >= int(os.environ.get('INJECT2_AT', '178000000')):
            hs['inj2_done'] = 1
            for _i, _m in enumerate(os.environ['INJECT2_MSG'].split(',')):
                if _m:
                    hs['react'].append((approx[0] + 1000 + _i * 2000000,
                                        bytes.fromhex(_m)))
                    print(f"IDLE {approx[0]} INJECT2 queued {_m}", flush=True)
    uc.hook_add(UC_HOOK_BLOCK, block)
    # KBD_PRESS parse + conduction/observable hooks (env-gated)
    hs['kbd_press'] = []
    for _part in os.environ.get('KBD_PRESS', '').split(';'):
        if '@' in _part:
            _idx, _rest = _part.split('@')
            _at, _hold = _rest.split(',')
            hs['kbd_press'].append([int(_idx), int(_at), int(_hold), 0, 0, int(_at)])
    if hs['kbd_press']:
        def _kbd_scan_read(u, address, size, data):
            # f01774ea: cmp r0,#0 after sense read; r4=sense r5=drive
            for _kp in hs['kbd_press']:
                if _kp[1] <= approx[0] < _kp[1] + _kp[2]:
                    if u.reg_read(UC_ARM_REG_R4) * 5 + u.reg_read(UC_ARM_REG_R5) == _kp[0]:
                        u.reg_write(UC_ARM_REG_R0, 0)
        uc.hook_add(UC_HOOK_CODE, _kbd_scan_read, begin=0xf01774ea, end=0xf01774eb)
        def _kbd_obs(name):
            def h(u, address, size, data):
                if name == 'sense_handler': hs['kbd_handler_seen'] = approx[0]
                r = [u.reg_read(x) for x in (UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_LR)]
                if name == 'notify_ch3' and not (r[0] == 3 and r[1] == 2): return
                print(f"IDLE {approx[0]} KBD {name} r0={r[0]:#x} r1={r[1]:#x} r2={r[2]:#x} lr={r[3]:#010x} keystruct={rd(u, 0xd803c606, 24).hex()}", flush=True)
            return h
        for _n, _a in [('sense_handler', 0xf01775ac), ('scan_wrap', 0xf017756a),
                       ('notify_ch3', 0xf03d2a36), ('kbd_emit', 0xf017820a),
                       ('kbd_c009', 0xf01778ae)]:
            uc.hook_add(UC_HOOK_CODE, _kbd_obs(_n), begin=_a, end=_a + 1)

    def hdr(u):
        return struct.unpack('<I', u.mem_read(M2D_PA, 4))[0]
    def set_hdr(u, lo=None, hi=None):
        h = hdr(u)
        if lo is not None: h = (h & 0xffff0000) | (lo & 0xffff)
        if hi is not None: h = (h & 0x0000ffff) | ((hi & 0xffff) << 16)
        u.mem_write(M2D_PA, struct.pack('<I', h)); return h
    def inject(u, num):
        cpsr = u.reg_read(UC_ARM_REG_CPSR)
        if cpsr & 0x80: return False
        hs['pending'] = num; pc = u.reg_read(UC_ARM_REG_PC)
        u.reg_write(UC_ARM_REG_CPSR, (cpsr & ~0x3f) | 0x12 | 0x80)
        try: u.reg_write(UC_ARM_REG_SPSR, cpsr)
        except Exception: pass
        u.reg_write(UC_ARM_REG_LR, pc + 4); u.reg_write(UC_ARM_REG_PC, 0xffff0018)
        print(f"IDLE {approx[0]} inject IRQ{num} from pc={pc:#010x} hdr={hdr(u):#010x}", flush=True)
        return True
    def send_msg(u, msg):
        # REACT_IMPORTED: defer before queueing the cell when CPSR
        # I-bit set; otherwise cell is queued, inject fails, and the
        # retry queues a duplicate (imported fix; verified f3/65
        # queued 2 insns after 15/7b inject, then INTR3 stale ctx).
        if os.environ.get('REACT_IMPORTED') and u.reg_read(UC_ARM_REG_CPSR) & 0x80:
            return False
        cell = bytearray(16)
        if len(msg) > 14:  # large: type 0x16, payload in shared RAM (f0454148)
            import struct as _s
            base_va = u32(u, 0xd80b43e8 + 0x24)
            # cell[12:16] is a DSP-space address, not a small offset: firmware
            # computes VA = [struct+0x24](0xd6900000) + cellval and range-checks
            # VA in [struct+0x3c,struct+0x40) = [0xe0800000,0xe0900000) via
            # f0453a88, so cellval must be ~0x9f00000+shared_off (L1 assert).
            off = int(os.environ.get('LARGE_OFF', '0x9f08000'), 0) + hs['large'] * 0x1000
            pa = xlate(u, base_va + off) if base_va else None
            print(f"IDLE {approx[0]} D2M large base_va={base_va and hex(base_va)} off={off:#x} pa={pa and hex(pa)}", flush=True)
            if pa is None: return False
            cell[0:4] = msg[0:4]; cell[4:6] = msg[4:6]; cell[6:10] = msg[6:10]
            cell[10] = 0; cell[11] = 0x16
            cell[12:16] = _s.pack('<I', off)
            cw = _s.unpack('<I', bytes(cell[0:4]))[0]
            u.mem_write(pa, _s.pack('<I', _s.unpack('>I', _s.pack('<I', cw))[0]))
            u.mem_write(pa + 4, msg)
        else:
            cell[0:10] = msg[0:10].ljust(10, b'\0')
            cell[10] = 0; cell[11] = 0x04
            cell[12:16] = msg[10:14].ljust(4, b'\0')
        u.mem_write(D2M_PA, struct.pack('<I', 0x55555555))
        u.mem_write(D2M_PA + 4 + 4 * 16, bytes(cell))
        set_hdr(u, hi=0x5554)
        print(f"IDLE {approx[0]} D2M queue msg={msg.hex()} cell={bytes(cell).hex()} hdr={hdr(u):#010x}", flush=True)
        ok = inject(u, 19)
        if ok and len(msg) > 14: hs['large'] += 1
        return ok

    def mk(name):
        def h(u, address, size, data):
            r = [u.reg_read(x) for x in (UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2,
                                         UC_ARM_REG_R3, UC_ARM_REG_SP, UC_ARM_REG_LR)]
            k = (name, r[5], r[0] & 0x1ff if name.startswith('sig') else r[0])
            counts[k] += 1; last_ev[k] = approx[0]
            if name == 'dsp_start_4400' and hs['start'] is None:
                hs['start'] = approx[0]
            # REACT_IMPORTED=1 (imported-other-Muse verify): REACT must
            # run even in quiet runs -- it originally sat below this
            # PRINT_FROM early-return, so PRINT_FROM=999999999 silently
            # dropped all reactions. Default behaviour unchanged.
            _react_early = bool(os.environ.get('REACT_IMPORTED')) and name == 'isi_send_5cd4'
            if (approx[0] < PRINT_FROM or name in QUIET_HOOKS) and not _react_early:
                return
            if counts[k] > 25 and name not in ('sig_send_ecd08', 'isi_proc_3676',
                                               'isi_route_5f54', 'sig_recv_ee752') \
                    and not _react_early:
                return
            extra = ''
            if name in ('isi_proc_3676', 'isi_route_5f54', 'isi_send_665a',
                        'isi_send_5cd4', 'bt_send_c6f8') and r[0] > 0x10000:
                extra = f" msg={rd(u, r[0], 96).hex()}"
            if approx[0] >= PRINT_FROM:
                print(f"IDLE {approx[0]} {name} r0={r[0]:#x} r1={r[1]:#x} r2={r[2]:#x} "
                      f"r3={r[3]:#x} sp={r[4]:#010x} lr={r[5]:#010x}{extra}", flush=True)
            if os.environ.get('REACT') and name == 'isi_send_5cd4' and r[0] > 0x10000:
                m = rd(u, r[0], 16)
                if hs['stage'] >= 2 and hs['sent'] >= 1 and len(m) == 16 and m[1] == 0x7c and m[2] == 0x00 and m[9] != 0xf0:
                    key = (m[3], m[6], m[7], m[8], m[9])
                    if key not in hs['reacted']:
                        hs['reacted'].add(key)
                        rid = m[9] + 1; pay = b'\x00\x00'; res = m[3]
                        _skip={(int(a,16),int(b,16)) for a,b in (x.split(':') for x in os.environ.get('REACT_SKIP','').split(',') if ':' in x)}
                        # REACT_SKIP also accepts a bare resource, e.g.
                        # REACT_SKIP=f3 skips every resource-0xf3 request.
                        _skip_res={int(x,16) for x in os.environ.get('REACT_SKIP','').split(',') if x and ':' not in x}
                        if (m[3],m[9]) in _skip or m[3] in _skip_res or (
                                # REACT_IMPORTED answers f2/0c, e6/1b, e6/48,
                                # 15/7c, 15/7a with generic msgid+1 instead
                                # of skipping them as indications.
                                not os.environ.get('REACT_IMPORTED') and
                                (m[3],m[9]) in ((0xf2,0x0c),(0xe6,0x1b),(0x15,0x7c),(0x15,0x7a),(0xe6,0x48))) or (
                                not os.environ.get('REACT_ALL') and not os.environ.get('REACT64') and (
                                # MCU replies/indications, not requests (static:
                                # MON reply=msgid+1 e.g. 38/01,38/0d,38/24;
                                # MTC reply=msgid+0x63 e.g. 15/64..15/79,15/c0..c3)
                                (m[3] == 0x38 and m[9] in (0x01,0x0d,0x24)) or
                                # 15/7a,15/7c are MCU->DSP requests
                                # (recvobj06/sendobj3a), not MTC replies;
                                # REACT_IMPORTED answers them 7b/7d. The
                                # 0x64..0x7c range alone misclassifies them
                                # (verified: skipping them stalls at m2d=11,
                                # no f3/ASIC/PPM stage).
                                (m[3] == 0x15 and (0x64 <= m[9] <= 0x7c or 0xc0 <= m[9] <= 0xc3)
                                 and not (os.environ.get('REACT_IMPORTED')
                                          and m[9] in (0x7a, 0x7c))))):
                            hs['reacted'].discard(key); resp = None
                        elif (m[3],m[9]) == (0x15,0x64) and os.environ.get('REACT64'):
                            r64 = os.environ['REACT64']
                            if r64 == 'f0':  # common-message ack {trans,f0,01,64,00,00}
                                resp = bytes([0x12,0x00,0x7c,0x15,0,6,0x3a,0x06,m[8],0xf0,0x01,0x64,0,0])
                            else:
                                pay = bytes.fromhex(os.environ.get('REACT64_PAY','0000'))
                                ln = 4 + len(pay)
                                resp = bytes([0x12,0x00,0x7c,0x15,ln>>8,ln&0xff,0x3a,0x06,m[8],int(r64,16)]) + pay
                        elif (m[3],m[9]) == (0xe6,0x0d) and not os.environ.get('REACT_IMPORTED'):
                            # default: e6/0d -> MTC 15/01; REACT_IMPORTED:
                            # generic e6/0e (imported trajectory)
                            res = 0x15; rid = int(os.environ.get('E6D_ID','01'),16)
                            resp = bytes([0x12,0x00,0x7c,res,0,6,0x3a,0x06,m[8],rid]) + pay
                        else:
                            if m[3] == 0x38: pay = bytes.fromhex(os.environ.get('MON_PAY','0000'))
                            ln = 4 + len(pay)
                            resp = bytes([0x12,0x00,0x7c,res,ln>>8,ln&0xff,m[7],m[6],m[8],rid]) + pay
                        if resp is None:
                            print(f"IDLE {approx[0]} REACT skip indication {m.hex()}", flush=True)
                            return
                        due = approx[0] + int(os.environ.get('REACT_DELAY','300000'))
                        # R15_DELAY: extra delay only for resource-0x15
                        # responses (imported: 1M avoids stale-context
                        # INTR3 pc=0x1e on 15/7d delivery). Default 0.
                        if m[3] == 0x15:
                            due += int(os.environ.get('R15_DELAY','0'))
                        hs['react'].append((due, resp))
                        print(f"IDLE {approx[0]} REACT queue req={m.hex()} resp={resp.hex()} due={due}", flush=True)
            if approx[0] >= PRINT_FROM and name in ('isi_send_5cd4','isi_proc_3676') and r[0] > 0x10000:
                m = rd(u, r[0], 12)
                if len(m) == 12 and (m[3] in (0xf2,0xe6,0x15,0x38)
                                     or (os.environ.get('REACT_IMPORTED') and m[3] == 0xf3)):
                    stk = rd(u, r[4], 256)
                    ptrs = [hex(struct.unpack_from('<I',stk,i)[0]) for i in range(0,len(stk)-3,4)
                            if 0xf0100000 <= struct.unpack_from('<I',stk,i)[0] < 0xf2000000]
                    print(f"IDLE {approx[0]} STACK {name} res={m[3]:#x} ptrs={ptrs}", flush=True)
        return h
    for name, addr in HOOKS:
        uc.hook_add(UC_HOOK_CODE, mk(name), begin=addr, end=addr + 1)

    if os.environ.get('BT_OK', '1') != '0':
        def bt_ok(u, address, size, data):
            print(f"IDLE {approx[0]} BT_OK bf98c forced 0 lr={u.reg_read(UC_ARM_REG_LR):#010x}", flush=True)
            u.reg_write(UC_ARM_REG_R0, 0)
            u.reg_write(UC_ARM_REG_PC, u.reg_read(UC_ARM_REG_LR))
        uc.hook_add(UC_HOOK_CODE, bt_ok, begin=0xf01bf98c, end=0xf01bf98d)

    if os.environ.get('WAKE'):  # log entry to registered IRQ handlers (UI-wake probe)
        WAKE_HOOKS = [('irq32',0xf044c298),('irq33',0xf044c2fe),('irq123',0xf04814e4),
                      ('irq217',0xf03d36c8),('irq139',0xf02eead8),('irq204_215_200',0xf03d37dc),
                      ('irq216_cbus',0xf02a7a7e),('irq111',0xf03d3d36),('irq112',0xf03d3c8a),
                      ('irq0',0xf03d2d2a),('irq88_btuart',0xf01c090c),('irq207_btuart',0xf01c08ec),
                      ('irq153_154',0xf01a795a)]
        def mk_wake(name):
            def h(u, address, size, data):
                hs['wake'][name] += 1
                if approx[0] >= PRINT_FROM:
                    print(f"IDLE {approx[0]} WAKE {name} x{hs['wake'][name]} "
                          f"r0={u.reg_read(UC_ARM_REG_R0):#x} r1={u.reg_read(UC_ARM_REG_R1):#x} "
                          f"sp={u.reg_read(UC_ARM_REG_SP):#010x} lr={u.reg_read(UC_ARM_REG_LR):#010x}", flush=True)
            return h
        for name, addr in WAKE_HOOKS:
            uc.hook_add(UC_HOOK_CODE, mk_wake(name), begin=addr, end=addr + 1)


    if os.environ.get('CF_TRACE'):  # startup-gate successors: dispatcher f0b908f4,
        # cf handler f0b90548, cf senders, resource-send f0b30a78, final f0b13050
        def mk_cf(name, addr):
            def h(u, address, size, data):
                r=[u.reg_read(x) for x in (UC_ARM_REG_R0,UC_ARM_REG_R1,UC_ARM_REG_R2,UC_ARM_REG_R3,UC_ARM_REG_LR)]
                if name=='res_send' and r[0] not in (0xcf,0x18): return
                extra=''
                if name=='cf_disp' and r[3]>0x10000: extra=f" msg={rd(u,r[3],32).hex()} self={rd(u,r[0],0x48).hex()}"
                if name=='cf_handler' and r[1]>0x10000: extra=f" msg={rd(u,r[1],32).hex()} self={rd(u,r[0],0x48).hex()}"
                if name=='res_send' and r[2]>0x10000: extra=f" msg={rd(u,r[2],32).hex()}"
                print(f"IDLE {approx[0]} CF {name} r0={r[0]:#x} r1={r[1]:#x} r2={r[2]:#x} r3={r[3]:#x} lr={r[4]:#010x}{extra}", flush=True)
            return h
        for name,addr in [('cf_disp',0xf0b908f4),('cf_handler',0xf0b90548),
                          ('cf_send7',0xf0b90d52),('cf_send9',0xf0b90d72),
                          ('cf_send5',0xf0b90db8),('res_send',0xf0b30a78),
                          ('cf_final',0xf0b13050),('cf_list14',0xf0b90494),
                          ('cf_15b',0xf0b903de)]:
            uc.hook_add(UC_HOOK_CODE, mk_cf(name,addr), begin=addr, end=addr+1)

    if os.environ.get('UI_TRACE'):  # UIStartupCtrlSrv descriptor f1030de4,
        # handler table f1030e3c {(9089,f092b739),(c004,f092b569),
        # (c006,f092b60f),(c009,f092b653)}; state global 0xd80e22d8
        def mk_ui(name, addr):
            def h(u, address, size, data):
                r=[u.reg_read(x) for x in (UC_ARM_REG_R0,UC_ARM_REG_R1,UC_ARM_REG_R2,UC_ARM_REG_R3,UC_ARM_REG_SP,UC_ARM_REG_LR)]
                if name=='res_send90' and r[0] not in (0x90,0x65,0x66,0x72,0x1a): return
                extra=''
                if r[1]>0x10000: extra+=f" r1mem={rd(u,r[1],32).hex()}"
                if r[2]>0x10000: extra+=f" r2mem={rd(u,r[2],32).hex()}"
                if r[3]>0x10000: extra+=f" r3mem={rd(u,r[3],32).hex()}"
                print(f"IDLE {approx[0]} UI {name} r0={r[0]:#x} r1={r[1]:#x} r2={r[2]:#x} r3={r[3]:#x} sp={r[4]:#010x} lr={r[5]:#010x} state={rd(u,0xd80e22d8,32).hex()}{extra}", flush=True)
            return h
        for name,addr in [('ui_9089',0xf092b738),('ui_c004',0xf092b568),
                          ('ui_c006',0xf092b60e),('ui_c009',0xf092b652),
                          ('ui_b770',0xf092b770),('ui_b7d6',0xf092b7d6),
                          ('ui_ba02',0xf092ba02),('res_send90',0xf0b30a78),
                          ('boot_c004',0xf08886a8),('boot_6501',0xf08886e2),
                          ('boot_c009',0xf0888a56),('boot_650a',0xf0888bce),
                          ('boot_6556',0xf0888c62),('boot_6507',0xf0888b48),
                          ('boot_6518',0xf0888bb6),
                          ('sua_c009',0xf092acd0),('sua_c004',0xf092a328),
                          ('sua_6611',0xf092ac6a),('sua_1a1a',0xf092ac7e),
                          ('sua_7228',0xf092ad6a),('sua_7229',0xf092adc0),
                          ('sua_7227',0xf092ae00),('sua_state',0xf092a5a6)]:
            uc.hook_add(UC_HOOK_CODE, mk_ui(name,addr), begin=addr, end=addr+1)

    if os.environ.get('TASK_TRACE'):  # task/component activation audit
        # ROM task table f0ed25b0 = task2, 16B/entry {flag,entry|1,
        # stack,packed}; task19=f04850f0 CM_CS_MAIN, 23=f063fd4c CM_UI,
        # 59=f0449548 CM_SIMSON, 41=f04547d0 CM_CORE_HI, 51=f01eee10
        # CM_MONITOR, 68=f044b74a MTC idle. cur task = [0xd80abe90+3].
        # Log first entry hit per task, CM registration (f04e764c),
        # eb694/e89a0/e89bc, sig_send (ecd08/ed4ba, owner from signal
        # table 0xd80ac5ac+sig*0x18+0x10), sig_recv entry per task
        # (first + counts), dispatchers ebec8(sig)/ef89a(local)/
        # e8540(ISI), and obj-init fns 44/84/65/7b/3a/30.
        _tt = {'entry': set(), 'recv': collections.Counter(),
               'send': collections.Counter(), 'disp': collections.Counter()}
        install.tt = _tt
        def _cur(u):
            b = rd(u, 0xd80abe90, 4)
            return b[3] if len(b) == 4 else -1
        def mk_entry(idx, addr):
            def h(u, address, size, data):
                if idx in _tt['entry']: return
                _tt['entry'].add(idx)
                print(f"IDLE {approx[0]} TASK entry task={idx} pc={addr:#010x} "
                      f"cur={_cur(u)} sp={u.reg_read(UC_ARM_REG_SP):#010x}", flush=True)
            return h
        for idx in range(2, 69):
            off = 0xf0ed25b0 - BASE + (idx - 2) * 16
            entry = struct.unpack_from('<I', MCUSW, off + 4)[0] & ~1
            if BASE <= entry < BASE + len(MCUSW):
                uc.hook_add(UC_HOOK_CODE, mk_entry(idx, entry),
                            begin=entry, end=entry + 1)
        def mk_tt(name):
            def h(u, address, size, data):
                r = [u.reg_read(x) for x in (UC_ARM_REG_R0, UC_ARM_REG_R1,
                                             UC_ARM_REG_R2, UC_ARM_REG_LR)]
                cur = _cur(u)
                if name == 'sig_recv':
                    _tt['recv'][cur] += 1
                    if _tt['recv'][cur] > 3 and cur not in (19, 23, 59):
                        return
                elif name in ('sig_send', 'sig_send2'):
                    sig = r[0] & 0x1ff
                    ent = rd(u, 0xd80ac5ac + sig * 0x18, 0x18)
                    owner = ent[0x10] if len(ent) == 0x18 else -1
                    state = ent[0x12] if len(ent) == 0x18 else -1
                    k = (sig, owner, cur, r[3])
                    _tt['send'][k] += 1
                    if owner not in (19, 23, 59, 41, 51, 68) and _tt['send'][k] > 1:
                        return
                    print(f"IDLE {approx[0]} TASK {name} sig={sig:#x} owner={owner} "
                          f"state={state} cur={cur} lr={r[3]:#010x} x{_tt['send'][k]}",
                          flush=True)
                    return
                elif name in ('disp_sig', 'disp_local', 'disp_isi'):
                    k = (name, cur, r[0] if name == 'disp_sig' else 0)
                    _tt['disp'][k] += 1
                    if cur not in (19, 23, 59, 41, 51) and _tt['disp'][k] > 3:
                        return
                    extra = f" msg={rd(u, r[0], 16).hex()}" if r[0] > 0x10000 else ''
                    print(f"IDLE {approx[0]} TASK {name} cur={cur} r0={r[0]:#x} "
                          f"lr={r[3]:#010x} x{_tt['disp'][k]}{extra}", flush=True)
                    return
                print(f"IDLE {approx[0]} TASK {name} cur={cur} r0={r[0]:#x} "
                      f"r1={r[1]:#x} r2={r[2]:#x} lr={r[3]:#010x}", flush=True)
            return h
        for name, addr in [('cm_reg', 0xf04e764c), ('eb694', 0xf04eb694),
                           ('e89a0', 0xf04e89a0), ('e89bc', 0xf04e89bc),
                           ('sig_send', 0xf04ecd08), ('sig_send2', 0xf04ed4ba),
                           ('sig_recv', 0xf04ee752), ('disp_sig', 0xf04ebec8),
                           ('disp_local', 0xf04ef89a), ('disp_isi', 0xf04e8540),
                           ('obj44_init', 0xf0449008), ('obj84_init', 0xf04a5386),
                           ('obj65_init', 0xf0a76404), ('obj7b_init', 0xf0bfbec0),
                           ('obj3a_init', 0xf0449cec), ('obj30_init', 0xf01ea42e)]:
            uc.hook_add(UC_HOOK_CODE, mk_tt(name), begin=addr, end=addr + 1)

    if os.environ.get('UI23_TRACE'):  # task23/CM_UI cmd82 stall audit
        # Env-gated, defaults unchanged. UI23_FROM (default 113.5M)
        # gates printing. Task23 loop f063fd74: sig_recv ee752 ->
        # ret fd78 (r0 0xc0..0x18b = signal 0..0xcb via disp_sig
        # ebec8, else msg ptr byte0==1 disp_local ef89a else
        # disp_isi e8540), e880a/63a6/eeb0c, else MessageParser
        # poll e53e + 651922. MessageParser c012 f066e4a6..e53c
        # (pop pc); callee return sites logged with r0. CM reply
        # mapper f063fdf0: msgid 0x114->81 0x11e->83 0x122->82.
        # sig_send/send2 logged when owner or cur is 23; resolve
        # 8f24 / isi sends / timer arms / resource sends cur23.
        _u23_from = int(os.environ.get('UI23_FROM', '113500000'))
        _u23 = collections.Counter()
        install.u23 = _u23
        def _cur23(u):
            b = rd(u, 0xd80abe90, 4)
            return b[3] if len(b) == 4 else -1
        def _desc23(u, selfp):
            d = u32(u, selfp) if selfp and selfp > 0x10000 else None
            if d is None: return None, ''
            desc = selfp if d == selfp else d
            nm = ''
            if desc and BASE <= desc < BASE + len(MCUSW):
                np_ = u32(u, desc + 0x10)
                if np_ and BASE <= np_ < BASE + len(MCUSW):
                    nm = cstr(u, np_, 48)
            return desc, nm
        def mk_u23(name):
            def h(u, address, size, data):
                if approx[0] < _u23_from: return
                r = [u.reg_read(x) for x in (UC_ARM_REG_R0, UC_ARM_REG_R1,
                                             UC_ARM_REG_R2, UC_ARM_REG_R3,
                                             UC_ARM_REG_SP, UC_ARM_REG_LR)]
                cur = _cur23(u)
                extra = ''
                if name in ('sig_send', 'sig_send2'):
                    sig = r[0] & 0x1ff
                    ent = rd(u, 0xd80ac5ac + sig * 0x18, 0x18)
                    owner = ent[0x10] if len(ent) == 0x18 else -1
                    if owner != 23 and cur != 23: return
                    extra = (f" sig={sig:#x} owner={owner} "
                             f"state={ent[0x12] if len(ent) == 0x18 else -1} "
                             f"flags={ent[0x11]:#x}" if len(ent) == 0x18 else '')
                    k = (name, sig, owner, cur, r[5])
                elif name == 'resolve':
                    if cur != 23: return
                    desc, nm = _desc23(u, r[0])
                    extra = f" desc={desc and hex(desc)} name={nm!r} msgid={r[1]:#x}"
                    if r[3] > 0x10000: extra += f" msg={rd(u, r[3], 24).hex()}"
                    k = (name, desc, r[1], r[5])
                elif name.startswith('mp_') or name.startswith('loop_') \
                        or name.startswith('cmreply'):
                    if cur != 23 and not name.startswith('mp_'): return
                    k = (name, r[0] & 0x1ff if r[0] < 0x10000 else 0, r[5])
                    if name in ('mp_entry', 'cmreply_entry') and r[0] > 0x10000:
                        desc, nm = _desc23(u, r[0])
                        extra = f" desc={desc and hex(desc)} name={nm!r} self={rd(u, r[0], 32).hex()}"
                else:
                    if cur != 23: return
                    k = (name, r[0] & 0x1ff if name in ('sig_recv', 'timer_arm',
                         'timer_sig', 'resource_send') else 0, r[5])
                    if name in ('disp_isi', 'disp_local', 'isi_send_5cd4') \
                            and r[0] > 0x10000:
                        extra = f" msg={rd(u, r[0], 32).hex()}"
                    elif name in ('res_send72d4', 'res_send70ea') and r[2] > 0x10000:
                        extra = f" res={r[0]:#x} msg={rd(u, r[2], 24).hex()}"
                    elif name == 'resource_send' and r[1] > 0x10000:
                        extra = f" dest_task={r[0]} msg={rd(u, r[1], 24).hex()}"
                _u23[k] += 1
                if _u23[k] > 60: return
                print(f"IDLE {approx[0]} UI23 {name} cur={cur} r0={r[0]:#x} "
                      f"r1={r[1]:#x} r2={r[2]:#x} r3={r[3]:#x} "
                      f"sp={r[4]:#010x} lr={r[5]:#010x} x{_u23[k]}{extra}",
                      flush=True)
            return h
        for name, addr in [
                ('sig_recv', 0xf04ee752), ('sig_send', 0xf04ecd08),
                ('sig_send2', 0xf04ed4ba), ('disp_sig', 0xf04ebec8),
                ('disp_local', 0xf04ef89a), ('disp_isi', 0xf04e8540),
                ('resolve', 0xf04e8f24), ('isi_send_5cd4', 0xf0455cd4),
                ('res_send72d4', 0xf04e72d4), ('res_send70ea', 0xf04e70ea),
                ('timer_arm', 0xf04ebf24), ('timer_sig', 0xf04ed78a),
                ('resource_send', 0xf04edc7a), ('resource_send_prio', 0xf04ee1d8),
                ('loop_sigrecv_ret', 0xf063fd78),
                ('loop_disp_sig', 0xf063fd84),
                ('loop_disp_isi', 0xf063fd90),
                ('loop_disp_local', 0xf063fd96),
                ('loop_e880a_ret', 0xf063fd9e),
                ('loop_eeb0c_ret', 0xf063fda6),
                ('loop_mp_poll', 0xf063fdaa),
                ('loop_651922', 0xf063fdb6),
                ('cmreply_entry', 0xf063fdf0),
                ('cmreply_82', 0xf063fe02), ('cmreply_83', 0xf063fe12),
                ('cmreply_81', 0xf063fe16),
                ('mp_entry', 0xf066e4a6), ('mp_exit', 0xf066e53c),
                ('mp_ret_e464', 0xf066e4ae), ('mp_ret_40116c', 0xf066e4b8),
                ('mp_ret_bad0', 0xf066e4be), ('mp_ret_b1d2', 0xf066e4ca),
                ('mp_ret_6d68', 0xf066e4d2), ('mp_ret_8fd8a', 0xf066e4f6),
                ('mp_ret_650bb4', 0xf066e502), ('mp_ret_8fd8b', 0xf066e50c),
                ('mp_ret_b1b0', 0xf066e512), ('mp_ret_659036', 0xf066e516),
                ('mp_ret_8fd8c', 0xf066e520), ('mp_ret_8fd8d', 0xf066e52a),
                ('mp_ret_8fd8e', 0xf066e534), ('mp_ret_683130', 0xf066e53a),
                ('mp_poll_e53e', 0xf066e53e)]:
            uc.hook_add(UC_HOOK_CODE, mk_u23(name), begin=addr, end=addr + 1)

    if os.environ.get('A_TRACE'):  # task23 group5 cmd82 delivery audit (A)
        # Env-gated, defaults unchanged. A_FROM default 124M.
        # rt23 = d80ae7dc+23*0x20 {+0,+4 queues,+8 sigq head,
        # +0xc ring2 ptr,+0x10 wr,+0x11 rd,+0x14 ring1 ptr,
        # +0x18/+0x19 ring1 idx,+0x1c count}; tasktab23 =
        # d80ac048+23*0x14 (state byte +0xd: 4=blocked,2=ready).
        _a_from = int(os.environ.get('A_FROM', '124000000'))
        _a_cnt = collections.Counter()
        _a_dumps = [int(x) for x in os.environ.get(
            'A_DUMPS', '129200000,129290000,130000000,132000000,140000000').split(',') if x]
        def _a_cur(u):
            b = rd(u, 0xd80abe90, 4)
            return b[3] if len(b) == 4 else -1
        def _a_state(u):
            rt = 0xd80ae7dc + 23 * 0x20
            ring = u32(u, rt + 0xc); ring1 = u32(u, rt + 0x14)
            def ringdump(p):
                if not p or p < 0x10000: return '[]'
                return '[' + ','.join(
                    f"{i}:{(u32(u, p + i * 4) or 0):#x}="
                    f"{rd(u, u32(u, p + i * 4) or 0, 16).hex() if (u32(u, p + i * 4) or 0) > 0x10000 else ''}"
                    for i in range(12)) + ']'
            sig8b = rd(u, 0xd80ac5ac + 0x8b * 0x18, 0x18).hex()
            _sp23 = u32(u, 0xd80ac048 + 23 * 0x14 + 8)
            _sem8d = rd(u, 0xd80ae71c, 8).hex()
            _stk = rd(u, _sp23, 0x100).hex() if _sp23 and _sp23 > 0x10000 else ''
            return (f"rt23={rd(u, rt, 0x20).hex()} "
                    f"tasktab23={rd(u, 0xd80ac048 + 23 * 0x14, 0x14).hex()} "
                    f"ring2={ringdump(ring)} ring1={ringdump(ring1)} "
                    f"sig8b={sig8b} sem8d={_sem8d} sp23={_sp23 and hex(_sp23)} stk23={_stk}")
        def mk_a(name):
            def h(u, address, size, data):
                if approx[0] < _a_from: return
                r = [u.reg_read(x) for x in (UC_ARM_REG_R0, UC_ARM_REG_R1,
                                             UC_ARM_REG_R2, UC_ARM_REG_R3,
                                             UC_ARM_REG_SP, UC_ARM_REG_LR)]
                cur = _a_cur(u); extra = ''
                if name in ('grp_send', 'grp_start', 'grp_wait2'):
                    desc = u32(u, r[0] + 0x10) if r[0] > 0x10000 else None
                    gid = u32(u, desc) if desc else None
                    extra = (f" inst={r[0]:#x} group={gid} "
                             f"insthead={rd(u, r[0], 0x20).hex() if r[0] > 0x10000 else ''}")
                    if name != 'grp_send' and gid != 5: return
                elif name in ('isi_send', 'isi_route665a'):
                    if r[0] <= 0x10000: return
                    msg = rd(u, r[0], 24)
                    if len(msg) < 10 or msg[9] not in (0x80, 0x82, 0x84): return
                    extra = f" msg={msg.hex()}"
                elif name in ('resource_send', 'resource_send_prio'):
                    if r[0] != 23: return
                    extra = (f" dest=23 msg={rd(u, r[1], 24).hex() if r[1] > 0x10000 else ''} "
                             + _a_state(u))
                elif name in ('sig_send', 'sig_send2', 'sig_timer'):
                    sig = r[0] & 0x1ff
                    ent = rd(u, 0xd80ac5ac + sig * 0x18, 0x18)
                    owner = ent[0x10] if len(ent) == 0x18 else -1
                    if owner != 23 and cur != 23 and sig != 0x8b: return
                    extra = f" sig={sig:#x} owner={owner} ent={ent.hex()}"
                elif name == 'timer_arm_ebf24':
                    if cur != 23: return
                    extra = f" sig={r[0]:#x} timeout={r[1]:#x}"
                elif name in ('sched_ed04e', 'ready_ecbd4'):
                    if cur != 23 and r[1] != 0xd80ac048 + 23 * 0x14: return
                    extra = ' ' + _a_state(u)
                elif name in ('sem_wait', 'sem_post'):
                    extra = f" sem={r[0]:#x}"
                    if (name == 'sem_wait' and r[0] == 0x8d
                            and os.environ.get('A_FIX_LCDREC')):
                        _e = rd(u, 0xd80ae71c, 8)
                        if len(_e) == 8 and _e[4] == 0 and _e[6] == cur:
                            u.mem_write(xlate(u, 0xd80ae71c + 4), b'\x01')
                            print(f"IDLE {approx[0]} A_FIX_LCDREC owner=cur={cur} "
                                  f"count0->1", flush=True)
                elif name in ('redraw_d9d6', 'draw_d662', 'flush_681b64',
                              'e880a', 'loop_651922'):
                    if cur != 23: return
                elif name in ('sig_recv', 'sig_recv_block', 'loop_ret',
                              'disp_isi', 'disp_local', 'disp_sig',
                              'lp_1a1a', 'lp_d28e', 'lp_d118', 'lp_d15e',
                              'lp_exit', 'mp_poll', 'eeb0c_ret'):
                    if cur != 23: return
                    if name in ('disp_isi', 'disp_local') and r[0] > 0x10000:
                        extra = f" msg={rd(u, r[0], 24).hex()}"
                    if name in ('sig_recv', 'sig_recv_block', 'lp_1a1a'):
                        extra += ' ' + _a_state(u)
                    if name == 'lp_1a1a' and r[0] > 0x10000:
                        extra += f" self={rd(u, r[0], 0x90).hex()}"
                elif name == 'resolve':
                    if cur != 23: return
                    extra = f" msgid={r[1]:#x} msg={rd(u, r[3], 24).hex() if r[3] > 0x10000 else ''}"
                elif name == 'res_queue_full':
                    extra = ' ' + _a_state(u)
                k = (name, r[0] & 0x1ff if r[0] < 0x10000 else 0, r[5], cur)
                _a_cnt[k] += 1
                if _a_cnt[k] > 40: return
                print(f"IDLE {approx[0]} A {name} cur={cur} r0={r[0]:#x} "
                      f"r1={r[1]:#x} r2={r[2]:#x} r3={r[3]:#x} "
                      f"sp={r[4]:#010x} lr={r[5]:#010x} x{_a_cnt[k]}{extra}",
                      flush=True)
            return h
        for name, addr in [
                ('grp_send', 0xf046335c), ('grp_start', 0xf046368a),
                ('grp_wait2', 0xf04639b6), ('isi_send', 0xf0455cd4),
                ('isi_route665a', 0xf045665a),
                ('resource_send', 0xf04edc7a), ('resource_send_prio', 0xf04ee1d8),
                ('res_queue_full', 0xf04ede80),
                ('sig_send', 0xf04ecd08), ('sig_send2', 0xf04ed4ba),
                ('sig_timer', 0xf04ed78a), ('timer_arm_ebf24', 0xf04ebf24),
                ('sig_recv', 0xf04ee752), ('sig_recv_block', 0xf04eea58),
                ('loop_ret', 0xf063fd78), ('disp_sig', 0xf04ebec8),
                ('disp_isi', 0xf04e8540), ('disp_local', 0xf04ef89a),
                ('resolve', 0xf04e8f24),
                ('lp_1a1a', 0xf065d390), ('lp_exit', 0xf065d3b4),
                ('lp_d28e', 0xf065d28e), ('lp_d118', 0xf065d118),
                ('lp_d15e', 0xf065d15e), ('mp_poll', 0xf066e53e),
                ('redraw_d9d6', 0xf066d9d6), ('draw_d662', 0xf066d662),
                ('flush_681b64', 0xf0681b64), ('e880a', 0xf04e880a),
                ('loop_651922', 0xf0651922), ('sched_ed04e', 0xf04ed04e),
                ('ready_ecbd4', 0xf04ecbd4), ('sem_ee1d8', 0xf04ee1d8),
                ('sem_wait', 0xf04efe7e), ('sem_post', 0xf04f0046),
                ('eeb0c_ret', 0xf063fda6)]:
            uc.hook_add(UC_HOOK_CODE, mk_a(name), begin=addr, end=addr + 1)
        def a_dump(u, address, size, data):
            while _a_dumps and approx[0] >= _a_dumps[0]:
                t = _a_dumps.pop(0)
                print(f"IDLE {approx[0]} A DUMP>={t} cur={_a_cur(u)} "
                      f"pc={address:#010x} {_a_state(u)}", flush=True)
        uc.hook_add(UC_HOOK_CODE, a_dump, begin=0xf04ed04e, end=0xf04ed04f)
        def a_state_w(u, access, address, size, value, data):
            if approx[0] < _a_from: return
            print(f"IDLE {approx[0]} A state23_w val={value:#x} size={size} "
                  f"pc={u.reg_read(UC_ARM_REG_PC):#010x} "
                  f"lr={u.reg_read(UC_ARM_REG_LR):#010x} cur={_a_cur(u)} "
                  f"sp={u.reg_read(UC_ARM_REG_SP):#010x}", flush=True)
        # tasktab23+0xd VA d80ac221, PA 0x180ac221 (VA-0xd8000000+0x18000000)
        uc.hook_add(UC_HOOK_MEM_WRITE, a_state_w,
                    begin=0x180ac221, end=0x180ac221)


    if os.environ.get('GRP14_TRACE') or os.environ.get('GRP14_FIX_LCDREC2'):
        # group14 hw_reset(22) audit: LCD sem 0x8d balance.
        # sem entry d80ae71c {+4 count,+5 max,+6 owner}; binary max=1.
        # GRP14_TRACE: log lcd_wrap f0222d30 (r0 0=release/1=reserve),
        # sem_wait/post 0x8d state-before, OS fatal f01eeb32 (r0=err).
        # GRP14_FIX_LCDREC2 (use INSTEAD of A_FIX_LCDREC): depth-tracked
        # recursive allowance -- nested sem_wait(0x8d) with count0 and
        # owner==cur returns immediately WITHOUT bumping count (depth++);
        # matching sem_post(0x8d) by owner while depth>0 is swallowed
        # (depth--, count/owner untouched). A post by another task is
        # the real outer release (count0->1, depth reset). The old
        # A_FIX_LCDREC count0->1 bump leaves count inflated by one per
        # recursion, so the eventual outer release posts count1->2>max1
        # -> sem_post fatal -127 (f04f0132) -> hw_reset(22).
        _g14_depth = [0]
        def _g14_cur(u):
            b = rd(u, 0xd80abe90, 4)
            return b[3] if len(b) == 4 else -1
        def _g14_sem(u):
            e = rd(u, 0xd80ae71c, 8)
            return e.hex() if len(e) == 8 else '?'
        def _g14_stk(u, sp, n=0x80):
            stk = rd(u, sp, n)
            return [hex(struct.unpack_from('<I', stk, i)[0])
                    for i in range(0, len(stk) - 3, 4)
                    if 0xf0100000 <= struct.unpack_from('<I', stk, i)[0] < 0xf2000000]
        def mk_g14(name):
            def h(u, address, size, data):
                r = [u.reg_read(x) for x in (UC_ARM_REG_R0, UC_ARM_REG_R1,
                                             UC_ARM_REG_R2, UC_ARM_REG_R3,
                                             UC_ARM_REG_SP, UC_ARM_REG_LR)]
                cur = _g14_cur(u)
                if name in ('sem_wait', 'sem_post'):
                    if r[0] != 0x8d: return
                    e = rd(u, 0xd80ae71c, 8)
                    cnt = e[4] if len(e) == 8 else -1
                    own = e[6] if len(e) == 8 else -1
                    act = ''
                    if os.environ.get('GRP14_FIX_LCDREC2'):
                        if name == 'sem_wait' and cnt == 0 and own == cur:
                            _g14_depth[0] += 1
                            act = f" FIX2 recursive-wait depth->{_g14_depth[0]} skip"
                            print(f"IDLE {approx[0]} GRP14 {name} cur={cur} "
                                  f"lr={r[5]:#010x} sp={r[4]:#010x} sem={_g14_sem(u)}{act}",
                                  flush=True)
                            u.reg_write(UC_ARM_REG_R0, 0)
                            u.reg_write(UC_ARM_REG_PC, r[5])
                            return
                        if name == 'sem_post' and _g14_depth[0] > 0 and cur == own:
                            _g14_depth[0] -= 1
                            act = f" FIX2 inner-post depth->{_g14_depth[0]} swallow"
                            print(f"IDLE {approx[0]} GRP14 {name} cur={cur} "
                                  f"lr={r[5]:#010x} sp={r[4]:#010x} sem={_g14_sem(u)}{act}",
                                  flush=True)
                            u.reg_write(UC_ARM_REG_R0, 0)
                            u.reg_write(UC_ARM_REG_PC, r[5])
                            return
                        if name == 'sem_post' and _g14_depth[0] > 0:
                            act = f" FIX2 outer-post depth {_g14_depth[0]}->0 real-release"
                            _g14_depth[0] = 0
                    if os.environ.get('GRP14_TRACE'):
                        print(f"IDLE {approx[0]} GRP14 {name} cur={cur} "
                              f"lr={r[5]:#010x} sp={r[4]:#010x} sem={_g14_sem(u)} "
                              f"depth={_g14_depth[0]}{act}", flush=True)
                    return
                if name == 'fatal':
                    err = r[0] - 0x100000000 if r[0] >= 0x80000000 else r[0]
                    print(f"IDLE {approx[0]} GRP14 fatal err={err} cur={cur} "
                          f"lr={r[5]:#010x} sp={r[4]:#010x} sem={_g14_sem(u)} "
                          f"depth={_g14_depth[0]} stkptrs={_g14_stk(u, r[4])}", flush=True)
                    return
                # lcd_wrap / lcd_op entries: only near group14 window or release
                if approx[0] < (124000000 if name == 'lcd_wrap' else 131000000): return
                print(f"IDLE {approx[0]} GRP14 {name} cur={cur} r0={r[0]:#x} "
                      f"r1={r[1]:#x} r2={r[2]:#x} r3={r[3]:#x} sp={r[4]:#010x} "
                      f"lr={r[5]:#010x} sem={_g14_sem(u)} depth={_g14_depth[0]} "
                      f"stkptrs={_g14_stk(u, r[4], 0x60)}", flush=True)
            return h
        for name, addr in [('sem_wait', 0xf04efe7e), ('sem_post', 0xf04f0046),
                           ('fatal', 0xf01eeb32), ('lcd_wrap', 0xf0222d30),
                           ('lcd_op_a58', 0xf0222a58)]:
            uc.hook_add(UC_HOOK_CODE, mk_g14(name), begin=addr, end=addr + 1)

    if os.environ.get('CAM_TRACE'):  # task38/CM_CAMERA cmd82 stall audit
        # Env-gated, defaults unchanged. Camera Server desc f0e4cbe8
        # c012 f02d0fac: callees f04e64c4, f04ef2f6(0x230),
        # f04ec20c, f02d7de8, f04defdc(3,..), f035b2a8 if
        # [self+0x14]==0; exit pop f02d0ffe. CAM_FROM default 127M.
        _cam_from = int(os.environ.get('CAM_FROM', '127000000'))
        _cam = collections.Counter()
        def _cur38(u):
            b = rd(u, 0xd80abe90, 4)
            return b[3] if len(b) == 4 else -1
        def mk_cam(name):
            def h(u, address, size, data):
                if approx[0] < _cam_from: return
                r = [u.reg_read(x) for x in (UC_ARM_REG_R0, UC_ARM_REG_R1,
                                             UC_ARM_REG_R2, UC_ARM_REG_R3,
                                             UC_ARM_REG_SP, UC_ARM_REG_LR)]
                cur = _cur38(u)
                extra = ''
                if name in ('sig_send', 'sig_send2'):
                    sig = r[0] & 0x1ff
                    ent = rd(u, 0xd80ac5ac + sig * 0x18, 0x18)
                    owner = ent[0x10] if len(ent) == 0x18 else -1
                    if owner != 38 and cur != 38: return
                    extra = f" sig={sig:#x} owner={owner}"
                    k = (name, sig, owner, cur, r[5])
                elif name.startswith('cam_') or name == 'irq115':
                    k = (name, cur, r[5])
                    if r[0] > 0x10000:
                        extra = f" self={rd(u, r[0], 32).hex()}"
                else:
                    if cur != 38: return
                    k = (name, r[0] & 0x1ff if r[0] < 0x10000 else 0, r[5])
                    if name in ('disp_isi', 'disp_local') and r[0] > 0x10000:
                        extra = f" msg={rd(u, r[0], 32).hex()}"
                    elif name == 'resource_send' and r[1] > 0x10000:
                        extra = f" dest_task={r[0]} msg={rd(u, r[1], 24).hex()}"
                    elif name == 'resolve':
                        extra = f" msgid={r[1]:#x}"
                _cam[k] += 1
                if _cam[k] > 60: return
                print(f"IDLE {approx[0]} CAM {name} cur={cur} r0={r[0]:#x} "
                      f"r1={r[1]:#x} r2={r[2]:#x} r3={r[3]:#x} "
                      f"sp={r[4]:#010x} lr={r[5]:#010x} x{_cam[k]}{extra}",
                      flush=True)
            return h
        for name, addr in [
                ('sig_recv', 0xf04ee752), ('sig_send', 0xf04ecd08),
                ('sig_send2', 0xf04ed4ba), ('disp_sig', 0xf04ebec8),
                ('disp_local', 0xf04ef89a), ('disp_isi', 0xf04e8540),
                ('resolve', 0xf04e8f24), ('isi_send_5cd4', 0xf0455cd4),
                ('res_send72d4', 0xf04e72d4), ('timer_arm', 0xf04ebf24),
                ('timer_sig', 0xf04ed78a), ('resource_send', 0xf04edc7a), ('resource_send_prio', 0xf04ee1d8),
                ('cam_c004', 0xf02d0f34), ('cam_c012', 0xf02d0fac),
                ('cam_ret_64c4', 0xf02d0fce), ('cam_ret_ef2f6', 0xf02d0fd8),
                ('cam_ret_ec20c', 0xf02d0fe0), ('cam_ret_7de8', 0xf02d0fe8),
                ('cam_ret_defdc', 0xf02d0ff0), ('cam_exit', 0xf02d0ffe),
                ('cam_c009', 0xf02d1090), ('irq115', 0xf0403432)]:
            uc.hook_add(UC_HOOK_CODE, mk_cam(name), begin=addr, end=addr + 1)

    if os.environ.get('CAM2_TRACE'):  # camera I2C slave0x10 probe audit
        # Env-gated, defaults unchanged. Chain: f02d7de8 ->
        # f02d6724 init / f02e0332 config / f02e0908 dispatch
        # table f0e4d1ac[0]=f0403468 probe -> read8 f0402958 /
        # read16 f0402b82 -> i2c_read f02e30c6 (TX reg16 BE via
        # submit f0481078, RX via f0481114, spin [d80a88a4]==1,
        # callback f02e308a) -> IRQ123 dispatch f0481808 table
        # {0x10:f0481512 TXfifo,0x8:f0481588 RXfifo,0x4:f0481674
        # complete->cb,0x2:f0481756,0x1:f04817e4,0x20:f0481502}.
        # CAM2_FROM default 127M. Also I2C MMIO PA/VA mem hooks.
        _c2_from = int(os.environ.get('CAM2_FROM', '127000000'))
        _c2 = collections.Counter()
        def mk_c2(name):
            def h(u, address, size, data):
                if approx[0] < _c2_from: return
                r = [u.reg_read(x) for x in (UC_ARM_REG_R0, UC_ARM_REG_R1,
                                             UC_ARM_REG_R2, UC_ARM_REG_R3,
                                             UC_ARM_REG_SP, UC_ARM_REG_LR)]
                k = (name, r[5], r[0] if r[0] < 0x10000 else 0)
                _c2[k] += 1
                if _c2[k] > 80: return
                st = rd(u, 0xd80a88a4, 8).hex()
                sens = rd(u, 0xd80a876c + 0xd0, 0x30).hex()
                extra = f" i2cst={st} sens_d0={sens}"
                if name in ('read8', 'read16'):
                    extra += (f" reg={r[1]:#x} dest={r[2]:#010x}"
                              f" statusbyte={rd(u, r[0], 1).hex()}")
                elif name in ('read8_exit', 'read16_exit'):
                    extra += f" destbytes={rd(u, r[0], 4).hex()}"
                elif name == 'i2c_read':
                    extra += f" reg={r[0]:#x} len={r[1]} dest={r[2]:#010x}"
                elif name in ('submit_tx', 'submit_rx'):
                    buf = u32(u, r[4]); cb = u32(u, r[4] + 4)
                    extra += (f" slave={r[2]:#x} len={r[3]}"
                              f" buf={buf and hex(buf)}"
                              f" bufbytes={buf and rd(u, buf, 8).hex()}"
                              f" cb={cb and hex(cb)}")
                elif name.startswith(('fifo_', 'complete', 'irq_dispatch',
                                      'err_', 'ack_')):
                    chan = rd(u, r[0], 0x40)
                    base = u32(u, r[0]) if r[0] > 0x10000 else None
                    extra += (f" chan={chan.hex()}"
                              f" base={base and hex(base)}"
                              f" hwstatus={base and rd(u, base + 8, 4).hex()}"
                              f" hwctrl={base and rd(u, base + 0x24, 4).hex()}")
                elif name == 'probe_blx' or name == '0908_blx':
                    extra += f" target={r[0]:#010x}"
                print(f"IDLE {approx[0]} CAM2 {name} r0={r[0]:#x} "
                      f"r1={r[1]:#x} r2={r[2]:#x} r3={r[3]:#x} "
                      f"sp={r[4]:#010x} lr={r[5]:#010x} x{_c2[k]}{extra}",
                      flush=True)
            return h
        for name, addr in [
                ('7de8_entry', 0xf02d7de8), ('ret_6724', 0xf02d7e2a),
                ('ret_0332', 0xf02d7e2e), ('ret_0908', 0xf02d7e32),
                ('7de8_exit', 0xf02d7eac),
                ('0332_entry', 0xf02e0332), ('0332_exit', 0xf02e048e),
                ('0908_entry', 0xf02e0908), ('0908_blx', 0xf02e091e),
                ('0908_ret', 0xf02e0920), ('0908_exit', 0xf02e0956),
                ('probe_entry', 0xf0403468), ('probe_stop', 0xf04039c2),
                ('probe_tail', 0xf04039cc), ('probe_retbyte', 0xf04039d4),
                ('read8', 0xf0402958), ('read8_exit', 0xf04029b2),
                ('read16', 0xf0402b82), ('read16_exit', 0xf0402bfc),
                ('write61da', 0xf04061da),
                ('i2c_read', 0xf02e30c6), ('tx_submit_ret', 0xf02e3102),
                ('tx_spin', 0xf02e3108), ('rx_submit_ret', 0xf02e313c),
                ('rx_spin', 0xf02e3142), ('i2c_read_exit', 0xf02e3198),
                ('submit_tx', 0xf0481078), ('submit_rx', 0xf0481114),
                ('irq_dispatch', 0xf0481808), ('fifo_tx', 0xf0481512),
                ('fifo_rx', 0xf0481588), ('complete', 0xf0481674),
                ('complete_cb', 0xf048170a), ('err_1756', 0xf0481756),
                ('err_17e4', 0xf04817e4), ('ack_1502', 0xf0481502),
                ('callback', 0xf02e308a), ('cb_case_a', 0xf02e30a4),
                ('cb_case_b', 0xf02e30ae), ('cb_setboth', 0xf02e30b6),
                ('cb_setdone', 0xf02e30b8), ('cb_case_c', 0xf02e30bc)]:
            uc.hook_add(UC_HOOK_CODE, mk_c2(name), begin=addr, end=addr + 1)
        def c2_mmio(u, access, address, size, value, data):
            if approx[0] < _c2_from: return
            k = ('mmio', access, address & 0x3f,
                 u.reg_read(UC_ARM_REG_PC))
            _c2[k] += 1
            if _c2[k] > 120: return
            print(f"IDLE {approx[0]} CAM2 mmio "
                  f"{'W' if access == UC_MEM_WRITE else 'R'} "
                  f"addr={address:#010x} off={address & 0x3f:#x} "
                  f"size={size} val={value:#x} "
                  f"pc={u.reg_read(UC_ARM_REG_PC):#010x} x{_c2[k]}",
                  flush=True)
        for _base in (0x20032200, 0xffb32200):
            uc.hook_add(UC_HOOK_MEM_READ | UC_HOOK_MEM_WRITE, c2_mmio,
                        begin=_base, end=_base + 0x3f)

    if os.environ.get('PROF_TRACE'):  # selftest/product-profile root cause
        # f0474f0c->f0476752 runs type-1 records of ROM table
        # f0ed6594 (21x16B {fn,name,b8,b9,id,type,sev}) via
        # f049b578 init / f049b67c get(idx) / f04758a6 run-test /
        # f047689c combine(acc,sev,gateptr). State S=d80bb434,
        # gate/result bytes S+0x60+idx. Env-gated, defaults off.
        _prof = {'gate': [], 'armed': False, 'writes': 0}
        def _gate(u, gp):
            b = rd(u, gp, 1) if gp and gp > 0x10000 else b''
            return b[0] if b else None
        def mk_prof(name):
            def h(u, address, size, data):
                r = [u.reg_read(x) for x in (UC_ARM_REG_R0, UC_ARM_REG_R1,
                                             UC_ARM_REG_R2, UC_ARM_REG_R3,
                                             UC_ARM_REG_SP, UC_ARM_REG_LR)]
                extra = ''
                if name == 'prof_init' and not _prof['armed']:
                    pa = xlate(u, 0xd80bb494)
                    if pa is not None:
                        _prof['armed'] = True
                        def gw(u2, access, addr, sz, val, d2):
                            _prof['writes'] += 1
                            if _prof['writes'] <= 200:
                                print(f"IDLE {approx[0]} PROF gate_write "
                                      f"idx={addr - pa} val={val:#x} sz={sz} "
                                      f"pc={u2.reg_read(UC_ARM_REG_PC):#010x}",
                                      flush=True)
                        u.hook_add(UC_HOOK_MEM_WRITE, gw, begin=pa,
                                   end=pa + 0x15)
                        extra = f" gate_pa={pa:#x}"
                elif name.startswith('loop_'):
                    extra = " r4=%#x r5=%#x r6=%#x r7=%#x dc8=%s cd4=%s" % (
                        u.reg_read(UC_ARM_REG_R4), u.reg_read(UC_ARM_REG_R5),
                        u.reg_read(UC_ARM_REG_R6), u.reg_read(UC_ARM_REG_R7),
                        rd(u, 0xffd31dc8, 4).hex(), rd(u, 0xffd31cd4, 4).hex())
                elif name == 'prof_get':
                    extra = f" idx={r[2]} outptr={r[1]:#x}"
                elif name == 'run_test':
                    gp = u32(u, r[4]) or 0
                    _prof['gate'].append((r[0], gp))
                    extra = (f" fn={r[0]:#x} name={cstr(u, r[1], 48)!r} "
                             f"b8_11={r[2]:#010x} sev={r[3] & 0xff} "
                             f"gateptr={gp:#x} gate={_gate(u, gp)}")
                elif name in ('test_ret', 'run_test_exit', 'run_test_exit2'):
                    gp = _prof['gate'][-1][1] if _prof['gate'] else 0
                    extra = f" gateptr={gp:#x} gate={_gate(u, gp)}"
                    if name != 'test_ret' and _prof['gate']:
                        _prof['gate'].pop()
                elif name == 'combine':
                    sev = u32(u, r[4]); gp = u32(u, r[4] + 4) or 0
                    extra = (f" acc={r[0]} sev={sev and sev & 0xff} "
                             f"gateptr={gp:#x} gate={_gate(u, gp)}")
                elif name in ('type1_entry', 'type1_exit', 'type4_entry',
                              'cfg_b748', 'cfg_b6b6'):
                    extra = f" S={rd(u, 0xd80bb434, 0x80).hex()}"
                    if name.startswith('cfg') and r[0] > 0x10000:
                        extra += f" arg={rd(u, r[0], 32).hex()}"
                print(f"IDLE {approx[0]} PROF {name} r0={r[0]:#x} "
                      f"r1={r[1]:#x} r2={r[2]:#x} r3={r[3]:#x} "
                      f"sp={r[4]:#010x} lr={r[5]:#010x}{extra}", flush=True)
            return h
        for name, addr in [('prof_init', 0xf049b578),
                           ('prof_get', 0xf049b67c),
                           ('type1_entry', 0xf0476752),
                           ('type1_exit', 0xf047679c),
                           ('type4_entry', 0xf04767a2),
                           ('run_test', 0xf04758a6),
                           ('test_call', 0xf04758c8),
                           ('test_ret', 0xf04758ce),
                           ('run_test_exit', 0xf047593c),
                           ('run_test_exit2', 0xf047593e),
                           ('combine', 0xf047689c),
                           ('combine_exit', 0xf04768be),
                           ('cfg_b748', 0xf049b748),
                           ('cfg_b6b6', 0xf049b6b6),
                           ('prof_4f0c', 0xf0474f0c),
                           ('prof_4f14', 0xf0474f14),
                           ('loop_entry', 0xf04796e6),
                           ('loop_mid', 0xf0479722),
                           ('loop_exit', 0xf0479742),
                           ('pin_entry', 0xf0479688)]:
            uc.hook_add(UC_HOOK_CODE, mk_prof(name), begin=addr, end=addr + 1)
        _prof_mmio = [0]
        def prof_mmio(u, access, addr, sz, val, d2):
            if not (8816000 <= approx[0] <= 9600000):
                return
            if addr in (0x20030704, 0x2003072c):
                return
            _prof_mmio[0] += 1
            if _prof_mmio[0] > 600:
                return
            print(f"IDLE {approx[0]} PROF mmio "
                  f"{'W' if access == UC_MEM_WRITE else 'R'} "
                  f"pa={addr:#x} sz={sz} val={val:#x} "
                  f"pc={u.reg_read(UC_ARM_REG_PC):#010x}", flush=True)
        uc.hook_add(UC_HOOK_MEM_READ | UC_HOOK_MEM_WRITE, prof_mmio,
                    begin=0x20031c90, end=0x20031e00)
        uc.hook_add(UC_HOOK_MEM_WRITE, prof_mmio,
                    begin=0x20030700, end=0x20030730)
        if os.environ.get('PROF_FIX'):  # labelled HW-input experiment:
            # model UEM loopback + CBUS ID regs so type-1 selftests
            # pass as on HW. GPIO out cd4 / clear cd8 / in dc8
            # (PA 20031cxx); conduction gated by CBUS dev1 pinmux
            # bits (EAR reg0x19&0x2000, SIM/SLEEP reg0x0e&0x2000).
            # CBUS ID: dev1 reg0 &0xf00==0x200, dev2 reg0
            # &0x1f00==0x300 (ASIC byte0=0x0a). Default off.
            _fix = {'cbus': {}, 'data': 0, 'drive': 0, 'prev_cd4': 0}
            def _fix_dc8(u):
                pm = _fix['cbus']; drv = _fix['drive']; v = 0
                if pm.get((1, 0x19), 0) & 0x2000 and drv & 0x18000:
                    v |= 0x10000
                if pm.get((1, 0x0e), 0) & 0x2000 and drv & 0x20000:
                    v |= 0x20000
                if pm.get((1, 0x0e), 0) & 0x2000 and drv & 0x100000:
                    v |= 0x40000
                u.mem_write(0x20031dc8, struct.pack('<I', v))
            def prof_fix(u, access, addr, sz, val, d2):
                if addr == 0x20030720:
                    _fix['data'] = val
                elif addr == 0x2003071c:
                    _fix['cbus'][(val >> 6, val & 0x1f)] = _fix['data']
                    _fix_dc8(u)
                elif addr == 0x20030718:
                    k = (val >> 6, val & 0x1f)
                    if k in ((1, 0), (2, 0)):
                        u.mem_write(0x20030720, struct.pack(
                            '<I', 0x200 if k == (1, 0) else 0x300))
                elif addr == 0x20031cd4:
                    # drive = newly-set cd4 bits (cd4 retains old
                    # bits across phases; cd8 write undrives)
                    _fix['drive'] = val & ~_fix['prev_cd4'] & 0x1f8000
                    _fix['prev_cd4'] = val
                    _fix_dc8(u)
                elif addr == 0x20031cd8:
                    _fix['drive'] &= ~val
                    _fix_dc8(u)
            uc.hook_add(UC_HOOK_MEM_WRITE, prof_fix,
                        begin=0x20030718, end=0x20030724)
            uc.hook_add(UC_HOOK_MEM_WRITE, prof_fix,
                        begin=0x20031cd4, end=0x20031cdc)
            print("IDLE PROF_FIX armed (UEM loopback + CBUS ID)",
                  flush=True)

    if os.environ.get('MODE_REQ_AT'):  # controlled mode request via
        # firmware's own sender a408(event=1,mode=MODE_REQ_MODE):
        # builds 12B zero msg byte9=01 byte10=mode -> c336 ->
        # edc7a(52,msg). Called once from mtc_idle f044be9a entry
        # (task68 idle loop) after MODE_REQ_AT insns, with full
        # register save/restore via sentinel bx-lr f044bad4.
        # Harness-called, NOT DSP-originated: tests whether NORMAL
        # groups start once the request reaches MTC_CTRL task52,
        # bypassing profile/MTCServer target gate. Defaults off.
        _mr = {'done': False, 'armed': False, 'regs': None}
        _mr_at = int(os.environ['MODE_REQ_AT'])
        _mr_mode = int(os.environ.get('MODE_REQ_MODE', '1'))
        _REGS = [UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2,
                 UC_ARM_REG_R3, UC_ARM_REG_R4, UC_ARM_REG_R5,
                 UC_ARM_REG_R6, UC_ARM_REG_R7, UC_ARM_REG_R8,
                 UC_ARM_REG_R9, UC_ARM_REG_R10, UC_ARM_REG_R11,
                 UC_ARM_REG_R12, UC_ARM_REG_SP, UC_ARM_REG_LR,
                 UC_ARM_REG_CPSR]
        def mr_idle(u, address, size, data):
            if _mr['done'] or approx[0] < _mr_at:
                return
            _mr['done'] = True; _mr['armed'] = True
            _mr['regs'] = [u.reg_read(x) for x in _REGS]
            print(f"IDLE {approx[0]} MODE_REQ call a408(1,{_mr_mode}) "
                  f"from idle be9a sp={_mr['regs'][13]:#010x}", flush=True)
            u.reg_write(UC_ARM_REG_R0, 1)
            u.reg_write(UC_ARM_REG_R1, _mr_mode)
            # a408 is Thumb; idle loop may run in ARM state
            u.reg_write(UC_ARM_REG_CPSR, _mr['regs'][15] | 0x20)
            u.reg_write(UC_ARM_REG_LR, 0xf044bad4 | 1)
            u.reg_write(UC_ARM_REG_PC, 0xf044a408 | 1)
        def mr_sentinel(u, address, size, data):
            if not _mr['armed']:
                return
            # f044bad4 is also the bx-lr of the real getter f044bad0
            # (called e.g. by MessageParser c012 f066e4ba): a408
            # yields to task52 on send, so other tasks can execute
            # bad4 before a408 returns. Only restore in the idle
            # task68 context with the saved SP; otherwise the
            # restore clobbers that task mid-handler (2026-12-19:
            # task23 c012 killed at 114.784M, CM_UI 16/83 never).
            _cur_b = rd(u, 0xd80abe90, 4)
            _cur = _cur_b[3] if len(_cur_b) == 4 else -1
            if _cur != 68 or u.reg_read(UC_ARM_REG_SP) != _mr['regs'][13]:
                print(f"IDLE {approx[0]} MODE_REQ sentinel spurious "
                      f"cur={_cur} sp={u.reg_read(UC_ARM_REG_SP):#010x} "
                      f"lr={u.reg_read(UC_ARM_REG_LR):#010x} ignored",
                      flush=True)
                return
            _mr['armed'] = False
            for reg, val in zip(_REGS, _mr['regs']):
                u.reg_write(reg, val)
            u.reg_write(UC_ARM_REG_PC, 0xf044be9a | 1)
            print(f"IDLE {approx[0]} MODE_REQ returned, regs restored",
                  flush=True)
        uc.hook_add(UC_HOOK_CODE, mr_idle, begin=0xf044be9a,
                    end=0xf044be9b)
        uc.hook_add(UC_HOOK_CODE, mr_sentinel, begin=0xf044bad4,
                    end=0xf044bad5)

    if os.environ.get('MTCSERV_TRACE'):  # MTCServer mode-request path
        # a408(event,arg): events 1/5/6 build 12B zero msg byte9=event
        # byte10=arg -> c336 -> edc7a(52,msg). a73a(event,mode) sets
        # mtc_state d80aaac0 +0xb=event +0xc=mode, b2ba sends a408
        # (+0xb,+0xc) when +0xa==0. acdc=15/01 handler (mode=payload
        # byte2), a874=15/18 handler, ac4c=config gate, c162=
        # transition matrix check, a9a4=state machine.
        def mk_ms(name):
            def h(u, address, size, data):
                r = [u.reg_read(x) for x in (UC_ARM_REG_R0, UC_ARM_REG_R1,
                                             UC_ARM_REG_LR)]
                print(f"IDLE {approx[0]} MTCSERV {name} r0={r[0]:#x} "
                      f"r1={r[1]:#x} lr={r[2]:#010x} "
                      f"mtc={rd(u, 0xd80aaac0, 16).hex()}", flush=True)
            return h
        for name, addr in [('a408_event', 0xf044a408),
                           ('a73a_req', 0xf044a73a),
                           ('acdc_1501', 0xf044acdc),
                           ('a874_1518', 0xf044a874),
                           ('ac4c_gate', 0xf044ac4c),
                           ('b2ba_send', 0xf044b2ba),
                           ('c162_trans', 0xf0b7c162),
                           ('a9a4_sm', 0xf044a9a4)]:
            uc.hook_add(UC_HOOK_CODE, mk_ms(name), begin=addr, end=addr + 1)


    if os.environ.get('DEMO_TRACE'):  # demo_mode_appl obj0xf0 waiter audit
        # desc f10301d0 handlers c004 f09284f0 c012 f092852a c009
        # f0928568 9089 f09285ba 1a1a f09285e0; HSM states root
        # f1030188/85ee B 0190/8602 C 0198/8662 D 01a0/86a0
        # E 01a8/86d6 F 01b0/86f8 G 01b8/876c H 01c0/8770.
        # DEMO_FROM default 140M. Defaults off/unchanged.
        _dm = {'from': int(os.environ.get('DEMO_FROM', '140000000')),
               'self': None, 'cnt': collections.Counter()}
        def _dm_cur(u):
            b = rd(u, 0xd80abe93, 1)
            return b[0] if b else None
        def mk_dm(name):
            def h(u, address, size, data):
                if approx[0] < _dm['from']: return
                r = [u.reg_read(x) for x in (UC_ARM_REG_R0, UC_ARM_REG_R1,
                     UC_ARM_REG_R2, UC_ARM_REG_R3, UC_ARM_REG_SP,
                     UC_ARM_REG_LR)]
                cur = _dm_cur(u)
                if name == 'demo_c004': _dm['self'] = r[0]
                if name == 'sim_query_ret' and os.environ.get('DEMO_SIM_RET'):
                    u.reg_write(UC_ARM_REG_R0, int(os.environ['DEMO_SIM_RET'])); r[0]=int(os.environ['DEMO_SIM_RET'])
                selfp = _dm['self']
                # generic hooks: only task23, or demo self as arg
                if name in ('disp_isi','disp_local','disp_sig','resolve',
                            'isi_send','res_send','resource_send',
                            'sig_send','sig_send2','sig_recv','timer_arm',
                            'timer_sig','lc_cmd82','lc_reply83','lc_fail',
                            'lc_transition','lc_set3','obj65_init',
                            'create_obj','sim_query_ret'):
                    if cur != 23 and r[0] != selfp: return
                k = (name, cur, r[5], r[0] if r[0] < 0x10000 else 0,
                     r[1] if r[1] < 0x10000 else 0)
                _dm['cnt'][k] += 1
                if _dm['cnt'][k] > 40: return
                extra = ''
                if selfp:
                    sm = rd(u, selfp + 0x14, 0x24)
                    extra += (f" self={selfp:#x} selfmem="
                              f"{rd(u, selfp, 0x38).hex()} sm={sm.hex()} "
                              f"glob20fc={rd(u, 0xd80e20fc, 1).hex()}")
                if name.startswith('demo_') or name.startswith('sm_'):
                    if r[1] > 0x10000:
                        extra += f" ev={rd(u, r[1], 16).hex()}"
                    stk = rd(u, r[4], 0x28)
                    extra += f" stk={stk.hex()}"
                elif name in ('disp_isi','disp_local','isi_send') and r[0] > 0x10000:
                    extra += f" msg={rd(u, r[0], 32).hex()}"
                elif name == 'resolve':
                    extra += f" msgid={r[1]:#x}"
                    if r[3] > 0x10000: extra += f" msg={rd(u, r[3], 24).hex()}"
                    if r[0] > 0x10000:
                        d = u32(u, r[0])
                        if d and BASE <= d < BASE + len(MCUSW):
                            np_ = u32(u, d + 0x10)
                            if np_: extra += f" desc={d:#x} name={cstr(u, np_, 48)!r}"
                elif name in ('res_send','resource_send') :
                    mp = r[2] if name == 'res_send' else r[1]
                    if mp > 0x10000: extra += f" msg={rd(u, mp, 24).hex()}"
                elif name in ('sig_send','sig_send2'):
                    sig = r[0] & 0x1ff
                    ent = rd(u, 0xd80ac5ac + sig * 0x18, 0x18)
                    extra += (f" sig={sig:#x} owner="
                              f"{ent[0x10] if len(ent)==0x18 else -1}")
                print(f"IDLE {approx[0]} DEMO {name} cur={cur} r0={r[0]:#x} "
                      f"r1={r[1]:#x} r2={r[2]:#x} r3={r[3]:#x} "
                      f"sp={r[4]:#010x} lr={r[5]:#010x} "
                      f"x{_dm['cnt'][k]}{extra}", flush=True)
            return h
        for name, addr in [
                ('demo_c004',0xf09284f0),('demo_c012',0xf092852a),
                ('demo_c012_ret',0xf0928564),('demo_c009',0xf0928568),
                ('demo_9089',0xf09285ba),('demo_1a1a',0xf09285e0),
                ('sm_root',0xf09285ee),('sm_B',0xf0928602),
                ('sm_C',0xf0928662),('sm_D',0xf09286a0),
                ('sm_E',0xf09286d6),('sm_F',0xf09286f8),
                ('sm_G',0xf092876c),('sm_H',0xf0928770),
                ('sm_F_alloc',0xf0928710),('sm_F_toG',0xf0928742),
                ('sm_F_toH',0xf0928748),('sm_F_cleanup',0xf092875e),
                ('sm_event',0xf0615046),('sm_init',0xf061500a),
                ('sm_setstate',0xf0615088),
                ('lc_transition',0xf04e6d68),('lc_fail',0xf04e6b22),
                ('lc_set3',0xf04e6bf4),('lc_reply83',0xf04e6c1a),
                ('lc_cmd82',0xf04e8100),
                ('sim_query',0xf0422104),('sim_query_ret',0xf0928674),
                ('mode_query_ret',0xf092853a),('reason_ret',0xf0928542),
                ('power_ret',0xf092854a),
                ('send_res50',0xf092bb1c),('send_rese3',0xf092bba4),
                ('obj65_init',0xf0a76404),('create_obj',0xf04e8fba),
                ('disp_isi',0xf04e8540),('disp_local',0xf04ef89a),
                ('disp_sig',0xf04ebec8),('resolve',0xf04e8f24),
                ('isi_send',0xf0455cd4),('res_send',0xf04e72d4),
                ('resource_send',0xf04edc7a),
                ('sig_send',0xf04ecd08),('sig_send2',0xf04ed4ba),
                ('sig_recv',0xf04ee752),('timer_arm',0xf04ebf24),
                ('timer_sig',0xf04ed78a)]:
            uc.hook_add(UC_HOOK_CODE, mk_dm(name), begin=addr, end=addr + 1)

    if os.environ.get('SIM_TRACE'):  # SIM indication audit (task B)
        # factory f0489038(subobj,key16=(res<<8)|msgid): 4816->f0433f52/
        # handler f0433f2e, 4818->f0433f10/f0433ebe, 4819->f0433fac/
        # f0433f72; +0x85 setter f0447c26(ctx); query f0422104.
        # Proven D2M: 12007c4800084400001800000500 (res48/msg18,
        # recvobj44, buf=00 18 00 00 05 00; buf[4]=5 -> state event3).
        # ctx=[d80aaabc], state byte [[ctx+0x1c]+9], flag ctx+0x85.
        _sim = {'cnt': collections.Counter()}
        def _sim_ctx(u):
            ctx = u32(u, 0xd80aaabc)
            if not ctx: return 'ctx=None'
            st = u32(u, ctx + 0x1c)
            sb = rd(u, st + 9, 1).hex() if st else '?'
            fl = rd(u, ctx + 0x85, 1).hex()
            return f"ctx={ctx:#x} stateptr={st and hex(st)} statebyte={sb} flag85={fl}"
        def mk_sim(name):
            def h(u, address, size, data):
                r = [u.reg_read(x) for x in (UC_ARM_REG_R0, UC_ARM_REG_R1,
                     UC_ARM_REG_R2, UC_ARM_REG_R3, UC_ARM_REG_SP,
                     UC_ARM_REG_LR)]
                cur_b = rd(u, 0xd80abe93, 1)
                cur = cur_b[0] if cur_b else -1
                k = (name, r[5], r[1] if r[1] < 0x10000 else 0)
                _sim['cnt'][k] += 1
                if _sim['cnt'][k] > 30: return
                extra = ''
                _r4 = u.reg_read(UC_ARM_REG_R4); _r5 = u.reg_read(UC_ARM_REG_R5)
                extra += f" R4={_r4:#x} R5={_r5:#x}"
                if _r4 > 0x10000: extra += f" r4mem={rd(u, _r4, 0x38).hex()}"
                if _r5 > 0x10000: extra += f" r5mem={rd(u, _r5, 0x38).hex()}"
                if name in ('factory9038', 'dispatch90e2', 'simson_isi9072',
                            'sub_disp6e8a', 'sub_disp700e', 'c009_9428',
                            'isi92f4', 'drain91d8', 'drain_busy9248',
                            'exec3e6c', 'gate3e68', 'creator3f10',
                            'queue96a8', 'drain972c', 'cb91c6'):
                    mp = r[1] if name != 'factory9038' else None
                    if mp and mp > 0x10000:
                        extra = f" msg={rd(u, mp, 24).hex()}"
                    if r[0] > 0x10000:
                        extra += f" selfmem={rd(u, r[0], 0x38).hex()}"
                elif name.startswith('handler_'):
                    buf = u32(u, r[0] + 0x1c) if r[0] > 0x10000 else None
                    extra = (f" buf={buf and hex(buf)} "
                             f"bufbytes={rd(u, buf, 24).hex() if buf else ''} "
                             f"objmem={rd(u, r[0], 0x38).hex()}")
                elif name == 'deliver7800':
                    if r[0] != 0xf0ed4bd8: return
                    extra = f" msg={rd(u, r[3], 24).hex() if r[3] > 0x10000 else ''}"
                print(f"IDLE {approx[0]} SIM {name} cur={cur} r0={r[0]:#x} "
                      f"r1={r[1]:#x} r2={r[2]:#x} r3={r[3]:#x} "
                      f"lr={r[5]:#010x} x{_sim['cnt'][k]} "
                      f"{_sim_ctx(u)}{extra}", flush=True)
            return h
        for name, addr in [('factory9038', 0xf0489038),
                           ('dispatch90e2', 0xf04890e2),
                           ('handler_ebe', 0xf0433ebe),
                           ('handler_f2e', 0xf0433f2e),
                           ('handler_f72', 0xf0433f72),
                           ('set85_7c26', 0xf0447c26),
                           ('sim_query', 0xf0422104),
                           ('simson_isi9072', 0xf0449072),
                           ('sub_disp6e8a', 0xf0446e8a),
                           ('sub_disp700e', 0xf044700e),
                           ('deliver7800', 0xf04e7800),
                           ('state_trans801a', 0xf044801a),
                           ('c009_9428', 0xf0449428),
                           ('isi92f4', 0xf04492f4),
                           ('busy9388', 0xf0449388),
                           ('gate93cc', 0xf04493cc),
                           ('queue93ea', 0xf04493ea),
                           ('drain91d8', 0xf04491d8),
                           ('drain_busy9248', 0xf0449248),
                           ('exec3e6c', 0xf0433e6c),
                           ('gate3e68', 0xf0433e68),
                           ('creator3f10', 0xf0433f10),
                           ('queue96a8', 0xf04496a8),
                           ('drain972c', 0xf044972c),
                           ('cb91c6', 0xf04491c6)]:
            uc.hook_add(UC_HOOK_CODE, mk_sim(name), begin=addr, end=addr + 1)

    if os.environ.get('RST9_TRACE'):  # hw_reset(9) lr f04537df audit
        # dist_loop f04537c0 = task50 (MDI distributor) entry. sig_recv
        # ret encoding: signal id + 0xc0, msg ptr, or special <0xc0
        # (0xb1 init etc). f04537c8..de: (ret-0xc0) unsigned <= 0x12b
        # -> hw_reset(9); r1=0x12b is that range bound, not an arg.
        # So ANY signal delivered to task50 is fatal. Log: dist ret
        # ring, sig_send/send2 + timer arm (ed78a) + timer deliver
        # (eeeb0 entry: +0x10 owner +0x11 flags +0x14 sig) for owner
        # 50, ebf24 arms (component timer, r0=handle), and at
        # hw_reset dump rings + all sig-table entries owned by 50 +
        # both OS timer delta lists. Defaults off/unchanged.
        _r9 = {'ring': collections.deque(maxlen=120),
               'cnt': collections.Counter(), 'dumped': 0}
        def _r9_cur(u):
            b = rd(u, 0xd80abe93, 1)
            return b[0] if b else None
        _r9_pa = [None]
        def _r9_ent(u, sig):
            if _r9_pa[0] is None:
                _r9_pa[0] = xlate(u, 0xd80ac5ac)
            if _r9_pa[0] is not None:
                try:
                    ent = bytes(u.mem_read(_r9_pa[0] + sig * 0x18, 0x18))
                except Exception:
                    ent = rd(u, 0xd80ac5ac + sig * 0x18, 0x18)
            else:
                ent = rd(u, 0xd80ac5ac + sig * 0x18, 0x18)
            if len(ent) != 0x18: return None
            return (ent[0x10], ent[0x11], ent[0x12],
                    struct.unpack_from('<H', ent, 0x14)[0], ent.hex())
        def _r9_dump(u, why):
            if _r9['dumped']: return
            _r9['dumped'] = 1
            print(f"IDLE {approx[0]} RST9 DUMP {why} cur={_r9_cur(u)} "
                  f"counts={dict(_r9['cnt'])}", flush=True)
            for line in _r9['ring']:
                print(f"IDLE RST9 ring {line}", flush=True)
            for sig in range(0x12a):
                e = _r9_ent(u, sig)
                if e and e[0] == 50:
                    print(f"IDLE RST9 sigtab sig={sig:#x} owner=50 "
                          f"flags={e[1]:#x} state={e[2]} sig14={e[3]:#x} "
                          f"ent={e[4]}", flush=True)
            for nm, head in (('normal', 0xd80abebc), ('sleep', 0xd80abec0)):
                node = u32(u, head); seen = 0; cum = 0
                while node and node != 0xffffffff and seen < 64:
                    ent = rd(u, node, 0x18)
                    if len(ent) != 0x18: break
                    nxt, delta, period = struct.unpack_from('<III', ent, 4)
                    # entry: +0 ? +4 next? report raw + decoded fields
                    cum += struct.unpack_from('<I', ent, 8)[0]
                    print(f"IDLE RST9 timerlist {nm} node={node:#010x} "
                          f"cumdelta={cum} ent={ent.hex()} "
                          f"owner={ent[0x10]} flags={ent[0x11]:#x} "
                          f"state={ent[0x12]} "
                          f"sig={struct.unpack_from('<H', ent, 0x14)[0]:#x}",
                          flush=True)
                    node = struct.unpack_from('<I', ent, 0)[0]
                    if node == 0xffffffff: break
                    seen += 1
        def mk_r9(name):
            def h(u, address, size, data):
                r = [u.reg_read(x) for x in
                     (UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2,
                      UC_ARM_REG_R3, UC_ARM_REG_R4, UC_ARM_REG_SP,
                      UC_ARM_REG_LR)]
                cur = _r9_cur(u)
                if name == 'dist_ret':
                    ret = r[0]  # hook fires before mov r4,r0
                    _r9['cnt']['dist_ret'] += 1
                    if ret < 0x10000:
                        sig = ret - 0xc0
                        print(f"IDLE {approx[0]} RST9 dist_ret SMALL "
                              f"ret={ret:#x} sig={sig:#x} cur={cur} "
                              f"ent={_r9_ent(u, sig) if 0 <= sig < 0x12a else None}",
                              flush=True)
                        _r9['ring'].append(
                            f"{approx[0]} dist_ret ret={ret:#x} sig={sig:#x}")
                    elif approx[0] > 120000000:
                        _r9['ring'].append(
                            f"{approx[0]} dist_ret msg={ret:#010x} "
                            f"bytes={rd(u, ret, 16).hex()}")
                    return
                if name in ('sig_send', 'sig_send2', 'timer_arm_ed78a'):
                    sig = r[0] & 0x1ff
                    e = _r9_ent(u, sig) if sig < 0x12a else None
                    if e and e[0] == 50:
                        if (name == 'timer_arm_ed78a' and sig == 0x10e
                                and os.environ.get('REACT_DA')):
                            hs['react'].append(
                                (approx[0] + int(os.environ.get(
                                    'REACT_DA_DELAY', '100000')),
                                 bytes.fromhex('12007cda000400000000')))
                            print(f"IDLE {approx[0]} RST9 REACT_DA queued "
                                  f"da response", flush=True)
                        print(f"IDLE {approx[0]} RST9 {name} sig={sig:#x} "
                              f"owner=50 flags={e[1]:#x} state={e[2]} "
                              f"r1={r[1]:#x} cur={cur} lr={r[6]:#010x} "
                              f"ent={e[4]}", flush=True)
                    if approx[0] > 120000000:
                        _r9['ring'].append(
                        f"{approx[0]} {name} sig={sig:#x} "
                        f"owner={e[0] if e else None} r1={r[1]:#x} "
                        f"cur={cur} lr={r[6]:#010x}")
                    if len(_r9['ring']) > 120: pass
                    return
                if name == 'timer_deliver':
                    ent = rd(u, r[0], 0x18)
                    if len(ent) == 0x18:
                        sig = struct.unpack_from('<H', ent, 0x14)[0]
                        if ent[0x10] == 50:
                            print(f"IDLE {approx[0]} RST9 timer_deliver "
                                  f"entry={r[0]:#010x} sig={sig:#x} "
                                  f"owner=50 flags={ent[0x11]:#x} "
                                  f"state={ent[0x12]} cur={cur} "
                                  f"lr={r[6]:#010x} ent={ent.hex()}",
                                  flush=True)
                        if approx[0] > 120000000:
                            _r9['ring'].append(
                            f"{approx[0]} timer_deliver sig={sig:#x} "
                            f"owner={ent[0x10]} flags={ent[0x11]:#x} "
                            f"cur={cur} lr={r[6]:#010x}")
                    return
                if name == 'timer_arm_ebf24':
                    if approx[0] > 120000000:
                        _r9['ring'].append(
                        f"{approx[0]} ebf24 r0={r[0]:#x} r1={r[1]:#x} "
                        f"cur={cur} lr={r[6]:#010x}")
                    return
                if name == 'da_poll':
                    print(f"IDLE {approx[0]} RST9 da_poll cur={cur} "
                          f"lr={r[6]:#010x} flag={rd(u, 0xd800d10c, 4).hex()}",
                          flush=True)
                    return
                if name == 'isi_da':
                    m = rd(u, r[0], 16) if r[0] > 0x10000 else b''
                    if len(m) == 16 and m[3] == 0xda:
                        print(f"IDLE {approx[0]} RST9 isi_da cur={cur} "
                              f"lr={r[6]:#010x} msg={m.hex()} "
                              f"flag={rd(u, 0xd800d10c, 4).hex()}", flush=True)
                    return
                if name == 'hw_reset':
                    print(f"IDLE {approx[0]} RST9 hw_reset r0={r[0]} "
                          f"r1={r[1]:#x} cur={cur} sp={r[5]:#010x} "
                          f"lr={r[6]:#010x}", flush=True)
                    _r9_dump(u, 'hw_reset')
                    return
            return h
        for name, addr in [('dist_ret', 0xf04537cc),
                           ('sig_send', 0xf04ecd08),
                           ('sig_send2', 0xf04ed4ba),
                           ('timer_arm_ed78a', 0xf04ed78a),
                           ('timer_arm_ebf24', 0xf04ebf24),
                           ('timer_deliver', 0xf04eeeb0),
                           ('da_poll', 0xf04535ac),
                           ('isi_da', 0xf0453676),
                           ('hw_reset', 0xf029a208)]:
            uc.hook_add(UC_HOOK_CODE, mk_r9(name), begin=addr, end=addr + 1)

    if os.environ.get('SEC21_TRACE'):  # group21 SECURITY INTR3 audit
        # Fault pc=0x03070306 lr=f0177485: inside ST_KEYBOARD_STUCK_TEST
        # f0476afe -> f01773ba(0) -> f0177744 -> f0177454(sp), which
        # writes (index,3) pairs for key-state bytes ==3 at
        # d803c60a[20] into caller's saved-reg area; >=8 such bytes
        # overwrite saved LR with pairs 6/7 = 0x03070306. Trace test/
        # query/scan entries, key struct, GPIO input bank PA
        # 0x20031d88 (cols pins 0x27-0x2a = bits7-10, read f02a7c58),
        # and writers of the key struct. Defaults off/unchanged.
        # SEC21_KBD_IDLE=1 (labelled HW model, default off): keypad
        # column inputs idle high (no key pressed) -- set bits7-10
        # of PA 0x20031d88 before each matrix scan f0177492 and
        # before stuck-test query f01773ba.
        _s21 = {'cnt': collections.Counter(), 'wpc': collections.Counter()}
        def _s21_cur(u):
            b = rd(u, 0xd80abe93, 1)
            return b[0] if b else None
        def _s21_idle(u, why):
            if not os.environ.get('SEC21_KBD_IDLE'):
                return
            cur = struct.unpack('<I', u.mem_read(0x20031d88, 4))[0]
            u.mem_write(0x20031d88, struct.pack('<I', cur | 0x780))
            print(f"IDLE {approx[0]} SEC21 KBD_IDLE {why} "
                  f"d88 {cur:#x} -> {cur | 0x780:#x}", flush=True)
        def mk_s21(name):
            def h(u, address, size, data):
                _s21['cnt'][name] += 1
                if name in ('matrix_scan', 'kbd_query'):
                    _s21_idle(u, name)
                if _s21['cnt'][name] > 40 and approx[0] < 160000000:
                    return
                r = [u.reg_read(x) for x in (UC_ARM_REG_R0, UC_ARM_REG_R1,
                     UC_ARM_REG_R2, UC_ARM_REG_R3, UC_ARM_REG_R4,
                     UC_ARM_REG_SP, UC_ARM_REG_LR)]
                try:
                    d88 = struct.unpack('<I', u.mem_read(0x20031d88, 4))[0]
                except Exception:
                    d88 = None
                print(f"IDLE {approx[0]} SEC21 {name} x{_s21['cnt'][name]} "
                      f"cur={_s21_cur(u)} r0={r[0]:#x} r1={r[1]:#x} "
                      f"r2={r[2]:#x} r3={r[3]:#x} r4={r[4]:#x} "
                      f"sp={r[5]:#010x} lr={r[6]:#010x} d88={d88 and hex(d88)} "
                      f"key={rd(u, 0xd803c5f0, 0x40).hex()} "
                      f"spmem={rd(u, r[5], 32).hex()}", flush=True)
            return h
        for name, addr in [('kbd_test', 0xf0476afe),
                           ('kbd_query', 0xf01773ba),
                           ('stuck_check', 0xf0177744),
                           ('scan_read', 0xf0177454),
                           ('scan_read_ret', 0xf0177484),
                           ('flag_test', 0xf01773f2),
                           ('flag_set', 0xf01773e8),
                           ('matrix_scan', 0xf0177492),
                           ('matrix_scan_wrap', 0xf017756a),
                           ('kbd_init', 0xf0177408),
                           ('wrap_7320', 0xf0177320),
                           ('wrap_7340', 0xf0177340),
                           ('wrap_736a', 0xf017736a),
                           ('wrap_7392', 0xf0177392),
                           ('gpio_read', 0xf02a7c58),
                           ('gpio_drive', 0xf02a7bf2)]:
            uc.hook_add(UC_HOOK_CODE, mk_s21(name), begin=addr, end=addr + 1)
        def s21_write(u, access, addr, sz, val, d2):
            pc = u.reg_read(UC_ARM_REG_PC)
            _s21['wpc'][(pc, addr)] += 1
            if _s21['wpc'][(pc, addr)] > 3 and approx[0] < 160000000:
                return
            print(f"IDLE {approx[0]} SEC21 keywrite pa={addr:#x} sz={sz} "
                  f"val={val:#x} pc={pc:#010x} "
                  f"x{_s21['wpc'][(pc, addr)]} cur={_s21_cur(u)}",
                  flush=True)
        uc.hook_add(UC_HOOK_MEM_WRITE, s21_write,
                    begin=0x1803c5f0, end=0x1803c62f)

    if os.environ.get('RST12_TRACE'):  # hw_reset(12) / ST_SECURITY audit
        # Chain under test: ST_SECURITY_TEST f0477842 sends res08
        # payload 06 1b 00 09 (obj37->48), async state S=d80bb434
        # +1 (f049b5ae get / f049b5a8 set), resp ptr S+0x20
        # (f049b5a2 get / f049b59c set); pass iff resp[1]==0x1c and
        # resp[2]==1 else gate1 sev12. STServer 1a1a combine
        # f047689c acc==0xc -> ISI 15/01 mode8 f04754da -> MTC
        # acdc f044acdc -> c162(1,8) -> a408(0x64,0) -> c3be(8)
        # f0b7c3be -> hw_reset(12) f0b7c3e6. LCD idx8/CURRENT idx11
        # gate1 are sev10. Log those + res08 isi_send/disp with
        # stack ptrs + writes to S PA 0x181bb434..+0x28.
        # RST12_SEC_RESP1=1 (labelled model, default off): when the
        # res08 response 06 1c xx .. is sent obj48->37, set resp
        # byte2=1 in the msg buffer before delivery.
        # RST12_SEC_DATA_OK=1 (preferred labelled model, default
        # off): security-data read f03f2636 returns 1 = valid
        # security block (its f0401d52 RSA/PMM check: status1 +
        # word1, or -3). Handler f03f31c8 then sends short resp
        # 06 1c <f03f1cd2 integrity result> 00; guest computes
        # byte2 itself. Harness empty PMM instead returns 0 with
        # data ffffffff -> long resp byte2=0 -> gate1 sev12.
        # Exact PMM/RSA input unmodelled either way.
        _r12 = {'cnt': collections.Counter()}
        def _r12_cur(u):
            b = rd(u, 0xd80abe93, 1)
            return b[0] if b else None
        def mk_r12(name):
            def h(u, address, size, data):
                r = [u.reg_read(x) for x in (UC_ARM_REG_R0, UC_ARM_REG_R1,
                     UC_ARM_REG_R2, UC_ARM_REG_R3, UC_ARM_REG_R4,
                     UC_ARM_REG_R5, UC_ARM_REG_SP, UC_ARM_REG_LR)]
                cur = _r12_cur(u)
                if name in ('isi_send', 'disp_isi'):
                    mp = r[0]
                    m = rd(u, mp, 32) if mp > 0x10000 else b''
                    if len(m) < 12 or m[3] != 0x08:
                        return
                    if (name == 'isi_send' and os.environ.get('RST12_SEC_RESP1')
                            and m[6] == 0x37 and m[7] == 0x48
                            and m[8] == 0x06 and m[9] == 0x1c):
                        pa = xlate(u, mp + 10)
                        if pa is not None:
                            u.mem_write(pa, b'\x01')
                            print(f"IDLE {approx[0]} RST12 SEC_RESP1 "
                                  f"resp byte2 {m[10]:#x}->0x1 msg={m.hex()}",
                                  flush=True)
                            m = rd(u, mp, 32)
                    stk = rd(u, r[6], 256)
                    ptrs = [hex(struct.unpack_from('<I', stk, i)[0])
                            for i in range(0, len(stk) - 3, 4)
                            if 0xf0100000 <= struct.unpack_from('<I', stk, i)[0] < 0xf2000000]
                    print(f"IDLE {approx[0]} RST12 {name} cur={cur} "
                          f"r0={r[0]:#x} lr={r[7]:#010x} msg={m.hex()} "
                          f"ptrs={ptrs}", flush=True)
                    return
                _r12['cnt'][name] += 1
                if _r12['cnt'][name] > 60:
                    return
                S = rd(u, 0xd80bb434, 0x28)
                resp = u32(u, 0xd80bb454) if len(S) == 0x28 else None
                extra = (f" S={S.hex()} respptr={resp and hex(resp)} "
                         f"resp={rd(u, resp, 24).hex() if resp else ''} "
                         f"gates={rd(u, 0xd80bb494, 22).hex()}")
                print(f"IDLE {approx[0]} RST12 {name} x{_r12['cnt'][name]} "
                      f"cur={cur} r0={r[0]:#x} r1={r[1]:#x} r2={r[2]:#x} "
                      f"r3={r[3]:#x} r4={r[4]:#x} r5={r[5]:#x} "
                      f"sp={r[6]:#010x} lr={r[7]:#010x}{extra}", flush=True)
            return h
        for name, addr in [('sec_test', 0xf0477842),
                           ('sec_gate_pass', 0xf04778a6),
                           ('sec_gate_fail', 0xf04778aa),
                           ('lcd_gate', 0xf04794c8),
                           ('cur_gate', 0xf04769ac),
                           ('state_get', 0xf049b5ae),
                           ('state_set', 0xf049b5a8),
                           ('resp_get', 0xf049b5a2),
                           ('resp_set', 0xf049b59c),
                           ('combine', 0xf047689c),
                           ('send_1501_mode8', 0xf04754da),
                           ('acdc_1501', 0xf044acdc),
                           ('c162_trans', 0xf0b7c162),
                           ('a408_event', 0xf044a408),
                           ('c3be', 0xf0b7c3be),
                           ('hw_reset12_call', 0xf0b7c3e6),
                           ('isi_send', 0xf0455cd4),
                           ('disp_isi', 0xf04e8540),
                           ('sec_data_read', 0xf03f2636),
                           ('sec_integrity', 0xf03f1cd2),
                           ('sec_integrity_ret', 0xf03f1d38),
                           ('sec_resp_build', 0xf03f31c8)]:
            uc.hook_add(UC_HOOK_CODE, mk_r12(name), begin=addr, end=addr + 1)
        if os.environ.get('RST12_SEC_DATA_OK'):
            def r12_sec_ok(u, address, size, data):
                if u.reg_read(UC_ARM_REG_LR) != 0xf03f31d7:
                    return  # only ST_SECURITY resp builder f03f31c8
                print(f"IDLE {approx[0]} RST12 SEC_DATA_OK "
                      f"f03f2636 forced ret1 lr="
                      f"{u.reg_read(UC_ARM_REG_LR):#010x}", flush=True)
                u.reg_write(UC_ARM_REG_R0, 1)
                u.reg_write(UC_ARM_REG_PC, u.reg_read(UC_ARM_REG_LR))
            uc.hook_add(UC_HOOK_CODE, r12_sec_ok,
                        begin=0xf03f2636, end=0xf03f2637)
        def r12_write(u, access, addr, sz, val, d2):
            if approx[0] < 160000000:
                return
            pc = u.reg_read(UC_ARM_REG_PC)
            print(f"IDLE {approx[0]} RST12 S_write pa={addr:#x} "
                  f"off=+{addr - 0x181bb434:#x} sz={sz} val={val:#x} "
                  f"pc={pc:#010x} lr={u.reg_read(UC_ARM_REG_LR):#010x} "
                  f"cur={_r12_cur(u)}", flush=True)
        uc.hook_add(UC_HOOK_MEM_WRITE, r12_write,
                    begin=0x181bb434, end=0x181bb45b)

    if os.environ.get('SUA21_TRACE'):  # group21 startupApplication waiter
        # desc f1030a70, static instance d80e2200, handlers c004
        # f092a328 c012 f092ac42 (sm_event0 + lc_transition(self,2)
        # via veneer f0b13050->f04e6d68) c014 f092ac56 (event9)
        # 6611 f092ac6a (event4 iff self+0x79==0xc) 1a1a f092ac7e
        # (event0xd/0xa/1) c009 f092acd0 (events by id+self+0x79)
        # 7228/29/27 f092ad6a/adc0/ae00; subs {15c0,0810}.
        # State machine f092a5a6(self,event), exit f092a7de;
        # state get/set f0983182/f098316c on self+0x12, substate
        # self+0x79, complete path f092a798: state 0x1a/0x1b ->
        # set 0x11 + lc_transition(self,0) iff self+0x74==0.
        # Log handlers/sm/lc + cur23 sends/dispatches after
        # SUA21_FROM (default 165M). Defaults off/unchanged.
        _sua = {'from': int(os.environ.get('SUA21_FROM', '165000000')),
                'cnt': collections.Counter()}
        def _sua_cur(u):
            b = rd(u, 0xd80abe93, 1)
            return b[0] if b else None
        def mk_sua(name):
            def h(u, address, size, data):
                if approx[0] < _sua['from']:
                    return
                r = [u.reg_read(x) for x in (UC_ARM_REG_R0, UC_ARM_REG_R1,
                     UC_ARM_REG_R2, UC_ARM_REG_R3, UC_ARM_REG_SP,
                     UC_ARM_REG_LR)]
                cur = _sua_cur(u)
                if name in ('disp_isi', 'disp_local', 'disp_sig',
                            'isi_send', 'res_send', 'resource_send',
                            'timer_sig', 'sig_recv'):
                    if cur != 23:
                        return
                elif name == 'timer_arm':
                    if cur not in (23, 42):
                        return
                elif name in ('sig_send', 'sig_send2'):
                    sig = r[0] & 0x1ff
                    ent = rd(u, 0xd80ac5ac + sig * 0x18, 0x18)
                    owner = ent[0x10] if len(ent) == 0x18 else -1
                    if cur != 23 and owner != 23:
                        return
                elif name in ('state_get', 'state_set'):
                    if r[0] != 0xd80e2212:
                        return
                elif name == 'resolve':
                    if r[0] not in (0xd80e2200, 0xf1030a70):
                        return
                elif name == 'lc_transition':
                    if r[0] != 0xd80e2200 and cur != 23:
                        return
                k = (name, cur, r[5], r[0] if r[0] < 0x10000 else 0,
                     r[1] if r[1] < 0x10000 else 0)
                _sua['cnt'][k] += 1
                if _sua['cnt'][k] > 60:
                    return
                extra = f" self={rd(u, 0xd80e2200, 0x80).hex()}"
                if name.startswith('st_'):
                    extra += f" st={rd(u, 0xd80bb40c, 0xc8).hex()}"
                if name.startswith('sua_') or name == 'sm_event':
                    stk = rd(u, r[4], 0x28)
                    extra += f" stk={stk.hex()}"
                    if r[3] > 0x10000:
                        extra += f" r3mem={rd(u, r[3], 32).hex()}"
                elif name in ('disp_isi', 'disp_local', 'isi_send'):
                    if r[0] > 0x10000:
                        extra += f" msg={rd(u, r[0], 32).hex()}"
                elif name in ('res_send', 'resource_send'):
                    mp = r[2] if name == 'res_send' else r[1]
                    if mp > 0x10000:
                        extra += f" msg={rd(u, mp, 32).hex()}"
                elif name == 'resolve':
                    extra += f" msgid={r[1]:#x}"
                    if r[3] > 0x10000:
                        extra += f" msg={rd(u, r[3], 24).hex()}"
                print(f"IDLE {approx[0]} SUA21 {name} cur={cur} "
                      f"r0={r[0]:#x} r1={r[1]:#x} r2={r[2]:#x} "
                      f"r3={r[3]:#x} sp={r[4]:#010x} lr={r[5]:#010x} "
                      f"x{_sua['cnt'][k]}{extra}", flush=True)
            return h
        for name, addr in [('sua_c004', 0xf092a328),
                           ('sua_c012', 0xf092ac42),
                           ('sua_c014', 0xf092ac56),
                           ('sua_6611', 0xf092ac6a),
                           ('sua_1a1a', 0xf092ac7e),
                           ('sua_c009', 0xf092acd0),
                           ('sua_7228', 0xf092ad6a),
                           ('sua_7229', 0xf092adc0),
                           ('sua_7227', 0xf092ae00),
                           ('sm_event', 0xf092a5a6),
                           ('sm_exit', 0xf092a7de),
                           ('sm_complete', 0xf092a798),
                           ('lc_transition', 0xf04e6d68),
                           ('lc_reply', 0xf04e6c1a),
                           ('lc_cmd82', 0xf04e8100),
                           ('state_get', 0xf0983182),
                           ('state_set', 0xf098316c),
                           ('resolve', 0xf04e8f24),
                           ('disp_isi', 0xf04e8540),
                           ('disp_local', 0xf04ef89a),
                           ('disp_sig', 0xf04ebec8),
                           ('isi_send', 0xf0455cd4),
                           ('res_send', 0xf0b30a78),
                           ('resource_send', 0xf04edc7a),
                           ('sig_send', 0xf04ecd08),
                           ('sig_send2', 0xf04ed4ba),
                           ('sig_recv', 0xf04ee752),
                           ('timer_arm', 0xf04ebf24),
                           ('timer_sig', 0xf04ed78a),
                           ('st_c009', 0xf04746ea),
                           ('st_1a1a', 0xf0474d9e),
                           ('st_reply', 0xf04e8f76),
                           ('st_prof598a', 0xf047598a),
                           ('st_prof5cb6', 0xf0475cb6),
                           ('st_prof6698', 0xf0476698),
                           ('st_prof6386', 0xf0476386),
                           ('st_combine', 0xf047689c)]:
            uc.hook_add(UC_HOOK_CODE, mk_sua(name), begin=addr, end=addr + 1)

    if os.environ.get('SEC08_TRACE'):  # who should send 0810/15c0
        # Security desc f0ecbcf0: c009 f03efdba (msgid stack arg),
        # c004 f03ee4ff c012 f03ee813, subs {09ef,09ee}. Log sec
        # handler entries + any disp/bcast/deliver of res08 msg
        # 10/11/12, res15 c0, res09 ee/ef/ed + objsend payload
        # msgid 10/11/12 or lr in Security region + ressend res
        # 08/15/09, after SEC08_FROM (default 90M). Defaults off.
        _s8 = {'from': int(os.environ.get('SEC08_FROM', '90000000')),
               'cnt': collections.Counter()}
        def mk_s8(name):
            def h(u, address, size, data):
                if approx[0] < _s8['from']:
                    return
                r = [u.reg_read(x) for x in (UC_ARM_REG_R0, UC_ARM_REG_R1,
                     UC_ARM_REG_R2, UC_ARM_REG_R3, UC_ARM_REG_SP,
                     UC_ARM_REG_LR)]
                cur_b = rd(u, 0xd80abe93, 1)
                cur = cur_b[0] if cur_b else None
                extra = ''
                if name in ('disp_isi', 'bcast', 'deliver'):
                    mp = r[0] if name == 'disp_isi' else (
                        r[2] if name == 'bcast' else r[3])
                    m = rd(u, mp, 32) if mp > 0x10000 else b''
                    if len(m) < 10:
                        return
                    key = (m[3], m[9])
                    if key not in ((8, 0x10), (8, 0x11), (8, 0x12),
                                   (0x15, 0xc0), (9, 0xee), (9, 0xef),
                                   (9, 0xed), (8, 0x1b), (8, 0x1c)):
                        return
                    extra = f" msg={m.hex()}"
                elif name == 'objsend':
                    stk = rd(u, r[4], 8)
                    mp = (struct.unpack_from('<I', stk, 0)[0]
                          if len(stk) == 8 else 0)
                    m = rd(u, mp, 32) if mp > 0x10000 else b''
                    sec_lr = 0xf03e0000 <= r[5] < 0xf03f8000
                    if not sec_lr and not (len(m) > 1
                                           and m[1] in (0x10, 0x11, 0x12)):
                        return
                    extra = f" payload={m.hex()}"
                elif name == 'ressend':
                    if r[0] not in (8, 0x15, 9):
                        return
                    m = rd(u, r[2], 32) if r[2] > 0x10000 else b''
                    extra = f" payload={m.hex()}"
                elif name == 'sec_c009':
                    stk = rd(u, r[4], 8)
                    msgid = (struct.unpack_from('<I', stk, 0)[0]
                             if len(stk) == 8 else None)
                    m = rd(u, r[3], 32) if r[3] > 0x10000 else b''
                    extra = f" msgid={msgid and hex(msgid)} msg={m.hex()}"
                k = (name, cur, r[5])
                _s8['cnt'][k] += 1
                if _s8['cnt'][k] > 80:
                    return
                print(f"IDLE {approx[0]} SEC08 {name} cur={cur} "
                      f"r0={r[0]:#x} r1={r[1]:#x} r2={r[2]:#x} "
                      f"r3={r[3]:#x} sp={r[4]:#010x} lr={r[5]:#010x} "
                      f"x{_s8['cnt'][k]}{extra}", flush=True)
            return h
        for name, addr in [('sec_c009', 0xf03efdba),
                           ('sec_c004', 0xf03ee4ff),
                           ('sec_c012', 0xf03ee813),
                           ('disp_isi', 0xf04e8540),
                           ('bcast', 0xf04e78fe),
                           ('deliver', 0xf04e7800),
                           ('objsend', 0xf04e8f76),
                           ('ressend', 0xf0b30a78)]:
            uc.hook_add(UC_HOOK_CODE, mk_s8(name), begin=addr, end=addr + 1)


    if os.environ.get('GRP24_WAIT_TRACE'):  # group24 cmd84 waiter audit
        # Env-gated, defaults unchanged. Tracks grp_send/wait,
        # lc_cmd80/82/84 per CM, res10 cmd81/83/84.. ISI replies,
        # c012/c013 dispatch by object name, lc_transition
        # pending(2)/complete(0), per-task last activity, and
        # hw_reset/assert, at/after GRP24_WAIT_FROM (default
        # 214M, just before group24 cmd80). Summary in snapshot().
        _gw = {'from': int(os.environ.get('GRP24_WAIT_FROM',
                                          '214000000')),
               'ring': collections.deque(maxlen=300),
               'grp': [], 'lc': [], 'reply': [],
               'c012': {}, 'c013': {}, 'pending': {},
               'trans': [], 'task_last': {}, 'task_cnt': collections.Counter(),
               'isi_agg': {}, 'sig_agg': {}, 'last': {}}
        install.grp24wait = _gw
        def _gw_cur(u):
            b = rd(u, 0xd80abe93, 1)
            return b[0] if b else None
        def _gw_name(u, selfp):
            d = u32(u, selfp) if selfp and selfp > 0x10000 else None
            if d is None: return None, ''
            desc = selfp if d == selfp else d
            nm = ''
            if desc and BASE <= desc < BASE + len(MCUSW):
                np_ = u32(u, desc + 0x10)
                if np_ and BASE <= np_ < BASE + len(MCUSW):
                    nm = cstr(u, np_, 48)
            return desc, nm
        def _gw_cmname(u, cm):
            if not cm or cm <= 0x10000: return ''
            np_ = u32(u, cm + 0x10)
            return (cstr(u, np_, 48)
                    if np_ and BASE <= np_ < BASE + len(MCUSW) else '')
        def _gw_grpname(g):
            if not (isinstance(g, int) and 0 <= g < 26): return ''
            np_ = u32(uc, 0xf0ed41d0 + g * 4)
            return cstr(uc, np_, 32) if np_ else ''
        def mk_gw(name):
            def h(u, address, size, data):
                if approx[0] < _gw['from']:
                    return
                r = [u.reg_read(x) for x in
                     (UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2,
                      UC_ARM_REG_R3, UC_ARM_REG_SP, UC_ARM_REG_LR)]
                cur = _gw_cur(u)
                _gw['task_last'][cur] = approx[0]
                _gw['task_cnt'][cur] += 1
                _gw['last'][name] = approx[0]
                line = None
                if name in ('grp_create', 'grp_start', 'grp_stop',
                            'grp_send', 'grp_wait', 'grp_wait2'):
                    if name == 'grp_create':
                        gid = r[1]
                    else:
                        desc = u32(u, r[0] + 0x10) if r[0] > 0x10000 else None
                        gid = u32(u, desc) if desc else None
                    line = (f"{approx[0]} GW {name} group={gid} "
                            f"{_gw_grpname(gid)!r} r0={r[0]:#x} "
                            f"r1={r[1]:#x} r2={r[2]:#x} cur={cur} "
                            f"lr={r[5]:#010x}")
                    _gw['grp'].append(line)
                elif name in ('lc_cmd80', 'lc_cmd82', 'lc_cmd84'):
                    msg = rd(u, r[1], 64).hex() if r[1] > 0x10000 else ''
                    line = (f"{approx[0]} GW {name} cm={r[0]:#x} "
                            f"cmname={_gw_cmname(u, r[0])!r} cur={cur} "
                            f"lr={r[5]:#010x} msg={msg}")
                    _gw['lc'].append(line)
                elif name == 'resolve':
                    if r[1] not in (0xc012, 0xc013, 0x6501):
                        return
                    desc, nm = _gw_name(u, r[0])
                    key = (nm, desc)
                    rec = _gw['c012' if r[1] == 0xc012 else 'c013'].setdefault(
                        key, {'first': approx[0], 'last': approx[0],
                              'n': 0, 'cur': cur, 'self': r[0]})
                    rec['last'] = approx[0]; rec['n'] += 1
                    rec['cur'] = cur; rec['self'] = r[0]
                    line = (f"{approx[0]} GW resolve msgid={r[1]:#x} "
                            f"name={nm!r} desc={desc and hex(desc)} "
                            f"self={r[0]:#x} cur={cur} lr={r[5]:#010x} "
                            f"msg={rd(u, r[3], 24).hex() if r[3] > 0x10000 else ''}")
                elif name in ('lc_transition', 'lc_reply', 'lc_fail'):
                    desc, nm = _gw_name(u, r[0])
                    line = (f"{approx[0]} GW {name} self={r[0]:#x} "
                            f"name={nm!r} desc={desc and hex(desc)} "
                            f"r1={r[1]:#x} r2={r[2]:#x} cur={cur} "
                            f"lr={r[5]:#010x}")
                    _gw['trans'].append(line)
                    if name == 'lc_transition':
                        if r[1] == 2:
                            _gw['pending'][r[0]] = (approx[0], nm, desc, cur)
                        elif r[1] == 0:
                            _gw['pending'].pop(r[0], None)
                elif name in ('isi_send', 'res_send', 'resource_send',
                              'objsend', 'disp_isi'):
                    mp = r[0]
                    if name == 'resource_send': mp = r[1]
                    if name == 'res_send': mp = r[2]
                    msg = rd(u, mp, 32) if mp > 0x10000 else b''
                    if len(msg) < 12:
                        return
                    k = (name, msg[3], msg[6], msg[7], msg[9], cur, r[5])
                    agg = _gw['isi_agg'].setdefault(
                        k, {'first': approx[0], 'last': approx[0],
                            'n': 0, 'msg': msg.hex()})
                    agg['last'] = approx[0]; agg['n'] += 1
                    if msg[3] == 0x10 and msg[9] in (0x80, 0x81, 0x82,
                                                     0x83, 0x84, 0x85,
                                                     0x86, 0x87, 0x88):
                        line = (f"{approx[0]} GW {name} res10 "
                                f"recvobj={msg[6]:#x} sendobj={msg[7]:#x} "
                                f"trans={msg[8]:#x} cmd={msg[9]:#x} "
                                f"cur={cur} lr={r[5]:#010x} "
                                f"msg={msg.hex()}")
                        _gw['reply'].append(line)
                    else:
                        return
                elif name in ('sig_send', 'sig_send2', 'sig_recv',
                              'timer_arm', 'timer_sig', 'disp_local',
                              'disp_sig'):
                    k = (name, cur, r[0] if r[0] < 0x10000 else 0, r[5])
                    agg = _gw['sig_agg'].setdefault(
                        k, {'first': approx[0], 'last': approx[0], 'n': 0})
                    agg['last'] = approx[0]; agg['n'] += 1
                    return
                elif name in ('assert', 'hw_reset'):
                    line = (f"{approx[0]} GW {name} r0={r[0]:#x} "
                            f"cur={cur} sp={r[4]:#010x} lr={r[5]:#010x}")
                if line:
                    _gw['ring'].append(line)
                    print(f"IDLE {line}", flush=True)
            return h
        for _nm, _ad in [('grp_create', 0xf04633d8),
                         ('grp_start', 0xf046368a),
                         ('grp_stop', 0xf0463510),
                         ('grp_send', 0xf046335c),
                         ('grp_wait', 0xf046329c),
                         ('grp_wait2', 0xf04639b6),
                         ('lc_cmd80', 0xf04e824a),
                         ('lc_cmd82', 0xf04e8100),
                         ('lc_cmd84', 0xf04e8db0),
                         ('resolve', 0xf04e8f24),
                         ('lc_transition', 0xf04e6d68),
                         ('lc_reply', 0xf04e6d04),
                         ('lc_fail', 0xf04e6b22),
                         ('isi_send', 0xf0455cd4),
                         ('res_send', 0xf0b30a78),
                         ('resource_send', 0xf04edc7a),
                         ('objsend', 0xf04e8f76),
                         ('disp_isi', 0xf04e8540),
                         ('disp_local', 0xf04ef89a),
                         ('disp_sig', 0xf04ebec8),
                         ('sig_send', 0xf04ecd08),
                         ('sig_send2', 0xf04ed4ba),
                         ('sig_recv', 0xf04ee752),
                         ('timer_arm', 0xf04ebf24),
                         ('timer_sig', 0xf04ed78a),
                         ('assert', 0xf04cef32),
                         ('hw_reset', 0xf029a208)]:
            uc.hook_add(UC_HOOK_CODE, mk_gw(_nm), begin=_ad, end=_ad + 1)

    if os.environ.get('GRP24_TRACE'):  # group24 NORMAL_UI assert audit
        # Assert lr f075082d: fn f07507f0 (DRM/Rights area, sem
        # 0x3b, global d80da23c) calls f03f297a(buf d8012f98,
        # len0x10, id0xf, sub1, outlen ptr) and asserts ret>=0x10.
        # Ring-record lifecycle/dispatch/ISI/resource/signal
        # events after GRP24_FROM (default 200M), dump ring +
        # full regs/stack/cur on assert f04cef32 / hw_reset
        # f029a208. Defaults off/unchanged.
        _g24 = {'from': int(os.environ.get('GRP24_FROM', '200000000')),
                'ring': collections.deque(maxlen=400),
                'cnt': collections.Counter(), 'dumped': 0}
        def _g24_cur(u):
            b = rd(u, 0xd80abe93, 1)
            return b[0] if b else None
        def _g24_name(u, selfp):
            d = u32(u, selfp) if selfp and selfp > 0x10000 else None
            if d is None: return None, ''
            desc = selfp if d == selfp else d
            nm = ''
            if desc and BASE <= desc < BASE + len(MCUSW):
                np_ = u32(u, desc + 0x10)
                if np_ and BASE <= np_ < BASE + len(MCUSW):
                    nm = cstr(u, np_, 48)
            return desc, nm
        def mk_g24(name):
            def h(u, address, size, data):
                if approx[0] < _g24['from']:
                    return
                r = [u.reg_read(x) for x in
                     (UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2,
                      UC_ARM_REG_R3, UC_ARM_REG_R4, UC_ARM_REG_R5,
                      UC_ARM_REG_R6, UC_ARM_REG_R7, UC_ARM_REG_SP,
                      UC_ARM_REG_LR)]
                cur = _g24_cur(u)
                extra = ''
                if name == 'resolve':
                    if r[1] not in (0xc003, 0xc004, 0xc012, 0xc013,
                                    0xc009, 0x1a1a, 0x6501):
                        return
                    desc, nm = _g24_name(u, r[0])
                    extra = (f" desc={desc and hex(desc)} name={nm!r} "
                             f"msgid={r[1]:#x} msg="
                             f"{rd(u, r[3], 24).hex() if r[3] > 0x10000 else ''}")
                elif name in ('disp_isi', 'disp_local', 'isi_send'):
                    if r[0] > 0x10000:
                        extra = f" msg={rd(u, r[0], 32).hex()}"
                elif name in ('res_send', 'resource_send', 'objsend'):
                    mp = r[2] if name != 'resource_send' else r[1]
                    if mp > 0x10000:
                        extra = f" msg={rd(u, mp, 32).hex()}"
                elif name.startswith('lc_cmd') or name == 'grp_send':
                    mp = r[1] if name.startswith('lc_cmd') else 0
                    if mp and mp > 0x10000:
                        extra = f" msg={rd(u, mp, 48).hex()}"
                elif name in ('pacrypt_lookup_ret', 'pacrypt_postgate',
                              'pacrypt_gate'):
                    extra = (f" stk={rd(u, r[8], 64).hex()} "
                             f"resp={rd(u, r[8] + 0x10, 32).hex()}")
                elif name in ('drm_init', 'pmm_read', 'pmm_svc',
                              'pmm_ret', 'assert', 'hw_reset'):
                    extra = (f" stk={rd(u, r[8], 64).hex()} "
                             f"drmglob={rd(u, 0xd80da23c, 32).hex()} "
                             f"keybuf={rd(u, 0xd8012f98, 32).hex()}")
                line = (f"{approx[0]} GRP24 {name} cur={cur} "
                        f"r0={r[0]:#x} r1={r[1]:#x} r2={r[2]:#x} "
                        f"r3={r[3]:#x} r4={r[4]:#x} r5={r[5]:#x} "
                        f"r6={r[6]:#x} r7={r[7]:#x} sp={r[8]:#010x} "
                        f"lr={r[9]:#010x}{extra}")
                _g24['ring'].append(line)
                k = (name, cur, r[9],
                     r[0] if r[0] < 0x10000 else 0,
                     r[1] if r[1] < 0x10000 else 0)
                _g24['cnt'][k] += 1
                loud = name in ('grp_create', 'grp_start', 'grp_send',
                                'grp_wait', 'lc_cmd80', 'lc_cmd82',
                                'lc_cmd84', 'drm_init', 'pmm_read',
                                'pmm_svc', 'pmm_ret', 'assert',
                                'hw_reset', 'resolve',
                                'pacrypt_lookup', 'pacrypt_lookup_ret',
                                'pacrypt_postgate', 'pacrypt_gate')
                if loud and _g24['cnt'][k] <= 200:
                    print(f"IDLE {line} x{_g24['cnt'][k]}", flush=True)
                if name in ('assert', 'hw_reset') and not _g24['dumped']:
                    _g24['dumped'] = 1
                    print(f"IDLE {approx[0]} GRP24 DUMP cpsr="
                          f"{u.reg_read(UC_ARM_REG_CPSR):#010x} "
                          f"mtcctrl={rd(u, 0xd80aab10, 0x28).hex()}",
                          flush=True)
                    for g in range(26):
                        inst = u32(u, 0xd80aab10 + 0x28 + g * 4)
                        if inst:
                            print(f"IDLE GRP24 group{g} inst={inst:#x} "
                                  f"head={rd(u, inst, 0x20).hex()}",
                                  flush=True)
                    for ln in _g24['ring']:
                        print(f"IDLE GRP24 ring {ln}", flush=True)
            return h
        for name, addr in [('grp_create', 0xf04633d8),
                           ('grp_start', 0xf046368a),
                           ('grp_send', 0xf046335c),
                           ('grp_wait', 0xf046329c),
                           ('lc_cmd80', 0xf04e824a),
                           ('lc_cmd82', 0xf04e8100),
                           ('lc_cmd84', 0xf04e8db0),
                           ('resolve', 0xf04e8f24),
                           ('disp_isi', 0xf04e8540),
                           ('disp_local', 0xf04ef89a),
                           ('disp_sig', 0xf04ebec8),
                           ('isi_send', 0xf0455cd4),
                           ('res_send', 0xf0b30a78),
                           ('resource_send', 0xf04edc7a),
                           ('objsend', 0xf04e8f76),
                           ('sig_send', 0xf04ecd08),
                           ('sig_send2', 0xf04ed4ba),
                           ('sig_recv', 0xf04ee752),
                           ('timer_arm', 0xf04ebf24),
                           ('timer_sig', 0xf04ed78a),
                           ('drm_init', 0xf07507f0),
                           ('pmm_read', 0xf03f297a),
                           ('pmm_svc', 0xf0401bb2),
                           ('pacrypt_lookup', 0xf040166c),
                           ('pacrypt_lookup_ret', 0xf0401bda),
                           ('pacrypt_postgate', 0xf0401c36),
                           ('pmm_ret', 0xf0750824),
                           ('assert', 0xf04cef32),
                           ('hw_reset', 0xf029a208)]:
            uc.hook_add(UC_HOOK_CODE, mk_g24(name), begin=addr, end=addr + 1)
        def g24_gate(u, address, size, data):
            # PA_CRYPT secure gate (boot.py hook_gate returns r0=1
            # only, writes nothing). Service r1=0x1f from
            # f0401bb2: stack[0]=phys req struct, stack[4]=phys
            # resp struct {status, outbuf_phys, length, ...}.
            # PA_CRYPT_FIX=1 (labelled model, default off): write
            # resp status=1 length=0x10 and zero 16B key at
            # outbuf_phys, as a real secure side would fill them.
            # 2026-12-20 test fix: r1=0x1f is the generic secure
            # gate service, NOT PA_CRYPT-specific -- early callers
            # (lr f04015e7 at 6.1M, f0401a83 at 9.53M) have no
            # req/resp stack, and writing stack[4]=1 as resp_pa
            # raised UcError WRITE_UNMAPPED at 9533841. Only the
            # f0401bb2 wrapper gate call (blx f0401c34, return
            # lr=f0401c37, resp VA sp+0x10) has this layout, and
            # only at/after GRP24_FROM so the baseline trajectory
            # is untouched before group24.
            if approx[0] < _g24['from']:
                return
            if u.reg_read(UC_ARM_REG_R1) != 0x1f:
                return
            if u.reg_read(UC_ARM_REG_LR) != 0xf0401c37:
                return
            sp = u.reg_read(UC_ARM_REG_SP)
            stk = rd(u, sp, 8)
            req_pa, resp_pa = (struct.unpack('<2I', stk)
                               if len(stk) == 8 else (0, 0))
            try:
                resp = bytes(u.mem_read(resp_pa, 16)) if resp_pa else b''
                req = bytes(u.mem_read(req_pa, 32)) if req_pa else b''
            except Exception:
                resp = req = b''
            print(f"IDLE {approx[0]} GRP24 pacrypt_gate "
                  f"pc={address:#010x} r0={u.reg_read(UC_ARM_REG_R0):#x} "
                  f"r2={u.reg_read(UC_ARM_REG_R2):#x} "
                  f"lr={u.reg_read(UC_ARM_REG_LR):#010x} "
                  f"cur={_g24_cur(u)} req_pa={req_pa:#x} req={req.hex()} "
                  f"resp_pa={resp_pa:#x} resp={resp.hex()} "
                  f"fix={bool(os.environ.get('PA_CRYPT_FIX'))}",
                  flush=True)
            if os.environ.get('PA_CRYPT_FIX') and \
                    0x18000000 <= resp_pa < 0x1a000000:
                # resp struct {status, alloc_pa, size}: f03f297a
                # copies *outptr=alloc VA on success and caller
                # memcpy(dst, alloc, 0x10); req data area the
                # secure side fills is alloc+0x20 (req+0xc), so
                # write the modelled zero key there AND at alloc
                # base is wrong (alloc header) -- alloc+0x20 only
                # would leave memcpy reading the stale header, so
                # also mirror at alloc+0x20.. and set resp size.
                # NOTE 2026-12-20 re-decode: caller memcpy source
                # is alloc base, length 0x10, so the 16 key bytes
                # must land at alloc base for the guest to use
                # them; alloc header words are not read again
                # before free (disp_local). Keep base write.
                out_pa = (struct.unpack_from('<I', resp, 4)[0]
                          if len(resp) == 16 else 0)
                u.mem_write(resp_pa, struct.pack('<I', 1))
                u.mem_write(resp_pa + 8, struct.pack('<I', 0x10))
                if 0x18000000 <= out_pa < 0x1a000000:
                    u.mem_write(out_pa, b'\0' * 16)
                    u.mem_write(out_pa + 0x20, b'\0' * 16)
                print(f"IDLE {approx[0]} GRP24 PA_CRYPT_FIX wrote "
                      f"resp_pa={resp_pa:#x} status=1 len=0x10 "
                      f"out_pa={out_pa:#x} key16=zero@base+0x20",
                      flush=True)
        uc.hook_add(UC_HOOK_CODE, g24_gate,
                    begin=0xffff0400, end=0xffff0fff)
        if os.environ.get('PA_CRYPT_FIX'):
            # Dynamic failure mode (2026-12-20): lookup f040166c
            # ("PA_CRYPT") returns 0 at f0401bda (r6=0), wrapper
            # f0401bb2 returns -1, gate never reached. Labelled
            # model: PA_CRYPT registered in secure table, lookup
            # returns table-base handle 0x18006438 (observed r1);
            # gate hook above then fills resp status/len/key.
            def g24_lookup_fix(u, address, size, data):
                # At/after GRP24_FROM only, as gate hook above.
                if approx[0] < _g24['from']:
                    return
                if u.reg_read(UC_ARM_REG_R6) != 0:
                    return
                print(f"IDLE {approx[0]} GRP24 PA_CRYPT_FIX lookup "
                      f"r6 0->0x18006438 cur={_g24_cur(u)}", flush=True)
                u.reg_write(UC_ARM_REG_R6, 0x18006438)
                # 2026-12-20: f0401bd8 movs r6,r0 set Z (r0=0);
                # changing r6 alone leaves Z=1 so beq f0401bda
                # still branches to return -1 (observed
                # 224642798, assert unchanged). Clear N/Z as
                # movs r6,#0x18006438 would.
                u.reg_write(UC_ARM_REG_CPSR,
                            u.reg_read(UC_ARM_REG_CPSR)
                            & ~0xc0000000)
            uc.hook_add(UC_HOOK_CODE, g24_lookup_fix,
                        begin=0xf0401bda, end=0xf0401bdb)

    if os.environ.get('RES_TRACE'):  # resource type0xfa id1 fill audit
        # aa9ea(type,id,out)/aa81e(type,id,off,len,dest) build a
        # struct {+0 dest,+4 type u16,+6 type_idx,+8 id u16,
        # +0xa kind,+0xb sub,+0xc chunk hdr,+0x14 len}; f03046d2
        # maps type->type_idx via u16 table d805b628; f019ca40 ->
        # f019c49e: idx=u16[d805b912+type_idx*2]+id,
        # kind=[d805b9e4+idx], sub=[d805d54e+idx]. kind2 copy
        # f019cb12 from registered entry d805b268+sub*0x1c
        # {+0 src,+0x10 size}; kind8/9 chunked f019cb56 via
        # f019d6c0(type_idx,id) handle + f03049de copies.
        # Size: kind2 f019ccda, kind8/9 f019ccec. Registration
        # f019c4bc/f019c538. Log fa ids in RES_IDS (default
        # 1,3,4) at/after RES_FROM. Defaults off/unchanged.
        _rs = {'from': int(os.environ.get('RES_FROM', '0')),
               'ids': {int(x) for x in
                       os.environ.get('RES_IDS', '1,3,4').split(',')
                       if x},
               'cnt': collections.Counter()}
        def _rs_struct(u, p):
            b = rd(u, p, 0x18) if p and p > 0x10000 else b''
            if len(b) < 0x18:
                return None
            return {'raw': b.hex(),
                    'dest': struct.unpack_from('<I', b, 0)[0],
                    'type': struct.unpack_from('<H', b, 4)[0],
                    'tidx': struct.unpack_from('<H', b, 6)[0],
                    'id': struct.unpack_from('<H', b, 8)[0],
                    'kind': b[0xa], 'sub': b[0xb],
                    'len': struct.unpack_from('<I', b, 0x14)[0]}
        def _rs_want(s):
            return (s and s['type'] == 0xfa and s['id'] in _rs['ids']
                    and approx[0] >= _rs['from'])
        def _rs_tables(u, tidx, rid):
            base_b = rd(u, 0xd805b912 + tidx * 2, 2)
            if len(base_b) < 2:
                return ''
            base = struct.unpack('<H', base_b)[0]
            out = []
            for i in range(0, 7):
                k = rd(u, 0xd805b9e4 + base + i, 1)
                sb = rd(u, 0xd805d54e + base + i, 1)
                out.append(f"id{i}:k{k.hex()}/s{sb.hex()}")
            return f"tidx={tidx} base={base} " + ' '.join(out)
        def _rs_hook(name):
            def h(u, address, size, data):
                if approx[0] < _rs['from']:
                    return
                r = [u.reg_read(x) for x in
                     (UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2,
                      UC_ARM_REG_R3, UC_ARM_REG_R5, UC_ARM_REG_SP,
                      UC_ARM_REG_LR, UC_ARM_REG_R7)]
                if name in ('aa9ea', 'aa81e'):
                    if r[0] != 0xfa or r[1] not in _rs['ids']:
                        return
                    stk = u32(u, r[5])
                    if name == 'aa81e' and r[1] == 1:
                        _rs['pend'] = stk
                    tidx_b = rd(u, 0xd805b628 + 0xfa * 2, 2)
                    tidx = (struct.unpack('<H', tidx_b)[0]
                            if len(tidx_b) == 2 else -1)
                    print(f"IDLE {approx[0]} RES {name} type={r[0]:#x} "
                          f"id={r[1]} r2={r[2]:#x} r3={r[3]:#x} "
                          f"stack={stk and hex(stk)} sp={r[5]:#010x} "
                          f"lr={r[6]:#010x} "
                          f"{_rs_tables(u, tidx, r[1])}", flush=True)
                    return
                if name in ('aa81e_ret', 'aa9ea_ret', 'cb12_ret',
                            'cb56_ret', 'ccec_ret', 'd6c0_ret'):
                    # only near a recent fa load: gate by counter
                    if not _rs.get('active'):
                        return
                    if approx[0] - _rs['active'] > 200000:
                        return
                    print(f"IDLE {approx[0]} RES {name} pc={address:#x} "
                          f"r0={r[0]:#x} lr={r[6]:#010x}", flush=True)
                    if name == 'aa81e_ret' and _rs.get('pend') and \
                            os.environ.get('RES_RESTORE_ID1'):
                        # Labelled probe (default off): snapshot the
                        # last valid fa/id1 0x808 fill; if a later
                        # fill returns empty (first byte 0), restore
                        # snapshot into dest to test downstream.
                        _dest = _rs.pop('pend'); _buf = b''
                        _va = _dest
                        while len(_buf) < 0x808:
                            _pa = xlate(u, _va)
                            if _pa is None: break
                            _n = min(0x808 - len(_buf), 0x1000 - (_va & 0xfff))
                            _buf += bytes(u.mem_read(_pa, _n)); _va += _n
                        _nz = sum(1 for c in _buf if c)
                        print(f"IDLE {approx[0]} RES_RESTORE check "
                              f"dest={_dest:#010x} nz={_nz}/2056 "
                              f"first={_buf[:16].hex()} "
                              f"snap={'yes' if _rs.get('snap') else 'no'}",
                              flush=True)
                        if len(_buf) == 0x808 and _buf[0] == 0x53 and _nz > 500:
                            _rs['snap'] = _buf
                        elif _buf[:1] == b'\0' and _rs.get('snap'):
                            _va = _dest; _off = 0
                            while _off < 0x808:
                                _pa = xlate(u, _va)
                                _n = min(0x808 - _off, 0x1000 - (_va & 0xfff))
                                u.mem_write(_pa, _rs['snap'][_off:_off+_n])
                                _va += _n; _off += _n
                            print(f"IDLE {approx[0]} RES_RESTORE restored "
                                  f"snapshot into dest={_dest:#010x}",
                                  flush=True)
                    return
                if name == 'copy49de':
                    if not _rs.get('active'):
                        return
                    if approx[0] - _rs['active'] > 200000:
                        return
                    if not (0xf019cb00 <= r[6] < 0xf019ce00):
                        return
                    _sb = rd(u, r[1], min(r[2], 0x1000))
                    print(f"IDLE {approx[0]} RES copy49de "
                          f"dest={r[0]:#010x} src={r[1]:#010x} "
                          f"src_pa={xlate(u, r[1]) and hex(xlate(u, r[1]))} "
                          f"len={r[2]:#x} lr={r[6]:#010x} "
                          f"src_nonzero={sum(1 for c in _sb if c)}/{len(_sb)} "
                          f"nz_off={[hex(i) for i,c in enumerate(_sb) if c][:40]} "
                          f"src_raw={rd(u, r[1], 32).hex()} "
                          f"hdr_raw={rd(u, r[1] - 0x10, 16).hex()}",
                          flush=True)
                    return
                if name == 'd6c0':
                    if not _rs.get('active'):
                        return
                    if approx[0] - _rs['active'] > 200000:
                        return
                    print(f"IDLE {approx[0]} RES d6c0 tidx={r[0]} "
                          f"id={r[1]} lr={r[6]:#010x}", flush=True)
                    return
                # struct-based hooks
                p = r[4] if name == 'ca40_kind' else r[0]
                if name == 'hdr_done_cb':
                    p = r[7]
                if name == 'hdr_done_cd':
                    p = r[0] - 0xc
                if name == 'hdr49c0':
                    p = r[0] - 0xc
                s = _rs_struct(u, p)
                if not _rs_want(s):
                    return
                _rs['active'] = approx[0]
                extra = ''
                if name == 'ca40_kind' and s['kind'] == 2:
                    ent = 0xd805b268 + s['sub'] * 0x1c
                    extra = (f" entry@{ent:#x}="
                             f"{rd(u, ent, 0x1c).hex()}")
                if name in ('reg_c4bc', 'reg_c538'):
                    extra = (f" r1={r[1]:#x} r2={r[2]:#x} "
                             f"stack={u32(u, r[5]) and hex(u32(u, r[5]))}")
                print(f"IDLE {approx[0]} RES {name} struct@{p:#010x} "
                      f"{s} r1={r[1]:#x} lr={r[6]:#010x}{extra}",
                      flush=True)
            return h
        for _nm, _ad in [('aa9ea', 0xf04aa9ea), ('aa81e', 0xf04aa81e),
                         ('aa81e_ret', 0xf04aa838),
                         ('aa9ea_ret', 0xf04aaa36),
                         ('ca40', 0xf019ca40),
                         ('ca40_kind', 0xf019ca5a),
                         ('cb12', 0xf019cb12), ('cb56', 0xf019cb56),
                         ('ccda', 0xf019ccda), ('ccec', 0xf019ccec),
                         ('cb12_ret', 0xf019cb52),
                         ('cb12_ret', 0xf019cb38),
                         ('cb56_ret', 0xf019ccd4),
                         ('ccec_ret', 0xf019cd76),
                         ('d6c0', 0xf019d6c0),
                         ('d6c0_ret', 0xf019cb6c),
                         ('d6c0_ret', 0xf019ccf6),
                         ('hdr49c0', 0xf03049c0),
                         ('copy49de', 0xf03049de),
                         ('reg_c4bc', 0xf019c4bc),
                         ('reg_c538', 0xf019c538),
                         ('hdr_done_cb', 0xf019cb8c),
                         ('hdr_done_cd', 0xf019cd16),
                         ('wb_4c76', 0xf0304c76),
                         ('evict_d714', 0xf019d714)]:
            uc.hook_add(UC_HOOK_CODE, _rs_hook(_nm),
                        begin=_ad, end=_ad + 1)

    if os.environ.get('MENU_TRACE'):  # MenuServer c012 INTR4 audit
        # Crash pc=f0694284: caller f0694234(flag r6=0x80/8) loads
        # resources [d80d8534+0x74]/[+0x70] via f069004e, copies
        # entry key 0x636 via f06904d0(base,key,&sp10,&sp8), then
        # per id ldrh[[sp10]+6+r4*2] (count byte [sp10]+3) calls
        # f068ffc0([sp14],id,&sp0c,&sp4,stack=&sp8) and derefs
        # [sp0c]+3 unchecked. f068ffc0 not-found path f068ffee
        # writes *out_entry=0,*out_type=5,*out_off=0, so a missing
        # id faults at ldrb [r0,#3]. Log entry/return of both
        # lookups (args, out-mem before/after), caller loop, the
        # resource-loader f069004e + f04aa9ea/f04aa81e, and OSLOG
        # lines mentioning menu/predef/xml. MENU_FIX=1 (labelled
        # model, default off): at the two deref sites, if
        # [sp+0xc]==0 point it at a dummy struct byte3=0x80
        # (bit7 set + bit4 clear = skip in both flag branches).
        # Defaults off/unchanged.
        _mn = {'from': int(os.environ.get('MENU_FROM', '214000000')),
               'cnt': collections.Counter(), 'frames': {}}
        def _mn_cur(u):
            b = rd(u, 0xd80abe93, 1)
            return b[0] if b else None
        def _mn_walk(u, base, kind):
            out = []
            p = base
            for _ in range(80):
                b = rd(u, p, 16) if p and p > 0x10000 else b''
                if len(b) < 8:
                    out.append(f"@{p:#x} unreadable"); break
                eid, typ, flg, sz = (struct.unpack_from('<H', b, 0)[0],
                                     b[2], b[3],
                                     struct.unpack_from('<H', b, 4)[0])
                out.append(f"@{p:#x} id={eid:#x} type={typ} "
                           f"byte3={flg:#x} sz4={sz:#x} "
                           f"w6={struct.unpack_from('<H', b, 6)[0]:#x} "
                           f"raw={b.hex()}")
                if eid == 0:
                    break
                if kind == '04d0':
                    if sz == 0: break
                    p += sz
                else:  # ffc0 advance rule
                    if typ == 1: p += 0xc
                    elif typ in (2, 3):
                        if sz == 0: break
                        p += sz
                    elif typ == 4: p += 8
                    else:
                        out.append("  (terminator/invalid type)")
                        break
            return out
        def _mn_entry(name, frame_sz):
            def h(u, address, size, data):
                if approx[0] < _mn['from']:
                    return
                r = [u.reg_read(x) for x in
                     (UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2,
                      UC_ARM_REG_R3, UC_ARM_REG_SP, UC_ARM_REG_LR)]
                stk = u32(u, r[4]) if name == 'ffc0' else None
                outs = [r[2], r[3]] + ([stk] if stk else [])
                before = {hex(o): (u32(u, o) if o else None)
                          for o in outs}
                _mn['frames'][(name, r[4] - frame_sz)] = {
                    'approx': approx[0], 'args': r, 'outs': outs,
                    'before': before}
                _mn['cnt'][name + '_entry'] += 1
                if _mn['cnt'][name + '_entry'] <= 600 or r[5] in (0xf0694267, 0xf069427f):
                    print(f"IDLE {approx[0]} MENU {name}_entry "
                          f"cur={_mn_cur(u)} r0={r[0]:#x} r1={r[1]:#x} "
                          f"r2={r[2]:#x} r3={r[3]:#x} "
                          f"stack_arg={stk and hex(stk)} "
                          f"sp={r[4]:#010x} lr={r[5]:#010x} "
                          f"out_before={ {k: (v and hex(v)) for k, v in before.items()} } "
                          f"base_raw={rd(u, r[0], 32).hex() if r[0] > 0x10000 else ''}",
                          flush=True)
                if r[5] in (0xf0694267, 0xf069427f):
                    for ln in _mn_walk(u, r[0], name):
                        print(f"IDLE {approx[0]} MENU {name}_walk {ln}",
                              flush=True)
            return h
        def _mn_ret(name):
            def h(u, address, size, data):
                if approx[0] < _mn['from']:
                    return
                sp = u.reg_read(UC_ARM_REG_SP)
                fr = _mn['frames'].pop((name, sp), None)
                _mn['cnt'][name + '_ret'] += 1
                if _mn['cnt'][name + '_ret'] > 600 and not (fr and fr['args'][5] in (0xf0694267, 0xf069427f)):
                    return
                if fr is None:
                    print(f"IDLE {approx[0]} MENU {name}_ret pc={address:#x} "
                          f"sp={sp:#010x} (no frame) "
                          f"r0={u.reg_read(UC_ARM_REG_R0):#x}", flush=True)
                    return
                after = {}
                for o in fr['outs']:
                    v = u32(u, o) if o else None
                    after[hex(o)] = v and hex(v)
                    if v and v > 0x10000:
                        after[hex(o) + '_raw'] = rd(u, v, 24).hex()
                print(f"IDLE {approx[0]} MENU {name}_ret pc={address:#x} "
                      f"entry_approx={fr['approx']} "
                      f"args={[hex(x) for x in fr['args']]} "
                      f"r0={u.reg_read(UC_ARM_REG_R0):#x} "
                      f"out_after={after}", flush=True)
            return h
        uc.hook_add(UC_HOOK_CODE, _mn_entry('ffc0', 0x14),
                    begin=0xf068ffc0, end=0xf068ffc1)
        uc.hook_add(UC_HOOK_CODE, _mn_entry('04d0', 0x10),
                    begin=0xf06904d0, end=0xf06904d1)
        for a in (0xf068fff8, 0xf069004c):
            uc.hook_add(UC_HOOK_CODE, _mn_ret('ffc0'), begin=a, end=a + 1)
        for a in (0xf0690510, 0xf0690518):
            uc.hook_add(UC_HOOK_CODE, _mn_ret('04d0'), begin=a, end=a + 1)
        def _mn_caller(u, address, size, data):
            if approx[0] < _mn['from']:
                return
            sp = u.reg_read(UC_ARM_REG_SP)
            if address == 0xf0694234:
                print(f"IDLE {approx[0]} MENU caller_entry "
                      f"flag_r0={u.reg_read(UC_ARM_REG_R0):#x} "
                      f"cur={_mn_cur(u)} sp={sp:#010x} "
                      f"lr={u.reg_read(UC_ARM_REG_LR):#010x} "
                      f"glob_d80d8534={rd(u, 0xd80d8534, 0x80).hex()}",
                      flush=True)
            elif address == 0xf069426a:  # loop head
                r4 = u.reg_read(UC_ARM_REG_R4)
                r6 = u.reg_read(UC_ARM_REG_R6)
                loc = {o: u32(u, sp + o) for o in
                       (4, 8, 0xc, 0x10, 0x14, 0x18)}
                base = loc[0x10]
                idb = rd(u, base + 6 + r4 * 2, 2) if base else b''
                eid = struct.unpack('<H', idb)[0] if len(idb) == 2 else None
                cntb = rd(u, base + 3, 1) if base else b''
                print(f"IDLE {approx[0]} MENU loop r4={r4} r6={r6:#x} "
                      f"sp={sp:#010x} locals="
                      f"{ {hex(k): (v and hex(v)) for k, v in loc.items()} } "
                      f"count_byte3={cntb.hex()} next_id={eid and hex(eid)} "
                      f"list_raw={rd(u, base, 40).hex() if base else ''}",
                      flush=True)
            else:  # continuations after 04d0 / ffc0
                loc = {o: u32(u, sp + o) for o in
                       (4, 8, 0xc, 0x10, 0x14, 0x18)}
                print(f"IDLE {approx[0]} MENU cont pc={address:#x} "
                      f"r4={u.reg_read(UC_ARM_REG_R4)} "
                      f"r6={u.reg_read(UC_ARM_REG_R6):#x} "
                      f"r0={u.reg_read(UC_ARM_REG_R0):#x} sp={sp:#010x} "
                      f"locals={ {hex(k): (v and hex(v)) for k, v in loc.items()} }",
                      flush=True)
        for a in (0xf0694234, 0xf069426a, 0xf0694268, 0xf069427e):
            uc.hook_add(UC_HOOK_CODE, _mn_caller, begin=a, end=a + 1)
        def _mn_loader(u, address, size, data):
            if approx[0] < _mn['from']:
                return
            r = [u.reg_read(x) for x in
                 (UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2,
                  UC_ARM_REG_R3, UC_ARM_REG_SP, UC_ARM_REG_LR)]
            _mn['cnt'][hex(address)] += 1
            if _mn['cnt'][hex(address)] > 400:
                return
            extra = ''
            if address == 0xf069004e:
                extra = f" desc={rd(u, r[0], 16).hex()}"
            print(f"IDLE {approx[0]} MENU loader pc={address:#x} "
                  f"r0={r[0]:#x} r1={r[1]:#x} r2={r[2]:#x} r3={r[3]:#x} "
                  f"sp={r[4]:#010x} lr={r[5]:#010x}{extra} "
                  f"x{_mn['cnt'][hex(address)]}", flush=True)
        for a in (0xf069004e, 0xf04aa9ea, 0xf04aa81e):
            uc.hook_add(UC_HOOK_CODE, _mn_loader, begin=a, end=a + 1)
        def _mn_oslog(u, address, size, data):
            if approx[0] < _mn['from']:
                return
            fmt = cstr(u, u.reg_read(UC_ARM_REG_R1), 200)
            sp = u.reg_read(UC_ARM_REG_SP)
            args = [u.reg_read(UC_ARM_REG_R2), u.reg_read(UC_ARM_REG_R3)]
            args += [u32(u, sp + o) or 0 for o in (0, 4, 8, 0xc)]
            strs = [cstr(u, a, 160) for a in args if a > 0x10000]
            blob = (fmt + ' ' + ' '.join(strs)).lower()
            if any(k in blob for k in
                   ('menu', 'predef', 'xml', '.db', 'folder')):
                print(f"IDLE {approx[0]} MENU oslog fmt={fmt!r} "
                      f"args={[hex(a) for a in args]} strs={strs!r} "
                      f"lr={u.reg_read(UC_ARM_REG_LR):#010x}", flush=True)
        uc.hook_add(UC_HOOK_CODE, _mn_oslog,
                    begin=0xf03d2092, end=0xf03d2093)
        def _mn_trav(u, address, size, data):
            # ffc0 loop (hook fires pre-instruction): at
            # f068ffcc r4 = id just loaded by f068fffa ldrh
            # r4,[r2]; at f068fffa r4 is stale (caller index).
            # Guest-side values,
            # immune to rd()/xlate gaps for heap VA 0xd9xxxxxx
            # (rd returned zeros there in the 270M run while the
            # guest found entries). Only near the crash caller.
            if approx[0] < int(os.environ.get('MENU_TRAV_FROM',
                                              '250240000')):
                return
            print(f"IDLE {approx[0]} MENU trav pc={address:#x} "
                  f"r2_entry={u.reg_read(UC_ARM_REG_R2):#010x} "
                  f"r4={'stale' if address == 0xf068fffa else 'id'}="
                  f"{u.reg_read(UC_ARM_REG_R4):#x} "
                  f"r1_want={u.reg_read(UC_ARM_REG_R1):#x} "
                  f"r0_base={u.reg_read(UC_ARM_REG_R0):#x}",
                  flush=True)
        for a in (0xf068fffa, 0xf068ffcc):
            uc.hook_add(UC_HOOK_CODE, _mn_trav, begin=a, end=a + 1)
        if os.environ.get('MENU_FIX'):
            def _mn_fix(u, address, size, data):
                if approx[0] < _mn['from']:
                    return
                sp = u.reg_read(UC_ARM_REG_SP)
                if u32(u, sp + 0xc):
                    return
                dummy = sp - 0x40
                pa = xlate(u, dummy)
                pa_out = xlate(u, sp + 0xc)
                if pa is None or pa_out is None:
                    print(f"IDLE {approx[0]} MENU_FIX no xlate "
                          f"sp={sp:#010x}", flush=True)
                    return
                u.mem_write(pa, bytes([0, 0, 5, 0x80]) + b'\0' * 28)
                u.mem_write(pa_out, struct.pack('<I', dummy))
                print(f"IDLE {approx[0]} MENU_FIX pc={address:#x} "
                      f"[sp+0xc] 0->{dummy:#010x} dummy byte3=0x80 "
                      f"r4={u.reg_read(UC_ARM_REG_R4)} "
                      f"r6={u.reg_read(UC_ARM_REG_R6):#x}", flush=True)
            for a in (0xf0694282, 0xf069429c):
                uc.hook_add(UC_HOOK_CODE, _mn_fix, begin=a, end=a + 1)

    if os.environ.get('DESC_TRACE'):  # MenuServer descriptor cache audit
        # Descriptors id3 d8a9d144 / id1 d8a9d1c4 (glob d80d8534
        # +0x74/+0x70): {id u16, byte2, byte3, size u32, cache,
        # -1}. Loader f069004e: cache hit returns desc+8; miss
        # aa9ea(0xfa,id,&desc+4 size), alloc, aa81e fill,
        # desc+8=alloc; never touches byte2/3. Flush f068fc72:
        # byte2=0 on glob+0x70/+0x58/+0x74/+0x38 descs, then per
        # desc if cache and byte3==1 f068fb5e(desc,0,size,size)
        # (rebuild buffer, byte3=1, if byte2==0 aa494(0xfa,id,
        # cache,size) writeback, on r0==0 cache=0 byte3=0), then
        # f06887f4(desc+8) free+zero all. Log descriptor mem
        # writes (PA=VA-0xc6f00000, d8 section), loader entry/ret
        # aggregated by caller/state/first-entry, flush/fb5e/
        # aa494/free, guest first-entry id via ffc0/04d0.
        # Defaults off/unchanged.
        _dc = {'from': int(os.environ.get('DESC_FROM', '190000000')),
               'descs': {0xd8a9d144: 3, 0xd8a9d1c4: 1},
               'agg': {}, 'wagg': {}, 'gagg': {}, 'frames': {},
               'last': {}, 'dbg': collections.Counter()}
        install.desc_agg = _dc
        def _dc_pa(va):
            return va - 0xc6f00000
        def _dc_bytes(u, va):
            try:
                return bytes(u.mem_read(_dc_pa(va), 16))
            except Exception:
                return rd(u, va, 16)
        def _dc_first(u, base):
            # rd()/xlate returns zeros for heap VA 0xd9xxxxxx;
            # try PA candidates and report which is nonzero.
            if not base or base <= 0x10000:
                return None, ''
            cands = [('rd', rd(u, base, 16))]
            pa = xlate(u, base)
            if pa:
                try:
                    cands.append((f'xlate{pa:#x}',
                                  bytes(u.mem_read(pa, 16))))
                except Exception:
                    pass
            for nm, p in [('va-c6f', base - 0xc6f00000),
                          ('va-c00', base - 0xc0000000)]:
                try:
                    cands.append((nm, bytes(u.mem_read(p, 16))))
                except Exception:
                    pass
            for nm, b in cands:
                if len(b) >= 2 and any(b):
                    return struct.unpack_from('<H', b, 0)[0], \
                        f"{nm}:{b.hex()}"
            return 0, 'allzero:' + ','.join(
                f"{nm}:{b.hex()}" for nm, b in cands)
        def _dc_agg(store, key, line):
            e = store.get(key)
            if e is None:
                store[key] = [1, approx[0], approx[0]]
                print(line, flush=True)
            else:
                e[0] += 1; e[2] = approx[0]
        def _dc_write(u, access, address, size, value, data):
            if approx[0] < _dc['from']:
                return True
            for va, did in _dc['descs'].items():
                pa = va  # unicorn mem hook address is guest VA
                if pa <= address < pa + 16:
                    before = _dc_bytes(u, va)
                    if len(before) < 16:
                        return True
                    after = bytearray(before)
                    off = address - pa
                    vb = value.to_bytes(8, 'little')[:size]
                    after[off:off + size] = vb[:16 - off]
                    if bytes(after) == before:
                        return True
                    bid = struct.unpack_from('<H', before, 0)[0]
                    if bid != did and approx[0] < 210000000:
                        _dc['dbg'][('preinit', did)] += 1
                        return True
                    pc = u.reg_read(UC_ARM_REG_PC)
                    lr = u.reg_read(UC_ARM_REG_LR)
                    key = ('w', did, pc, lr, off, size, value,
                           before[2], before[3],
                           struct.unpack_from('<I', before, 8)[0] != 0,
                           after[2], after[3],
                           struct.unpack_from('<I', after, 8)[0] != 0)
                    _dc_agg(_dc['wagg'], key,
                        f"IDLE {approx[0]} DESC write id{did} "
                        f"off={off} size={size} val={value:#x} "
                        f"pc={pc:#010x} lr={lr:#010x} "
                        f"r0={u.reg_read(UC_ARM_REG_R0):#x} "
                        f"r1={u.reg_read(UC_ARM_REG_R1):#x} "
                        f"r2={u.reg_read(UC_ARM_REG_R2):#x} "
                        f"before={before.hex()} "
                        f"after={bytes(after).hex()}")
                    return True
            return True
        uc.hook_add(UC_HOOK_MEM_WRITE, _dc_write,
                    begin=0xd8a9d144, end=0xd8a9d1c4 + 15)
        def _dc_loader(u, address, size, data):
            if approx[0] < _dc['from']:
                return
            r0 = u.reg_read(UC_ARM_REG_R0)
            if address == 0xf069004e:
                if r0 not in _dc['descs']:
                    return
                sp = u.reg_read(UC_ARM_REG_SP)
                _dc['frames'].setdefault(sp - 0x18, []).append({
                    'approx': approx[0], 'desc': r0,
                    'out': u.reg_read(UC_ARM_REG_R1),
                    'lr': u.reg_read(UC_ARM_REG_LR),
                    'before': _dc_bytes(u, r0)})
                return
            sp = u.reg_read(UC_ARM_REG_SP)
            frs = _dc['frames'].get(sp)
            if not frs:
                return
            fr = frs.pop()
            va, did = fr['desc'], _dc['descs'][fr['desc']]
            before, after = fr['before'], _dc_bytes(u, va)
            out_base = u32(u, fr['out'])
            first, how = _dc_first(u, out_base)
            bsz = struct.unpack_from('<I', before, 4)[0] \
                if len(before) >= 8 else None
            asz = struct.unpack_from('<I', after, 4)[0] \
                if len(after) >= 8 else None
            bcache = struct.unpack_from('<I', before, 8)[0] \
                if len(before) >= 12 else None
            hit = bool(bcache)
            key = ('load', did, fr['lr'], hit,
                   before[2] if len(before) > 3 else None,
                   before[3] if len(before) > 3 else None,
                   bsz, asz, first)
            state = (before.hex(), out_base)
            changed = _dc['last'].get(did) != state
            _dc['last'][did] = state
            line = (f"IDLE {approx[0]} DESC load id{did} "
                    f"entry={fr['approx']} lr={fr['lr']:#010x} "
                    f"{'HIT' if hit else 'MISS'} "
                    f"before={before.hex()} after={after.hex()} "
                    f"out={out_base and hex(out_base)} "
                    f"first_id={first and hex(first)} via={how} "
                    f"size={bsz:#x}->{asz:#x} "
                    f"xlate_desc={xlate(u, va) and hex(xlate(u, va))}")
            if not hit or changed:
                _dc_agg(_dc['agg'], key, line)
            else:
                e = _dc['agg'].get(key)
                if e is None:
                    _dc['agg'][key] = [1, approx[0], approx[0]]
                    print(line, flush=True)
                else:
                    e[0] += 1; e[2] = approx[0]
        uc.hook_add(UC_HOOK_CODE, _dc_loader,
                    begin=0xf069004e, end=0xf069004f)
        for a in (0xf0690094, 0xf06900b8, 0xf06900be, 0xf06900c2):
            uc.hook_add(UC_HOOK_CODE, _dc_loader, begin=a, end=a + 1)
        def _dc_fn(name):
            def h(u, address, size, data):
                if approx[0] < _dc['from']:
                    return
                r = [u.reg_read(x) for x in
                     (UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2,
                      UC_ARM_REG_R3, UC_ARM_REG_SP, UC_ARM_REG_LR)]
                extra = ''
                if name in ('flush_fc72', 'fb5e', 'free_87f4'):
                    for va, did in _dc['descs'].items():
                        extra += f" id{did}={_dc_bytes(u, va).hex()}"
                if name == 'aa494' and r[0] != 0xfa:
                    return
                if name == 'fb5e' and r[0] not in _dc['descs']:
                    return
                if name == 'free_87f4' and \
                        (r[0] - 8) not in _dc['descs']:
                    return
                print(f"IDLE {approx[0]} DESC {name} "
                      f"r0={r[0]:#x} r1={r[1]:#x} r2={r[2]:#x} "
                      f"r3={r[3]:#x} stack={u32(u, r[4])} "
                      f"sp={r[4]:#010x} lr={r[5]:#010x}{extra}",
                      flush=True)
            return h
        for nm, ad in [('flush_fc72', 0xf068fc72),
                       ('flush_ret', 0xf068fd2e),
                       ('fb5e', 0xf068fb5e),
                       ('fb5e_ret', 0xf068fc4e),
                       ('aa494', 0xf04aa494),
                       ('aa494_ret', 0xf04aa490),
                       ('free_87f4', 0xf06887f4)]:
            uc.hook_add(UC_HOOK_CODE, _dc_fn(nm), begin=ad, end=ad + 1)
        def _dc_guest(u, address, size, data):
            if approx[0] < _dc['from']:
                return
            if address == 0xf068fffc:  # cmp r4,r1; r4=entry id
                base = u.reg_read(UC_ARM_REG_R0)
                ent = u.reg_read(UC_ARM_REG_R2)
                if ent != base:
                    return
                fid = u.reg_read(UC_ARM_REG_R4)
                fn = 'ffc0'
            else:  # 04d0 cmp r0,r1; r0=entry id, r4=entry
                ent = u.reg_read(UC_ARM_REG_R4)
                base = _dc.get('04d0_base')
                if ent != base:
                    return
                fid = u.reg_read(UC_ARM_REG_R0)
                fn = '04d0'
            key = ('guest', fn, base, fid)
            _dc_agg(_dc['gagg'], key,
                f"IDLE {approx[0]} DESC guest_first {fn} "
                f"base={base:#010x} first_id={fid:#x}")
        def _dc_04d0(u, address, size, data):
            if approx[0] >= _dc['from']:
                _dc['04d0_base'] = u.reg_read(UC_ARM_REG_R0)
        uc.hook_add(UC_HOOK_CODE, _dc_guest,
                    begin=0xf068fffc, end=0xf068fffd)
        uc.hook_add(UC_HOOK_CODE, _dc_04d0,
                    begin=0xf06904d0, end=0xf06904d1)
        uc.hook_add(UC_HOOK_CODE, _dc_guest,
                    begin=0xf06904ec, end=0xf06904ed)

    if os.environ.get('INTR3_TRACE'):  # group17 INTR3 wild-PC audit
        # INTR3 pc=ffc01000 lr=f04ed383: lr is scheduler f04ed04e's
        # exit pop {r1-r7,pc} at f04ed382, so the popped PC was
        # wild; IRQ-inject PCs before the fault march through
        # ffbxxxxx (peripheral VA, zero Thumb NOPs) to the
        # no-access ffc01000 prefetch abort. Ring-record scheduler
        # entry/pop, signal-handler blx f04ed36c, sig_send/timer/
        # resource sends after INTR3_FROM (default 130M); dump the
        # ring on first wild-PC fetch. Defaults off/unchanged.
        _i3 = {'from': int(os.environ.get('INTR3_FROM', '130000000')),
               'ring': collections.deque(maxlen=300), 'wild': 0}
        def _i3_cur(u):
            b = rd(u, 0xd80abe93, 1)
            return b[0] if b else None
        def _i3_normal(pc):
            pc &= ~1
            return (0xf0100000 <= pc < 0xf2000000
                    or 0xd8000000 <= pc < 0xd9000000
                    or 0xfe000000 <= pc < 0xff000000)
        def mk_i3(name):
            def h(u, address, size, data):
                if approx[0] < _i3['from']:
                    return
                r = [u.reg_read(x) for x in
                     (UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2,
                      UC_ARM_REG_R3, UC_ARM_REG_R4, UC_ARM_REG_R5,
                      UC_ARM_REG_R6, UC_ARM_REG_R7, UC_ARM_REG_SP,
                      UC_ARM_REG_LR)]
                extra = ''
                if name == 'sched_pop':
                    stk = rd(u, r[8], 32)
                    saved_pc = (struct.unpack_from('<I', stk, 28)[0]
                                if len(stk) == 32 else None)
                    extra = f" stk={stk.hex()} saved_pc={saved_pc and hex(saved_pc)}"
                    if saved_pc is not None and not _i3_normal(saved_pc):
                        print(f"IDLE {approx[0]} INTR3 sched_pop WILD "
                              f"saved_pc={saved_pc:#010x} sp={r[8]:#010x} "
                              f"cur={_i3_cur(u)} stk={stk.hex()}",
                              flush=True)
                elif name in ('lc_reply', 'lc_cmd82'):
                    print(f"IDLE {approx[0]} INTR3 {name} cur={_i3_cur(u)} "
                          f"r0={r[0]:#x} r1={r[1]:#x} lr={r[9]:#010x} "
                          f"msg={rd(u, r[1], 16).hex() if r[1] > 0x10000 else ''}",
                          flush=True)
                elif name == 'sched_blx' and not _i3_normal(r[5]):
                    print(f"IDLE {approx[0]} INTR3 sched_blx WILD "
                          f"target={r[5]:#010x} cur={_i3_cur(u)} "
                          f"r0-r3={[hex(x) for x in r[:4]]}", flush=True)
                _i3['ring'].append(
                    f"{approx[0]} {name} cur={_i3_cur(u)} "
                    f"r0={r[0]:#x} r1={r[1]:#x} r2={r[2]:#x} "
                    f"r3={r[3]:#x} r5={r[5]:#x} sp={r[8]:#010x} "
                    f"lr={r[9]:#010x}{extra}")
            return h
        for name, addr in [('sched_entry', 0xf04ed04e),
                           ('sched_pop', 0xf04ed382),
                           ('sched_blx', 0xf04ed36c),
                           ('sig_send', 0xf04ecd08),
                           ('sig_send2', 0xf04ed4ba),
                           ('sig_timer', 0xf04ed78a),
                           ('resource', 0xf04edc7a),
                           ('lc_reply', 0xf04e6d04),
                           ('lc_cmd82', 0xf04e8100),
                           ('sig_recv', 0xf04ee752)]:
            uc.hook_add(UC_HOOK_CODE, mk_i3(name), begin=addr, end=addr + 1)
        def i3_wild(u, address, size, data):
            if approx[0] < _i3['from']:
                return
            _i3['wild'] += 1
            if _i3['wild'] == 1:
                print(f"IDLE {approx[0]} INTR3 WILD_PC first "
                      f"pc={address:#010x} "
                      f"lr={u.reg_read(UC_ARM_REG_LR):#010x} "
                      f"sp={u.reg_read(UC_ARM_REG_SP):#010x} "
                      f"cpsr={u.reg_read(UC_ARM_REG_CPSR):#010x} "
                      f"cur={_i3_cur(u)}", flush=True)
                for line in _i3['ring']:
                    print(f"IDLE INTR3 ring {line}", flush=True)
        uc.hook_add(UC_HOOK_CODE, i3_wild, begin=0xffb00000,
                    end=0xffc0ffff)

    if os.environ.get('INTR4_TRACE'):  # post-BootApp INTR4 wild-PC audit
        # INTR4 394300967 pc=ffb6a002 lr=f04ed1f7 sp=d8ced220:
        # lr is return from bl f04ecbd4 at f04ed1f2 (scheduler
        # f04ed04e area; f04ecbd4 = semaphore wait-list insert,
        # push {r1-r7,lr}, pops at f04ecc42 (error) / f04ecc88
        # (normal)), so wild PC is a popped saved-lr or a wild
        # branch inside that subtree. Ring-record semwait
        # entry/pop, scheduler pop/blx, sig_recv, disp_local,
        # timer_sig, PanelApp c009 resolves after INTR4_FROM
        # (default 390M); stack write-watch (PA via xlate, armed
        # on first semwait entry in window) over task23 stack
        # VA d8ced1c0-d8ced280; dump rings on wild pop / first
        # wild-PC fetch. Defaults off/unchanged.
        _i4 = {'from': int(os.environ.get('INTR4_FROM', '390000000')),
               'ring': collections.deque(maxlen=600),
               'wr': collections.deque(maxlen=600),
               'wild': 0, 'armed': 0}
        def _i4_cur(u):
            b = rd(u, 0xd80abe93, 1)
            return b[0] if b else None
        def _i4_normal(pc):
            pc &= ~1
            return (0xf0100000 <= pc < 0xf2000000
                    or 0xd8000000 <= pc < 0xd9000000
                    or 0xfe000000 <= pc < 0xff000000)
        def _i4_dump(tag):
            print(f"IDLE INTR4 dump {tag} ring={len(_i4['ring'])} "
                  f"wr={len(_i4['wr'])}", flush=True)
            for line in _i4['ring']:
                print(f"IDLE INTR4 ring {line}", flush=True)
            for line in _i4['wr']:
                print(f"IDLE INTR4 wr {line}", flush=True)
        def _i4_arm(u):
            if _i4['armed']:
                return
            pa = xlate(u, 0xd8ced1c0)
            if pa is None:
                return
            _i4['armed'] = 1
            def _i4_write(u2, access, address, size, value, data):
                if approx[0] < _i4['from']:
                    return
                _i4['wr'].append(
                    f"{approx[0]} pa={address:#x} "
                    f"va={address - pa + 0xd8ced1c0:#x} sz={size} "
                    f"val={value:#x} pc={u2.reg_read(UC_ARM_REG_PC):#010x} "
                    f"lr={u2.reg_read(UC_ARM_REG_LR):#010x} "
                    f"sp={u2.reg_read(UC_ARM_REG_SP):#010x} "
                    f"cur={_i4_cur(u2)}")
            u.hook_add(UC_HOOK_MEM_WRITE, _i4_write,
                       begin=pa, end=pa + 0xbf)
            print(f"IDLE {approx[0]} INTR4 stack-watch armed "
                  f"va=d8ced1c0 pa={pa:#x}", flush=True)
        def mk_i4(name):
            def h(u, address, size, data):
                if approx[0] < _i4['from']:
                    return
                r = [u.reg_read(x) for x in
                     (UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2,
                      UC_ARM_REG_R3, UC_ARM_REG_R4, UC_ARM_REG_R5,
                      UC_ARM_REG_R6, UC_ARM_REG_R7, UC_ARM_REG_SP,
                      UC_ARM_REG_LR)]
                cur = _i4_cur(u)
                extra = ''
                if name == 'semwait_entry':
                    _i4_arm(u)
                    extra = (f" task={rd(u, r[1], 0x14).hex() if r[1] > 0x10000 else ''}"
                             f" list={rd(u, r[0], 0x10).hex() if r[0] > 0x10000 else ''}"
                             f" stk={rd(u, r[8] - 0x20, 0x60).hex()}")
                    print(f"IDLE {approx[0]} INTR4 semwait_entry cur={cur} "
                          f"r0={r[0]:#x} r1={r[1]:#x} sp={r[8]:#010x} "
                          f"lr={r[9]:#010x}{extra}", flush=True)
                elif name in ('semwait_pop_ok', 'semwait_pop_err',
                              'sched_pop'):
                    stk = rd(u, r[8], 32)
                    saved = (struct.unpack_from('<I', stk, 28)[0]
                             if len(stk) == 32 else None)
                    extra = f" stk={stk.hex()} saved_pc={saved and hex(saved)}"
                    if saved is not None and not _i4_normal(saved):
                        print(f"IDLE {approx[0]} INTR4 {name} WILD "
                              f"saved_pc={saved:#010x} sp={r[8]:#010x} "
                              f"cur={cur} lr={r[9]:#010x} stk={stk.hex()}",
                              flush=True)
                        _i4_dump(name)
                    elif name != 'sched_pop':
                        print(f"IDLE {approx[0]} INTR4 {name} cur={cur} "
                              f"sp={r[8]:#010x} lr={r[9]:#010x}{extra}",
                              flush=True)
                elif name == 'sched_blx' and not _i4_normal(r[5]):
                    print(f"IDLE {approx[0]} INTR4 sched_blx WILD "
                          f"target={r[5]:#010x} cur={cur} "
                          f"sp={r[8]:#010x} lr={r[9]:#010x}", flush=True)
                    _i4_dump(name)
                elif name == 'resolve':
                    if r[1] != 0xc009:
                        return
                    extra = (f" msg={rd(u, r[3], 24).hex() if r[3] > 0x10000 else ''}")
                _i4['ring'].append(
                    f"{approx[0]} {name} cur={cur} r0={r[0]:#x} "
                    f"r1={r[1]:#x} r2={r[2]:#x} r3={r[3]:#x} "
                    f"r5={r[5]:#x} sp={r[8]:#010x} lr={r[9]:#010x}{extra}")
            return h
        for name, addr in [('semwait_entry', 0xf04ecbd4),
                           ('semwait_pop_err', 0xf04ecc42),
                           ('semwait_pop_ok', 0xf04ecc88),
                           ('sched_pop', 0xf04ed382),
                           ('sched_blx', 0xf04ed36c),
                           ('sig_recv', 0xf04ee752),
                           ('disp_local', 0xf04ef89a),
                           ('timer_sig', 0xf04ed78a),
                           ('resolve', 0xf04e8f24)]:
            uc.hook_add(UC_HOOK_CODE, mk_i4(name), begin=addr, end=addr + 1)
        def i4_wild(u, address, size, data):
            if approx[0] < _i4['from']:
                return
            _i4['wild'] += 1
            if _i4['wild'] == 1:
                regs = [u.reg_read(x) for x in
                        (UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2,
                         UC_ARM_REG_R3, UC_ARM_REG_R4, UC_ARM_REG_R5,
                         UC_ARM_REG_R6, UC_ARM_REG_R7, UC_ARM_REG_R8,
                         UC_ARM_REG_R9, UC_ARM_REG_R10, UC_ARM_REG_R11,
                         UC_ARM_REG_R12, UC_ARM_REG_SP, UC_ARM_REG_LR,
                         UC_ARM_REG_CPSR)]
                print(f"IDLE {approx[0]} INTR4 WILD_PC first "
                      f"pc={address:#010x} cur={_i4_cur(u)} "
                      f"regs={[hex(x) for x in regs]} "
                      f"stk={rd(u, regs[13] - 0x40, 0xc0).hex()}",
                      flush=True)
                _i4_dump('wild_pc')
        uc.hook_add(UC_HOOK_CODE, i4_wild, begin=0xffb00000,
                    end=0xffc0ffff)

    if os.environ.get('MTCCTRL_TRACE'):  # MTC_CTRL task52 phase machine
        # state d80aab10: +0 flag +1 +2 req-mode +3 desired +4 prev
        # +5 bitmask +6 ctr +8 u16 +0xa list-idx +0xc u16 +0xe..
        # +0x14 ptr +0x18 msg +0x1c cur-list +0x20 new-list
        # +0x24 status +0x28 group-inst array. Mode->group lists
        # ROM via RAM table d800d0a0; group desc table f0ed4238,
        # names f0ed41d0. bea8=mode-apply, baa0=send 15/18 mode+3,
        # bd88=group create+start, bb4a=group stop, c496=task52
        # ISI msg handler (byte9: 01 mode=byte10, 05/06, c3),
        # c024=task52 signal handler. Group mgr f04633d8 create
        # (cmd80/wait81), f046368a start (cmd82,wait,cmd84),
        # f0463510 stop (cmd85/wait86,cmd87/wait88),
        # f046335c phase sender, f046329c reply waiter.
        def _grp_name(g):
            if not (0 <= g < 26): return ''
            np_ = u32(uc, 0xf0ed41d0 + g * 4)
            return cstr(uc, np_, 32) if np_ else ''
        def mk_mc(name):
            def h(u, address, size, data):
                r = [u.reg_read(x) for x in (UC_ARM_REG_R0, UC_ARM_REG_R1,
                                             UC_ARM_REG_R2, UC_ARM_REG_LR)]
                st = rd(u, 0xd80aab10, 0x28)
                extra = ''
                if name in ('bd88_grp', 'bb4a_grp'):
                    extra = f" group={r[0]} {_grp_name(r[0])!r}"
                elif name == 'grp_create':
                    extra = f" group={r[1]} {_grp_name(r[1])!r}"
                elif name in ('grp_start', 'grp_stop', 'grp_send', 'grp_wait'):
                    desc = u32(u, r[0] + 0x10) if r[0] > 0x10000 else None
                    gid = u32(u, desc) if desc else None
                    extra = f" inst={r[0]:#x} group={gid} {_grp_name(gid) if gid is not None else ''!r}"
                    if name == 'grp_send': extra += f" cmd={r[1]:#x} arg2={r[2]}"
                    if name == 'grp_wait': extra += f" expect_state={r[1]}"
                elif name == 'c496_msg':
                    mp = u32(u, 0xd80aab10 + 0x18)
                    extra = f" msgp={mp and hex(mp)} msg={rd(u, mp, 16).hex() if mp and mp > 0x10000 else ''}"
                print(f"IDLE {approx[0]} MTCCTRL {name} r0={r[0]:#x} r1={r[1]:#x} "
                      f"r2={r[2]:#x} lr={r[3]:#010x} state={st.hex()}{extra}",
                      flush=True)
            return h
        def mc_send52(u, address, size, data):
            if u.reg_read(UC_ARM_REG_R0) != 52: return
            mp = u.reg_read(UC_ARM_REG_R1)
            print(f"IDLE {approx[0]} MTCCTRL send52 msgp={mp:#x} "
                  f"msg={rd(u, mp, 24).hex() if mp > 0x10000 else ''} "
                  f"lr={u.reg_read(UC_ARM_REG_LR):#010x} "
                  f"state={rd(u, 0xd80aab10, 0x28).hex()}", flush=True)
        uc.hook_add(UC_HOOK_CODE, mc_send52, begin=0xf04edc7a, end=0xf04edc7b)
        for name, addr in [('task52_entry', 0xf0b7c314),
                           ('c496_msg', 0xf0b7c496), ('c024_sig', 0xf0b7c024),
                           ('bea8_apply', 0xf0b7bea8), ('baa0_send18', 0xf0b7baa0),
                           ('c3ec_create_list', 0xf0b7c3ec),
                           ('be06_diff', 0xf0b7be06), ('bbea_teardown', 0xf0b7bbea),
                           ('bbc6_stop_list', 0xf0b7bbc6), ('bc40_diff2', 0xf0b7bc40),
                           ('bd88_grp', 0xf0b7bd88), ('bb4a_grp', 0xf0b7bb4a),
                           ('c3be_set_desired', 0xf0b7c3be),
                           ('grp_create', 0xf04633d8), ('grp_start', 0xf046368a),
                           ('grp_stop', 0xf0463510), ('grp_send', 0xf046335c),
                           ('grp_wait', 0xf046329c), ('grp_wait2', 0xf04639b6),
                           # startup-mode determination f044b890:
                           # ba3a r0=f0474f0c() profile-check result,
                           # r1=mode; ba60 mode forced 8 on result 1/0xc
                           ('startup_mode_b890', 0xf044b890),
                           ('profile_result_ba3a', 0xf044ba3a),
                           ('mode_forced8_ba60', 0xf044ba60),
                           ('mode_final_ba74', 0xf044ba74)]:
            uc.hook_add(UC_HOOK_CODE, mk_mc(name), begin=addr, end=addr + 1)

    if os.environ.get('GSS_TRACE'):  # GSSServer creation/lifecycle audit
        # GSSServer desc f0ed8664 (obj0x86, res0x32, task18 entry
        # f0492b28, CM_GSS_SERVER f0ed5908, obj86_init f04912a8 ->
        # c003 dispatch). Creation is lazy: f04e6660(objkey) ->
        # f04e6554(cm,obj) on first delivery in owning task.
        # Resolver f04e8f24(self,msgid): [self]=descriptor (or self
        # is the descriptor), name=[desc+0x10]. Log first dispatch
        # per (desc,msgid,lr) for lifecycle msgids, every GSS
        # dispatch/handler, cm_reg entries, task18 deliveries, and
        # ISI sends to resource 0x32 (GSS) / subscription resources.
        _gs = {'seen': set(), 'cnt': collections.Counter(),
               'created': [], 'cm': []}
        install.gss = _gs
        def _cur18(u):
            b = rd(u, 0xd80abe90, 4)
            return b[3] if len(b) == 4 else -1
        def _desc_name(u, selfp):
            d = u32(u, selfp) if selfp and selfp > 0x10000 else None
            if d is None: return None, ''
            desc = selfp if d == selfp else d
            nm = ''
            if desc and BASE <= desc < BASE + len(MCUSW):
                np_ = u32(u, desc + 0x10)
                if np_ and BASE <= np_ < BASE + len(MCUSW):
                    nm = cstr(u, np_, 48)
            return desc, nm
        def _cm_name(u, cm):
            if not cm or cm <= 0x10000: return ''
            np_ = u32(u, cm + 0x10)
            return cstr(u, np_, 48) if np_ and BASE <= np_ < BASE + len(MCUSW) else ''
        _LC = {0xc003, 0xc004, 0xc006, 0xc009, 0xc010, 0xc012,
               0xc013, 0xc015, 0xc005, 0x1a1a, 0x6501, 0x6502}
        def gss_resolve(u, address, size, data):
            r = [u.reg_read(x) for x in (UC_ARM_REG_R0, UC_ARM_REG_R1,
                                         UC_ARM_REG_R2, UC_ARM_REG_R3,
                                         UC_ARM_REG_SP, UC_ARM_REG_LR)]
            desc, nm = _desc_name(u, r[0])
            is_gss = desc == 0xf0ed8664
            if r[1] not in _LC and not is_gss:
                return
            k = ('resolve', desc, r[1], r[5])
            _gs['cnt'][k] += 1
            if k in _gs['seen'] and not is_gss:
                return
            _gs['seen'].add(k)
            stk = rd(u, r[4], 12)
            msg = rd(u, r[3], 16).hex() if r[3] > 0x10000 else ''
            print(f"IDLE {approx[0]} GSS resolve desc={desc and hex(desc)} "
                  f"name={nm!r} msgid={r[1]:#x} self={r[0]:#x} r2={r[2]:#x} "
                  f"r3={r[3]:#x} cur={_cur18(u)} lr={r[5]:#010x} "
                  f"stk={stk.hex()} msg={msg}", flush=True)
            if r[1] in (0xc003, 0xc004):
                _gs['created'].append((approx[0], nm, hex(desc or 0),
                                        hex(r[1]), _cur18(u), hex(r[5])))
        uc.hook_add(UC_HOOK_CODE, gss_resolve, begin=0xf04e8f24, end=0xf04e8f25)
        def mk_gss(name):
            def h(u, address, size, data):
                r = [u.reg_read(x) for x in (UC_ARM_REG_R0, UC_ARM_REG_R1,
                                             UC_ARM_REG_R2, UC_ARM_REG_R3,
                                             UC_ARM_REG_SP, UC_ARM_REG_LR)]
                cur = _cur18(u)
                if name == 'create6554':
                    k = (name, r[0], r[1]); _gs['cnt'][k] += 1
                    if k in _gs['seen'] and r[1] != 0x86: return
                    _gs['seen'].add(k)
                    print(f"IDLE {approx[0]} GSS create6554 cm={r[0]:#x} "
                          f"cmname={_cm_name(u, r[0])!r} obj={r[1]:#x} "
                          f"cur={cur} lr={r[5]:#010x} x{_gs['cnt'][k]}",
                          flush=True)
                    return
                if name == 'create6660':
                    k = (name, r[0]); _gs['cnt'][k] += 1
                    if k in _gs['seen']: return
                    _gs['seen'].add(k)
                    print(f"IDLE {approx[0]} GSS create6660 key={r[0]:#x} "
                          f"cur={cur} lr={r[5]:#010x}", flush=True)
                    return
                if name == 'cm_reg':
                    nm = _cm_name(u, r[0]); _gs['cm'].append((approx[0], nm, cur))
                    print(f"IDLE {approx[0]} GSS cm_reg cm={r[0]:#x} "
                          f"name={nm!r} cur={cur} lr={r[5]:#010x} "
                          f"objs={rd(u, u32(u, r[0] + 8) or 0, 24).hex()}",
                          flush=True)
                    return
                if name in ('main78fe', 'deliver7800', 'objinit8c7e',
                            'create7708') or name.startswith('lc_'):
                    # main-object creation/delivery: f04e78fe(cm,?,msg)
                    # when recvobj==[cm+0x17]; f04e8c7e(cm,obj) calls
                    # the obj init fn from cm obj list [cm+8].
                    k = (name, r[0], r[1] if name == 'objinit8c7e' else cur)
                    _gs['cnt'][k] += 1
                    if k in _gs['seen'] and cur != 18: return
                    _gs['seen'].add(k)
                    mp = r[2] if name == 'main78fe' else (r[1] if name.startswith('lc_') else r[3])
                    print(f"IDLE {approx[0]} GSS {name} cm={r[0]:#x} "
                          f"cmname={_cm_name(u, r[0])!r} r1={r[1]:#x} "
                          f"r2={r[2]:#x} r3={r[3]:#x} cur={cur} "
                          f"lr={r[5]:#010x} x{_gs['cnt'][k]} "
                          f"msg={rd(u, mp, 16).hex() if mp > 0x10000 else ''}",
                          flush=True)
                    return
                if name in ('disp_isi', 'disp_local', 'disp_sig'):
                    if cur != 18: return
                    print(f"IDLE {approx[0]} GSS {name} cur={cur} r0={r[0]:#x} "
                          f"lr={r[5]:#010x} msg={rd(u, r[0], 24).hex() if r[0] > 0x10000 else ''}",
                          flush=True)
                    return
                if name in ('isi_send72d4', 'isi_send70ea'):
                    # (resource, template, msg): who sends to GSS res32
                    # or to a GSS subscription resource?
                    if r[0] not in (0x32, 0x10, 0x1b, 0x09, 0x43, 0x0a, 0x0b, 0x1c):
                        return
                    k = (name, r[0], r[5]); _gs['cnt'][k] += 1
                    if k in _gs['seen'] and r[0] not in (0x32, 0x10): return
                    _gs['seen'].add(k)
                    print(f"IDLE {approx[0]} GSS {name} res={r[0]:#x} "
                          f"tmpl={r[1]:#x} msgp={r[2]:#x} cur={cur} "
                          f"lr={r[5]:#010x} x{_gs['cnt'][k]} "
                          f"msg={rd(u, r[2], 16).hex() if r[2] > 0x10000 else ''}",
                          flush=True)
                    return
                # GSS handlers / obj86_init / task18 entry / phase-C
                print(f"IDLE {approx[0]} GSS {name} r0={r[0]:#x} r1={r[1]:#x} "
                      f"r2={r[2]:#x} r3={r[3]:#x} cur={cur} lr={r[5]:#010x} "
                      f"stk={rd(u, r[4], 12).hex()}", flush=True)
            return h
        for name, addr in [('create6554', 0xf04e6554),
                           ('create6660', 0xf04e6660),
                           ('main78fe', 0xf04e78fe),
                           ('deliver7800', 0xf04e7800),
                           ('objinit8c7e', 0xf04e8c7e),
                           ('create7708', 0xf04e7708),
                           ('lc_7a30', 0xf04e7a30), ('lc_7ba2', 0xf04e7ba2),
                           ('lc_7cce', 0xf04e7cce), ('lc_7dc8', 0xf04e7dc8),
                           ('lc_7f02', 0xf04e7f02), ('lc_7ffa', 0xf04e7ffa),
                           ('lc_8100', 0xf04e8100), ('lc_824a', 0xf04e824a),
                           ('lc_83fc', 0xf04e83fc), ('lc_8d02', 0xf04e8d02),
                           ('lc_8db0', 0xf04e8db0),
                           ('cm_reg', 0xf04e764c),
                           ('disp_isi', 0xf04e8540),
                           ('disp_local', 0xf04ef89a),
                           ('disp_sig', 0xf04ebec8),
                           ('isi_send72d4', 0xf04e72d4),
                           ('isi_send70ea', 0xf04e70ea),
                           ('obj86_init', 0xf04912a8),
                           ('gss_c004', 0xf04912ca),
                           ('gss_c012', 0xf0491578),
                           ('gss_c015', 0xf04916fe),
                           ('gss_c006', 0xf0491800),
                           ('gss_c009', 0xf049249c),
                           ('gss_1a1a', 0xf0492e80),
                           ('task18_entry', 0xf0492b28),
                           ('phaseC_start', 0xf0512e0e)]:
            uc.hook_add(UC_HOOK_CODE, mk_gss(name), begin=addr, end=addr + 1)

    def assert_h(u, address, size, data):
        print(f"IDLE {approx[0]} ASSERT f04cef32 lr={u.reg_read(UC_ARM_REG_LR):#010x} "
              f"sp={u.reg_read(UC_ARM_REG_SP):#010x}", flush=True)
    uc.hook_add(UC_HOOK_CODE, assert_h, begin=0xf04cef32, end=0xf04cef33)

    def irqreg(u, address, size, data):
        print(f"IDLE {approx[0]} IRQREG irq={u.reg_read(UC_ARM_REG_R0)} "
              f"handler={u.reg_read(UC_ARM_REG_R1):#010x} lr={u.reg_read(UC_ARM_REG_LR):#010x}", flush=True)
    uc.hook_add(UC_HOOK_CODE, irqreg, begin=0xf02a95c6, end=0xf02a95c7)

    def oslog(u, address, size, data):
        if approx[0] >= PRINT_FROM:
            print(f"IDLE {approx[0]} OSLOG {cstr(u, u.reg_read(UC_ARM_REG_R1))!r} "
                  f"r2={u.reg_read(UC_ARM_REG_R2):#x} r3={u.reg_read(UC_ARM_REG_R3):#x} "
                  f"lr={u.reg_read(UC_ARM_REG_LR):#010x}", flush=True)
    uc.hook_add(UC_HOOK_CODE, oslog, begin=0xf03d2092, end=0xf03d2093)

    def cbus_h(u, address, size, data):
        k = ('R' if address == 0xf03d2bba else 'W', u.reg_read(UC_ARM_REG_R0),
             u.reg_read(UC_ARM_REG_R1), u.reg_read(UC_ARM_REG_LR))
        cbus[k] += 1; cbus_last[k] = approx[0]
    for a in (0xf03d2bba, 0xf03d2b66):
        uc.hook_add(UC_HOOK_CODE, cbus_h, begin=a, end=a + 1)
    def adc_h(u, address, size, data):
        k = (u.reg_read(UC_ARM_REG_R0), u.reg_read(UC_ARM_REG_LR))
        adc[k] += 1; adc_last[k] = approx[0]
    uc.hook_add(UC_HOOK_CODE, adc_h, begin=0xf016670e, end=0xf016670f)

    def mmio_h(u, access, address, size, value, data):
        if approx[0] >= MMIO_FROM:
            k = (access, address, u.reg_read(UC_ARM_REG_PC))
            mmio[k] += 1; mmio_last[k] = (approx[0], value)
        if address == 0x20040284:
            print(f"IDLE {approx[0]} doorbell val={value:#x} pc={u.reg_read(UC_ARM_REG_PC):#010x} hdr={hdr(u):#010x}", flush=True)
            if value == 4: set_hdr(u, hi=0x5555)
            if value == 1:
                hs['m2d'] += 1; set_hdr(u, lo=0x5555 + hs['m2d'])
                print(f"IDLE {approx[0]} M2D#{hs['m2d']} cells={bytes(u.mem_read(M2D_PA, 4 + 16 * 6)).hex()}", flush=True)
        if address == 0x20040288:
            print(f"IDLE {approx[0]} ack val={value:#x} pc={u.reg_read(UC_ARM_REG_PC):#010x}", flush=True)
        if address in (0x20101000, 0x20100800):
            hs['pending'] = 0
        if address == 0x40000008 and access == UC_MEM_READ and hs['pending']:
            u.mem_write(address, struct.pack('<I', hs['pending']))
        return True
    uc.hook_add(UC_HOOK_MEM_READ | UC_HOOK_MEM_WRITE, mmio_h,
                begin=0x20000000, end=0x20200000)
    uc.hook_add(UC_HOOK_MEM_READ, mmio_h, begin=0x40000008, end=0x4000000b)
    uc.hook_add(UC_HOOK_MEM_WRITE, mmio_h, begin=0x20100800, end=0x2010100f)

    def fb(u, access, address, size, value, data):
        hs['fb'] += 1
        if value not in (0, 0xffffffff, 0xffff): hs['fb_nonff'] += 1
        return True
    uc.hook_add(UC_HOOK_MEM_WRITE, fb, begin=0x1816ed58, end=0x181a7157)

    if os.environ.get('MTC_TRACE'):  # mtc_state VA 0xd80aaac0 (PA
        # 0x181aaac0; VA d8000000->PA 18100000), +3=current +4=target.
        # Log every write touching +0..+7 with writer pc/lr; hook
        # address is PA (same convention as the FB hook above).
        def mtc_w(u, access, address, size, value, data):
            print(f"IDLE {approx[0]} MTCW pa={address:#010x} off={address-0x181aaac0:+d} "
                  f"size={size} val={value:#x} pc={u.reg_read(UC_ARM_REG_PC):#010x} "
                  f"lr={u.reg_read(UC_ARM_REG_LR):#010x} "
                  f"before={bytes(u.mem_read(0x181aaac0, 8)).hex()}", flush=True)
            return True
        uc.hook_add(UC_HOOK_MEM_WRITE, mtc_w, begin=0x181aaac0, end=0x181aaac7)

_RealUc = Uc
def _make(arch, mode):
    uc = _RealUc(arch, mode); orig = uc.emu_start
    def start(begin, until, timeout=0, count=0):
        install(uc); return orig(begin, until, timeout=timeout, count=count)
    uc.emu_start = start; return uc
boot.Uc = _make

def snapshot(uc):
    print("== SNAPSHOT ==")
    for name, va, n in [('aba0', 0xd80aaba0, 16), ('sleepflags', 0xd80a8d44, 4),
                        ('tmrstate', 0xd80ab158, 40), ('nextwake_ptr', 0xd80abebc, 4),
                        ('bt_state', 0xd80674ec, 16), ('dsp_flag_d10c', 0xd800d10c, 8),
                        ('cur_task_ptr', 0xd80abe90, 16), ('mdi_struct', 0xd80b43e8, 0x50),
                        ('mtc_state', 0xd80aaac0, 0x48), ('ui_state', 0xd80e22d8, 32)]:
        print(f" {name} @{va:#x} = {rd(uc, va, n).hex()}")
    # sleep callbacks: table ptrs at 0xd800d14c, count word ROM 0xf0ed36c8
    cnt = u32(uc, 0xf0ed36c8)
    print(f" sleep_cb count_word={cnt}")
    for i in range(min(cnt or 0, 16)):
        ent = u32(uc, 0xd800d14c + 4 * i)
        print(f"  cb[{i}] entry={ent and hex(ent)} entry16={ent and rd(uc, ent, 16).hex()}")
    # shutdown-order list
    node = u32(uc, 0xd80aaae8 + 8); seen = set(); lst = []
    while node and node not in seen and len(lst) < 32:
        seen.add(node); b = rd(uc, node, 16)
        if len(b) < 16: break
        lst.append((hex(node), hex(struct.unpack_from('<H', b, 8)[0]), b[10]))
        node = struct.unpack_from('<I', b, 4)[0]
    print(f" shutdown_list={lst} hdr={rd(uc, 0xd80aaae8, 32).hex()}")
    # signal table: 0x18/entry, state +0x12, flags +0x11, queue +8
    print(" signals nonzero (sig: state flags +0 +4 +8 +c +10):")
    for sig in range(0x130):
        b = rd(uc, 0xd80ac5ac + sig * 0x18, 0x18)
        if len(b) < 0x18 or not any(b): continue
        w = struct.unpack('<6I', b)
        print(f"  sig {sig:#x} state={b[0x12]} flags={b[0x11]:#x} "
              f"w={[hex(x) for x in w]}")
    # task table: 0x14/entry at 0xd80ac048, 0x45 tasks
    print(" tasks nonzero (idx: words):")
    for i in range(0x45):
        b = rd(uc, 0xd80ac048 + i * 0x14, 0x14)
        if len(b) < 0x14 or not any(b): continue
        print(f"  task {i} ({i:#x}) {[hex(x) for x in struct.unpack('<5I', b)]}")
    ns=rd(uc,0xd80b4990,0x400)
    print(f" name_table nonzero8={[ns[i:i+8].hex() for i in range(0,len(ns),8) if any(ns[i:i+8])][:40]}")
    print(f" dsp rings M2D={bytes(uc.mem_read(M2D_PA, 4 + 16 * 6)).hex()}")
    print(f" dsp rings D2M={bytes(uc.mem_read(D2M_PA, 4 + 16 * 6)).hex()}")
    if getattr(install, 'gss', None):
        gs = install.gss
        print(f" GSS summary cm_regs={gs['cm']}")
        print(f" GSS summary c003/c004 firsts={gs['created']}")
        print(" GSS summary resolve counts (desc,msgid,lr) xN:")
        for k, v in sorted(gs['cnt'].items(), key=lambda kv: str(kv[0])):
            if k[0] == 'resolve':
                print(f"  desc={k[1] and hex(k[1])} msgid={k[2]:#x} lr={k[3]:#010x} x{v}")
    if os.environ.get('MTCCTRL_TRACE'):
        print(f" mtcctrl_state d80aab10 = {rd(uc, 0xd80aab10, 0x28).hex()}")
        print(f" mtcctrl_mode_table d800d0a0 = {rd(uc, 0xd800d0a0, 0x38).hex()}")
        for g in range(26):
            inst = u32(uc, 0xd80aab10 + 0x28 + g * 4)
            if inst:
                print(f"  group{g} inst={inst:#x} head={rd(uc, inst, 0x20).hex()}")
    if getattr(install, 'desc_agg', None):
        dc = install.desc_agg
        for nm in ('agg', 'wagg', 'gagg'):
            for k, v in sorted(dc[nm].items(), key=lambda kv: kv[1][1]):
                print(f" DESC summary {nm} {k} count={v[0]} "
                      f"first={v[1]} last={v[2]}")
        print(f" DESC dbg={dict(dc['dbg'])}")
    if getattr(install, 'grp24wait', None):
        gw = install.grp24wait
        print(f" GW summary grp_events={len(gw['grp'])} lc={len(gw['lc'])} "
              f"res10_replies={len(gw['reply'])} trans={len(gw['trans'])}")
        print(" GW grp tail:")
        for ln in gw['grp'][-40:]: print(f"  {ln}")
        print(" GW lc_cmd tail:")
        for ln in gw['lc'][-60:]: print(f"  {ln}")
        print(" GW res10 reply tail:")
        for ln in gw['reply'][-60:]: print(f"  {ln}")
        print(f" GW pending lc_transition(.,2) not completed: "
              f"{[(hex(k), v) for k, v in gw['pending'].items()]}")
        print(" GW lc_transition tail:")
        for ln in gw['trans'][-40:]: print(f"  {ln}")
        print(" GW c012 by last dispatch (name desc first last n cur self):")
        for (nm, desc), rec in sorted(gw['c012'].items(),
                                      key=lambda kv: kv[1]['last']):
            print(f"  c012 {nm!r} desc={desc and hex(desc)} "
                  f"first={rec['first']} last={rec['last']} n={rec['n']} "
                  f"cur={rec['cur']} self={rec['self']:#x}")
        print(" GW c013 by last dispatch:")
        for (nm, desc), rec in sorted(gw['c013'].items(),
                                      key=lambda kv: kv[1]['last']):
            print(f"  c013 {nm!r} desc={desc and hex(desc)} "
                  f"first={rec['first']} last={rec['last']} n={rec['n']} "
                  f"cur={rec['cur']} self={rec['self']:#x}")
        print(f" GW task_last={dict(sorted(gw['task_last'].items(), key=lambda kv: str(kv[0])))}")
        print(f" GW task_cnt={dict(gw['task_cnt'])}")
        print(f" GW last_by_hook={gw['last']}")
        print(" GW isi_agg (hook,res,recv,send,byte9,cur,lr) n first last msg:")
        for k, v in sorted(gw['isi_agg'].items(), key=lambda kv: kv[1]['last']):
            print(f"  {k[0]} res={k[1]:#x} recv={k[2]:#x} send={k[3]:#x} "
                  f"b9={k[4]:#x} cur={k[5]} lr={k[6]:#010x} n={v['n']} "
                  f"first={v['first']} last={v['last']} msg={v['msg']}")
        print(" GW sig_agg tail by last:")
        for k, v in sorted(gw['sig_agg'].items(),
                           key=lambda kv: kv[1]['last'])[-40:]:
            print(f"  {k[0]} cur={k[1]} r0={k[2]:#x} lr={k[3]:#010x} "
                  f"n={v['n']} first={v['first']} last={v['last']}")
        print(" GW ring tail:")
        for ln in list(gw['ring'])[-60:]: print(f"  {ln}")
    fb = bytes(uc.mem_read(0x1816ed58, 0x38400))  # FB PA range hooked above
    print(f" fb_final bytes ff={fb.count(0xff)} 00={fb.count(0)} other={len(fb)-fb.count(0xff)-fb.count(0)} "
          f"unique={collections.Counter(fb).most_common(6)} wake={dict(install.hs['wake'])}")
    if os.environ.get('GRP24_WAIT_TRACE') and \
            (len(fb) - fb.count(0x00)) > 0 and \
            (len(fb) - fb.count(0xff) - fb.count(0x00)) > 0:
        with open('/tmp/rm561_grp24_fb.bin', 'wb') as _f:
            _f.write(fb)
        with open('/tmp/rm561_grp24_fb.ppm', 'wb') as _f:
            _f.write(b'P6\n240 320\n255\n'); _f.write(fb)
        print(" GW fb_dump=/tmp/rm561_grp24_fb.bin "
              "ppm=/tmp/rm561_grp24_fb.ppm (240x320 RGB888 assumed)")

if __name__ == '__main__':
    n = int(sys.argv[1]) if len(sys.argv) > 1 else 90000000
    st = boot.run(boot.default_cfg(), n, verbose=False)
    hs = install.hs
    print(f"IDLETRACE stop={st['stop']} approx={approx[0]} pc={st['pc']:#010x} "
          f"dsp_stage={hs['stage']} sent={hs['sent']}/{len(MSGS)} m2d={hs['m2d']} "
          f"fb_writes={hs['fb']} fb_nonff={hs['fb_nonff']}")
    print("hook counts (name,lr,r0key) count last:")
    for k, v in counts.most_common(80):
        print(f"  {k[0]} lr={k[1]:#010x} r0={k[2]:#x} x{v} last={last_ev[k]}")
    print(f"pc_hist after {HIST_FROM} top blocks:")
    for a, v in pc_hist.most_common(30):
        print(f"  {a:#010x} {v}")
    print(f"sp samples after {HIST_FROM}: {[(hex(k), v) for k, v in sp_hist.most_common(20)]}")
    print("cbus (rw,dev,reg,lr) count last:")
    for k, v in cbus.most_common(30):
        print(f"  {k[0]} dev={k[1]} reg={k[2]:#x} lr={k[3]:#010x} x{v} last={cbus_last[k]}")
    print("adc (ch,lr) count last:")
    for k, v in adc.most_common(10):
        print(f"  ch={k[0]} lr={k[1]:#010x} x{v} last={adc_last[k]}")
    print(f"mmio after {MMIO_FROM} (acc16=R,17=W addr pc) count last(val):")
    for k, v in mmio.most_common(60):
        print(f"  acc{k[0]} {k[1]:#010x} pc={k[2]:#010x} x{v} last={mmio_last[k][0]} val={mmio_last[k][1]:#x}")
    snapshot(st['uc'])
