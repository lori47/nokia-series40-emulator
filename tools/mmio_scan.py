#!/usr/bin/env python3
"""Step 4 (MMIO inference): statically scan RM-709 BB5 segments for absolute
address literals that look like memory-mapped I/O, cluster them, and infer
peripheral blocks. Metadata only: addresses, counts, offsets, and short
instruction words at example sites. No firmware content is written out.

Method
------
The early segments are an ARM stub that switches to Thumb (add r4,pc,#1;
bx r4), and the main images mix ARM and Thumb, so both modes are scanned
over the same bytes. That means each mode also produces false positives
inside the other mode's code. A literal is only treated as MMIO evidence
when it is corroborated: repeated references, presence in several
segments, and/or a following load/store that dereferences the loaded
register (base + small offset = register access pattern).

Evidence classes collected per segment:
  1. ARM   LDR Rd,[PC,#imm] literal-pool loads (cond=AL) + forward deref
  2. ARM   MOV/MVN Rd,#imm rotated-immediate bases (+ ORR combine) + deref
  3. Thumb LDR Rd,[PC,#imm8*4] literal loads + forward deref
  4. Raw   aligned-word scan, clustered by high 16 bits (pointer tables);
           secondary evidence only, instruction words pollute it

Literal values are classified: RAM 0x80000000-0x83ffffff (64 MB at
0x80000000), RAM-like 0x84000000-0x8fffffff, MMIO candidate
0x01000000-0x7fffffff, high 0xffff0000-0xffffffff (high exception
vectors / negative constants), small <0x01000000, ASCII, unaligned.
Soft-float constants (0x7f800000 inf, 0x7fc00000 NaN, 0x7ff00000 /
0x7ff80000 double inf/NaN halves, ...) and round-decimal constants
(e.g. 0x017d7840 = 25,000,000, a clock rate) are flagged, not counted
as MMIO.

A compressed file (ppm) can be passed with --control to measure the
false-positive noise floor of the same pipeline on non-code data.

Usage:
  mmio_scan.py firmware.mcusw [--control firmware.ppm_ms] > report.txt
  mmio_scan.py firmware.mcusw --control firmware.ppm_ms --json > report.json
"""
import argparse, collections, json, os, sys
from array import array

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from inspect_firmware import parse_bb5

RAM_LO, RAM_HI = 0x80000000, 0x84000000          # 64 MB DDR at 0x80000000
RAM2_LO, RAM2_HI = 0x84000000, 0x90000000        # RAM-like pointers above it
MMIO_LO = 0x01000000                             # below: small ints / offsets
HIGH_LO = 0xFFFF0000                             # high vectors / neg. consts
SOFT_FLOAT = {0x7F800000, 0xFF800000, 0x7FC00000, 0xFFC00000,
              0x7FF00000, 0xFFF00000, 0x7FF80000, 0xFFF80000,
              0xFFE00000, 0x3FF00000, 0xBFF00000, 0x3F800000, 0xBF800000}


def classify(v):
    if v % 4:
        return 'unaligned'
    if all(32 <= (v >> s & 0xFF) < 127 for s in (0, 8, 16, 24)):
        return 'ascii'
    if RAM_LO <= v < RAM_HI:
        return 'ram_80_83'
    if RAM2_LO <= v < RAM2_HI:
        return 'ram2_84_8f'
    if v >= HIGH_LO:
        return 'high_ffff'
    if MMIO_LO <= v < RAM_LO:
        return 'mmio_cand'
    if v < MMIO_LO:
        return 'small'
    return 'other_high'


def flags(v):
    f = []
    if v in SOFT_FLOAT:
        f.append('soft-float-const-like')
    if v and v % 1000000 == 0 and v < RAM_LO:
        f.append(f'round-decimal({v})')
    if v >= 0xFFFF8000:
        f.append('negative-const-like')
    bs = [(v >> sh) & 0xFF for sh in (0, 8, 16, 24)]
    if sum(32 <= c < 127 for c in bs) >= 2 and \
            all(c == 0 or 32 <= c < 127 for c in bs):
        f.append('ascii-fragment-like')
    return f


def is_candidate(v):
    return classify(v) in ('mmio_cand', 'high_ffff', 'ram2_84_8f')


def ror(v, r):
    return ((v >> r) | (v << (32 - r))) & 0xFFFFFFFF if r else v


class Base:
    """Aggregated evidence for one absolute address literal value."""
    __slots__ = ('addr', 'refs', 'deref', 'deref_imm', 'offsets', 'kinds', 'segments',
                 'examples', 'modes')

    def __init__(self, addr):
        self.addr = addr
        self.refs = 0
        self.deref = 0
        self.deref_imm = 0
        self.offsets = collections.Counter()
        self.kinds = collections.Counter()      # (load/store, width)
        self.segments = collections.Counter()
        self.examples = []
        self.modes = collections.Counter()

    def ref(self, seg, mode, seg_off, flash, word):
        self.refs += 1
        self.segments[seg] += 1
        self.modes[mode] += 1
        if len(self.examples) < 3:
            self.examples.append({'segment': seg, 'seg_offset': hex(seg_off),
                                  'flash_addr': hex(flash + seg_off),
                                  'mode': mode, 'instr_word': f'{word:08x}'})

    def access(self, offset, load, width):
        self.deref += 1
        if isinstance(offset, int):
            self.deref_imm += 1
            self.offsets[offset] += 1
        self.kinds[(load, width)] += 1

    def summary(self):
        offs = sorted(self.offsets)
        return {'addr': f'0x{self.addr:08x}', 'class': classify(self.addr),
                'flags': flags(self.addr), 'refs': self.refs,
                'deref_accesses': self.deref, 'deref_imm_offset': self.deref_imm,
                'modes': dict(self.modes),
                'segments': dict(self.segments),
                'access_kinds': {f'{"load" if l else "store"}/{w}': n
                                 for (l, w), n in sorted(self.kinds.items())},
                'offsets': offs[:64], 'offset_count': len(offs),
                'offset_min': offs[0] if offs else None,
                'offset_max': offs[-1] if offs else None,
                'examples': self.examples}


def segments_of(path):
    b = open(path, 'rb').read()
    bb = parse_bb5(b)
    if not bb or 'blocks' not in bb:
        return os.path.basename(path), [('(raw file)', b, 0)]
    segs, cur = [], []
    for x in bb['blocks']:
        if x['type'] == 'data':
            cur.append(x)
        else:
            segs.append((x['name'], cur)); cur = []
    if cur:
        segs.append(('(trailing, no cert)', cur))
    out = []
    for name, ds in segs:
        if not ds:
            continue
        p = b''.join(b[d['offset'] + d['header_size']:
                       d['offset'] + d['header_size'] + d['payload_size']]
                     for d in ds)
        out.append((name, p, ds[0]['flash_addr']))
    return os.path.basename(path), out


# ---------------------------------------------------------------- ARM scan
def scan_arm(name, p, flash, bases, stats):
    w = array('I'); w.frombytes(p[:len(p) // 4 * 4])
    n = len(w)
    for i in range(n):
        v = w[i]
        if v >> 28 != 0xE:
            continue
        base = None; rd = None; mode = None
        if (v >> 26 & 3) == 1 and not (v >> 25 & 1) and not (v >> 22 & 1) \
                and (v >> 20 & 1) and (v >> 16 & 0xF) == 15:
            # LDR Rd,[PC,#imm12] literal load
            tgt = i * 4 + 8 + ((v & 0xFFF) if v >> 23 & 1 else -(v & 0xFFF))
            if not (0 <= tgt <= len(p) - 4 and tgt % 4 == 0):
                continue
            base = w[tgt // 4]; rd = (v >> 12) & 0xF; mode = 'arm-ldr-lit'
            stats['arm_ldr_lit'] += 1
            stats['lit_class:' + classify(base)] += 1
        elif (v >> 25 & 7) == 0b001 and ((v >> 21) & 0xF) in (13, 15):
            # MOV/MVN Rd,#imm8 ROR rot
            imm = ror(v & 0xFF, (v >> 8 & 0xF) * 2)
            base = imm if ((v >> 21) & 0xF) == 13 else (~imm) & 0xFFFFFFFF
            rd = (v >> 12) & 0xF; mode = 'arm-mov-imm'
            if is_candidate(base):
                stats['arm_mov_imm_cand'] += 1
        else:
            continue
        if rd == 15 or not is_candidate(base):
            continue
        b = bases.get(base)
        if b is None:
            b = bases[base] = Base(base)
        b.ref(name, mode, i * 4, flash, v)
        # forward deref tracking: reg -> (base_value, added_offset)
        regs = {rd: (base, 0)}
        for j in range(i + 1, min(i + 13, n)):
            u = w[j]
            if u >> 28 != 0xE:
                continue
            if (u >> 25 & 7) == 0b101:            # B/BL: path ends
                break
            if (u & 0x0FFFFFF0) == 0x012FFF10:    # BX Rm
                break
            if (u >> 26 & 3) == 1 and (u >> 24 & 1):
                # LDR/STR/B imm or reg offset, pre-indexed
                rn = (u >> 16) & 0xF; rd2 = (u >> 12) & 0xF
                if rn in regs:
                    bv, added = regs[rn]
                    off = added + ((u & 0xFFF) if u >> 23 & 1 else -(u & 0xFFF)) \
                        if not (u >> 25 & 1) else 'reg'
                    bases[bv].access(off, bool(u >> 20 & 1),
                                     'byte' if u >> 22 & 1 else 'word')
                if (u >> 20 & 1) and rd2 in regs and rd2 != rn:
                    del regs[rd2]
                continue
            if (u >> 25 & 7) == 0 and (u >> 22 & 1) and (u >> 7 & 1) \
                    and (u >> 4 & 1) and (u >> 5 & 3):
                # LDRH/STRH/LDRSB/LDRSH imm
                rn = (u >> 16) & 0xF; rd2 = (u >> 12) & 0xF
                if rn in regs:
                    bv, added = regs[rn]
                    imm = ((u >> 8 & 0xF) << 4) | (u & 0xF)
                    bases[bv].access(added + (imm if u >> 23 & 1 else -imm),
                                     bool(u >> 20 & 1), 'half')
                if (u >> 20 & 1) and rd2 in regs and rd2 != rn:
                    del regs[rd2]
                continue
            if (u >> 25 & 7) == 0b100:
                # LDM/STM base register
                rn = (u >> 16) & 0xF
                if rn in regs:
                    bv, added = regs[rn]
                    bases[bv].access(added, bool(u >> 20 & 1), 'multi')
                continue
            if (u >> 26 & 3) == 0:
                # data processing: propagate ADD/SUB/ORR/MOV, else kill Rd
                op = (u >> 21) & 0xF; rn = (u >> 16) & 0xF; rd2 = (u >> 12) & 0xF
                if op in (8, 9, 10, 11):          # TST/TEQ/CMP/CMN: no write
                    continue
                if rn in regs and (u >> 25 & 1) and op in (4, 2, 12):
                    bv, added = regs[rn]
                    imm = ror(u & 0xFF, (u >> 8 & 0xF) * 2)
                    if op == 12:                  # ORR: new base value
                        nb = bv | imm
                        if nb != bv and is_candidate(nb):
                            if nb not in bases:
                                bases[nb] = Base(nb)
                            bases[nb].ref(name, 'arm-mov-orr', j * 4, flash, u)
                            regs[rd2] = (nb, added)
                            continue
                    regs[rd2] = (bv, added + (imm if op == 4 else -imm))
                elif op == 13 and not (u >> 25 & 1) and (u & 0xF) in regs \
                        and ((u >> 4) & 0xFF) == 0:
                    regs[rd2] = regs[u & 0xF]    # MOV Rd,Rm
                elif rd2 in regs:
                    del regs[rd2]
                if not regs:
                    break


# -------------------------------------------------------------- Thumb scan
def scan_thumb(name, p, flash, bases, stats):
    h = array('H'); h.frombytes(p[:len(p) // 2 * 2])
    w = array('I'); w.frombytes(p[:len(p) // 4 * 4])
    n = len(h)
    for i in range(n):
        v = h[i]
        if v >> 11 != 0b01001:                    # LDR Rd,[PC,#imm8*4]
            continue
        tgt = ((i * 2 + 4) & ~3) + (v & 0xFF) * 4
        if tgt + 4 > len(p):
            continue
        base = w[tgt // 4]
        stats['thumb_ldr_lit'] += 1
        stats['lit_class:' + classify(base)] += 1
        if not is_candidate(base):
            continue
        rd = (v >> 8) & 7
        b = bases.get(base)
        if b is None:
            b = bases[base] = Base(base)
        b.ref(name, 'thumb-ldr-lit', i * 2, flash, v)
        regs = {rd: 0}                            # reg -> added offset
        for j in range(i + 1, min(i + 15, n)):
            u = h[j]
            if (u >> 13) == 0b111:                # B/BL: path ends
                break
            if (u >> 8) == 0b01000111:            # BX/BLX Rm
                break
            if (u >> 12) == 0b1011 and (u >> 8 & 0xF) == 0b1101:
                break                             # POP {..,pc} approx
            if (u >> 13) == 0b011 and not (u >> 12 & 1):
                # LDR/STR word imm5: 0110 L imm5 Rn Rd (byte is 0111)
                rn = (u >> 3) & 7; rd2 = u & 7
                if rn in regs:
                    off = regs[rn] + ((u >> 6) & 0x1F) * 4
                    b.access(off, bool(u >> 11 & 1), 'word')
                if (u >> 11 & 1) and rd2 in regs and rd2 != rn:
                    del regs[rd2]
            elif (u >> 13) == 0b011 and (u >> 12 & 1):
                # LDRB/STRB imm5: 0111 L imm5 Rn Rd
                rn = (u >> 3) & 7; rd2 = u & 7
                if rn in regs:
                    b.access(regs[rn] + ((u >> 6) & 0x1F),
                             bool(u >> 11 & 1), 'byte')
                if (u >> 11 & 1) and rd2 in regs and rd2 != rn:
                    del regs[rd2]
            elif (u >> 12) == 0b1000:
                # LDRH/STRH imm5
                rn = (u >> 3) & 7; rd2 = u & 7
                if rn in regs:
                    b.access(regs[rn] + ((u >> 6) & 0x1F) * 2,
                             bool(u >> 11 & 1), 'half')
                if (u >> 11 & 1) and rd2 in regs and rd2 != rn:
                    del regs[rd2]
            elif (u >> 12) == 0b0101:
                # LDR/STR/B/H reg offset: 0101 op Rm Rn Rd
                rn = (u >> 3) & 7; rd2 = u & 7
                if rn in regs:
                    b.access('reg', bool(u >> 11 & 1), 'reg-off')
                if (u >> 11 & 1) and rd2 in regs and rd2 != rn:
                    del regs[rd2]
            elif (u >> 10) == 0b010001 and (u >> 8 & 3) == 2:
                # MOV Rd,Rm (high regs)
                rm = (u >> 3) & 0xF; rd2 = (u & 7) | ((u >> 7 & 1) << 3)
                if rm in regs and rd2 < 8:
                    regs[rd2] = regs[rm]
                elif rd2 in regs:
                    del regs[rd2]
            elif (u >> 11) == 0b00110:            # ADD Rd,#imm8
                rd2 = (u >> 8) & 7
                if rd2 in regs:
                    regs[rd2] += u & 0xFF
            elif (u >> 11) == 0b00111:            # SUB Rd,#imm8
                rd2 = (u >> 8) & 7
                if rd2 in regs:
                    regs[rd2] -= u & 0xFF
            elif (u >> 9) == 0b0001110:           # ADD Rd,Rn,#imm3
                rd2 = u & 7; rn = (u >> 3) & 7
                if rn in regs:
                    regs[rd2] = regs[rn] + ((u >> 6) & 7)
                elif rd2 in regs:
                    del regs[rd2]
            elif (u >> 9) == 0b0001111:           # SUB Rd,Rn,#imm3
                rd2 = u & 7; rn = (u >> 3) & 7
                if rn in regs:
                    regs[rd2] = regs[rn] - ((u >> 6) & 7)
                elif rd2 in regs:
                    del regs[rd2]
            elif (u >> 11) == 0b00100:            # MOV Rd,#imm8
                rd2 = (u >> 8) & 7
                if rd2 in regs:
                    del regs[rd2]
            elif (u >> 11) == 0b10011:            # LDR Rd,[SP,#imm]
                rd2 = (u >> 8) & 7
                if rd2 in regs:
                    del regs[rd2]
            if not regs:
                break


# ---------------------------------------------------------------- raw scan
def scan_raw(p):
    w = array('I'); w.frombytes(p[:len(p) // 4 * 4])
    hi = collections.Counter(); exact = collections.Counter()
    for v in w:
        if MMIO_LO <= v < RAM_LO and v % 4 == 0 and classify(v) == 'mmio_cand':
            hi[v >> 16] += 1
            exact[v] += 1
    return hi, exact


def analyze_file(path):
    fname, segs = segments_of(path)
    bases = {}
    seg_info = []
    for name, p, flash in segs:
        stats = collections.Counter()
        scan_arm(name, p, flash, bases, stats)
        scan_thumb(name, p, flash, bases, stats)
        raw_hi, raw_exact = scan_raw(p)
        seg_info.append({
            'segment_cert_after': name, 'flash': hex(flash),
            'payload_bytes': len(p),
            'arm_ldr_lit': stats['arm_ldr_lit'],
            'thumb_ldr_lit': stats['thumb_ldr_lit'],
            'arm_mov_imm_cand': stats['arm_mov_imm_cand'],
            'literal_classes': {k[10:]: v for k, v in sorted(stats.items())
                                if k.startswith('lit_class:')},
            'raw_hi16_top': [[f'0x{k<<16:08x}', v] for k, v in raw_hi.most_common(10)],
            'raw_exact_top': [[f'0x{k:08x}', v] for k, v in raw_exact.most_common(10)],
        })
    # clusters by high 16 bits (= 64 KiB block) over candidate bases
    clusters = {}
    for b in bases.values():
        c = clusters.setdefault(b.addr >> 16, {
            'block64k': f'0x{b.addr & ~0xFFFF:08x}', 'refs': 0, 'deref': 0,
            'distinct_bases': 0, 'min_addr': b.addr, 'max_addr': b.addr,
            'segments': collections.Counter(), 'top_bases': []})
        c['refs'] += b.refs; c['deref'] += b.deref
        c['distinct_bases'] += 1
        c['min_addr'] = min(c['min_addr'], b.addr)
        c['max_addr'] = max(c['max_addr'], b.addr)
        c['segments'].update(b.segments)
        c['top_bases'].append(b)
    cluster_list = []
    for c in sorted(clusters.values(),
                    key=lambda c: -(c['deref'] + c['refs'])):
        top = sorted(c.pop('top_bases'),
                     key=lambda b: -(b.deref + b.refs))[:6]
        c['min_addr'] = f"0x{c['min_addr']:08x}"; c['max_addr'] = f"0x{c['max_addr']:08x}"
        c['segments'] = dict(c['segments'])
        c['top_bases'] = [{'addr': f'0x{b.addr:08x}', 'refs': b.refs,
                           'deref': b.deref} for b in top]
        cluster_list.append(c)
    ranked = sorted(bases.values(), key=lambda b: -(b.deref + b.refs))
    return {'file': fname, 'segments': seg_info, 'clusters': cluster_list,
            'bases': ranked}


EARLY = ('PRIMAPP', 'RAP3NAND', 'PASUBTOC')
MAIN = EARLY + ('MCUSW', 'MCUSW1')


def tiers(bases):
    """Confidence tiers. The ppm control shows a single segment of
    compressed data can produce refs+deref patterns, so Tier A requires
    corroboration across independent segments; Tier B requires a strong
    dereference pattern inside a 64 KiB block already established by a
    Tier A base; Tier C is everything else strong-looking (GENIO_INIT /
    trailing only, or uncorroborated) and is lower confidence."""
    def ok(b):
        return classify(b.addr) in ('mmio_cand', 'high_ffff') and not flags(b.addr)
    tier_a = [b for b in bases if ok(b) and
              ((b.refs >= 4 and b.deref_imm >= 4) or b.deref_imm >= 10) and
              sum(1 for s in MAIN if s in b.segments) >= 2]
    blocks_a = {b.addr >> 16 for b in tier_a}
    tier_b = [b for b in bases if ok(b) and b not in tier_a and
              b.deref_imm >= 10 and b.refs >= 5 and
              any(s in MAIN for s in b.segments) and
              (b.addr >> 16) in blocks_a]
    tier_c = [b for b in bases if ok(b) and b not in tier_a and
              b not in tier_b and b.deref_imm >= 10 and b.refs >= 5]
    return tier_a, tier_b, tier_c


def fmt_base(b):
    s = b.summary()
    offs = s['offsets']
    off_txt = ','.join(hex(o) if o >= 0 else '-' + hex(-o) for o in offs[:14])
    if s['offset_count'] > 14:
        off_txt += f",...({s['offset_count']} distinct)"
    kinds = ' '.join(f'{k}x{v}' for k, v in s['access_kinds'].items())
    segs = ','.join(f'{k}x{v}' for k, v in
                    sorted(s['segments'].items(), key=lambda kv: -kv[1]))
    fl = (' [' + ';'.join(s['flags']) + ']') if s['flags'] else ''
    return (f"  {s['addr']} refs {s['refs']} deref {s['deref_accesses']} "
            f"(imm-off {s['deref_imm_offset']}; {kinds or '-'}) "
            f"offs [{off_txt or '-'}] segs {segs}{fl}")


def report_text(res, control):
    out = []
    out.append(f"MMIO literal scan: {res['file']}")
    out.append('Method: ARM LDR-literal + MOV-imm and Thumb LDR-literal '
               'scans with forward dereference tracking; raw aligned-word '
               'clusters as secondary evidence (JSON). Both modes scanned '
               'over the same bytes (mixed ARM/Thumb images), so single '
               'uncorroborated hits are noise. Tiers: A = dereferenced '
               'base referenced from >=2 early/main segments; B = strong '
               'deref pattern in a 64KiB block established by Tier A; '
               'C = strong-looking but GENIO/trailing-only or '
               'uncorroborated (control file shows such patterns also '
               'arise in compressed data).')
    out.append('')
    out.append('Per-segment literal classes (ARM+Thumb LDR-literal values):')
    for s in res['segments']:
        out.append(f"  [{s['segment_cert_after']}] flash {s['flash']} "
                   f"{s['payload_bytes']}B arm_lit {s['arm_ldr_lit']} "
                   f"thumb_lit {s['thumb_ldr_lit']} "
                   f"classes {s['literal_classes']}")
        out.append(f"    raw-word hi16 top {s['raw_hi16_top'][:5]}")
        out.append(f"    raw-word exact top {s['raw_exact_top'][:5]}")
    tier_a, tier_b, tier_c = tiers(res['bases'])
    out.append('')
    out.append('Inferred regions from Tier A+B bases, by 1 MiB block:')
    regions = collections.defaultdict(lambda: [0, 0, 0])
    for b in tier_a + tier_b:
        r = regions[b.addr >> 20]
        r[0] += 1; r[1] += b.refs; r[2] += b.deref_imm
    for k in sorted(regions):
        n, refs, deref = regions[k]
        out.append(f"  0x{k << 20:08x}-0x{(k << 20) + 0xFFFFF:08x} "
                   f"bases {n} refs {refs} deref_imm {deref}")
    out.append('')
    out.append('MMIO-candidate clusters by high 16 bits (64 KiB block), '
               'excluding RAM-like 0x84-0x8f; top 25 by refs+deref:')
    shown = 0
    for c in res['clusters']:
        if 0x8400 <= int(c['block64k'], 16) >> 16 <= 0x8FFF:
            continue
        top = ' '.join(f"{t['addr']}(r{t['refs']}/d{t['deref']})"
                       for t in c['top_bases'][:4])
        segs = ','.join(f'{k}x{v}' for k, v in
                        sorted(c['segments'].items(), key=lambda kv: -kv[1])[:3])
        out.append(f"  {c['block64k']} refs {c['refs']} deref {c['deref']} "
                   f"bases {c['distinct_bases']} range "
                   f"{c['min_addr']}-{c['max_addr']} segs {segs} top {top}")
        shown += 1
        if shown >= 25:
            break
    for label, tier in (('Tier A bases (cross-segment corroborated)',
                         tier_a),
                        ('Tier B bases (strong deref, Tier A block)', tier_b),
                        ('Tier C bases (lower confidence, max 40 shown)',
                         tier_c[:40])):
        out.append('')
        out.append(f'{label}: {len(tier)}')
        for b in tier:
            out.append(fmt_base(b))
    out.append('')
    out.append('Early-segment bases (PRIMAPP/RAP3NAND/PASUBTOC, '
               'refs>=2 or deref_imm>=1, unflagged):')
    for b in res['bases']:
        if any(s in EARLY for s in b.segments) and \
                classify(b.addr) in ('mmio_cand', 'high_ffff') and \
                not flags(b.addr) and (b.refs >= 2 or b.deref_imm >= 1):
            out.append(fmt_base(b))
    out.append('')
    refs_only = [b for b in res['bases']
                 if classify(b.addr) in ('mmio_cand', 'high_ffff')
                 and not flags(b.addr) and b.deref_imm == 0 and b.refs >= 20]
    out.append(f'Referenced >=20x but never dereferenced with imm offset '
               f'({len(refs_only)}, max 25 shown; constants, table '
               'pointers, or bases passed to functions - not MMIO proof):')
    for b in refs_only[:25]:
        out.append(fmt_base(b))
    out.append('')
    ram2 = [b for b in res['bases'] if classify(b.addr) == 'ram2_84_8f'
            and (b.refs >= 10 or b.deref >= 10)]
    out.append(f'RAM-like bases 0x84000000-0x8fffffff with refs>=10 or '
               f'deref>=10 ({len(ram2)}, max 15 shown; second RAM window '
               'or another image link base, not MMIO):')
    for b in ram2[:15]:
        out.append(fmt_base(b))
    out.append('')
    flagged = [b for b in res['bases'] if flags(b.addr) and b.refs >= 5]
    out.append('Flagged constants with refs>=5 (soft-float / round-decimal '
               'clock rates / negative / ASCII fragment; not MMIO):')
    for b in flagged[:25]:
        out.append(fmt_base(b))
    if control:
        ca, cb, cc = tiers(control['bases'])
        out.append('')
        out.append(f"Control (compressed non-code file {control['file']}): "
                   'same pipeline, noise floor.')
        for s in control['segments']:
            out.append(f"  [{s['segment_cert_after']}] {s['payload_bytes']}B "
                       f"arm_lit {s['arm_ldr_lit']} thumb_lit "
                       f"{s['thumb_ldr_lit']} classes {s['literal_classes']}")
        out.append(f'  control tiers: A {len(ca)} B {len(cb)} C {len(cc)} '
                   '(single segment, so A/B are impossible by construction; '
                   'C count is the noise level for uncorroborated bases)')
        for b in cc[:8]:
            out.append('  ' + fmt_base(b).strip())
    return '\n'.join(out) + '\n'


def report_json(res, control):
    def pack(r):
        ta, tb, tc = tiers(r['bases'])
        keep = [b for b in r['bases'] if b in ta or b in tb or b in tc
                or b.refs >= 10 or b.deref_imm >= 10]
        return {'file': r['file'], 'segments': r['segments'],
                'clusters_top60': r['clusters'][:60],
                'tier_a': [f'0x{b.addr:08x}' for b in ta],
                'tier_b': [f'0x{b.addr:08x}' for b in tb],
                'tier_c_count': len(tc),
                'bases_tier_or_refs_ge10_or_deref_imm_ge10': [b.summary() for b in keep],
                'bases_total_distinct_candidates': len(r['bases']),
                'bases_included': len(keep)}
    return {'method': 'ARM LDR-literal + MOV-imm, Thumb LDR-literal, '
                      'forward deref tracking, raw hi16 clusters; '
                      'metadata only',
            'ram_assumed': '0x80000000-0x83ffffff',
            'result': pack(res),
            'control': pack(control) if control else None}


if __name__ == '__main__':
    ap = argparse.ArgumentParser()
    ap.add_argument('file')
    ap.add_argument('--control', help='compressed non-code file (ppm) '
                                      'for noise-floor comparison')
    ap.add_argument('--json', action='store_true')
    a = ap.parse_args()
    res = analyze_file(a.file)
    control = analyze_file(a.control) if a.control else None
    if a.json:
        print(json.dumps(report_json(res, control), indent=2))
    else:
        print(report_text(res, control), end='')
