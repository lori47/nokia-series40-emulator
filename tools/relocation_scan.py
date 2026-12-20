#!/usr/bin/env python3
"""Relocation / load-base scan for RM-709 BB5 mcusw segments (metadata only).

For each large contiguous flash run in a user-supplied .mcusw this reports:
  * header handler pointers and the load base they imply (ptr - target offset)
  * pointer-value distribution and ptr-minus-location delta buckets
  * ARM/Thumb LDR-literal pointer clusters (heuristic; false positives occur
    where the other instruction set's code is scanned)
  * a candidate-base scan (64 KiB steps): unique pointer values are scored by
    how many land exactly on ASCII string starts / Thumb PUSH{..,LR} /
    ARM PUSH prologues inside the same segment, with shifted-base controls.
    Unique values are essential: counting duplicates lets one repeated
    pointer value fake a base (seen in GENIO: one value x1639).
  * 64 KiB entropy windows, zero/0xFF runs, known compression signatures and
    zlib trial-decompression at signature offsets (sizes only, no content)
  * embedded ELF modules (header/program/dynamic metadata only)

No firmware content is written out beyond header pointer words already
reported by analyze_segments.py. Usage:
  relocation_scan.py file.mcusw            > reports/relocation.txt
  relocation_scan.py --json file.mcusw     > reports/relocation.json
numpy is used when available for the base scan; a slower stdlib path with
identical scoring is used otherwise.
"""
import argparse, collections, json, re, struct, sys, zlib
from inspect_firmware import parse_bb5, entropy

try:
    import numpy as np
except ImportError:  # pragma: no cover
    np = None

LABELS = {0xE0400: 'MCUSW', 0x420400: 'MCUSW1', 0x1300400: 'GENIO',
          0x2600400: 'TRAILING'}
PTR_LO, PTR_HI = 0x80000000, 0x84000000
BASE_LO, BASE_HI, BASE_STEP = 0x7FF00000, 0x82000000, 0x10000
SIGS = {
    'zlib_78xx': rb'\x78[\x01\x5e\x9c\xda]', 'gzip': rb'\x1f\x8b\x08',
    'bzip2': rb'BZh[1-9]', 'xz': rb'\xfd7zXZ\x00', 'zstd': rb'\x28\xb5\x2f\xfd',
    'lz4_frame': rb'\x04\x22\x4d\x18', '7z': rb'7z\xbc\xaf\x27\x1c',
    'zip': rb'PK\x03\x04', 'elf': rb'\x7fELF', 'lzo': rb'\x89LZO',
    'quicklz': rb'QLZ', 'aplib': rb'aPLib',
}


def segments(b, bb):
    data = [x for x in bb['blocks'] if x['type'] == 'data']
    runs, cur = [], [data[0]]
    for prev, x in zip(data, data[1:]):
        if x['flash_addr'] == prev['flash_addr'] + prev['payload_size']:
            cur.append(x)
        else:
            runs.append(cur); cur = [x]
    runs.append(cur)
    out = []
    for r in runs:
        p = b''.join(b[x['offset'] + x['header_size']:
                       x['offset'] + x['header_size'] + x['payload_size']]
                     for x in r)
        if len(p) >= 100000:
            out.append({'label': LABELS.get(r[0]['flash_addr'],
                                            f"flash_{r[0]['flash_addr']:#x}"),
                        'flash_addr': r[0]['flash_addr'], 'payload': p})
    return out


def words(p):
    return struct.unpack(f'<{len(p) // 4}I', p[:len(p) // 4 * 4])


def target_sets(p):
    """Boolean offset sets: string starts, Thumb PUSH{..,LR}, ARM PUSH."""
    str_off = [m.start() for m in re.finditer(rb'[\x20-\x7e]{8,}', p)]
    th_off = [i * 2 for i in range(len(p) // 2)
              if struct.unpack_from('<H', p, i * 2)[0] & 0xFF00 == 0xB500] \
        if np is None else None
    if np is not None:
        hw = np.frombuffer(p[:len(p) // 2 * 2], dtype='<u2')
        w = np.frombuffer(p[:len(p) // 4 * 4], dtype='<u4')
        th_off = (np.where((hw & 0xFF00) == 0xB500)[0] * 2).tolist()
        arm_off = (np.where((w & 0xFFFF0000) == 0xE92D0000)[0] * 4).tolist()
    else:
        arm_off = [i * 4 for i, v in enumerate(words(p))
                   if v & 0xFFFF0000 == 0xE92D0000]
    return str_off, th_off, arm_off


def base_scan(uniq_vals, size, str_off, th_off, arm_off):
    """Score candidate bases; returns list of dicts sorted by base."""
    odd = [v - 1 for v in uniq_vals if v & 1]          # Thumb fn pointers
    even = [v for v in uniq_vals if v % 4 == 0]        # ARM fn / data ptrs
    rows = []
    if np is not None:
        def boolarr(offs):
            a = np.zeros(size, bool); a[np.array(offs, dtype=np.int64)] = True
            return a
        is_str, is_th, is_arm = boolarr(str_off), boolarr(th_off), boolarr(arm_off)
        vals = np.array(uniq_vals, dtype=np.int64)
        odd_a = np.array(odd, dtype=np.int64); even_a = np.array(even, dtype=np.int64)
        for base in range(BASE_LO, BASE_HI + 1, BASE_STEP):
            def hits(arr, table):
                o = arr - base; m = (o >= 0) & (o < size)
                return int(table[o[m]].sum()) if m.any() else 0, int(m.sum())
            st, inr = hits(vals, is_str)
            th, odd_in = hits(odd_a, is_th)
            ar, even_in = hits(even_a, is_arm)
            rows.append({'base': base, 'string_hits': st, 'thumb_push_hits': th,
                         'arm_push_hits': ar, 'uniq_in_range': inr,
                         'odd_in_range': odd_in, 'even_in_range': even_in})
    else:
        sset, tset, aset = set(str_off), set(th_off), set(arm_off)
        for base in range(BASE_LO, BASE_HI + 1, BASE_STEP):
            rows.append({
                'base': base,
                'string_hits': sum(1 for v in uniq_vals if v - base in sset),
                'thumb_push_hits': sum(1 for v in odd if v - base in tset),
                'arm_push_hits': sum(1 for v in even if v - base in aset),
                'uniq_in_range': sum(1 for v in uniq_vals if 0 <= v - base < size),
                'odd_in_range': sum(1 for v in odd if 0 <= v - base < size),
                'even_in_range': sum(1 for v in even if 0 <= v - base < size)})
    return rows


def string_hits_at(uniq_vals, size, str_set, base):
    return sum(1 for v in uniq_vals if v - base in str_set)


def ldr_literals(p):
    """ARM LDR Rd,[PC,#imm] and Thumb LDR Rd,[PC,#imm] literal values in
    pointer range. Heuristic: each scan false-positives on the other ISA."""
    w = words(p); arm, thumb = [], []
    for i, v in enumerate(w):
        if v & 0x0FFF0000 in (0x059F0000, 0x051F0000):
            t = i * 4 + 8 + ((v & 0xFFF) if v & 0x800000 else -(v & 0xFFF))
            if 0 <= t + 4 <= len(p):
                lv = struct.unpack_from('<I', p, t)[0]
                if PTR_LO <= lv < PTR_HI:
                    arm.append(lv)
    for i in range(len(p) // 2):
        hw = struct.unpack_from('<H', p, i * 2)[0]
        if hw & 0xF800 == 0x4800:
            t = ((i * 2 + 4) & ~3) + (hw & 0xFF) * 4
            if 0 <= t + 4 <= len(p):
                lv = struct.unpack_from('<I', p, t)[0]
                if PTR_LO <= lv < PTR_HI:
                    thumb.append(lv)
    def summ(vals):
        return {'count': len(vals), 'unique': len(set(vals)),
                'top_64k_buckets': [[hex(k << 16), c] for k, c in
                                    collections.Counter(v >> 16 for v in vals)
                                    .most_common(8)]}
    return {'arm_ldr_literal_ptrs': summ(arm),
            'thumb_ldr_literal_ptrs': summ(thumb)}


def elf_modules(p):
    out = []
    for m in re.finditer(rb'\x7fELF', p):
        o = m.start()
        if o + 52 > len(p) or p[o + 4] != 1 or p[o + 5] != 1:
            continue
        etype, mach = struct.unpack_from('<HH', p, o + 16)
        entry, phoff = struct.unpack_from('<II', p, o + 24)
        phentsize, phnum = struct.unpack_from('<HH', p, o + 42)
        phdrs, dyn = [], {}
        for i in range(min(phnum, 16)):
            if o + phoff + i * phentsize + 32 > len(p):
                break
            pt, po, pv, _pp, pf, pm, fl, al = struct.unpack_from(
                '<IIIIIIII', p, o + phoff + i * phentsize)
            phdrs.append({'type': hex(pt), 'offset': hex(po),
                          'vaddr': hex(pv), 'filesz': hex(pf),
                          'memsz': hex(pm), 'flags': fl, 'align': hex(al)})
            if pt == 2:  # PT_DYNAMIC
                for j in range(pf // 8):
                    if o + po + j * 8 + 8 > len(p):
                        break
                    tag, val = struct.unpack_from('<iI', p, o + po + j * 8)
                    dyn[str(tag)] = hex(val)
                    if tag == 0:
                        break
        # DT_REL=17, DT_RELSZ=18, DT_JMPREL=23, DT_PLTRELSZ=2
        relsz = int(dyn.get('18', '0'), 16)
        out.append({'offset': hex(o), 'e_type': etype, 'e_machine': mach,
                    'entry': hex(entry), 'phdrs': phdrs,
                    'dynamic_tags': dyn,
                    'rel_relocation_count_est': relsz // 8 if relsz else 0})
    return out


def analyze_segment(seg):
    p, size = seg['payload'], len(seg['payload'])
    w = words(p)
    ptr_locs = [(i * 4, v) for i, v in enumerate(w) if PTR_LO <= v < PTR_HI]
    uniq = sorted(set(v for _, v in ptr_locs))
    dup = collections.Counter(v for _, v in ptr_locs)
    str_off, th_off, arm_off = target_sets(p)
    str_set = set(str_off)
    rows = base_scan(uniq, size, str_off, th_off, arm_off)
    top = lambda key: sorted(rows, key=lambda r: -r[key])[:5]
    fmt = lambda r: {'base': hex(r['base']), 'string_hits': r['string_hits'],
                     'thumb_push_hits': r['thumb_push_hits'],
                     'arm_push_hits': r['arm_push_hits'],
                     'uniq_in_range': r['uniq_in_range']}
    # header pointers: first 7 words; implied base if low targets < 0x1000
    hdr = list(w[:7])
    implied = None
    low = [v for v in hdr[:6] if PTR_LO <= v < PTR_HI and v & 0xFFFF < 0x1000]
    if len(low) >= 5:
        cand = collections.Counter(v & ~0xFFFF for v in low)
        implied, _ = cand.most_common(1)[0]
    hdr_info = {'first_7_words': [f'{v:08x}' for v in hdr],
                'implied_base_from_low_targets': hex(implied) if implied else None,
                'targets_at_implied_base': [
                    {'ptr': hex(v),
                     'offset': hex(v - implied) if implied and v >= implied else None,
                     'word_at_offset': (f"{w[(v - implied) // 4]:08x}"
                                        if implied and 0 <= v - implied < size - 4
                                        and (v - implied) % 4 == 0 else None)}
                    for v in hdr] if implied else []}
    controls = {}
    for label, base in (('best_string_base', top('string_hits')[0]['base']),
                        ('implied_header_base', implied)):
        if base:
            controls[label] = {f'{d:+#x}': string_hits_at(uniq, size, str_set,
                                                          base + d)
                               for d in (-0x10000, -0x1000, -4, 0, 4, 0x1000,
                                         0x10000)}
            controls[label]['base'] = hex(base)
    # entropy windows + runs
    wins = [{'offset': hex(i), 'entropy': round(entropy(p[i:i + 65536]), 3),
             'zero_ratio': round(p[i:i + 65536].count(0) /
                                 max(1, len(p[i:i + 65536])), 3)}
            for i in range(0, size, 65536)]
    def long_runs(byte):
        out, start = [], None
        for i, c in enumerate(p):
            if c == byte and start is None:
                start = i
            elif c != byte and start is not None:
                if i - start >= 4096:
                    out.append({'length': i - start, 'offset': hex(start)})
                start = None
        return sorted(out, key=lambda r: -r['length'])[:8]
    # compression signatures + zlib trials (sizes only)
    sigs, zlib_ok = {}, []
    for name, pat in SIGS.items():
        ms = [m.start() for m in re.finditer(pat, p)]
        if ms:
            sigs[name] = {'count': len(ms),
                          'first_offsets': [hex(x) for x in ms[:5]]}
    for m in re.finditer(SIGS['zlib_78xx'], p):
        try:
            d = zlib.decompressobj()
            out = d.decompress(p[m.start():m.start() + 262144], 262144)
            if len(out) > 1024 and d.eof:
                zlib_ok.append({'offset': hex(m.start()),
                                'decompressed_bytes': len(out)})
        except zlib.error:
            pass
    # 512 KiB code/data profile
    profile = []
    for i in range(0, size, 524288):
        c = p[i:i + 524288]; cw = words(c)
        profile.append({
            'offset': hex(i), 'entropy': round(entropy(c), 3),
            'cond_al_frac': round(sum(1 for v in cw if v >> 28 == 0xE) /
                                  max(1, len(cw)), 3),
            'bx_lr': sum(1 for v in cw if v == 0xE12FFF1E),
            'thumb_push_lr_halfwords': sum(
                1 for j in range(len(c) // 2)
                if struct.unpack_from('<H', c, j * 2)[0] & 0xFF00 == 0xB500),
            'zero_ratio': round(c.count(0) / max(1, len(c)), 3),
            'strings_ge8': len(re.findall(rb'[\x20-\x7e]{8,}', c))})
    vals_sorted = sorted(v for _, v in ptr_locs)
    pct = lambda q: hex(vals_sorted[min(len(vals_sorted) - 1,
                                        int(q * len(vals_sorted)))]) \
        if vals_sorted else None
    return {
        'label': seg['label'], 'flash_addr': hex(seg['flash_addr']),
        'size': size, 'size_hex': hex(size),
        'header': hdr_info,
        'pointers': {
            'aligned_words_in_0x80000000_0x83ffffff': len(ptr_locs),
            'unique_values': len(uniq),
            'odd_values_unique': sum(1 for v in uniq if v & 1),
            'even4_values_unique': sum(1 for v in uniq if v % 4 == 0),
            'most_repeated_value': (hex(dup.most_common(1)[0][0])
                                    if dup else None),
            'most_repeated_count': dup.most_common(1)[0][1] if dup else 0,
            'percentiles_all': {str(q): pct(q)
                                for q in (0, 0.05, 0.25, 0.5, 0.75, 0.95, 1.0)},
            'top_64k_buckets_all': [[hex(k << 16), c] for k, c in
                                    collections.Counter(v >> 16 for _, v in ptr_locs)
                                    .most_common(10)],
            'ptr_minus_location_top_1mb_delta_buckets': [
                [hex(k << 20), c] for k, c in
                collections.Counter((v - loc) >> 20 for loc, v in ptr_locs)
                .most_common(8)],
        },
        'ldr_literals': ldr_literals(p),
        'strings_ge8_count': len(str_off),
        'base_scan_64k_step': {
            'range': [hex(BASE_LO), hex(BASE_HI)],
            'top_by_string_hits': [fmt(r) for r in top('string_hits')],
            'top_by_thumb_push_hits': [fmt(r) for r in top('thumb_push_hits')],
            'top_by_arm_push_hits': [fmt(r) for r in top('arm_push_hits')],
            'shifted_base_string_controls_unique': controls,
        },
        'entropy_64k': {
            'min': min(x['entropy'] for x in wins),
            'max': max(x['entropy'] for x in wins),
            'windows_over_7_3': [x for x in wins if x['entropy'] > 7.3],
            'windows_under_3': sum(1 for x in wins if x['entropy'] < 3),
            'window_count': len(wins)},
        'zero_runs_ge_4k': long_runs(0), 'ff_runs_ge_4k': long_runs(255),
        'compression_signatures': sigs,
        'zlib_trial_successes_over_1k': zlib_ok,
        'elf_modules': elf_modules(p),
        'profile_512k': profile,
        '_uniq': uniq, '_targets': (str_off, th_off, arm_off),
    }


def cross_scan(segs_info):
    """Unique pointers of each segment scored against other segments'
    string starts (64 KiB base steps). Dense string regions make broad,
    spurious peaks; treat as exploratory only."""
    out = {}
    for src in segs_info:
        for dst in segs_info:
            if src is dst:
                continue
            rows = base_scan(src['_uniq'], dst['size'], *dst['_targets'])
            best = max(rows, key=lambda r: r['string_hits'])
            out[f"{src['label']}->{dst['label']}"] = {
                'best_base': hex(best['base']),
                'string_hits': best['string_hits'],
                'thumb_push_hits': best['thumb_push_hits']}
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('file'); ap.add_argument('--json', action='store_true')
    a = ap.parse_args()
    b = open(a.file, 'rb').read(); bb = parse_bb5(b)
    if not bb or 'blocks' not in bb:
        print('not a BB5/FIASCO file', file=sys.stderr); sys.exit(1)
    infos = [analyze_segment(s) for s in segments(b, bb)]
    cross = cross_scan(infos)
    for info in infos:
        info.pop('_uniq'); info.pop('_targets')
    result = {'file': a.file.split('/')[-1], 'segments': infos,
              'cross_segment_string_scan_exploratory': cross,
              'method_note': 'unique pointer values only; shifted-base '
                             'controls included; metadata only'}
    if a.json:
        print(json.dumps(result, indent=2)); return
    print(f"Relocation scan: {result['file']} (metadata only)\n")
    for s in infos:
        print(f"== {s['label']} flash {s['flash_addr']} size {s['size']} "
              f"({s['size_hex']})")
        h = s['header']
        print(f"  first 7 words: {' '.join(h['first_7_words'])}")
        print(f"  implied base from low header targets: "
              f"{h['implied_base_from_low_targets']}")
        for t in h['targets_at_implied_base']:
            print(f"    ptr {t['ptr']} -> offset {t['offset']} "
                  f"word {t['word_at_offset']}")
        p = s['pointers']
        print(f"  ptr words {p['aligned_words_in_0x80000000_0x83ffffff']} "
              f"unique {p['unique_values']} odd-uniq {p['odd_values_unique']} "
              f"even4-uniq {p['even4_values_unique']} "
              f"most-repeated {p['most_repeated_value']} x{p['most_repeated_count']}")
        print(f"  ptr percentiles {p['percentiles_all']}")
        print(f"  ptr top 64K buckets {p['top_64k_buckets_all']}")
        print(f"  ptr-location delta top 1MB buckets "
              f"{p['ptr_minus_location_top_1mb_delta_buckets']}")
        for k, v in s['ldr_literals'].items():
            print(f"  {k}: count {v['count']} unique {v['unique']} "
                  f"top64k {v['top_64k_buckets']}")
        bs = s['base_scan_64k_step']
        print(f"  strings>=8 {s['strings_ge8_count']}; base scan top by "
              f"string hits (unique ptrs):")
        for r in bs['top_by_string_hits']:
            print(f"    base {r['base']} str {r['string_hits']} "
                  f"thumbPush {r['thumb_push_hits']} armPush {r['arm_push_hits']} "
                  f"uniqInRange {r['uniq_in_range']}")
        print(f"  top by thumb-push hits: "
              f"{[(r['base'], r['thumb_push_hits']) for r in bs['top_by_thumb_push_hits']]}")
        print(f"  top by arm-push hits: "
              f"{[(r['base'], r['arm_push_hits']) for r in bs['top_by_arm_push_hits']]}")
        print(f"  shifted-base string controls: "
              f"{bs['shifted_base_string_controls_unique']}")
        e = s['entropy_64k']
        print(f"  entropy64k min {e['min']} max {e['max']} "
              f"windows>7.3 {[(x['offset'], x['entropy']) for x in e['windows_over_7_3']]} "
              f"windows<3 {e['windows_under_3']}/{e['window_count']}")
        print(f"  zero runs>=4k {s['zero_runs_ge_4k']}")
        print(f"  ff runs>=4k {s['ff_runs_ge_4k']}")
        print(f"  compression signatures "
              f"{ {k: v['count'] for k, v in s['compression_signatures'].items()} } "
              f"zlib trial successes>1k: {len(s['zlib_trial_successes_over_1k'])}")
        if s['elf_modules']:
            print(f"  ELF modules: {len(s['elf_modules'])}")
            for m in s['elf_modules']:
                loads = [(x['vaddr'], x['filesz'], x['memsz'])
                         for x in m['phdrs'] if x['type'] == '0x1']
                print(f"    @{m['offset']} type {m['e_type']} machine "
                      f"{m['e_machine']} entry {m['entry']} PT_LOAD "
                      f"(vaddr,filesz,memsz) {loads} "
                      f"DT_REL count est {m['rel_relocation_count_est']}")
        print("  profile512k (off ent condAL bxLR thumbPushLR zero strings):")
        for x in s['profile_512k']:
            print(f"    {x['offset']} {x['entropy']} {x['cond_al_frac']} "
                  f"{x['bx_lr']} {x['thumb_push_lr_halfwords']} "
                  f"{x['zero_ratio']} {x['strings_ge8']}")
        print()
    print("Cross-segment string scan (exploratory, dense-string false "
          "peaks possible):")
    for k, v in cross.items():
        print(f"  {k}: best base {v['best_base']} string hits "
              f"{v['string_hits']} thumb-push hits {v['thumb_push_hits']}")


if __name__ == '__main__':
    main()
