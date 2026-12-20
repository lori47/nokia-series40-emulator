#!/usr/bin/env python3
"""Step 3: classify RM-709 BB5 segments, hunt ARM entry/vector candidates,
map XSR chunk layout. Metadata only - no firmware content is written out
beyond a few instruction words at segment starts for identification.
Usage: analyze_segments.py mcusw ppm image > report.txt  (add --json)"""
import argparse, collections, json, struct, sys
from array import array
from inspect_firmware import parse_bb5, entropy

def payload(b, x):
    return b[x['offset']+x['header_size']:x['offset']+x['header_size']+x['payload_size']]

def words(p):
    a = array('I'); a.frombytes(p[:len(p)//4*4])
    if sys.byteorder == 'big': a.byteswap()
    return a

def arm_metrics(p):
    w = words(p); n = max(1, len(w))
    c = collections.Counter()
    ptr80 = collections.Counter()
    for v in w:
        if v >> 28 == 0xe: c['cond_al'] += 1
        if v == 0xe12fff1e: c['bx_lr'] += 1
        if (v & 0xffff0000) == 0xe92d0000: c['push'] += 1
        if (v & 0xffff8000) == 0xe8bd8000: c['pop_pc'] += 1
        if (v & 0xfff00000) == 0xe59f0000: c['ldr_pc_rel'] += 1
        if (v & 0xfffff000) == 0xe59ff000: c['ldr_pc_vector'] += 1
        if (v & 0xff000010) == 0xee000010: c['cp15_like'] += 1  # MRC/MCR p15
        if v >> 24 == 0x80 and v % 4 == 0: ptr80[v >> 16] += 1
    return {'entropy': round(entropy(p), 3),
            'zero_ratio': round(p.count(0)/max(1, len(p)), 3),
            'ff_ratio': round(p.count(255)/max(1, len(p)), 3),
            'cond_al_frac': round(c['cond_al']/n, 3),
            'bx_lr': c['bx_lr'], 'push': c['push'], 'pop_pc': c['pop_pc'],
            'ldr_pc_rel': c['ldr_pc_rel'], 'ldr_pc_vector': c['ldr_pc_vector'],
            'cp15_like': c['cp15_like'],
            'ptr80_clusters': [[hex(k), v] for k, v in ptr80.most_common(5)]}

def classify(m, size):
    if m['ff_ratio'] > 0.5 or m['zero_ratio'] > 0.5: return 'sparse/padding-like'
    if m['bx_lr'] > 20 and m['push'] > 20: return 'ARM code + data (strong)'
    if m['bx_lr'] > 0: return 'ARM code present'
    if m['entropy'] > 7.5: return 'compressed/encrypted/media-like'
    return 'structured data-like'

def analyze(path):
    b = open(path, 'rb').read(); bb = parse_bb5(b)
    data = [x for x in bb['blocks'] if x['type'] == 'data']
    # contiguous runs in file order
    runs, cur = [], [data[0]]
    for prev, x in zip(data, data[1:]):
        if x['flash_addr'] == prev['flash_addr'] + prev['payload_size']: cur.append(x)
        else: runs.append(cur); cur = [x]
    runs.append(cur)
    run_info = [{'blocks': [r[0]['index'], r[-1]['index']], 'count': len(r),
                 'flash': [hex(r[0]['flash_addr']),
                           hex(r[-1]['flash_addr']+r[-1]['payload_size'])],
                 'payload_bytes': sum(x['payload_size'] for x in r)} for r in runs]
    # cert-bounded segments (data before each cert; naming direction unproven)
    segs, cur = [], []
    for x in bb['blocks']:
        if x['type'] == 'data': cur.append(x)
        else: segs.append((x['name'], cur)); cur = []
    if cur: segs.append(('(trailing, no cert)', cur))
    seg_info = []
    for name, ds in segs:
        if not ds:
            seg_info.append({'cert_after': name, 'data_blocks': 0}); continue
        p = b''.join(payload(b, d) for d in ds)
        m = arm_metrics(p)
        first = words(payload(b, ds[0])[:32])
        seg_info.append({'cert_after': name, 'blocks': [ds[0]['index'], ds[-1]['index']],
                         'data_blocks': len(ds),
                         'flash': [hex(ds[0]['flash_addr']),
                                   hex(ds[-1]['flash_addr']+ds[-1]['payload_size'])],
                         'payload_bytes': len(p), 'metrics': m,
                         'class': classify(m, len(p)),
                         'first_words': [f'{v:08x}' for v in first]})
    # strict vector scan: >=6 of 8 words are ldr pc,[pc,#imm] (classic ARM vectors)
    vec = []
    for x in data:
        w = words(payload(b, x))
        hits = [i for i, v in enumerate(w) if (v & 0xfffff000) == 0xe59ff000]
        for i in hits:
            if i + 8 <= len(w):
                s = sum(1 for v in w[i:i+8] if (v & 0xfffff000) == 0xe59ff000)
                if s >= 6: vec.append({'block': x['index'],
                                       'flash': hex(x['flash_addr']+i*4), 'score': s})
    # entry candidates: segment starts that are CP15 code or 0x80xxxxxx pointer tables
    entries = []
    for s in seg_info:
        if not s.get('first_words'): continue
        fw = [int(v, 16) for v in s['first_words']]
        kind = None
        if fw[0] >> 24 == 0xee: kind = 'starts with CP15 (MRC/MCR) code - early-init entry candidate'
        elif sum(1 for v in fw[:7] if v >> 24 == 0x80) >= 5:
            kind = 'starts with 0x80xxxxxx handler-pointer table - RAM image/vector candidate'
        if kind: entries.append({'segment_cert_after': s['cert_after'],
                                 'flash': s['flash'][0], 'kind': kind,
                                 'first_words': s['first_words']})
    # XSR chunk layout
    xsr = {'payload_size_dist': collections.Counter(x['payload_size'] for x in data).most_common(),
           'addr_mod_0x1000': collections.Counter(x['flash_addr'] % 0x1000 for x in data).most_common(),
           'subtypes': collections.Counter(x['subtype'] for x in data).most_common(),
           'all_payloads_multiple_512': all(x['payload_size'] % 512 == 0 for x in data),
           'common_chunk': '57344 = 28 x 2048B NAND pages, no spare/ECC bytes in payload'}
    # entropy bands over blocks
    bands = collections.Counter()
    for x in data:
        e = entropy(payload(b, x))
        bands['<3 sparse' if e < 3 else '3-6 structured' if e < 6 else
              '6-7.5 code/data' if e < 7.5 else '>7.5 compressed/media'] += 1
    ee = next((t for t in bb['header_tlvs'] if t['tag'] == '0xee'), None)
    return {'file': path.split('/')[-1], 'runs': run_info, 'segments': seg_info,
            'strict_vector_candidates': vec, 'entry_candidates': entries,
            'xsr': xsr, 'block_entropy_bands': dict(bands),
            'partition_tlv_ee_offset': ee['offset'] if ee else None}

if __name__ == '__main__':
    ap = argparse.ArgumentParser(); ap.add_argument('files', nargs='+')
    ap.add_argument('--json', action='store_true'); a = ap.parse_args()
    res = [analyze(f) for f in a.files]
    if a.json: print(json.dumps(res, indent=2)); sys.exit()
    for r in res:
        print(f"\n== {r['file']}")
        print(' contiguous runs:')
        for run in r['runs']:
            print(f"  blocks {run['blocks'][0]}-{run['blocks'][1]} n={run['count']} "
                  f"flash {run['flash'][0]}-{run['flash'][1]} payload {run['payload_bytes']}")
        print(' cert-bounded segments (cert name follows the data; direction unproven):')
        for s in r['segments']:
            if not s['data_blocks']:
                print(f"  [{s['cert_after']}] no data before cert"); continue
            m = s['metrics']
            print(f"  [{s['cert_after']}] blocks {s['blocks'][0]}-{s['blocks'][1]} "
                  f"flash {s['flash'][0]}-{s['flash'][1]} {s['payload_bytes']}B "
                  f"ent {m['entropy']} zero {m['zero_ratio']} ff {m['ff_ratio']} "
                  f"condAL {m['cond_al_frac']} bx_lr {m['bx_lr']} push {m['push']} "
                  f"cp15 {m['cp15_like']} -> {s['class']}")
            print(f"    first words: {' '.join(s['first_words'])}")
            if m['ptr80_clusters']:
                print(f"    0x80xxxxxx ptr clusters: {m['ptr80_clusters']}")
        print(f" strict ARM vector tables (ldr pc,[pc,#imm] x>=6/8): {len(r['strict_vector_candidates'])}")
        for v in r['strict_vector_candidates'][:10]: print('  ', v)
        print(' entry candidates:')
        for e in r['entry_candidates']: print('  ', e['segment_cert_after'], e['flash'], e['kind'])
        print(' XSR layout:', r['xsr'])
        print(' block entropy bands:', r['block_entropy_bands'])
