#!/usr/bin/env python3
"""Parity of the app chain (Swift, iOS simulator) with the Python chain on the bundled portraits.

    uv run --offline python analyze_portraits.py SWIFT.jsonl PYTHON.jsonl DUMPDIR OUTDIR [TAG]

Writes OUTDIR/portraits[-TAG].csv (one row per portrait), OUTDIR/portraits[-TAG]-summary.json and
OUTDIR/vectors-app-portraits[-TAG].json (the app's integer vectors).
"""
import base64
import csv
import io
import json
import sys
from collections import Counter
from pathlib import Path

import numpy as np
from PIL import Image

VARCO = Path('varco')
T = 273


def floats(text):
    return np.frombuffer(base64.b64decode(text), dtype='<f4')


def decide(gallery, norms, q):
    scores = norms - 2 * gallery @ np.asarray(q, dtype=np.int64)
    j = int(np.argmin(scores))  # first minimum
    second = np.partition(scores, 1)[1]
    return {'winner': j + 1, 'min': int(scores[j]), 'second': int(second),
            'code': j + 1 if scores[j] <= T else 0, 'scores': scores}


def main():
    swift_path, python_path, dump, out = map(Path, sys.argv[1:5])
    tag = ('-' + sys.argv[5]) if len(sys.argv) > 5 else ''
    preset = json.loads((VARCO / 'server/presets/public-128.json').read_text())['entries']
    ids = [e['identity_id'] for e in preset]
    names = {e['identity_id']: e['name'] for e in preset}
    reference = {e['identity_id']: e['vector'] for e in preset}
    p120 = json.loads((VARCO / 'server/presets/public-120.json').read_text())['entries']
    assert [e['vector'] for e in p120] == [e['vector'] for e in preset[:120]]
    swift = {r['id']: r for r in map(json.loads, swift_path.read_text().splitlines())}
    python = {}
    for line in python_path.read_text().splitlines():
        r = json.loads(line)
        if 'id' in r:
            python[r['id']] = r
    gallery = np.asarray([reference[i] for i in ids[:120]], dtype=np.int64)
    norms = (gallery * gallery).sum(1)

    rows, deltas, all_vectors = [], Counter(), {}
    for n, identity in enumerate(ids, 1):
        s, p = swift[identity], python.get(identity)
        frame = s['frames'][0]
        app = s['vector']
        all_vectors[identity] = app
        ref = reference[identity]
        diff = np.asarray(app) - np.asarray(ref)
        if n <= 120:
            deltas.update(diff.tolist())
        row = {'position': n, 'identity_id': identity, 'name': names[identity],
               'engine_status': s['engine_status'], 'probe_matches_engine': frame.get('matches_engine'),
               'vector_single_equals_vector': s.get('vector_single') == app,
               'python_reproduces_preset': p is not None and p.get('vector') == ref,
               'identical_to_preset': bool((diff == 0).all()), 'coords_differing': int((diff != 0).sum()),
               'max_abs_delta': int(np.abs(diff).max())}
        # Intermediates.
        if p is not None and p.get('status') == 'face' and frame['status'] == 'face':
            row['box_max_abs_px'] = float(np.abs(np.asarray(frame['box']) - np.asarray(p['box'])).max())
            row['landmark_max_abs_px'] = float(np.abs(np.asarray(frame['landmarks']) - np.asarray(p['landmarks'])).max())
            row['score_abs_diff'] = abs(frame['score'] - p['score'])
            a, b = floats(frame['raw_b64']).astype(np.float64), floats(p['raw_b64']).astype(np.float64)
            row['float_cosine'] = float(a @ b / np.linalg.norm(a) / np.linalg.norm(b))
            safe = identity
            crop_s = np.frombuffer((dump / f'{safe}_0_crop.rgb').read_bytes(), np.uint8).astype(int)
            crop_p = np.frombuffer((dump / f'{safe}_0_pycrop.rgb').read_bytes(), np.uint8).astype(int)
            d = np.abs(crop_s - crop_p)
            row.update(crop_max_abs=int(d.max()), crop_mean_abs=float(d.mean()), crop_frac_differing=float((d > 0).mean()))
            decoded = dump / f'{safe}_0_decoded.rgb'
            if decoded.exists():
                with Image.open(frame['path']) as image:
                    pil = np.asarray(image.convert('RGB')).astype(int).reshape(-1)
                ios = np.frombuffer(decoded.read_bytes(), np.uint8).astype(int)
                d = np.abs(ios - pil)
                row.update(decode_max_abs=int(d.max()), decode_mean_abs=float(d.mean()),
                           decode_frac_differing=float((d > 0).mean()))
        if n <= 120:
            a, r = decide(gallery, norms, app), decide(gallery, norms, ref)
            row.update(app_winner=a['winner'], app_min_score=a['min'], app_second_score=a['second'],
                       app_code=a['code'], ref_winner=r['winner'], ref_min_score=r['min'], ref_code=r['code'],
                       app_self_score=int(a['scores'][n - 1]), ref_self_score=int(r['scores'][n - 1]),
                       same_winner=a['winner'] == r['winner'], same_accept=(a['code'] != 0) == (r['code'] != 0),
                       same_code=a['code'] == r['code'], app_correct=a['code'] == n)
        rows.append(row)

    out.mkdir(parents=True, exist_ok=True)
    keys = list(dict.fromkeys(k for row in rows for k in row))
    with (out / f'portraits{tag}.csv').open('w', newline='') as f:
        writer = csv.DictWriter(f, keys)
        writer.writeheader()
        writer.writerows(rows)
    (out / f'vectors-app-portraits{tag}.json').write_text(json.dumps(
        {'source': str(swift_path), 'note': 'app chain, iOS simulator; one portrait passed as the three frames',
         'vectors': all_vectors}, indent=0) + '\n')

    g = rows[:120]
    def stat(key, rows=g):
        values = [r[key] for r in rows if key in r]
        return {'n': len(values), 'min': min(values), 'median': float(np.median(values)), 'max': max(values),
                'mean': float(np.mean(values))} if values else None
    summary = {
        'n': len(g),
        'engine_ok': sum(r['engine_status'] == 'ok' for r in g),
        'probe_matches_engine_bitwise': sum(r['probe_matches_engine'] is True for r in rows),
        'vector_single_equals_vector': sum(r['vector_single_equals_vector'] for r in rows),
        'python_reproduces_preset_120': sum(r['python_reproduces_preset'] for r in g),
        'python_reproduces_preset_128': sum(r['python_reproduces_preset'] for r in rows),
        'identical_vectors_120': sum(r['identical_to_preset'] for r in g),
        'identical_vectors_128': sum(r['identical_to_preset'] for r in rows),
        'coords_differing_total_120': sum(r['coords_differing'] for r in g),
        'coords_differing_per_vector': stat('coords_differing'),
        'delta_histogram_120': {str(k): v for k, v in sorted(deltas.items())},
        'max_abs_delta_120': max(r['max_abs_delta'] for r in g),
        'max_abs_delta_128': max(r['max_abs_delta'] for r in rows),
        'same_winner': sum(r['same_winner'] for r in g),
        'same_accept': sum(r['same_accept'] for r in g),
        'same_code': sum(r['same_code'] for r in g),
        'app_correct': sum(r['app_correct'] for r in g),
        'app_self_score': stat('app_self_score'),
        'ref_self_score': stat('ref_self_score'),
        'app_second_score': stat('app_second_score'),
        'self_score_increase': stat('self_increase', [dict(self_increase=r['app_self_score'] - r['ref_self_score']) for r in g]),
        'box_max_abs_px': stat('box_max_abs_px', rows),
        'landmark_max_abs_px': stat('landmark_max_abs_px', rows),
        'score_abs_diff': stat('score_abs_diff', rows),
        'crop_max_abs': stat('crop_max_abs', rows),
        'crop_mean_abs': stat('crop_mean_abs', rows),
        'crop_frac_differing': stat('crop_frac_differing', rows),
        'crops_identical': sum(r.get('crop_max_abs') == 0 for r in rows),
        'decode_max_abs': stat('decode_max_abs', rows),
        'decode_mean_abs': stat('decode_mean_abs', rows),
        'decode_frac_differing': stat('decode_frac_differing', rows),
        'decodes_identical': sum(r.get('decode_max_abs') == 0 for r in rows),
        'float_cosine': stat('float_cosine', rows),
    }
    (out / f'portraits{tag}-summary.json').write_text(json.dumps(summary, indent=1) + '\n')
    print(json.dumps(summary, indent=1))


if __name__ == '__main__':
    main()
