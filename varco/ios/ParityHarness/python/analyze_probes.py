#!/usr/bin/env python3
"""Biometric rates of the app chain at T=273, against the Python chain of the earlier validation.

    uv run --offline python analyze_probes.py REPORTDIR

Reads REPORTDIR/private/swift-{nasa,unknowns,vgg}.jsonl (harness output) and python-{nasa,unknowns}.jsonl
(reference_chain.py), and the stored Python-chain vectors and decisions of the validation dossiers.
Writes per-image CSVs (no vectors) to REPORTDIR/raw, the app vectors to REPORTDIR/private, and
REPORTDIR/raw/biometric-summary.json.
"""
import base64
import csv
import json
import sys
from pathlib import Path

import numpy as np
from scipy.stats import beta

ROOT = Path('.')
TMP = ROOT / 'tmp'
T = 273


def cp(k, n, alpha=0.05):
    if n == 0:
        return None
    lo = 0.0 if k == 0 else beta.ppf(alpha / 2, k, n - k + 1)
    hi = 1.0 if k == n else beta.ppf(1 - alpha / 2, k + 1, n - k)
    return [float(lo), float(hi)]


def rate(k, n):
    return {'k': k, 'n': n, 'rate': k / n if n else None, 'cp95': cp(k, n)}


def floats(text):
    return np.frombuffer(base64.b64decode(text), dtype='<f4').astype(np.float64)


def cosine(a, b):
    return float(a @ b / np.linalg.norm(a) / np.linalg.norm(b))


class Gallery:
    def __init__(self, vectors, labels):
        self.matrix = np.asarray(vectors, dtype=np.int64)
        self.norms = (self.matrix * self.matrix).sum(1)
        self.labels = labels

    def decide(self, q):
        scores = self.norms - 2 * self.matrix @ np.asarray(q, dtype=np.int64)
        j = int(np.argmin(scores))
        return {'winner': j + 1, 'winner_label': self.labels[j], 'min_score': int(scores[j]),
                'code': j + 1 if scores[j] <= T else 0}


def jsonl(path):
    rows = {}
    for line in Path(path).read_text().splitlines():
        r = json.loads(line)
        if 'id' in r:
            rows[r['id']] = r
    return rows


def write_csv(path, rows):
    keys = list(dict.fromkeys(k for row in rows for k in row))
    with open(path, 'w', newline='') as f:
        writer = csv.DictWriter(f, keys)
        writer.writeheader()
        writer.writerows(rows)


def public_gallery():
    entries = json.loads((ROOT / 'varco/server/presets/public-120.json').read_text())['entries']
    return Gallery([e['vector'] for e in entries], [e['name'] for e in entries])


def public_sets(report, gallery, app_vectors):
    out = {}
    swift_nasa = jsonl(report / 'private/swift-nasa.jsonl')
    python_nasa = jsonl(report / 'private/python-nasa.jsonl')
    stored_vectors, stored = {}, {}
    for dossier in ['remaining-validation-20261011', 'finishing-validation-20261011']:
        base = TMP / dossier / 'biometric'
        stored_vectors.update(json.loads((base / 'private/queries.json').read_text()))
    for row in json.loads((TMP / 'finishing-validation-20261011/biometric/SEARCHES_COMBINED.json').read_text()):
        stored[row['candidate_id']] = row
    for variant in ['encoded', 'original']:
        rows = []
        for candidate, s in stored.items():
            sw = swift_nasa[f'{candidate}:{variant}']
            py = python_nasa.get(f'{candidate}:{variant}')
            row = {'candidate_id': candidate, 'variant': variant, 'person_id': s['person_id'],
                   'expected_ordinal': s['gallery_ordinal'], 'python_stored_code': s['output'],
                   'python_stored_min_score': s['min_score']}
            if variant == 'encoded':
                ref = stored_vectors[candidate]
                row['python_stored_recomputed_code'] = gallery.decide(ref)['code']
                row['reference_chain_equals_stored'] = py is not None and py.get('vector') == ref
            else:
                ref = py.get('vector') if py else None
                row['python_reference_code'] = gallery.decide(ref)['code'] if ref else None
            row['app_status'] = sw['engine_status']
            if sw['engine_status'] == 'ok':
                q = sw['vector']
                app_vectors[f'nasa:{candidate}:{variant}'] = q
                d = gallery.decide(q)
                row.update(app_code=d['code'], app_winner=d['winner'], app_min_score=d['min_score'],
                           app_correct=d['code'] == s['gallery_ordinal'],
                           app_wrong_accept=d['code'] not in (0, s['gallery_ordinal']),
                           vector_single_equals_vector=sw.get('vector_single') == q)
                if ref:
                    diff = np.asarray(q) - np.asarray(ref)
                    row.update(identical_to_python=bool((diff == 0).all()), coords_differing=int((diff != 0).sum()),
                               max_abs_delta=int(np.abs(diff).max()))
                if py and py.get('raw_b64') and sw['frames'][0].get('raw_b64'):
                    row['float_cosine'] = cosine(floats(sw['frames'][0]['raw_b64']), floats(py['raw_b64']))
                ref_code = s['output'] if variant == 'encoded' else row.get('python_reference_code')
                row['same_code_as_python'] = d['code'] == ref_code
            rows.append(row)
        write_csv(report / f'raw/nasa-{variant}.csv', rows)
        ok = [r for r in rows if r['app_status'] == 'ok']
        out[f'nasa_{variant}'] = {
            'attempted': len(rows), 'app_admissible': len(ok),
            'app_failures': {r['app_status']: sum(x['app_status'] == r['app_status'] for x in rows) for r in rows if r['app_status'] != 'ok'},
            'app_DIR': rate(sum(r['app_correct'] for r in ok), len(ok)),
            'app_wrong_accepts': sum(r['app_wrong_accept'] for r in ok),
            'app_rejects': sum(r['app_code'] == 0 for r in ok),
            'python_DIR': rate(sum((r.get('python_stored_code') if variant == 'encoded' else r.get('python_reference_code')) == r['expected_ordinal'] for r in rows),
                               len(rows) if variant == 'encoded' else sum(r.get('python_reference_code') is not None for r in rows)),
            'identical_vectors': sum(bool(r.get('identical_to_python')) for r in ok),
            'same_code': sum(bool(r.get('same_code_as_python')) for r in ok),
            'max_abs_delta': max((r['max_abs_delta'] for r in ok if 'max_abs_delta' in r), default=None),
            'coords_differing_median': float(np.median([r['coords_differing'] for r in ok if 'coords_differing' in r])) if ok else None,
            'float_cosine_min': min((r['float_cosine'] for r in ok if 'float_cosine' in r), default=None),
            'disagreements': [r['candidate_id'] for r in ok if not r.get('same_code_as_python')],
        }
        if variant == 'encoded':
            out['nasa_encoded']['stored_recompute_matches'] = sum(r['python_stored_recomputed_code'] == r['python_stored_code'] for r in rows)
            out['nasa_encoded']['reference_chain_equals_stored'] = sum(r['reference_chain_equals_stored'] for r in rows)

    base = TMP / 'biometric-confirmation-20261007'
    stored_vectors = json.loads((base / 'private/queries.json').read_text())
    searches = json.loads((base / 'SEARCHES.json').read_text())
    selection = {im['index']: im for im in json.loads((base / 'MANIFEST.json').read_text())['images']}
    swift_u = jsonl(report / 'private/swift-unknowns.jsonl')
    python_u = jsonl(report / 'private/python-unknowns.jsonl')
    rows = []
    for s in searches:
        index = s['index']
        sw, py, ref = swift_u[str(index)], python_u.get(str(index)), stored_vectors[str(index)]
        row = {'index': index, 'source': s['source'], 'person_id': s['person_id'],
               'file': Path(selection[index]['path']).name,
               'python_stored_code': s['output'], 'python_stored_min_score': s['min_score'],
               'python_stored_recomputed_code': gallery.decide(ref)['code'],
               'reference_chain_equals_stored': py is not None and py.get('vector') == ref,
               'app_status': sw['engine_status']}
        if sw['engine_status'] == 'ok':
            q = sw['vector']
            app_vectors[f'unknown:{index}'] = q
            d = gallery.decide(q)
            diff = np.asarray(q) - np.asarray(ref)
            row.update(app_code=d['code'], app_winner=d['winner'], app_min_score=d['min_score'],
                       app_winner_name=d['winner_label'], same_code_as_python=d['code'] == s['output'],
                       identical_to_python=bool((diff == 0).all()), coords_differing=int((diff != 0).sum()),
                       max_abs_delta=int(np.abs(diff).max()))
            if py and py.get('raw_b64'):
                row['float_cosine'] = cosine(floats(sw['frames'][0]['raw_b64']), floats(py['raw_b64']))
        rows.append(row)
    write_csv(report / 'raw/unknowns.csv', rows)
    ok = [r for r in rows if r['app_status'] == 'ok']
    summary = {'attempted': len(rows), 'app_admissible': len(ok),
               'app_FPIR': rate(sum(r['app_code'] != 0 for r in ok), len(ok)),
               'python_FPIR': rate(sum(r['python_stored_code'] != 0 for r in rows), len(rows)),
               'stored_recompute_matches': sum(r['python_stored_recomputed_code'] == r['python_stored_code'] for r in rows),
               'reference_chain_equals_stored': sum(r['reference_chain_equals_stored'] for r in rows),
               'identical_vectors': sum(r['identical_to_python'] for r in ok),
               'same_code': sum(r['same_code_as_python'] for r in ok),
               'max_abs_delta': max(r['max_abs_delta'] for r in ok),
               'coords_differing_median': float(np.median([r['coords_differing'] for r in ok])),
               'float_cosine_min': min(r['float_cosine'] for r in ok if 'float_cosine' in r),
               'float_cosine_median': float(np.median([r['float_cosine'] for r in ok if 'float_cosine' in r])),
               'app_accepts': [{k: r[k] for k in ('index', 'file', 'app_code', 'app_min_score', 'python_stored_code', 'python_stored_min_score')} for r in ok if r['app_code'] != 0],
               'python_accepts': [{k: r.get(k) for k in ('index', 'file', 'python_stored_code', 'python_stored_min_score', 'app_code', 'app_min_score')} for r in rows if r['python_stored_code'] != 0],
               'disagreements': [r['index'] for r in ok if not r['same_code_as_python']]}
    for source in ['MUCT', 'LONDON']:
        sub = [r for r in ok if r['source'] == source]
        summary[f'app_FPIR_{source}'] = rate(sum(r['app_code'] != 0 for r in sub), len(sub))
    out['unknowns'] = summary
    return out


def vgg(report, app_vectors):
    base = TMP / 'biometric-transfer-20261002/followup-3enrollment'
    manifest = json.loads((base / 'MANIFEST.json').read_text())
    python_vectors = json.loads((base / 'VECTORS.json').read_text())
    searches = {r['attempt']: r for r in json.loads((base / 'SEARCHES.json').read_text())}
    swift = jsonl(report / 'private/swift-vgg.jsonl')
    enrolled = sorted((p for p in manifest['persons'] if p['role'] == 'enrolled'), key=lambda p: p['gallery_order'])
    labels = [p['identity'] for p in enrolled]
    python_gallery = Gallery([python_vectors[f'{i}:enrollment']['q'] for i in labels], labels)
    stored_gallery = json.loads((base / 'GALLERY.json').read_text())['entries']
    assert [e['id'] for e in stored_gallery] == labels
    assert [e['vettore'] for e in stored_gallery] == [python_vectors[f'{i}:enrollment']['q'] for i in labels]

    def app_vector(record, strict):
        if record['engine_status'] == 'ok':
            return record['vector']
        return None if strict else record.get('vector_detected')

    out, enrollment_notes = {}, []
    for strict in [False, True]:
        vectors = []
        for identity in labels:
            record = swift[f'{identity}:enrollment']
            v = app_vector(record, strict)
            if v is None:
                v = app_vector(record, False)  # the strict app would refuse this enrollment; kept to preserve ordinals
                enrollment_notes.append(identity)
            vectors.append(v)
            app_vectors[f'vgg:{identity}:enrollment'] = v
        app_gallery = Gallery(vectors, labels)
        enroll_identical = sum(v == python_vectors[f'{i}:enrollment']['q'] for v, i in zip(vectors, labels))
        for condition in ['primary_1photo', 'secondary_3photos_disjoint']:
            rows = []
            for person in manifest['persons']:
                attempt = f"{person['identity']}:{condition}"
                s, record = searches[attempt], swift[attempt]
                known = person['role'] == 'enrolled'
                q = app_vector(record, strict)
                row = {'attempt': attempt, 'role': person['role'], 'python_status': s['status'],
                       'python_code': s.get('output_code'), 'python_min_score': s.get('min_score'),
                       'app_status': record['engine_status'] if (q is not None or strict) else record['engine_status'],
                       'app_detected_frames': record.get('detected_frames')}
                pv = python_vectors.get(attempt, {}).get('q')
                if pv is not None:
                    row['python_recomputed_code'] = python_gallery.decide(pv)['code']
                if q is not None:
                    app_vectors[f'vgg:{attempt}'] = q
                    d = app_gallery.decide(q)
                    m = python_gallery.decide(q)
                    expected = labels.index(person['identity']) + 1 if known else None
                    row.update(app_admissible=True, app_code=d['code'], app_min_score=d['min_score'],
                               app_correct=known and d['code'] == expected,
                               app_accept=d['code'] != 0, mixed_code=m['code'],
                               mixed_correct=known and m['code'] == expected)
                    if pv is not None:
                        diff = np.asarray(q) - np.asarray(pv)
                        row.update(identical_to_python=bool((diff == 0).all()), coords_differing=int((diff != 0).sum()),
                                   max_abs_delta=int(np.abs(diff).max()),
                                   same_code_as_python=d['code'] == s.get('output_code'))
                else:
                    row['app_admissible'] = False
                rows.append(row)
            tag = 'strict' if strict else 'skip'
            write_csv(report / f'raw/vgg-{condition}-{tag}.csv', rows)
            ok = [r for r in rows if r['app_admissible']]
            known_ok = [r for r in ok if r['role'] == 'enrolled']
            unknown_ok = [r for r in ok if r['role'] == 'unknown']
            py_known = [r for r in rows if r['role'] == 'enrolled' and r['python_status'] == 'admissible']
            py_unknown = [r for r in rows if r['role'] == 'unknown' and r['python_status'] == 'admissible']
            out[f'{condition}_{tag}'] = {
                'app_DIR': rate(sum(r['app_correct'] for r in known_ok), len(known_ok)),
                'app_FPIR': rate(sum(r['app_accept'] for r in unknown_ok), len(unknown_ok)),
                'app_failures_known': sum(not r['app_admissible'] for r in rows if r['role'] == 'enrolled'),
                'app_failures_unknown': sum(not r['app_admissible'] for r in rows if r['role'] == 'unknown'),
                'app_known_rejected': sum(r['app_code'] == 0 for r in known_ok),
                'app_known_wrong_accepted': sum(r['app_code'] not in (0,) and not r['app_correct'] for r in known_ok),
                'python_DIR': rate(sum(r['python_code'] == labels.index(r['attempt'].split(':')[0]) + 1 for r in py_known), len(py_known)),
                'python_FPIR': rate(sum(r['python_code'] != 0 for r in py_unknown), len(py_unknown)),
                'python_recompute_matches': sum(r.get('python_recomputed_code') == r['python_code'] for r in rows if r['python_status'] == 'admissible'),
                'mixed_DIR_app_query_python_gallery': rate(sum(r['mixed_correct'] for r in known_ok), len(known_ok)),
                'mixed_FPIR_app_query_python_gallery': rate(sum(r['mixed_code'] != 0 for r in unknown_ok), len(unknown_ok)),
                'identical_vectors': sum(bool(r.get('identical_to_python')) for r in ok),
                'compared_vectors': sum('identical_to_python' in r for r in ok),
                'max_abs_delta': max((r['max_abs_delta'] for r in ok if 'max_abs_delta' in r), default=None),
                'coords_differing_median': float(np.median([r['coords_differing'] for r in ok if 'coords_differing' in r])),
                'same_code': sum(bool(r.get('same_code_as_python')) for r in ok),
                'disagreements': [{k: r.get(k) for k in ('attempt', 'role', 'python_code', 'python_min_score', 'app_code', 'app_min_score')}
                                  for r in ok if 'same_code_as_python' in r and not r['same_code_as_python']],
                'app_only_admissible': [r['attempt'] for r in ok if r['python_status'] != 'admissible'],
                'python_only_admissible': [r['attempt'] for r in rows if not r['app_admissible'] and r['python_status'] == 'admissible'],
                'enrollment_vectors_identical': enroll_identical,
            }
    out['enrollment_refused_by_strict_app'] = sorted(set(enrollment_notes))
    return out


def main():
    report = Path(sys.argv[1])
    app_vectors = {}
    summary = public_sets(report, public_gallery(), app_vectors)
    summary['vgg'] = vgg(report, app_vectors)
    (report / 'raw/biometric-summary.json').write_text(json.dumps(summary, indent=1) + '\n')
    target = report / 'private/vectors-app-probes.json'
    target.write_text(json.dumps(app_vectors) + '\n')
    target.chmod(0o600)
    print(json.dumps(summary, indent=1))


if __name__ == '__main__':
    main()
