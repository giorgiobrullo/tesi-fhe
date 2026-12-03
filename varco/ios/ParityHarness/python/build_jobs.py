#!/usr/bin/env python3
"""Writes the harness job files for the app-chain parity and biometric measurement.

    python3 varco/ios/ParityHarness/python/build_jobs.py OUTDIR DUMPDIR

Sets (inputs read in place, never copied):
- portraits: the 128 JPEGs bundled in the app (ios/Varco/Resources/Portraits), checked against the
  photo hashes of server/presets/public-128.json; the first 120 are the public-120 gallery.
- nasa: the 23 NASA genuine probes of the 11 October validation, as encoded by the web UI codec
  (JPEG 0.9, max 1280; the bytes the Python chain decoded) and as originally downloaded.
- unknowns: the 378 MUCT/London probes of 7 October, UI-encoded bytes the Python chain decoded.
- vgg: the VGGFace2 test cohort of 2 October (followup with three enrollment photos): 120
  enrollments of three photos, 250 primary single-photo searches, 250 secondary three-photo searches.
"""
import hashlib
import json
import sys
from pathlib import Path

ROOT = Path('.')
VARCO = ROOT / 'varco'
TMP = ROOT / 'tmp'
MODELS = VARCO / 'ios/Varco/Models'


def sha(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def job(items, output, dump, intermediates, decoded=False, workers=8):
    return {'models': str(MODELS), 'output': str(output), 'dump_dir': str(dump) if dump else None,
            'dump_decoded': decoded, 'intermediates': intermediates, 'workers': workers, 'items': items}


def main():
    out, dump = Path(sys.argv[1]), Path(sys.argv[2])
    jobs, private = out / 'jobs', out / 'private'
    jobs.mkdir(parents=True, exist_ok=True)
    private.mkdir(mode=0o700, parents=True, exist_ok=True)
    (out / 'raw').mkdir(exist_ok=True)

    preset = json.loads((VARCO / 'server/presets/public-128.json').read_text())
    portraits = VARCO / 'ios/Varco/Resources/Portraits'
    items = []
    for entry in preset['entries']:
        path = portraits / (entry['identity_id'] + '.jpg')
        assert sha(path) == entry['photo_sha256'], path
        items.append({'id': entry['identity_id'], 'paths': [str(path)]})
    assert len(items) == 128
    sets = {'portraits': job(items, out / 'raw/swift-portraits.jsonl', dump / 'portraits', True, decoded=True)}

    items = []
    for dossier in ['remaining-validation-20261011', 'finishing-validation-20261011']:
        base = TMP / dossier / 'biometric'
        manifest = json.loads((base / 'MANIFEST.json').read_text())
        encoding = {row['index']: row for row in json.loads((base / 'ENCODING.json').read_text())['images']}
        for image in manifest['images']:
            encoded = encoding[image['index']]
            assert encoded['status'] == 'encoded' and sha(encoded['path']) == encoded['sha256']
            assert sha(image['path']) == image['sha256']
            items.append({'id': image['candidate_id'] + ':encoded', 'paths': [encoded['path']]})
            items.append({'id': image['candidate_id'] + ':original', 'paths': [image['path']]})
    assert len(items) == 46
    sets['nasa'] = job(items, private / 'swift-nasa.jsonl', dump / 'nasa', True)

    base = TMP / 'biometric-confirmation-20261007'
    encoding = json.loads((base / 'ENCODING.json').read_text())['images']
    items = []
    for row in encoding:
        assert row['status'] == 'encoded' and sha(row['path']) == row['sha256']
        items.append({'id': str(row['index']), 'paths': [row['path']]})
    assert len(items) == 378
    sets['unknowns'] = job(items, private / 'swift-unknowns.jsonl', dump / 'unknowns', True)

    manifest = json.loads((TMP / 'biometric-transfer-20261002/followup-3enrollment/MANIFEST.json').read_text())
    items = []
    roles = {'enrollment': 'enrollment', 'primary': 'primary_1photo', 'secondary': 'secondary_3photos_disjoint'}
    for person in manifest['persons']:
        for role, label in roles.items():
            paths = [image['path'] for image in person['images'] if image['role'] == role]
            for image in person['images']:
                if image['role'] == role:
                    assert sha(image['path']) == image['sha256'], image['path']
            if paths:
                items.append({'id': f"{person['identity']}:{label}", 'paths': paths})
    sets['vgg'] = job(items, private / 'swift-vgg.jsonl', None, False)

    for name, value in sets.items():
        (jobs / f'{name}.json').write_text(json.dumps(value, indent=1) + '\n')
        print(name, len(value['items']))


if __name__ == '__main__':
    main()
