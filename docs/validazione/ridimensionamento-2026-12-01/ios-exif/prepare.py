"""Prepara i 401 file originali selezionati nei tre manifest congelati."""
import hashlib
import json
from pathlib import Path

here = Path(__file__).resolve().parent
root = here.parents[3]
items = []
inputs = []
for name in ('remaining-validation-20261011/biometric', 'finishing-validation-20261011/biometric', 'biometric-confirmation-20261007'):
    manifest = root / 'tmp' / name / 'MANIFEST.json'
    for record in json.loads(manifest.read_text())['images']:
        path = Path(record['path'])
        assert hashlib.sha256(path.read_bytes()).hexdigest() == record['sha256']
        key = record.get('candidate_id') or str(record['index'])
        items.append({'id': key, 'paths': [str(path)]})
        inputs.append({'id': key, 'sha256': record['sha256'], 'manifest': str(manifest.relative_to(root))})
assert len(items) == len(set(item['id'] for item in items)) == 401
private = root / 'tmp/native-originals-ios-exif-20261201'
private.mkdir(mode=0o700, exist_ok=True)
job = dict(models=str(root / 'varco/ios/Varco/Models'), output=str(private / 'results.jsonl'), workers=6, items=items, dump_decoded=False, intermediates=False)
(private / 'job.json').write_text(json.dumps(job))
(here / 'inputs.json').write_text(json.dumps(inputs, indent=1)+'\n')
