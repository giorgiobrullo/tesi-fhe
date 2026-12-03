"""Freeze VGG shots before the native enrolment retry."""
import hashlib
import json
from pathlib import Path

here = Path(__file__).resolve().parent
root = here.parents[3]
tmp = root / 'tmp/strict-vgg-ios-20261126'
tmp.mkdir(mode=0o700, exist_ok=True)
manifest_path = root / 'tmp/biometric-transfer-20261002/followup-3enrollment/MANIFEST.json'
manifest = json.loads(manifest_path.read_text())
def sha(p):
    return hashlib.sha256(p.read_bytes()).hexdigest()
used = set()
items = []
for person in manifest['persons']:
    for row in person['images']:
        assert row['sha256'] == sha(Path(row['path']))
        used.add(row['sha256'])
    for role in ('enrollment','primary','secondary'):
        paths = [row['path'] for row in person['images'] if row['role'] == role]
        if paths:
            assert len(paths) == (1 if role=='primary' else 3)
            items.append(dict(id=person['identity']+':'+role, paths=paths))
assert len(items)==620
retry_id='n005425'
paths=[]
for path in sorted((root/'datasets/vggface2/test'/retry_id).glob('*.jpg')):
    digest=sha(path)
    if digest not in used:
        used.add(digest)
        paths.append(path)
    if len(paths)==9: break
assert len(paths)==9
retries=[]
for i in range(3):
    batch=paths[3*i:3*i+3]
    key=f'{retry_id}:retry{i+1}'
    items.append(dict(id=key,paths=list(map(str,batch))))
    retries.append(dict(id=key,files=[dict(name=p.name,sha256=sha(p)) for p in batch]))
freeze=dict(manifest_sha256=sha(manifest_path),cohort='Originals, 120 enrolled, 130 unknown, original order and threshold 273.',rule='Failed enrollment only: use the first successful full independent triplet from the next three frozen triplets. Select nine distinct, unused files in alphabetical filename order; exclude all 1360 preselected hashes. Do not replace any query or retain partial enrollment. Report first attempts and conditional denominators. If all retries fail, report the unavailable gallery.',retries=retries)
freeze_file = here/'freeze.json'
text=json.dumps(freeze,indent=2)+'\n'
if freeze_file.exists(): assert freeze_file.read_text()==text
else: freeze_file.write_text(text)
job=dict(models=str(root/'varco/ios/Varco/Models'),output=str(tmp/'results.jsonl'),workers=6,items=items,dump_decoded=False,intermediates=False)
(tmp/'job.json').write_text(json.dumps(job))
