"""Riconcilia le ricevute native con oracoli e domini per i due bracci."""
import hashlib
import json
import re
from pathlib import Path

here=Path(__file__).resolve().parent
root=here.parents[3]
data=json.loads((here/'interi.json').read_text())
checked={}
for bound in ('3','1'):
    path=here/f'fhe-B{bound}.log'
    digest=hashlib.sha256(path.read_bytes()).hexdigest()
    log=path.read_text()
    assert '1 passed; 0 failed' in log
    arm=data[bound]
    checks=re.findall(r'family 0 query code (\d+): digits (\d+) payloads (\d+) controls (\d+) refreshed (\d+) \(offset (-?\d+)\)',log)
    assert len(checks)==2
    for row,probe in zip(checks,arm['oracle']):
        code,digits,payloads,controls,refreshed,offset=map(int,row)
        assert code==probe['expected_code'] and digits==3*probe['count']==384
        assert controls==refreshed==128 and payloads==542
        assert offset==-arm['domains'][0]['execution_lower']
    checked[bound]=dict(queries=2,scores_checked=256,decoded_digits=768,sha256=digest)
binary=root/'tmp/indirizzi-varco-20261126/varco-address-test'
checked['binary_sha256']=hashlib.sha256(binary.read_bytes()).hexdigest()
(here/'ricevute.json').write_text(json.dumps(checked,indent=2)+'\n')
