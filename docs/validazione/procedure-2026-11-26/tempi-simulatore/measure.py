import csv
import json
import os
from pathlib import Path
import subprocess
import time

base = Path(__file__).resolve().parent
documents = Path((base/'private/container').read_text().strip())/'Documents'
out = base.parents[1]/'docs/validazione/procedure-2026-11-26/tempi-simulatore'
assert (documents/'probe-state.txt').read_text() == 'ready'
assert not list(documents.glob('trial-*.json')) and not (documents/'GO').exists()
rows = []
with (out/'carico.csv').open('w') as log:
    writer = csv.writer(log)
    writer.writerow(['utc','load_1','top_processes_cpu'])
    for sample in range(85):
        processes = subprocess.check_output(['ps','-axo','pcpu=,comm=','-r'],text=True).splitlines()[:7]
        summary = []
        for process in processes:
            cpu, fullpath = process.strip().split(maxsplit=1)
            summary.append(f'{cpu}% {fullpath.rsplit("/", 1)[-1]}')
        writer.writerow([time.strftime('%Y-%m-%dT%H:%M:%SZ',time.gmtime()),os.getloadavg()[0],' / '.join(summary)])
        log.flush()
        if sample == 0:
            (documents/'GO').touch()
        state = (documents/'probe-state.txt').read_text()
        if state == 'done':
            break
        if state != 'ready':
            raise RuntimeError(state)
        time.sleep(2)
assert state == 'done',state
for i in range(1, 11):
    saved=json.loads((documents/f'trial-{i}.json').read_text())
    assert saved['code']==(1 if i%2 else 0) and saved['pbs']==1111
    t=saved['timestamps_s']
    stages=['start','captured','embedded','sending','received','decrypted','visible']
    assert all(t[b]>=t[a] for a,b in zip(stages,stages[1:]))
    row=dict(trial=i, portrait='Einstein' if i%2 else 'Aldrin', **saved)
    del row['timestamps_s']
    for a,b in zip(stages,stages[1:]):
        row[f'{a}_to_{b}_s']=t[b]-t[a]
    row['start_to_visible_s']=t['visible']-t['start']
    rows.append(row)
with (out/'richieste.csv').open('w') as handle:
    writer=csv.DictWriter(handle,rows[0],lineterminator='\n')
    writer.writeheader()
    writer.writerows(rows)
print([round(r['start_to_visible_s'],3) for r in rows])
