"""Prepara una copia isolata; eseguire nella radice Tesi-FHE con un percorso vuoto."""
from pathlib import Path
import hashlib
import json
import os
import secrets
import shutil
import subprocess
import sys

root = Path.cwd().resolve()
scripts = Path(__file__).resolve().parent
run = Path(sys.argv[1]).resolve()
assert (root/'varco/ios').is_dir()
run.mkdir(parents=True, exist_ok=False)
work = run/'work'
private = run/'private'
work.mkdir()
private.mkdir(mode=0o700)
subprocess.run(['cp','-cR',str(root/'varco/ios'),str(work/'ios')],check=True)
(work/'build').symlink_to(root/'varco/build',target_is_directory=True)
shutil.copy2(scripts/'instrument.py',run)
subprocess.run([sys.executable,str(run/'instrument.py')],check=True)
package = work/'ios/Packages/onnxruntime'
cache = Path.home()/'Library/Developer/Xcode/DerivedData'
artifact = next(cache.glob('Varco-*/SourcePackages/artifacts/onnxruntime/onnxruntime/onnxruntime.xcframework'))
(package/'onnxruntime.xcframework').symlink_to(artifact)
manifest = package/'Package.swift'
old = '''url: "https://download.onnxruntime.ai/pod-archive-onnxruntime-c-1.20.0.zip",
            checksum: "50891a8aadd17d4811acb05ed151ba6c394129bb3ab14e843b0fc83a48d450ff"'''
s=manifest.read_text()
assert old in s
manifest.write_text(s.replace(old,'path: "onnxruntime.xcframework"'))
config = dict(bootstrap_token_sha256=hashlib.sha256(secrets.token_bytes(32)).hexdigest(),
              listen_port=19073,evaluator_ports=[19074],
              evaluator_binary=str(root/'varco/target/release/varco-server'),
              worker_run_dir=str(private/'workers'),state_path=str(private/'state.json'),
              allow_public_creation=True,gallery_presets=[str(root/'varco/server/presets/public-120.json')])
path=private/'config.json'
path.write_text(json.dumps(config));path.chmod(0o600)
measure=(scripts/'measure.py').read_text().replace("out = base.parents[1]/'docs/validazione/procedure-2026-11-26/tempi-simulatore'","out = base")
(run/'measure.py').write_text(measure)
print(run)
