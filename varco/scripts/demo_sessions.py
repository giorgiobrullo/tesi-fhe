#!/usr/bin/env python3
"""Prepare private local demo configuration, or run its loopback session service."""
from pathlib import Path
import argparse
import hashlib
import json
import os
import secrets
import subprocess
import sys
from urllib.parse import urlsplit

ROOT = Path(__file__).resolve().parents[1]
DEFAULT_DIRECTORY = ROOT / 'build/demo-sessions'


def private_file(path: Path, content: str):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, 'w') as target:
        target.write(content)


def prepare(directory: Path, origin: str, capacity: int, *, research_presets: bool = False):
    parts = urlsplit(origin)
    if parts.scheme != 'https' or not parts.hostname or parts.username or parts.password or parts.path or parts.query or parts.fragment:
        raise ValueError('Use an HTTPS origin without a path, for example https://varco.example.org')
    if not 1 <= capacity <= 16:
        raise ValueError('capacity must be between 1 and16 devices')
    if directory.exists():
        raise ValueError('configuration directory already exists; reuse it, never overwrite its credentials')
    directory.mkdir(parents=True, mode=0o700)
    token = secrets.token_urlsafe(32)
    config = {'bootstrap_token_sha256':hashlib.sha256(token.encode()).hexdigest(),
              'evaluator_ports':list(range(19670,19670+capacity)),
              'evaluator_binary':str(ROOT/'build/cargo/release/varco-server'),
              'worker_run_dir':str(directory/'workers'),'state_path':str(directory/'state.json'),
              'threshold':273,'listen_port':9040,'public_origin':origin,
              'ttl_seconds':7200,'invite_ttl_seconds':120,'max_rooms':8,
              'max_members':16,'max_gallery':256,
              'allow_public_creation':True,'public_create_limit_per_minute':5,
              'gallery_presets':([str(ROOT/'server/presets'/f'public-{size}.json') for size in (12,32,64,120,128)] +
                                 ([str(ROOT/'server/presets'/f'digiface-{size}.json') for size in (12,32,64,128)] if research_presets else []))}
    private_file(directory/'config.json',json.dumps(config,indent=2)+'\n')
    private_file(directory/'creation-code.txt',token+'\n')
    # No credential is emitted into command logs. Only the host needs this file.
    print(f'Configuration: {directory / "config.json"}')
    print(f'Host creation code: {directory / "creation-code.txt"}')
    print('Preparation only: no listener, worker, network request or TLS change was started.')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('action',choices=['prepare','check','run'])
    parser.add_argument('--directory',type=Path,default=DEFAULT_DIRECTORY)
    parser.add_argument('--origin')
    parser.add_argument('--capacity',type=int,default=4)
    parser.add_argument('--research-presets', action='store_true', help='Enable optional DigiFace12/32/64/128: R-UDA non-commercial research only, not a freely licensed catalog')
    args = parser.parse_args()
    directory=args.directory.expanduser().resolve()
    if args.action=='prepare':
        if not args.origin: parser.error('prepare requires --origin https://your-demo-host')
        try: prepare(directory,args.origin,args.capacity,research_presets=args.research_presets)
        except ValueError as error: parser.error(str(error))
        return
    command=[sys.executable,str(ROOT/'server/session_server.py'),'--config',str(directory/'config.json')]
    if args.action=='check': command.append('--check')
    subprocess.run(command,check=True)

if __name__=='__main__': main()
