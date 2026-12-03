#!/usr/bin/env python3
"""Python/OpenCV reference chain with intermediates, for the app-chain parity measurement.

Uses `LocalEnroller` of mobile/scripts/prepare_public_presets.py, the script that produced the
public-120 preset vectors, unchanged; the intermediates come from the same calls it makes
(PIL decode, SCRFD.detect at 160, face_align.norm_crop, ArcFaceONNX.get_feat). Every item is also
passed through LocalEnroller.__call__ and the two vectors must agree.

    uv run --offline python varco/ios/ParityHarness/python/reference_chain.py JOB.json OUT.jsonl

JOB.json is the harness job file (items with id and paths; only single-image items are used).
Aligned crops are written as raw RGB next to the Swift dumps (`<id>_0_pycrop.rgb`) when the job
has a dump_dir.
"""
from __future__ import annotations
import base64
import importlib.util
import io
import json
import sys
from pathlib import Path

ROOT = Path('.')
SCRIPT = ROOT / 'mobile/scripts/prepare_public_presets.py'
MODELS = ROOT / 'varco/models'


def load_script():
    spec = importlib.util.spec_from_file_location('prepare_public_presets', SCRIPT)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def main():
    job = json.loads(Path(sys.argv[1]).read_text())
    out = Path(sys.argv[2])
    pp = load_script()
    manifest = pp.verify_models(MODELS)
    enroller = pp.LocalEnroller(MODELS, manifest)
    np = enroller.np
    from PIL import Image
    dump = Path(job['dump_dir']) if job.get('dump_dir') else None
    with out.open('w') as sink:
        sink.write(json.dumps({'_env': enroller.versions, 'script': str(SCRIPT),
                               'script_sha256': pp.digest(SCRIPT)}) + '\n')
        for item in job['items']:
            if len(item['paths']) != 1:
                continue
            raw = Path(item['paths'][0]).read_bytes()
            record = {'id': item['id'], 'path': item['paths'][0]}
            with Image.open(io.BytesIO(raw)) as image:
                is_jpeg = image.format == 'JPEG'
                rgb = np.asarray(image.convert('RGB'))
            bgr = rgb[..., ::-1]
            boxes, landmarks = enroller.detector.detect(bgr, max_num=0, metric='default')
            record['faces'] = int(len(boxes))
            if len(boxes) == 0:
                record['status'] = 'no_face'
                sink.write(json.dumps(record) + '\n')
                continue
            areas = (boxes[:, 2] - boxes[:, 0]) * (boxes[:, 3] - boxes[:, 1])
            k = int(np.argmax(areas))
            crop = enroller.face_align.norm_crop(bgr, landmarks[k], image_size=112)
            feat = enroller.recognition.get_feat([crop]).reshape(512).astype(np.float32)
            vector = feat / (np.linalg.norm(feat) + np.float32(1e-9))
            vector = vector / (np.linalg.norm(vector) + np.float32(1e-9))
            q = np.clip(np.rint(vector / np.float32(manifest['scale'])), -3, 3).astype(int).tolist()
            record.update(status='face', width=int(rgb.shape[1]), height=int(rgb.shape[0]),
                          box=[float(x) for x in boxes[k, :4]], score=float(boxes[k, 4]),
                          landmarks=landmarks[k].astype(float).tolist(),
                          raw_b64=base64.b64encode(feat.astype('<f4').tobytes()).decode(),
                          vector=q)
            if len(boxes) == 1 and is_jpeg:
                try:
                    record['vector_local_enroller'] = enroller(raw)
                except ValueError as error:  # its size guard (4 Mpixel) for the original downloads
                    record['local_enroller_error'] = str(error)
            if dump is not None:
                safe = item['id'].replace('/', '_').replace(':', '_')
                (dump / f'{safe}_0_pycrop.rgb').write_bytes(np.ascontiguousarray(crop[..., ::-1]).tobytes())
            sink.write(json.dumps(record) + '\n')
            sink.flush()


if __name__ == '__main__':
    main()
