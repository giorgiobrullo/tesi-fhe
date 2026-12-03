#!/usr/bin/env python3
"""Prepare the pinned local ONNX assets; never downloads or runs a model.

Examples:
  python3 scripts/prepare_models.py
  python3 scripts/prepare_models.py --verify-only
  python3 scripts/prepare_models.py --source-root /path/to/insightface/models
  python3 scripts/prepare_models.py --package-dir /path/to/app/resources
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import sys
import tempfile


MODEL_ROOT = Path(__file__).resolve().parents[1] / "models"


class ModelError(Exception):
    """A model is absent, changed, or cannot safely be packaged."""


def digest(path: Path) -> str:
    result = hashlib.sha256()
    with path.open("rb") as source:
        for block in iter(lambda: source.read(1024 * 1024), b""):
            result.update(block)
    return result.hexdigest()


def relative_asset(spec: dict) -> Path:
    path = Path(spec["filename"])
    if path.is_absolute() or ".." in path.parts or path.parts[:1] != ("assets",):
        raise ModelError("Unsafe model filename in manifest")
    return path


def verify(path: Path, spec: dict) -> None:
    if not path.is_file():
        raise ModelError(f"Missing model: {path}")
    if path.stat().st_size != spec["bytes"] or digest(path) != spec["sha256"]:
        raise ModelError(f"Model differs from the pinned manifest: {path}")


def local_source(source_root: Path, spec: dict, explicit: str | None) -> Path:
    candidates = [Path(explicit).expanduser()] if explicit else [
        source_root / spec["source_relative_path"],
        source_root / spec["pack"] / spec["original_filename"],
        source_root / spec["original_filename"],
    ]
    for path in candidates:
        if path.is_file():
            verify(path, spec)
            return path
    raise ModelError(
        f"Local {spec['original_filename']} not found. Supply --source-root, "
        "--detector or --recognition. This command does not download model weights."
    )


def copy_model(source: Path, destination: Path, spec: dict) -> None:
    if destination.exists():
        # Preserve existing files and reject mismatches; do not silently replace a
        # model with different semantics or destroy a user's artifact.
        verify(destination, spec)
        return
    destination.parent.mkdir(parents=True, exist_ok=True)
    temporary: Path | None = None
    try:
        with tempfile.NamedTemporaryFile(
            prefix=".model-", suffix=".tmp", dir=destination.parent, delete=False
        ) as target:
            temporary = Path(target.name)
            with source.open("rb") as reader:
                shutil.copyfileobj(reader, target, length=1024 * 1024)
            target.flush()
            os.fsync(target.fileno())
        verify(temporary, spec)
        os.chmod(temporary, 0o644)
        # No clobber if another preparation process created the destination.
        try:
            os.link(temporary, destination)
        except FileExistsError:
            verify(destination, spec)
    finally:
        if temporary is not None:
            temporary.unlink(missing_ok=True)


def package_models(root: Path, destination: Path, manifest: dict) -> None:
    destination.mkdir(parents=True, exist_ok=True)
    for kind in ("detector", "recognition"):
        spec = manifest[kind]
        relative = relative_asset(spec)
        copy_model(root / relative, destination / relative, spec)
    manifest_path = destination / "manifest.json"
    encoded = (json.dumps(manifest, ensure_ascii=False, indent=2) + "\n").encode()
    if manifest_path.exists() and manifest_path.read_bytes() != encoded:
        raise ModelError(f"Preserving a different existing manifest: {manifest_path}")
    if not manifest_path.exists():
        with manifest_path.open("xb") as output:
            output.write(encoded)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source-root", type=Path, default=Path.home() / ".insightface/models")
    parser.add_argument("--detector", help="Explicit path to pinned det_500m.onnx")
    parser.add_argument("--recognition", help="Explicit path to pinned glintr100.onnx")
    parser.add_argument("--verify-only", action="store_true", help="Verify existing assets without writing")
    parser.add_argument("--package-dir", type=Path, action="append", default=[],
                        help="Copy manifest and assets to another native resource root; may repeat")
    args = parser.parse_args()
    try:
        manifest = json.loads((MODEL_ROOT / "manifest.json").read_text())
        for kind in ("detector", "recognition"):
            spec = manifest[kind]
            destination = MODEL_ROOT / relative_asset(spec)
            if args.verify_only or destination.exists():
                verify(destination, spec)
            else:
                source = local_source(args.source_root.expanduser(), spec, getattr(args, kind))
                copy_model(source, destination, spec)
        if args.verify_only and args.package_dir:
            raise ModelError("--verify-only cannot be combined with --package-dir")
        for destination in args.package_dir:
            package_models(MODEL_ROOT, destination.expanduser(), manifest)
        print(json.dumps({
            "ok": True,
            "pipeline_id": manifest["pipeline_id"],
            "model_bytes": sum(manifest[kind]["bytes"] for kind in ("detector", "recognition")),
            "mode": "verify" if args.verify_only else "prepare",
            "package_count": len(args.package_dir),
        }))
        return 0
    except (OSError, ValueError, KeyError, ModelError) as error:
        print(f"Model preparation failed: {error}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
