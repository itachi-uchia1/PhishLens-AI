"""Packages the PhishLens AI MV3 extension into a clean production release ZIP.

Only runtime extension files required by Chromium Manifest V3 are included;
dev-only folders (`.checkpoints/`, `mocks/`, `tests/`, `test-pages/`, `docs/`,
`scripts/`, `dist/`) are strictly excluded.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
import zipfile
from pathlib import Path

RUNTIME_FILES = (
    "manifest.json",
    "config.js",
    "background.js",
    "warning.js",
    "content.js",
    "offscreen.html",
    "offscreen.js",
    "popup.html",
    "popup.css",
    "popup.js",
)

RUNTIME_DIRS = (
    "assets",
    "lib",
    "utils",
    "vendor",
)


def package_extension(ext_root: Path, out_dir: Path | None = None) -> Path:
    """Create a clean MV3 `.zip` release bundle under `dist/` and return its path."""
    manifest_path = ext_root / "manifest.json"
    if not manifest_path.is_file():
        raise FileNotFoundError(f"manifest.json not found under {ext_root}")

    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    version = str(manifest.get("version") or "0.0.0").strip()
    target_dir = (out_dir or (ext_root / "dist")).resolve()
    target_dir.mkdir(parents=True, exist_ok=True)
    zip_path = target_dir / f"phishlens-ai-extension-v{version}.zip"
    tmp_zip = target_dir / f".{zip_path.name}.tmp"

    files_to_pack: list[tuple[Path, str]] = []
    for rel in RUNTIME_FILES:
        src = ext_root / rel
        if not src.is_file():
            raise FileNotFoundError(f"Missing required extension runtime file: {src}")
        files_to_pack.append((src, rel))

    for dir_name in RUNTIME_DIRS:
        dir_path = ext_root / dir_name
        if not dir_path.is_dir():
            raise FileNotFoundError(f"Missing required extension runtime directory: {dir_path}")
        for item in sorted(dir_path.rglob("*")):
            if item.is_file() and "__pycache__" not in item.parts:
                files_to_pack.append((item, item.relative_to(ext_root).as_posix()))

    with zipfile.ZipFile(tmp_zip, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=9) as zf:
        for src, arcname in files_to_pack:
            zf.write(src, arcname=arcname)

    tmp_zip.replace(zip_path)

    digest = hashlib.sha256(zip_path.read_bytes()).hexdigest()
    sha_path = zip_path.with_name(f"{zip_path.name}.sha256")
    tmp_sha = sha_path.with_name(f".{sha_path.name}.tmp")
    tmp_sha.write_text(f"{digest}  {zip_path.name}\n", encoding="utf-8")
    tmp_sha.replace(sha_path)
    return zip_path


def main(argv: list[str] | None = None) -> int:
    """CLI entry point for building the extension release archive."""
    parser = argparse.ArgumentParser(description="Package PhishLens AI MV3 runtime files into a clean ZIP.")
    parser.add_argument(
        "--root",
        type=Path,
        default=Path(__file__).resolve().parent.parent,
        help="Path to the extension directory.",
    )
    parser.add_argument("--out-dir", type=Path, default=None, help="Output directory (defaults to <root>/dist).")
    args = parser.parse_args(argv)

    zip_path = package_extension(args.root.resolve(), args.out_dir)
    print(json.dumps({"ok": True, "artifact": str(zip_path), "size_bytes": zip_path.stat().st_size}, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())

# What we have coded so far: Implemented package_extension.py building a clean MV3 production ZIP and atomic SHA-256 checksum inside extension/dist/.
