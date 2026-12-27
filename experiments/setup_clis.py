#!/usr/bin/env python3
"""Download and verify the pinned Kyverno CLI binaries into ignored .runtime.

Pins:
  * legacy CLI: kyverno v1.19.2 (last CLI line that evaluates ClusterPolicy)
  * CEL CLI:    kyverno v1.20.0 (ClusterPolicy removed; ValidatingPolicy CEL)

Archives are SHA-256 verified against the pinned release checksums before
extraction. Binaries live under .runtime/bin/k119/kyverno and k120/kyverno.
"""

from __future__ import annotations

import argparse
import hashlib
import os
import shutil
import sys
import tarfile
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

PINS = {
    "legacy": {
        "id": "k119",
        "version": "1.19.2",
        "url": (
            "https://github.com/kyverno/kyverno/releases/download/v1.19.2/"
            "kyverno-cli_v1.19.2_linux_x86_64.tar.gz"
        ),
        "archive_sha256": "357eaf1df8bc24ddd5a73979fadeaae6a032e8710f11af264229756e4956bf4a",
        "binary_sha256": None,  # filled at download time and recorded in reports
    },
    "cel": {
        "id": "k120",
        "version": "1.20.0",
        "url": (
            "https://github.com/kyverno/kyverno/releases/download/v1.20.0/"
            "kyverno-cli_v1.20.0_linux_x86_64.tar.gz"
        ),
        "archive_sha256": "06b8f3ca7b5626473be8fb4d343ad54ab84e317142766f72420e7d44b80942e2",
        "binary_sha256": None,
    },
}


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def _version(binary: Path) -> str | None:
    import subprocess

    proc = subprocess.run([str(binary), "version"], capture_output=True, text=True, timeout=30)
    for line in (proc.stdout + "\n" + proc.stderr).splitlines():
        if line.startswith("Version:"):
            return line.split(":", 1)[1].strip().lstrip("v")
    return None


def _download(url: str, timeout: int = 300) -> bytes:
    req = urllib.request.Request(url, headers={"User-Agent": "policytwin-setup"})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return resp.read()


def ensure_binary(role: str, runtime: Path, force: bool = False) -> Path:
    pin = PINS[role]
    bin_dir = runtime / "bin" / pin["id"]
    binary = bin_dir / "kyverno"
    archive = runtime / "bin" / f"{pin['id']}.tgz"
    if not force and binary.exists() and _version(binary) == pin["version"]:
        return binary
    if not archive.exists() or _sha256_file(archive) != pin["archive_sha256"]:
        archive.parent.mkdir(parents=True, exist_ok=True)
        print(f"downloading {role} {pin['url']}", flush=True)
        data = _download(pin["url"])
        got = _sha256_bytes(data)
        if got != pin["archive_sha256"]:
            raise SystemExit(
                f"archive sha256 mismatch for {role}: got {got}, expected {pin['archive_sha256']}"
            )
        archive.write_bytes(data)
    if _sha256_file(archive) != pin["archive_sha256"]:
        raise SystemExit(f"existing archive sha256 mismatch for {role}: {archive}")
    bin_dir.mkdir(parents=True, exist_ok=True)
    with tarfile.open(archive, "r:gz") as tf:
        members = [m for m in tf.getmembers() if m.name.split("/")[-1] == "kyverno"]
        if not members:
            raise SystemExit(f"kyverno binary not found in {archive}")
        src = tf.extractfile(members[0])
        if src is None:
            raise SystemExit(f"cannot extract kyverno binary from {archive}")
        tmp = binary.with_suffix(".tmp")
        with tmp.open("wb") as f:
            shutil.copyfileobj(src, f)
        os.chmod(tmp, 0o755)
        tmp.replace(binary)
    got_version = _version(binary)
    if got_version != pin["version"]:
        raise SystemExit(
            f"{role} binary version mismatch: got {got_version}, expected {pin['version']}"
        )
    print(
        f"{role}: kyverno {got_version} at {binary} (binary sha256 {_sha256_file(binary)})",
        flush=True,
    )
    return binary


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--runtime", default=str(ROOT / ".runtime"))
    ap.add_argument("--force", action="store_true")
    args = ap.parse_args()
    runtime = Path(args.runtime)
    for role in ("legacy", "cel"):
        ensure_binary(role, runtime, force=args.force)
    return 0


if __name__ == "__main__":
    sys.exit(main())
