"""
PhishGuard – Dataset Versioning
================================
Hashes dataset artifacts (SHA-256) and maintains ``data/.dataset_version.json``
so every experiment records exactly which data it was trained/evaluated on.

The manifest format is compatible with the existing file produced in Phase 2:
    {
      "project": "PhishGuard",
      "versions": [ {"version": "...", "sha256": "...", "row_count": ...} ],
      "latest": "..."
    }
"""

from __future__ import annotations

import hashlib
import json
import logging
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

logger = logging.getLogger(__name__)

_REPO_ROOT = Path(__file__).resolve().parents[2]
MANIFEST = _REPO_ROOT / "data" / ".dataset_version.json"

_DATASET_FILES = [
    "data/datasets/train/train.parquet",
    "data/datasets/val/val.parquet",
    "data/datasets/test/test.parquet",
]


def sha256_file(path: str | Path, chunk: int = 1 << 20) -> str:
    """Compute the SHA-256 digest of a file."""
    digest = hashlib.sha256()
    with open(path, "rb") as f:
        while block := f.read(chunk):
            digest.update(block)
    return digest.hexdigest()


def dataset_fingerprint() -> str:
    """SHA-256 over the dataset files (stable across runs)."""
    hasher = hashlib.sha256()
    for rel in _DATASET_FILES:
        path = _REPO_ROOT / rel
        if path.exists():
            hasher.update(rel.encode("utf-8"))
            hasher.update(sha256_file(path).encode("utf-8"))
    return hasher.hexdigest()


def row_count(path: str | Path) -> int:
    """Count rows in a parquet file without loading it into memory."""
    import pyarrow.parquet as pq
    try:
        return int(pq.ParquetFile(str(path)).metadata.num_rows)
    except Exception as exc:
        logger.debug("Could not count rows for %s: %s", path, exc)
        return 0


def load_manifest() -> dict[str, Any]:
    if MANIFEST.exists():
        try:
            return json.loads(MANIFEST.read_text(encoding="utf-8"))
        except Exception:
            logger.warning("Could not read dataset manifest — starting fresh")
    return {"project": "PhishGuard", "versions": [], "latest": ""}


def record_dataset_version(version: str | None = None) -> str:
    """
    Fingerprint the current datasets and append a version entry.

    Args:
        version: Optional explicit version (default: date-based ``YYYY.MM.DD.N``).

    Returns:
        The version string recorded.
    """
    manifest = load_manifest()
    fingerprint = dataset_fingerprint()
    existing = next((v for v in manifest["versions"] if v["sha256"] == fingerprint), None)
    if existing:
        return existing["version"]

    now = datetime.now(timezone.utc)
    if version is None:
        prefix = now.strftime("%Y.%m.%d")
        n = 1
        while f"{prefix}.{n}" in {v["version"] for v in manifest["versions"]}:
            n += 1
        version = f"{prefix}.{n}"

    manifest["versions"].append({
        "version": version,
        "created_at": now.isoformat(),
        "sha256": fingerprint,
        "dataset_files": list(_DATASET_FILES),
        "feature_count": None,  # filled in by the pipeline once features are computed
    })
    manifest["latest"] = version
    MANIFEST.parent.mkdir(parents=True, exist_ok=True)
    MANIFEST.write_text(json.dumps(manifest, indent=2), encoding="utf-8")
    logger.info("Recorded dataset version %s (sha256=%s)", version, fingerprint[:12])
    return version


def get_latest_dataset_version() -> str:
    """Return the latest recorded dataset version ('' if none)."""
    return load_manifest().get("latest", "")
