"""
PhishGuard – Dataset Versioner
================================
Tracks dataset versions via a JSON manifest file + optional DVC.
"""
from __future__ import annotations
import hashlib, json, shutil, subprocess
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
import pandas as pd
from src.utils.config import VersioningConfig, get_logger
logger = get_logger(__name__)

class DatasetVersioner:
    def __init__(self, config: VersioningConfig) -> None:
        self.config = config
        self.manifest_path = Path(config.version_file)
        self._manifest: dict[str, Any] = self._load()
        self._current_version: str = ""

    def create_version(self, df: pd.DataFrame, parquet_path: str | Path) -> str:
        parquet_path = Path(parquet_path)
        version = self._next_version()
        file_hash = self._sha256(parquet_path) if parquet_path.exists() else "unavailable"
        label_dist: dict[str, int] = {}
        if "label" in df.columns:
            c = df["label"].value_counts()
            label_dist = {"phishing": int(c.get(1,0)), "legitimate": int(c.get(0,0))}
        entry: dict[str, Any] = {
            "version": version,
            "created_at": datetime.now(tz=timezone.utc).isoformat(),
            "parquet_path": str(parquet_path),
            "sha256": file_hash,
            "row_count": len(df),
            "feature_count": len(df.columns),
            "label_distribution": label_dist,
            "phishing_ratio": round(label_dist.get("phishing",0)/max(len(df),1),4),
        }
        self._manifest["versions"].append(entry)
        self._manifest["latest"] = version
        self._current_version = version
        logger.info("Dataset version: %s  rows=%d  sha256=%s…", version, len(df), file_hash[:12])
        return version

    def save_manifest(self) -> Path:
        self.manifest_path.parent.mkdir(parents=True, exist_ok=True)
        self.manifest_path.write_text(json.dumps(self._manifest, indent=2), encoding="utf-8")
        logger.info("Manifest saved → %s", self.manifest_path)
        return self.manifest_path

    def get_latest_version(self) -> str | None:
        return self._manifest.get("latest")

    def list_versions(self) -> list[dict[str, Any]]:
        return self._manifest.get("versions", [])

    def dvc_commit_and_push(self, data_dir: str = "data") -> bool:
        if not self.config.enabled:
            return False
        if not shutil.which("dvc"):
            logger.warning("DVC not installed – skipping")
            return False
        try:
            subprocess.run(["dvc", "add", data_dir], check=True, capture_output=True)
            subprocess.run(["dvc", "push"],           check=True, capture_output=True)
            logger.info("DVC push complete → %s", self.config.dvc_remote)
            return True
        except subprocess.CalledProcessError as exc:
            logger.error("DVC failed: %s", exc.stderr.decode("utf-8","replace"))
            return False

    def _load(self) -> dict[str, Any]:
        if self.manifest_path.exists():
            try:
                return json.loads(self.manifest_path.read_text(encoding="utf-8"))
            except Exception:
                pass
        return {"project": "PhishGuard", "versions": [], "latest": None}

    def _next_version(self) -> str:
        today = datetime.now(tz=timezone.utc).strftime("%Y.%m.%d")
        seq = sum(1 for v in self._manifest.get("versions",[]) if v["version"].startswith(today)) + 1
        return f"{today}.{seq}"

    @staticmethod
    def _sha256(path: Path) -> str:
        h = hashlib.sha256()
        try:
            with path.open("rb") as f:
                for chunk in iter(lambda: f.read(65536), b""):
                    h.update(chunk)
            return h.hexdigest()
        except OSError:
            return "unavailable"
