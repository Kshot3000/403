"""Offline dataset ingestion for Tier 1 training.

Supports:
- synthetic bootstrap windows (always available, no network)
- Mordor / OTRF Security Datasets JSONL (Sysmon-like Event ID 1 records)
- already-extracted 20-float rows
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Iterable, Iterator, Mapping

import numpy as np

from features import NUM_FEATURES, extract_features

LABEL_KEYS = ("label", "is_malicious", "malicious", "y")


def _label_from_record(record: Mapping[str, Any]) -> int | None:
    for key in LABEL_KEYS:
        if key not in record:
            continue
        value = record[key]
        if isinstance(value, bool):
            return 1 if value else 0
        if isinstance(value, (int, float)):
            return 1 if float(value) >= 0.5 else 0
        if isinstance(value, str):
            lowered = value.strip().lower()
            if lowered in {"1", "true", "malicious", "malware", "attack"}:
                return 1
            if lowered in {"0", "false", "benign", "clean"}:
                return 0
    return None


def mordor_record_to_window(record: Mapping[str, Any]) -> dict[str, Any]:
    """Map a Mordor/OTRF JSON object onto the extractor window contract."""
    nested = record.get("Event") or record.get("_source") or record.get("event") or {}
    if not isinstance(nested, Mapping):
        nested = {}
    merged: dict[str, Any] = {**nested, **record}

    image_path = str(
        merged.get("Image")
        or merged.get("image_path")
        or merged.get("NewProcessName")
        or ""
    )
    image_name = str(merged.get("image_name") or Path(image_path.replace("\\", "/")).name)
    parent_image = str(
        merged.get("ParentImage")
        or merged.get("parent_image_name")
        or merged.get("ParentProcessName")
        or ""
    )
    command_line = str(merged.get("CommandLine") or merged.get("command_line") or "")
    integrity = merged.get("IntegrityLevel") or merged.get("integrity_level") or "unknown"
    signed = merged.get("is_signed")
    if signed is None:
        hashes = str(merged.get("Hashes") or "")
        signed = False
        signer = None
    else:
        signer = merged.get("signer_name")

    lineage = merged.get("lineage")
    if not lineage:
        parent_name = Path(parent_image.replace("\\", "/")).name if parent_image else ""
        lineage = [name for name in (parent_name, image_name) if name]

    metrics = merged.get("metrics_window_60s") or {
        "child_processes_spawned": merged.get("child_processes_spawned", 0),
        "files_modified_count": merged.get("files_modified_count", 0),
        "files_renamed_count": merged.get("files_renamed_count", 0),
        "avg_written_file_entropy": merged.get("avg_written_file_entropy", 0.0),
        "unique_external_ips": merged.get("unique_external_ips", 0),
        "outbound_bytes_total": merged.get("outbound_bytes_total", 0),
    }

    return {
        "process": {
            "pid": int(merged.get("ProcessId") or merged.get("pid") or 0),
            "ppid": int(merged.get("ParentProcessId") or merged.get("ppid") or 0),
            "image_name": image_name,
            "image_path": image_path,
            "command_line": command_line,
            "is_signed": bool(signed),
            "signer_name": signer,
            "integrity_level": str(integrity).lower() if integrity else "unknown",
            "lineage": list(lineage),
        },
        "parent_image_name": Path(parent_image.replace("\\", "/")).name if parent_image else "",
        "metrics_window_60s": metrics,
        "network_detail": merged.get("network_detail")
        or {"dns_domain": merged.get("dns_domain") or merged.get("DestinationHostname")},
        "baseline": merged.get("baseline")
        or {
            "seen_in_7day_baseline": bool(merged.get("seen_in_7day_baseline", False)),
            "domain_seen_in_baseline": bool(merged.get("domain_seen_in_baseline", False)),
        },
    }


def iter_jsonl(path: Path) -> Iterator[dict[str, Any]]:
    with path.open("r", encoding="utf-8") as handle:
        for line_number, line in enumerate(handle, start=1):
            stripped = line.strip()
            if not stripped:
                continue
            try:
                payload = json.loads(stripped)
            except json.JSONDecodeError as exc:
                raise ValueError(f"{path}:{line_number}: invalid JSONL ({exc})") from exc
            if isinstance(payload, dict):
                yield payload


def load_jsonl_dataset(paths: Iterable[Path]) -> tuple[np.ndarray, np.ndarray]:
    rows: list[list[float]] = []
    labels: list[int] = []
    for path in paths:
        for record in iter_jsonl(path):
            label = _label_from_record(record)
            if label is None:
                continue
            if "features" in record and isinstance(record["features"], list):
                vector = [float(v) for v in record["features"]]
            elif "window" in record and isinstance(record["window"], Mapping):
                vector = extract_features(record["window"])
            else:
                vector = extract_features(mordor_record_to_window(record))
            if len(vector) != NUM_FEATURES:
                raise ValueError(f"{path}: feature width {len(vector)} != {NUM_FEATURES}")
            rows.append(vector)
            labels.append(label)
    if not rows:
        return (
            np.zeros((0, NUM_FEATURES), dtype=np.float32),
            np.zeros((0,), dtype=np.int32),
        )
    return np.asarray(rows, dtype=np.float32), np.asarray(labels, dtype=np.int32)


def discover_jsonl(dataset_dir: Path | None) -> list[Path]:
    if dataset_dir is None or not dataset_dir.exists():
        return []
    if dataset_dir.is_file() and dataset_dir.suffix.lower() == ".jsonl":
        return [dataset_dir]
    return sorted(dataset_dir.rglob("*.jsonl"))
