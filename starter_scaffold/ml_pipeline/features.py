"""Zero-skew Tier 1 feature extractor.

Index order is locked to ``schemas/tier1_feature_vector.schema.json`` (0..19).
The Rust production extractor in ``crates/inference/src/features.rs`` implements
the same rules so training and serving cannot drift.
"""

from __future__ import annotations

import math
from typing import Any, Mapping, Sequence

NUM_FEATURES = 20

FEATURE_NAMES = (
    "is_signed",
    "is_microsoft_signed",
    "is_running_from_temp_or_appdata",
    "is_running_from_system32",
    "parent_is_office_or_browser",
    "child_is_lolbin",
    "cmdline_length",
    "cmdline_shannon_entropy",
    "has_encoded_command_flag",
    "has_hidden_window_flag",
    "has_url_in_cmdline",
    "lineage_depth",
    "seen_in_7day_baseline",
    "child_spawn_rate_60s",
    "files_modified_60s",
    "files_renamed_60s",
    "avg_written_file_entropy",
    "unique_external_ips_60s",
    "domain_seen_in_baseline",
    "integrity_level_numeric",
)

LOLBINS = frozenset(
    {
        "powershell.exe",
        "pwsh.exe",
        "cmd.exe",
        "wscript.exe",
        "cscript.exe",
        "mshta.exe",
        "rundll32.exe",
        "certutil.exe",
    }
)

OFFICE_OR_BROWSER = frozenset(
    {
        "winword.exe",
        "excel.exe",
        "powerpnt.exe",
        "outlook.exe",
        "onenote.exe",
        "mspub.exe",
        "msaccess.exe",
        "visio.exe",
        "chrome.exe",
        "msedge.exe",
        "firefox.exe",
        "iexplore.exe",
        "opera.exe",
        "brave.exe",
    }
)

INTEGRITY_NUMERIC = {
    "untrusted": 0.0,
    "low": 1.0,
    "medium": 2.0,
    "high": 3.0,
    "system": 5.0,
    "unknown": 2.0,
}

CMDLINE_LENGTH_CLIP = 4096.0
LINEAGE_DEPTH_MIN = 1.0
LINEAGE_DEPTH_MAX = 20.0


def shannon_entropy_bytes(data: bytes) -> float:
    """Shannon entropy of a byte buffer, clamped to 0.0..=8.0."""
    if not data:
        return 0.0
    counts = [0] * 256
    for byte in data:
        counts[byte] += 1
    length = float(len(data))
    entropy = 0.0
    for count in counts:
        if count:
            probability = count / length
            entropy -= probability * math.log2(probability)
    return max(0.0, min(8.0, entropy))


def normalize_windows_path(path: str) -> str:
    return path.replace("/", "\\").lower()


def image_basename(name_or_path: str) -> str:
    normalized = normalize_windows_path(name_or_path).rstrip("\\")
    if "\\" in normalized:
        return normalized.rsplit("\\", 1)[-1]
    return normalized


def _as_mapping(value: Any) -> Mapping[str, Any]:
    return value if isinstance(value, Mapping) else {}


def _as_str(value: Any) -> str:
    if value is None:
        return ""
    return str(value)


def _as_bool(value: Any) -> bool:
    if isinstance(value, bool):
        return value
    if isinstance(value, (int, float)):
        return value != 0
    if isinstance(value, str):
        return value.strip().lower() in {"1", "true", "yes"}
    return False


def _as_float(value: Any, default: float = 0.0) -> float:
    if value is None or value is False:
        return default
    try:
        return float(value)
    except (TypeError, ValueError):
        return default


def _cmdline_tokens(command_line: str) -> list[str]:
    normalized = (
        command_line.lower()
        .replace("=", " ")
        .replace(":", " ")
        .replace('"', " ")
        .replace("'", " ")
    )
    return [token for token in normalized.split() if token]


def has_encoded_command_flag(command_line: str) -> bool:
    tokens = _cmdline_tokens(command_line)
    encoded_flags = {
        "-encodedcommand",
        "-encode",
        "-encod",
        "-enco",
        "-enc",
        "-en",
        "/encodedcommand",
        "/enc",
        "/en",
    }
    for index, token in enumerate(tokens):
        if token in encoded_flags:
            return True
        if token == "-e" and index + 1 < len(tokens):
            payload = tokens[index + 1]
            if len(payload) >= 8 and all(
                ch.isalnum() or ch in "+/=" for ch in payload
            ):
                return True
    lowered = command_line.lower()
    return "-encodedcommand" in lowered or "-enc " in lowered or "-enc:" in lowered


def has_hidden_window_flag(command_line: str) -> bool:
    tokens = _cmdline_tokens(command_line)
    hidden_styles = {"hidden", "hide"}
    for index, token in enumerate(tokens):
        if token in {"-windowstyle", "-window", "-w", "/windowstyle", "/w"}:
            if index + 1 < len(tokens) and tokens[index + 1] in hidden_styles:
                return True
        if token in {"-windowstylehidden", "-whidden"}:
            return True
    lowered = command_line.lower()
    return "windowstyle hidden" in lowered or "-w hidden" in lowered


def has_url_in_cmdline(command_line: str) -> bool:
    lowered = command_line.lower()
    return "http://" in lowered or "https://" in lowered or "ftp://" in lowered


def is_temp_or_appdata_path(image_path: str) -> bool:
    path = normalize_windows_path(image_path)
    markers = (
        "\\temp\\",
        "\\tmp\\",
        "\\appdata\\",
        "\\users\\public\\",
        "\\local settings\\temp\\",
        "%temp%",
        "%appdata%",
        "%localappdata%",
    )
    if any(marker in path for marker in markers):
        return True
    return path.startswith("%temp%") or path.startswith("%appdata%")


def is_system32_path(image_path: str) -> bool:
    path = normalize_windows_path(image_path)
    return "\\windows\\system32\\" in path or "\\windows\\syswow64\\" in path


def is_microsoft_signer(signer_name: str | None, is_signed: bool) -> bool:
    if not is_signed or not signer_name:
        return False
    return "microsoft" in signer_name.lower()


def parent_image_from_window(window: Mapping[str, Any]) -> str:
    explicit = _as_str(window.get("parent_image_name"))
    if explicit:
        return explicit
    process = _as_mapping(window.get("process"))
    lineage = process.get("lineage") or window.get("lineage") or []
    if isinstance(lineage, Sequence) and not isinstance(lineage, (str, bytes)):
        if len(lineage) >= 2:
            return _as_str(lineage[-2])
    return ""


def integrity_numeric(level: Any) -> float:
    if level is None or level == "":
        return INTEGRITY_NUMERIC["unknown"]
    if isinstance(level, (int, float)) and not isinstance(level, bool):
        return max(0.0, min(5.0, float(level)))
    return INTEGRITY_NUMERIC.get(str(level).strip().lower(), INTEGRITY_NUMERIC["unknown"])


def extract_features(window: Mapping[str, Any]) -> list[float]:
    """Return the exact 20-float vector for a telemetry window."""
    process = _as_mapping(window.get("process"))
    metrics = _as_mapping(window.get("metrics_window_60s"))
    network = _as_mapping(window.get("network_detail"))
    baseline = _as_mapping(window.get("baseline"))

    image_name = _as_str(process.get("image_name") or window.get("image_name"))
    image_path = _as_str(process.get("image_path") or window.get("image_path"))
    command_line = _as_str(process.get("command_line") or window.get("command_line"))
    is_signed = _as_bool(process.get("is_signed", window.get("is_signed", False)))
    signer_name = process.get("signer_name", window.get("signer_name"))
    lineage = process.get("lineage") or window.get("lineage") or []
    if not isinstance(lineage, Sequence) or isinstance(lineage, (str, bytes)):
        lineage = []

    parent_name = image_basename(parent_image_from_window(window))
    child_name = image_basename(image_name or image_path)

    cmdline_bytes = command_line.encode("utf-8")
    cmdline_length = min(float(len(cmdline_bytes)), CMDLINE_LENGTH_CLIP)

    if lineage:
        lineage_depth = min(LINEAGE_DEPTH_MAX, max(LINEAGE_DEPTH_MIN, float(len(lineage))))
    else:
        lineage_depth = LINEAGE_DEPTH_MIN

    dns_domain = _as_str(network.get("dns_domain") or window.get("dns_domain")).strip()
    if "domain_seen_in_baseline" in baseline:
        domain_seen = 1.0 if _as_bool(baseline.get("domain_seen_in_baseline")) else 0.0
    elif "domain_seen_in_baseline" in window:
        domain_seen = 1.0 if _as_bool(window.get("domain_seen_in_baseline")) else 0.0
    elif not dns_domain:
        domain_seen = 1.0
    else:
        domain_seen = 0.0

    if "seen_in_7day_baseline" in baseline:
        seen_baseline = 1.0 if _as_bool(baseline.get("seen_in_7day_baseline")) else 0.0
    elif "seen_in_7day_baseline" in window:
        seen_baseline = 1.0 if _as_bool(window.get("seen_in_7day_baseline")) else 0.0
    else:
        seen_baseline = 0.0

    avg_entropy = _as_float(metrics.get("avg_written_file_entropy"), 0.0)
    avg_entropy = max(0.0, min(8.0, avg_entropy))

    features = [
        1.0 if is_signed else 0.0,
        1.0 if is_microsoft_signer(_as_str(signer_name) if signer_name else None, is_signed) else 0.0,
        1.0 if is_temp_or_appdata_path(image_path) else 0.0,
        1.0 if is_system32_path(image_path) else 0.0,
        1.0 if parent_name in OFFICE_OR_BROWSER else 0.0,
        1.0 if child_name in LOLBINS else 0.0,
        cmdline_length,
        shannon_entropy_bytes(cmdline_bytes),
        1.0 if has_encoded_command_flag(command_line) else 0.0,
        1.0 if has_hidden_window_flag(command_line) else 0.0,
        1.0 if has_url_in_cmdline(command_line) else 0.0,
        lineage_depth,
        seen_baseline,
        _as_float(metrics.get("child_processes_spawned"), 0.0),
        _as_float(metrics.get("files_modified_count"), 0.0),
        _as_float(metrics.get("files_renamed_count"), 0.0),
        avg_entropy,
        _as_float(metrics.get("unique_external_ips"), 0.0),
        domain_seen,
        integrity_numeric(process.get("integrity_level", window.get("integrity_level"))),
    ]
    if len(features) != NUM_FEATURES:
        raise RuntimeError(f"expected {NUM_FEATURES} features, got {len(features)}")
    return features


def extract_feature_array(window: Mapping[str, Any]):
    import numpy as np

    return np.asarray(extract_features(window), dtype=np.float32)
