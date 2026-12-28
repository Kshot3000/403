"""Measure a Tier 1 classifier on program starts recorded on real Windows PCs.

Uses LLNL's ACME4 recordings (Creative Commons 4.0): 1.76 million program
starts from lab PCs, some of them attacked by a red team.

  for part in train test; do
    curl -O https://gdo168.llnl.gov/data/ACME4/gold/$part-process_uber_summary.parquet
  done
  pip install duckdb onnxruntime numpy
  python3 evaluate_acme.py --data . --model tier1_classifier.onnx

The recordings have no signatures, file entropy or integrity level. Programs
in the Windows and Program Files folders are treated as signed, the rest as
unsigned. Only the state at program start is scored, so ransomware bursts are
not covered. Attack labels are incomplete: some attack commands count as normal.
"""

from __future__ import annotations

import argparse
import collections
from pathlib import Path

import numpy as np

from features import extract_features

ALERT_THRESHOLD = 0.65
QUERY = """
with p as (
  select pid_hash, parent_pid_hash, hostname, process_name, process_path, args,
         file_sha2, process_started, coalesce(red_team, 0) as attack
  from read_parquet(?)
), u as (
  select pid_hash, any_value(process_name) as name, any_value(parent_pid_hash) as parent
  from p group by pid_hash
), first as (
  select hostname, file_sha2, min(process_started) as at from p group by all
)
select p.process_name, p.process_path, p.args, parent.name, grand.name,
       coalesce(p.process_started > first.at, false), p.attack, count(*)
from p
left join u parent on p.parent_pid_hash = parent.pid_hash
left join u grand on parent.parent = grand.pid_hash
left join first on first.hostname = p.hostname and first.file_sha2 = p.file_sha2
group by all
"""


def window(name, path, args, parent, grandparent, seen) -> dict:
    path = path or ""
    lower = path.lower()
    windows = lower.startswith("c:\\windows") and "\\temp\\" not in lower
    return {
        "process": {
            "image_name": name or "",
            "image_path": path,
            "command_line": f'"{path}" {args or ""}'.strip(),
            "is_signed": windows or "\\program files" in lower,
            "signer_name": "Microsoft Windows" if windows else None,
            "integrity_level": "medium",
            "lineage": [part for part in (grandparent, parent, name) if part],
        },
        "parent_image_name": parent or "",
        "metrics_window_60s": {},
        "baseline": {"seen_in_7day_baseline": bool(seen), "domain_seen_in_baseline": True},
    }


def main() -> None:
    import duckdb
    import onnxruntime as ort

    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--data", type=Path, required=True)
    parser.add_argument("--model", type=Path, required=True)
    args = parser.parse_args()

    files = [str(args.data / f"{part}-process_uber_summary.parquet") for part in ("train", "test")]
    rows = duckdb.connect().execute(QUERY, [files]).fetchall()
    matrix = np.asarray([extract_features(window(*row[:6])) for row in rows], dtype=np.float32)
    attack = np.asarray([row[6] == 1 for row in rows])
    runs = np.asarray([row[7] for row in rows])

    ort.disable_telemetry_events()
    session = ort.InferenceSession(str(args.model), providers=["CPUExecutionProvider"])
    [scores] = session.run(["probabilities"], {session.get_inputs()[0].name: matrix})
    flagged = scores[:, 1] >= ALERT_THRESHOLD

    for label, mask in (("attack", attack), ("normal", ~attack)):
        hit = flagged & mask
        print(f"{label}: flagged {hit.sum():,} of {mask.sum():,} distinct starts, "
              f"{runs[hit].sum():,} of {runs[mask].sum():,} runs")
    noisy = collections.Counter(rows[i][0] for i in np.where(flagged & ~attack)[0])
    print("normal programs flagged most:", noisy.most_common(8))


if __name__ == "__main__":
    main()
