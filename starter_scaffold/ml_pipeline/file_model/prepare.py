"""Turn an EMBER2024 archive into arrays for train.py.

Usage: python prepare.py ARCHIVE.zip SHARE OUT_FOLDER

The archives are at https://huggingface.co/datasets/joyce8/EMBER2024 (Apache-2.0)
and hold features only, no program files. SHARE keeps that part of the files,
picked by hash. `thrember`, the EMBER2024 feature code, must be installed.
"""

import multiprocessing
import sys
import zipfile
from pathlib import Path

import numpy as np
import orjson
from sklearn.utils.murmurhash import murmurhash3_32
from thrember.features import DataDirectories, HeaderFileInfo, StringExtractor

from columns import FEATURE_COUNT

STRINGS, HEADER, DIRECTORIES = StringExtractor(), HeaderFileInfo(), DataDirectories()


def hashed(items, slots: int, signed: bool = True) -> np.ndarray:
    """Same result as scikit-learn's FeatureHasher, without its set-up cost per file."""
    out = np.zeros(slots)
    for name, value in items:
        code = int(murmurhash3_32(name, seed=0))
        out[abs(code) % slots] += -value if signed and code < 0 else value
    return out


def section_features(raw: dict) -> np.ndarray:
    if not raw:
        return np.zeros(224)
    sections, overlay = raw["sections"], raw["overlay"]
    entropy = [s["entropy"] for s in sections] + [overlay["entropy"], 0]
    size = [s["size_ratio"] for s in sections] + [overlay["size_ratio"], 0]
    virtual = [s["vsize_ratio"] for s in sections] + [0]
    general = [
        len(sections),
        sum(s["size"] == 0 for s in sections),
        sum(s["name"] == "" for s in sections),
        sum({"MEM_READ", "MEM_EXECUTE"} <= set(s["props"]) for s in sections),
        sum("MEM_WRITE" in s["props"] for s in sections),
        *(limit(values) for values in (entropy, size, virtual) for limit in (max, min)),
    ]
    return np.hstack([
        general,
        *(hashed([(s["name"], s[key]) for s in sections], 50) for key in ("size", "vsize", "entropy")),
        hashed([(f"{s['name']}:{p}", 1) for s in sections for p in s["props"]], 50),
        hashed([(raw["entry"], 1)], 10),
        [overlay["size"], overlay["size_ratio"], overlay["entropy"]],
    ])


def import_features(raw: dict) -> np.ndarray:
    libraries = {name.lower() for name in raw}
    functions = [f"{name.lower()}:{function}" for name, used in raw.items() for function in used]
    return np.hstack([
        [len(functions), len(libraries)],
        hashed([(name, 1) for name in libraries], 256, signed=False),
        hashed([(name, 1) for name in functions], 1024, signed=False),
    ])


def rich_features(raw: list) -> np.ndarray:
    records = [(str(raw[i]), raw[i + 1]) for i in range(0, len(raw) - 1, 2)]
    return np.hstack([[len(records)], hashed(records, 32)])


def vector(raw: dict) -> np.ndarray:
    general = raw["general"]
    counts, windows = np.array(raw["histogram"], float), np.array(raw["byteentropy"], float)
    out = np.hstack([
        [general["size"], general["entropy"], general["is_pe"], *general["start_bytes"]],
        counts / counts.sum(),
        windows / max(windows.sum(), 1),
        STRINGS.process_raw_features(raw["strings"]),
        HEADER.process_raw_features(raw["header"]),
        section_features(raw["section"]),
        import_features(raw["imports"]),
        np.zeros(129),
        DIRECTORIES.process_raw_features(raw["datadirectories"]),
        rich_features(raw["richheader"]),
    ]).astype(np.float32)
    assert out.size == FEATURE_COUNT
    return out


def convert(job: tuple) -> int:
    archive, name, share, folder = job
    rows, labels = [], []
    with zipfile.ZipFile(archive) as files, files.open(name) as lines:
        for line in lines:
            raw = orjson.loads(line)
            picked = int(raw["sha256"][:4], 16) / 65536 < share
            if picked and raw["general"]["is_pe"]:
                rows.append(vector(raw))
                labels.append((int(raw["label"]), raw["authenticode"].get("num_certs", 0)))
    stem = folder / Path(name).stem
    np.save(f"{stem}.labels.npy", np.array(labels, np.int32))
    np.save(f"{stem}.features.npy", np.array(rows, np.float32))
    return len(rows)


def main() -> None:
    archive, share, folder = sys.argv[1], float(sys.argv[2]), Path(sys.argv[3])
    folder.mkdir(parents=True, exist_ok=True)
    names = [n for n in zipfile.ZipFile(archive).namelist() if n.endswith(".jsonl")]
    with multiprocessing.Pool() as pool:
        rows = pool.map(convert, [(archive, name, share, folder) for name in names], chunksize=1)
    print(f"{archive}: {sum(rows)} programs and libraries")


if __name__ == "__main__":
    main()
