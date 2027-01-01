#!/usr/bin/env python3
"""Writes THIRD_PARTY_NOTICES.txt, the licenses of what the installer contains.

  python installer/third_party_notices.py          # write it
  python installer/third_party_notices.py --check  # fail if it is out of date

Reads the lock files, so run it again after a dependency changes.
"""

from __future__ import annotations

import json
import re
import subprocess
import sys
from collections import defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
OUTPUT = ROOT / "installer" / "THIRD_PARTY_NOTICES.txt"
TARGET = "x86_64-pc-windows-msvc"
# Each program in the installer: folder, package, features.
PROGRAMS = [
    ("starter_scaffold", "service", []),
    ("ui/desktop", "desktop-app", ["tauri-runtime"]),
    ("ask", "ask", []),
]
LICENSE_FILE = re.compile(r"^(licen[cs]e|copying|notice|copyright|unlicense)([-_.].*)?$", re.I)
NOT_TEXT = {".rs", ".toml", ".json", ".html", ".spdx", ".py"}
RULE = "=" * 78
# Compiled into the crates below without a license file next to them.
LLAMA_PARTS = ["", "vendor/cpp-httplib", "vendor/hash/rotate-bits", "vendor/hash/sha256", "vendor/hash/xxhash"]
WEBVIEW2 = """Copyright (C) Microsoft Corporation. All rights reserved.

Redistribution and use in source and binary forms, with or without
modification, are permitted provided that the following conditions are
met:

   * Redistributions of source code must retain the above copyright
notice, this list of conditions and the following disclaimer.
   * Redistributions in binary form must reproduce the above
copyright notice, this list of conditions and the following disclaimer
in the documentation and/or other materials provided with the
distribution.
   * The name of Microsoft Corporation, or the names of its contributors
may not be used to endorse or promote products derived from this
software without specific prior written permission.

THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS
"AS IS" AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT
LIMITED TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR
A PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT
OWNER OR CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL,
SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT
LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE,
DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY
THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT
(INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE
OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE."""


def license_texts(folder: Path) -> list[str]:
    found = []
    for path in sorted(folder.iterdir()):
        if path.is_file() and LICENSE_FILE.match(path.name) and path.suffix not in NOT_TEXT:
            found.append(path)
        elif path.is_dir() and path.name.lower() in ("license", "licenses"):
            found += sorted(p for p in path.iterdir() if p.is_file() and p.suffix not in NOT_TEXT)
    texts = [path.read_text(encoding="utf-8", errors="replace") for path in found]
    return ["\n".join(line.rstrip() for line in text.strip().splitlines()) for text in texts]


def rust_packages(folder: str, package: str, features: list[str]) -> dict[str, dict]:
    command = ["cargo", "metadata", "--locked", "--format-version", "1", "--filter-platform", TARGET]
    if features:
        command += ["--features", ",".join(f"{package}/{name}" for name in features)]
    result = subprocess.run(command, cwd=ROOT / folder, check=True, capture_output=True, text=True)
    data = json.loads(result.stdout)
    packages = {p["id"]: p for p in data["packages"]}
    nodes = {n["id"]: n for n in data["resolve"]["nodes"]}
    todo = [i for i, p in packages.items() if p["name"] == package and p["source"] is None]
    seen: set[str] = set()
    while todo:
        current = todo.pop()
        if current in seen:
            continue
        seen.add(current)
        for dep in nodes[current]["deps"]:
            # Build and test tools are not part of the program.
            if any(kind["kind"] is None for kind in dep["dep_kinds"]):
                todo.append(dep["pkg"])
    return {i: packages[i] for i in seen if packages[i]["source"]}


def npm_packages() -> list[tuple[str, str, Path]]:
    """Packages in the page's bundle: everything the lock file doesn't mark as a dev tool."""
    base = ROOT / "ui" / "desktop"
    lock = json.loads((base / "package-lock.json").read_text(encoding="utf-8"))
    return [
        (f"{path.removeprefix('node_modules/')} {entry['version']}", entry.get("license", "?"), base / path)
        for path, entry in sorted(lock["packages"].items())
        if path and not entry.get("dev") and not entry.get("optional")
    ]


def build() -> str:
    listed: list[tuple[str, str]] = []
    texts: dict[str, list[str]] = defaultdict(list)
    missing: list[tuple[str, str]] = []

    def add(name: str, license_id: str, found: list[str], owner: str = "its authors") -> None:
        listed.append((name, license_id))
        if not found:
            missing.append((name, owner))
        for text in found:
            texts[text].append(name)

    packages: dict[str, dict] = {}
    for program in PROGRAMS:
        packages.update(rust_packages(*program))
    unique = {(p["name"], p["version"]): p for p in packages.values()}
    for (name, version), package in sorted(unique.items()):
        folder = Path(package["manifest_path"]).parent
        owner = ", ".join(package["authors"]) or f"the authors of {package['repository']}"
        license_id = package["license"] or "see its license text"
        add(f"{name} {version}", license_id, license_texts(folder), owner)
        if name == "llama-cpp-sys-2":
            for part in LLAMA_PARTS:
                label = f"llama.cpp {part}".strip()
                add(label, "see its license text", license_texts(folder / "llama.cpp" / part))
            source = folder / "llama.cpp/ggml/src/ggml-cpu/llamafile/sgemm.cpp"
            header = source.read_text(encoding="utf-8").split("\n\n", 1)[0]
            text = "\n".join(line.removeprefix("//").strip() for line in header.splitlines())
            add("llama.cpp llamafile/sgemm.cpp", "MIT", [text])
        if name == "webview2-com-sys":
            add("Microsoft WebView2 loader", "BSD-3-Clause", [WEBVIEW2])
    for name, license_id, folder in npm_packages():
        add(name, license_id, license_texts(folder))
    font = (ROOT / "ui/desktop/fonts/archivo-LICENSE.txt").read_text(encoding="utf-8")
    add("Archivo font", "OFL-1.1", ["\n".join(line.rstrip() for line in font.strip().splitlines())])

    lines = [
        "403 is built with the software below. Each part keeps its own license.",
        "",
        "The Rust standard library is also included, under MIT OR Apache-2.0,",
        "Copyright (c) The Rust Project Contributors.",
        "",
        "The detection model was trained on the EMBER2024 dataset, and reads files the way its",
        "code does. Both are under Apache-2.0, Copyright (c) their authors.",
        "",
        "The source code of every Rust part, including those under MPL-2.0, is at",
        "https://crates.io/crates/ followed by its name.",
        "",
        "The optional chat model, Gemma 4 E4B by Google, is not in the installer. The person",
        "downloads it separately, under Apache-2.0.",
        "",
        RULE,
        "",
        *(f"{name}: {license_id}" for name, license_id in listed),
        "",
    ]
    if missing:
        lines += [
            RULE,
            "",
            "These parts name their license but ship no license text. The standard texts of the",
            "same licenses are further below.",
            "",
            *(f"  {name}, Copyright (c) {owner}" for name, owner in missing),
            "",
        ]
    for text, names in sorted(texts.items(), key=lambda item: item[1]):
        lines += [RULE, "", "License text of:", *(f"  {name}" for name in names), "", text, ""]
    return "\n".join(lines)


def main() -> int:
    notices = build()
    if "--check" in sys.argv[1:]:
        if not OUTPUT.is_file() or OUTPUT.read_text(encoding="utf-8") != notices:
            print("THIRD_PARTY_NOTICES.txt is out of date. Run: python installer/third_party_notices.py")
            return 1
        print("THIRD_PARTY_NOTICES.txt is up to date")
        return 0
    OUTPUT.write_text(notices, encoding="utf-8", newline="\n")
    print(f"Wrote {OUTPUT.name}: {len(notices) // 1024} KB")
    return 0


if __name__ == "__main__":
    sys.exit(main())
