"""Measures how well a model judges cases for the AI guard.

Uses the 24 labelled alerts of ../alert_chat and the app's own prompt, checks and
answer form. The commands in them are inert text. For the model inside 403:

  ASK_EXE=ask/target/release/403-ask ASK_MODEL=gemma-4-e4b.gguf \\
      python3 evals/ai_guard/run.py built_in

`--fresh` uses the second set, fresh_cases.py. For a hosted model, set API_KEY and name the provider and the model:

  API_KEY=... python3 evals/ai_guard/run.py claude claude-opus-5-6
"""
import collections, json, os, pathlib, subprocess, sys

HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "alert_chat"))
sys.path.insert(0, str(HERE))

NAMES = {"files_changed": "Files changed in a minute", "files_renamed": "Files renamed",
         "new_extension": "New file ending", "scrambled": "Randomness of the new contents",
         "folder": "Folder of those files", "internet_addresses": "Internet addresses contacted",
         "new_files": "Kind of new files"}
# What the service does with the answer (see submit in guard/cases.rs). While it asks,
# a program stays as it was: frozen, or running if the rule only warns.
RANSOM = "many files changed quickly with scrambled contents"  # As in cases.py.
DOES = {"malicious": "stays frozen", "benign": "runs on", "suspicious": "asks"}
RIGHT = {"harmful": "malicious", "harmless": "benign", "unsure": "suspicious"}


def facts(case):
    signer = f"signed by {case['signer']}" if case["signer"] else "no valid signature found"
    seen = "yes, often" if case["seen"] else "no"
    rows = [("alert", "What it found", case["rule"]),
            ("alert", "Program", case["program"].rsplit("\\", 1)[-1]),
            ("alert", "Command", case["command"]),
            ("process_tree", "Started by", case["parent"]),
            ("program_file", "Path", case["program"]),
            ("program_file", "Signature", signer),
            ("history", "Seen on this PC before today", seen)]
    return rows + [("activity", NAMES[k], str(v)) for k, v in case["metrics"].items()]


def outcome(rule, answer):
    verdict, cited = answer.get("verdict"), answer.get("cited", [])
    if verdict is None:
        return "runs on, with a warning"
    weak = len(cited) < 2 or all(id.startswith("alert.") for id in cited)
    if answer["confidence"] < 70 or (verdict == "malicious" and weak):
        return "asks"
    if verdict == "benign" and rule == RANSOM:
        return "asks"  # Only the person can release what the ransomware rule froze.
    return DOES[verdict]


def main():
    for name in ("ASK_EXE", "ASK_MODEL"):  # The judge runs in another folder.
        if name in os.environ:
            os.environ[name] = os.path.abspath(os.environ[name])
    if "--fresh" in sys.argv:
        from fresh_cases import CASES
    else:
        from cases import CASES
    only = [arg[7:] for arg in sys.argv if arg.startswith("--only=")]
    args = [arg for arg in sys.argv[1:] if not arg.startswith("--")]
    cases = [c for c in CASES if not only or c["id"] in only[0].split(",")]
    lines = "\n".join(json.dumps({"id": c["id"], "facts": facts(c)}) for c in cases)
    judge = subprocess.Popen(
        ["cargo", "run", "--quiet", "--release", "-p", "investigator", "--example", "judge", "--", *args],
        cwd=HERE.parents[1] / "ui" / "desktop", stdin=subprocess.PIPE,
        stdout=subprocess.PIPE, text=True)
    judge.stdin.write(lines + "\n")
    judge.stdin.close()
    labels = {c["id"]: c["label"] for c in cases}
    rules = {c["id"]: c["rule"] for c in cases}
    table, done, times = collections.Counter(), collections.Counter(), []
    for line in judge.stdout:
        row = json.loads(line)
        said = row["answer"].get("verdict", "no answer")
        label = labels[row["id"]]
        table[label, said] += 1
        done[label, outcome(rules[row["id"]], row["answer"])] += 1
        times.append(row["seconds"])
        mark = "ok " if said == RIGHT[label] else "   "
        print(mark, row["id"], f"[{label}]", said, row["answer"].get("confidence", ""),
              f"{row['seconds']}s", f"({outcome(rules[row['id']], row['answer'])})", row["answer"].get("explanation", row["answer"]), flush=True)
    print("\nright:", sum(n for (label, said), n in table.items() if said == RIGHT[label]), "of", len(times))
    print("attacks called harmless:", table["harmful", "benign"])
    print("harmless called attacks:", table["harmless", "malicious"])
    for (label, what), n in sorted(done.items()):
        print(f"{label}: {what} {n}")
    if times:
        print("typical seconds:", sorted(times)[len(times) // 2])


if __name__ == "__main__":
    main()
