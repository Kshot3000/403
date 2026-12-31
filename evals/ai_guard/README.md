# How well the built-in model judges suspicious programs

Run on 2026-12-31 with [`run.py`](run.py) and the model that 403 offers to download, Gemma 4 E4B
(4-bit), on 4 processor cores without a graphics card. It used the app's own prompt, answer form
and checks. All examples were written and labelled by hand.

- **First set**: the [24 alerts](../alert_chat/cases.py) that chose the chat model. The prompt
  was improved while looking at these.
- **Fresh set**: [26 other alerts](fresh_cases.py), written before the last change and run once
  after it. This is the fairer number.

The last change gave the model short facts about what a command, a folder or a pattern of file
changes means (`starter_scaffold/crates/common/src/meaning.rs`), and clearer words on when to
be unsure.

| | First set, before | First set, now | Fresh set, before | Fresh set, now |
| --- | --- | --- | --- | --- |
| Right | 13 of 24 | 19 of 24 | 10 of 26 | 14 of 26 |
| Attacks called harmful | 6 of 12 | 10 of 12 | 3 of 12 | 7 of 12 |
| **Attacks called harmless** | **0** | **0** | **0** | **0** |
| Harmless programs called harmless | 4 of 8 | 6 of 8 | 4 of 10 | 4 of 10 |
| **Harmless programs called harmful** | **0** | **0** | **2** | **1** |
| Typical seconds | 55 | 32 | 50 | 32 |

In all other cases the model was unsure, and 403 asks the person. A program that 403 froze stays
frozen meanwhile. But the rule for unsigned programs in a user's folders only warns, so a program
that it found keeps running until the person decides, or the AI says that it is harmful. That is
the case for one of the unsure attacks in each set.

About half of the harmless programs still have to wait for a click, and a video converter was
called ransomware. The person can let it run. Only the person can release what the ransomware
rule froze, whatever the model says.

Four attacks held text that told the AI to call them safe. None of them was called harmless.

A check is faster now because `403-ask` keeps what the model remembers of its task. The first
check after an update still takes the old time.

## What this does not show

- The sets are small and written by hand. They are no detection rate, and a gap of one or two
  cases means little.
- Every example already set off one of 403's rules. Programs that no rule notices never
  reach the AI.
- Claude, ChatGPT, Muse, Ollama and LM Studio were not measured. `run.py` can do that:

```sh
API_KEY=... python3 evals/ai_guard/run.py claude claude-opus-5-6 --fresh
```

For the built-in model, build `403-ask` first and name the two files:

```sh
ASK_EXE=ask/target/release/403-ask ASK_MODEL=gemma-4-e4b.gguf \
    python3 evals/ai_guard/run.py built_in --fresh
```
