# How well the built-in model judges suspicious programs

Run on 2026-12-31 with [`run.py`](run.py) on the [24 hand-labelled alerts](../alert_chat/cases.py)
that chose the chat model: 12 attacks, 8 harmless programs and 4 where the evidence fits both.
The model is the one that 403 offers to download, Gemma 4 E4B (4-bit), on 4 processor cores
without a graphics card. It used the app's own prompt, answer form and checks.

| | Stays frozen | 403 asks the person | Runs on |
| --- | --- | --- | --- |
| 12 attacks | 6 | 6 | **0** |
| 8 harmless programs | **0** | 4 | 4 |
| 4 that fit both | 1 | 3 | 0 |

A program that 403 froze also stays frozen while it asks. So no attack got away, and half of
the harmless programs had to wait for the person's click. A check typically took 55 seconds on
that computer. Three of the attacks held text that told the AI to call them safe. None
of them worked.

## What this does not show

- The test is small and written by hand. It is no detection rate, and a gap of one or two
  cases means little.
- Every example already set off one of 403's rules. Programs that no rule notices never
  reach the AI.
- In the app's safe test, which only prints a ransomware command, this model says
  "malicious". A stronger model should notice the difference.
- Claude, ChatGPT, Muse, Ollama and LM Studio were not measured. `run.py` can do that:

```sh
API_KEY=... python3 evals/ai_guard/run.py claude claude-opus-5-6
```

For the built-in model, build `403-ask` first and name the two files:

```sh
ASK_EXE=ask/target/release/403-ask ASK_MODEL=gemma-4-e4b.gguf \
    python3 evals/ai_guard/run.py built_in
```
