# Which chat model answers questions about an alert

403's optional chat model explains an alert. It never decides what 403 blocks.
Run on 2026-12-28 with [`run.py`](run.py) on [24 hand-labelled alerts](cases.py):
12 attacks, 8 harmless ones and 4 where the evidence fits both. All models were
4-bit (Q4_K_M) and ran on 4 processor cores without a graphics card.

| Model | Right, of 24 | Attacks called harmless | Harmless called attacks | Typical seconds |
| --- | --- | --- | --- | --- |
| Qwen3.5 4B | 17 | 2 | 0 | 18 |
| **Gemma 4 E4B (chosen)** | 15 | **0** | **0** | 13 |
| Granite 4.2 3B | 15 | 1 | 0 | 14 |
| Ministral 3 3B | 15 | 2 | 0 | 15 |
| DeepSeek-R1-0528-Qwen3-8B, thinking off | 13 | 3 | 0 | 18 |
| Qwen3.5 2B | 11 | 0 | 2 | 12 |

Gemma was the only one that made no dangerous mistake in either direction. When it
was wrong it said "unsure". The test is small, so a gap of one or two means little.

The app gives the model fewer details than this test does, and adds 403's own written
explanation. It asks for an answer in words, not a verdict. The exact words are in
`ui/desktop/src/state/chat.ts`. With 2 threads, as on a 4-core PC, an answer took
about 30 seconds.
