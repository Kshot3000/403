# 403 desktop console preview

A working, read-only prototype of the first incident-review workflow. It intentionally does not connect to Windows, run inference, read host activity, write reviews to disk, or perform containment. It requires no CDNs, fonts, packages, or API credentials.

From the repository root, run `python3 -m http.server 4030 --bind 127.0.0.1` and visit `http://127.0.0.1:4030/ui/preview/`.

## Review this workflow

1. Confirm that **Demo · No live monitoring**, **Not connected**, and **Sample events** are visible.
2. Open an incident and follow its process lineage, observed signals, and suggested next step.
3. Mark it reviewed; the queue count should fall. Show Reviewed, reopen it, and confirm the count restores.
4. Check an empty filter, keyboard navigation, and the layout at a narrow window. Refresh to reset the sample.

## Native handoff

Reuse the incident evidence and review layout when the Windows UI can read a service snapshot. Map from the team's finalized telemetry and verdict contracts rather than binding this sample model to IPC. Keep source, service connectivity, and freshness distinct; a disconnected or stale snapshot must not be presented as protection. Start with read-only Windows validation. Persist review state only when the service owns stable incident IDs, and keep review state separate from verdicts or containment. No release or installer is included.
