# Switchyard Coding-Agent Instructions (AGENTS.md)

This repository follows a strict architecture and governance model directed by the Global Planner.

## Mandatory Manuals
All coding agents operating on Switchyard must read and adhere to:
1. `manifest.txt` — Binding structural manifest, component ownership (C01–C11), and path contracts.
2. `agents.txt` — Full coding-agent manual covering governance, silent Windows execution, filesystem hygiene, and verification rules.
3. `START_HERE.md` — Document hierarchy and reading order.

## Essential Constraints
- **Execution mode:** Selected exclusively by the Global Planner. Do not broaden scope or invent new components.
- **Silent execution:** Execute silently on Windows without launching visible terminal, PowerShell, Explorer, or browser windows (`VISIBLE_WINDOW_OR_GUI_POPUP_COUNT = 0`).
- **Filesystem containment:** All writes, caches, tools, and reports must remain strictly under project root (`C:\Users\daile\Projects\switchyard`).
- **No unauthorized Git actions:** Do not commit, push, branch, tag, or publish unless explicitly authorized.
- **Verification integrity:** Never claim unverified capabilities as `PASS`. Record `NOT_VERIFIED` or `BLOCKED` with truthful evidence.
