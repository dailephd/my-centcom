# my-centcom Coding-Agent Instructions (AGENTS.md)

This repository follows a strict architecture and governance model directed by the Global Planner.

## Mandatory Manuals
All coding agents operating on my-centcom must read and adhere to:
1. `manifest.txt` — Binding structural manifest, component ownership (C01–C11), and path contracts.
2. `agents.txt` — Full coding-agent manual covering governance, silent cross-platform execution, filesystem hygiene, and verification rules.
3. `START_HERE.md` — Document hierarchy and reading order.

## Essential Constraints
- **Execution mode:** Selected exclusively by the Global Planner. Do not broaden scope or invent new components.
- **Silent execution:** Execute silently on every supported host, with no unnecessary visible terminal/browser/desktop windows. Record `VISIBLE_WINDOW_OR_GUI_POPUP_COUNT` truthfully; use UNKNOWN if not independently measured.
- **Filesystem containment:** All task writes, caches, tools, and reports remain in the verified project root (current Windows development: `C:\Users\daile\Projects\my-centcom`); explicitly authorized engine-managed disposable resources and native OS integration are separately bounded. Do not assume this Windows path on other hosts.
- **Docker-first architecture:** ADR-030/REQ-070 and ROADMAP D1–D6 supersede Windows sandbox work. No more LPAC/MXC experiments, arbitrary engine access from workers, automatic host fallback, or premature activation. Preserve existing checkpoints, grants and rollback.
- **Independent installed runtime:** ADR-027/REQ-067 and MON-08 require a complete verified installed generation, independent from development source/build/cache and persistent data. Ordinary installed startup/recovery verifies; never rebuilds, repins or resolves from the checkout. Use existing maintenance/consent/rollback; no helper-specific exception or candidate activation without authority.
- **No unauthorized Git actions:** Do not commit, push, branch, tag, or publish unless explicitly authorized.
- **Verification integrity:** Never claim unverified capabilities as `PASS`. Record `NOT_VERIFIED` or `BLOCKED` with truthful evidence.

## Operational Governance
`manifest.txt` Sections 6-13 are binding: mandatory intake, pre-write ownership contract, output authorization, structure prohibitions, public/private boundaries, version-branch Git policy, and finalization reporting. Each task must also verify `EXPECTED_BRANCH` and `EXPECTED_STARTING_COMMIT` before editing. Push, pull request, merge, tag and release each require separate authorization.
