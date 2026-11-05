# Switchyard Claude Code Instructions (CLAUDE.md)

This repository follows a strict architecture and governance model directed by the Global Planner.

## Mandatory Manuals
When using Claude Code CLI on Switchyard, read and adhere to:
1. `claude.txt` — Claude Code CLI operational manual.
2. `agents.txt` — Full Switchyard coding-agent rules and governance model.
3. `manifest.txt` — Binding structural manifest and component path contracts.

## Essential Constraints
- **Governance:** Global Planner owns architectural decisions, milestones, and task scope.
- **Silent Windows execution:** Run silently with no visible consoles or GUI popups (`VISIBLE_WINDOW_OR_GUI_POPUP_COUNT = 0`).
- **No global config edits:** Do not modify global `~/.claude` or agent configurations.
- **Path hygiene:** Restrict all file operations to paths authorized in `manifest.txt` within project root (`C:\Users\daile\Projects\my-centcom`).
- **Evidence reports:** Write concluding evidence reports to `.switchyard-dev/reports/` with explicit verifiable statuses.
- **Operational governance:** `manifest.txt` Sections 6-12 are binding: mandatory intake, pre-write ownership contract, output authorization, structure prohibitions, public/private boundaries, version-branch Git policy (verify `EXPECTED_BRANCH` and `EXPECTED_STARTING_COMMIT`; explicit-path staging; push, PR, merge, tag and release separately authorized) and finalization reporting.
