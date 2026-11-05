# Switchyard

Switchyard is a planned Windows-first local bridge connecting an existing **ChatGPT Web** conversation in Google Chrome to locally installed command-line coding agents (including Claude Code CLI, Codex CLI, and custom CLI plugins).

> **Current Status: v0.2.0 implemented on `feature/v0.2.0` (not merged, not released)**
> - v0.1.0: Gates G0 and G1 completed (contracts baseline in `packages/contracts/`).
> - v0.2.0 / M03: walking skeleton (Chrome MV3 extension, loopback Fastify daemon, in-memory coordinator, deterministic fake driver) verified; Gate G2 PASS.
> - v0.2.0 / M04: critical connection tests implemented; Gate G3 accepted PASS by the Global Planner for the bounded fixture-based scope (K01, K02, K03, K05, K07, K08 and fixture evidence under K11, using a fake driver).
> - Verified baseline (`77dab0c`): 106 unique passing tests (83 node-runner tests, including 22 headless-Chromium vertical tests, plus 23 contracts-package tests), 0 failures, 0 skips. v0.2.0 is an internally verified implementation candidate; it is not pushed, merged, tagged, published or released.
> - Not verified or not implemented: native ChatGPT MCP (K04), durable SQLite run intent (K06), artifact discovery (K09), durable snapshots (K10), ChatGPT composer insertion (K12), real Codex/Claude Code execution, production pairing, OS-enforced sandboxing, and signed-in ChatGPT interaction.
> - v0.3.0 and later (M05-M16) are not implemented.

---

## Build and verification commands

Defined in the root `package.json` (workspaces: `packages/contracts`, `apps/daemon`, `apps/extension`; all packages are private and not published):

| Command | Effect |
| --- | --- |
| `npm run build` | Builds all workspaces that define a build script. |
| `npm run typecheck` | Typechecks all workspaces that define a typecheck script. |
| `npm test` | Node test runner over `tests/contracts/*.test.mjs` and `tests/vertical/*.test.mjs`, then the contracts-package tests (106 unique tests; the vertical tests are included). |
| `npm run test:contracts` | Contracts-package tests plus `tests/contracts/*.test.mjs` (no browser). |
| `npm run test:vertical` | The 22 headless-Chromium vertical tests only (a subset of `npm test`). |

The vertical tests require a project-local Playwright Chromium (build 1194) under `.switchyard-dev/tools/browsers/` and a prior `npm run build`; neither is installed by these scripts. There is no documentation-check, lint or start script at v0.2.0. The default daemon entry (`apps/daemon/dist/bootstrap/main.js`) starts the fixture daemon on loopback and is a development skeleton, not a usable product.

## Overview

The following overview describes the **target design**. Only the items listed as implemented in Current Status above exist today, and only against fixtures and a fake driver.

Switchyard establishes a secure, local-first control plane between ChatGPT Web and installed developer tools on a Windows workstation:

- **Browser-Assisted Transport (Lane A — Primary):** A Chrome Manifest V3 extension captures user-selected assistant instructions from `chatgpt.com`, allows the user to review and confirm destination project and tool selection in a side panel, and dispatches an authenticated HTTP request over local loopback (`127.0.0.1`) to the Switchyard daemon.
- **Local Fastify Daemon:** Manages per-project authorization grants, path containment checks, worktree locking, and child process lifecycle coordination.
- **Installed CLI Drivers:** Supervised subprocess execution of real installed CLI tools (Claude Code CLI and Codex CLI) with structured event streaming and strict Windows console suppression (`VISIBLE_WINDOW_OR_GUI_POPUP_COUNT = 0`). Direct vendor model APIs are not used as substitutes.
- **Project Context & Git Observation:** Bounded file search, range reading, Git status and porcelain diff observation, and immutable planning context handoffs.
- **Durable Audit & Cargo Return:** Single-writer SQLite run ledger, automatic candidate report discovery, content-addressed artifact snapshots, and user-previewable return cargo injection into the active ChatGPT composer.
- **Native ChatGPT MCP Gateway (Lane B — Conditional):** A separate, account-gated remote MCP endpoint evaluated independently (M12) without replacing or blocking the Chrome-assisted workflow.

---

## Architectural Components

As defined in `ARCHITECTURE.md`, Switchyard decomposes into 11 logical components:

| Component | Name | Path Ownership | Status |
| --- | --- | --- | --- |
| **C01** | Chrome Integration | `apps/extension/` | Implemented (M03 walking skeleton) |
| **C02** | Transport Adapters (HTTP) | `apps/daemon/src/transports/http/` | Implemented (M03 walking skeleton) |
| **C03** | Project Registry & Auth Policy | `apps/daemon/src/projects/`, `security/` | Implemented (M03 fixture stub) |
| **C04** | Plugin Registry & Catalog | `apps/daemon/src/plugins/registry/` | Planned (M06) |
| **C05** | Execution Coordinator | `apps/daemon/src/runs/` | Implemented (M03 in-memory coordinator) |
| **C06** | CLI Execution Host & Drivers | `apps/daemon/src/plugins/drivers/`, `runtime/` | Implemented (M03 fake driver) |
| **C07** | Project Context & Git Service | `apps/daemon/src/context/` | Planned (M07) |
| **C08** | Artifact Registry & Shipment | `apps/daemon/src/artifacts/` | Planned (M07/M11) |
| **C09** | Durable Storage & Audit (SQLite) | `apps/daemon/src/storage/` | Planned (M05) |
| **C10** | Optional Native MCP Gateway | `apps/daemon/src/transports/mcp/` | Planned (M12 conditional) |
| **C11** | Local Presentation (Side Panel) | `apps/extension/src/sidepanel/` | Planned (M10/M11) |

Shared cross-component types, Zod schemas, and versioned contracts belong strictly to `packages/contracts/`.

---

## Authoritative Documentation & Hierarchy

The following documents govern the project in order of authority:

1. `START_HERE.md` — Reading order and authority rules.
2. `software-component-decomposition-workflow-reviewed.txt` — Process and decomposition authority.
3. `project-description.txt` — Product requirements authority (`REQ-001`–`REQ-017`).
4. `ARCHITECTURE.md` — Component boundaries (`C01`–`C11`) and critical connections (`K01`–`K12`).
5. `ROADMAP.md` — Versioned delivery plan (`v0.1.0`–`v1.0.0`) and milestones (`M00`–`M16`).
6. `manifest.txt` — Binding repository structure and path ownership contract.
7. `milestones.txt` — Historical milestone catalog and traceability.

---

## Coding-Agent Governance

All automated and interactive coding agents working in this repository must consult:
- `manifest.txt` before proposing or creating any files or directories.
- `agents.txt` for general coding-agent instructions, governance, and silent execution rules.
- `claude.txt` for Claude Code CLI operational constraints.
- `AGENTS.md` and `CLAUDE.md` for concise agent adapter summaries.
