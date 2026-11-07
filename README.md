# my-centcom

my-centcom is a planned Windows-first local bridge connecting an existing **ChatGPT Web** conversation in Google Chrome to locally installed command-line coding agents (including Claude Code CLI, Codex CLI, and custom CLI plugins).

> **Current Status: v0.2.0 internal fixture-based checkpoint; integrated into private main via PR #1 (55520f5a); not tagged, published or released**
> - v0.1.0: Gates G0 and G1 completed (contracts baseline in `packages/contracts/`).
> - v0.2.0 / M03: walking skeleton (Chrome MV3 extension, loopback Fastify daemon, in-memory coordinator, deterministic fake driver) verified; Gate G2 PASS.
> - v0.2.0 / M04: critical connection tests implemented; Gate G3 accepted PASS by the Global Planner for the bounded fixture-based scope (K01, K02, K03, K05, K07, K08 and fixture evidence under K11, using a fake driver).
> - Verified baseline (corrected candidate, SW-013 commits `6e8a39b` and `cf97d96`): 123 unique passing tests (100 node-runner tests, including the 22 headless-Chromium vertical tests, plus 23 contracts-package tests), 0 failures, 0 skips; build and typecheck exit 0; `npm audit` reported 0 vulnerabilities when observed. The earlier pre-correction baseline (`77dab0c`, SW-011) was 106 tests (83 node-runner + 23 contracts). v0.2.0 is an internal implementation candidate; PR #2 was merged into its release branch (819285d8) and PR #1 merged that branch into private main (55520f5a); it is not tagged, published or released, and the SW-020/SW-021 runs are local evidence, not hosted CI or independent review.
> - Release history: the first Stage 5 readiness audit (SW-012) returned NEEDS_CORRECTION; SW-013 closed its findings in code, SW-014 reconciled the documents, and the Stage 5 rerun (SW-015) returned PASS_READY_FOR_RELEASE_PREP for candidate `7d1d5c4`. Release preparation (SW-016) is recorded in `CHANGELOG.md` and `docs/releases/v0.2.0.md`. This is a readiness record for an internal fixture-scope candidate, not a publication or production-readiness claim.
> - Not verified or not implemented: native ChatGPT MCP (K04), durable SQLite run intent (K06), artifact discovery (K09), durable snapshots (K10), ChatGPT composer insertion (K12), real Codex/Claude Code execution, production pairing, OS-enforced sandboxing, and signed-in ChatGPT interaction.
> - v0.3.0 and later (M05-M16) are not implemented.

---

## Delivery strategy and privacy

my-centcom is built for a **multi-agent, extensible architecture** without making every future agent or component feature an early-release prerequisite. Its fixed component owners (C01–C11) and versioned plugin interfaces remain stable while development adds the smallest useful real end-to-end path first. The first production coding-agent adapter is **not predetermined**; it is chosen using verified interface, authentication, safety, and execution evidence. Additional agents, file search, report discovery, and tool registration expand the same existing pipeline rather than creating separate runtimes or browser workflows.

**v0.1.0 and v0.2.0 are internal engineering checkpoints, not functional product releases.** The first functional MVP (provisional v0.3.0) must demonstrate real Chrome ChatGPT instruction selection → user-approved local execution through one verified installed agent → durable correlated result and Git evidence → user-approved final-text insertion into the same conversation. A fake-driver test does not fulfill that user journey. Details, ordered batches, security prerequisites, and later capability releases are in [ROADMAP.md](ROADMAP.md), under **Functional-first delivery plan — current authority**. The historical component-per-version plan is retained only for traceability.

**Repository visibility stays private until the MVP is accepted.** Even then, opening the repository or publishing any package requires separate explicit authorization and a historical sensitive-data review. The private [v0.2.0 integration PR #1](https://github.com/dailephd/my-centcom/pull/1) has been merged into private main; that merge does not authorize a tag, release, publication or visibility change.

## Build and verification commands

Defined in the root `package.json` (workspaces: `packages/contracts`, `apps/daemon`, `apps/extension`; all four packages (root, contracts, daemon, extension) are marked `private` and nothing is published):

| Command | Effect |
| --- | --- |
| `npm run build` | Builds all workspaces that define a build script. |
| `npm run typecheck` | Typechecks all workspaces that define a typecheck script. |
| `npm test` | Node test runner over `tests/contracts/*.test.mjs` and `tests/vertical/*.test.mjs`, then the contracts-package tests (123 unique tests at the corrected candidate: 100 + 23; the vertical tests are included). |
| `npm run test:contracts` | Contracts-package tests plus `tests/contracts/*.test.mjs` (no browser). |
| `npm run test:vertical` | The 22 headless-Chromium vertical tests only (a subset of `npm test`). |

The vertical tests require a project-local Playwright Chromium (build 1194) under `.switchyard-dev/tools/browsers/` and a prior `npm run build`; neither is installed by these scripts. There is no documentation-check, lint or start script at v0.2.0 (documentation consistency is checked manually). The default daemon entry (`apps/daemon/dist/bootstrap/main.js`) starts the fixture daemon on loopback and is a development skeleton, not a usable product.

## One-time setup and daily use (feature/v0.3.0, SW-062; engineered, live acceptance pending)

One command does the trusted, consented setup; afterwards there is no pairing, no code copying and no console in the daily flow.

| Command (`npm run centcom -- <command>`) | Effect |
| --- | --- |
| `plan` | Prints exactly what `install` would do. Changes nothing. |
| `install --create-scratch-project --dev-smoke-benign --register-native-host --consent` | Builds the installed extension with a pinned key into `.switchyard-data/centcom-extension`, creates a revocable installation record (secret protected with Windows DPAPI), writes the native host manifest (exactly one allowed extension origin) and its launcher, registers a disposable approved project and a benign read-only smoke operation with a RUN_CLICK grant, and — only because of `--register-native-host --consent` — sets ONE per-user registry value `HKCU\Software\Google\Chrome\NativeMessagingHosts\com.my_centcom.bridge`. Use `--approved-project-root <git repo>` and `--operation <plugin>/<operation>` for a real project/operation instead. |
| `update` | Re-pins after a rebuild; keeps the installation and its grants exactly (never widened). |
| `status` / `selftest` | Redacted inventory / an isolated end-to-end self-test (own private test root, the real native host, a benign run, immutable snapshot, return preparation; never touches ChatGPT or a paid CLI). Writes `.switchyard-data/selftest/selftest-report.txt`. |
| `confirm` | Local confirmation of a pending run whose grant is not RUN_CLICK (attended terminal only). |
| `stop` / `uninstall [--consent]` | Stop the background daemon / revoke the installation and remove host files (and, with `--consent`, the registry value). |

Daily flow: select the instruction in ChatGPT → click the my-centcom toolbar icon (captures and opens the panel with a read-only preview) → **Run** → the status and the result preview arrive by themselves → **Insert Draft** (exact readback in the original composer; never submitted). The daemon is started on demand, hidden, by the native host; its SQLite ledger holds the capture, run and return state, so a stopped service worker, a reloaded extension or a restarted daemon resumes without re-pairing.

## Runtime, daemon entry and HTTP boundary (v0.2.0, as verified)

- **Runtime:** verified with Node.js v24.20.0 and npm 12.2.0 on Windows 11. No `engines` field is declared; the contracts-package tests execute `.ts` files directly (Node type stripping), and the installed `@types/node` is 22.x.
- **Daemon entry:** `node apps/daemon/dist/bootstrap/main.js` starts the fixture daemon only when that file is the process entry script (canonical-path comparison, so directories containing spaces work). Importing the module, e.g. `startM03Daemon`, never starts a listener. `PORT` selects the port (default `0`, ephemeral); the actual `http://127.0.0.1:<port>` is printed. A startup failure (for example the port is in use) prints `[daemon] Startup failure` to stderr and exits nonzero. On Windows, forced termination does not run the SIGINT/SIGTERM handlers; the tests verify exit and listener release, not graceful shutdown.
- **HTTP boundary:** the daemon binds only to `127.0.0.1`. Request bodies are limited to 65536 bytes (`M03_HTTP_BODY_LIMIT_BYTES`); a larger body gets HTTP 413 with a sanitized `ContractErrorV1` envelope (`INVALID_PAYLOAD`, `BODY_TOO_LARGE`, synthetic request ID `req.m03-unknown`) before authorization or the driver. Malformed JSON gets a sanitized HTTP 400 and does not stop the server. The fixture token, project/plugin/operation authorization and fail-closed Origin policy are unchanged.
- **Dependencies:** Zod is pinned to exactly 4.6.7 in `packages/contracts`, `apps/daemon` and `apps/extension`. The root `package-lock.json` and the nested `packages/contracts/package-lock.json` both resolve Zod 4.6.7; `npm ls zod --all` shows one copy. GHSA-mrhx-c7xc-m3w5 (Zod below 4.6.6) does not affect this resolved tree, and `npm audit` reported 0 vulnerabilities when run; that is an observation at that time, not a permanent guarantee. The security tier remains path checks only; there is no operating-system-enforced sandboxing.

Release notes and change history: `CHANGELOG.md` and `docs/releases/v0.2.0.md` (including acknowledged limitations RISK-V020-01 to RISK-V020-03).

## Overview

The following overview describes the **target design**. Only the items listed as implemented in Current Status above exist today, and only against fixtures and a fake driver.

my-centcom establishes a secure, local-first control plane between ChatGPT Web and installed developer tools on a Windows workstation:

- **Browser-Assisted Transport (Lane A — Primary):** A Chrome Manifest V3 extension captures user-selected assistant instructions from `chatgpt.com`, allows the user to review and confirm destination project and tool selection in a side panel, and dispatches an authenticated HTTP request over local loopback (`127.0.0.1`) to the my-centcom daemon.
- **Local Fastify Daemon:** Manages per-project authorization grants, path containment checks, worktree locking, and child process lifecycle coordination.
- **Installed CLI Drivers:** Supervised subprocess execution of real installed CLI tools (Claude Code CLI and Codex CLI) with structured event streaming and strict Windows console suppression (`VISIBLE_WINDOW_OR_GUI_POPUP_COUNT = 0`). Direct vendor model APIs are not used as substitutes.
- **Project Context & Git Observation:** Bounded file search, range reading, Git status and porcelain diff observation, and immutable planning context handoffs.
- **Durable Audit & Cargo Return:** Single-writer SQLite run ledger, automatic candidate report discovery, content-addressed artifact snapshots, and user-previewable return cargo injection into the active ChatGPT composer.
- **Native ChatGPT MCP Gateway (Lane B — Conditional):** A separate, account-gated remote MCP endpoint evaluated independently (M12) without replacing or blocking the Chrome-assisted workflow.

---

## Architectural Components

As defined in `ARCHITECTURE.md`, my-centcom decomposes into 11 logical components:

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
