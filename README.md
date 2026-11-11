# my-centcom

my-centcom is a Windows-first local bridge from an existing ChatGPT Web conversation in Chrome to installed CLI tools. The current feature/v0.3.0 candidate implements one selected Codex adapter through the shared registry and process host.

## Current implementation and acceptance

Source baseline: `25f06625cc18f4c7063eedb3052eec2d2c65a285` (SW-097-R1). SW-098 documentation/completeness verdict: **BLOCKED**; **not eligible for Step 5**. This is no release or publication claim.

- Implemented: authenticated native bootstrap/loopback transport, project grants, durable SQLite intent/events/recovery, pinned Codex CLI, editable prompt preview, proposal review, separately approved application/local commit, immutable results, Copy Result and user-approved Insert Draft. Insert Draft never submits a ChatGPT message.
- SW-092/093/094 retain physical proposal/apply/commit acceptance; SW-096 retains physical same-conversation insertion acceptance. SW-097/R1 adds simplified project/agent/task/Run UI, backend activity, reversible Show/Hide diagnostics, Copy diagnostics, compact conditional notifications and reconnect replay.
- R1 recorded 976 unique passing automated cases including compiled acceptance, with 4 existing opt-in skips. Physical code-format capture and worker-reload/history checks remain **NOT_VERIFIED**, as does the complete physical action count. Automated acceptance does not replace them. No further interactive checks are authorized in SW-098.
- Production TEST is **disabled** (`TEST_BOUNDARY_UNVERIFIED`). Strict model execution is unavailable (`MODEL_BOUNDARY_UNVERIFIED`). Explicit trusted CLI consent permits normal OS file/network access and is **NOT_ISOLATED**. It does not qualify strict isolation or authorize generated-source execution.
- Global Planner disposition of trusted mode versus the version containment prerequisite and production TEST scope remains unresolved. Historical isolation failures are retained. The shell-profile incident's historical absence of outside-root writes remains unverified without a baseline; no external cleanup is authorized.

The repository stays private. No push, PR, merge, tag, release, publication or visibility change follows from this audit. v0.1.0/v0.2.0 remain historical engineering checkpoints; PR #1 integrated v0.2.0 into private main at 55520f5a, without publication.

## Build and noninteractive checks

All workspaces are private. Build before testing; use the existing project-local toolchain and Playwright Chromium under `.switchyard-dev/tools/browsers/`. Scripts do not install the browser. Set TEMP/TMP, npm cache and PLAYWRIGHT_BROWSERS_PATH to project-local locations for contained validation.

| Command | Actual script/effect |
| --- | --- |
| `npm run build` | Build all workspace build scripts. |
| `npm run typecheck` | Typecheck all workspace typecheck scripts. |
| `npm test` | Node contracts/vertical tests, then contracts-package tests. |
| `node --test --test-concurrency=2 tests/contracts/*.test.mjs tests/vertical/*.test.mjs` | Same root regression cases with bounded concurrency; run the contracts workspace separately afterward. |
| `npm test --workspace=packages/contracts` | Shared schema/contract tests. |
| `npm run test:contracts` | Shared contracts plus root contract tests. |
| `npm run test:vertical` | Existing vertical test glob; fixture/headless evidence, not physical acceptance. |
| `npm run test:isolation` | Separate opt-in isolation qualification; not run by SW-098. Existing failures remain. |

There is no documentation-check or lint script. Documentation consistency uses source/script/schema comparisons and Git whitespace checks. Default regression uses reviewed engineering fixtures; it does not authorize production TEST or model-generated source execution. Real-CLI/model opt-in suites are outside the default root test glob.

Observed metadata remains root/daemon/extension package version 0.2.0 and contracts 0.1.0; the secure extension manifest is 0.3.0. These identify different layers, not a coordinated release version. A separately authorized release-preparation task must reconcile them. Zod is exactly 4.6.7 in workspace manifests and both lockfiles; other manifest ranges resolve through lockfiles. No dependency update or fresh vulnerability audit is claimed here.

## Installation and commands

The existing entry is `npm run centcom -- <command>` (`apps/daemon/dist/bootstrap/setup.js`). Installation changes require their own authorization; none were performed by SW-098.

| Command | Behavior |
| --- | --- |
| `plan` | Read-only installation plan; default with no command. |
| `install --create-scratch-project --dev-smoke-benign --register-native-host --consent` | Consented development setup with disposable project and benign reference operation; registers one HKCU native-host value. Load the unpacked extension once as instructed. Not genuine model acceptance. |
| `install --approved-project-root <git-repo> --operation <plugin>/<operation>` | Register an approved project/operation; registration does not prove qualification or grant every effect. |
| `update` | Re-pin an existing installation, preserving grants without widening them. |
| `status` | Redacted installation/build inventory. |
| `selftest` | Isolated benign native-host/workflow check; not signed-in Chrome, inference or security qualification. |
| `confirm` | Attended TTY confirmation for a pending operation requiring it. |
| `diagnose [<run-id>|<correlation-id>|latest]` | Redacted export to the existing local diagnostics directory; not raw logs. |
| `stage-codex [--source <path>]` / `stage-ca` | Verify/stage reviewed Codex 0.167.0 tree / reviewed Node CA bundle; never a silent CLI upgrade. |
| `stop` / `uninstall [--consent]` | Stop the daemon / revoke and remove the installation; consent controls native-host registry removal. |

The selected Codex implementation uses finite `exec --json --ephemeral --sandbox read-only` with prompt input on stdin and structured output, not terminal scraping or a direct vendor API substitute. Reviewed model/catalog and local MCP configuration are pinned by the existing C06 adapter; model-visible tool filtering and the CLI sandbox flag are not proof of strict OS isolation. SW-092 genuine proposal evidence used gpt-6.1-sol with explicit trusted consent. No new inference was run in SW-098.

Normal flow: capture/select or explicitly paste task text, review/edit the preview, select project/agent, then Run. Bootstrap, reconnect and routine grant bookkeeping are automated. Trusted CLI, APPLY and COMMIT require distinct contextual approvals. Review immutable results, Copy Result or Insert Draft into the originating composer. Nonempty drafts, stale tabs, wrong digests and unsupported editors refuse safely. Rendered selections cannot recover Markdown source absent from the DOM; pasted text records disclosed line-ending normalization. No arbitrary rich-paste fidelity guarantee is made.

Show/Hide diagnostics preserves task/result/history. Copy diagnostics produces a bounded sanitized snapshot, with connectivity and process evidence labeled separately; retained offline evidence is STALE. Clipboard failure is visible. The backend uses authenticated conditional status waits and bounded cursor catch-up rather than one-second full-state polling. Process exit 0 proves process completion, not implementation correctness. Applied/committed results remain NOT TESTED; local commit does not push.

The default daemon entry `node apps/daemon/dist/bootstrap/main.js` starts the secure nonexecuting composition and requires an explicit verified project root. `npm run start:secure --workspace=apps/daemon` invokes it; `start:secure:operator` additionally requires a real attended TTY. The legacy fixture daemon is an explicit development path, not the default. Native bootstrap starts the installed daemon hidden on demand. Startup/cancel/recovery have automated coverage; this does not establish every physical Chrome restart journey.

## Components and deferred scope

| Owner | Current minimum implementation |
| --- | --- |
| C01/C11 | MV3 capture/worker/side panel, simplified task UI, diagnostics, approved return. |
| C02 | Authenticated loopback and native bootstrap adapters. |
| C03 | Project identity, scoped grants and revocable trusted consent. |
| C04 | Verified capability registry; broad self-service onboarding deferred. |
| C05 | Durable coordination, workflow and reviewed coding effects. |
| C06 | Pinned Codex adapter/shared bounded host; strict isolation unqualified, TEST disabled. |
| C07 | Run-scoped bounded project read/view, proposal validation and independent Git evidence. |
| C08 | Immutable selected final text; general report discovery/multi-artifact shipment deferred. |
| C09 | SQLite schema 13, durable history, protected captures and audit/telemetry. |
| C10 | Optional native ChatGPT gateway deferred/account-gated. Codex-local stdio MCP is a separate implemented adapter in this owner directory. |

Claude Code, general plugin onboarding, broad report discovery, attachments and native ChatGPT MCP remain later increments. Original REQ-001–017 and added REQ-018–021 are preserved, as are C01–C11, K01–K12 and M00–M16; minimum implemented slices do not pass every full milestone. The detailed connection and requirement evidence matrix is in the private local SW-098 report.

Authoritative reading order: [START_HERE.md](START_HERE.md). Product/architecture/delivery authority remains [project-description.txt](project-description.txt), [ARCHITECTURE.md](ARCHITECTURE.md), [ROADMAP.md](ROADMAP.md), [manifest.txt](manifest.txt), [milestones.txt](milestones.txt), and the decomposition workflow. Coding agents also read AGENTS.md/agents.txt and CLAUDE.md/claude.txt. Historical release notes remain in [docs/releases/v0.2.0.md](docs/releases/v0.2.0.md). Reports, caches and runtime evidence remain private, project-local and excluded from Git.
