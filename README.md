# my-centcom

my-centcom is a Windows-first local bridge from an existing ChatGPT Web conversation in Chrome to installed CLI tools. v0.3.0 implements one selected Codex adapter through the shared registry and process host.

## v0.3.0

v0.3.0 - first MVP, GitHub Release published 2026-11-12 from main commit
`17b92b9a5175aecf993083c734b728baefeaadcb`.

Chrome connects to the installed local daemon and the real installed Codex CLI.
The accepted scope includes authenticated durable tasks, project-scoped source
inspection and proposals, separately approved patch application and local commits,
independent Git verification, immutable results, and user-approved unsent composer
insertion. The simplified task interface includes live backend activity, reversible
Show/Hide diagnostics, Copy diagnostics, capture preview/fidelity controls, and
cancellation, authorization, replay and recovery safeguards.

Trusted CLI inspection/proposals require explicit consent and run NOT_ISOLATED:
normal OS file/network access remains possible; strict OS isolation is not established.
Production TEST is DISABLED and NOT_VERIFIED, without independent isolation
qualification. Local Git verification does not prove runtime correctness of
model-generated changes; applied/committed results remain NOT TESTED.
Additional coding-agent adapters, broad plugin onboarding, advanced artifact
discovery, attachments and optional native ChatGPT MCP are future scope.
REQ-001-026 (including planned REQ-022-REQ-026) and C01-C11/K01-K12/M00-M16 retain their full-product requirements;
minimum implemented slices do not establish every eventual requirement or gate.

Distribution is private source plus source-built local Windows installation and
an unpacked secure Chrome extension. All npm packages remain private; npm
publication and a downloadable installer archive are not configured channels.
See docs/releases/v0.3.0.md for the supported contract and evidence limits.

The repository stays private. Historical v0.1.0/v0.2.0 engineering checkpoints
retain their original evidence. v0.3.0 is published as a private-source GitHub
Release; this does not imply npm publication, release assets or a public repo.
The next planned v0.4.0 increment connects ChatGPT Web directly to already
installed, approved local CLI tools through a single my-centcom gateway. It
adds internal tool discovery, bounded documentation and execution, my-dev-kit
as the first real use case, and a second CLI to demonstrate generality.
The current release does NOT yet provide this experience. Claude Code
remains a future adapter. See ROADMAP.md for the full staged plan.

## Build and noninteractive checks

All workspaces are private. Build before testing; use the existing project-local toolchain and Playwright Chromium under `.switchyard-dev/tools/browsers/`. Scripts do not install the browser. Set TEMP/TMP, npm cache and PLAYWRIGHT_BROWSERS_PATH to project-local locations for contained validation.

| Command | Actual script/effect |
| --- | --- |
| `npm run build` | Build all workspace build scripts. |
| `npm run typecheck` | Typecheck all workspace typecheck scripts. |
| `npm test` | Node contracts/vertical tests with two concurrent files, then contracts-package tests; child processes retain normal CPU availability. |
| `node --test --test-concurrency=2 tests/contracts/*.test.mjs tests/vertical/*.test.mjs` | Same root regression cases with bounded concurrency; run the contracts workspace separately afterward. |
| `npm test --workspace=packages/contracts` | Shared schema/contract tests. |
| `npm run test:contracts` | Shared contracts plus root contract tests. |
| `npm run test:vertical` | Existing vertical test glob; fixture/headless evidence, not physical acceptance. |
| `npm run test:isolation` | Separate opt-in isolation qualification; excluded from default regression. Existing failures remain. |

There is no documentation-check or lint script. Documentation consistency uses source/script/schema comparisons and Git whitespace checks. Default regression uses reviewed engineering fixtures; it does not authorize production TEST or model-generated source execution. Real-CLI/model opt-in suites are outside the default root test glob.

Application metadata is 0.3.0 in the root, daemon and extension packages and secure
MV3 manifest. The internal contracts package remains independently versioned at
0.1.0; the M03 fixture manifest stays at its historical 0.2.0. Native host and
backend diagnostics report 0.3.0; schema and protocol versions are independent.
Zod remains exactly 4.6.7; dependency resolutions are preserved in both lockfiles.

## Installation and commands

The existing entry is `npm run centcom -- <command>` (`apps/daemon/dist/bootstrap/setup.js`). Installation changes require explicit user consent. Build from the source checkout; npm tarballs do not contain the runtime distribution. The default extension build is the historical fixture; setup builds the secure extension with its installation key.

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

The selected Codex implementation uses finite `exec --json --ephemeral --sandbox read-only` with prompt input on stdin and structured output, not terminal scraping or a direct vendor API substitute. Reviewed model/catalog and local MCP configuration are pinned by the existing C06 adapter; model-visible tool filtering and the CLI sandbox flag are not proof of strict OS isolation. SW-092 genuine proposal evidence used gpt-6.1-sol with explicit trusted consent. Genuine model inference is separate from the default regression suite.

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
| C10 | ChatGPT-facing remote gateway NOT implemented in v0.3.0; bounded real-account MCP access is required for planned v0.4.0 and remains eligibility-gated. Codex-local stdio MCP is a separate implemented adapter. |

The planned v0.4.0 changes include existing-CLI onboarding and a real
ChatGPT-facing MCP connection, which are NOT implemented in v0.3.0.
Claude Code, general report discovery, attachments and additional adapters
remain later increments. Original REQ-001–017 and added REQ-018–026 remain
the target requirements; minimum implemented slices do not pass every
full milestone. C01–C11, K01–K12 and M00–M16 are retained. The detailed connection and requirement evidence matrix is in the private local SW-098 report.

Authoritative reading order: [START_HERE.md](START_HERE.md). Product/architecture/delivery authority remains [project-description.txt](project-description.txt), [ARCHITECTURE.md](ARCHITECTURE.md), [ROADMAP.md](ROADMAP.md), [manifest.txt](manifest.txt), [milestones.txt](milestones.txt), and the decomposition workflow. Coding agents also read AGENTS.md/agents.txt and CLAUDE.md/claude.txt. Release notes: [v0.3.0](docs/releases/v0.3.0.md) and the historical [v0.2.0](docs/releases/v0.2.0.md). Reports, caches and runtime evidence remain private, project-local and excluded from Git.
