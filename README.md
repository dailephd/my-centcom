# my-centcom

my-centcom is a Windows-first local bridge from an existing ChatGPT Web conversation in Chrome to installed CLI tools. v0.3.0 implements one selected Codex adapter through the shared registry and process host.

## Published baseline: v0.3.0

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

The public repository offers source-built and npm Windows distribution. Install the scoped @dailephd/my-centcom package and load the generated unpacked Chrome extension.
See docs/releases/v0.3.0.md for the supported contract and evidence limits.

The repository is public. v0.1.0 and v0.2.0 are retrospective source archives; v0.3.0 is the original First MVP with a separate npm Windows distribution.
## v0.4.0

v0.4.0 was published on 2026-11-28 (GitHub Release and Windows npm distribution; main release merge `28bd1d1`). v0.4.1 Chrome + Firefox compatibility is next; v0.5.0 SERVICE follows. Both are planned, not implemented. Verify actual Windows runtime identity and schema before implementation.

v0.4.0 is the current release line for the ChatGPT-connected local command center.
B1-B5 have version-scoped acceptance through SW-109, SW-110, SW-112-R1,
SW-114 and SW-115 (PASS_B5_VERSION_SCOPE; code candidate ade3604).
ACCEPTED_REAL_PLATFORM applies only to the recorded existing-Chat OAuth,
my-dev-kit READ/ACTION, Git READ and inherited Chrome/Codex journeys;
fixtures alone do not establish those boundaries.
Released root, daemon, extension and native host versions are 0.4.0;
contracts remain independently versioned 0.1.0. Step 4 reconciles documentation;
Step 5 readiness and Step 6 release prep are separate. Full M00-M16/G6/G7/G8
acceptance is not asserted.

The OAuth MCP gateway and existing supervised Secure MCP Tunnel connect an
existing ChatGPT conversation to reviewed installed CLIs. Persistent internal
registration, version-matched docs, generic finite execution, durable results,
replay/revocation and Connected Tools/Activity/Permissions are implemented.
Real my-dev-kit index ACTION/graph READ and a second registered Git READ have
scoped same-conversation acceptance. No external tool package, second dashboard
or new composition root is required.

### Candidate security and evidence limits

Trusted finite CLI execution requires scoped, revocable CALLER_TOKEN consent
and reports NOT_ISOLATED. Normal Windows file/network access remains; strict
OS filesystem isolation is not established. READ cannot authorize ACTION.
APPLY and COMMIT need separate approval; production TEST remains disabled.
Exit 0 is not task correctness. Uncertain effects remain UNKNOWN until
reconciled, never blindly relaunched. CLI docs/output are untrusted data.

Frontend Observer remains BLOCKED for unsupported chrome-extension URL targets.
Separate headless MV3 Chromium acceptance passes within recorded real/emulated
boundaries, not Observer/reference-image acceptance. The historical Lab
output-boundary finding remains NOT READY at tool level, with its evidence-backed
nonblocking applicability disposition retained. Real issuer-side token
refresh/revocation was not newly physically tested in SW-115. Automated graph
freshness remains UNKNOWN without before/after comparison; independent hashing
established current indexed source/test contents.

SW-115 operational incident: an early native CONNECT probe emitted a temporary
Chrome-session bearer into tool output and an ignored local artifact. Saved
artifact/helper were redacted; subsequent recorded native sessions rotated the
same principal's stored token digest under C09 issueInstallationSession. This
is the containment basis, not proof of erasure of the original trace, absence
of secondary copies/misuse, or a direct old-bearer replay test. Retained traces
remain sensitive; no credential values belong in tracked documentation. No
OAuth/tunnel secret disclosure was established by that probe evidence.

Physical reload of the user's currently loaded Chrome extension remains
NOT_VERIFIED. The installed build matches corrected source, but writing files
does not prove Chrome loaded them. Reload the existing extension for updated
worker code; no new provider, tunnel or grant is implied.


## Planned next functional increment: v0.4.1 Firefox compatibility

**PLANNED — NOT IMPLEMENTED OR PUBLISHED.** Windows Firefox desktop support alongside Chrome, one shared extension
core and daemon. ADR-016–018, REQ-037–044, FX-101–FX-106, F01–F08.
Chrome retains existing installation and on-demand startup. Firefox uses
its own enrolled profile origin, native host registration and protected
principal. Silent independent daemon startup is initially supported;
automatic Firefox startup only if qualified. Signed XPI and physical
Chrome/Firefox acceptance are release gates. No browser support is
claimed implemented yet. v0.5.0 SERVICE follows unchanged.

See ARCHITECTURE.md and ROADMAP.md for contracts and acceptance. Current v0.4.0 extension remains Chrome-only.

## Subsequent planned functional increment: v0.5.0 SERVICE plugins

**PLANNED — NOT IMPLEMENTED OR PUBLISHED.** The Global Planner assigned
v0.5.0 to reusable reviewed HTTPS service integrations after separate
v0.4.1 compatibility release completion. The existing COMMAND/AGENT plugin types,
Codex/Chrome workflow, my-dev-kit READ/ACTION, Git READ, durable run
ledger, single C10 MCP gateway, existing OAuth and Secure MCP Tunnel
remain unchanged. Claude Code (M09) remains a separately planned adapter.

The first integration is iworkhere.space observability: in the
existing ChatGPT conversation ask for the last seven days of aggregate
metrics; the existing `catalog`/`read_documentation` and `run_action`
start an explicitly approved `external_network` operation through one
generic bounded HTTPS driver. C03 requires a scoped revocable service
grant plus local ACTION confirmation; C05/C09 durably record the run;
C08/C10 validate and page the complete report. The proposed hosted
endpoint `POST https://iworkhere-reporting.vercel.app/api/centcom/report`
and dedicated machine credential do NOT exist as accepted/released
capabilities yet. iworkhere owns the restricted Neon reporting logic.
The existing iworkhere /mcp/Stytch remains a rollback path.

Strict SERVICE registration and truthful HTTP receipts are separate
from CLI executable/cwd/exit records. Reviewed fixed endpoint, TLS,
DNS/private-destination denial, no redirects, bounded response,
CurrentUser DPAPI credential, request deduplication, outage/UNKNOWN
handling and per-page result reauthorization are required. No generic
fetch, SQL, new MCP tools, new app/dashboard, standing consent or
unattended live writes. Site telemetry/reporting remain independent
of the local daemon; only this ChatGPT integration needs the PC online.

**Authorities:** ARCHITECTURE.md (ADR-013–015, K13/K14, contracts and
owners), project-description.txt (REQ-027–036), ROADMAP.md (SP-101–106
batches), milestones.txt and manifest.txt (future path governance).
No implementation, credential provisioning, deployment, push/merge,
version bump or release is authorized merely by documentation.

## Build and noninteractive checks

All workspaces are private. Build before testing; use the existing project-local toolchain and Playwright Chromium under `.switchyard-dev/tools/browsers/`. Scripts do not install the browser. Set TEMP/TMP, npm cache and PLAYWRIGHT_BROWSERS_PATH to project-local locations for contained validation.

| Command | Actual script/effect |
| --- | --- |
| `npm run build` | Build all workspace build scripts. |
| `npm run typecheck` | Typecheck all workspace typecheck scripts. |
| `npm test` | Node contracts/vertical tests with two concurrent files, then contracts-package tests; child processes retain normal CPU availability. |
| `node --test --test-concurrency=2 tests/contracts/*.test.mjs tests/contracts/*.test.js tests/vertical/*.test.mjs tests/vertical/*.test.js` | Same root regression cases with bounded concurrency; run the contracts workspace separately afterward. |
| `npm test --workspace=packages/contracts` | Shared schema/contract tests. |
| `npm run test:contracts` | Shared contracts plus root `*.test.mjs` entries; not the complete canonical `.js`/vertical command. |
| `npm run test:vertical` | Existing vertical test glob; fixture/headless evidence, not physical acceptance. |
| `npm run test:isolation` | Separate opt-in isolation qualification; excluded from default regression. Existing failures remain. |

SW-116 identified and corrected release CI inventory/trigger drift in `.github/workflows/release-ci.yml`: all 89 current test entrypoints (including JavaScript) have reviewed ownership/hashes, the fixture-tree pin is current, and v0.4.0 feature/release push triggers are included. Portable/native separation and mandatory exact-candidate native qualification remain in force. Local validation does not claim a new hosted run or release readiness.

There is no documentation-check or lint script. Documentation consistency uses source/script/schema comparisons and Git whitespace checks. Default regression uses reviewed engineering fixtures; it does not authorize production TEST or model-generated source execution. Real-CLI/model opt-in suites are outside the default root test glob.

Application metadata is 0.4.0 in the root, daemon and extension packages and secure
MV3 manifest. The internal contracts package remains independently versioned at
0.1.0; the M03 fixture manifest stays at its historical 0.2.0. Native host and
backend diagnostics report 0.4.0; schema and protocol versions are independent.
Zod remains exactly 4.6.7; dependency resolutions are preserved in both lockfiles.

## Installation and commands

The existing entry is `npm run centcom -- <command>` (`apps/daemon/dist/bootstrap/setup.js`). Installation/project/operation changes are trusted local administration; only `--register-native-host --consent` changes the native-host registry entry. For source development, build from the checkout. The published v0.4.0 Windows npm package contains the qualified runtime distribution; see docs/releases/v0.4.0.md for package installation. The default extension build is the historical fixture; setup builds the secure extension with its installation key.

| Command | Behavior |
| --- | --- |
| `plan` | Read-only installation plan; default with no command. |
| `install --create-scratch-project --dev-smoke-benign --register-native-host --consent` | Consented development setup with disposable project and benign reference operation; registers one HKCU native-host value. Load the unpacked extension once as instructed. Not genuine model acceptance. |
| `install --approved-project-root <git-repo> --operation <plugin>/<operation>` | Register an approved project/operation; registration does not prove qualification or grant every effect. |
| `update` | Requires the daemon stopped. Rebuild/re-pin existing installation; without new operation arguments, preserves grants. Reload the unpacked extension afterward. |
| `register-cli --package-root <reviewed-package> --project <project-id> --principal <local-principal-id>` | Trusted local discovery of approved my-dev-kit 1.15.0; persists disabled/unqualified registration. Review, qualification, enablement and consent stay separate. Not arbitrary executable import. |
| `status` | Redacted installation/build inventory. |
| `selftest` | Isolated benign native-host/workflow check; not signed-in Chrome, inference or security qualification. |
| `confirm` | Attended TTY confirmation for a pending operation requiring it. |
| `diagnose [<run-id>|<correlation-id>|latest] [--data-root <dir>]` | Redacted export to the existing local diagnostics directory; not raw logs. |
| `stage-codex [--source <path>]` / `stage-ca` | Verify/stage reviewed Codex 0.167.0 tree / reviewed Node CA bundle; never a silent CLI upgrade. |
| `stop` / `uninstall [--consent]` | Stop the daemon / revoke and remove the installation; consent controls native-host registry removal. |

CLI handling returns exit 0 on completed command handling and 1 on setup/stage/
diagnostic failure or failing selftest. Exit 0 is not a per-run approval verdict:
`confirm` can complete with NOT_CONFIRMED or REFUSED, and `stop` can complete
when already stopped. `plan` is the no-command default; `confirm` needs an
attended TTY. Other install
inputs are `--approved-project-root`, `--project-id`, repeated
`--operation <plugin>/<operation>`, `--grant-days`, `--create-scratch-project`
and `--dev-smoke-benign`. New operation arguments can issue grants and are not
a preservation-only update. `selftest` uses a disposable benign fixture, not
live model acceptance. `status` local readiness is not proof of ChatGPT delivery.
Native `PING`/`CONNECT` are framed messages, not setup subcommands.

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
| C04 | Verified registry/persistent reviewed finite CLI registrations; arbitrary self-service onboarding deferred. |
| C05 | Durable coordination, workflow and reviewed coding effects. |
| C06 | Codex plus generic finite-command driver/shared Windows host; strict isolation unqualified, TEST disabled. |
| C07 | Run-scoped bounded project read/view, proposal validation and independent Git evidence. |
| C08 | Immutable selected final text; general report discovery/multi-artifact shipment deferred. |
| C09 | SQLite schema 19, persistent registrations, durable history, protected captures and immutable audit/telemetry. |
| C10 | OAuth remote gateway implemented/accepted in v0.4.0 candidate; dedicated listener/supervised tunnel, distinct remote principal. Codex-local stdio MCP remains separate. New accounts/operations need eligibility and exact grants. |

Original REQ-001 through REQ-017 and added REQ-018 through REQ-026 remain governed by project-description.txt.
Bounded REQ-022-026 slices are implemented. Claude Code, arbitrary automatic
onboarding, general report discovery, attachments and full artifact shipment
remain DEFERRED. REQ-001-026/C01-C11/K01-K12/M00-M16 retain eventual obligations.
Architecture maps current source and evidence; detailed private acceptance is
retained in SW-115.

### Remote MCP contract

Fixed V1 tools: catalog, read_documentation, check_read_access, run_read,
run_action, get_run, read_result, cancel_run. Registrations change catalog DATA,
not this list. Every input requires schemaVersion: 1; unknown tool-argument
fields refuse. Exact fields/bounds/refusals and capability limits are in
ARCHITECTURE.md and packages/contracts/src/gateway.ts. OAuth scopes do not
replace local project/tool/effect/disclosure grants or trusted consent.
check_read_access only observes READ readiness/deadline: no consent, lease,
reservation or execution. my-dev-kit index-status (dry-run) and index-refresh
are conservatively ACTION; search/lookup/slice/source are READ.

Authoritative reading order: [START_HERE.md](START_HERE.md). Product/architecture/delivery authority remains [project-description.txt](project-description.txt), [ARCHITECTURE.md](ARCHITECTURE.md), [ROADMAP.md](ROADMAP.md), [manifest.txt](manifest.txt), [milestones.txt](milestones.txt), and the decomposition workflow. Coding agents also read AGENTS.md/agents.txt and CLAUDE.md/claude.txt. Release notes: [v0.3.0](docs/releases/v0.3.0.md) and the historical [v0.2.0](docs/releases/v0.2.0.md). Reports, caches and runtime evidence remain private, project-local and excluded from Git.
