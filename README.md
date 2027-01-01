# my-centcom

my-centcom is a local-first command center connecting an existing ChatGPT Web
conversation to tools, coding agents and authenticated services. The new target
is cross-platform Windows/Linux/macOS with a shared resource-scoped Docker
Linux-container backend and separately qualified native-host Full access.
Windows is the active v0.5.0 delivery host. Its
roadmap provides three coordinated surfaces: **COMMAND**, **AGENT** and **SERVICE**,
through one MCP gateway, one local daemon and the existing control interface.

## Current status and roadmap — 2027-01-01

**Current engineering evidence — 2027-01-01 (reported local, not hosted implementation or release).** Last reported production continuity is G16/schema 30 on disk; live readiness requires fresh observation. Private G18 engineering uses schema 35. Accepted scopes include A/B1/B2/B3/C, installed R4 pre-effect continuation, R5 resource application, GAP-19 engineering, current uncertain-run recovery and SC-A–SC-J settled-objective continuation. NH0 recovery and NH1 synthetic Windows supervision are accepted; NH2 arrangement/authority/storage foundations and installer staging hardening have scoped evidence. Independently protected service deployment was investigated but is no longer a Full access prerequisite. The functional authenticated desktop passed after an Active work response-schema correction. Integrated Observer COMMAND transport remains blocked and a compatible native baseline/check is outstanding; no repeated screenshot packaging is required. Latest reported offline candidate is fc31de9231132eac3e87dda8f345620ffbd7b021915a65f35a64a7fe35307fa5. Full access remains required and unavailable until current same-account native admission and installed acceptance. AUD-C14/AUD-I05, remaining REQ-069.08 scope, historical UNKNOWN disposition and final integrated/attended acceptance remain open. Preserve original witness identities; no release, deployment or grant is implied.

**Binding Docker-first target for scoped execution:** [ADR-030](ARCHITECTURE.md#adr-030--docker-first-cross-platform-runtime-req-070) replaces Windows-specific
LPAC/MXC execution and separate native sandboxes. Docker Desktop (Windows/macOS)
and Docker Engine (Linux) are target host arrangements, subject to qualification.
Host-only binaries are not automatically supported; stock Linux tools and
reviewed images require no application patches. Never give a worker the Docker
socket, host privileges or broad mounts. Preserve the live legacy installation
and rollback until the replacement qualifies. See ROADMAP D1–D6.

**Resource-access redesign:** one effective project/principal grant
covers enrolled COMMAND, AGENT and SERVICE tools within their authorized
resources. Ordinary native commands, new tests and index refreshes do not
require individual grants. Inspect, Development and explicit YOLO differ
by effective resource reach. See [ADR-029](ARCHITECTURE.md#adr-029--project-resource-grants-req-069)
and [Resource R1–R7](ROADMAP.md#resource-based-access-implementation).
Released and installed V1 restrictions remain in force until qualification
and explicit enrollment. No runtime or release change is implied.

The published application remains **v0.4.0** (main `80262187`, source schema
19). Earlier local maintenance checkpoint c8e129cb and installed schema 21 are historical evidence;
source, installed runtime, loaded browser and published release are distinct.
The scoped MON-05 large-evidence/verified-commit/result-retrieval acceptance is
complete. Native filesystem READ and model selection are implemented local
slices. Their exact boundaries and remaining work are in
[ROADMAP.md](ROADMAP.md#current-evidence-ledger); no accepted run is repeated.

The D7 revision targets the daemon-hosted application with **Overview,
Projects, Activity, Agents, Tools, Access and Settings**, typed
operational configuration, assisted project lifecycle, authorized live output,
exact-candidate recovery, protected storage cleanup and batched runtime updates.
It retains one daemon/coordinator/ledger/gateway and the existing interface.
Planned Settings → Appearance supports theme families with Light, Dark and
System modes, beginning with Atom One Dark-inspired One and its light variant.
Shared palettes style console text and status roles; appearance changes do not
alter execution or evidence (ADR-028).
These are target contracts; current runtime support is reported separately.

- **v0.5.0:** complete COMMAND/AGENT, the four native ecosystem inventories,
  reliable supervision, independent Codex/Claude instances and bounded teams.
- **v0.6.0:** reusable SERVICE and the first live iworkhere integration.
- **v0.4.1:** compatibility/local development track, not a compulsory separate
  publication. Deferred old Firefox composer acceptance remains scoped; the
  replacement browser admin paths need their own qualification.

[ROADMAP.md](ROADMAP.md#remaining-execution-order) owns the active queue and
release acceptance. [ARCHITECTURE.md](ARCHITECTURE.md) owns ADR-019–030.
Automatic after-turn evaluation/notification in the originating ordinary chat
remains independently unqualified; local completion or an open Activity view
does not prove it. No runtime, grant or application version changes with this
documentation revision.

### Three coordinated surfaces

- **COMMAND:** discover installed tools and matching documentation, supply complete
  structured inputs, run tool jobs, follow progress and retrieve native results and
  artifacts. The target includes the full documented functionality of my-dev-kit,
  Orchestrator, Lab and Frontend Observer, including supported library/HTTP
  interfaces when a capability has no CLI command.
- **AGENT:** select independent Codex or Claude Code instances, submit general
  tasks or bounded team objectives, follow or resume
  supported sessions, handle approval requests and retrieve final results, changes
  and artifacts in the same ChatGPT conversation.
- **SERVICE:** manage connections and credential status, select reviewed operations,
  inspect service activity and retrieve validated results with remote provenance.

All three appear through the dedicated C11 application; the browser extension
retains browser-specific compatibility. Native C07 filesystem READ
is independent of agent/index. No package-side manifest, new SKILL.md or repackaging is
required from an existing tool. Internal adapters and registration preserve each
tool's semantics and report unsupported capabilities explicitly.

### Authorization design — target and existing-profile boundaries

Access profile, approval policy and grant duration are separate controls across
COMMAND, AGENT and SERVICE. Profiles are **Inspect** (reads and explicitly allowed
generated artifacts), **Development** (default), and explicit **Full access / YOLO**.
Approval choices are **Ask each time**, **Ask when outside scope** (default), and
**Never ask within granted scope**. A valid standing grant covers routine operations
within its approved scope; it does not authorize an ungranted operation.

Execution grants default to **12 hours**, with **1 hour, 4 hours, 12 hours,
24 hours, 7 days and Never** available. Never remains revocable and subject to
identity/policy invalidation; it does not disable OAuth, alter token lifetime or
remove run deadlines. Registration persists independently of an execution grant.
The new SERVICE policy explicitly replaces the earlier ten-minute/per-call-only
proposal while retaining exact endpoint, credential, operation and network scope.
These labels are planned controls, not new flags in the released CLI. Profiles
must disclose the actual enforcement boundary; a label does not establish OS
isolation.

### Target development setup — Docker first

Use the same qualified Linux-container execution backend across supported
hosts, with pinned stock tool images, explicitly authorized project resources,
protected credentials and independently verified egress for connected agents.
An initial engine installation or provider sign-in may be required; do not
automatically install software, mount home directories or require users to
reprogram their tools. Legacy Windows trusted-local execution retains its
original NOT_ISOLATED disclosure. Explicit Full access / YOLO is a separate
native-host delivery target (ROADMAP NH0–NH6), not currently enabled and never
a fallback. It requires actual non-elevated ordinary-account reach, qualified
supervision and explicit consent to NOT_ISOLATED execution, including access
to account-accessible files, credentials, Docker and application infrastructure.
No separate service, account or engine is required. Recovered native Windows code is
a foundation, not current runtime qualification. The released Windows setup commands below remain
historical supported release behavior, not the new Docker installation guide.

## Published baseline: v0.4.0

v0.4.0 was published on 2026-11-28 (GitHub Release and Windows npm distribution;
main release merge `28bd1d1`). The repository is public. See
[v0.4.0 release scope](docs/releases/v0.4.0.md) for the supported installation and
evidence limits. v0.1.0 and v0.2.0 are retrospective source archives; v0.3.0 is the
historical first MVP, described in [its release notes](docs/releases/v0.3.0.md).

v0.4.0 is the current release line for the ChatGPT-connected local command center.
B1-B5 have version-scoped acceptance through SW-109, SW-110, SW-112-R1,
SW-114 and SW-115 (PASS_B5_VERSION_SCOPE; code candidate ade3604).
ACCEPTED_REAL_PLATFORM applies only to the recorded existing-Chat OAuth,
my-dev-kit READ/ACTION, Git READ and inherited Chrome/Codex journeys;
fixtures alone do not establish those boundaries.
Released root, daemon, extension and native host versions are 0.4.0;
contracts remain independently versioned 0.1.0. Future increments still separate
documentation review, readiness, release preparation and publication. Full
M00-M16/G6/G7/G8 acceptance is not asserted.

The OAuth MCP gateway and existing supervised Secure MCP Tunnel connect an
existing ChatGPT conversation to reviewed installed CLIs. Persistent internal
registration, version-matched docs, generic finite execution, durable results,
replay/revocation and Connected Tools/Activity/Permissions are implemented.
Real my-dev-kit index ACTION/graph READ and a second registered Git READ have
scoped same-conversation acceptance. No external tool package, second dashboard
or new composition root is required.

### Released profile and historical evidence limits

Trusted finite CLI execution requires scoped, revocable CALLER_TOKEN consent
and reports NOT_ISOLATED. Normal Windows file/network access remains; strict
OS filesystem isolation is not established. READ cannot authorize ACTION.
APPLY and COMMIT need separate approval in this released profile; production TEST
remains disabled there. AG-102 must separately qualify development execution.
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

Physical reload was NOT_VERIFIED in the SW-115 record. Its installed build
matched corrected source, but writing files did not prove Chrome loaded them.
Later local browser reports must be reconciled separately; this historical limit
does not assert the identity of the user's currently loaded extension.


## v0.5.0 development sequence — planned

The single active implementation queue is ROADMAP.md → Remaining execution
order. ARCHITECTURE.md defines the consolidated interface, configuration,
project/execution/storage lifecycle, security and runtime-update contracts.
Preserve accepted work and actual grants. Each new objective follows the user's
decision; source commits, runtime updates and release are separate outcomes.

Provider default omits overrides; discovery and execution separately qualified.
Actual setting evidence remains UNKNOWN when unsupported. Single-agent flow
precedes team expansion. Remove exclusive old relay frontend/backend only
after replacement acceptance, not another Settings dump. Each slice includes
current authority, evidence, cancellation and appropriate installed acceptance.

my-centcom owns general-purpose execution and collaboration. Orchestrator
owns software stages, prompts, readiness, artifacts, native gates and
correction routing, not agent processes. Kit owns static evidence; Lab owns
its native experiment/trial runtime, audits and assurance; Observer owns
browser/visual evidence, and its guarded viewer remains managed COMMAND.
Project tests/CI own application verification. Both orchestrators remain
independently usable. Preserve native semantics, ECO contracts and version
qualification; do not create mandatory mutual dependencies.

Evaluate available evidence after each objective, notify with a recommendation
and await user decision. Failure/incomplete evidence also requests review.
Automatic ordinary-chat continuation remains NOT_VERIFIED; qualify actual
target before notification implementation.

Full coverage includes structured/configuration input, long jobs, artifacts,
native verdicts, Lab code/provider execution and Observer's guarded HTTP/library
operations. The acceptance goal is an ordinary instruction in an existing ChatGPT
Chat leading through the standardized development workflow and returning its
evidence without manual prompt/result relay. M09's Claude obligation is assigned
to AG-108; original milestone and component identities remain intact.

## v0.6.0 SERVICE sequence — planned

SP-101–106 retain the existing SERVICE contract, generic HTTPS driver, hosted
adapter, live qualification, same-conversation acceptance and release workflow.
They use the shared authorization controls above and the same durable run ledger,
C10 gateway, OAuth and Secure MCP Tunnel as COMMAND and AGENT.

The first integration is iworkhere.space observability: in the
existing ChatGPT conversation ask for the last seven days of aggregate
metrics; the existing `catalog`/`read_documentation` and `run_action`
start an authorized `external_network` operation through one generic bounded
HTTPS driver. C03 requires a scoped revocable service grant and applies its
selected approval policy; C05/C09 durably record the run;
C08/C10 validate and page the complete report. The proposed hosted
endpoint `POST https://iworkhere-reporting.vercel.app/api/centcom/report`
and dedicated machine credential do NOT exist as accepted/released
capabilities yet. iworkhere owns the restricted Neon reporting logic.
The existing iworkhere /mcp/Stytch remains a rollback path.

Strict SERVICE registration and truthful HTTP receipts are separate
from CLI executable/cwd/exit records. Reviewed fixed endpoint, TLS,
DNS/private-destination denial, no redirects, bounded response,
CurrentUser DPAPI credential, request deduplication, outage/UNKNOWN
handling, no automatic retry of uncertain sends and per-page result
reauthorization are required. SERVICE results use typed HTTP receipts, not
invented process evidence. Generic fetch/SQL and remote write operations remain
outside the initial service scope. Site telemetry/reporting remain independent
of the local daemon; only this ChatGPT integration needs the PC online.

**Authorities:** ARCHITECTURE.md (ADR-013–015, K13/K14, contracts and
owners, plus shared ADR-019–028), project-description.txt (REQ-027–036 and planned
REQ-045–068), ROADMAP.md (AG-101–110 and SP-101–106), milestones.txt and manifest.txt.
No implementation, credential provisioning, deployment, push/merge,
version bump or release is authorized merely by documentation.

## Build and noninteractive checks

The commands and source inventory below describe the inspected v0.4.0 baseline;
reported local changes and the planned grant/interface controls are separate.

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

## Inspected source components and planned extensions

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
| C10 | OAuth remote gateway implemented/accepted in v0.4.0; dedicated listener/supervised tunnel, distinct remote principal. Codex-local stdio MCP remains separate. New accounts/operations need eligibility and exact grants. |

Requirements remain governed by project-description.txt. Bounded REQ-022–026
slices are implemented. General tool coverage, Claude Code, sessions and artifact
shipment are assigned to the AG batches; reusable services retain the SP batches.
Unqualified capabilities are not enabled by their roadmap assignment.
C01–C11/K01–K14/M00–M16 retain their existing identities and obligations.
Architecture maps current source and evidence; detailed private acceptance is
retained in SW-115.

### Remote MCP contract

Existing V1 tools: catalog, read_documentation, check_read_access, run_read,
run_action, get_run, read_result, cancel_run. Registrations change catalog DATA,
not this list. AG-103 preserves these contracts and permits reviewed additive
schemas/tools when sessions or artifacts require them; eight is not a permanent
capability ceiling. Every existing V1 input requires schemaVersion: 1; unknown tool-argument
fields refuse. Exact fields/bounds/refusals and capability limits are in
ARCHITECTURE.md and packages/contracts/src/gateway.ts. OAuth scopes do not
replace local project/tool/effect/disclosure grants or trusted consent.
check_read_access only observes READ readiness/deadline: no consent, lease,
reservation or execution. my-dev-kit index-status (dry-run) and index-refresh
are conservatively ACTION; search/lookup/slice/source are READ.

Authoritative reading order: [START_HERE.md](START_HERE.md). Product/architecture/delivery authority remains [project-description.txt](project-description.txt), [ARCHITECTURE.md](ARCHITECTURE.md), [ROADMAP.md](ROADMAP.md), [manifest.txt](manifest.txt), [milestones.txt](milestones.txt), and the decomposition workflow. Coding agents also read AGENTS.md/agents.txt and CLAUDE.md/claude.txt. Release notes: [v0.3.0](docs/releases/v0.3.0.md) and the historical [v0.2.0](docs/releases/v0.2.0.md). Reports, caches and runtime evidence remain private, project-local and excluded from Git.
