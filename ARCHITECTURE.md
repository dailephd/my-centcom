# Architecture

> Published baseline: v0.3.0 - first MVP
>
> Chrome connects to the installed local daemon and the real installed Codex CLI.
> The accepted scope includes authenticated durable tasks, project-scoped source
> inspection and proposals, separately approved patch application and local commits,
> independent Git verification, immutable results, and user-approved unsent composer
> insertion. The simplified task interface includes live backend activity, reversible
> Show/Hide diagnostics, Copy diagnostics, capture preview/fidelity controls, and
> cancellation, authorization, replay and recovery safeguards.
>
> Trusted CLI inspection/proposals require explicit consent and run NOT_ISOLATED:
> normal OS file/network access remains possible; strict OS isolation is not established.
> Production TEST is DISABLED and NOT_VERIFIED, without independent isolation
> qualification. Local Git verification does not prove runtime correctness of
> model-generated changes; applied/committed results remain NOT TESTED.
> Additional coding-agent adapters, broad plugin onboarding, advanced artifact
> discovery, attachments and optional native ChatGPT MCP are future scope.
> REQ-001-026 (including planned REQ-022-REQ-026) and C01-C11/K01-K12/M00-M16 retain their full-product requirements;
> minimum implemented slices do not establish every eventual requirement or gate.
>
> Distribution is private source plus source-built local Windows installation and
> an unpacked secure Chrome extension. All npm packages remain private; npm
> publication and a downloadable installer archive are not configured channels.
> See docs/releases/v0.3.0.md for the supported contract and evidence limits.

## Current minimum implementation map - SW-116 (v0.4.0 candidate)

v0.4.0 is an IMPLEMENTED, TESTED candidate, not a published release.
B1-B5 have version-scoped acceptance through SW-109, SW-110, SW-112-R1,
SW-114 and SW-115 (PASS_B5_VERSION_SCOPE; code candidate ade3604).
ACCEPTED_REAL_PLATFORM applies only to the recorded existing-Chat OAuth,
my-dev-kit READ/ACTION, Git READ and inherited Chrome/Codex journeys;
fixtures alone do not establish those boundaries. v0.3.0 remains published.
Root/daemon/extension/host versions stay 0.3.0 until separate Step 6 alignment;
contracts remain independently versioned 0.1.0. Step 4 reconciles documentation;
Step 5 readiness and Step 6 release prep are separate. Full M00-M16/G6/G7/G8
acceptance is not asserted.

This table records source ownership without changing any component or connection contract. PASS evidence is scoped; full-product acceptance remains separate.

| Owners | Current source and limitation |
| --- | --- |
| C01/C11 | `secureWorker.ts` (captureInPage/capture/capturePasted), `secureInsert.ts`, sidepanel `main.ts`/`index.html`: capture/edit/Run, contextual approval, diagnostics and unsent return. Physical formatted capture/reload PASS - USER_ATTESTED (SW-098-R1); no new independent instrumentation. |
| C02/C03 | `secureRoutes.ts`, `workflowRoutes.ts`, `nativeHost.ts`, `pairedAuthority.ts`, `codingAuthority.ts`, `trustedCliConsent.ts`, `remoteTokenVerifier.ts`, `oauthTokenVerifier.ts`, `installedCliAuthority.ts`: bootstrap, distinct OAuth principals and exact finite-CLI consent. |
| C04/C05/C06 | `verifiedCapabilityRegistry.ts`, `runExecutor.ts`, `durableIntentCoordinator.ts`, `workflowService.ts`, `codingWorkflowService.ts`, `finiteCliDriver.ts`, `provisionedExecution.ts`, `boundedProcessHost.ts`: one pinned Codex adapter plus `installedCliRegistration.ts`/`installedCliQualification.ts`, `genericFiniteCommandDriver.ts`, `remoteCliExecution.ts` and durable finite execution. Strict isolation/production TEST unqualified. |
| C07/C08/C09 | `projectReadService.ts`, `projectViewService.ts`, `changeProposal.ts`, `gitEvidence.ts`, `returnSnapshots.ts`, `sqliteLedger.ts` (schema 19): bounded reads, reviewed data changes, independent Git and immutable text. Broad discovery/attachments deferred. |
| C10 | `gatewayServer.ts`, C02 `http/gatewayRoutes.ts`, C03 OAuth verifier, `bootstrap/gatewayConfiguration.ts` and C06 `runtime/tunnelLifecycle.ts`: dedicated authenticated listener/supervised tunnel with real READ/ACTION/Git acceptance. `localProjectReadServer.ts` remains distinct Codex-local stdio. |

| Connection | Current minimum evidence and remaining scope |
| --- | --- |
| K01 | Source preview/capture implemented and automated; physical formatted capture PASS — USER_ATTESTED (SW-098-R1). |
| K02/K03 | Sender/tab-bound worker and authenticated loopback; contract/vertical plus retained physical workflow evidence. |
| K04 | ACCEPTED_REAL_PLATFORM for bounded metadata SW-109, my-dev-kit READ/ACTION SW-112-R1 and Git READ SW-114; scoped regression SW-115. Other accounts/operations need evidence. Local Codex MCP does not establish remote acceptance. |
| K05/K06 | Scoped authorization before durable reservation/effects, deduplication and recovery; automated and retained real-run records. |
| K07/K08 | Pinned Codex/generic finite invocation with durable redacted evidence; real Codex SW-092 and my-dev-kit/Git SW-112-R1/SW-114, trusted NOT_ISOLATED. |
| K09 | Proposal/Git provenance and final-text result discovery only; general report discovery deferred. |
| K10 | Immutable durable final-text snapshots and coding results; multi-artifact breadth deferred. |
| K11 | Approved bounded read/selected text return, hashes and scope checks; broad search/shipment deferred. |
| K12 | User-approved unsent composer insertion physically accepted SW-096; formatted source capture is separately user-attested in SW-098-R1. |

Production TEST refusal is implemented at authorization and execution; it is not successful qualification. Strict model mode returns MODEL_BOUNDARY_UNVERIFIED, independently of the TEST gate. Trusted consent is scoped/revocable and does not prove OS isolation. Proposal, applied and committed immutable results remain distinct and untested. Historical SW-080/backend-only and v0.2.0 tables below describe those earlier boundaries.

## Purpose and planning status

my-centcom is a local-first, plugin-based control plane between the user's existing
ChatGPT Web conversation in Chrome and installed command-line tools, initially
Claude Code CLI and Codex CLI. It enables explicit instruction dispatch,
refreshable repository evidence, discovery of generated reports, selective return
of results, and an auditable history of work across agents.

- **Planning mode:** `NEW_SYSTEM_OR_MAJOR_CHANGE` (Mode A).
- **Document revision:** 2026-11-05 (M02 Contract Foundation update; SW-011 Stage 4 implementation-status reconciliation for v0.2.0; SW-014 post-correction reconciliation).
- **Historical v0.2.0 implementation status (see current v0.3.0 note above):** Shared contract authority implemented in `packages/contracts/` with Zod runtime schemas and verified tests (M02). A v0.2.0 walking skeleton (M03/M04) is implemented on `feature/v0.2.0` in `apps/daemon/`, `apps/extension/` and `tests/` using a fixture authorizer, an in-memory coordinator and a deterministic fake driver; see "Implemented v0.2.0 status" below. Original design sections retain target contracts; current implemented minimum slices are summarized above. v0.2.0 is integrated (PR #2 merged into `release/v0.2.0` at 819285d8; PR #1 merged into private main at 55520f5a) but not tagged or released; SW-020/SW-021 tests are local evidence, not hosted CI or independent review.
- **Project root & repository:** `C:\Users\daile\Projects\my-centcom` (GitHub: `dailephd/my-centcom`).
- **Initial host:** Windows; projects are registered under verified local roots.
- **Authority:** `project-description.txt`, `milestones.txt`, and
  `software-component-decomposition-workflow-reviewed.txt` (2026-10-12).
- **Execution schedule:** `ROADMAP.md` is the milestone and evidence record.

The original target architecture below retains its full-product scope. Current
v0.3.0 minimum implementations are mapped above; the v0.2.0 section records only
the historical fixture baseline. Reuse existing owners for future implementation.

## Implemented v0.2.0 status

Source-grounded as of `feature/v0.2.0` at `cf97d96` (SW-011, updated by SW-014 for the SW-013 corrections). The component
sections below describe the target design; their "Proposed owner" paths are now
real directories for the components marked implemented here.

| Component | v0.2.0 state | Actual owner (source) |
| --- | --- | --- |
| C01 | Implemented for a fixture page only: content script (`[data-centcom-fixture-message]`), service worker, extension-owned probe page. No side panel; no `chatgpt.com` match; ChatGPT DOM compatibility NOT_VERIFIED. | `apps/extension/src/content/captureSelection.ts`, `src/background/serviceWorker.ts`, `src/probe/`, `manifest.m03.json` |
| C02 | Implemented: Fastify on `127.0.0.1`, `GET /health`, `POST /v1/dispatch`, 65536-byte request-body limit (HTTP 413), sanitized HTTP 400 for malformed JSON, exact-match Origin gate (fail closed). Pairing is a fixture token only; production pairing NOT_IMPLEMENTED. No MCP endpoint. | `apps/daemon/src/transports/http/dispatch.ts`, `src/bootstrap/` |
| C03 | Fixture stub: one project, plugin and operation, plus an allowlisted read-only evidence path; invocations are minted only by the fixture authorizer. No project registry, grants or path containment. | `apps/daemon/src/projects/fixtureAuthorization.ts` |
| C05 | In-memory coordinator with synchronous idempotency reservation. No durable ledger, worktree lock or restart reconciliation. | `apps/daemon/src/runs/inMemoryCoordinator.ts` |
| C06 | Deterministic fake driver only (never spawns a process). No host, no real Codex/Claude Code driver. | `apps/daemon/src/plugins/drivers/fakePluginDriver.ts` |
| C04, C07, C08, C09, C10, C11 | Not implemented (planned M05–M12). | none |

Behavior verified by tests at this version:

- **Run lifecycle.** The coordinator drives `CREATED -> QUEUED -> STARTING -> RUNNING -> terminal`, enforcing transitions through `assertValidLifecycleTransition`. The v0.2.0 coordinator does not model `AWAITING_USER_APPROVAL` (it moves `CREATED -> QUEUED`) or `WAITING_AGENT_APPROVAL`; approvals are NOT_IMPLEMENTED. The contract's transition table (`packages/contracts/src/lifecycle.ts`) is a superset of the diagram below: it also permits `CREATED -> QUEUED`/`CANCELLED`, `AWAITING_USER_APPROVAL -> FAILED`, `QUEUED -> CANCEL_REQUESTED`, `STARTING -> CANCEL_REQUESTED`, `WAITING_AGENT_APPROVAL -> CANCEL_REQUESTED`/`CANCELLED`, and `CANCEL_REQUESTED -> FAILED`.
- **QUEUED cancellation.** A cancellation received while a dispatch is paused in `QUEUED` (test-scoped `beforeLaunch` hook) records `QUEUED -> CANCEL_REQUESTED -> CANCELLED`; `driver.invoke` is never called, no driver cancel is issued, and the receipt reports `acknowledged: true, processTerminated: false` (no process existed). Tests: `tests/contracts/m04-coordinator.test.mjs` P01–P04, `tests/contracts/m04-http.test.mjs` H13.
- **Cancellation/completion race.** If completion arrives while the run is `CANCEL_REQUESTED`, the run ends `COMPLETED` with `cancellationRacingWithCompletion: true`; a terminal run is never overwritten. An unconfirmed driver cancel leaves the run `CANCEL_REQUESTED` rather than claiming `CANCELLED`; a failed driver cancel yields `UNKNOWN`. Test: `m04-coordinator` C09, C11. Cancellation is in-memory and test-scoped; there is no public cancellation workflow or process-tree termination.
- **Error classification.** Only `COMPLETED` resolves a dispatch. Definite driver failures (`NATIVE_CLI_FAILURE`, or `TIMEOUT` with confirmed termination) become `FAILED`; any indeterminate driver or coordinator fault becomes `UNKNOWN` (`UNKNOWN_PROCESS_OUTCOME`); confirmed cancellation is `CANCELLED` (its own error code, not `NATIVE_CLI_FAILURE`). HTTP mapping is in `mapErrorCodeToHttpStatus` (e.g. `CANCELLED`/idempotency conflicts 409, `NATIVE_CLI_FAILURE` 502, `UNKNOWN_PROCESS_OUTCOME` 503) with a sanitized `INTERNAL_ERROR` for unexpected faults. The implemented codes are the `ContractErrorCode` set in `packages/contracts/src/errors.ts`, which differs from the illustrative per-component failure names in this document. Tests: `m04-coordinator` C06–C08, `m04-http` H08–H12.
- **Request deduplication.** The reservation is keyed by idempotency key and checked before the first asynchronous boundary; an identical operation (same request ID and fingerprint) shares the original result without re-invoking the driver, a reused key with a different request or payload is `IDEMPOTENCY_CONFLICT`, and a reused request ID with a different key is `DUPLICATE_REQUEST`. This is in-memory only, not the durable K06 reservation (M05). Tests: `m04-coordinator` C01–C05, `m04-http` H06/H07, browser B11.
- **Browser Origin.** An `Origin` header on `POST /v1/dispatch` must exactly equal a configured allowed origin; with none configured every present Origin is rejected. A missing Origin is not rejected: Origin is a browser-enforced hint, not authentication, and the fixture token plus operation policy remain mandatory. Tests: `m04-http` H05/H05b, browser X6. Known UX limitation: the extension surfaces an Origin rejection as `MALFORMED_RESPONSE`.
- **Selection identity and staleness.** The service worker binds a SHA-256 fingerprint of tab ID, source URL, conversation ID and captured text at preview time; changed text, conversation, source URL or target tab, or a non-probe sender, is rejected before the daemon is contacted. Only canonical `http://127.0.0.1:<port>` daemon URLs are accepted and redirects are refused. Tests: browser B01–B07, B10.
- **Fake evidence and return-cargo boundary.** `GET_CONTEXT` is a read-only branch that never touches the coordinator or driver. It serves only an explicitly injected in-memory fixture source and an exact-path allowlist, recomputes SHA-256 digests, and copies only explicitly selected artifacts; provenance flags state `realProjectFile: false`, `durableArtifactService: false`, `composerCapability: false`. "Prepare Return" yields `ReturnCargoV1` as prepared data and performs no composer insertion or submission (K12 untouched). Tests: `tests/contracts/m04-evidence.test.mjs` E01–E09, E11, E12 and S01–S05 (E10 is covered in the browser suite); `tests/vertical/m04-evidence-browser.test.mjs` X1–X7.
- **HTTP boundary hardening (SW-013).** `createM03App` sets Fastify `bodyLimit` to `M03_HTTP_BODY_LIMIT_BYTES` (65536). An oversized body is rejected with HTTP 413 (a `LoopbackHttpResponseV1` error envelope carrying `ContractErrorV1` `INVALID_PAYLOAD`, `details.reason` `BODY_TOO_LARGE`, synthetic correlation `req.m03-unknown`) before JSON parsing, Zod validation, authorization or the driver. Malformed JSON gets HTTP 400 with the same sanitized envelope shape and no stack, path or token text; the server keeps running. The listener binds only to `127.0.0.1`. Tests: `tests/contracts/m04-http-readiness.test.mjs` H01-H12.
- **Daemon startup (SW-013).** `src/bootstrap/main.ts` runs `main()` only when its canonical path equals the process entry script (a file URL is never compared with a raw path), so importing `startM03Daemon` is inert and a path containing spaces works. A startup failure writes a diagnostic to stderr and exits nonzero. Windows forced termination bypasses the SIGINT/SIGTERM handlers, so graceful shutdown is not exercised by tests. Tests: `tests/contracts/m04-windows-entry.test.mjs` W01-W08. The security tier remains `PATH_CHECKS_ONLY`; there is no OS-enforced sandboxing.
- **Validation library.** Contract schemas use Zod 4.6.7 (exact pin in all three workspaces; root and nested lockfiles consistent). Schema version 1, field names, enums and branded identifiers are unchanged; the migration changed only `z.record` signatures. The advisory GHSA-mrhx-c7xc-m3w5 does not apply to the resolved tree; `npm audit` reported 0 vulnerabilities when observed.
- **Source versus test-fixture ownership.** Production source (`apps/`, `packages/contracts/src/`) never imports from `tests/`. The evidence source, controlled driver (cancellation/failure injection) and static fixture server live in `tests/fixtures/` and are supplied through explicit dependencies (`evidenceSource`, `beforeLaunch`, `allowedOrigins`, `requestObserver`). `src/bootstrap/main.ts` configures none of them, so the default daemon rejects all Origin-bearing requests and has no evidence source.

Connection coverage at v0.2.0 (executed with fixtures/fake driver versus design-only):

| Connection | v0.2.0 |
| --- | --- |
| K01, K02, K03, K05, K07, K08 | Executed against the fixture page, real headless Chromium MV3 extension, real Fastify routing and the fake driver. Not executed against ChatGPT Web or any real CLI. |
| K11 | Executed only as bounded fixture evidence and response presentation. |
| K04, K06, K09, K10, K12 | Contract defined (M02); NOT_IMPLEMENTED / NOT_VERIFIED. |

## Product boundary

my-centcom does not replace the ChatGPT Web client, Claude Code, or Codex.
It runs the installed CLI programs using their supported local interfaces;
it does not call the vendors' model APIs as substitutes. The user keeps their
existing ChatGPT account and active conversation.

my-centcom's authoritative responsibilities are:

- Register projects, CLI plugins, supported operations, and explicit grants.
- Accept user-approved instructions from the ChatGPT Chrome extension.
- Dispatch work to managed CLI processes and observe structured outcomes.
- Retrieve bounded local files and Git observations for project review.
- Collect final responses and generated reports without manual path hunting.
- Maintain durable runs, events, evidence references, and selected shipments.
- Expose only reviewed, eligible operations to an optional ChatGPT MCP gateway.

ChatGPT retains responsibility for planning and analysis. CLI agents retain
responsibility for reasoning and coding. Git and the filesystem retain authority
for actual repository and file contents. my-centcom must distinguish observed
facts from model-produced statements and test verdicts.

### Required distinction: two ChatGPT integration lanes

**Lane A — Chrome-assisted user actions (required).** A Chrome Manifest V3
extension selects a message from the signed-in `chatgpt.com` page. After a
local confirmation it delivers the text to my-centcom. The extension can also
prepare a user-selected return packet for the same tab's composer. This lane
does **not** make arbitrary my-centcom operations callable by ChatGPT's model.

**Lane B — native ChatGPT tools (optional, account-gated).** An authenticated
MCP endpoint exposes bounded, reviewed project search/read operations. CLI
dispatch tools are exposed only if the actual account/workspace permits action
tools, and if local user authorization is satisfied. A cloud ChatGPT tool
cannot be assumed to connect directly to `127.0.0.1`; a supported secure remote
transport and its own principal authentication are required. Native read and
native action must each be tested using the current account.

Neither lane grants access to hidden ChatGPT reasoning, undisclosed context, or
private browser session credentials. Only explicitly selected conversation text
and retrievable project data can form my-centcom's project context.

## System overview

```mermaid
flowchart TB
    U[User in existing ChatGPT conversation]
    W[ChatGPT Web at chatgpt.com]
    E[Chrome MV3 extension\ncontent script, worker, side panel]
    G[Authenticated remote MCP\nv0.4.0 scoped, account-gated]
    H[Loopback HTTP / MCP transport adapters]
    A[Authorization and project grants]
    C[Execution coordinator and run ledger]
    P[Plugin registry and capability catalog]
    X[CLI driver host]
    CL[Claude Code CLI]
    CO[Codex CLI]
    CU[Custom installed CLI]
    F[Project context, Git, and file retrieval]
    R[Artifact registry and selected shipments]
    S[(SQLite metadata and immutable artifacts)]
    FS[(Approved local project roots)]

    U --> W
    W <--> E
    W <-. eligible native tools .-> G
    E <--> H
    G <--> H
    H --> A
    A --> C
    C <--> P
    C <--> X
    X <--> CL
    X <--> CO
    X <--> CU
    C <--> F
    X --> R
    F <--> FS
    R <--> FS
    C <--> R
    C <--> S
    P <--> S
    R <--> S
    F --> H
    R --> H
```

Solid edges denote intended product interactions; the dotted MCP edge is a
separate optional capability, not an assumed feature. This diagram does not
replace the connection contracts below.

## Architecture decisions

| ID | Decision | Rationale and boundary |
| --- | --- | --- |
| ADR-001 | TypeScript across service, contracts, and Chrome extension | One typed ecosystem; runtime validation is still mandatory. |
| ADR-002 | Node.js LTS, selected and pinned after actual host preflight | CLI process management and mature browser/HTTP tooling. |
| ADR-003 | Fastify bound to `127.0.0.1` | Small, testable HTTP adapter; not the CLI plugin registry. |
| ADR-004 | SQLite with migrations and a single service writer | Project-local durable registry, run state, and audit history. |
| ADR-005 | Chrome Manifest V3 extension using a content script, service worker, and side panel | Existing ChatGPT Web account remains the user's UI. |
| ADR-006 | Versioned plugin manifests plus capability-aware drivers | New trusted CLIs can be registered without core source edits. |
| ADR-007 | Prefer structured native CLI interfaces | Avoid treating interactive terminal drawing as semantic stdout. |
| ADR-008 | Independent project context and artifact discovery | Reports written by child processes must be found without agent text. |
| ADR-009 | Context and outputs are evidence snapshots, not automatic conversation mirroring | Avoid stale claims and unauthorized context leakage. |
| ADR-010 | Deterministic external contracts around nondeterministic code generation | Stable statuses and paths are achievable; identical agent code is not. |
| ADR-011 | User-approved browser dispatch and return; independent MCP grants | Installing a tool must never confer broad command execution authority. |
| ADR-012 | No Next.js, Electron, Vercel, Docker, or vector DB in the initial critical path | Local daemon and browser integration suffice for first use. |

Historical initial design note: source layout, Node.js version, Chrome behavior,
Codex/Claude CLI features and remote MCP path were M00/M01 feasibility questions.
Published v0.3.0 source and evidence supersede those initial unknowns only for
the specific capabilities actually verified; Claude and native ChatGPT MCP
remain independently unqualified.

## v0.4.0 implemented candidate — bounded extension (not published)

**Decision:** my-centcom is a command center for existing installed local
programs. ChatGPT Web is the conversation/controller, while my-centcom is
the single authenticated gateway, registered-tool catalog, local execution
authority, run ledger and evidence provider. Ordinary compatible CLIs
(including my-dev-kit and a second finite CLI) are NOT repackaged as
separate plugin projects and need no new package-side centcom-plugin.json,
SKILL.md or wrapper. Preserve existing C01-C11/K01-K12 ownership and the
published v0.3.0 Codex/browser behavior. Claude Code is deferred.

### v0.4.0 connections and owners

- **K04 / C10**: one separately authenticated ChatGPT-facing remote MCP
  gateway with a small stable schema set: catalog, read_documentation,
  run_read, run_action, get_run, read_result, cancel_run and check_read_access.
  Frozen V1 schemas are in packages/contracts/src/gateway.ts. A dynamic installed-tool catalog is DATA, not an
  automatically generated set of model-callable arbitrary commands.
  A connection to local loopback directly is not assumed. A supported
  tunnel/relay transport and its Windows lifecycle, identity, audit and
  account entitlements were qualified for the recorded B1-B4 scope; they
  remain independent gates for new accounts/configurations.
  Distinguish real-account READ capability from ACTION capability and
  ChatGPT confirmation semantics; a protocol fixture does not pass K04.
- **C02/C03**: authenticate the originating connection/principal, bind every
  operation to an explicit approved project/operation/grant/epoch/expiry,
  separately authorize index-artifact writes versus source reading,
  network and mutation. Revocation must terminate future use and
  forbid cross-project, cross-tool or cross-principal grant reuse.
- **C04**: discover selected already-installed executable and interpreter
  entry points, inspect safe version/help surfaces, find version-matching
  documentation, and build an INTERNAL candidate registration compatible
  with existing PluginManifestV1 and capability registry. Explicit approval,
  executable/entrypoint identity pinning, input/output/effect review and
  qualification gate enablement. Documentation never authorizes a tool or
  changes existing permissions. No unreviewed arbitrary shell-string executor.
- **C07**: read indexed-version-matched README/COMMANDS.md/WORKFLOWS.md
  excerpts and approved project evidence with confidentiality filtering.
  Recheck source/index freshness, path identity and digest. Remote main
  documentation must not silently override the installed CLI version.
- **C06**: one provider-neutral finite-command adapter in existing
  apps/daemon/src/plugins/drivers/ plus existing supervised
  apps/daemon/src/runtime/. Parse validated structured parameters to fixed
  argv and pinned entrypoints; do not turn the existing Codex-only
  JSONL decoder into a generic undocumented decoder. No arbitrary shell,
  interpreter -e, ambient environment or silent package-manager download.
  Existing NOT_ISOLATED limits remain; process policy cannot guarantee
  OS filesystem/network confinement by itself.
- **C05/C09**: existing durable run/idempotency/writer locks, events,
  cancellation, UNKNOWN on uncertain side effects and restart recovery.
  A refresh-index action cannot blindly execute twice after timeout.
- **C08**: immutable bounded result pages and selected artifacts with
  actual source path/line range/digest, project/index/CLI versions,
  warnings, omission and disclosure markers. Exit 0 is not evidence
  that a user's objective was fulfilled. Return approved local-only
  evidence to the same ChatGPT conversation through the model tool result.
- **C01/C11**: retain one Chrome side panel, adding Connection, Projects,
  Connected Tools, Activity and Permissions; expose explanatory
  grants, enable/disable, progress, cancellation and diagnostic copy.
  Hide transport/grant internals by default. Browser capture/paste/insert
  stays as an explicitly labeled fallback, never mistaken for native
  model-initiated MCP. Do not create a second dashboard.

### Command discovery contract and safety invariant

Discovery sources are installed executable identity and safe `--version`
/`--help`, plus available local README/COMMANDS.md/WORKFLOWS.md and
schema documentation. Read only the relevant parts of each; fetch remote
documentation by a matching release/commit when necessary, not by
assuming a moving branch describes the installed binary. Executing
even `--help` can run code and requires a selected/approved probe policy.

The internal registration stores reviewed finite operations with typed
arguments, supported output schema or bounded text contract, allowed
root/output locations, resource caps, effect class, identity fingerprint,
availability and grants. Registration, verified, enabled and authorized
remain separate states. A model may request registered IDs and typed
arguments only. The daemon rechecks executable identity, argv safety,
project/output scope, approvals, and authorization immediately before
execution. Tool descriptions and stdout are untrusted input: they
cannot broaden the accepted policy.

Implemented ChatGPT-facing contracts (every input also requires schemaVersion: 1):
- `catalog(project_id?, cursor?, limit?)`: approved tools/operations and state;
- `read_documentation(tool_id, section?, cursor?)`: bounded matching docs;
- `check_read_access(project_id, tool_id, operation_id)`: nonexecuting READ readiness/category/deadline, no consent/lease/reservation/launch;
- `run_read(tool_id, project_id, operation_id, arguments, request_id)`:
  allowed source-read-only operation;
- `run_action(tool_id, project_id, operation_id, arguments, request_id)`:
  scoped side effects and action approvals;
- `get_run(run_id, cursor?)`: own status and events;
- `read_result(run_id, artifact_id?, cursor?)`: authorized result pages;
- `cancel_run(run_id)`: own cancellable run only.
All identifiers and parameters are validated schemas; no arbitrary
`shell`, `command`, `cwd`, executable path, environment or scripting
argument supplied from a web request. Index writing is an action even
though my-dev-kit never edits target source. No gateway operation
implicitly grants APPLY, COMMIT, production TEST or source mutation.

Tool arguments are strict objects. Bounded protocol metadata is inert, never
merged into arguments. Limits: requests/responses 65536 bytes, catalog 50 entries,
documentation 16384 bytes, cursors 1024 characters. Finite arguments allow at most
32 scalar fields and must pass the reviewed operation schema. GatewayOutputs
defines success and sanitized refusal envelopes: tool refusal can be HTTP200
with isError; transport/auth/protocol errors have separate HTTP statuses.
Current catalog/documentation cursors return CAPABILITY_UNAVAILABLE; read_result
artifact_id is refused. Status/result cursors bind to run/content identity.
An optional schema field is not proof of broad artifact discovery.

OAuth scopes `centcom:catalog`, `centcom:read_documentation`, `centcom:run_read`
and `centcom:run_action` do not replace
local project/tool/operation/effect/disclosure grants. Reviewed, enabled, qualified
identity/dependencies and exact current trusted CALLER_TOKEN consent are required.
ACTION needs separate one-time approval; READ cannot approve it. check_read_access
is point-in-time only, with effective expiry and 30-second expiring-readiness
refusal, not launch authority. Generic finite execution is NOT_ISOLATED; no
streaming/session/resume capability is claimed. Reviewed native-policy records
reuse the core, while package discovery is narrowly reviewed for my-dev-kit 1.15.0,
not arbitrary executable/help import.

Exact source owners inside existing directories: C04 installedCliRegistration.ts,
installedCliQualification.ts, gatewayCatalog.ts; C03 installedCliAuthority.ts,
pairedAuthority.ts, oauthTokenVerifier.ts; C05 remoteCliExecution.ts,
durableIntentCoordinator.ts, runExecutor.ts; C06 genericFiniteCommandDriver.ts,
provisionedExecution.ts, boundedProcessHost.ts and Windows supervisor; C07
gatewayDocumentation.ts/projectViewService.ts; C08 returnSnapshots.ts; C09
sqliteLedger.ts (schema 19); C01 secureWorker.ts and C11 sidepanel/main.ts/index.html.
SW-115 native snapshot-timeout recovery permits one read-only reconnect; timed-out
mutations are not automatically replayed.

### Required real acceptance

In the user's actual ChatGPT Web conversation, invoke the gateway to
inspect a registered local-only my-centcom fixture through the existing
my-dev-kit binary; qualify the installed version, approved index
location, index freshness and command surface. Invoke bounded graph
`search -> lookup -> slice -> source` (or documented context operation)
and return exact local file/line/hash evidence without a coding agent,
manual terminal, manual report upload or repackaging. Prove another
existing compatible finite CLI can be enrolled and invoked through
the same policy/driver using registration data without core changes.
Probe action eligibility distinctly from read-only tool calls. If
ChatGPT account/remote transport is unavailable, mark the direct
journey BLOCKED; fallback Chrome insertion is not equivalent.
Preserve all v0.3.0 regression and security limits.

Recorded acceptance: SW-109 real authenticated metadata, SW-110 local registry,
SW-112-R1 real my-dev-kit ACTION/graph READ, SW-114 real Git READ and SW-115
integrated scoped PASS. Process completion and model/tool/answer correctness
remain separate; this audit implies no new live model/platform invocation.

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

## Incremental functional delivery — architecture unchanged

**Architecture principle (2026-11-05):** Design C01–C11, K01–K12, and the existing versioned contracts for the complete multi-agent product, but implement the smallest *real* connected capability first. Engineering milestones remain dependency-ordered; functional releases group only the real subsets necessary to complete a useful user journey. The current binding version-to-capability schedule is in ROADMAP.md. The older component-per-version mapping is historical.

**Provider-neutral execution seam.** C04 advertises verified, enabled plugins, operations, and capabilities; C06 owns agent-specific command-line arguments, structured event decoding, native session mapping, and permissions. C05 consumes generic project/plugin/operation/run identities and PluginDriver/AgentDriver interfaces. C09 stores generic identities and events, not provider-specific run tables. C01/C11 display choices and controls from supported capabilities, not vendor-specific branches. First production agent selection is based on observed interface/authorization/safety behavior; neither Codex nor Claude Code is privileged by this architecture. Adding another conforming agent should ordinarily add only its driver, registry entry/capability proof, and tests, with no parallel coordinator, store, transport, or UI journey.

**Minimum real functional path:** a selected instruction in actual signed-in ChatGPT Web → approved extension selection and automated native-host connection → C02/C03 authorization → C05/C09 durable intent and run record → C04/C06 one real verified installed agent → C07 minimum project/Git observations → C08/C09 final-response snapshot → C01/C11 user-approved draft in the original composer. Initial C07 need not support general repository search; initial C08 need not discover arbitrary reports or attach files. These are later additive capabilities in their existing owners.

**Safety prerequisite:** test-only tokens, injected Origin allowlists, fake drivers, fixture-page DOM, volatile run state, or in-memory artifacts cannot satisfy the real MVP. Before any real mutating run, verify grants, real agent identity, bounded execution and the effective Windows process/write-containment tier; cwd, shell=false, windowsHide, or Job Objects alone are not filesystem write confinement. If the intended write restriction is unproven, do not claim OS_ENFORCED or pass unsafe mutating acceptance.

**Acceptance distinction:** A version-scoped end-to-end real-browser, real-agent result is evidence for that version only. It is not the eventual whole-product G6/G7/G8 PASS. The full M00–M16 responsibilities and C01–C11 ownership remain unchanged; the first Chrome workflow no longer requires *both* M08 and M09 to be complete. The first selected-return path does not require later multi-artifact search/shipment breadth.

## Runtime components and owners

The following are logical owners; some text retains the original proposed layout. Check the actual existing source tree and binding manifest before adding any owner or path.
Each component owns its data and policy rather than duplicating neighbors.

These owner sections retain full-product responsibilities, conceptual failure
families and eventual tests, not claims that all target functionality is shipped.
The current map/v0.4.0 subsection delimit implemented/accepted slices. Frozen
wire errors/interfaces are in packages/contracts/src; conceptual failure names
below are not an alternative implemented API.

### C01 — Chrome integration

- **Owner:** `apps/extension/`.
- **Owns:** exact selected-message extraction; sender tab/selection binding;
  side-panel project and agent picker; user approval for dispatch, return, and
  publishing an explicit planning decision; composer preparation.
- **Does not own:** local file authorization, executable invocation, durable run
  status, model-side tool registration.
- **Inputs:** actual user gesture, active signed-in ChatGPT tab, selected
  assistant text, request type, project/target selection, confirmation.
- **Outputs:** versioned `BrowserRequest`, immutable selection fingerprint,
  success/failure UI receipt, selected return material.
- **Failures:** `DOM_UNSUPPORTED`, `SELECTION_STALE`, `TAB_CHANGED`,
  `DAEMON_OFFLINE`, `PAIRING_INVALID`, `COMPOSER_UNAVAILABLE`.
- **Security:** narrow `chatgpt.com` match scope and loopback host permission;
  service worker verifies sender and approval. Page content is untrusted.
- **Tests:** exact multiline/code-fence extraction; forged sender denied;
  changed tab invalidates dispatch; actual Chrome journey required for G7.

### C02 — Transport adapters

- **Owner:** `apps/daemon/src/transports/`.
- **Owns:** paired loopback HTTP endpoints, request parsing, health, bounded
  responses, typed transport failures, and optional separate MCP endpoint.
- **Does not own:** plugin operation permission, tool execution, project data.
- **Inputs:** versioned browser envelope or authenticated MCP tool input.
- **Outputs:** normalized request to C03, response or durable run receipt.
- **Failures:** `UNAUTHENTICATED`, `BAD_REQUEST`, `RATE_LIMITED`,
  `PAYLOAD_TOO_LARGE`, `TRANSPORT_UNAVAILABLE`.
- **Security:** bind loopback only; verify origin and pairing proof; do not
  trust CORS or the extension alone; remote MCP identity has distinct grants.
- **Tests:** malformed input, rejected origin, expired pairing, offline daemon,
  request replay, truncated/oversize input and remote-principal separation.

### C03 — Project registry and authorization policy

- **Owner:** `apps/daemon/src/projects/` and `security/`.
- **Owns:** canonical project IDs and root identities, project grants,
  per-operation effect classes and approvals, executable exposure authorization.
- **Does not own:** process creation or HTML UI approval widgets.
- **Inputs:** authenticated principal, project and tool IDs, operation ID,
  requested effect, current grant version, validated path scope.
- **Outputs:** `AuthorizedInvocation` with immutable target and grant reference;
  or typed denial, including the exact violated boundary.
- **Failures:** `PROJECT_UNKNOWN`, `GRANT_DENIED`, `OUTSIDE_PROJECT_ROOT`,
  `STALE_APPROVAL`, `OPERATION_UNREVIEWED`.
- **Security:** canonicalized Windows roots; junction/symlink-safe path checks;
  authorization rechecked at use time; deny exports of sensitive files.
- **Tests:** wrong project, path traversal, junction escape, changed grant,
  cross-principal permission, revoked plugin and unauthorized write.

### C04 — Plugin registry and capability catalog

- **Owner:** `apps/daemon/src/plugins/registry/`.
- **v0.4.0 bounded addition (implemented):** existing-tool discovery, documentation-bound
  internal registration and no-core-change onboarding of finite CLI commands;
  the external tool is not required to ship my-centcom-specific files.
- **Owns:** validated manifest lifecycle, installed executable identity,
  verify/enable/disable, capabilities and reviewed operation definitions.
- **Does not own:** executing a plugin, granting project permission, publishing
  arbitrary tools directly to ChatGPT.
- **Inputs:** `PluginManifestV1`, target executable, verification request.
- **Outputs:** verified plugin record, capabilities, immutable manifest digest,
  stable operation catalog.
- **Failures:** `MANIFEST_INVALID`, `CLI_NOT_FOUND`, `VERSION_UNSUPPORTED`,
  `EXECUTABLE_CHANGED`, `CAPABILITY_UNSUPPORTED`.
- **Security:** registration does not execute contributed code; user-provided
  commands are not automatically exposed as model-callable tools; executable
  identity is revalidated under the execution policy.
- **Tests:** no-core-edit registration, disabled operation denial, changed
  binary, schema mismatch, capability downgrade and catalog visibility.

### C05 — Execution coordinator and lifecycle

- **Owner:** `apps/daemon/src/runs/`.
- **Owns:** request deduplication, per-worktree mutation lock, run/session/turn
  identity, run state machine, dispatch intent, cancellation and reconciliation.
- **Does not own:** agent-specific protocol details, Git facts, artifact
  classification, persistent storage implementation.
- **Inputs:** authorized invocation, chosen driver capability, prompt reference.
- **Outputs:** durable run receipt, normalized lifecycle transitions,
  terminal run outcome and validation state.
- **Failures:** `WORKTREE_BUSY`, `IDEMPOTENCY_CONFLICT`, `LAUNCH_FAILED`,
  `CANCELLATION_UNCERTAIN`, `RUN_UNKNOWN`.
- **State:** one authoritative serialized transition writer, backed by C09;
  process handles remain ephemeral.
- **Tests:** crash between intent and spawn; duplicate request; grant revoked
  before launch; cancel/progress race; writer-lock release and UNKNOWN recovery.

### C06 — CLI execution host and drivers

- **Owner:** `apps/daemon/src/plugins/drivers/` and `runtime/`.
- **v0.4.0 bounded addition (implemented):** generic finite-command driver for reviewed
  installed tools; distinct from Codex JSONL model protocol and from an
  unbounded shell or interpreter command.
- **Owns:** verified executable invocation, structured event transport, input
  and cancellation drivers, native-session correlation and bounded outputs.
- **Does not own:** policy, project selection, final validation verdicts.
- **Inputs:** `AuthorizedInvocation`, bounded prompt, known environment,
  plugin/agent-specific operation, cancellation signal.
- **Outputs:** normalized events, final-message reference, exit/protocol result,
  native diagnostic references.
- **Failures:** `AUTH_REQUIRED`, `CLI_NOT_FOUND`, `PROCESS_EXIT`,
  `PROTOCOL_ERROR`, `TIMEOUT`, `CAPABILITY_UNSUPPORTED`.
- **Drivers:** generic finite CLI via `spawn()` and `shell: false`;
  Codex through verified app-server or structured CLI mode;
  Claude Code through verified structured print mode and optional native hooks
  for observing independently launched interactive sessions.
- **Security:** verified command/argv; no ambient unrestricted command strings;
  no dangerous permission-bypass flags; bounded output and process-tree cleanup.
- **Tests:** CLI conformance on real Windows binaries, invalid frames,
  unapproved tool permission requests, crash, cancellation and timeout.

A session **observed** via hooks is not automatically a session that my-centcom
can send prompts into. `MANAGED` and `OBSERVED` are distinct capability states.

### C07 — Project context and Git service

- **Owner:** `apps/daemon/src/context/`.
- **Owns:** bounded directory listing, literal file search, exact line-range
  reads, Git baseline/current state, freshness markers, and approved planning
  decisions selected from ChatGPT.
- **Does not own:** the user's hidden chat state, agent implementation decisions,
  browser UI, immutable artifact packaging.
- **Inputs:** authorized project, search query or path/range, optional known
  content digest and planning-decision submission.
- **Outputs:** evidence pages with project ID, relative path, digest, Git state,
  timestamp, truncation metadata and bounded source content.
- **Failures:** `FILE_NOT_FOUND`, `STALE_SNAPSHOT`, `TOO_LARGE`,
  `BINARY_UNSUPPORTED`, `SCAN_LIMIT`, `READ_DENIED`.
- **Security:** exact path revalidation before reads; ignore `.git` internals,
  my-centcom state and secrets by default; untrusted file content is data.
- **Tests:** find new report without known path; detect dirty/untracked/renamed
  files; script-generated output; stale hash; out-of-root denial.

### C08 — Artifact registry and shipment service

- **Owner:** `apps/daemon/src/artifacts/`.
- **Owns:** candidate discovery and deduplication, stable file snapshots,
  artifact roles, content hashes, manifests, and user-selected return packets.
- **Does not own:** code file layout policy or permissions granted to plugins.
- **Inputs:** native tool/path evidence, Git change data, filesystem scan,
  final assistant response references, selected artifact IDs and versions.
- **Outputs:** immutable `ArtifactRef`, run manifest, selected `ReturnPacket`.
- **Failures:** `ARTIFACT_MISSING`, `ARTIFACT_UNSTABLE`, `SENSITIVE_CONTENT`,
  `ARTIFACT_CHANGED`, `EXPORT_DENIED`.
- **Security:** source files are not silently moved; approved snapshots only;
  bounded size and redacted return/export surface.
- **Tests:** colliding filenames, delayed writes, changed/deleted originals,
  shell-script-created reports and exclusion of unselected debug logs.

### C09 — Durable storage and audit

- **Owner:** `apps/daemon/src/storage/`.
- **Owns:** SQLite schema/migrations, durable registry/grants, run/event ledger,
  immutable artifact content store, atomic references and recovery.
- **Does not own:** policy decisions, agent interpretation, browser presentation.
- **Inputs:** validated metadata mutations, content blobs, event append.
- **Outputs:** committed records, durable receipts or typed persistence failure.
- **Failures:** `DB_CORRUPT`, `MIGRATION_REQUIRED`, `DISK_FULL`, `WRITE_FAILED`.
- **State:** one authoritative writer; event IDs and request keys unique;
  database references only committed after required blob is durable.
- **Tests:** crash at each persistence boundary, duplicate events, restart,
  missing blob, migration rollback and UNKNOWN process state.

### C10 — ChatGPT-facing MCP gateway (account-gated; accepted bounded v0.4.0 direct journey)

- **Owner:** `apps/daemon/src/transports/mcp/`.
- **Owns:** stable reviewed tool schemas, remote tool responses, principal
  authentication, account feature and action-eligibility negotiation.
- **Does not own:** blanket plugin access or local CLI execution policy.
- **Inputs:** authenticated model tool calls via a supported secure remote path.
- **Outputs:** bounded project/run/artifact evidence; run receipts for allowed
  actions only.
- **Failures:** `ACCOUNT_UNSUPPORTED`, `MCP_UNAVAILABLE`,
  `ACTION_UNSUPPORTED`, `TOOL_UNREVIEWED`, permission errors.
- **Security:** explicit static tool list, distinct grants and principal;
  never expose `execute_any_shell_command` or unreviewed plugin operations.
- **Tests:** real-account read and action probes independently; protocol
  fixtures alone do not establish ChatGPT account capability. Bounded
  v0.4.0 direct-journey acceptance requires this connection; when unsupported
  mark BLOCKED, never silently promote browser insertion to model access.

### C11 — Local presentation

- **Owner:** existing Chrome side panel; do not build a second
  dashboard for v0.4.0.
- **Owns:** departures, approvals, arrivals, progress, plugin status and
  artifact previews; displays process outcome separately from validation.
- **Does not own:** durable truth, file policy, run transitions, CLI semantics.
- **Outputs:** explicit user selection or approval, never a forged proof of
  successful ChatGPT submission.
- **Tests:** denied operation visible, return exclusion honored, missing service
  visible, process exit code zero not shown as verified implementation PASS.

## Common plugin contract

Two kinds of plugins share a common execution interface:

- `command`: a finite declared operation with validated fields and a fixed
  argument-vector template. Arbitrary shell-string passthrough is forbidden.
- `agent`: a stateful coding-agent driver with prompt dispatch and structured
  event collection, plus optional managed session/resume/approval operations.

A plugin is **registered** when a manifest is stored; **verified** when its
installed executable and capabilities are checked; **enabled** when it may be
selected; and **authorized** only when a specific principal and project grant
permits an operation. Those are independent states.

Illustrative contract, subject to G1 version probes:

```typescript
type EffectClass = "read" | "write_project" | "external_network" | "destructive";
type PluginKind = "command" | "agent";

interface PluginManifestV1 {
  schemaVersion: 1;
  id: string;
  version: string;
  kind: PluginKind;
  executable: { absolutePath: string; sha256?: string };
  operations: Array<{
    id: string;
    description: string;
    inputSchema: Record<string, unknown>;
    argvTemplate?: string[];
    effectClass: EffectClass;
    cwdPolicy: "project_root";
    timeoutMs: number;
    maxOutputBytes: number;
    exposedToModel: false;
  }>;
}

interface AuthorizedInvocation {
  schemaVersion: 1;
  runId: string;
  requestId: string;
  idempotencyKey: string;
  projectId: string;
  pluginId: string;
  operationId: string;
  manifestSha256: string;
  authorizationId: string;
  input: Readonly<Record<string, unknown>>;
}

interface PluginDriver {
  probe(): Promise<CapabilityReport>;
  invoke(request: AuthorizedInvocation): Promise<RunReceipt>;
  observe(runId: string): AsyncIterable<NormalizedEvent>;
  cancel(runId: string, reason: string): Promise<CancelReceipt>;
  collect(runId: string): Promise<NormalizedResult>;
}
```

`CapabilityReport`, `RunReceipt`, `NormalizedEvent`, `CancelReceipt`, and
`NormalizedResult` are versioned contracts to be concretized during G1. An
`AgentDriver` adds only advertised session/turn/approval operations. The
interface is the *target*, not a guarantee that all CLIs support every method.

### Standard externally visible records

The normalized event envelope contains `schemaVersion`, `eventId`, `runId`,
`projectId`, `pluginId`, `timestamp`, `kind`, `payload`, and optional native
identifiers. A result record separates:

- **Process outcome:** whether a CLI finished, exited nonzero, was canceled, or
  became unobservable.
- **Implementation validation:** `PASS`, `NEEDS_CORRECTION`, `BLOCKED`, or
  `NOT_VERIFIED`, grounded only in actual tests/reports.
- **Evidence:** immutable response reference, artifact IDs/digests, observed
  Git baseline/current state, exact executed commands where applicable.

An exit code of zero or a native agent `Stop` event never alone proves that a
software implementation passed its acceptance tests.

## Critical connection contracts

Every connection below has one producer and consumer. All cross-process inputs
must be versioned and validated. At-least-once delivery is assumed possible;
deduplication prevents duplicate *recording* and request retries, but no
exactly-once subprocess effect is claimed.

| ID | Producer → consumer | Trigger / mechanism | Identity and payload | Failure handling / verification |
| --- | --- | --- | --- | --- |
| K01 | ChatGPT page → C01 content script | Explicit click/selected message | Tab binding, source locator, exact text, fingerprint | Stale selection and unsupported DOM fail closed; actual Chrome selection test. |
| K02 | Content script → extension worker | `chrome.runtime.sendMessage` | `BrowserRequestV1`, request ID, user action binding | Reject page-forged/invalid sender; no unreviewed message dispatch. |
| K03 | Worker → C02 loopback HTTP | Authenticated fetch to `127.0.0.1` | Protocol version, idempotency key, operation, pairing proof | Offline/timeout returns truthful result; retries reuse key. |
| K04 | Account-gated ChatGPT tool (required v0.4.0 slice) → C10 | MCP over authenticated secure remote transport | MCP principal, tool ID, typed parameters | Account/tool action unsupported is BLOCKED, not silently replaced by click. |
| K05 | C02/C10 → C03 → C05 | Validated operation intent | Principal, project, target, current grant and input | Revalidate before effects; denied request invokes no driver. |
| K06 | C05 → C09 | Transactional run-intent reservation | Run ID, request key, manifest digest, writer lock | Intent and approval durable before launch; conflict rejects. |
| K07 | C05 → C06 → installed CLI | Driver invocation / structured local protocol | Authorized run, prompt ref, native session mapping | Bounded output/timeout, no duplicate unsafe spawn after uncertainty. |
| K08 | C06 → C05/C09 | Structured events | Native ID, normalized event ID and run correlation | Reject/record malformed or duplicate frames; ordering scoped per run. |
| K09 | C06/C07/Git → C08 | Tool event, file change or run end | Candidate path, project root, source evidence | Recheck path, classify, dedup and snapshot; untrusted prose alone insufficient. |
| K10 | C08 → C09 | Stable artifact candidate | Blob bytes, hash, metadata | Durable blob first, then DB reference; partial failure not complete. |
| K11 | C07/C08 → C01/C10 | Approved search/read or selected return | Exact evidence version, hashes, bounds, exclusions | Denied/stale/large content fails or is labeled truncated; never leak excluded cargo. |
| K12 | C01 → ChatGPT composer | User-approved import | Selected text/files, current tab/selection fingerprint | Preparing draft ≠ message sent; attachment success requires real browser proof. |

Connection implementation notes:

- **Ordering:** per-run state transitions and event sequence are ordered by C05;
  independent filesystem events and Git observations have no global order.
- **Timeouts:** C02 owns network request deadlines; C05 owns dispatch/approval
  deadlines; C06 owns plugin process timeouts; C07 owns search/read bounds.
- **Retries:** read-only operations may retry within bounded policy. Mutating
  requests reuse idempotency keys and never relaunch after uncertain launch.
- **Cancellation:** C05 persists intent before C06 sends interrupt. Completion
  racing with cancel is recorded explicitly, not overwritten by stale status.
- **Schema evolution:** incoming version mismatches yield a typed error;
  compatible additions can be optional; migrations precede new writes.
- **Ownership:** only C09 commits persistent records; C05 decides lifecycle;
  C03 decides grants; C08 decides which content snapshot a shipment references.

## Run state and recovery

```mermaid
stateDiagram-v2
    [*] --> CREATED
    CREATED --> AWAITING_USER_APPROVAL
    AWAITING_USER_APPROVAL --> QUEUED: approved
    AWAITING_USER_APPROVAL --> CANCELLED: declined
    QUEUED --> STARTING: intent committed and worktree lock held
    QUEUED --> CANCELLED
    STARTING --> RUNNING: agent acknowledged
    STARTING --> FAILED: definite prelaunch failure
    STARTING --> UNKNOWN: uncertain launch
    RUNNING --> WAITING_AGENT_APPROVAL
    WAITING_AGENT_APPROVAL --> RUNNING: approved
    WAITING_AGENT_APPROVAL --> FAILED: denied or unrecoverable
    RUNNING --> CANCEL_REQUESTED
    CANCEL_REQUESTED --> CANCELLED: confirmed stopped
    CANCEL_REQUESTED --> UNKNOWN: result cannot be established
    CANCEL_REQUESTED --> COMPLETED: completion raced with cancel, flagged
    RUNNING --> COMPLETED: process finished
    RUNNING --> FAILED: known failure
    RUNNING --> UNKNOWN: lost observation
    COMPLETED --> [*]
    FAILED --> [*]
    CANCELLED --> [*]
    UNKNOWN --> [*]
```

`UNKNOWN` is a durable reconciliation state, not a successful end state. The
ledger records a run ID before any mutating process launch. One active mutating
run is allowed per canonical Git worktree, while independently authorized
read-only operations can overlap. Recovery must reconcile known process state,
artifact presence and stored events; it must never silently retry an uncertain
mutation or reset a user's dirty worktree.

### Persistence and provenance rules

- C09 maintains project/plugin/run/session/turn/event/artifact/shipment records.
- A selected prompt becomes an immutable prompt snapshot with provenance; it
  is not reconstructed from later changed page text.
- Git observations record branch, HEAD and dirty/untracked/renamed/deleted
  state at explicit observation times. An unchanged HEAD does not mean no edits.
- Artifact content is copied by hash into the project-local artifact store
  only after the file is stable and passes policy; original source paths remain.
- Blob durability precedes metadata commit; incomplete writes are recoverable.
- A shipment stores selected artifact versions, not mutable pathname pointers.
- Context reads include retrieval timestamp and file digest; they are not
  represented as permanently synchronized model memory.
- Secrets and credentials must not appear in exported logs or remote evidence.

## Project context and artifact model

ChatGPT and local agents do not continuously share invisible internal state.
my-centcom creates an **explicit, versioned evidence bridge**:

1. A user selects ChatGPT instructions/decisions and publishes an immutable
   project-scoped context entry with source fingerprint and content digest.
2. A coding-agent run references the relevant approved context entries and
   exact prompt snapshot.
3. After execution, Git observations, agent events, a bounded filesystem scan,
   and reported output paths produce candidate artifacts.
4. C08 validates and snapshots permitted artifacts, with role labels such as
   `report`, `evidence`, `log`, `screenshot`, `code` or `other`.
5. The user selects a subset; the shipment references immutable versions.
6. Chrome assisted return or account-eligible MCP reads expose only that
   authorized content with freshness and truncation metadata.

The primary lookup method is bounded filenames, text search and Git evidence.
A vector database is not necessary for the initial critical path.

## Trust, process and filesystem boundaries

| Boundary | Trust assumption | Required control |
| --- | --- | --- |
| ChatGPT page → extension | DOM/page content is untrusted | Narrow host match, explicit user gesture, sender/tab checks. |
| Extension → loopback daemon | Local websites must not acquire CLI privileges | Pairing proof, request validation, origin enforcement, no permissive CORS. |
| MCP remote → daemon | Remote identity is separate from browser identity | Authenticated secure transport, least-privilege per-project grants. |
| Manifest → driver | A registered executable may be dangerous | Verify trusted binary; fixed approved operation/schema; explicit enable and grant. |
| Driver → CLI subprocess | CLI inherits host privileges absent isolation | No arbitrary shell strings, constrained environment, process ownership and approvals. |
| Local repository → model | Files/reports may be adversarial or sensitive | Treat as data, sanitize previews, redact/deny unauthorized exports. |
| Git/filesystem → artifact snapshot | Files can change mid-read | Reopen validation, stable content digest, immutable snapshots. |

**Important limitation:** setting the working directory, checking paths,
modifying environment variables, or instructing the model to stay in the
project does not sandbox an arbitrary native process. Windows OS-level
containment is a separate feasibility and acceptance obligation; until tested,
report the system's effective tier as `PATH_CHECKS_ONLY` rather than
`OS_ENFORCED`. Out-of-project writes by an unconstrained agent are a known risk.

For unattended runs, verify the observed visible-window/GUI-popup count is zero.
A user-invoked Chrome side panel is a product UI, not an unwanted development
popup. Windows process-tree cancellation and cleanup require real platform tests.

## Production composition and test strategy

Proposed structure, subject to repository inspection:

```text
<verified-my-centcom-project-root>/
  project-description.txt
  milestones.txt
  ARCHITECTURE.md           (authoritative documents stay at the repository root,
  ROADMAP.md                 not under docs/; see manifest.txt Section 1)
  packages/contracts/
  apps/daemon/
    src/bootstrap/
    src/transports/http/
    src/transports/mcp/
    src/projects/
    src/plugins/registry/
    src/plugins/drivers/
    src/runtime/
    src/runs/
    src/context/
    src/artifacts/
    src/storage/
  apps/extension/
    src/content/
    src/background/
    src/sidepanel/
  tests/
    contracts/
    vertical/
    security/
    real-cli/
    chrome/
  .switchyard-dev/reports/
  .switchyard-data/
```

One production composition root wires policies, registry, coordinator,
storage, and transports. Tests replace only the relevant driver/transport
with deterministic conforming doubles. They do not bypass the real
composition owner. Proposed layouts do not authorize creation in an unknown
repository or overwriting established owners.

Validation levels are intentionally distinct:

- **V1:** component behavior and error handling.
- **V2:** explicit producer/consumer contract tests.
- **V3:** walking-skeleton wiring with controlled doubles.
- **V4:** bounded integration with real components.
- **V5:** required full composition and recovery.
- **V6:** actual Windows, Chrome, installed CLI, and eligible MCP boundaries.
- **V7:** visible user journeys and exact requested outcomes.
- **V8:** risk-driven external regressions and representative real-world cases.

The corresponding gate order is G0 requirements, G1 architecture, G2 walking
skeleton, G3 critical connections, G4/G5 iterative components and integrations,
G6 required composition, G7 real platform boundaries, and G8 user journeys.
See `ROADMAP.md` for milestones and their stop/advance criteria.

## Acceptance trace

| Requirement | Owning components | Primary acceptance milestones |
| --- | --- | --- |
| REQ-001 Existing ChatGPT account | C01, C02 | M01, M10, M14, M15 |
| REQ-002 Browser dispatch | C01, C03, C05 | M03, M04, M10, M15 |
| REQ-003 Project search/read | C03, C07 | M07, M14, M15 |
| REQ-004 Git-aware context | C07, C09 | M07, M15 |
| REQ-005 Real Claude/Codex CLIs | C05, C06 | M08, M09, M14, M15 |
| REQ-006 User-installed plugins | C03, C04, C06 | M06, M15 |
| REQ-007 Normalized run/provenance | C05, C06, C09 | M05, M08, M09, M13 |
| REQ-008 Automatic report discovery | C07, C08 | M07, M11, M15 |
| REQ-009 Selective return | C01, C08 | M11, M15 |
| REQ-010 Explicit planning handoff | C01, C07 | M07, M10, M15 |
| REQ-011 Stable artifact addressing | C08, C09 | M11, M15 |
| REQ-012 Durable history and recovery | C05, C09 | M05, M13, M14 |
| REQ-013 Least-privilege operations | C03, C04, C05 | M04, M05, M06, M14 |
| REQ-014 Secure browser transport | C01, C02 | M01, M04, M10, M14 |
| REQ-015 Optional native MCP | C10, C03 | M01, M12 (account gated) |
| REQ-016 Quiet Windows and path hygiene | C06, C09 | M01, M08, M09, M14 |
| REQ-017 Deterministic harness | C05, C08, C09 | M05, M11, M13, M15 |
| REQ-018 Simplified task journey | C01/C11, C02, C03, C05 | SW-097 Step 3; M10/M15 trace |
| REQ-019 Live backend activity | C02, C05, C06, C07, C09, C11 | SW-097 Step 3; M13/M14 trace |
| REQ-020 Toggle/copy diagnostics | C01/C11, C02, C09 | SW-097 Step 3; M10/M15 trace |
| REQ-021 Capture fidelity/disclosure | C01/C11, C02 | SW-097 Step 3; M10/M15 trace |
| REQ-022 Existing CLI discovery/internal registration (implemented bounded slice) | C03, C04, C06 | v0.4.0 Batches 2/4; M06/M15 |
| REQ-023 Version-matched docs and finite command contracts (implemented bounded slice) | C04, C06, C07 | v0.4.0 Batches 2/3; M06/M07 |
| REQ-024 Real ChatGPT Web gateway/READ and ACTION qualification (implemented bounded slice) | C10, C02, C03, C05, C09 | v0.4.0 Batches 1/3/5; M01/M12/M14 |
| REQ-025 Same-conversation my-dev-kit local retrieval (implemented bounded slice) | C03, C04, C05, C06, C07, C08, C10 | v0.4.0 Batches 3/5; M06/M07/M12/M15 |
| REQ-026 Connected Tools/Activity/Permissions and second CLI (implemented bounded slice) | C01, C03, C04, C06, C09, C11 | v0.4.0 Batches 2/4/5; M06/M10/M15 |

## Open risks and decisions

- **RISK-01:** Current ChatGPT account may lack custom MCP read or action
  permissions. M01 probes both; M12 stays account-gated.
- **RISK-02:** Chrome page markup/attachments can change. Prove actual Chrome
  behavior and retain user-selected-text fallback; never claim invisible model
  integration from a browser DOM capability.
- **RISK-03:** Installed Codex/Claude versions may differ from published
  protocol examples. Discover actual flags and behavior before final driver
  contracts; degraded capabilities must be advertised.
- **RISK-04:** An independently launched interactive agent may not permit
  injection or reliable session attachment. Observability is not control.
- **RISK-05:** CLI processes can access ambient Windows resources absent true
  confinement. Security tier must be explicit; do not overclaim enforcement.
- **RISK-06:** Duplicate dispatch or daemon interruption can create ambiguous
  side effects. Durable intents, idempotency and UNKNOWN reconciliation are
  mandatory.
- **RISK-07:** Files can be huge, binary, unstable, sensitive or outside scope.
  Require bounded scan and hash-based snapshot/return policy.
- **RISK-08:** Another tool or agent may mutate the same worktree concurrently.
  Locking and observed state cannot be treated as OS-exclusive ownership.

The planner resolves a contradicted contract explicitly, reruns affected tests,
and records the change. A passed component unit test cannot be used as proof
of a real Chrome user journey or of native ChatGPT MCP capability.

## Reference documents

- `project-description.txt` — product outcome and requirement inventory.
- `milestones.txt` and `ROADMAP.md` — execution order and acceptance gates.
- `switchyard-v3-implementation-plan.txt` — earlier detailed design input,
  subordinate to later explicit decisions and evidence (not included in this
  repository; see `START_HERE.md`).
- `software-component-decomposition-workflow-reviewed.txt` — development
  workflow and gate definitions (2026-10-12).
- [my-dev-kit-orchestrator architecture](https://github.com/dailephd/my-dev-kit-orchestrator/blob/main/docs/ARCHITECTURE.md)
  — structure and responsibility-boundary precedent, not my-centcom source.

## User-centered task UI and live backend observability (2026-11-10)

Source: approved architecture addendum at 94e153f6 from
`docs/sw097-ux-observability`, reconciled without replacing local contracts.

Decision status (SW-098-R1): SW-097/R1 implementation is present inside the existing
C01-C11 architecture; automated acceptance PASS (retained SW-098); physical
capture/reload PASS — USER_ATTESTED. Strict isolation remains unqualified.
Do NOT create a second daemon, event database, agent runtime, authorization
system, independent dashboard, or provider-specific front-end journey.

### Two levels of presentation, one task journey

Normal C11 panel: project selector, installed-agent selector, editable verified
task preview, Run task, one concise status/next-action region, contextual
approval screens, and result with Insert Draft and Copy Result. Keep advanced
operation scopes, technical IDs, daemon connection controls, process details
and diagnostic filters behind an expandable Advanced/Diagnostics region.

The backend owns orchestration. C02/C03/C05/C06/C07/C08/C09 must handle
startup/session establishment, constrained tool invocation, durable state,
scoped grant issuance and enforcement, Git evidence and result retrieval.
User approval is still required for any distinct trust, APPLY and COMMIT
boundary. Remembered UI settings never grant those permissions. Preserve
non-submission of ChatGPT messages and honest TEST_BOUNDARY_UNVERIFIED output.

### Existing owner responsibilities

- C01/C11: capture/editor fidelity checks, simple task surface, user-clicked
  approvals, reversible Show/Hide diagnostics, Copy diagnostics, live Activity
  and detailed Console views, staleness/reconnect indicators.
- C02: authenticated loopback event subscription and bounded catch-up query;
  enforce principal, origin, project/run scopes, transport limits and
  cancellation/disconnection semantics. Keep existing authenticated channels;
  do not expose raw unauthenticated logs or a generic shell terminal.
- C05: publish normalized run/lifecycle transitions and approval-wait states;
  identify observed, reconstructed, terminal and UNKNOWN outcomes truthfully.
- C06: publish process start/exit, selected agent/version, cancellation and
  bounded sanitized stdout/stderr/diagnostics through existing supervision.
  The real Windows daemon remains hidden/windowless; Chrome displays evidence,
  not a newly opened OS console.
- C07: publish bounded MCP repository operations and Git/apply/commit
  verification milestones without exporting source contents or secrets.
- C09: authoritative durable event/audit history, sequence and restart cursor
  reconciliation. Use existing records/schemas where possible and append only
  the smallest necessary contract fields, with migration and compatibility
  review if required.
- packages/contracts: typed event/result/health/diagnostic envelopes shared
  across the existing owners. No ad hoc provider-specific UI wire protocol.

### Event and console contract

Every displayable event must be linkable to a source record and include or
derive a sequence/cursor, timestamp, component, severity, event type, run or
session correlation where appropriate, user-safe summary, and evidence status
(OBSERVED, RECONSTRUCTED, STALE or UNKNOWN). Preserve ordering, deduplication,
bounded buffering, searchable sanitized console/error events and replay across
worker/panel/daemon reconnect. Prefer
authenticated push updates plus cursor-based recovery over periodic polling.

Expose daemon health, current task and agent state, CLI/tool activity,
approved file/Git changes, elapsed duration, errors and recoveries.
Never display internal model reasoning as if it were observable. Where process
stream capture is unsupported, state that explicitly rather than inventing
console output. Backend and frontend errors should be inspectable by the user
without asking a coding agent to locate local report files.

### Diagnostics interaction contract

The same control must alternate "Show diagnostics" and "Hide diagnostics"
and support unlimited reversible open/close cycles. A collapsed panel does not
clear stored events, reset selection, lose the immutable result or interrupt
a running operation. Keyboard activation and accessible expanded-state
semantics are required.

Inside the panel, "Copy diagnostics" creates a bounded, immutable-at-copy-time
human-readable report with collection time, daemon connectivity/version,
selected project/run identity, active CLI process state, recent C05/C06/C07
events, redacted errors, and relevant stdout/stderr where authorized.
A disconnected daemon may supply retained history labeled STALE. Copy
success must be verified through the supported clipboard path; denial or
failure is visible and no false success toast is shown.

Security: redact by allowlist before the browser boundary, strip secrets,
tokens, private/auth paths, unsupported request bodies, raw model/private
content and unrelated project events. Apply authentication/scope controls,
payload limits, backpressure and retention to both event stream and copy.
Treat CLI output as untrusted text, not markup, instructions or executable UI.
Provide diagnostics for refusal/error states without leaking protected values.

### Capture fidelity, failure and acceptance

C01 must compare the approved prompt preview with what is actually sent to
the daemon. Cover leading spaces, literal backslashes, tab characters, code
fences, multiline Unicode and length limits; allow edits and refuse/flag
mismatches. Prior inserted-draft fidelity does not prove capture fidelity.

Required vertical acceptance: signed-in real Chrome task invocation with one
Run action, daemon/agent status shown while working, observable MCP/CLI/Git
events, appropriate contextual approval, verified return, reversible
diagnostics toggle, Copy diagnostics with safe output, reconnect recovery,
and negative authorization/redaction/fidelity tests. Headless Chromium and
scripted-provider evidence remain distinct from physical Chrome and real
inference. Preserve existing C01-C11/K01-K12 authority and production TEST
refusals; do not describe this addendum as a release gate PASS.
