# Architecture

## Three-surface architecture — 2026-12-02 planned amendment

COMMAND, AGENT and SERVICE are first-class capability and user surfaces of one
my-centcom application. COMMAND exposes the complete qualified native tool
interface; AGENT manages general tasks, independent instances, supported
sessions and bounded multi-agent collaboration; SERVICE connects
to approved authenticated endpoints. The existing ChatGPT conversation is the
planning surface. C01/C11 supplies local configuration, authority and activity.
No separate plugin framework, second coordinator, gateway or dashboard is added.

Release allocation: v0.5.0 delivers full COMMAND/AGENT development through
AG-102–AG-110; v0.6.0 delivers SERVICE through SP-101–SP-106. Existing requirement,
component, connection and SERVICE identifiers retain their meanings except for
the explicit authority amendment below. ROADMAP.md owns dependency order and
acceptance; project-description.txt adds REQ-045–062.

**Evidence boundary:** GitHub main 80262187 represents published v0.4.0
(schema 19 in that source). PR #9 is the three-surface documentation
proposal; reported browser/schema-20, always-on, AG-101 and later local
Development receipts are distinct from published and installed identities.
Deferred Firefox composer acceptance limits only that claim.

Preserved local checkpoints (retained reports, not a fresh local inspection):
- MON-04 accepted lifecycle monitoring. MON-05-R1 (8d3d9b7) preserves
  changed-path inventory and refuses incomplete patch commits. MON-05-R2
  (538d43c) adds bounded durable storage; its storage fixture passed during
  AG-108-MODEL-R3. Capture/commit-gate and remote retrieval remain open.
- AG-108-MODEL-R1/R2 recovered exact eight-file candidate at
  a386c381efc4729edc80f462b570ae0734d13698 with clean worktree and sealed
  verification. Legacy installed finalizer reproduced 405,147-byte sterile
  patch versus 25,848-byte ordinary patch, over its 32,768-byte limit.
  Historical preflight refusal cause remains unknown. Manual recovery does
  not establish automated dirty-candidate recovery.
- AG-108-MODEL-R3 made no source changes; fresh builds, typecheck, both
  browser builds and 92 completed-rerun tests passed; native discovery
  blocked. Installed v0.4.0/schema20 reported; older finalizer, stale Chrome
  bundle, Firefox NOT_ENROLLED at that sample. Local tunnel OFFLINE and
  successful authenticated remote catalog are separate observations.
- AG-108-MODEL-R4 instructions issued with corrected native qualification
  requirements; no R4 result or activation received here.
Revalidate actual source, installed identity, grants and provider before
dependent work. Do not repeat accepted work without a changed candidate
or specific remaining acceptance reason.

New team, full-package and notification capabilities remain planned.
Reconcile actual schema/runtime identity before implementation.

### ADR-019 — one common envelope, three native capability contracts

C04 owns a versioned discriminated catalog projection with shared identity,
registration revision, qualification revision, documentation identity, operation
input/output schema digests, declared effects, scope, limits and capabilities.
A kind-specific payload retains its actual execution semantics:

| Kind | Native contract | Lifecycle and result |
| --- | --- | --- |
| COMMAND | Pinned executable/entrypoint and validated argv, bounded stdin/structured configuration, artifact references, or a reviewed adapter to the tool's documented library/guarded local HTTP interface. | One-shot job or explicitly managed host. Preserve exit/signal, tool verdict, structured output and files. A persistent view server has an owned lifetime, health and shutdown; starting it does not prove a completed domain operation. |
| AGENT | Pinned installed agent/model compatibility and native task/session protocol; prompt/context references, execution profile, native approval mapping and advertised session capabilities. | Distinct session, turn and run IDs; events, pending decisions, final response, changes and artifacts. Observed sessions are not automatically managed/injectable sessions. |
| SERVICE | Strict ServicePluginRegistrationV1 with reviewed endpoint/method/path, request/response contract, credential reference/revision and finite transport policy. | Typed HTTP/network receipt and validated remote snapshot. No fabricated executable, cwd, stdout, exit code, Git provenance or OS-isolation claim. |

Executable V1 records remain valid; add a projection/version rather than making
executable fields optional to accommodate SERVICE. Documentation informs the
reviewed adapter and inventory; it never authorizes execution or changes policy.
Registration, qualification, enablement and permission remain separate states.
An upstream package needs no new manifest, SKILL.md, wrapper repository or copied
implementation. Conforming new tools/services use registry data; genuine native
protocol differences belong in a small C06 adapter, not product-specific core
branches.

The current eight C10 MCP tools remain the compatible foundation. Catalog data
advertises capabilities; it does not dynamically create one tool per operation.
AG-103 evaluates whether optional V1 fields or a versioned additive interface is
needed for structured inputs, session control, event cursors and binary artifacts.
Do not force these through lossy stdout, pretend they already fit V1, or enforce
an arbitrary eight-tool ceiling. Preserve current `check_read_access` CLI meaning.
Unknown protocol versions and unsupported operations fail explicitly.

#### General agent identities (REQ-052/061)

C04/C06 own qualified provider adapters (installed executable/version,
native protocol and capabilities). Agent instance = logical participant with
distinct ID, role, context references, narrowed grant, limits and native
session references. Two instances of one provider have independent native
session identities. Session = provider conversation; turn = interaction;
run = tracked execution attempt. A native session is not a filesystem
checkpoint. Team = bounded objective, members, tasks/dependencies, protocol
revision, context/evidence references, aggregate limits and review reference.
Collaboration protocol = small versioned configuration for roles, routing,
dependencies, rounds/delegation, completion and limits, not a general
workflow language. Extend C05 rather than add another orchestration engine.

#### Provider-native selection (REQ-052; AG-108-MODEL)

C04 exposes complete native model picker options and model-specific reasoning
efforts; C06 separately qualifies discovery and execution. Codex 0.167.0
app-server model/list does not support exec's --ignore-user-config/--ignore-rules.
Do not require identical unrelated configuration arguments. Qualify discovery
startup effects, same relevant authenticated account and provider routing;
no unapproved tools/MCP/turns or project mutations, no secret disclosure.
Normal native provider-managed auth/cache updates require explicit scoped
authority, never arbitrary agent writes. Preserve exec isolation flags, native
sandbox and existing launch authority. No new execution backend for a selector.

Follow all native pages and picker visibility/availability semantics. Preserve
exact native identifiers and effort values; distinguish observation time,
complete/incomplete catalog, remote/cache/bundled/unknown origin when evidenced,
and actual entitlement. A native picker entry does not guarantee entitlement
or fresh remote fetch; actual provider acceptance/refusal is authoritative.
Do not demand unsupported attestation, fake fetch freshness, promote hidden or
unavailable models, or probe every model with inference. Refuse known account/
routing mismatches, stale identity, incomplete catalog and invalid explicit
choices. Refresh for relevant provider/account/config changes; no hardcoded list.

Default for model and effort is omission of each native override. The
qualified native invocation resolves its effective defaults, which can differ
from interactive user config. Never pin a default slug/effort or rewrite config.
Typed optional task/instance overrides map to qualified native arguments
(Codex --model=<id> and separate -c with safely TOML-quoted effort).
Effort-only needs independently established compatible model; otherwise
require explicit model or omit effort. Bind capability revision and requested
settings to admission/intent; revalidate at launch. No silent substitution
or retry using another model. Native default change alone does not require
grant renewal; real identity/policy drift follows normal invalidation.

C10 exposes capability/selection; C11 uses the same dependent selectors.
C09 distinguishes requested, omitted, provider-resolved session configuration,
actual provider-confirmed execution settings and observed reroute/mismatch.
Current exec JSONL lacks confirmed model/effort; argv, catalog defaults,
token counts and agent self-report are not actual execution evidence.
Functional acceptance needs complete native catalog, real default and
explicit benign native execution, verified argv, outcome, installed activation
and authenticated MCP acceptance. Unsupported actual-setting evidence is
separately NOT_VERIFIED/UNKNOWN, not a functional selection failure.

```mermaid
flowchart TD
    U[User] <-->|Objective and decision| P[ChatGPT planner and evaluator]
    P <-->|Authenticated MCP| G[C10 gateway]
    G --> A[C03 authorization]
    A --> C[C05 unified coordinator: tasks, teams, protocols, review]
    C --- R[C04 registry]
    C --- X[C07 context]
    C --- E[C08 immutable artifacts and messages]
    C --- D[C09 durable ledger]
    C --> H[C06 qualified execution adapters]
    H --> CMD[COMMAND: Kit, Orchestrator, Lab, Observer, project tests]
    H --> AG[AGENT: independent Codex and Claude instances]
    H --> SVC[SERVICE: reviewed remote operations]
    C -. Qualified review return .-> G
    C --> UI[C01/C02/C11 existing activity and controls]
```

The dashed return path is planned and surface-dependent. No fourth surface.

### ADR-020 — independent scope, approval and lifetime

C03 is the single policy decision owner; C09 persists grants and C11 obtains
trusted user choices. A new versioned execution-grant projection binds principal
and authorization epoch, project/root identity, plugin/operation set, identity
and qualification digests, permitted effects/resources/network, access profile,
approval policy, issued time, optional expiry, revocation state and disclosure
scope. SERVICE adds endpoint/contract/credential revision. Native agent approval
flags are an adapter mapping, not the authorization source.

- **Inspect:** registered reads and explicitly approved generated evidence/cache
  destinations. It does not authorize source edits, running target-project code,
  dependency installation or arbitrary browser/network actions.
- **Development (default):** editing and running builds/tests in approved
  projects, with scoped tools, output locations, dependency installation/network
  and local Git operations recorded in the grant. It enables a real implementation
  workflow without per-command approval once that authority exists.
- **Full access / YOLO:** explicit trusted host access and native no-prompt mode
  where actually supported. State actual filesystem/network/process reach. It is
  not an isolated project-only sandbox merely because the cwd is a project.

Approval is separately **Ask each time**, **Ask when outside scope (default)**,
or **Never ask within granted scope**. C03 evaluates each request against the
recorded scope. Ask-each-time adds an exact single-use invocation confirmation;
Ask-when-outside-scope admits in-scope requests and requests new authority for
scope changes; Never-ask refuses a scope violation without minting authority.
The UI shows effective provider constraints when a native mode cannot implement
the chosen mapping. No unsupported native permission mode is silently emulated.

Execution grants default to **12 hours**, with **1h, 4h, 12h, 24h, 7d, Never**.
Never is an explicit null expiry, not an artificially distant date. Grants survive
restart/reconnect and new conversations for the same principal/unchanged scope;
reconnect does not extend expiry. Registration lifetime, OAuth/session-token
lifetime, execution deadline and retention remain independent. Revocation,
principal/epoch changes, executable/operation/policy changes and SERVICE
endpoint/contract/credential changes invalidate affected authority and
qualification. The current authenticated session must still be valid.

This is an explicit amendment of REQ-029 and ADR-014: SERVICE adopts the same
12h/default and Never options and can use standing scoped authority. Its network
ACTION classification, fixed endpoint/operation/contract and protected credential
rules are unchanged. The former 600-second cap and blanket prohibition on
standing SERVICE grants are superseded. The 120-second single-use confirmation
remains an Ask-each-time challenge, bounded by any earlier grant expiry; it is not
the lifetime of standing authorization. Model calls never supply approval proof.

C03 checks authority at admission, before an effect, at session continuation and
before each result/artifact disclosure. Revocation stops future actions and
requests cancellation where supported; it cannot undo completed writes or prove
that a sent remote request did not execute. The response must say what actually
stopped and what remains uncertain. Long-lived consent never means unbounded
runtime/output. Destructive work, remote Git mutations, deployment/publication,
paid providers and sensitive disclosure need included scope; Development alone
does not imply all of them.

The old inspection/MCP-only experiment profiles retain their restrictions and
immutable evidence. AG-102 adds separately qualified development profiles that
permit edits, tests and native tools under their recorded authority. Existing
TEST-disabled behavior and historical one-use authorization counters are not
silently changed. For an unconfined process, resource policy controls admission
and disclosure but does not prevent every OS access; advertise NOT_ISOLATED.
If a task requires actual confinement, qualification must prove it or refuse.

### ADR-020 clarification — trusted local is the ordinary development path

Development scope and execution isolation are independent. For an explicitly
approved personal development project, the ordinary Windows execution arrangement
is trusted local: reuse the owner's existing installed and authenticated agent
with its supported native workspace sandbox, where qualified. A separate Windows
account, vault entry, second provider sign-in and isolated-worker provisioning
are not prerequisites for this path. Initial local approval must disclose that
the agent host runs with the owner's privileges and may access owner-only files,
DPAPI-protected data and other account-accessible resources. Native child-command
sandboxing does not isolate the agent host. Report NOT_ISOLATED and the actual
qualified child boundary separately. Do not claim control-plane credential
isolation for this profile or pass control-plane secrets to the agent.

Keep authenticated admission, exact scoped grants, identity/qualification,
telemetry, cancellation, result disclosure and revocation enforcement. Use the
provider-supported native launch arrangement; a compatible lifecycle supervisor
need not impose a second sandbox. The default is not unrestricted native command
execution. A project requiring actual host/credential separation must refuse
trusted-local admission and use a separately qualified isolated worker. Preserve
the optional isolated-worker backend and launcher without requiring its setup
during ordinary development. Full access / YOLO remains a distinct explicit
opt-in, never an automatic fallback. Do not weaken any historical isolated or
inspection profile or treat this design decision as a runtime permission grant.

Reported local AG-102-R2 showed native Codex MXC fixture edits/tests and cleanup
under the owner's identity, but not host credential isolation; the nested
restricted identity did not initialize MXC. R3/R4 reported a development backend
and optional worker launcher; R5 stopped at uncompleted worker provisioning.
These reports are not release or production acceptance. Qualify the distinct
trusted-local path against its actual guarantees before activation.

#### Team scope and objective boundary

C03 narrows member authority to the intersection of current principal,
objective and member scopes; no union or model-minted grant. Recheck launch,
continuation, recipient-specific message disclosure, artifact retrieval and
delivery. Bound concurrency, turns, delegation, deadline and aggregate
resources, including native descendants (unsupported controls explicit).
Declared internal rounds/corrections may proceed within approved objective
without routine approvals. The next objective requires the user's decision.

### ADR-021 — complete native interfaces and ecosystem responsibilities

C04's version-associated coverage inventory is the parity authority: command/
API/HTTP operation, flags/structured fields, documentation revision, execution
identity, effect/resource classification, output contract, limits, lifecycle and
qualification evidence. Status is PLANNED, IMPLEMENTED_NOT_VERIFIED, QUALIFIED or
BLOCKED with a concrete cause. Full coverage requires every supported documented
entry to be accounted for and qualified, or an explicit scope revision for a
real upstream/platform limitation. A successful smoke call is not full parity.

C06 validates argv without shell-string interpolation. Large prompts/JSON,
finite JSONL streams, native configuration files and binary/media inputs use
bounded stdin or immutable C08 references materialized into approved task paths,
with hashes and cleanup/retention policy. No arbitrary model-selected executable,
environment or URL is admitted. A library adapter loads the pinned reviewed
package through the existing host; a guarded HTTP adapter binds a specific
managed loopback tool instance and its native authorization/contract. Local
Observer HTTP is COMMAND integration; it does not weaken SERVICE's public HTTPS
egress policy. Checkout-only build/test/benchmark scripts stay separate approved
project operations, not fabricated installed CLI subcommands.

| Package | Critical behavior to preserve |
| --- | --- |
| Kit | All nine commands and supported selectors/inputs; index and generated-output writes; source/index identity, ambiguity, partial coverage, context adequacy and graph freshness. Source retrieval is static evidence, not runtime verification. |
| Orchestrator | All eight commands/seven modes, native stages, semantic continuity, JSON inspection and library consumers. The CLI manages workflow state, prompts, gates and corrections. ChatGPT/my-centcom/agents execute the external work; no automatic mark-complete bypass or fabricated judge PASS. |
| Lab | All command families and eight experiments; library/stage-context APIs, source audits and evidence receipts; project-contained explicit workspace, exact audit Kit dependency and per-command output rules. Target-code capture and real-provider campaigns declare those effects; deterministic campaigns are not real-agent performance. Incomplete mandatory audit coverage remains exit 2 even with fail-on none. |
| Observer | All commands plus bounded-context/static-correlation APIs, annotation and Visual changes guarded HTTP/UI workflows. Baseline/reference approval remains a distinct authorized semantic action. Preserve check PASS/FAIL/REVIEW_REQUIRED/BLOCKED, partial observations and incomparable comparisons; declared state metadata does not configure actual browser state. |

my-centcom owns general-purpose execution and collaboration. Orchestrator
owns software stages, prompts, readiness, artifacts, native gates and
correction routing, not agent processes. Kit owns static evidence; Lab owns
its native experiment/trial runtime, audits and assurance; Observer owns
browser/visual evidence, and its guarded viewer remains managed COMMAND.
Project tests/CI own application verification. Both orchestrators remain
independently usable. Preserve native semantics, ECO contracts and version
qualification; do not create mandatory mutual dependencies.

Artifacts are not interchangeable just because they are JSON. Kit static candidates
need the documented Observer adapter; Observer bounded context differs from check
JSON and uses the documented Orchestrator consumer. Lab certification/import does
not overwrite Orchestrator's verdict. A deliberately selected tutorial image can
be a reference; tutorial assertions and authentication state do not transfer with
it. Tool/source coverage must not promise Observer support for extension URLs
that the native tool rejects. Exact package coverage is specified in ROADMAP.md.

Source references inspected on 2026-11-30 (not assertions about Windows installs):

- [Kit 1.16.1 commands](https://github.com/dailephd/my-dev-kit/blob/636e00ac6dde4fa8100a02b23ecd00c7ccdab047/docs/COMMANDS.md).
- [Orchestrator 1.7.0 commands](https://github.com/dailephd/my-dev-kit-orchestrator/blob/b9b5288af2600b84b29b28edd69470927ad6676c/docs/COMMANDS.md).
- [Lab 0.11.1 commands](https://github.com/dailephd/my-dev-kit-lab/blob/b3e89a73e8798d9444c4da97fc59e777b7807ebd/docs/COMMANDS.md).
- [Observer 0.10.1 commands](https://github.com/dailephd/my-frontend-observer/blob/ad18f1830b3c26d25f08ff1edcf60b724dfcc575/docs/COMMANDS.md).
- [Canonical ecosystem workflows](https://github.com/dailephd/my-dev-kit/blob/636e00ac6dde4fa8100a02b23ecd00c7ccdab047/docs/ECOSYSTEM_DEVELOPMENT_WORKFLOWS.md).

Package-local current interfaces take precedence over stale version examples in
the cross-package guide. Actual installed help/schema and executable identity are
qualified before enabling operations; remote main is not installed-version proof.

### ADR-022 — durable jobs, sessions, artifacts and recovery

C05 remains the only coordinator; C09 the only durable ledger. Every invocation
has request/idempotency identity, explicit context/input digests, grant reference,
operation identity and durable intent before an effect. Identical retries return
the existing run; different input under the same key is refused. An agent session
contains ordered turns with separate run identities. Persist native session
handles securely; resume is offered only when the adapter can revalidate native
state. Never turn a lost turn into a fresh mutating run automatically.

Events carry run/session/turn identity, monotonic per-run sequence, observation
time and sanitized type/payload. C10 provides bounded cursor-based retrieval;
streaming is optional, with durable polling/reconnect required. Distinguish native
approval waiting, running, cancellation requested and terminal state. A late
progress event cannot erase Stop. Finite job deadlines, provider/host timeouts and
output limits are explicit; a 12-hour grant is not a 12-hour process timeout.

C05 serializes cooperating writers per canonical worktree. Parallel read jobs are
permitted when their declared effects allow them; tests or tools that write output
must declare it. External uncoordinated edits are detected through preimages/Git
observations, not assumed impossible. Managed tool hosts acquire/release their
own resource leases. Crash recovery retains known events and marks unprovable
process/remote outcomes UNKNOWN. Safe status reads can reconnect/retry; uncertain
mutations and SERVICE POSTs are not silently replayed.

C08 discovers declared outputs and bounded authorized child-generated artifacts,
checks stability/path/disclosure policy and creates immutable snapshots with run,
producer, media type, byte size, digest and native role. C09 owns storage; C10
exposes complete bounded pages or supported binary/resource references. Content
larger than a transport page remains retrievable with explicit cursors; overflow
is not silently labeled complete. Expired retention, missing blobs and unsupported
binary return are explicit. Do not send credentials or raw private logs as artifacts.
C07 supplies source/Git evidence; SERVICE supplies its own remote provenance.

Result envelopes separate **admission**, **process or transport outcome**,
**agent turn/task outcome**, **native domain verdict** and **verification evidence**.
Exit zero, HTTP 200, a final assistant message or a completed coordinator state
alone does not mean the requested work passed. Surface controls display these
facts without averaging Kit, Lab, Observer and Orchestrator into a synthetic PASS.

The existing bootstrap/tunnel ownership provides silent Windows sign-in startup,
health/reconnect and crash recovery without an open browser. C11 shows actual
connection state, effective authority and last confirmed activity; diagnostics
are reversible and copyable. Physical logon/sleep/resume evidence is required
for those claims. The three surface views share the existing UI; hosted SERVICE
servers continue independently when the local machine is off.

#### Bounded collaboration and supervised review (REQ-061/062)

C05 schedules ready tasks, dependencies and protocol transitions, explicit
recipient routing, resource/worktree leases and review/decision state. C06
maps instances to qualified native sessions/processes. C07 binds frozen
context/workspace/candidate identity. C08 retains immutable authorized
messages, findings, evidence and evaluations. C09 stores relationships,
ordered message metadata, consumption cursors and review/delivery receipts.
C10 provides typed control/read and qualified return; C11 displays activity,
interventions and decisions. C02 retains subscriptions and catch-up. Use
existing owners and typed additive records, no second coordinator, ledger,
broker, supervisor, workspace manager, daemon or dashboard. Messages bind
team/task/author/recipient, ordering and immutable content reference;
duplicate delivery cannot duplicate a turn or edit. Content is data, not
authority. Authorized user-visible messages are C08 artifacts, separate
from redacted diagnostic telemetry. No hidden reasoning or exactly-once
external effects are promised.

First vertical slice: two independent Codex workers receive frozen inputs,
produce separate scoped outputs, optionally critique once each. Max two
concurrent workers, four worker turns, one critique round, zero delegation
depth; finite deadline and aggregate resource budget. ChatGPT synthesizes
without a third native worker. Where resume is unqualified, use explicitly
new finite turns/sessions with retained context. Later qualify same protocol
with Claude, then sequential/debate/delegation presets as needed.
Scientific work needs no Orchestrator; agreement is not scientific validation.
Analysis-code execution requires actual effects. Software work uses one
cooperating writer per canonical worktree, with reviewers/tests bound to exact
candidate. Tests/builds/caches/ports have declared effects/leases. Parallel
reads only where qualified. Separate editable worktrees optional later;
preserve current exclusion until replacement qualified. Detect external edits.

**Evidence/recovery.** C07/C08/C09 retain exact scoped raw patch bytes,
encoding, byte count, digest, changed paths, run and candidate identity
independently of C10 transport limits; preserve small inline compatibility.
Normalized display is not authoritative evidence. Preserve inventory and
failed verification with explicit incomplete/overflow/missing/expired state.
Commit requires complete durably retained scoped evidence, successful
required verification of same candidate and current commit authority.
Reconcile postcommit identity independently. Dirty recovery binds prior
run/intent, canonical root, branch/base, policy/qualification, permitted
paths/statuses, content/preimage digests, index state and current authority/
exclusion. Renewed grants permit separately revalidated recovery, not
rewriting prior authority. Unknown ownership, competing process or mismatch
blocks continuation; no automatic reset, stash, clean or replay. Native
resume is not filesystem recovery. Use existing update/startup owners
and verify installed identity after activation.

**Planner return.** Distinguish execution terminal/intervention state, evidence availability,
review request, delivery/receipt, planner evaluation, user notification and
next decision. C05 requests review on success, failure, cancellation,
stall/approval intervention or incomplete evidence; C09 durably stores
transitions and available artifact references (blob durability first).
C10 delivers minimal authorized identity/revision/evidence references to a
qualified planner target. The planner rereads authoritative current state,
retrieves accessible evidence and evaluates/recommends. C11 presents the
outcome and user decision. Retry notification delivery and safe reads, never
execution; deduplicate by subject/event revision, preserve later Stop, and
never treat HTTP receipt as evaluation/notification. Unknown delivery stays
explicit. Declared bounded internal rounds are allowed; no new objective
without user decision.

Existing get_run/read_result permit active-turn supervision; a bounded wait
would project the same run state, not add another supervisor.
[MCP Events](https://developers.openai.com/plugins/build/mcp-events) documents
Work, desktop Cloud chats and dots, not proven ordinary-chat wake-up. MCP
progress/task handles do not alone start another turn. Scheduled checks are
a delayed fallback. Qualify the exact selected target before building
notification plumbing; do not silently switch surfaces, use a paid API
reviewer or auto-submit browser messages. Acceptance: a real harmless task
whose initiating interaction ends causes automatic evidence retrieval,
evaluation and notification with a recommendation without a user check
message; then stop for user decision. Test failure/incomplete evidence,
duplicates, reconnect and revocation. Ordinary-chat continuation remains
NOT_VERIFIED; local completion or callback receipt does not pass it.

#### Native filesystem READ (AG-103-FS; REQ-003/008/009/013/024/053/055/059)

Reuse C07 projectReadService.ts path validation, canonical walking and
handle-bound read primitives. localProjectReadServer.ts is the agent-local
stdio adapter; keep its run-scoped authority distinct from C10 remote caller
authority. Register intrinsic daemon READ through C04/C10's existing catalog
and compatible typed contracts, not a fake installed CLI or another server.
C03 binds current principal/grant/root/operation. No agent invocation,
clean-worktree gate, index dependency, arbitrary shell or filesystem write.

Expose authorized roots, bounded directory pages, filename/type/time discovery,
literal text search, file metadata/digest and UTF-8 text ranges/pages. Operation
names are determined from actual canonical contracts. Explicit registered
canonical roots and separate read grants; registration alone is not permission.
Cross-root search only over granted roots; extra directories may be registered
read-only. No default whole-drive/home access. Explicitly allow approved report
subroot .switchyard-dev/reports/ and file types, not all private state.
Credentials, .git internals, caches and private runtime DB stay excluded;
logs via redacted diagnostics/approved artifacts. Reuse C08 for stable
authorized snapshots and C09 for minimal metadata audit, not raw secret logs.
Reauthorize every page and after read; bind cursor to principal/root/query/
content version/digest. Bound depth, count, bytes, time, retention; expose
incomplete/stale/denied states. Reject traversal, junction/reparse/symlink
escape, unsafe Windows aliases/ADS/device/UNC paths unless separately
qualified, nonregular files, changed file identity and races. Listing/search/
metadata must not disclose excluded paths. Later media use existing artifact
handling only with actual connector support. Local Windows path is not an
attachment. Kit remains graph/static retrieval; repair its READ registration
independently. First gate: same ordinary chat finds and reads full actual report
without known filename, index, agent or upload; restart/revocation/unrelated
principal, race, bounds and secret denial tests.

#### Administrative sidebar and legacy retirement (AG-109-A/B/C)

ChatGPT MCP is the primary execution/retrieval path; the existing shared
Chrome/Firefox extension is the local administrative/observability interface.
Work continues without browser. Activity is initial; four navigation sections:
- Activity: truthful connection/task/team states, progress and actual sanitized
  console, requested/confirmed settings, pending decisions/cancel/intervention,
  searchable history and results; Show/Hide diagnostics and Copy remain.
- Tools: COMMAND/AGENT/SERVICE capability/config views, dynamic provider
  model/effort options, visibly unavailable/planned capabilities; no routine
  prompt editor or internal operation IDs.
- Access: projects/approved roots, effective grants, profile/approval/duration,
  contextual consent and revocation. Only trusted operator changes authority.
- Settings: actual daemon/tunnel/browser/loaded bundle status, startup and
  supported repair/update/stop, diagnostic export. No obsolete workflow dump.

A: define UI/state contract and inventory actual frontend, worker, daemon
route/service/schema, ledger, permission and test consumers. B: consolidate
existing sidebar; progressive controls ship with each qualified backend.
C: retire capture/paste/ID-dispatch/test-only forms, duplicate approval-code UI,
proposal-copy/apply/commit wizard, manual result insertion/rebinding and relay
copy controls plus exclusively superseded backend. Trace actual consumers of
secureWorker, secureInsert, sidepanel, secureRoutes, workflowRoutes,
workflowService, codingWorkflowService, contracts/storage/tests; a file name
does not prove exclusivity. Remove exclusive handlers/helpers and unused
browser permissions, not merely hide them. Preserve native enrollment/repair,
trusted consent, last usable recovery route, shared authorization, admission/
idempotency, Git/verification safety, cancellation, immutable history and
artifacts; keep existing production TEST refusal. Retain diagnostics clipboard.
No new daemon/dashboard; do not delete historical DB evidence.

Retire only after actual replacement ordinary-chat and loaded Chrome/Firefox
admin paths pass, including reconnect, local intervention/revocation, history,
upgrade/rollback and no remaining supported consumers. Explicitly disposition
old clients/routes and unused content-script/host/scripting permissions.
No blind downgrade. Historical capture/composer acceptance remains recorded,
but is not required for v0.5.0 after qualified retirement. Preserve necessary
compatibility until then, not a permanent duplicate workflow. Unsupported
MCP stays BLOCKED, not automatic browser submission. No retroactive PASS.

### Planned ownership and acceptance trace

| Contract/responsibility | Existing owner and affected connection | Delivery/acceptance |
| --- | --- | --- |
| Three-kind catalog, parity inventory, qualified native adapters | C04 registry; C06 drivers/runtime; shared packages/contracts; K06/K07/K08 | AG-103–107; SP-101/102; REQ-045–047/055/059 |
| Scope/profile/approval/lifetime and native mapping | C03 projects; C09 storage; C11 trusted controls; K03/K04/K05 | AG-102; SP-102; REQ-048–051 |
| Task/session/turn lifecycle and events | C05 runs; C06 adapters; C09 ledger; K05–K08 | AG-102/103/108; REQ-052/058 |
| Context, results and artifacts | C07 context; C08 artifacts; C09 storage; C10 MCP; K09–K11/K14 | AG-103–108/110; SP-105; REQ-053–055/060 |
| Native file/report READ | C07 primitives, C03 grants, C04/C10 projection, C08/C09 evidence, C11 roots; K11 | AG-103-FS; REQ-003/008/009/013/024/053/055/059 |
| Admin UX, retirement and always-on | C01/C11, C02/bootstrap, C03/C05/C06/C09, actual legacy consumers | AG-109-A/B/C, AG-110; SP-102/105; REQ-002/014/015/026/037–044/056/057/059 |
| Agent teams, scoped communication and protocol execution | C05 primary; C03/C04/C06–C11; K05–K11 | AG-103/108/109/110; REQ-061 |
| Review/evaluation/notification/decision | C05/C09 transitions; C10 delivery; C03 authority; C11 presentation | AG-103/109/110; REQ-062 |
| SERVICE endpoint, protected credential and remote outcomes | Existing C03–C11 plus K13/K14; hosted code belongs to iworkhere | SP-101–106; REQ-027–036/050/051/060; A01–A10 |

Use existing owner files when the reconciled local implementation already has
the capability. manifest.txt names the allowed future owner areas; each bounded
implementation task resolves exact files and tests after source verification.
Allocate the next additive ledger migration from the reconciled actual version,
not the obsolete planned number 20. Preserve old registrations, grants, runs,
artifacts and audit history, and qualify failed-migration rollback/downgrade refusal.
No application implementation, installed-state migration or deployment is performed
by this architectural amendment.

## Historical v0.3.0 baseline

> Historical published baseline: v0.3.0 - first MVP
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
> The public repository offers source-built and npm Windows distribution. Install the scoped @dailephd/my-centcom package and load the generated unpacked Chrome extension.
> See docs/releases/v0.3.0.md for the supported contract and evidence limits.

## Current minimum implementation map — v0.4.0 release (SW-116 evidence retained)

v0.4.0 was published on 2026-11-28 (GitHub Release and Windows npm distribution; main release merge `28bd1d1`). This map describes that source/release baseline. The 2026-11-30 amendment above separates reported local work and planned v0.5.0 COMMAND/AGENT and v0.6.0 SERVICE.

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
- **Document revision:** 2026-12-02 (collaboration/review amendment; historical evidence preserved).
- **Historical v0.2.0 implementation status (see current v0.3.0 note above):** Shared contract authority implemented in `packages/contracts/` with Zod runtime schemas and verified tests (M02). A v0.2.0 walking skeleton (M03/M04) is implemented on `feature/v0.2.0` in `apps/daemon/`, `apps/extension/` and `tests/` using a fixture authorizer, an in-memory coordinator and a deterministic fake driver; see "Implemented v0.2.0 status" below. Original design sections retain target contracts; current implemented minimum slices are summarized above. v0.2.0 is integrated (PR #2 merged into `release/v0.2.0` at 819285d8; PR #1 merged into private main at 55520f5a) and later published retrospectively; SW-020/SW-021 tests are local evidence, not hosted CI or independent review.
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
- Accept authorized instructions primarily through ChatGPT MCP; preserve
  historical browser relay until qualified retirement.
- Dispatch work to managed CLI processes and observe structured outcomes.
- Retrieve bounded local files and Git observations for project review.
- Collect final responses and generated reports without manual path hunting.
- Maintain durable runs, events, evidence references, and selected shipments.
- Expose only reviewed eligible operations to the account-gated MCP gateway.

ChatGPT retains responsibility for planning and analysis. CLI agents retain
responsibility for reasoning and coding. Git and the filesystem retain authority
for actual repository and file contents. my-centcom must distinguish observed
facts from model-produced statements and test verdicts.

### Integration lanes and planned supersession

Primary target: native ChatGPT MCP with real account/transport capability and
current local authority. The existing chat is the planner; extension is admin.
A cloud tool cannot be assumed to reach localhost.

Historical compatibility lane: browser capture/paste, dispatch and unsent
composer return in earlier releases. Retain supported consumers until
AG-109-C replacement/retirement acceptance; no permanent second primary
workflow or automatic submission. Preserve historical evidence and shared
security, not obsolete code after retirement. Neither lane grants hidden
chat state or private browser credentials.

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

| ADR-013 | Versioned SERVICE registration and typed non-process execution evidence | Add a discriminated internal SERVICE branch; do not weaken COMMAND/AGENT V1 executable constraints, fabricate CLI receipts or fork the gateway. |
| ADR-014 | Finite approved HTTPS network ACTION and protected machine credential; authority amended 2026-11-30 | Reviewed fixed endpoint, scoped durable grant and selected approval policy under ADR-020, audited egress, DPAPI credential and server-side verifier; no generic HTTP. |
| ADR-015 | Remote aggregate DTO and immutable service evidence | iworkhere owns query/model semantics; my-centcom validates pinned data contracts, stores bounded remote provenance and reauthorizes each result page. |
| ADR-019 | Three surfaces, common typed capability envelope | Preserve kind-specific native contracts and one registry/gateway/UI; compatible additive MCP evolution. |
| ADR-020 | Scope, approval and lifetime are independent | Qualified Inspect/Development/Full access profiles, 12h default and revocable Never grants across all three surfaces. |
| ADR-021 | Complete version-qualified native interfaces | Inventory all commands/inputs/artifacts and documented APIs; preserve ecosystem responsibilities without package-side manifests. |
| ADR-022 | One durable job/session/artifact lifecycle | Reuse coordinator/ledger, explicit concurrency and uncertainty, immutable evidence and truthful native verdicts. |

Historical initial design note: source layout, Node.js version, Chrome behavior,
Codex/Claude CLI features and remote MCP path were M00/M01 feasibility questions.
Published v0.3.0 source and evidence supersede those initial unknowns only for
the specific capabilities actually verified; Claude and native ChatGPT MCP
remain independently unqualified.

## v0.4.0 released implementation — bounded extension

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

### C01 — Shared browser integration

The AG-109 admin target supersedes routine browser relay after qualified
retirement. The following capture-specific obligations apply to existing
supported historical consumers until then.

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
  identity, independent instances, team/tasks, protocol/message routing,
  resource leases, review/decision, run state machine, dispatch intent,
  cancellation and reconciliation.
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
  native permission controls only through the explicitly qualified ADR-020 profile;
  never silently broaden authority; bounded output and process-tree cleanup.
- **Tests:** CLI conformance on real Windows binaries, invalid frames,
  unapproved tool permission requests, crash, cancellation and timeout.

A session **observed** via hooks is not automatically a session that my-centcom
can send prompts into. `MANAGED` and `OBSERVED` are distinct capability states.

### C07 — Project context and Git service

- **Owner:** `apps/daemon/src/context/`.
- **Owns:** bounded directory listing, file discovery, literal text search,
  metadata, line/page reads, Git and canonical root/handle evidence. AG-103-FS
  reuses local read primitives for separately authorized remote callers.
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
  team/task/session relationships, message delivery and review records,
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

- **Owner:** existing shared Chrome/Firefox sidebar; four sections under
  AG-109. No second dashboard.
- **Owns:** departures, approvals, arrivals, progress, plugin status and
  artifact previews, team activity, recommendation and next decision; displays
  process outcome separately from validation and notification.
- **Does not own:** durable truth, file policy, run transitions, CLI semantics.
- **Outputs:** explicit user selection or approval, never a forged proof of
  successful ChatGPT submission.
- **Tests:** denied operation visible, return exclusion honored, missing service
  visible, process exit code zero not shown as verified implementation PASS.


## v0.4.1 cross-browser contract — local implementation reported; acceptance incomplete

User-directed allocation, 2026-11-29: Windows Chrome + Firefox desktop
compatibility. REQ-037–044; ADR-016–018; FX-101–106 remain. The 2026-11-30
roadmap supersedes its former prerequisite over later native MCP work.
One shared extension core, one daemon, one ledger, one C10 gateway/tunnel/
OAuth issuer. Preserve C01–C11, K01–K14 (K13/K14 SERVICE remain planned),
M00–M16, COMMAND/AGENT behavior and all eight MCP tools. No new plugin kind,
dashboard, service implementation, Claude adapter, mobile or non-Windows
support in this increment.

### ADR-016 — browser adapters, common security and UX

C01/C11 own a thin typed browser port with explicit Chrome and Firefox
implementations. Keep one shared capture/preview/paste/approval/result UI,
diagnostics, polling, reconnect, run orchestration and insertion policy.
Separate MV3 manifests/build outputs: Chrome retains side_panel,
service_worker and key-derived ID; Firefox uses sidebar_action
(open_at_install false), nonpersistent background.scripts and
browser_specific_settings.gecko with a stable reviewed add-on ID.
Use top-level listeners and normalize Promise/callback/error, injection
results, sender validation and sidebar/window association. Preserve activeTab
and explicit toolbar gesture; opening sidebar alone does not authorize
capture. Only https://chatgpt.com is a production capture origin. No broad
host permissions, persistent page capture, startup sidebar or duplicated UI.
Require Firefox's actual documentId/documentIds API; choose strict_min_version
at least 140 and high enough for all required APIs based on FX-101 probes.
No fabricated document IDs or frame-only fallback. Verify active tab/window,
top frame, exact URL/origin, browser document ID, isolated-world nonce,
capture digest and immutable return identity. Retain nonce/URL checks inside
insertion, refuse stale or navigation-raced documents, nonempty drafts and
unsupported editors, and require exact readback. Context loss invalidates
transient selection/approval handles; recover durable history from daemon
and rebind return only by existing explicit policy. Never auto-submit or
replay mutations.

### ADR-017 — native identity and independent browser enrollment

Keep Chrome HostConfigV1, existing key-derived ID, manifest/launcher/HKCU
registration and existing ledger rows compatible. Add a strict versioned
Firefox host config: browser discriminator, stable Gecko add-on ID, exact
enrolled moz-extension://UUID origin, pinned native manifest/launcher/
runtime identities, DPAPI CurrentUser installation secret and config MAC.
Gecko ID is not profile UUID. One selected Firefox profile per Windows
installation in v0.4.1; another profile or UUID change requires attended
local enrollment/repair. Trusted setup obtains exact runtime origin from
the actual installed add-on, with local confirmation/profile selection;
CONNECT cannot supply or replace identity, and a web caller cannot enroll.
Validate Firefox browser-supplied native manifest path and add-on ID against
reviewed config. Native host manifest allows exactly that add-on ID.
Browser-side sender validation requires runtime ID, exact own sidebar
URL/origin and top-level context; missing required evidence refuses.
Keep native framing/bounds and PING/CONNECT semantics, no generic shell
or arbitrary paths/commands. Firefox registry:
HKCU\Software\Mozilla\NativeMessagingHosts\com.my_centcom.bridge.
Separate Firefox manifest, launcher and protected config from Chrome;
verify Firefox executable launcher requirements during FX-101.
Firefox uses allowed_extensions; Chrome uses allowed_origins. Do not
overwrite or remove the other browser's registration.

C02/C03/C09: extend exact origin grammar for canonical enrolled Firefox
UUIDs, then require exact ledger principal/origin match and bearer.
CORS only approved exact origin, never wildcard or Origin:null. Probe actual
Firefox privileged loopback fetch Origin and sender metadata; if existing
origin+bearer contract cannot be satisfied, BLOCKED to Planner rather than
relax authentication or spoof Origin. Separate browser principals and
short-lived memory-only bearers; new Firefox grants start unissued; never
clone Chrome grants, tokens, approvals or identity. Keep DPAPI/HMAC, rotation,
expiry/revocation, audit and denial; never log secret or bearer. Both
browsers use one daemon/data root concurrently, no cross-principal run
approval or composer binding. Preserve existing project registration and
history subject to principal/disclosure policy. Remote OAuth grants remain
separate. The GitHub baseline is schema 19; local schema 20 is reported. Reconcile
the actual schema before allocating any further additive
migration needs Planner adjudication, backup, rollback and compatibility
tests; SERVICE uses the next verified migration, not a reserved schema number.

### ADR-018 — lifecycle, Windows setup and distribution

Firefox Windows native messaging may terminate the native-host Job object
and descendants when the connection closes. Chrome's existing ShellExecute/
Start-Process path does not establish Firefox daemon survival. Baseline:
Firefox connects to independently started verified daemon. Add trusted
local silent start command via existing bounded startup owner. If stopped,
Firefox returns clear offline/start instruction. No second daemon/service/
scheduled task. Optional automatic Firefox cold-start only with separately
qualified native launch mechanism that preserves Windows containment,
no inherited pipes, single startup lock/runtime record, no unexpected GUI
and daemon survival after Firefox/native-host exit. No containment bypass,
unreviewed launcher or mock-based acceptance. Chrome on-demand startup
unchanged. Test simultaneous connections, eviction, disconnect, restart,
single-instance startup and no mutation replay.

Extend existing plan/install/update/status/selftest/diagnose/uninstall
with explicit browser targets chrome/firefox/both where meaningful; default
Chrome behavior compatible. Trusted local start is not a model-facing tool.
Attended explicit browser consent for registration/enrollment/repair.
Per-browser uninstall revokes only its installation and removes only owned
registry/artifacts; preserve other browser config/grants and shared ledger.
No automatic browser launch or profile edits. Separate target build outputs
and fingerprints; preserve Chrome version_name stamp, Firefox immutable
packaged build metadata (do not assume version_name support).
Verify source/package/installed/physically loaded identity independently.
Use project-local pinned tools and caches, same Windows npm release process.

Firefox production distribution requires Mozilla-signed XPI on ordinary
Firefox Release. Plan unlisted/self-distributed signing, separately
authorized signing/submission/distribution, no signing secret in repository
or diagnostics; no disabling signature enforcement. Temporary loading is
development-only, never persistent acceptance. Pin web-ext tooling and
candidate build provenance; verify actual data-collection/transmission
declarations and privacy/consent policy before AMO submission, including
local ChatGPT text/return handling; no unsupported 'none' claim.
Physical signed installation and restart are release gates. No auto AMO
submission, publication or Chrome distribution change.

### Evidence boundary and references

Mozilla design inputs reviewed 2026-11-29:
- https://developer.mozilla.org/en-US/docs/Mozilla/Add-ons/WebExtensions/Native_messaging
- https://developer.mozilla.org/en-US/docs/Mozilla/Add-ons/WebExtensions/Native_manifests
- https://developer.mozilla.org/en-US/docs/Mozilla/Add-ons/WebExtensions/manifest.json/background
- https://developer.mozilla.org/en-US/docs/Mozilla/Add-ons/WebExtensions/API/sidebarAction
- https://developer.mozilla.org/en-US/docs/Mozilla/Add-ons/WebExtensions/Work_with_documentId
- https://extensionworkshop.com/documentation/publish/signing-and-distribution-overview/
- https://extensionworkshop.com/documentation/develop/firefox-builtin-data-consent/

These are design inputs, not runtime evidence. Preserve NOT_ISOLATED,
production TEST disabled, separate APPLY/COMMIT and all v0.4.0 limitations.
Frontend Observer extension-target limitation remains; engine-only or mocked
tests cannot substitute for physical Firefox/Chrome extension acceptance.
Existing MCP catalog HTTP 429 is unresolved independently, not Firefox
evidence. See ROADMAP.md FX-101–FX-106 / F01–F08.

## Planned v0.6.0 — reusable SERVICE plugins (NOT IMPLEMENTED; authority amended)

**Version allocation (2026-11-30):** v0.6.0 follows the qualified COMMAND/AGENT
development foundation. The former v0.5.0 SERVICE assignment and blanket Firefox
release prerequisite are superseded. SP-101/SP-102 contract and fixture work can
follow AG-102/103 prerequisites; hosted rollout uses SP-103–105. M09 remains the
independent Claude obligation in AG-108. No service source, credential, deployment,
installation update or migration is asserted by this plan.

**Architecture invariant:** retain C01–C11, M00–M16, K01–K12 and the existing
eight compatible C10 V1 model-facing MCP tools (`catalog`, `read_documentation`,
`check_read_access`, `run_read`, `run_action`, `get_run`, `read_result`,
`cancel_run`). There is NO C12, new gateway, tunnel, OAuth issuer, local
database or standalone UI. Registered SERVICE operations are reviewed catalog
DATA, not dynamically generated MCP tools. ADR-019 permits reviewed additive
session/artifact interfaces when needed. `check_read_access` remains a
CLI READ/CALLER_TOKEN/NOT_ISOLATED preflight, not SERVICE authorization.

### Service registration, identity and catalog (REQ-027/028; ADR-013)

Do NOT expand `PluginManifestV1Schema` / `PluginOperationV1Schema` to accept
a fake executable, cwd or process policy. Preserve `PluginKindSchema`'s
existing executable V1 meanings (`command`, `agent`),
`InstalledCliRegistrationSchema` and `TrustedInstalledCliScopeSchema`.
A new strict `ServicePluginRegistrationV1Schema` is paired with an internal
discriminated `RegisteredPluginKind` = `command | agent | service` and one
common read-only registry/catalog projection. Migration may add SERVICE rows
but must never transform old CLI records. All unknown security-bearing fields
and unsupported transport/auth profiles are rejected.

Planned initial reviewed SERVICE registration: kind=service;
`toolId=plugin.iworkhere-reporting`; projectId resolved from the ACTUAL approved
C03 project registry (do not invent one); internal registration version 1.0.0;
`origin=https://iworkhere-reporting.vercel.app`; method POST; path
`/api/centcom/report`; port 443; transport `https-json-bearer-v1`;
`credentialRef=iworkhere-reporting` plus monotonically increasing revision.
Initially `REGISTERED`, `NOT_VERIFIED`, `enabled=false`. State progresses via
distinct trusted REVIEW, current endpoint/contract/credential QUALIFICATION
(fixture versus live graded separately), and explicit enablement. A mere
manifest or catalog appearance never grants remote execution.

Operation `op.iworkhere.observability-report` has a strict input with ONLY
`range` in {24h, 7d, 30d, 90d, 180d, 1y, all}; trusted mapping creates
`{"schemaVersion":1,"range":"7d"}` for the chosen value. Registration pins
the response contract (`iworkhere.reporting.v1`), reviewed schema/semantic
manifest digest, input/output schema digests, docs identity, endpoint policy,
request mapping, credential slot/revision and limits. All registration
fingerprints use schema-validated canonical deterministic UTF-8 serialization
and SHA-256; reject duplicate JSON keys, noncanonical forms and unapproved
fields. Exclude secret bytes and volatile timestamps from stable identities.
A change in origin/path/method/request mapping/contract/policy/credential
revision invalidates qualification and prior grants. A future conforming
SERVICE registration requires new reviewed data, NOT vendor-specific core code.

Service operation declaration:
- `effectClass=external_network`; `remoteEffect=read_only` is domain metadata,
  NOT an exemption from ACTION consent.
- Deadline 30,000 ms covering response, body <=512 UTF-8 bytes, accepted
  response <=24,576 UTF-8 bytes, whole immutable service return <=32,768 bytes;
  preserve the public gateway's 65,536-byte transport envelope.
- Common catalog `effects=["external_network"]` and `permissionRequired=true`.
  The catalog `installedVersion` is the locally reviewed integration
  registration version for SERVICE, not a remote binary or website version;
  `identityPinned` means endpoint/policy/DTO pinning. Any new catalog fields
  (`pluginKind` or remote read-only metadata) must be optional V1 additions,
  with byte-compatible old COMMAND/AGENT projection.

### C03 grants, local consent and effect classification (REQ-029; ADR-014)

Create a distinct `ServiceNetworkGrantV1` within existing C03/C09 grant/audit
ownership; never call `installedCliAuthority` with a SERVICE or create a fake
`TrustedInstalledCliScope`. Bind principal ID, OAuth epoch, approved project,
tool/operation, `external_network`/`read_only`, registration and qualification
digests, response-contract and egress-policy digests, credential slot/revision,
issue/expiry time, and the warning version `service-network-read-v1`.
ADR-020 supersedes the original temporary-only policy: duration defaults to
12 hours with 1h/4h/12h/24h/7d/Never choices. Persist standing scopes under the
selected approval policy; Never remains revocable and identity-bound. Ask-each-time
uses a single-use exact ACTION confirmation expiring within 120 seconds or any
earlier grant expiry. Other policies admit matching calls under standing authority.
Caller/model-supplied approval flags are never accepted.

C10 verifies actual OAuth `centcom:run_action`. The trusted local C11/Chrome
authority records a scoped grant and, when the selected policy requires it, an
exact normalized argument/run fingerprint confirmation; remote/model arguments
cannot provide or mint approval proof. Recheck epoch,
all consent identities, qualification, expiry, revocation, ledger audit
integrity and execution fingerprint during admission, reservation, immediately
before egress and for EACH disclosure page. Catalog/documentation grants are
separate from service execution grants. Credential rotation invalidates
qualification and all earlier service grants. No arbitrary request URLs, SQL,
headers, JSON bodies or network access are model-selectable.

### C05/C06 invocation and truthful lifecycle (REQ-030/032)

The existing `AuthorizedInvocationSchema`, `ExecutionDriverPort`,
`runExecutor.ts` and `run_launches/run_outcomes` model local processes:
cwd, security tier, executable digest, exit and supervision. Keep those
contracts unchanged for COMMAND and AGENT. Introduce the sibling
`AuthorizedServiceInvocationV1` containing run, authenticated principal,
project/tool/operation, canonical arguments and digest, request fingerprint,
grant ID, registration/qualification/policy/contract digests, credential
revision, request-body digest and deadline. No executable, cwd, process ID,
CALLER_TOKEN or Git baseline.

One bounded SERVICE dispatcher in C05 reuses the existing
`DurableIntentCoordinator`, all eleven lifecycle states and the C09 single
writer. BEFORE any network socket, transactionally commit a unique
`service_egress` receipt (runId PK) together with QUEUED->STARTING. A retry
with identical request ID/fingerprint returns the same run; a mismatched
payload is refused. STARTING means egress intent committed, not delivery;
RUNNING means HTTP underway, not provider acceptance. No network request
before durable authority/audit. No retry of SERVICE POST after timeout,
uncertain send, restart or cancellation.

Typed SERVICE outcomes are distinct from process outcome:
`RESPONSE_VALIDATED`, `DEFINITE_PRE_EGRESS_REFUSAL`,
`TRANSPORT_FAILURE`, `TIMEOUT_UNCERTAIN`,
`CANCEL_UNCERTAIN` and `UNKNOWN_REMOTE_OUTCOME`. The receipt records
attempt/response digests, HTTP status when known, bytes, local receivedAt,
server observedAt when validated, contract/policy identities and sanitized
failure codes. Definite pre-egress denial -> FAILED or CANCELLED as proven;
an unconfirmed network send/timeout/restart -> UNKNOWN; cancellation may
abort the client connection but cannot prove remote non-execution. A
validated complete report -> COMPLETED, not independent proof the analytics
or downstream business interpretation is scientifically correct. Do not
record imaginary stdout, process exit, tree termination or OS isolation.

### C09 additive schema and C08 service result (REQ-032/033; ADR-015)

The checked GitHub baseline has `LEDGER_SCHEMA_VERSION=19`; later local schema
20 is reported. Reconcile actual source and installed database, then allocate
the next additive migration without rewriting old tables or rows:
`service_registrations`, `service_qualifications`,
`service_grant_scopes` (FK existing grant), `service_egress` (FK run_intents,
one row per run), `service_outcomes` and `service_result_snapshots`
(immutable sealed validated whole result with content SHA-256). Preserve
existing run intents/events, approval challenges, CLI run launches/outcomes,
return snapshots, historical audit and SQLite integrity. Existing C09
single-writer transactions and immutable result ownership remain sole
authority. Validate backward read/restart, migration rollback on failure and
truthful downgrade refusal; take an attended verified pre-update backup
before any installed schema migration. Never silently downgrade new records.

C06 submits a bounded HTTPS response to C08 K14 for strict contract admission;
C08 approves ONE complete response snapshot; C09 durably seals/persists
it. Invalid, oversized, unknown-schema or partial responses yield no
successful report. `read_result` exposes the SAME public V1 pagination
behavior using all pages and full-text digest; page size <=4,096
characters, with `nextCursor` only while bytes remain. Revalidate principal,
grant, version/credential identity, tampering and disclosure authority on
EACH page; bind cursor to run, digest, offset and authenticated principal.
Existing gateway provenance may truthfully have projectId, contentSha256,
freshness=NOT_VERIFIED and omit file/CLI/Git-specific attributes. Add an
OPTIONAL strict bounded `serviceProvenance` on the existing V1 result only if
necessary: reviewed origin/method identity, contract and response digest,
response bytes, provider observation and local receipt UTC. Never fake file
paths, index IDs, binary evidence or `CURRENT` Git freshness for HTTPS.

### C06 finite HTTPS and protected credential (REQ-030/031)

Use one generic finite Node HTTPS driver, NOT process spawn, an MCP federation
proxy or a tool-specific iworkhere client. Only exactly reviewed public DNS
hostnames on port 443, exact method/path, no query/fragment/userinfo/IP
literal, redirects or user-controlled Host/proxy/headers. Normal TLS chain and
hostname validation; reject local/private/link-local/multicast/metadata and
IPv4-mapped IPv6 DNS results. Connect to a validated resolved public IP
while preserving reviewed TLS SNI/hostname verification to prevent DNS
rebinding. Reject redirect 3xx rather than forwarding the credential.
Stream/bound body and apply the entire 30s deadline, strict UTF-8,
duplicate-key rejection, HTTP 200 and reviewed JSON content type. Use
sanitized error codes; do not retain raw failed response bodies. First
version SERVICE operations have NO automatic retry.

For iworkhere create one dedicated 32-byte CSPRNG secret, encoded as
base64url bearer; store it only in CurrentUser-DPAPI protected
`.switchyard-data/keys/service-iworkhere-reporting.dpapi` through existing
C09 secret ownership. No secret in SQLite plain rows, tracked source, Git,
model-visible data, diagnostics, argv, child environment or output. The
hosted reporting server stores only a protected SHA-256 verifier digest and
key ID, checked at constant time after strict token parsing; auth MUST occur
before any database/query access. Reviewed wire headers only:
`Authorization: Bearer <secret>`, `X-Centcom-Key-Id`,
`Content-Type: application/json`, `Accept: application/json` and
`Cache-Control: no-store`. A second verifier slot enables controlled
rotation, but revision changes revoke previous qualification/grants.
DPAPI protects at rest against copied blobs, NOT malware under the same
Windows user; do not claim OS isolation.

### iworkhere hosted contract and ownership (REQ-033/034/036)

Existing iworkhere.space v0.4.4 owns hosted database and reporting:
`reporting/src/lib/observability.server.ts` `observe()`,
`dashboard/src/lib/reportingModel.ts` `validateReportingResponse()`,
`dashboard/src/lib/reportingQuery.ts`, `range.ts` and restricted
`observability_reporting` Neon role. A separately delivered private reporting
subapplication increment (proposed `0.1.1` from current `0.1.0`) will add
`POST /api/centcom/report` and machine auth inside the SAME reporting Vercel
deployment. It delegates to existing `observe()`, not duplicated SQL.
The current legacy `/mcp` with Stytch Live OAuth, website telemetry,
protected dashboard and public utility roadmap remain unchanged until
separate retirement authorization.

Request JSON is strictly `{"schemaVersion":1,"range":"7d"}` with seven
allowed ranges; response is iworkhere's existing `ReportingResponse` v1
(up to 24,576 bytes, top-ten ranked tools/routes). The reporting owner
validates and serializes the authoritative DTO; it exports a release-linked
reviewed declarative schema/semantic manifest plus positive/negative
parity vectors, pinned by SHA-256 in my-centcom. The generic driver locally
enforces strict structure/positive fields, requested range, UTC server
time/window, size, required limitations/health/omissions according to that
artifact. Do not infer that a generic schema checker proves every
server-domain semantic rule. Malformed, stale, unexpected-field or
range-inconsistent responses fail closed.

Preserve interpretation: counts are EVENTS not unique users; source can be
raw or daily + incomplete current UTC day; typical daily p75 is NOT full
range p75; historical tool opens may include duplicates; missing health
is insufficient evidence, not healthy/zero activity; limitations and
omitted rankings remain visible. No raw diagnostic/support/user records,
SQL, private revenue or fabricated zeros move through my-centcom.
Site ingestion, hosted Neon reporting and dashboard remain functional
when the PC is off; only the my-centcom ChatGPT path requires the local
daemon/tunnel.

### Existing owners and implementation file contract

| Owner | Scoped planned files (NOT IMPLEMENTED) |
| --- | --- |
| Shared contracts | `packages/contracts/src/servicePlugin.ts` [NEW], existing `index.ts` exports; `gateway.ts` optional-compatible result metadata only; preserve executable-specific `plugin.ts`/`invocation.ts` semantics. |
| C03 | `apps/daemon/src/projects/serviceAuthority.ts` [NEW]; existing principal/grant/audit and local confirmation owners, not `installedCliAuthority.ts`. |
| C04 | `apps/daemon/src/plugins/registry/serviceRegistration.ts` [NEW]; catalog and operation projection adapters, not another registry. |
| C05 | `apps/daemon/src/runs/remoteOperationExecution.ts` [NEW kind dispatcher or equivalent], existing `remoteCliExecution.ts` CLI delegate, `durableIntentCoordinator.ts` and lifecycle owner. |
| C06 | `apps/daemon/src/plugins/drivers/finiteHttpsServiceDriver.ts` [NEW]; no subprocess or process-host changes. |
| C08 | `apps/daemon/src/artifacts/serviceReturnSnapshots.ts` [NEW or narrow existing return owner]; remote immutable result, not local-file candidate. |
| C09 | `apps/daemon/src/storage/sqliteLedger.ts` migration and typed methods; `protectedSecrets.ts` existing DPAPI. |
| C02/C10 | Existing `transports/http/gatewayRoutes.ts` and `transports/mcp/gatewayServer.ts`; preserve eight-tool V1 compatibility and ADR-019 evolution. |
| C01/C11 | Existing sidepanel `main.ts` / `index.html`, worker only when required; one simple UI. |
| Tests | `packages/contracts/tests/servicePlugin.test.ts`, `tests/contracts/sp101-service-*.test.mjs`, `tests/contracts/sp102-service-*.test.mjs`, `tests/fixtures/sp102-service-registrations.json`, `tests/fixtures/sp102-second-service.json`, `tests/vertical/sp105-service-existing-chat.probe.mjs`. |

This architecture is a PLANNED future increment, not implementation
acceptance. Inspect the exact local branch, installed daemon/schema and
AG-102/103 contract prerequisites before SP-101/SP-102; Firefox deferral does
not waive any SERVICE qualification or block independent contract work.

## Common plugin contract

The two currently implemented executable plugin kinds share a common execution interface (SERVICE is a separately planned v0.6.0 kind defined above):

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

| K13 (planned v0.6.0) | C06 finite HTTPS driver -> reviewed remote service | Single fixed authenticated HTTPS POST after committed service egress and current C03 ACTION authority | Pinned origin/method/path, contract/credential revision, request digest and run | No unsafe DNS/private destination, redirect, TLS/size/time escape, duplicate send or automatic uncertain retry. |
| K14 (planned v0.6.0) | C06 validated remote response -> C08 service-result admission | Bounded full response and typed HTTPS evidence | Result/contract SHA-256, response bytes, server/local UTC times and run | Validate full DTO before immutable C09 storage; no fake process/file/Git provenance; each C10 result page reauthorizes. |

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
