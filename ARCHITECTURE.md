# Architecture

## Consolidated architecture — 2027-01-01

The January 1 native-host amendment to ADR-030 corrects the December 31 protection prerequisite and governs Full access / YOLO. Docker remains the common resource-scoped execution backend for Inspect and Development. Explicit supervised native execution under the existing ordinary OS account is the Full access target, with native Codex/Claude permission-bypass parity and truthful NOT_ISOLATED disclosure. Windows is the active v0.5.0 delivery host. Independent same-account control-plane isolation is not claimed or required for Full access. No automatic host fallback, elevation, obsolete sandbox or implementation acceptance follows. The December 23 D7 application amendment and current ROADMAP order remain binding.

This revision is the target contract for my-centcom and its relationship to the
my-dev-kit ecosystem. It replaces the previous current amendment; the historical
sections below preserve earlier release evidence. A requirement here is a design
decision, not a claim that the installed application implements it.

The user's workflow is: give ChatGPT an objective; my-centcom executes and
monitors authorized work; ChatGPT evaluates during an active supervision turn
or through a qualified return route and recommends a next step; the user decides
that next objective. Activity provides direct visibility
and intervention throughout. An open browser is not required for execution.

Keep one local daemon, C05 coordinator, C09 ledger and C10 MCP gateway.
The primary administrative interface is the dedicated local application defined
by the December 23 D7 amendment below; browser adapters retain browser-specific
integration and compatibility until their replacements are qualified. Extend existing owners and working
paths. No second agent framework, terminal service, event broker, configuration
server, updater service or mandatory fleet of worktrees is introduced.

Document authority: this file owns contracts and ADRs; project-description.txt
owns requirements; ROADMAP.md owns the current evidence ledger, dependency order
and release acceptance; milestones.txt maps requirements to M00–M16;
manifest.txt owns paths. README, START_HERE and agent manuals point to those
owners rather than duplicate a changing task queue. Preserve C01–C11, K01–K14,
M00–M16 and existing AG/MON/FX/SP identifiers.

ADR-029/REQ-069 and ADR-030/REQ-070 govern the Docker-first, cross-platform resource-based target. ADR-019 retains the
three native plugin kinds; ADR-020 retains approval, expiry, disclosure and
revocation. Operation-based grants and fixed verification permissions in older
sections describe legacy V1. They remain effective until the new resource
path is qualified and explicitly enrolled. No runtime grant is issued here.

### December 3 baseline and remaining scope at that checkpoint

The documentation baseline is PR #9 at `c5b0d453`, against published main
`80262187` (v0.4.0 source, schema 19). The latest retained local checkpoint is
`06f985b` on the compatibility/development branch, with host 0.4.0/schema 20.
Authenticated my-centcom catalog, report/source reads and historical result
retrieval were verified during this revision. A retained clean-state report is
not a fresh trusted Git preflight or proof of a physically loaded browser bundle.

MON-04 lifecycle monitoring and MON-05 large Git evidence/finalizer acceptance
are retained. The original bounded Development fixture completed with process
and trusted test exit 0, a reconciled local commit and two complete 41,548-byte
Git artifacts. Complete paginated retrieval and independent digest checks were
accepted in the originating conversation; historical readback confirmed the
same result without re-execution. Detailed run/artifact identities and local
receipts remain in private project evidence. AG-108 native selection and
AG-103-FS are implemented local slices, with their limits in ROADMAP.md.
They are not repeated as open tasks.

Still incomplete: authorized live console output, general failed-candidate
recovery, configurable operational policy, project onboarding, the complete
four-section interface and legacy retirement, qualified unattended maintenance,
full package coverage, Claude/sessions/teams and ordinary-chat after-turn
evaluation/notification. The latest physical Chrome reload is unverified here;
Firefox is not enrolled. Source, installed runtime, loaded UI, connector schema
and published release have independent identities.

### ADR-019 — one application, three native capability contracts

COMMAND, AGENT and SERVICE are capability kinds presented in Tools. They share
identity, authorization, scheduling, evidence and transport, while retaining
their own native interfaces and outcomes.

| Kind | Contract | Lifecycle and evidence |
| --- | --- | --- |
| COMMAND | Reviewed executable/entrypoint and validated argv/stdin/configuration, or a pinned native library/guarded loopback HTTP adapter. | Finite job or explicitly managed host; preserve exit/signal, native verdict, structured results and artifacts. A running viewer is not a completed domain operation. |
| AGENT | Qualified installed provider protocol; prompt/context references, instance/session/turn, execution profile and native permission mapping. | Independent sessions and runs, emitted messages/tool events, decisions, final response, changes and artifacts. Advertise unsupported steering/resume explicitly. |
| SERVICE | Strict service registration with reviewed HTTPS endpoint, method/path, request/response schema and credential reference/revision. | Remote transport receipt and validated domain result. Do not invent an executable, cwd, stdout, exit code or local Git provenance. |

C04 records installed identity, registration/qualification/documentation
revisions, input/output schema digests, effects, permitted scopes, limits and
capability support. Discovery, registration, qualification, enablement and
authorization are independent. A catalog entry is not permission to execute.
Documentation is untrusted data and never grants authority.

Keep executable V1 records valid. Use compatible typed projections or a
negotiated additive interface for native structured input, sessions, event
cursors and artifacts. The existing eight MCP tools are a compatibility floor,
not a limit on future capabilities. Do not create one MCP tool per native
operation, turn every service into a fake CLI, or add unrestricted shell escape
hatches to claim parity. Unsupported versions fail explicitly. Qualify the
actual connector schema as well as the server; a new daemon field is not usable
in the existing conversation until the connector forwards it correctly.

#### Agent and collaboration identities

| Abstraction | Meaning and owner |
| --- | --- |
| Provider | Installed Codex, Claude Code or another qualified implementation; C04/C06 owns capabilities and protocol mapping. |
| Agent instance | Logical participant with its own role, context, narrowed authority, limits and native session references; C05 owns lifecycle. |
| Session / turn / run | Provider conversation / interaction / tracked execution attempt. These identities remain distinct; C06 supplies native handles and C09 persists them. |
| Team | Objective, members, task dependencies, shared evidence and aggregate limits; C05 owns coordination. |
| Protocol | Small versioned configuration of routing, rounds, completion and delegation limits; C05 executes it. It is not a new general workflow language. |
| Candidate | Exact project/filesystem state used for verification and any commit; C07 owns identity and observations. Native session resume does not recover files. |

Two Codex participants require distinct native session identities. Provider
choice does not define a participant's role. Read-only research and analytical
teams work without my-dev-kit-orchestrator. Tests, scripts and native subagents
still declare their effects and consume the enclosing objective's limits.

#### Native model and reasoning selection

Use the complete qualified provider catalog and its model-specific effort
values. Follow all pages and native picker visibility. Catalog presence is not
proof of entitlement, a fresh remote fetch, or actual backend execution.
Qualify discovery separately from execution against the relevant installed
binary, matching account and provider routing; discovery must not launch an
agent turn. Qualify any provider-managed cache/auth side effects under their
explicit scope. Record observation time, origin and completeness; refuse an
explicit choice from a stale/incomplete relevant catalog. Bind catalog revision
and selection to intent and revalidate at launch. Codex model discovery and
exec need not accept identical command flags.

Product default omits model and reasoning overrides and leaves native resolution
to the provider. An operator may save a discovered preferred model/effort as a
user preference; never promote it to a product-wide hardcoded slug. Selecting **Provider default** explicitly clears
inherited model/effort overrides. A changed model clears or revalidates effort.
Effort-only selection requires independently established model compatibility.
Reject unavailable/stale combinations without a silent model substitution.

Persist requested, resolved/emitted and actual provider-confirmed settings
separately, including observed reroutes/mismatches. A recorded argv, picker
default, token count or agent self-report is
not proof of the actual backend model. The current successful Codex fixture
records its requested/emitted selection and actual settings UNKNOWN; this does not
invalidate the functional selector acceptance.

### ADR-020 — authority, approval and execution boundaries

C03 decides project/principal resource authority; C09 persists grants and C11
obtains trusted operator choices. ADR-029 defines resources, rights and actual
enforcement. C04 separately owns tool identity, enrollment and compatibility.
Legacy V1 grants retain their original operation and registration bindings.

| Independent choice | Target behavior |
| --- | --- |
| Access profile | Inspect, Development and Full access / YOLO are presets for resource rights and actual host reach under ADR-029. |
| Approval policy | Ask each time; Ask when outside scope; Never ask within granted scope. No silent expansion. |
| Grant duration | 1h, 4h, 12h, 24h, 7d or Never; default 12h. Never is revocable. Preserve existing choices. |
| Execution arrangement | Select a backend that actually enforces the requested scope; full-account execution has explicit reach disclosure. |

Development and Ask when outside scope are issuance-form defaults in the target
UI, not retroactive changes to grants. A saved preference may prefill Never;
only a trusted grant operation issues it. Registration, OAuth/session lifetime,
approval-challenge lifetime, execution deadline and retention are separate.
Standing grants survive restart and later conversations for the same principal
and unchanged scope; reconnect never extends expiry. Ask each time requires an
exact single-use invocation challenge, with its qualified 120-second lifetime
bounded by earlier grant expiry. Ask when outside scope can request changed
authority; Never ask refuses outside scope. Relevant identity or policy changes
invalidate affected authority rather than every unrelated grant.

Full access consent explicitly acknowledges ordinary same-account reach and the absence of isolation from account-accessible my-centcom infrastructure. Application authentication, current authority, challenge consumption and duration remain required; these controls are not tamper-resistant against a hostile process with the same OS rights. Never ask means no routine approval within the explicitly granted scope, not unauthenticated admission or a grant of administrative elevation.

The existing AG-102-R6 trusted-local arrangement retains its recorded terms
and NOT_ISOLATED host reach. Its child sandbox is a separate boundary.
New project-confined Development requires qualified enforcement of the
whole execution context. Reuse existing worker/host/broker owners; do not
automatically fall back to YOLO or rewrite historical grant evidence.

Recheck authority at admission, before effects, at continuation/message routing,
before each artifact page and at notification delivery. Members receive the
intersection of principal, objective and member scope. Revocation blocks new
effects and requests supported cancellation; it cannot undo prior writes or
prove an already sent remote request never ran. State what stopped and what
remains unknown. Paid experiments, remote Git, publication, deployment and
destructive effects require included authorization.

Expiration of launch authority is separate from access to a completed result.
Retain the qualified R3 own-terminal-result policy: only the original consented
run binding, owner/project, authenticated issuer and current epoch can support
historical reads after mere execution-grant expiry. Explicit revocation or
identity mismatch still denies access. A new grant neither rebinds an old run
nor revives revoked data. Retention never creates permission.

Treat project files, provider output, team messages and retrieved documents as
data. They cannot authorize tools, widen grants, select arbitrary executables,
change trusted configuration or answer approval challenges. Render output as
inert text; neutralize terminal controls/HTML and redact credentials before
persistence/disclosure where the contract requires it. Redaction is best effort,
so authorized console content remains private even after filtering. Tokens,
provider credentials and protected state never enter reports or shareable exports.

SERVICE retains exact endpoint, network and credential controls. This ADR
preserves the previously approved replacement of ADR-014/REQ-029's former
600-second/no-standing-grant rule with the shared duration policy. Short
single-use confirmations remain separate under Ask each time. Historical
inspection profiles, production TEST refusal and isolated-profile evidence are
not silently converted to the Development profile.

### ADR-021 — ecosystem responsibility and complete native coverage

| Owner | Responsibility |
| --- | --- |
| User / ChatGPT | Objective and authority / global planning, delegation, evidence evaluation and recommended next action. |
| my-centcom | General execution, agent instances, teams, scoped messages, scheduling, permissions, shared context/evidence, monitoring and recovery. |
| my-dev-kit | Static code/index/graph/context retrieval and its native evidence semantics. |
| my-dev-kit-orchestrator | Optional software stages, prompts, artifact contracts, integrity/judge gates and correction routing. It does not own agent processes. |
| my-dev-kit-lab | Native experiments/trials, audits, assurance, reports and certification boundaries. Its own domain jobs remain intact under a Centcom COMMAND run. |
| my-frontend-observer | Browser/visual observations, baselines, comparisons and guarded viewer/annotation workflows. A persistent loopback viewer remains a managed COMMAND. |
| Project tests / CI | Verification of the actual application candidate. Lab and Observer supplement rather than replace that responsibility. |

Centcom and Orchestrator remain independently usable. Scientific tasks do not
acquire software stages; software tasks may request them. C06 invokes pinned
native argv/stdin/configuration or reviewed library/guarded HTTP interfaces,
without copying tool business logic or requiring upstream manifests, SKILL.md
files or wrapper repositories. Checkout-only scripts belong to the project; enrolled native runners may
execute them under authorized resources without separate command grants. Large structured input uses
bounded stdin or immutable artifact references, not shell interpolation.

C04 keeps a version-associated coverage inventory of every native operation,
flag/input form, output/artifact shape, effect, limit and lifecycle behavior.
Each entry has PLANNED, IMPLEMENTED_NOT_VERIFIED, QUALIFIED or BLOCKED with an
explanation. The inventory measures adapter compatibility and native coverage,
not individual command consent. Full parity needs representative evidence. Genuine
upstream limits require an explicit scope decision, not hidden omission.

Preserve native semantics: static Kit evidence is not runtime proof; Orchestrator
requires real artifacts and gates; Lab incomplete mandatory audits remain
incomplete (exit 2 even with `--fail-on none`); Observer preserves
PASS/FAIL/REVIEW_REQUIRED/BLOCKED and incomparable observations. Artifacts are
not interchangeable because they are JSON. Use documented ECO adapters and
library consumers. Declared browser state does not establish actual state.
Unsupported Observer extension-URL targets remain unsupported, and baseline/
reference approval is a separate authorized action, never automatic rebaselining.

Reference pins remain Kit 1.16.1 (`636e00ac`), Orchestrator 1.7.0 (`b9b5288a`),
Lab 0.11.1 (`b3e89a73`) and Observer 0.10.1 (`ad18f183`). They are source
references, not installation claims: the current my-centcom source catalog
reports standalone Kit 1.15.0. Kit/Lab command-document headings contain older
version labels; reconcile package metadata, changelogs, native contracts and
installed qualification. Lab's exact Kit audit dependency is distinct from the
standalone registry entry. Kit's ecosystem guide governs composition, while
current package contracts govern available native capabilities.

### ADR-022 — execution, events, recovery and bounded collaboration

Extend existing durable intent, one-launch-per-run, cancellation, process host
and result machinery. Before effects, persist the effective input/configuration,
authority references, operation/attempt identity, deadline and resource lease.
An identical idempotency key/input returns the existing run; a conflicting input
is refused. C05 allows one cooperating source writer per canonical worktree.
Read concurrency and generated-output/test/cache/port effects are qualified
explicitly. Detect external edits rather than assume the lease prevents them.

Keep transport/process outcome, native turn/domain verdict, evidence
completeness, candidate verification, commit state and planner review separate.
An exit 0, final agent message or HTTP 200 proves only its own observation.
Finalization finishes required evidence and same-candidate checks before the
task can be presented as verified. A failed test retains the candidate and its
declared bounded mandatory verification/failure record and report. Missing or
truncated mandatory evidence is explicit and blocks the applicable verified/
commit gate; optional console-tail loss does not invalidate otherwise complete
sealed checks. Neither outcome erases the attempt.

#### Live output over existing pipes (REQ-065)

`boundedProcessHost.ts` already exposes stdout/stderr chunk observations.
`finiteCliDriver.ts` currently parses buffered Codex JSONL after exit and
advertises streaming unavailable. Extend that path with an incremental decoder
and provider parser, bounded persistence and replay. Use Codex JSONL and later
qualified Claude stream-json. A PTY/ConPTY is not required for this first slice;
add one only for a specifically qualified interactive requirement.

The user-facing console contains authorized provider-emitted progress/messages,
command/tool activity and available output, verification stdout/stderr, warnings
and final reports. Do not replace all meaningful text with diagnostic summaries.
Do not promise hidden reasoning or information the provider never emits.
Keep the existing redacted operational diagnostic stream separate from this
run-authorized content; both use the existing C08/C09 owners.

Handle split UTF-8, partial JSONL records, ordered chunks, EOF, malformed records,
slow readers and byte quotas. Bounded queues cannot block a child indefinitely
or grow without limit. Dropped/truncated content emits a durable gap with source/stage and sequence
range. Count bytes/chunks when observed; counts for unobserved output remain
unknown. It is never labeled complete. Required final reports and commit evidence use
their own artifact policy, independent of the optional console tail.

Every event carries schema version, run/attempt and optional instance/session/
turn/team identity, monotonic per-run sequence, timestamp, source, category and
authorized payload or immutable artifact reference. Use source-native IDs when
available, never fabricate a global temporal order across workers. Store state
revision and review trigger atomically after referenced content is durable.
Activity and qualified MCP reads consume the same records and cursor semantics,
but enforce each caller's own authority. The terminal-report policy does not
automatically grant console access after execution-grant expiry: qualify that
separate disclosure policy for pages, search, reconnect and Copy/export. An expired
cursor returns an explicit gap/rebase, never a silently partial transcript.

Track queue/start time, last native output, last trusted lifecycle observation
and connection freshness separately. A quiet task is not automatically hung.
Only a supported heartbeat/deadline or observed failure can justify that label.
Task status, permission state and local/remote connectivity remain distinct.

#### Failure and recovery contract

| Condition | Required action |
| --- | --- |
| Browser/tunnel disconnect | Execution continues under its recorded authority; reconnect and replay authorized state/output. Retry reads, not the job. |
| Approval missing or stale | Display the exact actionable decision/reason and zero-launch status where known. Never offer Approve for an expired admission or let it take over the current task view. |
| Startup/restart with uncertain process outcome | Reconcile the owned attempt using trusted process/native evidence. Use UNKNOWN when unprovable; do not relaunch the prompt. |
| Cancellation/deadline/revocation | Persist the request before signalling; confirm native turn and owned process-tree outcome as supported. Late progress cannot clear Stop; record exit/stop races honestly. |
| Recoverable read or notification failure | Bounded retry/backoff with stable identity and deduplication. It does not launch an agent or resend a mutation. |
| Verification failure with an owned candidate | Preserve source/evidence; allow bounded correction only within the authorized objective and exact-candidate recovery contract. |
| Foreign edit, HEAD/index drift, unknown writer or incomplete candidate identity | Block recovery, explain the mismatch and retain evidence. No reset, stash, clean, broad commit or speculative replay. |
| Output/storage limit or missing artifact | Report incomplete evidence and request review. Required verification/commit gates remain closed when their evidence is incomplete. |

Before recovery, independently confirm process ownership/termination using the
exact attempt and qualified process/native handle. A matching file digest alone
is insufficient; an unconfirmed writer blocks continuation, and a reused PID
must never be killed as if it were the original process.

MON-06 binds recovery to the prior run/intent, canonical root, branch/base,
changed and untracked inventory, file preimages/content digests, index state,
verification state, current authority and exclusive lease. A sealed candidate
may be re-verified and continued; a changed candidate needs new identity and
applicable checks. Reuse prior successful checks only when their input closure
and environment remain identical. A renewed grant permits separately authorized
recovery, not rewriting past consent or outcomes. Native resume alone is not
filesystem recovery. Keep current disposable snapshot verification; linked Git
worktrees remain unavailable until their `.git`-file and path rules are qualified.

Retain the MON-05 commit contract: complete scoped raw patch bytes, encoding,
size/digest and path inventory are durably captured before commit; tests/builds
must apply to that candidate; commit authority and current state are rechecked;
postcommit evidence is independently reconciled. Display-normalized diff text
is not authoritative. Local commit, GitHub push and runtime installation are
separate outcomes. Do not repeat accepted large-patch fixtures without a concrete
changed-boundary risk.

#### Team execution and automatic correction

First team qualification uses two independent Codex instances, frozen shared
inputs, separate outputs, at most two concurrent workers/four worker turns/one
critique round/zero delegation depth, and finite aggregate time/resources.
ChatGPT synthesizes. Software collaboration keeps one writer; reviews and tests
bind to its exact candidate. Qualify Claude independently before mixed-provider
teams, then introduce additional bounded protocols only for an actual need.

C05 schedules dependencies and routes recipient-scoped messages; C08 retains
content and artifacts; C09 records sequence and consumption receipts. Duplicate
delivery cannot trigger another turn. No unbounded debate, recursive delegation
or silent native-child budget escape. Where a control cannot be enforced, expose
the limitation and do not claim that bounded capability. Multiple agreeing
agents are not independent scientific validation.

Within one authorized objective, the planner may perform declared correction
rounds and repeat affected verification within the explicit budget. Defaults
for a plain run authorize no automatic new agent retry; protocols state their
finite limits. Policy repair, grant renewal, host changes, a different model,
uncertain replay and a new objective are not implicit automatic corrections.

#### Evaluated completion and notification (REQ-062)

Persist distinct review-requested, delivery-pending/received, evidence-retrieved,
evaluated, user-notified and awaiting-decision facts. On terminal state, failure,
approval/intervention or incomplete evidence, C05/C09 create a durable review
item. Local Activity and active-turn readers consume durable review state
directly. The existing startup/reconnect owners drain an outbound queue only
for a qualified, currently authorized subscription target; no second daemon or
broker is necessary. C10 delivers minimal references to that target.
Deduplicate by subject, event revision and target; reread current authority and
state before delivery/evaluation. Suppress revoked or superseded pending delivery
while retaining its audit receipt. HTTP acknowledgement proves receipt only.

When supervision is part of the authorized objective, an active ChatGPT turn
uses get_run/read_result and event cursors to
observe until a bounded terminal/intervention outcome, retrieve full evidence,
evaluate and recommend. Ending a turn is not continuing a watch. Durable local
supervision and Activity updates work independently; automatic after-turn
ChatGPT evaluation additionally requires a supported, qualified return route.

OpenAI's MCP Events documentation names Work chats and dots. It does not prove
the user's ordinary originating chat can be awakened. MCP progress, tasks,
streaming and a local toast do not establish that capability. Qualify the actual
surface before implementing a return adapter; do not silently switch to Work,
use a paid API reviewer or automate browser submission. The acceptance is a
harmless run whose initiating interaction has ended, followed by automatic
evidence retrieval, evaluation and a recommendation in that same authorized
conversation without a user check message. Test failure, incomplete evidence,
duplicates, reconnect and revocation. Until then, ordinary-chat after-turn return
is NOT_VERIFIED; if unavailable, record BLOCKED and obtain an explicit release
scope decision. The user always decides the next objective.

### ADR-023 — typed configuration with visible effective values (REQ-063)

Create one typed configuration contract within packages/contracts and resolve
it through existing bootstrap/project/registry owners. C09 persists revisions;
C11 and MCP use the same schema and effective-value resolver. Do not build a
generic configuration platform or maintain separate UI, CLI and daemon defaults.

Each exposed field defines key, type/unit, default, supported scopes, validated
range or capability-derived choices, owner, help, sensitivity, application time
and qualification limit. Product preferences, provider-native settings,
authorization policy and internal protocol/security invariants are distinct.
Only supported operational choices are editable. Cryptographic identity,
authorization checks, protocol versions and absolute safety ceilings are not
ordinary user toggles. Imported preferences never import credentials or grants.

For fields that allow inheritance, resolve product default, then installation
preference, project preference, project tool/agent preset and invocation override.
Installation preferences belong to the trusted local operator; principal-scoped
presets cannot affect another principal. A remote invocation always supplies its
explicit project, never a sidebar selection. A field may support only a subset;
system storage/startup controls are not
overridable by a remote task. Provider settings are namespaced to the capability
and model they describe. Show the effective value, where it came from and how
to reset that layer. Omitted/inherit and explicit Provider default are different.

Validate the complete effective configuration before admission and capture an
immutable revision/digest with the run. Revalidate identity and current authority
at launch. If a queued snapshot is no longer compatible with current hard policy
or the qualified adapter, hold/refuse launch with the precise cause and retain
the admitted receipt; never silently re-resolve it. Existing runs keep their admitted settings; Stop/revocation and
explicitly supported interventions are separate controls. Preference changes
apply to future runs by default. Connectivity/startup changes clearly state
when a restart/reload is required; they do not silently interrupt active work.

| Setting family | Location / scope | Initial behavior |
| --- | --- | --- |
| Native model/effort and supported task options | Tools; installation/project/preset/run as qualified | Provider omission is the product default; discovered user preferences remain separate. |
| Operation deadline, output bounds and concurrency | Tools; scopes advertised by the qualified operation | Preserve the current operation value/ceiling. For example the observed Development catalog has a 7,200,000 ms deadline and 65,536-byte output bound; those are not global defaults for other operations. One writer remains invariant. |
| Profile/approval/duration prefill | Access; trusted operator preference | Development / Ask when outside scope / 12h issuance defaults; existing grants remain unchanged. |
| Diagnostic retention | Settings → Storage and diagnostics; installation | Preserve current 30-day default. |
| Diagnostic event/line/stream budgets | Settings → Storage and diagnostics → Advanced | Preserve 400 events/run, 600 characters/line and 32,768 characters per stdout or stderr stream. Publish qualified ranges; increasing a UI value cannot bypass a hard/schema ceiling. |
| Authorized console retention and quota | Settings → Storage and diagnostics; installation and approved project retention | New defaults: runs with applicable native/verification success 7 days, other terminal runs 30 days, 10 MiB/run and 500 MiB aggregate console storage. These are design defaults to qualify, not current capture behavior. |
| Automatic correction and team limits | Tools/preset and reviewed objective | Plain run has no implicit agent retry; first team uses the bounded ADR-022 preset. Never expose unsupported concurrency. |
| Startup/update/connection and notification channel | Settings; installation | Preserve current configuration. Updates are staged/manual by default; ordinary-chat notification remains unavailable until qualified. |
| Theme family and Light/Dark/System mode | Settings → Appearance; presentation-only browser profile | One / System; ADR-028; immediate UI application, independent of run snapshots and grants. |

Migrate existing values without silent behavior changes. Materialize the
current constants as defaults, preserve saved choices, version the schema and
reject unsupported imports. Reset affects only preferences at the selected
layer. Explain validation and restart impact before save. New retention policies
do not silently purge pre-migration reports, artifacts or recovery material.
Acceptance includes precedence, explicit default clearing, invalid settings,
restart persistence, stale queued configuration, principal isolation and actual
effective-run receipts.

### ADR-024 — project registration and lifecycle (REQ-064)

A project is a named, canonical workspace with registration revision, permitted
roots, tool/verification profiles and lifecycle state. It may be a repository,
research directory or other approved workspace. Git is required for the verified
Git-commit workflow, not for read-only analysis or all general-purpose tasks.
Use C03 project records and C07 identity/path checks; no additional project server.

The local Access flow is **Add project → authorize safe discovery → inspect
workspace and installed tools → preview resource rights and whole-tool
enrollment → trusted consent → ready for supported in-scope execution**.
Entering a path alone issues no grant. Static discovery does not execute target
hooks. Qualify the actual resource boundary for the platform/profile, not each
ordinary command. Preserve partial readiness and show actionable missing rights.

| State or operation | Behavior |
| --- | --- |
| Registered | Canonical root recorded; registration alone permits no reads or execution. |
| Inspect-ready | Separately authorized reads and qualified operations are available. Dirty source does not prevent approved reads. |
| Qualification required | Show exact missing executable, input/output boundary, verification or credential prerequisite. Partial readiness remains usable. |
| Development-ready | Project profile, baseline/candidate, authority and required operations are qualified for their actual scope. Recheck at dispatch. |
| Busy / recovery-required | Preserve the active lease or failed candidate. Block incompatible writes without hiding history or authorized reads. |
| Disabled / archived | Stop new admissions immediately and invalidate pending admissions; reconcile/cancel active jobs and managed hosts according to current policy. Preserve history under its disclosure policy. Archiving is not deleting the project. |
| Reconfigure / move root | Revalidate canonical identity, relevant profile and new authority. Never transfer grants to a different path or rebind old evidence from its original root. |
| Remove registration | Explicitly revoke affected authority and release managed resources after handling active work. Do not delete source files or historical evidence by implication. |

Project verification uses applicable project-defined or requested checks,
structured inputs, candidate identity, required outputs and actual receipts.
Named verification roles select evidence; they confer no permission and are
not a mandatory allowlist of commands. New tests and ordinary project-local
outputs need no grant change. General research and inspection do not require
automatic software builds or Git commits.

For a dirty repository, show tracked, staged and untracked inventory and retain
the user's work. Offer a user-owned clean baseline or the already supported
disposable snapshot for qualification. Qualification of a clean historical
snapshot does not verify current dirty changes. Do not auto-commit/stash/reset
unrelated work. A linked worktree is an optional later capability, not a mandatory
onboarding step or a security boundary. Keep the currently supported workspace
arrangement until another is qualified.

Acceptance covers registered-but-denied, separately authorized reads of a dirty
root, clean-baseline verified writes, disable during execution, root rebind with
no grant/evidence transfer and preserved archive access. Baseline qualification
can be reused when its exact inputs remain valid; it does not enroll a project.

Native filesystem READ remains independent of agent sessions, a clean worktree
and Kit indexing. Use current principal/root/operation grants for roots,
list/find/search, metadata and digest-bound UTF-8 pages. Keep reports explicitly
scoped; exclude credentials, `.git`, private DB/state and unapproved cache/logs.
Retain handle-bound identity, traversal/race and Windows link/alias protections,
bounded scans and explicit MORE/INCOMPLETE/STALE/DENIED outcomes. Bind cursors to
principal, root, query and content identity; reauthorize each page and after the
read before disclosure. Agent-local stdio uses its separate run authority, not
the remote caller grant. A local Windows path is not a ChatGPT attachment. The connector readiness
schema must support the same root-bound contract as the functioning read path.

### ADR-025 — finalized administrative interface and retirement (REQ-056)

The historical shared browser sidebar has four top-level sections:
**Activity, Tools, Access, Settings**. Retain its compatible controls during
migration. The December 23 D7 amendment governs the primary dedicated local
application, whose navigation is no longer restricted to the sidebar. A compact
header shows selected project, current work and connection status; each links
to its owning view. Browser-specific adapters remain thin. Controls use the
same typed contracts as MCP, without duplicate approval/dispatch backends.

| Section | Content and primary actions |
| --- | --- |
| Activity | Current task/team, actionable decision, live output, final result, checks/changes/artifacts, cancel and searchable history. Show/Hide diagnostics and Copy remain. |
| Tools | COMMAND/AGENT/SERVICE catalog; installed/qualified status, native operation coverage, provider/model/effort preferences, managed hosts and supported sessions/teams. Advanced typed operation inputs appear only for qualified capabilities. |
| Access | Add/manage projects and roots; effective scope, profile, approval, duration, isolation disclosure and trusted grant/revocation controls. Explain why an operation is unavailable. |
| Settings | Appearance (theme family and mode), runtime/connection health, source/installed/loaded/connector identities, startup, supported update/repair/rollback/stop, storage/retention/cleanup, notifications and diagnostic export. |

**Activity layout.** The header identifies task, project and state in plain
language. A decision banner appears only for actionable approval/intervention
and explains effect/scope/expiry. The main pane has Output, Results and Changes
views, with verification/native verdicts beside the final report. History is a
separate list; on a narrow sidebar it opens as a drawer, not another dashboard.
The Output view uses shared semantic theme tokens (ADR-028) and has follow/pause, source/agent filter, search and Copy/export;
it renders stored output and visible gaps. Console Copy/export is labeled
private run output and requires its own qualified disclosure; diagnostics export
contains redacted summaries only. Reopen/reconnect resumes the same
authorized cursor. The Results view automatically retrieves the complete
paginated report, verifies its digest and offers Copy. A missing/expired page
is explicit; no complete badge on a partial report.

Preserve R3 behavior: follow the newest authorized execution; when none is
executing, show the latest terminal report. Only an explicit history selection
pins a past run. Follow current task clears that pin. Expired approvals stay
visible as unavailable in history without taking over the current task or
offering an unusable button. Distinguish running, finalizing, awaiting review,
evaluated and awaiting next decision. Native approval is only offered when the
adapter can actually service it; cancel is separate from denying admission.

**Tools detail.** Identify capability, provider/tool version, supported native
operations, qualification and actual settings source. Model and effort controls
use the complete native picker and dependent choices. Unsupported items explain
their cause instead of presenting a dead form. COMMAND jobs, AGENT instances
and SERVICE connections keep their native distinctions. The SERVICE configuration view remains planned until its v0.6
backend is qualified. Advanced inspection can
show IDs/schema for diagnosis; ordinary use never requires typing IDs, raw
workflow JSON, a second prompt editor or test-only dispatch forms.

**Access detail.** Group new grants by resource/location and remote account;
show rights, enrolled tools and actual enforcement reach. Projects and grants
show effective authority and its source,
exact lifetime (including Never), approval policy, relevant principal and
revocation status. Display permission expiry separately from an invocation's
short approval expiry, run deadline and retained-result access. Reuse existing
authority; a settings change is not grant renewal. Show affected projects/jobs
before a real revocation. Local approval uses the current fingerprint and
admission; the UI does not mint an approval code or fabricate a remote approval.

**Settings detail.** Organize Appearance, Runtime and connection, Startup and updates,
Storage and diagnostics, Notifications, and Advanced recovery. Show installed
and loaded build separately, what needs restart/reload, local daemon/tunnel
health and actual authenticated remote connectivity. Available actions are
specific repairs with scope and outcome; no generic repair-all script.
Necessary pairing/re-enrollment lives in Advanced recovery. Planned/unqualified
features are explanatory status, not active controls. Safe preferences apply
without a terminal; consequential controls retain their actual authorization.

#### Current control disposition

| Existing control/family | Disposition |
| --- | --- |
| Activity selection, paging/digest verification, Copy and diagnostics | Preserve; extend in Activity. |
| Project selector and permissions/grants | Project shortcut in header; full management moves to Access. |
| Native model/effort and connected tool controls | Move into typed Tools detail. Replace routine raw IDs/JSON with qualified inputs. |
| Connection/status and actual startup/repair/update | Keep under Settings with truthful installed/loaded/remote state. |
| Manual pairing, repair and last usable recovery route | Retain only in Advanced recovery until a qualified replacement exists. |
| Capture/paste/rebind/insert into composer and relay copy controls | Retire with their exclusively used content scripts, handlers and permissions after replacement gates. |
| Legacy proposal copy/apply/commit wizard and duplicate approval-code forms | Retire the duplicate UI/route consumers; retain trusted Git/verification/authorization services. |
| Test-only prompt/operation forms and manual run-ID status entry | Remove from routine UI; supported diagnostics use actual history and typed inspection. |

AG-109-A fixes the screen/state contract and inventories actual frontend, worker,
daemon route/service/schema, ledger, browser permission and test consumers.
AG-109-B moves controls and delivers qualified progressive features. AG-109-C
removes exclusive obsolete frontend/backend/permissions, not merely hides them.
Trace secureWorker/secureInsert/secureRoutes/workflowRoutes/workflowService/
codingWorkflowService consumers before removal. A filename is not proof of
exclusivity. Preserve shared auth, admission/idempotency, cancel, Git safety,
immutable history, artifact access and necessary bootstrap/repair.

Retirement requires the replacement ordinary-chat workflow, actual loaded
Chrome and Firefox administrative paths, reconnect/revocation/history and
upgrade/rollback compatibility. Deferred legacy Firefox composer acceptance
does not block unrelated work; it also does not prove the new Firefox admin
path. Old clients receive a clear unsupported/migration response when retired.
Do not delete historical DB evidence or keep permanent hidden duplicate workflows.

### ADR-026 — storage lifecycle and resource accounting (REQ-066)

Use the existing C09 SQLite metadata/ledger and project-local C08 artifact
storage. Typed records and content files can differ without introducing a
second database or log service. The installed ledger is currently under
`.switchyard-data/private/secure-ledger.db`; generated reports, caches and
rollback copies retain their manifest-owned project-local destinations.
Do not infer one retention rule for every file under those directories.

Current diagnostic capture is bounded/redacted and purged by a startup path;
raw full console persistence is not implemented. The inspected diagnostic
defaults are 30 days, 400 events/run, 600 characters/line and 32,768 characters
per stream. Its purge uses creation age. Final reports/Git artifacts use other
records; an equivalent automatic expiry was not established for them. Existing
provider-managed logs are outside Centcom's retention control unless separately
qualified. This target lifecycle replaces implicit cleanup, not those facts.

| Data class | Target retention and cleanup |
| --- | --- |
| Authorized console content | New-run defaults: 7 days after applicable native verdict/required verification succeed, 30 days after other terminal outcomes; 10 MiB/run and 500 MiB total. Quota pressure removes only eligible unpinned content and leaves a gap/expiry receipt. |
| Redacted execution diagnostics | 30-day default after terminal completion (a planned change from creation-age cleanup); preserve existing per-run budgets until qualified configuration changes. Active/recovery-held runs are protected. |
| Final reports, verification records, messages/evaluations and Git evidence | Retain by default. Explicit reviewed archival/deletion policy may be added; no console quota or generic cache cleanup may erase them. Required recovery/verification dependencies remain pinned. |
| Candidate/verification workspaces | Hold while active, failed recovery is unresolved, or verification/commit depends on them. Cleanup only after terminal reconciliation and a visible preview of disposable paths. |
| Regenerable tool/package/index caches | Tool-owned eviction rules and configurable budget; never misclassify source, credentials or an only-copy candidate as cache. |
| Rollback packages and state backups | Keep the last known good compatible rollback and any in-flight update backup. Rotate only after the replacement passes health/state checks and according to visible policy. |
| Grants, run identity, audit and deletion receipts | Preserve essential traceability; revocation is not history deletion. Explicit project/history deletion states the exact retained and removed scope. |

Time-based eligibility starts at terminal completion, never while a run is
active. UNKNOWN/recovery-required runs stay pinned until reconciliation or an
explicit authorized disposition. Explicit required-evidence dependencies protect dependent content. An ordinary
audit reference to optional console content does not pin it forever; retain a
tombstone when its policy expires it. A tiny last-known-good rollback may exceed a nominal cache
budget; show the protected usage rather than silently remove it.

Run bounded cleanup on startup and periodically while the daemon is running,
with a persisted last-cleanup receipt, plus a manual preview/action in Settings.
C08/C09 recheck holds/references at deletion so preview cannot race a recovery
hold or active retrieval. MON-06 establishes its holds before any cleanup path,
including legacy startup cleanup, can remove required recovery evidence.
Use safe canonical manifest-owned paths and existing authority. Separate
logical retained bytes, database/WAL allocation and artifact files in usage.
Logical deletion does not guarantee filesystem shrink or secure erasure of
backups. Any compaction uses supported SQLite behavior at an idle maintenance
point. No secure-erase claim is made.

Before launch, enforce mandatory audit/evidence capacity. If that cannot be
reserved, refuse with a useful storage reason. During a run, optional console
overflow produces counted gaps without unbounded buffering; loss of required
audit/verification/commit evidence degrades or stops the relevant operation and
blocks verified success. Protected data is never evicted to make a false PASS.
Settings shows usage by category/project, protected versus reclaimable bytes,
current policy and next cleanup, with preview before changing existing retention.

### ADR-027 — runtime identity, updates and operational lifecycle (REQ-067)

A source commit changes code; building produces candidates; installing a
candidate changes the daemon/gateway/browser bundle used by the user. Call the
last step **Update runtime** in the interface. It is not a requirement after
every prompt and it is not a new product release. Batch related verified commits
and update at integration milestones, or when the next authorized test needs a
new installed capability. Preserve a report for each bounded source task and record a reconciled commit
when that commit is authorized.

Use existing setup/bootstrap, portable maintenance and narrow host startup,
native-host and infrastructure-supervision adapters (ADR-030). An update action must outlive the daemon it replaces through those
existing maintenance owners; do not create a second updater service. Until that
remote operation is qualified, expose the exact supported local maintenance
path and its limitation rather than claiming remote self-update works.

Update sequence: verify candidate/compatibility → acquire maintenance exclusion
and resolve active jobs → stop services → verify complete compatible rollback and
consistent database backup → install matched artifacts and migrate while stopped →
offline verify identities/history/authority → explicitly activate → verify live
health, authenticated catalog and historical disclosure. Never start ingress during
stopped verification. Preserve independent installed generations and image pins.
Do not replace artifacts underneath an active writer. Persist a maintenance
intent/outcome so interruption can be reconciled without repeating tasks. Roll
back only through a compatible, verified path; reject a blind schema downgrade.
No database reset, grant renewal, account re-enrollment or replacement supervisor
is routine update work.

Show source commit, built candidate, installed daemon/gateway, browser bundle on
disk, actual loaded bundle, schema/protocol and connector capability revision.
"Built" does not mean "loaded"; a restarted daemon does not refresh a connector
schema. A required browser reload remains pending until observed. Browser builds
alone do not qualify physical Chrome/Firefox behavior.

Startup/health remains browser-independent and silent. Retry safe connectivity
and observation with bounded backoff. Verify actual supported host sign-in, engine startup, crash,
sleep/resume and native-host exit before claiming each property; registration
of a startup task or headless fixture alone does not prove it. Record actual
`VISIBLE_WINDOW_OR_GUI_POPUP_COUNT`, preserve qualified supervisor identity and
show unknown health instead of triggering speculative repairs or task replay.

#### ADR-027 amendment — independent installed generations (2026-12-10)

**Binding invariant.** Build, installation and ordinary execution are separate
lifecycles. This strengthens ADR-027/REQ-067 and ADR-030/D2, not a new runtime
subsystem. The complete installed execution closure must remain usable when
the development checkout, its build outputs, source, caches and dependencies
change or are unavailable. No dependency-specific escape hatch, second updater,
or per-helper source-binding mechanism.

**Incident and evidence boundary.** On December 10 the local installed v0.4.0
host (schema 21) stopped serving MCP. Local recovery reported that restoring
the previously qualified Windows supervisor executable and build receipt
briefly restored daemon/gateway/tunnel and an authenticated READ. Startup
resolved the helper through the active source tree, reported
BUILD_STALE_SOURCE_CHANGED, regenerated the pinned helper, and invalidated
the installation digest; subsequent startup refused UPDATE_REQUIRES_RECONSENT.
The recorded daemon instance was stale and was recovered by the supported
startup path once allowed. The exact retained qualified helper/source exists.
The stopped installation's pins, schema-21 integrity, 33 grant records and one
pending approval were reported preserved under maintenance. Persistent startup,
restart, automatic recovery and originating-chat MCP remain unqualified.
These are local operator-reported observations, not hosted-code acceptance.
Do not infer the initial daemon exit cause or an OAuth/session-only failure.
The hosted December 8 base also shows checkout-relative installPaths(),
projectRootFromHere(), tunnel helper source imports and a legacy daemon digest
that excludes third-party packages. The latest local source must be reconciled
before implementation.

**Three distinct roots and identities.**

- Development/project roots are mutable source/workspaces and build inputs.
  Project identity, approved resource grants and current Git observations
  retain their meanings; a relocated installed executable must not redefine
  a registered project or its authority.
- An installed generation is a durable, independently materialized, verified
  runtime closure, owned by existing bootstrap/installLayout and maintenance
  code. Its identity binds an exact manifest and platform/runtime version.
  Include every executable/module actually resolved at runtime, native
  helpers, receipts, native host/launcher, daemon/contracts, gateway/tunnel,
  runtime package dependencies, resources and required configuration schemas;
  include required browser bundle identities in activation compatibility.
  Build native helpers before qualification. Required externally supplied
  platform/Node/engine dependencies are explicitly identified and verified,
  not silently copied from the ambient PATH or development tree. Docker worker
  images remain separate pinned artifacts under ADR-030.
- Persistent data is outside the generation: installation identity, authenticated
  activation record, private ledger/grants/approvals/history, keys, settings,
  logs, locks, health records and run cargo in existing data owners. Private
  state is not bundled, duplicated into candidates or granted to workers.
  Runtime generations and rollback are durable installed assets, not caches.

Resolve the selected generation through one trusted, integrity-bound
installation/activation record and explicit roots using the existing
installation layout/configuration owner. The exact implementation and
physical path layout follow manifest.txt and the actual local source audit.
Relative code/module/resource resolution stays within the verified generation
or an explicitly qualified external dependency. No development symlinks,
junctions, module-resolution fallback, unreviewed writable dependency search,
source-tree imports, or implicit root discovery from a copied executable for
persistent data/project identity. Separate development build operations from
installed startup. All consumers (including daemon and tunnel supervisor
consumers and native messaging host) use the same generation contract. Ordinary
startup, logon, reconnect, status, and automatic recovery verify artifacts;
they do not compile, regenerate, acquire dependencies, edit their manifest,
repin, reconsent, or silently choose another generation. A missing/changed
dependency is a truthful refusal, not a self-repair trigger. This is
integrity/change-control, not a claim of isolation from same-user host code.

**Activation and recovery.** Prepare and qualify a complete candidate away
from the active installation, with exact provenance, dependency closure,
manifest and rollback plan. Reuse the stopped maintenance/backup/consent
owner and single-writer exclusion. Preserve the old installation and
compatible state, stop owned processes, verify stopped ledger, stage/verify
candidate, perform only required attended consent for exact identity, switch
the authenticated generation/launcher coherently and activate only after
offline validation. Record durable intent and outcomes; interruption leaves
ingress held until reconciled. Roll back the complete compatible generation
and launcher binding (and data only when required and safe), never mix files,
silently change grants or downgrade the ledger. Use supported existing
maintenance mechanisms; if a contract needs extension, extend that owner
generically. No destructive live corruption or blind update of changed bytes.
Never activate an unfinished Docker/SIWC candidate to repair legacy service.

**Availability and acceptance.** Browser-independent sign-in startup and
trusted supervision recover owned failed processes and stale instance records,
retry transient tunnel/connectivity failures with bounded backoff and classify
integrity/consent holds distinctly from transient failures. Ordinary MCP
reconnect must restore authorized transport use without re-enrollment,
duplicate execution, grant renewal or unsafe replay; distinguish transport,
authentication, session, daemon, gateway and tunnel readiness. Prove that development rebuild/clean/dependency changes do not change installed
bytes, and that the installed service starts and recovers even when development
sources are unavailable. Missing, modified and escaping dependencies refuse
safely in disposable fixtures.
Verify deterministic complete manifest, stable generation digest through
startup/restart/crash recovery, interruption and rollback, compatible ledger,
history and exact authority preservation, actual supported host logon/sleep/
resume, authenticated gateway and raw connector tools/list, and actual READ
from the originating ChatGPT conversation. Preserve the eight-tool V1 floor.
Local health is not remote delivery proof. Gate MON-08 recovery now, and
D2/D6/AG-110 and release acceptance for v0.5.0. ROADMAP.md owns execution order.

### ADR-028 — extensible appearance themes and semantic console colors (REQ-068)

C01/C11 own appearance within the existing shared extension sidebar. A theme
family is distinct from its color mode. The first bundled family is **One**
(stable ID `one`), with One Dark and coordinated One Light-inspired palettes.
Every future family supplies both light and dark variants. Settings → Appearance
provides Theme and Mode (Light / Dark / System), live UI/console preview, and
Reset appearance. Default: One / System. System resolves the browser's
`prefers-color-scheme` and responds to changes while open without overwriting
the saved mode. Explicit Light or Dark ignores system changes. Apply immediately
without runtime restart, reload, reauthentication or another run.

**Contract and ownership.** One typed registry, one pure resolver, one application
function in existing C11 ownership. Conceptual contract:
`ThemeFamily { id, label, light: ThemeTokens, dark: ThemeTokens }`;
`AppearancePreference { schemaVersion, themeId, mode }`;
`resolveTheme(preference, systemDark) -> { familyId, resolvedMode, tokens }`;
`applyTheme(root, resolvedTheme)` sets allowlisted CSS custom properties and
color-scheme on the extension-owned root. A single controller initializes
before visible render, subscribes/unsubscribes to system and preference changes,
and calls this path. No per-component family branches or duplicate Chrome/Firefox
styles. Validate complete token sets at registration/build. Unsupported stored
family/mode falls back to One/System with visible recovery/reset. No remote CSS,
arbitrary CSS, scripts, or external theme packages.

Appearance is an explicitly presentation-only preference under ADR-023.
Persist per extension installation/browser profile using existing browser
adapter and extension-local preference storage; inspect actual support and use
only necessary reviewed permissions. No duplicate daemon preference, ledger
migration, new service, account synchronization or remote MCP action. Persist
across sidebar close, browser restart and compatible extension update; profiles
may differ. On storage failure disclose temporary choice. Reset only appearance.
Theme changes affect current and historical views without changing run selection,
output cursor, scroll/pause, filters, report bytes, effective execution settings,
grants or provider settings.

**Semantic tokens.** Components consume roles, not family-specific color literals:
canvas, surface, raised/input, foreground, muted, border, accent/link, on-accent,
focus, hover, selected, disabled, success, warning, error, info, approval,
and console background/text/timestamp/agent/command/stdout/stderr/verification/
system/diff-add/diff-remove/search-match/selection. Cover all four tabs, dialogs,
forms, menus, diagnostics, reports, code/preformatted text, scrollbars and native
controls where supported. Map typed events to semantic roles: agent messages to
agent; command to command; stdout to normal; stderr to stderr (not necessarily
failure); verified success to success; warning/error/approval to their roles;
lifecycle to system. Preserve explicit source and severity text. Render untrusted
output as text, not HTML or executable escape sequences; strip or safely normalize
terminal control sequences and do not let raw ANSI colors override semantic
colors. Unknown kinds use normal text and explicit labels. Copy/export preserves
authorized text, not CSS/ANSI; appearance cannot change data, redaction,
disclosure or outcome.

**First palette.** Reference Atom [One Dark syntax](https://github.com/atom/one-dark-syntax/blob/master/styles/colors.less)
and [One Dark UI](https://github.com/atom/one-dark-ui); coordinated light variant
inspired by [One Light](https://github.com/atom/one-light-syntax).
This is a my-centcom adaptation, not an exact editor port or dependency.
Initial hex defaults are below; contrast-driven corrections must use the same
semantic roles and be documented. Retain applicable attribution/license notices
if copying licensed source; do not import upstream styles wholesale.

| Semantic role | One Dark | One Light-inspired |
| --- | --- | --- |
| Canvas / console | #282C34 | #FAFAFA |
| Surface | #21252B | #FFFFFF |
| Raised/input/hover/selected | #2C323C | #F0F1F3 |
| Text / agent / stdout | #ABB2BF | #383A42 |
| Muted / timestamp / system | #B2BAC7 | #5B606B |
| Border | #778496 | #737B86 |
| Accent / link / command / info / focus | #61AFEF | #245FA5 |
| On-accent text | #21252B | #FFFFFF |
| Tool / stderr (neutral source distinction) | #56B6C2 | #08717A |
| Success / verification PASS / diff-add | #98C379 | #397229 |
| Warning / attention | #E5C07B | #8A5A00 |
| Error / failure / diff-remove | #F08089 | #B32635 |
| Approval / special event | #D38BEA | #8537A1 |

Disabled, search-match, selection and other states derive from declared tokens
with tested pairings, not arbitrary opacity on readable text. Target WCAG 2.2 AA
(https://www.w3.org/TR/WCAG22/): normal text 4.5:1, large text 3:1, required
non-text controls and focus indicators 3:1 against adjacent colors. State uses
labels/icons as well as color. Respect forced-colors/high-contrast preferences
and native controls. Test actual hover, selection, search, disabled explanations,
code/report and console foreground/background combinations; seed palette alone
does not establish compliance.

**Delivery.** AG-109-B-THEME is a bounded presentation slice at the start of
roadmap order 1, before MON-07-CONSOLE consumes the same tokens. Theme existing
lifecycle console now; no new native live-output claim. All subsequent views
reuse semantic tokens. Existing apps/extension/src/sidepanel/ and browser adapter
owners, shared build and tests; no new top-level owner, daemon, gateway, ledger,
dependency or framework. Reconcile exact existing files before authorizing paths.
Test a second synthetic family (test-only) without editing component styles.
Test all modes, live system changes, schema/fallback/reset, persistence/reload,
no flash of wrong theme, keyboard/focus, forced colors, contrast, narrow/wide
panels, unchanged active/history selection, output/report/Copy and authority.
Build Chrome/Firefox; headless and actually loaded browser acceptance distinct.
Batch runtime/bundle installation with the next qualified integration milestone,
not a standalone activation for every source commit.

### ADR-029 — project resource grants (REQ-069)

**Decision.** Register installed tools once, enroll whole tools per project
and authorize resources rather than commands, flags, verification commands or
individual ordinary generated files. One effective resource grant revision
per project/principal governs all enrolled COMMAND, AGENT and SERVICE tools.
ChatGPT directly invokes native COMMAND/SERVICE interfaces or delegates to
native AGENT interfaces. An agent's supporting CLI tools do not need separate
MCP registration unless ChatGPT needs to invoke them directly. Retain the
existing gateway, registry, coordinator, ledger and adapters.

```mermaid
flowchart TD
    Chat[Existing ChatGPT conversation] <--> Gateway[C10 MCP gateway]
    Gateway <--> Runs[C05 runs and results]
    Access[C11 Access] --> Policy[C03 resource grant]
    Policy <--> Ledger[C09 ledger]
    Runs --> Policy
    Registry[C04 plugin registry] --> Runs
    Runs --> Command[COMMAND]
    Runs --> Agent[AGENT]
    Runs --> Service[SERVICE]
    Command --> Local[C06 enforced local resources]
    Agent --> Local
    Service --> Remote[Scoped remote resources and credentials]
    Local --> Evidence[C08 authorized artifacts]
    Remote --> Evidence
    Evidence --> Gateway
```

**Grant contract.** Bind principal/epoch, project and canonical root identity,
revision, resource identities, rights, disclosure recipients, approval and
expiry. Directory trees/files have read/write/execute rights; write includes
creation, replacement and deletion within scope. Installed runtimes may be
read/execute-only. Under the approved 2026-12-06 working-storage amendment,
designated disposable scratch/cache and index-staging resources may explicitly
receive READ, WRITE and EXECUTE together. Published index snapshots are
read-only to native tools; trusted validation/publication owns promotion.
Exclude protected nested resources. Bind network destinations, accounts and
remote object rights separately from local paths. Reuse installation-level
resource definitions. A source edit, new native subcommand or index digest is
not a scope change. Only expanded rights, resources or recipients require a
new trusted authorization. Tool identity and protocol compatibility remain
independent of the resource grant.

| Preset | Effective resource scope |
| --- | --- |
| Inspect | Read selected project source; execute reviewed inspection tools; use explicitly granted disposable READ/WRITE/EXECUTE working storage and read-only published indexes. Static discovery must not execute target code/hooks. |
| Development | Read/write/execute authorized workspace, including source, docs, newly added tests, local dependencies, Git and generated artifacts; use granted read/execute runtimes, caches/temp, provider/package/network resources. All supported native operations share these rights. |
| Full access / YOLO | Explicit normal-OS-account reach, including accessible other projects/user files, configuration, credentials and networks. No claim of project confinement. OS ACLs, privilege boundaries, external account rights and disclosure still apply. No automatic administrator/root elevation. |

Presets are not command allowlists. Retain ADR-020 approval policies and
duration choices. Never is revocable; default values are not automatic grants.
Task intent remains separate from capability authority: possession of a
resource grant does not authorize unrelated tasks.

**Working-storage amendment (approved 2026-12-06).** Native Windows file
creation can return FILE_EXECUTE on the initial handle even when an inherited
file execute-deny ACE prevents reopening for execute. Fixture evidence does
not establish that the created file actually executed. Do not promise a
non-executable writable tree when its backend cannot enforce that exact scope.
Explicitly selected disposable scratch/cache and index-staging trees can instead
carry READ/WRITE/EXECUTE under either Inspect or Development. Distinguish those
roles from legacy derived-index/cache definitions and published read-only
snapshots. Never silently add rights to existing grants, renewals or defaults;
require trusted inventory, explicit selection and a fresh exact revision and
consent for expansion. Staging must be isolated from protected paths, installed
runtimes, published indexes and Inspect source scope; reject unsafe overlap or
unqualified exclusions. An approved working tree may contain runnable content;
this is not permission to execute target source or broaden task intent. Native
image permissions do not prevent an interpreter from evaluating readable data.
Trusted publication verifies provenance and atomically selects a protected
snapshot, with no native-tool write path to that snapshot. Preserve older
records and their original rights; an unsupported old scope remains refused.
The LPAC registryRead-only fixture is historical Windows evidence only.
ADR-030 replaces that backend; do not pursue further LPAC experiments or treat
old token/ACL observations as container enforcement evidence.

**Actual enforcement.** For resource-scoped execution, C06 must enforce the grant for the entire execution context, including child/grandchild, inherited handles, helper processes, IPC, aliases, junctions/hard links, replacement races and network. For explicit Full access, the admitted native execution boundary is the ordinary OS account's actual reach, not a project or control-plane isolation boundary. Application-mediated operations retain their own authorization checks.
C07 reuses verified physical identity principles. Scoped Inspect and Development
use the common Docker backend under ADR-030. Explicit native-host Full access
uses qualified process supervision, not historical filesystem confinement.
Cwd, Job Objects,
prompts, argv checks, Git diffs and provider child sandbox flags alone are not
filesystem confinement. If a backend cannot enforce the selected boundary,
report that limitation before launch; never silently broaden access.
Exclude live daemon, authority state, keys, ledger, installed binaries and rollback material from scoped Docker projections, even if nested within a registered checkout. Self-development targets source/candidate outputs, not the active installation. Full-account execution sharing ownership of those resources is NOT_ISOLATED: accessible infrastructure, Docker management, credentials and other account-owned resources may be reached by native children. Task intent and application-mediated maintenance/authority checks remain binding but are not OS-enforced protection against a hostile same-account process. Do not intentionally forward control-plane secrets or authorize infrastructure mutation merely by selecting Full access. Independent protection is a separate, deferred hardened arrangement, not a prerequisite for this mode.

**Native invocation.** C04 qualifies installed identity and interface once,
using version-matched documentation. Supported argv/stdin/configuration and
provider sessions remain native, with input validation and bounded transport.
Complete native coverage is an adapter fidelity obligation, not an access
matrix. A newly authored test or package script can execute within granted
resources. Unsupported adapter features are distinct from denied resources.
Use compatible typed invocation and paginated catalog/results; preserve the
eight V1 MCP tools and qualify actual connector limits. Do not create a new
MCP tool for every CLI operation, duplicate tool functionality, interpolate
unchecked shell strings or bypass platform controls.

**SERVICE.** Resource identity is provider, account/tenant, collection/object,
rights, credential reference and destination/recipient. The provider/driver
must enforce that scope across requests and pagination; broker credentials
without handing broad tokens to untrusted children. Retain TLS/egress,
schema validation, limits, credential rotation and true remote outcomes.
Local folder rights do not imply remote Git, publication, paid-service or
deployment rights. Keep v0.6.0 SERVICE delivery.

**Indexing.** Enroll my-dev-kit once. Grant read on selected source roots,
explicit READ/WRITE/EXECUTE on designated disposable index staging, and read
on published index snapshots. Native index, search, lookup, slice and source
share the same resource grant. A trusted publisher validates actual tool/source/
exclusions, atomically selects the verified protected snapshot and binds readers
to it. Native tools cannot mutate published snapshots; incremental refresh uses
a qualified staged copy of the previous verified baseline. A new digest
is provenance, not new consent. Preserve the last good index and truthful
freshness on failure. Only broader roots, destinations or disclosure require
new authority.

**Two-way connection.** Retain original prompt, task/run identity and authorized
evidence. Return missing-resource identity, right, reason and effective scope
to this chat and Access. Under Ask when outside scope, a genuine trusted
decision may extend the exact resource. Continue the same objective only at a
qualified safe checkpoint, with authority, candidate and process identity
rechecked; never replay an uncertain mutation or assume provider resume.
Return progress, files, images and reports through authorized bounded artifacts.
No routine manual prompt/result relay. Ordinary-chat wake-up after the turn
ends remains separately unqualified under ADR-022.

**Compatibility.** Add versioned resource grants alongside V1; select exactly
one policy version per run. Preserve original operation grants, audit/history,
approval/expiry/revocation and historical disclosure. Old READ cannot become
write authority. Explicit enrollment previews the delta and actual reach.
Recheck at admission, launch, continuation and every disclosure page; revoke
future effects and request qualified cancellation. Preserve idempotency,
UNKNOWN reconciliation, single ledger, console, exact Git and required
verification evidence. Verification is a correctness contract, not a list
of authorized commands. No new engineering workflow or autonomous retry
loop is introduced by this ADR.

**Source basis — December 4 bounded local inspection.** C03
`installedCliAuthority.ts` binds principal/project/plugin/operation keys;
`filesystemReadAuthority.ts` and C07 `projectReadService.ts` already expose
root-scoped read primitives. C04 `installedCliRegistration.ts` and C06
`genericFiniteCommandDriver.ts` implement reviewed operation dispatch.
C06 `boundedProcessHost.ts`, `provisionedExecution.ts` and the Windows
supervisor own launch; C05 `remoteCliExecution.ts` owns remote execution.
The installed policy refused root documentation edits; fixed verification
still ran two builds after the no-change task. Kit advertised retrieval but
not refresh; live readiness refused REGISTRATION. Authorized filesystem
reads supplied bounded source evidence. Reconcile the actual newer local
source before editing; these observations do not prove Windows confinement.

#### Platform-specific runtime compatibility

Superseded for new execution by ADR-030 below (2026-12-08). Keep the
December 6 Windows LPAC and native-Linux investigation as historical
qualification evidence, not a target, fallback, or release prerequisite.
There will be no further LPAC/MXC, Windows Job sandbox or separate native
Linux sandbox implementation/qualification on the active v0.5.0 track.

### ADR-030 — Docker-first cross-platform runtime (REQ-070)

**Binding decision — 2026-12-08.** my-centcom targets Windows, Linux and macOS
with one portable TypeScript/Node control plane and a common Linux-container
execution backend using Docker. This supersedes the Windows-first product
strategy, Windows-path-only resource contracts, platform-specific sandbox
delivery in ADR-029/R3, and any assumption that native Windows helpers are
required in new runtime artifacts. ADR-029 resource authority, ADR-020
approval/disclosure, ADR-026/027 storage/maintenance and the existing
component IDs remain binding except for explicitly superseded mechanisms.
Keep v0.5.0 COMMAND/AGENT and v0.6.0 SERVICE. This is a target contract, not
an implementation or authorization claim.

**Release-scope amendment — 2026-12-22 (user-directed).** Preserve the portable
control plane and common Docker backend as the target architecture. Windows is
the active v0.5.0 delivery and actual-host qualification scope; Linux and macOS
implementation completion, packaging, host qualification and release claims are
deferred until explicitly resumed. Preserve the existing Ubuntu VM and evidence.
Do not assert support on an unqualified host or relax resource enforcement.
General project onboarding and project-scoped ChatGPT-to-Docker-agent
communication (ADR-024/REQ-064) take priority in the active D5/D6 work. Use the
same local registry, authority owners and existing authenticated MCP connector;
no per-project tunnel, OAuth client or new project server.

**Deployment and ownership.** Keep the existing local trusted daemon,
C03 authority, C04 registry, C05 coordinator, C08 artifact owner, C09 ledger,
C10 MCP gateway and C01/C11 browser integration plus the dedicated local
application specified by D7. C06 uses one
Docker backend through a typed, trusted engine client; the daemon remains
host-side by default so it can observe canonical local resources and
operate existing browser/keychain integration. Docker Desktop in Linux
container mode is the supported candidate on Windows/macOS; Docker Engine
is the candidate on Linux. Qualify exact engine/context, local host, guest
kernel, OS/architecture, filesystem sharing, rootless/UID/GID capability
and enforced limits. Prefer rootless where supported; do not assume it
enforces resource limits without checking. Support linux/amd64 and
linux/arm64 images where their actual tools and dependencies qualify.
Remote Docker engines, arbitrary engine contexts, Windows containers and
unqualified emulation are not ordinary supported execution. Docker may
require installation, virtualization, user consent and applicable licensing;
no silent installation, elevation or automatic modification of host security.

**Trust boundary.** Only the trusted daemon/backend may control the
approved Docker engine. The Docker socket, named pipe, engine credentials,
host devices, control-plane paths and privileged management APIs must
never enter a worker. Docker access is powerful host authority, not a
sandbox for the daemon itself. MCP arguments, tool output, project config
and agent prompts cannot select arbitrary engine commands, images, mounts,
entrypoints or capabilities. Validate a sealed internal execution plan and
inspect the actual created container configuration before start. Bind
ownership to the engine instance, immutable image/platform identity,
container identity, run, grant revision, resource inventory and effective
mount/credential/network configuration. Use dedicated non-root workers
where supported, dropped capabilities, no-new-privileges, the qualified
seccomp/security profile, read-only root filesystem, bounded writable
storage, CPU/memory/PID/time/output limits, no privileged mode, host
namespaces or exposed management socket. Refuse any unsupported required
control. No assertion that Docker alone guarantees complete hostile-code
isolation or identical behavior across hosts.

**Resource identity and projection.** C03 owns authorization; C07 owns
host filesystem observation and mapping; C06 owns container projection and
enforcement. Evolve versioned contracts to distinguish host path syntax,
host/filesystem identity, case behavior (including macOS volume behavior),
canonical object and guest path. Preserve legacy grant bytes, old Windows
identity semantics and historical disclosures; never reinterpret a Windows
grant as portable or silently migrate it to a different mount/backend.
Trusted enrollment binds exact current source/runtime/resources and
recipient. C06 translates only admitted resources to stable Linux guest
paths; validated argument/data-path translation is adapter-owned. Inspect
uses read-only source and published generation; separate working/cache/
staging RWX resources. Development may use a qualified live writable
workspace, including ordinary new tests and generated files. Protected
nested resources, links, submounts, mount propagation, file replacement,
case collisions and private control-plane files must be excluded by the
actual projected view. Read-only parent mounts alone are insufficient for
nested exclusions or recursively mounted filesystems. Do not mount broad
host roots, homes, .git/private state or hidden credentials by default.
When an exact live view cannot enforce the grant, refuse or explicitly
offer a qualified source snapshot/projection with verified source identity
and freshness, clearly labelled as not live. No automatic writeback; any
writeback uses the existing authorized writer/reconciliation path and
verified candidate. Distinguish mount permissions from execution rights:
readable code can be interpreted, and a backend that cannot represent an
exact right must refuse rather than pretend. Preserve explicit working
RWX and trusted read-only publication roles.

**Tool compatibility.** Register/enroll a whole supported tool once,
pin its version, interface, image manifest/platform digest and dependencies,
and keep registration, enrollment, grant and runtime qualification
independent. Prefer stock Linux distributions of Kit, Orchestrator, Lab,
Observer, Node, Python, Git, Codex and Claude, supplied in centrally
reviewed images or supported project environments. No mandatory upstream
patch, repackaging, Centcom manifest, application fork or direct paid model
API. A platform-specific executable without a supported Linux equivalent
is explicitly unsupported; never pretend an existing Windows binary runs
in a Linux container. An image change is not automatic authority expansion:
reinspect identities, capabilities and relevant resource binding. Pull/build
images only through separately authorized trusted preparation, never by
untrusted worker access to the engine. Pin digest and verify selected
architecture, package closure, origin, vulnerabilities and actual startup;
no unreviewed latest tag, remote build or network dependency install.

**Network and credentials.** Offline COMMAND uses a network-none container
and no forwarded secrets; verify the actual network configuration and
negative probes. Connected AGENT and networked COMMAND require a separately
qualified explicit destination/egress policy and protected, minimal
provider-specific credential custody. Default bridge networking is not
destination allowlisting. Use an existing trusted policy/credential owner
and a qualified restricted egress arrangement; deny unqualified routes,
host services, proxy bypass, DNS/redirect escapes and credential leakage.
Provider-native sign-in in the qualified worker environment may require
initial user action; do not silently copy the host home/keychain or force
daily sign-in. Distinguish provider account authority from Centcom grants.
Remote Git, paid services, deployment and publication remain separately
authorized effects. SERVICE remains finite reviewed remote API execution,
not a fake container result.

**Lifecycle and evidence.** C05 owns the same durable reservation, writer
lease, session/team identity, cancel and recovery state; C06 owns create,
inspect, start, private I/O, output limits, stop/kill/wait and exact owned
container/volume cleanup. Record durable ownership before effects and
revalidate grant/identity at admission and immediately before start.
Confirm container and descendant termination rather than only a command
exit. Reconcile interrupted create/start/stop using actual engine identity
and owned object evidence; preserve UNKNOWN and recovery holds, never
replay uncertain effects or adopt a container merely by name/label. Use
separate containers/sessions for independent agent instances; same/mixed
teams retain C05 routing, budgets, one authorized software writer and
domain-independent collaboration. C08 validates/stages/publishes artifacts;
workers never mutate the trusted selected generation. C09 records backend,
image/container, grant, runtime, result and cleanup evidence. C10 preserves
the eight V1 tools, compatible versioned invocation, bounded transport and
per-page disclosure. Native readiness is a capability observation, not
approval to launch.

**Portable host foundation and maintenance.** Keep platform-independent
business logic; use narrow OS adapters only where necessary: host object
identity and path semantics, per-user credential/keychain and private
storage (legacy Windows DPAPI/DACL; macOS Keychain and Linux secret-store/
POSIX protection to qualify), Chrome/Firefox native-host registration,
silent sign-in/autostart (Windows scheduler, macOS launchd, Linux user
service), trusted infrastructure process supervision and tunnel client
selection. No plaintext fallback or blanket home mounts. Keep stable
host installation identity, one maintenance coordinator and offline
verification. Retain independent immutable installed runtime generations,
digest-pinned image/dependency manifests, exact compatible database and
protected binding backup, stopped migration/verification, explicit
activation, interruption reconciliation and rollback. Development builds
must not overwrite the active runtime. The legacy Windows predecessor
may be restored to its verified generated paths only through the existing
bounded restoration mechanism. No LPAC/MXC worker-isolation dependency in the common runtime. Retain and
qualify the narrow host helpers for trusted infrastructure and explicit native
execution; do not restore obsolete confinement or historical authority.
Native OS adapters are not separate application
architectures. Actual sign-in/reconnect and loaded-browser tests remain
necessary per supported host, including engine not ready and restart.

**Full access / YOLO.** Preserve explicit separate consent and truthful
NOT_ISOLATED normal-account reach in ADR-020/029. A broad container mount
does not equal host-account access, and container root is not host root.
Do not automatically fall back to host execution or introduce privileged
containers to emulate this preset. Explicit native-host Full access remains a
v0.5.0 requirement. It requires a portable supervised lifecycle, qualified
actual reach, limits and disclosure; until qualified report it as unavailable,
not a silently weaker or wider implementation. No host elevation.

#### ADR-030 amendment — explicit ordinary-account native Full access (2027-01-01)

Preserve ADR-029 normal-account reach, ADR-020's independent access/approval/duration choices, and the existing scoped Docker implementation. Execution arrangement, access profile, process supervision and resource confinement are independent. C06 selects only an explicitly reviewed arrangement that can provide the requested effective rights. Inspect and Development stay resource-scoped Docker; Full access uses the existing user's ordinary non-elevated native execution identity with accurate NOT_ISOLATED disclosure. With Never ask within granted scope, configure the reviewed native Codex and Claude adapters for their supported no-sandbox/no-routine-permission-prompt or permission-bypass behavior as applicable; verify actual provider/version semantics rather than treating auto mode and bypass as synonyms. Retain separate explicit approval policies and refuse unsupported combinations without silent substitution. OS/account and external authorization limits remain. No elevation, privileged containers, broad mounts masquerading as host reach or automatic fallback.

Use existing C03 authority, C04 registration/enrollment/lifecycle, C05 durable intent/run/session coordination, C06 execution, C07 observation, C08 artifact/transcript custody, C09 persistence, C10 eight V1 MCP tools and C11 dedicated application. Extend versioned contracts as necessary; never relabel Docker-specific bindings as host bindings or reuse historical grant rows. Preserve immutable V4 grant/run provenance, invocation consent, scope holds and exactly-once admission. Any necessary persistence change requires explicitly designed compatible migration and rollback based on the actual schema.

NH0 recovered and byte-verified nine historical source files and four contract/test files from AG-102-R6/R7 and the pre-Docker checkpoint. Reuse the maintained Windows supervisor and build chain, adapt existing finite launch/registration/decoding mechanics and qualify a bounded host transport for current Codex and Claude session owners. Historical finite Codex is not current bidirectional session qualification. Preserve separate process and provider-turn outcome evidence. Native Windows Claude, current host-run admission and exact process reconciliation remain unqualified. Do not restore LPAC/MXC or mandatory additional interactive agent accounts.

The January 1 decision supersedes the December 31 requirement for independently enforced control-plane protection and independently isolated review before Full access admission. Ordinary same-account execution is intentionally trusted, equivalent in effective OS reach to launching the native tools under the user's existing non-elevated account. Job Objects supervise process trees; same-account ACLs, DPAPI, environment filtering and application checks do not isolate private state from that account's processes. Disclose before issuing an explicit Full access grant that accessible user files, other projects, credentials, application state and the account's existing Docker engine may be reachable. This is not permission for an unrelated task, deliberate credential disclosure, runtime maintenance, grant tampering or elevation; do not claim technical prevention against a hostile same-account process. Keep normal authenticated C02/C03/C09 grant review and request-bound proof consumption for protocol participants, with the explicit limitation that a hostile process with the same OS rights is outside that trust boundary. No mandatory service identity, separate execution account, separate engine, cross-session token acquisition, cross-identity custody migration or protected consent channel. Preserve any independent-protection observations as historical scoped evidence; a separately qualified hardened deployment may be designed in a future version, not required here. Scoped Docker isolation, credential non-forwarding and engine-management exclusion remain mandatory for scoped workers.

Keep portable structured launch, bounded communication, qualified identity, terminal evidence, cancellation and reconciliation contracts; isolate genuine OS-specific supervision behind the existing host adapter. Windows is the active qualification host; Linux/macOS native execution and actual host qualification remain deferred. Missing ownership/terminal evidence remains UNKNOWN; never replay uncertain effects or fabricate ownership receipts. Require actual installed Windows COMMAND, Codex and Claude qualification, current authority, actual ordinary-account reach and no-elevation evidence, truthful non-isolation disclosure, durable results and application/MCP integration. Protected-state denial is required for scoped Docker workers, not asserted for explicit native Full access. NH0–NH6 are slices within existing D5/D7/R6, not another product, control plane or version.

**Acceptance and retirement.** Qualify the same stock COMMAND/AGENT
workload and positive/negative resource/lifecycle oracle on actual Windows
hosts for v0.5.0. The Linux and macOS host qualification obligations remain
explicitly deferred; CI fixtures and Linux-container results on Windows do not
prove those host integrations. Require actual mount/exclusion/write
and network denial, allowed working writes, cancellation/recovery,
immutable publication, authorization and no silent fallback. Include
Docker restart/unavailable/context-change and bounded cleanup, engine
trust and credential negative cases. New execution is unavailable until
the exact host/engine/profile/image arrangement passes. Do not repeat
LPAC experiments or deploy the LPAC-based maintenance candidate.
Preserve published v0.4.0 and its authority, historical schema/records,
pending approvals, exact rollback material and source checkpoints.
Retire legacy implementation only after replacement, compatibility,
migration, history and rollback gates. ROADMAP.md owns D1–D6 inside
R1–R6; no new daemon, workflow engine or separate platform product.

Primary platform references (design constraints, not qualification):
[Docker security](https://docs.docker.com/engine/security/),
[bind mounts and recursive read-only semantics](https://docs.docker.com/engine/storage/bind-mounts/),
[rootless mode](https://docs.docker.com/engine/security/rootless/),
[offline networking](https://docs.docker.com/engine/network/drivers/none/),
[Docker Desktop](https://docs.docker.com/desktop/),
[multi-platform images](https://docs.docker.com/build/building/multi-platform/).

### D7 architecture amendment — dedicated local application and independent agent lifecycle (2026-12-23)

Binding target for Windows v0.5.0, not an implementation, deployment or release
claim. Extends ADR-024/025/027/028/029/030 and REQ-056/063/064/067/068/069/070.
Preserve the existing C01–C11 component identities and shared contracts.
Linux and macOS launchers, packaging and actual-host qualification are deferred.

**Application and ownership.** C11 owns an installable, standalone local web
application using existing TypeScript, HTML, CSS and esbuild. Reuse presentation,
appearance and workflow code behind transport/preference adapters. No required
Next.js/React migration, C# desktop shell, Electron/Tauri, development server or
second daemon. C02 serves compiled, integrity-bound assets at a persistent
installation-configured loopback origin (proposed default port 18741, subject to
collision/compatibility verification); never silently move the installed origin.
Report a port collision and provide a reviewed repair. Separate the local
administrative listener/routes from public MCP ingress (C10); prohibit forwarding
the administrative application through the tunnel. Use exact Host/origin,
session, CSRF and navigation/asset restrictions; localhost alone confers no
authority. C03 reuses protected installation trust through a native, single-use,
short-lived bootstrap handoff bound to the installed instance and application
origin. Do not expose installation/provider credentials in frontend storage,
URLs, caches or logs. Renew valid sessions through existing owners and keep
extension sessions independent. Cache at most appropriate public static assets;
no service-worker caching of authenticated responses, private results or secrets.
Qualify browser install/launch and update behavior; a browser PWA alone cannot
start a stopped native daemon.

**Windows startup and authentication.** C02/C06 extend the existing installed
launcher, WScript, scheduled task and single-instance lifecycle. A Start menu
shortcut starts the verified daemon if stopped or attaches to the running
instance, observes readiness, then opens the approved local application; no
manual localhost or terminal commands. Settings control start on Windows sign-in,
open window on startup and explicit graceful stop. Automatic startup is optional;
disabling it does not disable manual launch. Closing the application leaves
background work and MCP connectivity running by default. Do not restart a healthy
daemon merely to open the UI. Reconcile pending start/stop outcomes, never replay
uncertain mutations. Existing installation trust, MCP OAuth, tunnel credentials,
provider accounts and project grants have distinct lifetimes. Restore protected
valid credentials and supported renewable sessions after daemon restart; request
interactive authentication only for initial setup or genuinely invalid, expired
nonrenewable or revoked authority. D7-A found no Stytch dependency in the traced
startup; diagnose the actual reported sign-in source rather than assuming it.
Keep credential custody and existing provider/connector boundaries intact.

**Online project onboarding.** C11 Projects offers approved folder/path selection,
agent/account choice and a consolidated explicit resource review. The
daemon-backed directory browser must respect authorized roots and canonical
identity; path entry confers no access. C02 composes C03/C07/C09 registration,
canonical snapshot/staging, resource review/issuance and C04/C06 association.
Preserve distinct internal authority decisions, bind the combined preview to
exact scope and observed generation, and recheck at commit. Reuse existing
protected ledger/file owners; do not open a second writer or replace private
files outside their maintained owner. Serialize per-project/workspace operations
and relevant maintenance/grant conflicts. Record recoverable step outcomes,
idempotency and cancellation; an interrupted attempt cannot expose incomplete
authority or duplicate grants. Publish the fully verified enrollment generation
atomically to the live catalog and execution binding (C04/C06/C10) without
stopping the daemon. Reconcile revocation, expiry, renewals, changed repository
baseline, workspace refresh and active leases. Preserve existing projects,
grants, dirty source, independent ordinary/linked checkouts and managed-workspace
boundaries. No automatic original-source write or grant expansion. A failed
enrollment remains actionable and resumable; disclose partial readiness.
No project-specific MCP connector or OAuth client.

**Independent agent runtime ownership (D7-C2).** C04/C06 own the managed tool
version, executable/image resolution, session and worker lifetime; C09 retains
version/run bindings and C11 exposes readiness, sessions, diagnostics and update
state. Docker-first managed Codex/Claude use reviewed immutable images and do
not resolve a personal global npm executable, host PATH or personal install
directory at execution. Any retained trusted-local agent must use a separately
managed, reviewed, version-pinned executable/closure and preserve its explicit
NOT_ISOLATED scope. Do not start agent processes merely because the daemon starts.
Launch on demand; release owned processes/resources when tasks end unless a
reviewed retained session needs them. Prepare and verify a new version alongside
the old, atomically select it for new work after required review, keep active
runs/sessions pinned to their original version, and retire old generations only
after ownership and dependency checks. Never overwrite a running executable or
kill unrelated personal CLI sessions. Diagnose Windows sharing violations and
ACL/permission failures separately, identifying owned versus foreign processes
without revealing credentials. The reported npm EPERM in Program Files is a
symptom, not established my-centcom causation. Acceptance must demonstrate that
my-centcom running/using managed Docker does not hold the personal Codex install
and that a disposable equivalent npm upgrade succeeds while managed work runs;
test an actual personal upgrade only when explicitly authorized.

**Primary UI.** Overview, Projects, Activity, Agents, Tools, Access and Settings.
Reuse existing Activity/results/approval and appearance owners, with Projects
for onboarding/lifecycle and Agents for managed versions/accounts/sessions.
No fabricated readiness or unsupported controls. Chrome extension remains a thin
compatibility/browser-specific capture and composer adapter (C01); migrate
shared presentation rather than building a temporary new sidebar. Final attended
administrative journeys use the dedicated application. Browser-specific journeys
remain independently scoped; no implied deletion or acceptance of legacy lanes.

**Local deployment and functional acceptance.** Local source/build provenance,
exact runtime closure, applicable security/authority, stopped backup/migration,
attended maintenance and compatible rollback remain ADR-027 requirements.
Authenticated artifact exchange and guarded remote source application retain
their own screening, recipient, integrity and consent requirements; local
installation does not itself require remote source transfer unless the actual
operation or controlling policy requires it. Preserve historical denials and
unclosed functional/release gates. D7 packaging must bind app assets, startup
shortcut/configuration and runtime identity to maintained installation/recovery.
Verify actual Windows launch-on-demand, automatic startup on/off, authentication
continuity, online onboarding without restart, same-connector live Docker
round-trip, managed CLI independence, close/reopen, update/recovery and supported
browser integration before claiming acceptance. ROADMAP D7 owns scheduling.

### Ownership and delivery trace

| Contract | Existing primary owners | Delivery / requirements |
| --- | --- | --- |
| Capability/native ecosystem coverage | C04/C06, shared contracts, C10 | AG-103–108; SP-101/102; REQ-045–047/052/054/055/059 |
| Resource authority, enforcement and disclosure | C03/C06/C07/C09/C10/C11 | ADR-029/030, AG-102/103/104/109, SP-102; REQ-049–051/069/070 |
| Execution, live events, candidate recovery | C05/C06/C07/C08/C09; C10 disclosure | MON-06/07/08; AG-102/103; REQ-048/053/058/065 |
| Teams and evaluated completion | C05/C09, C03/C04/C06–C11 | AG-108/109/110; REQ-061/062 |
| Configuration and project lifecycle | Shared schemas, existing bootstrap/C03/C04/C07/C09, C11 | AG-102/103/109; REQ-063/064 |
| Appearance and semantic console colors | C01/C11 existing shared sidebar/browser adapter | AG-109-B-THEME/AG-110; REQ-068 |
| Four-section UI and retirement | C01/C11 with existing worker/transport consumers | AG-109-A/B/C; REQ-002/014/015/026/037–044/056 |
| Storage and cleanup | C08/C09 eligibility; C05 leases/holds; existing bootstrap, C11 | MON-07/08; AG-103/109; REQ-066 |
| Runtime identity/update/startup | Existing bootstrap/C02/C06, C05/C09, C11 | MON-08; AG-109/110; REQ-057/067 |
| SERVICE and remote results | C03–C11, K13/K14; hosted code in iworkhere | SP-101–106; REQ-027–036/060; A01–A10 |

Release allocation remains v0.5.0 complete COMMAND/AGENT and v0.6.0 SERVICE.
v0.4.1 is a compatibility/local development track, not a compulsory release
before useful progress. ROADMAP.md owns the ordered remaining slices and their
acceptance. This revision changes no application version, runtime, grant or
upstream package. Allocate migrations from the actual reconciled schema; do not
reuse historical migration 20. Changes to supported contracts need versioned
migration and rollback/refusal tests, not parallel permanent owners.

### Primary references and evidence

- Local acceptance: the original bounded MON-05 fixture, complete verified
  artifact retrieval and later installed-maintenance report, reconciled through
  authenticated my-centcom. ROADMAP.md records public status/scope; detailed
  local receipts remain private under manifest.txt section 10.
- Source inspected through my-centcom: `boundedProcessHost.ts`,
  `finiteCliDriver.ts`, `executionTelemetry.ts`, `sqliteLedger.ts`,
  `executionDiagnostics.ts`, `sidepanel/index.html` and `sidepanel/main.ts`.
  December 3 metadata matched the reviewed source digests; full source state
  still needs trusted preflight before any later implementation.
- [Codex non-interactive output](https://developers.openai.com/codex/noninteractive)
  and [app-server protocols](https://developers.openai.com/codex/app-server).
- [Claude programmatic execution](https://code.claude.com/docs/en/headless).
- [OpenAI MCP Events and supported surfaces](https://developers.openai.com/plugins/build/mcp-events).
- [Kit 1.16.1 commands](https://github.com/dailephd/my-dev-kit/blob/636e00ac6dde4fa8100a02b23ecd00c7ccdab047/docs/COMMANDS.md)
  and [ecosystem workflows](https://github.com/dailephd/my-dev-kit/blob/636e00ac6dde4fa8100a02b23ecd00c7ccdab047/docs/ECOSYSTEM_DEVELOPMENT_WORKFLOWS.md).
- [Orchestrator 1.7.0 commands](https://github.com/dailephd/my-dev-kit-orchestrator/blob/b9b5288af2600b84b29b28edd69470927ad6676c/docs/COMMANDS.md).
- [Lab 0.11.1 commands](https://github.com/dailephd/my-dev-kit-lab/blob/b3e89a73e8798d9444c4da97fc59e777b7807ebd/docs/COMMANDS.md).
- [Observer 0.10.1 commands](https://github.com/dailephd/my-frontend-observer/blob/ad18f1830b3c26d25f08ff1edcf60b724dfcc575/docs/COMMANDS.md).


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

v0.4.0 was published on 2026-11-28 (GitHub Release and Windows npm distribution; main release merge `28bd1d1`). This map describes that source/release baseline. The current consolidated architecture above separates reported local work and planned v0.5.0 COMMAND/AGENT and v0.6.0 SERVICE.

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
| ADR-023 | Typed operational configuration | One schema/resolver, scoped preferences, effective-run snapshots, qualified limits and no implicit grants. |
| ADR-024 | Assisted project lifecycle | Registration, authorized discovery/qualification, partial readiness and preserved dirty work; no hardcoded framework verification. |
| ADR-025 | Four-section administrative interface | Activity, Tools, Access and Settings; explicit control disposition and qualified legacy retirement. |
| ADR-026 | Data-class storage lifecycle | Terminal-age retention, quotas, protected recovery/rollback evidence and visible cleanup. |
| ADR-027 | Runtime identity and batched updates | Distinct source/build/installed/loaded identities; existing maintenance owners, preserved state and compatible rollback. |
| ADR-028 | Extensible semantic appearance | One shared family/mode resolver, One light/dark, system following, accessible UI and console tokens. |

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
- **C01/C11 (historical v0.4.0 layout; ADR-025 governs its qualified replacement)**: retain one Chrome side panel, adding Connection, Projects,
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

### Historical two-level presentation and task journey

The capture/Run/Insert journey below records SW-097. ADR-025 governs the
four-section replacement and retirement gates; this history is not an
instruction to rebuild the obsolete Settings workflow.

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
