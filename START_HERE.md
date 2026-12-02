# my-centcom - start here

## Current direction — 2026-12-02

my-centcom provides **COMMAND**, **AGENT** and **SERVICE** surfaces in the existing
local control interface, backed by one daemon and one authenticated ChatGPT MCP
gateway. The current roadmap delivers the full development workflow in **v0.5.0**
and reusable SERVICE integrations in **v0.6.0**. This allocation supersedes the
2026-11-28 SERVICE version assignment and the 2026-11-29 requirement to finish the
Firefox release before unrelated development. Existing requirement, component,
connection and milestone identities remain intact.

**Current objective:** review/finish the already-issued AG-108-MODEL-R4.
Do not duplicate dispatch. If materially blocked, record the exact constraint
and obtain the user's decision before advancing independent work. Next
prioritize AG-103-FS, MON-05-R3, MON-06 and remaining MON-07/08. AG-109-A
UI design and retirement inventory may proceed at intake. Complete a robust
single-agent workflow before expanding team concurrency. ROADMAP.md owns
dependency order; stop for user decision between objectives.
[ROADMAP.md](ROADMAP.md) owns sequencing/acceptance;
[ARCHITECTURE.md](ARCHITECTURE.md) owns interfaces and permissions.

### Published, reported and planned status

- **Published:** v0.4.0, 2026-11-28, release merge `28bd1d1`. It includes bounded
  OAuth MCP, my-dev-kit READ/ACTION, Git READ and the inherited Chrome/Codex
  journey. The GitHub baseline inspected for this plan is main `80262187`, with
  SQLite schema 19. Its acceptance does not establish full M00–M16/G6–G8.
- **Reported local work:** shared Chrome/Firefox support and schema 20,
  browser-independent daemon startup/tunnel recovery, and AG-101 direct MCP Codex
  dispatch/result retrieval at local `13f642e`. AG-101 is reported accepted for
  inspection, per-run approval and one-hour enrollment. This documentation edit
  did not independently verify those local sources or rerun their acceptance.
- **Deferred browser acceptance:** the user skipped the remaining Firefox
  composer acceptance. It remains unverified and limits that claim only; no
  v0.4.1 release is asserted. Preserve REQ-037–044/ADR-016–018/FX-101–106 evidence
  and shared Chrome functionality without restarting completed work by default.
- **Local checkpoint:** MON-04 accepted; MON-05-R1/R2 8d3d9b7/538d43c, R2 storage
  fixture passed R3. AG-108-MODEL recovered a386c38; R3 baseline passed but
  discovery blocked, R4 result pending. Full capture/retrieval/recovery open.
- **Planned:** remaining AG-102–110 and SP-101–106 capabilities below. Qualify the actual
  installed versions and reconcile local changes before assigning the next
  additive migration; do not reuse schema 20 for SERVICE by assumption.

Repository: my-centcom; public origin https://github.com/dailephd/my-centcom.git.
Source-built and scoped npm Windows distribution are described in
[v0.4.0 release notes](docs/releases/v0.4.0.md). Release operations retain their
separate workflow and authorization; a roadmap entry does not authorize a merge,
tag, publication, deployment or account change.

### The three surfaces

- **COMMAND:** tools, matching docs, validated structured inputs, jobs, progress,
  native results and artifacts. Full Kit, Orchestrator, Lab and Observer coverage
  includes Lab execution/provider operations and Observer's guarded HTTP/library
  interfaces where no CLI command exists.
- **AGENT:** general Codex/Claude tasks, distinct instances, bounded teams and
  protocols, supported persistent sessions, approvals,
  changes, evidence and final results delivered to the originating ChatGPT Chat.
- **SERVICE:** connections, credential status, reviewed operations, remote activity
  and validated results. The first integration remains iworkhere observability.

C11 presents Activity (initial), Tools (three kinds), Access (roots/grants),
Settings (maintenance). C07 native READ independent of agent/index. Ordinary
MCP work; qualified AG-109-C retirement of exclusive old relay UI/backend.
Keep one registry projection, coordinator, result ownership and gateway. Existing
packages need no new package-side manifest, SKILL.md or repackaging. Preserve the
eight V1 MCP contracts while allowing reviewed additive schemas/tools required by
sessions, structured input or artifacts; do not cap functionality at eight tools.

### Shared authorization — planned AG-102

Configure three independent choices: **Inspect**, **Development** (default), or
explicit **Full access / YOLO**; **Ask each time**, **Ask when outside scope**
(default), or **Never ask within granted scope**; and a duration of **1 hour,
4 hours, 12 hours (default), 24 hours, 7 days or Never**. Inspect includes reads
and only explicitly allowed generated artifacts. All profiles disclose the actual
enforcement boundary and retain revocation, identity and audit checks.

These execution-grant controls apply to COMMAND, AGENT and SERVICE. A standing
grant authorizes routine operations within its recorded scope. Never is revocable
and invalidation-bound; OAuth lifetime, registration persistence and run timeout
are separate. This explicitly replaces the old SERVICE <=600-second grant and
mandatory-per-call-only proposal. SERVICE still declares external_network ACTION
and binds exact endpoint, credential, operation and policy identity. Never ask
does not authorize an operation outside the granted scope.

### Ordinary development execution — AG-102-R6

Offer trusted-local development using the existing Windows user, installed
agent and sign-in, after explicit local acknowledgment of the NOT_ISOLATED
host and its potential access to owner credentials. Qualify the native child
sandbox and all execution effects. Preserve the optional separate-account worker
implementation but suspend R5's attended setup as a mandatory prerequisite.
Do not grant trusted-local execution to projects requiring host isolation or
fall back automatically to YOLO. This is a planned correction, not activation.

### Planned delivery order

**v0.5.0:** review R4, then AG-103-FS, remaining MON-05/06/07/08, single-agent
AG-103/104/105, same/mixed teams and full AG-104–107 coverage, AG-109-B/C and
AG-110. AG-109-A design/inventory early. Actual ordinary-chat after-turn
notification feasibility independent; NOT_VERIFIED until qualified, explicit
user scope decision to defer. ROADMAP.md owns dependencies.

**v0.6.0:** preserve SP-101–106, REQ-027–036, ADR-013–015 and K13/K14 with the
amended shared permissions. Contract/fixture work may start when the shared
foundation is ready; hosted rollout follows development acceptance. Keep exact
egress bounds, protected credentials, typed HTTP outcomes, full-result validation,
per-page authorization and no automatic retry of uncertain sends. iworkhere's
reporting endpoint belongs to its separate repository and release process; the
existing /mcp/Stytch, hosted dashboard, Neon and website remain intact. No new
endpoint, credential provisioning or service deployment is claimed by this plan.

### Historical first MVP — v0.3.0

The 2026-11-12 first MVP accepted Chrome/Codex task dispatch, bounded inspection
and proposals, separately approved apply/local commit and unsent composer return.
Its trusted profile is NOT_ISOLATED; production TEST remains disabled in that
profile, and applied/committed output is NOT TESTED without independent execution.
Those evidence limits remain part of the released history. AG-102 must qualify
the new development profile separately. See [v0.3.0 release notes](docs/releases/v0.3.0.md)
and README.md for the retained SW-115 incident and platform limitations.

## Start-up reading order and authority

Read these files in order before issuing implementation tasks:

1. `software-component-decomposition-workflow-reviewed.txt` — **process authority**: responsibilities, gates G0–G8, task-packet requirements, validation and correction routing.
2. `project-description.txt` — **product authority**: outcomes, constraints, user journeys, non-goals and REQ-001–062; existing requirements remain in force, SERVICE retains REQ-027–036, browser compatibility retains REQ-037–044, and REQ-045–062 define the planned complete surfaces and shared controls.
3. `ARCHITECTURE.md` — **current architecture authority**: components, boundaries, event/command interfaces, integration lanes and security.
4. `ROADMAP.md` — **current execution-order authority**: stage prerequisites, acceptance and evidence.
5. `milestones.txt` — **preserved original M00–M16 inventory**: use for traceability, but resolve schedule details in favor of the newer `ROADMAP.md` unless explicit user decisions say otherwise.
6. `switchyard-v3-first-task.txt` — **proposed initial coding-agent packet**: reconcile with the foregoing before dispatch; do not assume the proposed project path exists.

The user’s subsequent explicit decisions supersede any document. A historical V3 architecture/implementation draft is not included in this handoff and must not override the current `ARCHITECTURE.md` and `ROADMAP.md`. Planning text alone is not implementation evidence; current source and retained validation/acceptance reports establish the bounded status above.

If the contents conflict, identify the precise documents, requirement/section, and consequence. Do not quietly choose a convenient interpretation. Continue only with independent, safe investigative work until the conflict is resolved by the Global Planner and, when needed, the user.

## The product to build

my-centcom is a **local-first command center and secure bridge** between the user's
**existing ChatGPT Web account** and **installed commands, coding agents and
authenticated services**. v0.4.0 supplies the bounded native MCP foundation;
v0.5.0 plans the complete COMMAND/AGENT workflow and v0.6.0 the SERVICE rollout.
No target-tool repackaging, new SKILL.md or package-side plugin manifest is required.
Claude Code is assigned to AG-108/M09. Compatible integrations should extend the
reviewed adapters/registration rather than duplicate core orchestration.

Key experiences:

- Select a ChatGPT implementation prompt and dispatch it to a selected project/agent without manual copy-and-paste.
- Search, locate and retrieve project files, Git changes and generated reports without manually opening File Explorer.
- Collect an agent's final result and discovered artifacts; allow the user to preview and select what is returned to the active ChatGPT conversation.
- Invoke complete tool workflows and reviewed service operations directly from the existing ChatGPT Chat, using the selected scope, approval policy and grant duration.
- Preserve a durable relationship between explicit ChatGPT planning context, instructions, agent runs, actual repository state, and evidence.
- Normalize the **execution and output contracts** while acknowledging that LLM-generated code is not byte-for-byte deterministic.

Installed CLI executables remain the command/agent execution backends; supported
library/HTTP adapters expose package capabilities unavailable through their CLI.
Do not replace coding agents with direct model API clients. SERVICE uses its
reviewed HTTPS driver and typed remote receipts. Do not extract hidden ChatGPT
context, browser cookies or session tokens.

## Two distinct ChatGPT integration lanes

**Accepted original MVP and retained fallback: Chrome-assisted transport.** A Manifest V3 Chrome extension can capture a user-selected ChatGPT message, send it to an authenticated loopback my-centcom daemon and prepare selected results for returning to the conversation. This is **user-mediated**; it does not make tools autonomously callable by ChatGPT's model.

**Primary development journey: native ChatGPT tools via MCP.** The released bounded
gateway is extended for the planned three surfaces. New accounts, operations and
profiles still require their own capability evidence. The cloud-hosted model does
not reach local `127.0.0.1` directly; use the existing authenticated remote
connection. Native model-initiated acceptance must occur in an existing ChatGPT
Chat and cannot be replaced by user-mediated browser insertion and called PASS.

**v0.4.0 product decision (2026-11-12):** Direct native ChatGPT Web MCP
access is the principal gate for the v0.4.0 local-command-center
journey, subject to actual account and secure remote transport feasibility.
An unsupported account or blocked action capability is BLOCKED, not
replaced by user-mediated Chrome insertion and called PASS. Chrome-assisted
dispatch remains the independently accepted v0.3.0 fallback. The full
M12 scope remains separately account-gated; this version proves only
its specified interface and operations.

## Original baseline technology decisions (historical proposals; current source status above)

- TypeScript, Node.js, Fastify for the local service.
- Chrome Manifest V3 extension, with TypeScript; user-initiated dispatch.
- SQLite for durable project/plugin/run/artifact metadata.
- Versioned plugin manifests, validated arguments, and a common plugin driver interface.
- Native structured Codex interfaces and Claude CLI structured output/hooks where supported; no visual-terminal scraping as the primary semantic evidence source.
- Loopback HTTP for the initial browser bridge; an MCP gateway is a separate integration.
- New executable versions, permissions, command support, process behavior, path containment and browser integrations are **NOT_VERIFIED** until their own real probes run. Published Codex/Chrome physical claims retain their original v0.3.0 scope; candidate automated/native evidence has the separate SW-115 limits.

## Planner and coding-agent responsibilities

The new ChatGPT is the **Global Planner**. It owns requirements, component and connection contracts, frozen state, public/private boundaries, milestones, acceptance tests and corrections. For design-critical modules, it must specify exact paths/modules, inputs/outputs, state owners and behavioral invariants before delegating.

Coding agents own narrow, approved inspection, implementation, tests and evidence reporting. They must not invent the broader architecture or silently advance the milestone. Use direct implementation by default once contracts are ready; reserve expanded stage context for unresolved architecture or cross-subsystem conflicts.

Never claim PASS from unsupported evidence. Keep outputs within the verified project directory. Do not start surprise GUI/terminal windows during unattended execution; report actual observed window count. Do not push, merge, tag, publish, install new software, change account settings or create a repository without specific authorization.

## v0.4.0 release contract

See [v0.4.0 Windows installation and release scope](docs/releases/v0.4.0.md).

### Historical v0.4.0 planning handoff (completed through SW-115)

The following original goal/instructions are retained as history, not a request
to repeat accepted B1-B4 investigations:

The **next planned v0.4.0** delivers a direct ChatGPT Web connection
to already installed Windows CLIs, internal documentation-driven
registration and finite command invocation, my-dev-kit graph retrieval,
and a simple Connected Tools/Activity/Permissions UI. It does NOT make
the user package tools as separate plugins. First verify actual ChatGPT
account/read/action/remote transport feasibility before enabling dependent
work; do not infer access from a local MCP test. The final real acceptance
is a same-conversation local-only my-dev-kit answer without an intermediary
coding agent, terminal, or manual report transfer, plus a second CLI
registered without core changes. The published v0.3.0 Codex and Chrome
journeys remain regression obligations, with strict isolation unqualified
and production TEST disabled. Claude Code support is later. See ROADMAP.md
'Active version boundary'. This task does not authorize a new release or
visibility change. Follow manifest.txt Sections 6–12. The M00
section below is historical.

## Historical record: M00 preflight (completed)

Read `switchyard-v3-first-task.txt`. Ensure it agrees with the current requirements/architecture/roadmap and **verify the actual repository identity before executing**. The path `C:\Users\daile\Projects\switchyard` in the task is a **candidate only**, not an asserted repository.

M00 must establish the repository root, remote, branch, HEAD, clean/dirty state, existing owners/tests, installed CLI availability and supported version/help surfaces. ChatGPT native tool eligibility stays `NOT_VERIFIED` absent real-account evidence. The first output is a **project-local evidence report**, not new source code. If the repository is missing or unverified, report the blocker and ask the user for the authorized location rather than initializing one automatically.

After G0 is backed by evidence, perform narrow M01 feasibility probes. Only then freeze affected contracts at M02, implement the smallest production-intended Chrome-to-test-CLI-to-result walking skeleton at M03, verify critical data/control connections at M04, and incrementally replace fakes with real components per `ROADMAP.md`.

## This archive's scope (original planning handoff, historical)

This section describes the original planning handoff; the repository now also contains application source and tests as described in Project state. The original text follows. This handoff contains six source/planning files plus this entry point. It does **not** include application source, credentials, a cloned repository, or evidence that the my-centcom CLI integrations work. It is sufficient to resume **planning and safe preflight**, not to skip feasibility gates or claim implementation readiness.
