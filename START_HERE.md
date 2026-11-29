# my-centcom - start here

Published baseline: v0.3.0 - first MVP (GitHub Release published 2026-11-12)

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

Repository: my-centcom; public origin https://github.com/dailephd/my-centcom.git.
M00-M04 retain accepted planning/fixture scopes; v0.2.0 integration is historical.
Release operations require a separate Global Planner authorization under Step 7;
this document does not authorize push, PR, merge, tag or publication.

## Current release scope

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

Bounded OAuth MCP, installed my-dev-kit READ/ACTION, Git READ and the unified
side panel are implemented with recorded scoped acceptance. README.md gives
current commands and security/incident/platform limits; ARCHITECTURE.md maps
owners, contracts and evidence. Do not repeat completed feasibility probes
from the historical planning record below.


## Next functional increment — v0.4.1 Firefox compatibility (planning only)

Windows Firefox desktop support alongside Chrome, one shared extension
core and daemon. ADR-016–018, REQ-037–044, FX-101–FX-106, F01–F08.
Chrome retains existing installation and on-demand startup. Firefox uses
its own enrolled profile origin, native host registration and protected
principal. Silent independent daemon startup is initially supported;
automatic Firefox startup only if qualified. Signed XPI and physical
Chrome/Firefox acceptance are release gates. No browser support is
claimed implemented yet. v0.5.0 SERVICE follows unchanged.

Start FX-101 after actual Windows preflight. No SP-101 before v0.4.1 release closure. Read browser-specific ARCHITECTURE.md, ROADMAP.md and manifest.txt sections. No invented compatibility evidence or relaxed authentication.

## Future functional increment — v0.5.0 SERVICE plugins (planning only)

Global Planner architecture allocation, 2026-11-28: add a third
versioned SERVICE plugin kind after separate v0.4.1 compatibility release completion.
First integration is hosted iworkhere.space aggregate observability via a
reviewed authenticated HTTPS endpoint, reached through the EXISTING
OAuth/Secure MCP Tunnel and the same eight ChatGPT-facing tools.
This increment does not add another gateway, service framework, local
database, tunnel, dashboard or identity provider. C03–C11 retain owners;
REQ-027–REQ-036, ADR-013–ADR-015 and K13/K14 are additive planned
contracts. The old COMMAND/AGENT V1 records remain valid.

Architectural authority: project-description.txt requirements,
ARCHITECTURE.md 'Planned v0.5.0' typed service security/outcome contracts,
ROADMAP.md v0.5.0 B1–B6 with acceptance,
milestones.txt scoped M06/M12–M16 and manifest.txt future path owners.
The iworkhere reporting subapplication 0.1.1 is a SEPARATE proposed
increment; its existing /mcp/Stytch, hosted dashboard, Neon and public
website roadmap remain intact. Planning has not provisioned/deployed
anything. v0.4.0 publication was completed on 2026-11-28; local installed
runtime and schema verification remain required.
Do not begin SP-101 implementation until v0.4.1 release lifecycle
is confirmed complete and the actual Windows HEAD/installed
application/SQLite schema are checked; no coder may redefine these
frozen contracts. No publication/merge is authorized by this plan.

## Start-up reading order and authority

Read these files in order before issuing implementation tasks:

1. `software-component-decomposition-workflow-reviewed.txt` — **process authority**: responsibilities, gates G0–G8, task-packet requirements, validation and correction routing.
2. `project-description.txt` — **product authority**: outcomes, constraints, user journeys, non-goals and requirements REQ-001-REQ-044 (REQ-027–036 SERVICE and REQ-037–044 browser compatibility planned; existing REQ-001–026 remain in force).
3. `ARCHITECTURE.md` — **current architecture authority**: components, boundaries, event/command interfaces, integration lanes and security.
4. `ROADMAP.md` — **current execution-order authority**: stage prerequisites, acceptance and evidence.
5. `milestones.txt` — **preserved original M00–M16 inventory**: use for traceability, but resolve schedule details in favor of the newer `ROADMAP.md` unless explicit user decisions say otherwise.
6. `switchyard-v3-first-task.txt` — **proposed initial coding-agent packet**: reconcile with the foregoing before dispatch; do not assume the proposed project path exists.

The user’s subsequent explicit decisions supersede any document. A historical V3 architecture/implementation draft is not included in this handoff and must not override the current `ARCHITECTURE.md` and `ROADMAP.md`. Planning text alone is not implementation evidence; current source and retained validation/acceptance reports establish the bounded status above.

If the contents conflict, identify the precise documents, requirement/section, and consequence. Do not quietly choose a convenient interpretation. Continue only with independent, safe investigative work until the conflict is resolved by the Global Planner and, when needed, the user.

## The product to build

my-centcom is a **local-first command center and secure bridge** between the user's **existing ChatGPT Web account** and **installed command-line tools**. The shipped v0.3.0 uses Chrome and Codex; the implemented, v0.4.0 release adds a separately authenticated, real-account-gated ChatGPT-facing tool interface for compatible already-installed CLIs, beginning with my-dev-kit. No target-tool repackaging, new SKILL.md, or package-side plugin manifest is required. Claude Code remains a later adapter, not a v0.4.0 prerequisite. Future compatible tools must be registerable without modifying my-centcom Core.

Key experiences:

- Select a ChatGPT implementation prompt and dispatch it to a selected project/agent without manual copy-and-paste.
- Search, locate and retrieve project files, Git changes and generated reports without manually opening File Explorer.
- Collect an agent's final result and discovered artifacts; allow the user to preview and select what is returned to the active ChatGPT conversation.
- Preserve a durable relationship between explicit ChatGPT planning context, instructions, agent runs, actual repository state, and evidence.
- Normalize the **execution and output contracts** while acknowledging that LLM-generated code is not byte-for-byte deterministic.

The CLI executables are the actual execution backends. Do not replace them with direct model API clients. Do not attempt to extract hidden ChatGPT context, browser cookies or session tokens.

## Two distinct ChatGPT integration lanes

**Required for first usable product: Chrome-assisted transport.** A Manifest V3 Chrome extension can capture a user-selected ChatGPT message, send it to an authenticated loopback my-centcom daemon and prepare selected results for returning to the conversation. This is **user-mediated**; it does not make tools autonomously callable by ChatGPT's model.

**Separate, account-gated capability: Native ChatGPT tools via MCP.** If the actual account and platform permit it, expose narrow project search/read tools and, where separately authorized, bounded CLI actions. Real-account read and action feasibility must be verified separately. The cloud-hosted model must not be assumed able to reach local `127.0.0.1` directly; a supported, authenticated remote connection is required. Native model-initiated access is an important user goal; its absence must be reported, not hidden behind browser-assisted wording.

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
