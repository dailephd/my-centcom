# my-centcom - start here

Current v0.3.0 Step 4 closure (2026-11-11, SW-098-R1): PASS.
STEP4_COMPLETE
STEP5_ELIGIBLE
Source baseline remains 25f06625cc18f4c7063eedb3052eec2d2c65a285 (SW-097-R1).
SW-098 retained 976 unique automated passes and 4 existing skips; reused, not rerun.
SW-092/093/094 physical coding journeys and SW-096 unsent composer insertion
remain accepted only within their recorded scopes. SW-097/R1 implements task UI,
backend activity, reversible diagnostics, exact preview dispatch and recovery.
Physical formatted instruction capture: PASS — USER_ATTESTED.
Physical panel/worker reload and retained history: PASS — USER_ATTESTED.
Both results come from the user's explicit SW-098-R1 confirmation; no new
independently instrumented physical evidence, screenshots or measurements collected.
Total user-action count remains an unmeasured usability metric; no numerical
acceptance threshold is specified, so it is not a failed functional check.

Global Planner version disposition: first MVP accepts explicitly consented trusted
local CLI inspection and proposal generation as a limited NOT_ISOLATED mode.
Normal OS file/network access remains possible. APPLY and COMMIT are separate
reviewed transactions with independent grants; trusted consent grants neither.
Production TEST is outside the minimal v0.3.0 deliverable list, remains DISABLED
and NOT_VERIFIED. Strict isolation qualification is mandatory before future TEST
enablement; its failed/unverified security evidence is preserved, never PASS.
Strict model isolation remains unavailable (MODEL_BOUNDARY_UNVERIFIED).
Historical shell-profile evidence and the unverified absence of historical
outside-root writes remain unchanged; no retrospective proof or cleanup claimed.
Original REQ-001-021, C01-C11, K01-K12 and M00-M16 remain intact. Claude Code,
broad custom CLI onboarding, general artifact discovery and native ChatGPT MCP
remain future requirements, outside mandatory first-MVP scope.
All first-MVP required component slices exist per the reused SW-098 matrix.
No functional source changes since that verified automated baseline.
Next workflow: standardized Step 5 pre-release readiness audit. This status
establishes eligibility only; no release readiness or full G6/G7/G8 claim.
Private closure: .switchyard-dev/reports/SW-098-R1-step4-closure.txt.
Original evidence: .switchyard-dev/reports/SW-098-v030-step4-completeness.txt.

Repository: my-centcom; private origin https://github.com/dailephd/my-centcom.git.
M00-M04 retain accepted planning/fixture scopes; v0.2.0 integration is historical.
Next action: return SW-098-R1 to the Global Planner; proceed to the standardized
Step 5 pre-release readiness audit under its own task scope.

## Start-up reading order and authority

Read these files in order before issuing implementation tasks:

1. `software-component-decomposition-workflow-reviewed.txt` — **process authority**: responsibilities, gates G0–G8, task-packet requirements, validation and correction routing.
2. `project-description.txt` — **product authority**: outcomes, constraints, user journeys, non-goals and requirements REQ-001-REQ-021 (original requirements plus SW-097 additions).
3. `ARCHITECTURE.md` — **current architecture authority**: components, boundaries, event/command interfaces, integration lanes and security.
4. `ROADMAP.md` — **current execution-order authority**: stage prerequisites, acceptance and evidence.
5. `milestones.txt` — **preserved original M00–M16 inventory**: use for traceability, but resolve schedule details in favor of the newer `ROADMAP.md` unless explicit user decisions say otherwise.
6. `switchyard-v3-first-task.txt` — **proposed initial coding-agent packet**: reconcile with the foregoing before dispatch; do not assume the proposed project path exists.

The user’s subsequent explicit decisions supersede any document. A historical V3 architecture/implementation draft is not included in this handoff and must not override the current `ARCHITECTURE.md` and `ROADMAP.md`. Planning text alone is not implementation evidence; current source and retained validation/acceptance reports establish the bounded status above.

If the contents conflict, identify the precise documents, requirement/section, and consequence. Do not quietly choose a convenient interpretation. Continue only with independent, safe investigative work until the conflict is resolved by the Global Planner and, when needed, the user.

## The product to build

my-centcom is a **local-first plugin-based bridge** between the user's **existing ChatGPT Web account in Chrome** and **installed command-line tools**. Initial agent plugins are **Claude Code CLI** and **Codex CLI**. Future user-installed CLI tools must be registerable without modifying my-centcom Core.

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

**Open product decision:** The current roadmap lists native MCP access as optional/account-gated (M12), but autonomous ChatGPT-initiated file retrieval is an important part of the original product objective. Before declaring a final product release complete, determine whether native access must be a release gate or a separately blocked/deferred feature. Do not redefine this silently. This decision does **not** block the safe M00/M01 feasibility investigations or the independently useful Chrome transport path.

## Original baseline technology decisions (historical proposals; current source status above)

- TypeScript, Node.js, Fastify for the local service.
- Chrome Manifest V3 extension, with TypeScript; user-initiated dispatch.
- SQLite for durable project/plugin/run/artifact metadata.
- Versioned plugin manifests, validated arguments, and a common plugin driver interface.
- Native structured Codex interfaces and Claude CLI structured output/hooks where supported; no visual-terminal scraping as the primary semantic evidence source.
- Loopback HTTP for the initial browser bridge; an MCP gateway is a separate integration.
- Exact executable versions, permissions, command support, process behavior, path containment and browser integration are **NOT_VERIFIED** until real probes run.

## Planner and coding-agent responsibilities

The new ChatGPT is the **Global Planner**. It owns requirements, component and connection contracts, frozen state, public/private boundaries, milestones, acceptance tests and corrections. For design-critical modules, it must specify exact paths/modules, inputs/outputs, state owners and behavioral invariants before delegating.

Coding agents own narrow, approved inspection, implementation, tests and evidence reporting. They must not invent the broader architecture or silently advance the milestone. Use direct implementation by default once contracts are ready; reserve expanded stage context for unresolved architecture or cross-subsystem conflicts.

Never claim PASS from unsupported evidence. Keep outputs within the verified project directory. Do not start surprise GUI/terminal windows during unattended execution; report actual observed window count. Do not push, merge, tag, publish, install new software, change account settings or create a repository without specific authorization.

## Current next action

M00–M04 are complete only for the documented planning/fixture scopes; current minimum real-user functionality and remaining gates are recorded above. The current binding **functional-first roadmap** in ROADMAP.md preserves C01–C11, K01–K12, M00–M16 and their full final acceptance responsibilities while grouping minimal real component slices into a complete user-visible MVP. Codex is the evidence-selected first adapter; future agents must use the same measured feasibility and safety criteria. Keep the repository **private through MVP acceptance**, with any later visibility change separately authorized. Follow manifest.txt Sections 6–12 for intake, ownership, output and Git rules. PR #1 and PR #2 are historically merged; that integration does not authorize a tag, release, publication or visibility change. The M00 section below is historical.

## Historical record: M00 preflight (completed)

Read `switchyard-v3-first-task.txt`. Ensure it agrees with the current requirements/architecture/roadmap and **verify the actual repository identity before executing**. The path `C:\Users\daile\Projects\switchyard` in the task is a **candidate only**, not an asserted repository.

M00 must establish the repository root, remote, branch, HEAD, clean/dirty state, existing owners/tests, installed CLI availability and supported version/help surfaces. ChatGPT native tool eligibility stays `NOT_VERIFIED` absent real-account evidence. The first output is a **project-local evidence report**, not new source code. If the repository is missing or unverified, report the blocker and ask the user for the authorized location rather than initializing one automatically.

After G0 is backed by evidence, perform narrow M01 feasibility probes. Only then freeze affected contracts at M02, implement the smallest production-intended Chrome-to-test-CLI-to-result walking skeleton at M03, verify critical data/control connections at M04, and incrementally replace fakes with real components per `ROADMAP.md`.

## This archive's scope (original planning handoff, historical)

This section describes the original planning handoff; the repository now also contains application source and tests as described in Project state. The original text follows. This handoff contains six source/planning files plus this entry point. It does **not** include application source, credentials, a cloned repository, or evidence that the my-centcom CLI integrations work. It is sufficient to resume **planning and safe preflight**, not to skip feasibility gates or claim implementation readiness.
