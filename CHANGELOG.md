# Changelog

All notable changes to my-centcom (Switchyard) are recorded here. Release entries describe implemented and verified behavior only; planning notes below are explicitly separate. Current distribution uses the public GitHub repository and @dailephd/my-centcom on npm.

Planning note (2026-11-30; **NOT a release or implementation entry**):
The roadmap now delivers complete COMMAND and AGENT development workflows in
v0.5.0 (AG-101–110), followed by reusable SERVICE integration in v0.6.0
(retained SP-101–106, REQ-027–036, ADR-013–015 and K13/K14). Planned
REQ-045–060 and ADR-019–022 define the complete surfaces and shared controls.
AG-102 is next after reconciling reported local AG-101/browser/runtime work.
AG-101 at local `13f642e` is reported accepted only for inspection with per-run
approval and one-hour enrollment; it was not source-verified by this edit.
Reported local schema 20 must be reconciled with the inspected GitHub schema 19
before another migration is allocated. Remaining Firefox composer acceptance is
user-deferred and limits only that claim; no v0.4.1 release is asserted.

The planned three surfaces share the existing control interface, gateway and run
ownership. The complete tool integrations cover Kit, Orchestrator, Lab and Observer
without package-side manifests, including supported library/HTTP capabilities.
Codex/Claude tasks and sessions, structured inputs, jobs, artifacts and native
results receive explicit acceptance. Existing eight-tool V1 compatibility is
preserved; reviewed additive schemas/tools may support the broader workflows.

Planned permission controls separate Inspect / Development (default) / explicit
Full access or YOLO, approval policy, and grant duration. Ask when outside scope
is the default approval policy; Ask each time and Never ask within granted scope
are available. Execution grants across COMMAND, AGENT and SERVICE default to
12 hours, with 1 hour, 4 hours, 12 hours, 24 hours, 7 days and revocable Never.
This replaces the earlier SERVICE ten-minute/per-call-only proposal while
preserving endpoint/credential scope, ACTION classification, typed HTTP receipts
and uncertain-send handling. Grant duration is separate from OAuth and task timeout.

Planning correction (AG-102-R6; not a release): ordinary Development uses an
explicitly approved existing-account trusted-local agent with qualified native
child sandboxing and honest NOT_ISOLATED host disclosure. Separate Windows
worker provisioning is optional, not the first development acceptance gate.
Preserve existing inspection/isolated profiles, worker implementation and
scoped-grant defaults. No new production permission or credential change.

Earlier planning notes below are retained as history. Their version allocation,
Firefox dependency and SERVICE consent timing are superseded by the 2026-11-30
plan in ROADMAP.md and ARCHITECTURE.md. No runtime code, installed permission,
endpoint, credential or release was changed by this documentation update.

Historical planning note (2026-11-28; **NOT a release or implementation entry**):
The future v0.5.0 functional increment is allocated to reviewed SERVICE
plugin support (REQ-027–REQ-036; ADR-013–ADR-015; K13/K14) with
iworkhere.space aggregate observability as its first integration.
The existing eight-tool gateway, COMMAND/AGENT V1 records and component
ownership are preserved. No service code, credentials or remote endpoint
is claimed as implemented; v0.4.0 was published on 2026-11-28. See ARCHITECTURE.md and ROADMAP.md for frozen plans.

Historical planning note (2026-11-29; **NOT a release or implementation entry**):
User allocates v0.4.1 to Chrome + Firefox desktop compatibility, shared
browser core, independent native enrollment and signed Firefox distribution
(REQ-037–044; ADR-016–018; FX-101–106). v0.5.0 SERVICE follows; its contracts
are preserved. No browser support, source change or release is claimed.

## [0.4.0] - 2026-11-28

ChatGPT-connected local command center with qualified Windows npm distribution.

- OAuth dedicated remote MCP gateway/existing supervised tunnel, separate from
  Chrome credentials and Codex-local stdio MCP.
- Persistent reviewed installed-CLI/version-matched docs, generic finite
  READ/ACTION, durable approvals/results, replay and revocation.
- Same-conversation my-dev-kit index ACTION/graph READ and registered Git READ
  acceptance; one Connected Tools/Activity/Permissions panel.
- B5 native snapshot-timeout recovery is one read-only reconnect; mutations
  are not replayed on timeout. Pending-expiry/result-revocation and Windows/
  MV3 regression evidence pass within version scope.

README.md/ARCHITECTURE.md preserve NOT_ISOLATED, disabled TEST, separate
APPLY/COMMIT, Observer/MV3/Lab dispositions, issuer/graph/reload verification
limits and SW-115 bearer disclosure/redaction/rotation containment limits.
Full-product acceptance remains outside this release scope. Published entries below remain
verbatim historical records.

The repository is now public. v0.1.0 and v0.2.0 were retrospectively published as historical source archives. v0.3.0 retains its original GitHub Release and has a separately packaged npm Windows application. Distribution statements below describe their original state.

## [0.3.0] - 2026-11-12 (First MVP; GitHub Release published)

Implementation/release preparation evidence was finalized on 2026-11-11;
GitHub published the v0.3.0 Release on 2026-11-12. The source remains private;
no npm package or downloadable installer asset was published.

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
REQ-001-021 and C01-C11/K01-K12/M00-M16 retain their full-product requirements;
minimum implemented slices do not establish every eventual requirement or gate.

Distribution is private source plus source-built local Windows installation and
an unpacked secure Chrome extension. All npm packages remain private; npm
publication and a downloadable installer archive are not configured channels.
See docs/releases/v0.3.0.md for the supported contract and evidence limits.

### Fixed

Reviewed-apply journals flush exclusive temporary writes before atomic replacement,
retain safe filesystem failure evidence, and report unverified rollback durability
as unresolved. Repeated requests cannot repeat an approved application.
Windows private-data initialization uses the native PowerShell modules and resolves
ACL trustees to their actual SIDs while retaining the exact user/SYSTEM policy.

### Acceptance scope

Real installed Codex proposal, reviewed apply/local commit and unsent composer
insertion retain their scoped SW-092/093/094/096 evidence. Formatted capture and
panel/worker reload are PASS - USER_ATTESTED (SW-098-R1), without independent
instrumentation. Automated fixtures and headless browser tests do not establish
additional real-model or physical acceptance.

### Earlier v0.3.0 engineering history (original evidence scopes retained)

### Added (SW-069 restricted Codex TLS connectivity; verified without any model call)
- Cause of the SW-067 failure confirmed and fixed: under the restricted Windows identity Codex's HTTPS client could not validate certificates through the Windows verifier. The Codex profile now passes `CODEX_CA_CERTIFICATE` = an immutable, SHA-256-pinned PEM of the 118 Mozilla roots bundled in the verified Node.js v24.20.0 release (`npm run centcom -- stage-ca`); the host re-hashes it before every run and fails closed if it is missing, modified, malformed or unreadable. No inherited CA/proxy/TLS override reaches the child. Codex ADDS these roots to its existing trust (measured); the bundle is not exclusive trust and not an endpoint restriction.
- Proven as the restricted identity with Codex's own non-model `doctor`: HTTPS reachable and Responses WebSocket handshake HTTP 101 with certificate verification on; without the bundle the failure reproduces; untrusted CA, expired, wrong-host and incomplete-chain certificates are still refused with the bundle configured.
- Host: optional pinned-file environment values (`trustedEnvironment.files`: name -> { path, sha256 }), re-verified per run.

### Added (SW-068 execution observability and failure forensics; offline verification only, no model call)
- Mandatory execution evidence for every external CLI: a durable header is written before the process exists (fail closed otherwise), then lifecycle stages, bounded redacted stdout/stderr lines, parser problems and exit facts are committed incrementally (ledger schema 8), so crashes and restarts keep what was recorded. Redacted export: `npm run centcom -- diagnose`.
- Generic failure taxonomy (14 categories, each with an observed/inferred/not-determined basis) at the process-host and provider-adapter boundary; Codex wording lives in one additive PROVIDER_RULES entry. The side panel shows the category and the correlation id.
- Acceptance gate: provisioning and launch refuse when telemetry is unavailable. A 46-test failure-injection suite (real restricted-identity processes, crash by SIGKILL, secrets deliberately embedded) proves each failure leaves useful, secret-free evidence.
- manifest.txt Section 13, agents.txt Section 11 and claude.txt Section 6 make observability a binding precondition for any real-CLI work.

### Added (SW-067 real Codex 0.167.0 activation; engineering ready, the one authorized model run FAILED and is not accepted)
- Codex 0.167.0 is a reviewed WHOLE-TREE build (6 files from the official @openai/codex@0.167.0-win32-x64 package), staged by `npm run centcom -- stage-codex` into an immutable, digest-checked, read-and-execute-only directory for the restricted identity, and re-verified at provisioning, at start and before every launch. A different Codex version is refused, not accepted as equivalent.
- The Codex profile requires the staged build and keeps the sign-in in the isolated CODEX_HOME as a file (`-c cli_auth_credentials_store=file`).
- Restricted-identity boundary probe: user profile, real Codex credentials and the private data root denied; repository and staged tree read-only; only TEMP and the isolated home writable. No OS network restriction exists (DNS/TLS to the model host succeed).
- Failed runs now keep a bounded, masked diagnostic message per error frame and a masked stderr tail (previously only frame type names, which made the first real failure undiagnosable).
- Opt-in acceptance under tests/real-cli (SW067_MODEL=1 spends the single authorized model run; a marker file refuses a second).

### Added / Fixed (SW-066 raw content fidelity and Codex readiness; automated verification only, real model run NOT performed)
- Content provenance is now explicit and durable: a pasted capture records how many CRLF/CR line breaks the panel turned into LF (`lineEndingsNormalized`, sealed with the capture and shown in the panel; refused for a rendered selection, which is never rewritten). A rendered-selection capture states a source limitation in the panel: Markdown markers such as code fences are not in a selection and are never added back. No `PASTED_MARKDOWN` fidelity exists on purpose: nothing can verify that pasted text is Markdown, so the honest value stays `PASTED_PLAIN_TEXT`.
- Fidelity regression with pinned digests computed outside the product (literal fences, `~~~`, tabs, indentation, runs of blank lines, Unicode, trailing spaces, two trailing LF): paste -> validation -> sealed persistence -> prompt snapshot -> CLI stdin byte count -> actual CLI stdout bytes -> final message -> immutable snapshot -> Copy Result, plus the same fixture through real Chromium's clipboard (LF -> CRLF measured and the only change). Negatives: wrong digest or size, residual CR, forged normalization, unknown fidelity, unknown/smuggled/unauthorized return, stale document, duplicate Run/paste.
- C06 decoder: the final message also accepts the `message`/`assistant`/`content[]` item shape observed from earlier real Codex runs (parts concatenated, nothing added); anything it does not understand is never promoted to a final message. `parseCodexExecJsonl` is exported for pure tests.
- Fixed: SqliteLedger set `busy_timeout` after the WAL journal-mode switch, so concurrent first opens could fail at once with "database is locked" (intermittent b02-multiwriter failure). The timeout is now set first.
- Codex readiness: installed build 0.167.0 (sha256 edfdd48f...) is recorded as a CANDIDATE with a Valid vendor Authenticode signature check; real runs stay gated until a pin decision. See the SW-066 report.

### Added / Fixed (SW-065 reliable input and return; automated real-Chromium verification, real ChatGPT and OS-clipboard acceptance pending)
- **Copy Result** next to Insert Draft: one click writes the exact immutable result (re-fetched and digest-checked by the worker first) to the clipboard and shows a `COPIED_TO_CLIPBOARD` receipt; it never claims insertion or submission and does not change the return state. It is available whenever a result is held, including at once after a failed Insert Draft (the result is kept; nothing is re-run). A refused write copies nothing and says so; "Select result text" is a no-permission manual fallback.
- **Paste copied text**: an explicit paste box. Only what the user pastes (Ctrl+V) is used, plain-text flavor only, CRLF/CR normalized to LF and disclosed; HTML is never parsed. The capture is bound to the granted conversation tab like a selection capture and carries `fidelity: PASTED_PLAIN_TEXT` end to end (sealed in the daemon). No clipboard permission was added; the extension never reads the clipboard by itself.
- `UNEXPECTED_REPLY`: the panel's status line had no case for the SW-062 replies (`RUN_STARTED`, `REBOUND`, `DEFAULT_SAVED`, `DISMISSED`), so a successful Run printed `UNEXPECTED_REPLY`. Every reply type is named now; an unknown one names its type.
- Failure detail preservation: an Insert Draft failure (code, Detail, correlation id) stays in the workflow view until the next success (it was erased by the panel's next refresh); the restore verdict is ordered first; the failure note limit is 200 characters (a 120-character limit silently dropped the whole note when the rollback was NOT verified).
- Build identity: the secure build stamps `version_name "<version> build <source digest>"`; `centcom status` reports `extensionBuild CURRENT|STALE_RUN_UPDATE` and `selftest` fails `EXTENSION_STALE`. Measured cause of the failed SW-064 acceptance: the installed extension predated the SW-064 build.

### Fixed (SW-064 ProseMirror draft persistence; automated verification only, real ChatGPT acceptance pending)
- Live failure `READBACK_MISMATCH / DRAFT_RESTORED` on the real ChatGPT composer: the adapter replaced the editor's paragraphs with foreign DOM nodes and rolled back when the editor did not hold them. The composer is now edited through the browser's native editing commands (focus, caret, `insertText` per line, `insertParagraph` between lines), so the editor's own input handling takes the change into its document state.
- Success now requires the exact text in every block, the exact block shape, the editor's empty marker cleared AND that state held across repeated reads for a 600 ms stable window; an editor that reverts or normalizes asynchronously is caught. Rollback uses the same native path (select-all + delete) and re-checks that the empty state stays back.
- Failures carry a privacy-preserving `diag` (stage, byte lengths, short checksums, first mismatch offset, character categories) in the panel's Detail line; no text is ever included.
- Tests: a real ProseMirror editor (dev-only `prosemirror-*` packages, EditorState-backed) with reject / late-revert / trim / NBSP modes; the b05 static pin now allows exactly `insertText`, `insertParagraph` and `delete` and exactly two `el.focus()` calls.

### Fixed (SW-063 native lifecycle; automated verification only, live Chrome acceptance pending)
- The daemon started by the native host no longer inherits the host's inheritable handles (Chrome's pipe ends): it is launched through a short-lived `Start-Process` intermediary instead of a direct detached Node spawn. Measured defect: while the daemon lived, the browser's pipes stayed open and Playwright `close()` never resolved.
- A start lock left by a killed host (dead owner pid) is taken over immediately instead of blocking the next connect for the full start timeout.
- The opt-in real-Chromium native probe now also proves: host killed on sight (idle, mid-run, after completion, cold start), worker restarts, Chromium quitting, a stale start lock and a daemon crash mid-run (UNKNOWN, no relaunch, no orphan child).

### Added (SW-062 integrated automation and recovery; automated verification only, live Chrome acceptance pending)
- One user-invoked setup entrypoint (`npm run centcom -- plan|install|update|status|selftest|confirm|stop|uninstall`); the per-user HKCU native-host registration is applied only with explicit `--register-native-host --consent`.
- Chrome native messaging bootstrap host (`com.my_centcom.bridge`, exactly one allowed extension origin): silently (re-)establishes a short-lived loopback session for a revocable installation; starts the pinned, digest-verified daemon on demand, hidden.
- Ledger schema 7 (additive): installations, RUN_CLICK consent mode on grants (verified read only, enforced by trigger), DPAPI/AES-GCM-sealed capture snapshots, return targets and an append-only return state machine, workflow preferences.
- Durable capture → run → return workflow with idempotent one-click Run, bounded long-poll status push, automatic digest-checked return preview, explicit Insert Draft, RETURN_STALE and explicit rebind without re-running.
- One-click side panel (single primary action per phase); the earlier manual controls remain as a recovery section.

## [0.2.0] - Internal walking skeleton (release candidate; date not assigned)

Scope: M03 (walking skeleton, Gate G2) and M04 (critical connection verification, Gate G3, accepted for the bounded fixture scope). Details, evidence and limitations: `docs/releases/v0.2.0.md`.

### Added
- npm workspace (`packages/contracts`, `apps/daemon`, `apps/extension`) building on the v0.1.0 shared-contracts baseline.
- Loopback Fastify daemon (`127.0.0.1` only) with `GET /health` and `POST /v1/dispatch`.
- Manifest V3 extension: service worker, content script and an extension-owned probe page; fixture-only message capture with explicit preview-then-dispatch.
- Fixture authorization, in-memory run coordinator and a deterministic fake `PluginDriver`.
- Request validation, synchronous idempotency reservation, duplicate and conflicting request rejection.
- FAILED, UNKNOWN and CANCELLED outcome classification; test-scoped pending cancellation and cancellation/completion race indicator.
- Selection fingerprinting and stale-selection rejection; sender, Origin and canonical-loopback-URL restrictions; redirect refusal; strict response correlation.
- Read-only fixture evidence retrieval with allowlisted paths, SHA-256 verification, selected-only return shapes and rejection of unknown, forged, excluded or tampered artifacts.
- 65536-byte HTTP request-body limit (HTTP 413) and sanitized HTTP 400 handling of malformed JSON.
- Permanent tests: daemon entry-point/Windows spaced-path tests (`tests/contracts/m04-windows-entry.test.mjs`) and HTTP boundary tests (`tests/contracts/m04-http-readiness.test.mjs`).

### Changed
- Daemon direct-execution detection compares canonical filesystem paths, so the daemon starts from directories containing spaces; importing the module remains side-effect free.
- Zod upgraded from 3.x to the exact release 4.6.7 across the three workspaces (resolves advisory GHSA-mrhx-c7xc-m3w5 in the tested dependency tree); `z.record` signatures adapted; contract schema version 1 unchanged.

### Security
- Stage 5 readiness audit: PASS_READY_FOR_RELEASE_PREP for the internal fixture scope (candidate `7d1d5c4`). `npm audit` reported 0 vulnerabilities when observed.
- Acknowledged limitations of this internal candidate (not production security claims): any local `127.0.0.1` port is accepted as the daemon destination (RISK-V020-01); the fixture uses a hard-coded test authorization token (RISK-V020-02); the extension checks response size after buffering (RISK-V020-03). See the release notes.

### Verification
- 123 unique automated tests passing (100 node-runner tests, including 22 headless-Chromium vertical tests, plus 23 contracts-package tests); 0 failures, 0 skips.

### Not included
- Real Claude Code or Codex execution, durable SQLite storage, production pairing and project grants, native ChatGPT MCP access, ChatGPT composer integration, OS-enforced sandboxing, verified process-tree cancellation, Linux/macOS validation.

## [0.1.0] - Contracts baseline

- Shared contract authority in `packages/contracts` (Gates G0 and G1). Historical record: `ROADMAP.md`.
