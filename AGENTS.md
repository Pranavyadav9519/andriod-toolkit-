# DroidCheck Monitor — Engineering Rules

These rules apply to every human and AI agent working in this repository.

## Mission and safety boundary
- Build a legitimate, consent-based device security and health monitoring product.
- Only interact with devices whose owner or authorized administrator has explicitly enrolled them and granted the relevant consent.
- Never implement stealth monitoring, hidden persistence, permission bypass, exploit delivery, credential theft, covert screen capture, or collection of private app data.
- Remote support must be visible, time-limited, revocable, and explicitly approved on the device. If a platform cannot provide a genuine consent surface, disable that capability rather than simulating approval.
- Collect the minimum telemetry needed for the stated feature. Document every data field, purpose, retention period, and access policy.

## Strict engineering rules
1. Inspect the existing implementation, tests, platform constraints, and project conventions before editing.
2. Make the smallest complete change. Do not rewrite unrelated modules or silently change public API contracts.
3. Never weaken, delete, skip, xfail, or make tests conditional merely to obtain a green build.
4. Never add `continue-on-error`, ignored exit codes, broad exception swallowing, fake test doubles that hide integration failures, or success fallbacks for mandatory checks.
5. Never commit secrets, tokens, private keys, production data, real device evidence, or personal information. Use environment variables and documented example placeholders.
6. Validate all untrusted input. Enforce authentication, authorization, tenant isolation, consent, revocation, expiry, and audit logging server-side.
7. Do not trust client-supplied user IDs, organization IDs, consent flags, roles, device ownership, or approval state without server-side verification.
8. Do not claim a feature works on a platform unless it is implemented and tested on that platform. Clearly distinguish unit tests, emulator tests, physical-device tests, and manual checks.
9. Do not claim a check passed unless it actually ran and returned exit code 0. Report PASS, FAIL, NOT RUN, or BLOCKED honestly.
10. Keep database schema changes migration-backed. Never use automatic schema creation as a production migration strategy.
11. Add or update tests for every behavior change, including negative authorization and failure-path tests.
12. Preserve evidence provenance and chain-of-custody metadata for forensic findings. Avoid logging sensitive evidence contents.
13. Do not push directly to the default branch. Work on a feature branch and open a pull request.
14. Do not merge or release without a human approval gate.

## Required completion checklist
- [ ] Tests cover changed behavior and relevant denial cases.
- [ ] Formatting, lint, type, dependency, and security checks are run where configured.
- [ ] Android build/lint/tests are run if Android code changed and the toolchain is available.
- [ ] No secrets or real-device evidence were added.
- [ ] Documentation and migration notes are updated where needed.
- [ ] Final report lists files changed, exact commands, results, limitations, and unrun checks.

## Team operating model
- The DroidCheck Coordinator is the primary technical orchestrator. The Project Manager owns scope, priorities, acceptance criteria, and stakeholder decisions; the Delivery Manager owns milestones, dependencies, blockers, and release readiness.
- The Technical Architect owns cross-cutting design decisions and interface contracts. Specialists own only their named domains; the coordinator assigns one owner per file/module for each task.
- Product Analyst clarifies user journeys and acceptance criteria before implementation. UX/UI Designer supplies interaction and accessibility guidance before dashboard implementation.
- Backend/API, database, identity/access, API integration, dashboard, frontend integration, Android, desktop, and iOS/WearOS specialists coordinate through versioned contracts and documented handoffs.
- DevOps/CI, cloud/release, and observability specialists own delivery infrastructure, deployment safety, and operational visibility. QA and integration QA verify behavior independently; Security/Privacy reviews sensitive flows; the Independent Reviewer remains read-only.
- Parallelize discovery and independent modules. Serialize shared contracts, schema migrations, shared configuration, and integration changes. Never have multiple agents edit the same file concurrently.
- Every feature starts with scope, acceptance criteria, impacted modules, dependencies, data/privacy impact, test plan, and rollback considerations.
- Every delivery ends with a concise status report, evidence-backed verification matrix, unresolved risks, and a human merge/release decision.

## Collaboration protocol
- Each specialist owns a clearly bounded area. Avoid simultaneous edits to the same file.
- The coordinator assigns file ownership and integration order before parallel work.
- Specialists return findings, files touched, commands run, and unresolved risks.
- The independent reviewer must inspect the final diff and must not approve its own changes.
- The coordinator integrates only after specialist reports and the independent review are complete.
