# DroidCheck Feature Delivery Workflow

Use this workflow for any feature larger than a focused single-module fix.

## 1. Intake and scope
- Project Manager writes the feature brief: user problem, users/roles, scope, exclusions, acceptance criteria, priority, and success measure.
- Product Analyst documents user journeys, edge cases, consent/data implications, and observable behavior.
- Coordinator rejects ambiguous or unsafe requirements until clarified.

## 2. Design and planning
- Technical Architect maps current implementation, module boundaries, API contracts, data changes, and compatibility.
- Security/Privacy performs an early threat/privacy review for identity, telemetry, evidence, device control, or support-session changes.
- Delivery Manager creates milestones, owners, dependencies, critical path, and exit gates.
- Coordinator records one owner per file/module and identifies which tasks can run concurrently.

## 3. Implementation
- Parallelize only independent tasks with stable contracts and non-overlapping file ownership.
- Backend/API and Database specialists agree on schema/API contracts before dependent client work.
- Dashboard Frontend and Frontend Integration coordinate UI and API adapter ownership.
- Device platform specialists implement only platform-supported, consent-based behavior.
- Integrators reconcile shared interfaces; no silent contract changes.

## 4. Verification
- QA runs targeted tests and relevant regression suites.
- Integration QA validates cross-component flows against acceptance criteria.
- DevOps verifies CI and build reproducibility for affected packages.
- Security/Privacy reviews sensitive changes and verifies denial paths.
- Every check is marked PASS, FAIL, NOT RUN, or BLOCKED with exact command/evidence.

## 5. Review and release
- Independent Reviewer inspects the complete final diff read-only.
- Resolve blockers/high-risk findings and rerun affected checks.
- Documentation specialist updates setup/API/operator docs and release notes.
- Delivery Manager prepares release readiness, migration/rollback, known issues, and manual validation needs.
- Human explicitly approves merge and any deployment/release.

## Required final report
- Summary and acceptance criteria status
- Milestones and agent/file ownership
- Changed files and API/schema impact
- Verification matrix with exact commands and outcomes
- Security/privacy review and reviewer verdict
- Known issues, manual checks, rollback notes
- Human decisions still required