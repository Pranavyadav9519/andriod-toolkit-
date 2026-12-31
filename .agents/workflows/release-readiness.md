# DroidCheck Release Readiness Gate

A release is ready for human consideration only when each applicable gate has evidence.

- [ ] Acceptance criteria reviewed against implemented behavior.
- [ ] API and database compatibility/migrations documented.
- [ ] Unit, component, integration, and regression tests run where applicable.
- [ ] Android/desktop/iOS/WearOS builds and platform checks reported accurately.
- [ ] Security/privacy review completed for sensitive changes.
- [ ] Consent, revocation, authorization, and tenant isolation denial paths verified where applicable.
- [ ] CI required checks pass without bypasses.
- [ ] Independent read-only review has no unresolved blocking/high-risk findings.
- [ ] Documentation, changelog, and operator notes updated.
- [ ] Deployment, backup, migration, monitoring, and rollback plans documented.
- [ ] Known issues and unrun/manual checks explicitly listed.
- [ ] Human reviewer approves merge.
- [ ] Human operator separately approves production deployment/release.

Use PASS / FAIL / NOT RUN / BLOCKED. Missing evidence is not a pass.