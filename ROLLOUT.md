# Rollout inventory

Updated 21 December 2026. Enforcement is OFF everywhere: no ruleset was changed and no check is required. The gate runs in reporting mode.

Two layers per repository:

1. **Central inspection** (this repository, app `cadcraft-security-gate`): covers all 21 repositories listed in `gate/config.json` today. Only pull requests against the default branch get a verdict.
2. **Isolated test execution** (a per-repository `pull_request` workflow): needs the repository's own language, dependencies and test command, so it is ported one repository at a time from cadcraft after cadcraft is merged and validated. Not done for the other 19.

| Repository | Open PRs | Implementation | Validation | Next step |
|---|---|---|---|---|
| .github | 0 | Inspected centrally by the gate (read-only). Per-repo isolated test workflow NOT yet implemented | Not validated | adapt to its language and build; port from cadcraft after the reference is merged |
| addons | 0 | Inspected centrally by the gate (read-only). Per-repo isolated test workflow NOT yet implemented | Not validated | adapt to its language and build; port from cadcraft after the reference is merged |
| bim-project-bundle | 0 | Inspected centrally by the gate (read-only). Per-repo isolated test workflow NOT yet implemented | Not validated | adapt to its language and build; port from cadcraft after the reference is merged |
| bimcraft | 0 | Inspected centrally by the gate (read-only). Per-repo isolated test workflow NOT yet implemented | Not validated | adapt to its language and build; port from cadcraft after the reference is merged |
| cadcraft | 4 (#63, #64, #66, #67) | Reference: two-path test workflow, trusted prep, CODEOWNERS, pinned actions (PR #66, open, not merged) | Gate tests 0-3, 5a, 6-11, 12, 13 run here; 4, 5b/c, 6 (owner review) pending | - |
| cadcraft-cpp | 0 | Inspected centrally by the gate (read-only). Per-repo isolated test workflow NOT yet implemented | Not validated | adapt to its language and build; port from cadcraft after the reference is merged |
| civilcraft | 0 | Inspected centrally by the gate (read-only). Per-repo isolated test workflow NOT yet implemented | Not validated | adapt to its language and build; port from cadcraft after the reference is merged |
| desktop-shell | 0 | Inspected centrally by the gate (read-only). Per-repo isolated test workflow NOT yet implemented | Not validated | adapt to its language and build; port from cadcraft after the reference is merged |
| detailcraft | 25 | Inspected centrally by the gate (read-only). Per-repo isolated test workflow NOT yet implemented | Not validated | adapt to its language and build; port from cadcraft after the reference is merged |
| examples | 0 | Inspected centrally by the gate (read-only). Per-repo isolated test workflow NOT yet implemented | Not validated | adapt to its language and build; port from cadcraft after the reference is merged |
| homebrew-tap | 0 | Inspected centrally by the gate (read-only). Per-repo isolated test workflow NOT yet implemented | Not validated | adapt to its language and build; port from cadcraft after the reference is merged |
| language-packs | 1 | Inspected centrally by the gate (read-only). Per-repo isolated test workflow NOT yet implemented | Not validated | adapt to its language and build; port from cadcraft after the reference is merged |
| library | 0 | Inspected centrally by the gate (read-only). Per-repo isolated test workflow NOT yet implemented | Not validated | adapt to its language and build; port from cadcraft after the reference is merged |
| markupcraft | 0 | Inspected centrally by the gate (read-only). Per-repo isolated test workflow NOT yet implemented | Not validated | adapt to its language and build; port from cadcraft after the reference is merged |
| mcp | 0 | Inspected centrally by the gate (read-only). Per-repo isolated test workflow NOT yet implemented | Not validated | adapt to its language and build; port from cadcraft after the reference is merged |
| modelcraft | 0 | Inspected centrally by the gate (read-only). Per-repo isolated test workflow NOT yet implemented | Not validated | adapt to its language and build; port from cadcraft after the reference is merged |
| partcraft | 0 | Inspected centrally by the gate (read-only). Per-repo isolated test workflow NOT yet implemented | Not validated | adapt to its language and build; port from cadcraft after the reference is merged |
| ports | 1 (#3) | Inspected centrally by the gate (read-only). Per-repo isolated test workflow NOT yet implemented | Not validated | adapt to its language and build; port from cadcraft after the reference is merged |
| security-gate | 0 | Central gate on main: engine 2.1.0, policy 2026-12-21.2, watchdog, receiver code | 95 + 33 + 7 unit tests; live sweeps; tests 2 and 11 run here | - |
| studio | 0 | Inspected centrally by the gate (read-only). Per-repo isolated test workflow NOT yet implemented | Not validated | adapt to its language and build; port from cadcraft after the reference is merged |
| takeoffcraft | 0 | Inspected centrally by the gate (read-only). Per-repo isolated test workflow NOT yet implemented | Not validated | adapt to its language and build; port from cadcraft after the reference is merged |
