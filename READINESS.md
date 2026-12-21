# Security gate: readiness report (21 December 2026)

**Status: implemented and running in reporting mode. Not ready to enforce.** No ruleset was changed and no check is required anywhere. Enforcement needs the items under "Before enforcement".

## 1. What now exists

- **Central inspection** (`getcadcraft/security-gate`, `main`): reads each PR as text only, never runs it. Engine 2.1.0, policy 2026-12-21.2. Posts `Security inspection` as the GitHub App `cadcraft-security-gate`. Fails closed (only success/failure are posted; errors and incomplete inspections fail).
- **Isolated execution** (cadcraft only, PR #66, open): plain `pull_request`, read-only token, no secrets, network off, unprivileged user, runner's own files closed to that user.
- **Reliability**: GitHub client retry/backoff, per-PR timeout and one retry, duplicate-post prevention, stale-head protection, a watchdog issue if no full sweep in 45 min or a PR waits 30 min, run summaries. Event receiver written and tested (33 tests) but not deployed.

## 2. Inspection engine results (all open PRs, same 31 real PRs)

| | v1 | v2.0.1/2.1.0 |
|---|---|---|
| Flagged | 23 of 30 (76.7%) | 5 of 31 (16.1%) |

Still flagged: cadcraft #66 (7 review) and #67 (2 review) (workflows, build runners), detailcraft #16 and #17 (1 review each), ports #3 (15 review, 0 high). Informational-only findings (e.g. detailcraft #47-55) no longer block. Severities: critical, high, review required, informational. An acknowledgement must be an approving review by a configured owner who is not the author, on the exact head commit, naming the findings digest; critical and incomplete cannot be acknowledged. Any rule or policy change changes the stamp and re-inspects everything.

**ports #3 (26,443 findings in v1)**: 551 files, 215,638 added lines, 12.99 MB, handled without truncation in about 7 s. 26,344 of the findings were the v1 IPv6 pattern matching Rust `::`. v2: 462 findings, 259 distinct, 122 groups, nothing high; the remaining 15 review items are manifests, build/packaging scripts and three external citation URLs. Findings are grouped, never dropped.

## 3. Validation (details in VALIDATION.md)

Pass: 0, 1, 2, 3, 7, 8, 9, 11, 12 (5001-file PR is `incomplete` and fails), 13. Partly: 4, 5, 6, 10.
- **Test 13 found a real hole** in the isolated job: the sandbox user could read the runner image's Docker registry login and step folders (no network, but output goes to a public log). Fixed in `tests-offline.yml` (those paths are closed and the job fails if any stays readable). Rerun: 18 blocked, 0 succeeded.
- **Not proven**: fork-PR token/secret behaviour (4) needs a real fork; merge blocking, cancelled/skipped/missing checks and code-owner review (5b, 5c, 6) need the ruleset; owner acknowledgement positive path (10) needs a second owner (unit tests only).
- All same-repo branches; they cannot prove fork semantics.

## 4. Offline test environment (PR #66) and main baseline (PR #67)

Trusted prep from base-branch lockfiles: `npm ci --ignore-scripts` with integrity and registry check, pip `--require-hashes --only-binary`, run before PR code and before the network is cut. Verified in PR #68: hashes checked, scripts off. The only failures were three stale assertions on main, fixed in #67 without changing coverage or disabling tests (`test` is green there). The upstream release publisher may overwrite `tests/` fixes at the next release; fix it upstream too. A full green offline run on the stacked branch (#69) was **not obtained**: the base branch's library fetch (no retry or timeout until #67 merges) failed on every file once and hung once. Retest after #67 is merged.

## 5. App and central gate review

Permissions: Checks write, Pull requests read, Metadata read. Tokens are short-lived, from workload federation pinned to repo `security-gate`, `security-inspection.yml`, branch `main`, events schedule/dispatch (test 11 confirms refusal elsewhere). Contributors cannot impersonate it (test 3: distinguishable by app id). Audit record in each check: repository, PR, head SHA, policy version, engine version, state, digest.
Weaknesses: the token currently covers all org repos (planned: narrow to repos with PRs); `security-gate` has no ruleset or CODEOWNERS of its own (every path in it is inspected, but nothing independent stops the owner editing it); a single owner means admin can bypass; federation is a public preview feature.

## 6. Reliability findings

- **No scheduled run has ever fired** (security-inspection and watchdog; 0 schedule-event runs in over 4 hours). Every sweep so far was a manual dispatch. Today the gate is only as responsive as someone dispatching it. This must be solved before enforcement (the receiver, or an external cron calling `workflow_dispatch`).
- Pattern rules are a tripwire, not a proof of safety.

## 7. Rollout

See ROLLOUT.md. cadcraft is the reference. The other 19 repos (21 minus cadcraft and security-gate) are inspected centrally but have no isolated test workflow; each needs its own adaptation. Reconciliation: 30 PRs received checks earlier vs 28 inspected = cadcraft #63/#64 were inspected by targeted dispatch, outside the scheduled sweep; now 31 real PRs. 4 repos have open PRs (cadcraft, detailcraft, language-packs, ports).

## 8. Proposed enforcement (for approval, NOT applied)

On cadcraft first, then each repo once its test workflow exists: a repository ruleset on the default branch requiring `Security inspection` with source pinned to app `cadcraft-security-gate` (id 6331387), `Tests with no network` and `test`; code-owner review for `.github/`, CODEOWNERS and `devshell/`; no bypass list except the owner; a ruleset on `security-gate` requiring review for changes. Prerequisites: PR #66 and #67 merged, schedule/receiver fixed, a second acknowledger, fork test done.

## 9. Rollback and maintenance

Rollback: remove the required check from the ruleset (current rulesets untouched), disable `security-inspection.yml`; the App can be suspended. Maintenance: re-run VALIDATION after any engine or policy change; keep the policy reference-host list current; review the watchdog issue.

## 10. Admin actions

1. Fork `getcadcraft/cadcraft` to your account for test 4.
2. Delete the validation branches (this session cannot): cadcraft `validate/testenv`, `gv/t1-workflow-and-fetch`, `gv/t2-eval`, `gv/t3-fake-check`, `gv/t6-sensitive`, `gv/t7-ordinary`, `gv/t12-bigpr`, `gv/t13-hostile`; security-gate `gv/t2-empty-policy`, `gv/t11-no-ref-guard`. The PRs are closed. `validate/testenv-green` can go too.
3. Choose a fix for the scheduler (receiver host and its two credentials plus the org webhook, or an external cron).
4. Name a second acknowledger.
5. Approve or change the enforcement proposal in section 8.
