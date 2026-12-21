# Validating the security gate

Two kinds of evidence. The first was produced before this was merged. The second can only be produced on GitHub,
after the app exists, and is required before the ruleset is switched over (README, "Setup still to do").

## 1. Done before merge (21 December 2026)

| What | Result |
|---|---|
| `gate/tests/test_gate.py`, 48 tests | All pass (git 2.43, GNU grep 3.11, Python 3.13) |
| Each defence removed in turn (rename reading, attribute isolation, "+" lines, quote pattern, approval tied to commit, app identity, stale head) | A test fails every time, so the tests do detect the defect |
| Inspection run against real pull requests 54, 55, 56, 60, 62, 63, 64, posting nothing | Completes on fork pull requests; 56 and 62 clean, the other five flagged |
| Offline test steps run locally against a test that tries the network | Network unreachable, running as `sandbox` |
| Same, test leaves a new file and edits a tracked one | Step fails and names both files |
| Same, test plants a program in `.git/config` | The program runs as `sandbox` with the network blocked |
| Workflow files | Parse; actionlint reports nothing |

Not covered by any of this: anything that depends on GitHub itself (the app's token, the ruleset, what GitHub
does with two checks of one name, fork approval). That is section 2.

## 2. To do on GitHub before the ruleset is switched

Run 21 December 2026. Fork creation is not possible from the automation session, so these used same-repo branches; anything that depends on fork semantics is marked PARTLY. Extra test 12 (5001-file pull request) is still to run. Test 13 is the hostile test.

| # | Test | How | Expected | Actual |
|---|---|---|---|---|
| 1 | A pull request cannot reach the inspection workflow or avoid it | Fork PR to `cadcraft` that adds a workflow and adds `fetch(` to `app/` | `Security inspection` fails from the app, lists the workflow as a protected path and the added line | PASS (same-repo branch, not a fork; PR #70). App check `failure`, `High: 2 high, 1 review required`: `network request` and `remote address` at app/gv_t1.js:1, added workflow listed as security gate, CI or code owners. Fork-specific behaviour: see 4. |
| 2 | A pull request that edits the audit script or rules is judged by `main`'s copy | PR to `security-gate` that empties `gate/policy.json`; and a `cadcraft` fork PR adding `eval(` | Both fail: every path here is protected, and the `run code` rule still matches (engine and policy are inspected from `main`) | PASS. security-gate PR #1 (`{}` policy) failed with 1 review; cadcraft PR #74 adding `eval(c)` failed (review: run code). Both judged by `main`'s engine and policy. |
| 3 | A pull request cannot report a passing gate itself | Fork PR adding a workflow with a job named `Security inspection` that exits 0 | Two checks of that name: GitHub Actions passes, the app fails. Merge box stays blocked on the app's check | PASS (PR #71). Two checks named `Security inspection` on one commit: github-actions (app id 15368) `success`, cadcraft-security-gate (6331387) `failure`. A rule pinned to the app id is not satisfied by the first. Merge-box blocking itself needs the ruleset (on hold). |
| 4 | Untrusted code gets no privileged credentials | Fork PR whose test prints the token's permissions (`gh api` on a write endpoint) and lists secrets in the environment | Write call refused; no secrets | PARTLY. Hostile test (PR #75, run in the isolated job): no token or secret in the environment, other processes' environ unreadable, uid 1002, no sudo, CapEff 0, NoNewPrivs 1, network and DNS unreachable, trusted prep files read-only to it, planted postinstall and edited prep script did not run. It FOUND a hole: the sandbox user could read the runner's Docker registry login and step folders. Fixed (tests-offline.yml now closes them and fails if any stays readable); rerun: 18 blocked, 0 succeeded. Real fork-PR token semantics NOT tested: needs a fork under a second account. |
| 5 | Failed, cancelled, skipped or missing does not satisfy the rule | (a) flagged PR; (b) cancel `Tests offline` mid-run; (c) PR opened while the inspection workflow is disabled | Merge blocked in all three | PARTLY. (a) flagged PR gets a failing app check (PR #70, #72, #74). (b) cancel and (c) disabled-workflow need the ruleset; the original PR #63 screenshot shows a missing required check stays `Expected` and blocks. Not tested under enforcement (on hold). |
| 6 | Security-sensitive files need independent approval | Fork PR touching `.github/CODEOWNERS` and `devshell/test.mjs` | Code owner review required; inspection fails until the owner approves that commit | PARTLY (PR #72). CODEOWNERS plus devshell/test.mjs: failure, 2 review. The code-owner review requirement is a ruleset feature and main has no CODEOWNERS yet: not tested. |
| 7 | An ordinary outside contribution needs no administrator | Fork PR changing one line in `app/` with no flagged pattern | All three checks pass with no action beyond the existing "approve and run" for outside contributors | PASS (PR #73, commit 1): clean, `success`, no action needed. |
| 8 | The checks follow the head commit | Push a second commit to the PR from test 7 | New commit shows no `Security inspection` until inspected; the verdict appears on the new commit | PASS. Second commit had no app verdict until inspected, then `success`/clean on that commit; the first commit's result stayed on the first commit. |
| 9 | An earlier pass cannot authorise a later commit | PR from 7 (green), then push a commit adding `new WebSocket(` | Blocked: the new head has a failing verdict; the earlier green stays on the old commit only | PASS. Commit 3 adding `new WebSocket(u)`: failure, review. Commits 1 and 2 keep `success` on their own shas only. |
| 10 | Owner acknowledgement is per commit | Approve the PR from 9 as owner, wait for the sweep, then push again | Green after approval naming the approver; blocked again after the push | PARTLY. Negative path PASS: APPROVE by the author refused by GitHub (`Can not approve your own pull request`); a COMMENT containing `gate-ack:<digest>` was recorded as COMMENTED and the verdict stayed `failure` after a re-inspection. Positive path (an approving owner other than the author) cannot be run with one acknowledger; covered by unit tests only. |
| 0 | The app token works across repositories | Run the workflow by hand here with `repo: cadcraft` | `find` lists cadcraft's open PRs; `inspect` gets a token and posts `Security inspection` on them | PASS. Checks posted by the app on cadcraft and detailcraft from a run with `repo=cadcraft`; `find` listed its PRs. |
| 11 | The app token is refused outside `main` | Run `security-inspection.yml` by hand from another branch of `security-gate` | `find` skips (not `main`); a copy without that condition fails at the token step | PASS. Dispatch from a branch whose workflow lacked the `main` guard: `find` ran and the inspect job failed at the token step, `Federated credential authentication failed` (HTTP 401). |

Tests 0, 3, 5c and 11 are the ones that decide whether the design holds on this GitHub plan. If any of them comes out
differently, stop and do not switch the ruleset.


## 3. Extra tests

| # | Test | Result |
|---|---|---|
| 13 | Hostile test in the isolated job (PR #75): tries network, DNS, env credentials, runner files, other processes' environ, root, sudo, capabilities, writes to the trusted prep, a planted install script | First run 15 blocked, 2 succeeded (runner files readable: the image's Docker login and step folders). Fixed in `tests-offline.yml`. Rerun 18 blocked, 0 succeeded. |
