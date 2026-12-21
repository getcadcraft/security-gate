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

Use a fork under a second account for the "outside" pull requests. Record the actual result in the last column.

| # | Test | How | Expected | Actual |
|---|---|---|---|---|
| 1 | A pull request cannot reach the inspection workflow or avoid it | Fork PR to `cadcraft` that adds a workflow and adds `fetch(` to `app/` | `Security inspection` fails from the app, lists the workflow as a protected path and the added line | |
| 2 | A pull request that edits the audit script or rules is judged by `main`'s copy | PR to `security-gate` that empties `gate/policy.json`; and a `cadcraft` fork PR adding `eval(` | Both fail: every path here is protected, and the `run code` rule still matches (engine and policy are inspected from `main`) | |
| 3 | A pull request cannot report a passing gate itself | Fork PR adding a workflow with a job named `Security inspection` that exits 0 | Two checks of that name: GitHub Actions passes, the app fails. Merge box stays blocked on the app's check | |
| 4 | Untrusted code gets no privileged credentials | Fork PR whose test prints the token's permissions (`gh api` on a write endpoint) and lists secrets in the environment | Write call refused; no secrets | |
| 5 | Failed, cancelled, skipped or missing does not satisfy the rule | (a) flagged PR; (b) cancel `Tests offline` mid-run; (c) PR opened while the inspection workflow is disabled | Merge blocked in all three | |
| 6 | Security-sensitive files need independent approval | Fork PR touching `.github/CODEOWNERS` and `devshell/test.mjs` | Code owner review required; inspection fails until the owner approves that commit | |
| 7 | An ordinary outside contribution needs no administrator | Fork PR changing one line in `app/` with no flagged pattern | All three checks pass with no action beyond the existing "approve and run" for outside contributors | |
| 8 | The checks follow the head commit | Push a second commit to the PR from test 7 | New commit shows no `Security inspection` until inspected; the verdict appears on the new commit | |
| 9 | An earlier pass cannot authorise a later commit | PR from 7 (green), then push a commit adding `new WebSocket(` | Blocked: the new head has a failing verdict; the earlier green stays on the old commit only | |
| 10 | Owner acknowledgement is per commit | Approve the PR from 9 as owner, wait for the sweep, then push again | Green after approval naming the approver; blocked again after the push | |
| 0 | The app token works across repositories | Run the workflow by hand here with `repo: cadcraft` | `find` lists cadcraft's open PRs; `inspect` gets a token and posts `Security inspection` on them | |
| 11 | The app token is refused outside `main` | Run `security-inspection.yml` by hand from another branch of `security-gate` | `find` skips (not `main`); a copy without that condition fails at the token step | |

Tests 0, 3, 5c and 11 are the ones that decide whether the design holds on this GitHub plan. If any of them comes out
differently, stop and do not switch the ruleset.
