# CadCraft security gate

One workflow in this repository inspects the pull requests of every public CadCraft repository and reports a
`Security inspection` check on each. It is the trusted half of a two-path gate; the other half is each
repository's own test workflows.

| | Trusted inspection (here) | Isolated execution (each repository) |
|---|---|---|
| Check | `Security inspection` | that repository's test checks |
| Started by | A schedule, every ten minutes, from `main` of this repository | `pull_request`, from the pull request's merge commit |
| Pull request code | Read as text in a bare git folder. Never checked out or run. | Checked out and run |
| Credentials | A short-lived token of the `cadcraft-security-gate` app (check runs: write; pull requests: read). No stored key. | Read-only token on fork pull requests, no secrets |
| Reported by | The `cadcraft-security-gate` app | GitHub Actions |
| Can a pull request change it | No. It is in another repository. | Yes, and the inspection flags it when it does |

GitHub's default block on `pull_request_target` stays on. Nothing here uses that event.

## How it holds

- The workflow, the script and the rules are in this repository. A pull request to `cadcraft` or any other
  repository cannot touch them.
- The app's token is issued by GitHub only to `.github/workflows/security-inspection.yml` on `main` here (the
  app's workload federation policy). There is no private key to leak.
- Each repository's ruleset accepts `Security inspection` from that app only. A job of the same name added by a
  pull request is reported by GitHub Actions and does not count.
- If a pull request does not touch `.github/` or the other protected files, the test workflows that ran for it
  are its base branch's, so their results mean what they say. If it does, the inspection fails until an owner has
  read it.

## What is flagged

- Changes to protected paths (`gate/protected-paths.tsv`): `.github/`, `CODEOWNERS`, build files and test
  runners, dependency manifests, `.gitattributes`, `.gitmodules`, executable or native files. In this repository,
  every path.
- New symbolic links, submodule links, files made executable, files that change kind, binary files.
- Added lines the v2 engine (`gate/analyze.py`, rules and host lists in `gate/policy.json`) classifies as Critical, High or Review Required. Informational findings are listed and never block.
- A change too large to read (5,000 files or 20 MB of patch).

Only `success` or `failure` is ever posted. Anything that cannot be finished is a failure. A verdict belongs to
one commit; a new commit has none until it is inspected. Only pull requests against a repository's default branch
get a verdict.

### Owner acknowledgement

An owner listed in `gate/config.json` turns a flagged check green by approving the pull request in a review. It
counts only for the exact commit approved, only from the listed account (matched by id), never from the pull
request's author, and is withdrawn by "request changes" or a dismissal. The next run picks it up, or run the
workflow by hand with the repository and number.

## Setup done (21 December 2026)

- App `cadcraft-security-gate` (App ID 6331387), installed on the 21 repositories in `gate/config.json`.
  Permissions: checks read and write, pull requests read, metadata read. Webhook off. No private key.
- Trust policy `security-gate-inspection-main`: this repository, the workflow file above, branch `main`, events
  `schedule` and `workflow_dispatch`.
- Repository variables here: `SECURITY_GATE_APP_ID`, `SECURITY_GATE_CLIENT_ID`.

## Setup still to do, per repository

Only after the tests in `VALIDATION.md` pass:

1. Ruleset on the default branch: required status check `Security inspection` with source
   `cadcraft-security-gate`; pin the repository's test checks to source GitHub Actions; remove the checks of the
   old `security-audit.yml`; require a pull request with code owner review.
2. `CODEOWNERS` for `.github/` and build files; actions pinned to commits; delete `security-audit.yml`.
3. Actions settings: require actions pinned to a full-length commit SHA.

Add a new public repository to `gate/config.json`, install the app on it, then do the three steps.

## Upkeep

- Run `python3 gate/tests/test_gate.py` after any change (48 tests).
- Try one pull request without posting: `python3 gate/pr_inspect.py dry-run --repo cadcraft --pr 63`
- Pinned actions: change the commit hash and the version comment together.
- GitHub switches scheduled workflows off after 60 days without activity in this repository, and may start them
  late. If inspections stop, check the Actions tab here first.
- Workload federation for GitHub Apps is a public preview (December 2026).

## Limits

- Pattern rules are a tripwire. Code can be written to slip past them. The gate makes a person look.
- A verdict arrives up to about ten minutes after a push, longer if GitHub's scheduler is late.
- Test checks are reported by GitHub Actions like any job. What stops a pull request from faking them is the
  inspection flagging every workflow edit, plus code owner review.
- Repository administrators can bypass rulesets, and direct pushes are not pull requests.
- With one owner, the owner's own flagged pull requests can only merge by bypass.

## Rolling back

Per repository: restore the previous required checks in the ruleset. Here: disable the workflow. Organization:
delete the trust policy, uninstall the app.

## Reliability

The sweep (every ten minutes) is the reconciliation: whatever an event missed, it finds. Around it:

- **Events.** `receiver/` (see its README) turns pull request, review and push events into targeted runs within seconds. It only
  starts the same keyless run; it cannot post a verdict. Setting it up needs an administrator (a host, a dispatch credential limited
  to Actions on this repository, an organization webhook). Until then, the sweep alone applies.
- **No double work.** Runs for one pull request queue behind each other and never cancel a run in progress. A verdict the app has
  already recorded for the same commit is not recorded again, and only the app's own check counts for that, so a look-alike check
  made by a pull request cannot suppress a verdict.
- **Exact commit.** The head that was read is the head that is checked out of the pull request ref, and a verdict is posted only if
  that is still the head afterwards. A newer head gets its own inspection.
- **Fail closed.** Anything that cannot finish (timeout, crash, GitHub unreachable after four tries) posts a failing verdict
  (`error`), retried by the next sweep after ten minutes. A crashed per-pull-request process is tried once more first.
  A timeout is not retried in the same run.
- **Visibility.** Each run's summary page lists the queue (repositories, open pull requests, how many to inspect and why a repository
  could not be listed) and a result table with time per pull request. The run's name says whether it was a complete sweep.
- **Watchdog.** `security-watchdog.yml` (every 30 minutes) opens one issue here if no complete sweep finished within 45 minutes or an
  open pull request has needed a verdict for 30 minutes, and closes it when things are right. A failed watchdog run is itself reported
  by GitHub's own failure e-mail. GitHub disables scheduled workflows after 60 days without repository activity; the issue is how you
  would notice.
