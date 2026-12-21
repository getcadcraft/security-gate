#!/usr/bin/env python3
"""Watchdog for the security gate: is the sweep running, and does every open pull request have a verdict?

It runs on its own schedule (security-watchdog.yml), reads public data with the workflow's own token, and raises one
issue in this repository when
  - no complete sweep has finished within WATCHDOG_MAX_SWEEP_MINUTES (the schedule did not fire, was disabled, or failed), or
  - an open pull request has needed a verdict for longer than WATCHDOG_MAX_PR_MINUTES (a missed sweep, a stuck run).
When both are fine again it comments and closes that issue. It never posts a verdict and has no way to: it holds no
credential of the security-gate app. Text from pull requests is never written into the issue, only repository names,
pull request numbers and times.
"""
import argparse
import calendar
import json
import os
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import pr_inspect as gate  # noqa: E402

TITLE = 'Security gate: sweeps are late or pull requests are waiting for a verdict'
WORKFLOW = 'security-inspection.yml'
BOT = 'github-actions[bot]'
MAX_SWEEP_MINUTES = int(os.environ.get('WATCHDOG_MAX_SWEEP_MINUTES', '45'))
MAX_PR_MINUTES = int(os.environ.get('WATCHDOG_MAX_PR_MINUTES', '30'))


def _ts(text):
    try:
        return calendar.timegm(time.strptime(text, '%Y-%m-%dT%H:%M:%SZ'))
    except (TypeError, ValueError):
        return None


def is_full_sweep(run):
    """A run that looked at every open pull request: the scheduled one, or a manual one with no repository or number.
    (The workflow's run-name says which; a run for one pull request does not count as a heartbeat.)"""
    title = (run.get('display_title') or run.get('name') or '')
    return title.startswith('sweep (scheduled)') or title.startswith('sweep (all/all')


def last_sweep(gh_self, now=None):
    """(seconds since the newest complete, successful sweep finished, its run id) or (None, None)."""
    runs = gh_self.get(f'/actions/workflows/{WORKFLOW}/runs', status='success', per_page=50).get('workflow_runs', [])
    best = None
    for r in runs:
        if r.get('conclusion') == 'success' and is_full_sweep(r):
            t = _ts(r.get('updated_at'))
            if t and (best is None or t > best[0]):
                best = (t, r.get('id'))
    if not best:
        return None, None
    return (now or time.time()) - best[0], best[1]


def waiting_pulls(cfg, app_id, now=None):
    """[(repo, number, minutes)] for open pull requests that need a verdict and have for longer than MAX_PR_MINUTES,
    and the repositories that could not be listed."""
    now = now or time.time()
    waiting, unlisted = [], []
    for name in cfg['repositories']:
        try:
            gh = gate.github_for(cfg, name)
            for pr in gate.open_pulls(gh):
                if gate.needs_inspection(gh, pr, cfg, app_id):
                    since = max(_ts(pr.get('updated_at')) or 0, _ts(pr.get('created_at')) or 0)
                    minutes = int((now - since) / 60) if since else 10 ** 6
                    if minutes >= MAX_PR_MINUTES:
                        waiting.append((name, int(pr['number']), minutes))
        except gate.InspectionError:
            unlisted.append(name)
    return waiting, unlisted


def assess(sweep_age, waiting, unlisted):
    """(problems [str], ok bool). Nothing from a pull request is in the text."""
    problems = []
    if sweep_age is None:
        problems.append('No complete sweep has finished in the recent run history.')
    elif sweep_age > MAX_SWEEP_MINUTES * 60:
        problems.append(f'The last complete sweep finished {int(sweep_age // 60)} minutes ago (limit {MAX_SWEEP_MINUTES}).')
    for name, n, minutes in waiting:
        problems.append(f'{name}#{n} has needed a verdict for {minutes} minutes (limit {MAX_PR_MINUTES}).')
    for name in unlisted:
        problems.append(f'The pull requests of {name} could not be listed.')
    return problems, not problems


def find_issue(gh_self):
    for i in gh_self.get('/issues', state='open', per_page=100, creator=BOT):
        if i.get('title') == TITLE and 'pull_request' not in i and (i.get('user') or {}).get('login') == BOT:
            return i
    return None


def body_for(problems, sweep_age, run_id, stamp):
    lines = ['The security gate is behind. This issue is kept by `gate/watchdog.py` and closes itself when things are right again.', '']
    lines += [f'- {p}' for p in problems]
    lines += ['', f'Last complete sweep run: {run_id or "none found"}; age {int(sweep_age // 60) if sweep_age is not None else "unknown"} min.',
              f'Checked at {stamp}.', '',
              'What to do: open the Actions tab of this repository, check that "Security inspection" is enabled (GitHub turns scheduled '
              'workflows off after 60 days without repository activity) and look at the latest run. Run it by hand with "Run workflow" if needed. '
              'While a pull request has no verdict, its required check stays pending and it cannot be merged: nothing merges unaudited.']
    return '\n'.join(lines)


def reconcile(gh_self, problems, sweep_age, run_id, now_text):
    """Open, update or close the one alert issue. Returns what it did."""
    issue = find_issue(gh_self)
    if problems:
        body = body_for(problems, sweep_age, run_id, now_text)
        if issue is None:
            gh_self.post('/issues', {'title': TITLE, 'body': body})
            return 'opened'
        if (issue.get('body') or '').split('Checked at')[0] != body.split('Checked at')[0]:
            gh_self.patch(f"/issues/{issue['number']}", {'body': body})
            return 'updated'
        return 'unchanged'
    if issue is not None:
        gh_self.post(f"/issues/{issue['number']}/comments", {'body': f'Sweeps are current and no pull request is waiting (checked {now_text}). Closing.'})
        gh_self.patch(f"/issues/{issue['number']}", {'state': 'closed', 'state_reason': 'completed'})
        return 'closed'
    return 'ok'


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument('--dry-run', action='store_true', help='print what is wrong, change nothing')
    args = ap.parse_args(argv)
    cfg = gate.load_config()
    app_id = os.environ.get('SECURITY_GATE_APP_ID', '')
    if not app_id.isdigit():
        print('SECURITY_GATE_APP_ID is not set', file=sys.stderr)
        return 1
    gh_self = gate.github_for(cfg, 'security-gate')
    now = time.time()
    stamp = time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime(now))
    try:
        age, run_id = last_sweep(gh_self, now)
        waiting, unlisted = waiting_pulls(cfg, app_id, now)
    except gate.InspectionError as e:
        print(f'The watchdog could not read GitHub: {e}', file=sys.stderr)
        return 1            # a failed run of this workflow is itself noticed by GitHub's own failure e-mail
    problems, ok = assess(age, waiting, unlisted)
    print('OK' if ok else 'PROBLEMS')
    for p in problems:
        print(' - ' + p)
    action = 'dry run' if args.dry_run else reconcile(gh_self, problems, age, run_id, stamp)
    gate.write_summary(f'## Watchdog\n\nChecked {stamp}: **{"all well" if ok else "problems"}**; issue: {action}.\n\n' + ''.join(f'- {p}\n' for p in problems))
    return 0


if __name__ == '__main__':
    sys.exit(main())
