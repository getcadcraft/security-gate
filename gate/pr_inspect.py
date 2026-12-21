#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""
pr_inspect.py: the trusted half of CadCraft's security gate (see README.md).

It reads pull requests in the organization's public repositories as TEXT ONLY and reports the result on each as a
check run named in config.json, created with the security-gate GitHub App so that nothing else can report under
that name. It never checks out, builds, imports or runs anything from a pull request.

It lives in getcadcraft/security-gate and is started only by that repository's security-inspection.yml on main. A
pull request to any other repository cannot reach this file, the rules or the workflow at all.

    pr_inspect.py find                            which open pull requests need an inspection now (JSON list)
    pr_inspect.py run --prs '[["cadcraft",63]]'   inspect those and post the check run on each head commit
    pr_inspect.py dry-run --repo cadcraft --pr 63 inspect one and print the report; posts nothing

Environment: GH_TOKEN (optional for dry-run), SECURITY_GATE_APP_ID (find: the numeric id of the security-gate app,
to tell its check runs from any other).

Standard library only, plus git and GNU grep from the runner image. The patterns run in GNU grep, not in Python's
re, because grep cannot be made to backtrack: a pull request cannot stall the inspection with a crafted line.
"""
import argparse
import json
import os
import re
import secrets
import shutil
import subprocess
import sys
import tempfile
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass

HERE = os.path.dirname(os.path.abspath(__file__))
EMPTY_TREE = '4b825dc642cb6eb9a060e54bf8d69288fbee4904'
SHA_RE = re.compile(r'^[0-9a-f]{40}$')
REPO_RE = re.compile(r'^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$')
HUNK_RE = re.compile(rb'^@@ -\d+(?:,(\d+))? \+(\d+)(?:,(\d+))? @@')
# The only conclusions this program may post. "neutral" and "skipped" satisfy a required check on GitHub, so they
# are never used: anything that is not a clean pass is a failure.
CONCLUSIONS = ('success', 'failure')


class InspectionError(Exception):
    """The inspection could not be completed. Always reported as a failure (fail closed)."""


class Stale(Exception):
    """The pull request moved on while it was being inspected. Nothing is posted; the next sweep takes the new head."""


# ---------------------------------------------------------------------------------------------------------------
# Configuration, read from this folder (default branch) only
# ---------------------------------------------------------------------------------------------------------------

def load_tsv(path):
    out = []
    with open(path, encoding='utf-8') as f:
        for n, line in enumerate(f, 1):
            line = line.rstrip('\n')
            if not line.strip() or line.startswith('#'):
                continue
            if '\t' not in line:
                raise InspectionError(f'{os.path.basename(path)} line {n}: expected name<TAB>pattern')
            name, pat = line.split('\t', 1)
            out.append((name.strip(), pat))
    if not out:
        raise InspectionError(f'{os.path.basename(path)} has no rules')
    return out


def load_config(folder=HERE):
    with open(os.path.join(folder, 'config.json'), encoding='utf-8') as f:
        cfg = json.load(f)
    cfg['rules'] = load_tsv(os.path.join(folder, 'rules.tsv'))
    cfg['protected'] = [(label, re.compile(pat, re.I)) for label, pat in load_tsv(os.path.join(folder, 'protected-paths.tsv'))]
    cfg['ack_ids'] = {int(a['id']) for a in cfg.get('acknowledgers', [])}
    return cfg


NAME_RE = re.compile(r'^[A-Za-z0-9_.-]+$')


def for_repo(cfg, name):
    """The configuration for one repository: the shared rules plus that repository's extra protected paths."""
    if name not in cfg['repositories'] or not NAME_RE.match(name):
        raise InspectionError(f'{name!r} is not a repository this gate covers (config.json)')
    out = dict(cfg)
    out['protected'] = [(label, re.compile(pat, re.I)) for label, pat in cfg.get('extra_protected', {}).get(name, [])] + cfg['protected']
    return out


def github_for(cfg, name):
    return GitHub(f"{cfg['owner']}/{name}", os.environ.get('GH_TOKEN'))


# ---------------------------------------------------------------------------------------------------------------
# git, hardened: no system or user configuration, no prompts, no attributes or drivers from the inspected commits
# ---------------------------------------------------------------------------------------------------------------

def tool_env():
    """The environment for git and grep: nothing that carries a credential."""
    drop = ('GH_TOKEN', 'GITHUB_TOKEN', 'ACTIONS_RUNTIME_TOKEN', 'ACTIONS_ID_TOKEN_REQUEST_TOKEN', 'ACTIONS_ID_TOKEN_REQUEST_URL')
    return {k: v for k, v in os.environ.items() if k not in drop}


def git_env():
    env = {k: v for k, v in tool_env().items() if not k.startswith('GIT_')}
    env.update(GIT_CONFIG_NOSYSTEM='1', GIT_CONFIG_GLOBAL=os.devnull, GIT_TERMINAL_PROMPT='0', GIT_ATTR_NOSYSTEM='1',
               GIT_ASKPASS='true', LC_ALL='C')
    for k in ('GIT_SSL_CAINFO',):                      # a proxy's certificate bundle, when the host sets one
        if k in os.environ:
            env[k] = os.environ[k]
    return env


def git(gitdir, *args, timeout=180, ok=(0,)):
    cmd = ['git', *(['--git-dir', gitdir] if gitdir else []), '-c', 'core.quotePath=false', '-c', 'core.hooksPath=' + os.devnull,
           '-c', 'protocol.ext.allow=never', *args]
    try:
        r = subprocess.run(cmd, env=git_env(), stdin=subprocess.DEVNULL, capture_output=True, timeout=timeout)
    except subprocess.TimeoutExpired:
        raise InspectionError('git ' + args[0] + ' timed out')
    if r.returncode not in ok:
        raise InspectionError('git ' + args[0] + ' failed: ' + r.stderr.decode('utf-8', 'replace').strip()[-300:])
    return r.stdout


def new_bare(gitdir):
    """An empty bare folder (objects only, never a working tree) that also holds the empty tree for --attr-source."""
    git(None, 'init', '-q', '--bare', gitdir, timeout=30)
    git(gitdir, 'hash-object', '-t', 'tree', '-w', '--stdin', timeout=30)     # stdin is empty: writes the empty tree


DIFF_FLAGS = ['--no-color', '--no-ext-diff', '--no-textconv', '--no-renames', '--ignore-submodules=none',
              '--src-prefix=a/', '--dst-prefix=b/']


def diff(gitdir, base, head, *flags, timeout=180):
    # --attr-source=<empty tree>: .gitattributes in the pull request cannot mark a file "binary" or "-diff" to hide it.
    return git(gitdir, '--attr-source=' + EMPTY_TREE, 'diff', *DIFF_FLAGS, *flags, base, head, '--', timeout=timeout)


# ---------------------------------------------------------------------------------------------------------------
# The inspection itself: pure functions of two commits in a local git folder
# ---------------------------------------------------------------------------------------------------------------

@dataclass
class Finding:
    kind: str        # 'protected path' | 'file kind' | 'binary' | 'rule' | 'limit'
    label: str       # what it is about (rule name, path label)
    path: str = ''
    line: int = 0
    text: str = ''


def changed_paths(gitdir, base, head):
    """[(status, old_mode, new_mode, path)] for every path the pull request touches. Renames are shown as a delete
    and an add (--no-renames), so a file moved into place is read in full, like a new file."""
    raw = diff(gitdir, base, head, '--raw', '-z', '--no-abbrev')
    parts = raw.split(b'\0')
    out = []
    i = 0
    while i < len(parts) and parts[i]:
        meta = parts[i].decode('ascii', 'replace')
        if not meta.startswith(':') or i + 1 >= len(parts):
            raise InspectionError('unexpected output from git diff --raw')
        f = meta[1:].split(' ')
        out.append((f[4][:1], f[0], f[1], parts[i + 1].decode('utf-8', 'surrogateescape')))
        i += 2
    return out


def added_lines(patch):
    """[(path, line_number, bytes)] for every added line of a `git diff --unified=0` patch.

    A hunk header says how many removed and added lines follow, and exactly that many are consumed. So a line's own
    text can never be taken for a header: an added line that itself begins with "+", "+++", "@@" or "diff --git" is
    still read as an added line. (The earlier scan dropped every added line whose text began with "+".)"""
    out = []
    path = '?'
    minus = plus = 0
    lineno = 0
    for line in patch.split(b'\n'):
        if minus or plus:
            c = line[:1]
            if c == b'-' and minus:
                minus -= 1
            elif c == b'+' and plus:
                out.append((path, lineno, line[1:]))
                plus -= 1
                lineno += 1
            elif c == b'\\':                           # "\ No newline at end of file"
                continue
            else:
                raise InspectionError('the patch does not parse (a hunk is shorter than its header says)')
            continue
        if line.startswith(b'+++ '):
            p = line[4:]
            path = (p[2:] if p.startswith(b'b/') else p).decode('utf-8', 'surrogateescape')
        elif line.startswith(b'@@ '):
            m = HUNK_RE.match(line)
            if not m:
                raise InspectionError('the patch does not parse (hunk header)')
            minus = int(m.group(1)) if m.group(1) is not None else 1
            lineno = int(m.group(2))
            plus = int(m.group(3)) if m.group(3) is not None else 1
    if minus or plus:
        raise InspectionError('the patch does not parse (it ends inside a hunk)')
    return out


def match_rules(lines, rules, workdir):
    """Run every rule over the added lines with GNU grep -E -i. Returns [(rule name, index into lines)]."""
    if not lines:
        return []
    # One added line per line of the file. A lone carriage return or a NUL inside a line stays inside it (-a).
    src = os.path.join(workdir, 'added.txt')
    with open(src, 'wb') as f:
        for _, _, text in lines:
            f.write(text.replace(b'\n', b' ') + b'\n')
    env = dict(tool_env(), LC_ALL='C')
    hits = []
    for name, pat in rules:
        try:
            r = subprocess.run(['grep', '-n', '-a', '-E', '-i', '-e', pat, '--', src], env=env, capture_output=True, timeout=120)
        except subprocess.TimeoutExpired:
            raise InspectionError(f"rule '{name}' timed out")
        if r.returncode == 1:
            continue
        if r.returncode != 0:
            raise InspectionError(f"rule '{name}' could not run: " + r.stderr.decode('utf-8', 'replace').strip()[:200])
        for row in r.stdout.split(b'\n'):
            n, sep, _ = row.partition(b':')
            if sep and n.isdigit():
                hits.append((name, int(n) - 1))
    return hits


def inspect_commits(gitdir, base, head, cfg, workdir):
    """Everything in `head` that is not in `base`, judged against the rules. Returns a list of Finding."""
    findings = []
    paths = changed_paths(gitdir, base, head)
    if len(paths) > cfg['max_changed_paths']:
        return [Finding('limit', f"{len(paths)} files changed: too many to inspect automatically")]

    for status, old_mode, new_mode, path in paths:
        for label, rx in cfg['protected']:
            if rx.search(path):
                findings.append(Finding('protected path', label, path, text={'A': 'added', 'D': 'deleted', 'M': 'changed', 'T': 'changed kind'}.get(status, status)))
                break
        if new_mode == '120000':
            findings.append(Finding('file kind', 'symbolic link', path))
        elif new_mode == '160000':
            findings.append(Finding('file kind', 'link to another repository (submodule)', path))
        elif new_mode == '100755' and old_mode != '100755':
            findings.append(Finding('file kind', 'file made executable', path))
        elif status == 'T':
            findings.append(Finding('file kind', 'file changed kind', path))

    numstat = diff(gitdir, base, head, '--numstat', '-z')
    for row in numstat.split(b'\0'):
        if row.startswith(b'-\t-\t'):
            findings.append(Finding('binary', 'binary file (cannot be read here)', row[4:].decode('utf-8', 'surrogateescape')))

    patch = diff(gitdir, base, head, '--unified=0', timeout=300)
    if len(patch) > cfg['max_patch_bytes']:
        findings.append(Finding('limit', f"the change is {len(patch) // 1000000} MB of text: too large to inspect automatically"))
        return findings
    lines = added_lines(patch)
    for name, idx in match_rules(lines, cfg['rules'], workdir):
        p, n, text = lines[idx]
        findings.append(Finding('rule', name, p, n, text.decode('utf-8', 'replace')))
    return findings


# ---------------------------------------------------------------------------------------------------------------
# GitHub
# ---------------------------------------------------------------------------------------------------------------

class GitHub:
    def __init__(self, repo, token=None, api=None):
        if not REPO_RE.match(repo or ''):
            raise InspectionError('GITHUB_REPOSITORY is not owner/name')
        self.repo, self.token = repo, token
        self.api = (api or os.environ.get('GITHUB_API_URL') or 'https://api.github.com').rstrip('/')

    def request(self, method, path, params=None, body=None):
        url = f'{self.api}/repos/{self.repo}{path}'
        if params:
            url += '?' + urllib.parse.urlencode(params)
        headers = {'Accept': 'application/vnd.github+json', 'X-GitHub-Api-Version': '2022-11-28', 'User-Agent': 'cadcraft-security-gate'}
        if self.token:
            headers['Authorization'] = 'Bearer ' + self.token
        data = json.dumps(body).encode() if body is not None else None
        if data:
            headers['Content-Type'] = 'application/json'
        req = urllib.request.Request(url, data=data, method=method, headers=headers)
        try:
            with urllib.request.urlopen(req, timeout=30) as r:
                return json.loads(r.read().decode('utf-8') or 'null')
        except urllib.error.HTTPError as e:
            raise InspectionError(f'GitHub API {method} {path.split("?")[0]} answered {e.code}')
        except (urllib.error.URLError, TimeoutError) as e:
            raise InspectionError(f'GitHub API {method} {path} could not be reached')

    def get(self, path, **params):
        return self.request('GET', path, params or None)

    def pages(self, path, key=None, **params):
        out, page = [], 1
        while page <= 20:
            r = self.get(path, per_page=100, page=page, **params)
            items = r[key] if key else r
            out += items
            if len(items) < 100:
                break
            page += 1
        return out

    def post(self, path, body):
        return self.request('POST', path, body=body)


def acknowledged_by(gh, pr, cfg):
    """The login of an owner (config.json "acknowledgers", matched by numeric id) whose LATEST decisive review is an
    approval of exactly this head commit, or None. A comment does not replace an approval; a later "changes
    requested" or a dismissal does. The author cannot acknowledge their own pull request."""
    head = pr['head']['sha']
    last = {}
    for r in gh.pages(f"/pulls/{pr['number']}/reviews"):
        if r.get('user') and r.get('state') in ('APPROVED', 'CHANGES_REQUESTED', 'DISMISSED'):
            last[int(r['user']['id'])] = r
    for uid, r in last.items():
        if uid in cfg['ack_ids'] and uid != int(pr['user']['id']) and r['state'] == 'APPROVED' and r.get('commit_id') == head:
            return r['user']['login']
    return None


def our_check(gh, sha, cfg, app_id):
    """The newest check run on this commit that the security-gate app created under the gate's name, or None."""
    runs = gh.get(f'/commits/{sha}/check-runs', check_name=cfg['check_name'], app_id=app_id, filter='latest', per_page=100)
    mine = [c for c in runs.get('check_runs', []) if c.get('app') and int(c['app']['id']) == int(app_id) and c['name'] == cfg['check_name']]
    return max(mine, key=lambda c: c['id']) if mine else None


def targets_default_branch(pr):
    """A verdict sits on a commit and means "compared with the default branch". So only pull requests against the
    default branch get one: a pull request aimed at another branch could otherwise earn a clean verdict for a
    commit whose difference from the default branch nobody inspected."""
    base = pr.get('base') or {}
    default = (base.get('repo') or {}).get('default_branch')
    return bool(default) and base.get('ref') == default


def open_pulls(gh):
    return [p for p in gh.pages('/pulls', state='open', sort='created', direction='asc') if targets_default_branch(p)]


def needs_inspection(gh, pr, cfg, app_id):
    """True when this head commit has no verdict yet, or its verdict depends on an acknowledgement that changed."""
    chk = our_check(gh, pr['head']['sha'], cfg, app_id)
    if chk is None or chk.get('status') != 'completed':
        return True
    ext = chk.get('external_id') or ''
    if ext == 'clean':
        return False
    acked = acknowledged_by(gh, pr, cfg)
    if ext.startswith('ack:'):
        return acked is None                       # the approval was withdrawn: back to a failure
    return acked is not None                       # findings or an error, and an owner has now approved this commit


# ---------------------------------------------------------------------------------------------------------------
# One pull request
# ---------------------------------------------------------------------------------------------------------------

def fetch_and_inspect(gh, pr, cfg, workdir, remote=None):
    """Fetch the two commits as objects only (a bare folder: no working tree, nothing is checked out), then inspect."""
    number, head, base_ref = int(pr['number']), pr['head']['sha'], pr['base']['ref']
    if not SHA_RE.match(head):
        raise InspectionError('the pull request has no usable commit id')
    # What the pull request adds is head compared with the point where it left the base branch (as the branch is
    # now: a pull request that has merged newer base commits is not charged with them).
    cmp_ = gh.get(f"/compare/{urllib.parse.quote(base_ref, safe='')}...{head}")
    mb = (cmp_.get('merge_base_commit') or {}).get('sha') or ''
    if not SHA_RE.match(mb):
        raise InspectionError('the pull request shares no history with the base branch')

    gitdir = os.path.join(workdir, 'repo.git')
    new_bare(gitdir)
    git(gitdir, 'remote', 'add', 'origin', remote or f'https://github.com/{gh.repo}.git')
    git(gitdir, 'fetch', '-q', '--no-tags', '--depth=1', '--filter=blob:none', 'origin',
        mb, f'+refs/pull/{number}/head:refs/pr/head', timeout=600)
    got = git(gitdir, 'rev-parse', '--verify', 'refs/pr/head^{commit}').decode().strip()
    if got != head:
        raise Stale(f'head is now {got[:12]}, not {head[:12]}')
    return inspect_commits(gitdir, mb, head, cfg, workdir)


def clip(s, n=160):
    s = ''.join(ch if ch.isprintable() and ch != '`' else ' ' for ch in s).strip()
    return s if len(s) <= n else s[:n - 1] + '…'


def report(findings, acked, head):
    """(conclusion, external_id, title, summary markdown). Text from the pull request appears only inside code
    blocks, clipped, with control characters and backticks removed."""
    if not findings:
        return 'success', 'clean', 'No flagged changes', f'Nothing in commit `{head[:12]}` matched the rules in getcadcraft/security-gate.'
    groups = {}
    for f in findings:
        groups.setdefault((f.kind, f.label), []).append(f)
    out = []
    for (kind, label), fs in groups.items():
        out.append(f'**{kind}: {label}** ({len(fs)})')
        body = []
        for f in fs[:20]:
            where = clip(f.path, 120) + (f':{f.line}' if f.line else '')
            body.append('    ' + where + (('  ' + clip(f.text)) if f.text else ''))
        if len(fs) > 20:
            body.append(f'    … and {len(fs) - 20} more')
        out.append('\n'.join(body))
    listing = '\n\n'.join(out)
    if len(listing) > 55000:
        listing = listing[:55000] + '\n\n(list cut short)'
    n = len(findings)
    if acked:
        return ('success', 'ack:' + acked, f'{n} flagged change(s), read and approved by @{acked}',
                f'@{acked} approved commit `{head[:12]}` after these were flagged. A new commit needs a new inspection and a new approval.\n\n' + listing)
    return ('failure', 'findings', f'{n} flagged change(s): a person must read this',
            f'Commit `{head[:12]}` adds or changes things the rules in getcadcraft/security-gate do not let through unread. '
            'Reword what is harmless (for example a comment that names a link), or an owner listed in `gate/config.json` there '
            'approves this exact commit in a review, which turns this check green for this commit only.\n\n' + listing)


def inspect_pull(gh, number, cfg, post, remote=None, any_state=False):
    """Inspect one pull request and hand the verdict to post(head_sha, conclusion, external_id, title, summary).
    Any failure to finish is posted as a failure on the head commit: the gate fails closed."""
    pr = gh.get(f'/pulls/{int(number)}')
    head = pr['head']['sha']
    if pr.get('state') != 'open' and not any_state:
        return 'skipped (not open)'
    if not targets_default_branch(pr):
        return 'skipped (not against the default branch)'
    workdir = tempfile.mkdtemp(prefix='inspect-')
    try:
        try:
            findings = fetch_and_inspect(gh, pr, cfg, workdir, remote)
            acked = acknowledged_by(gh, pr, cfg) if findings else None
            conclusion, ext, title, summary = report(findings, acked, head)
        except Stale as e:
            return f'skipped ({e})'
        except InspectionError as e:
            conclusion, ext, title = 'failure', 'error', 'The inspection could not finish'
            summary = f'Commit `{head[:12]}` was not inspected: {clip(str(e), 300)}\n\nThis counts as a failure. It is tried again when a new commit arrives or the workflow is run by hand.'
        assert conclusion in CONCLUSIONS
        post(head, conclusion, ext, title, summary)
        return f'{conclusion} ({title})'
    finally:
        shutil.rmtree(workdir, ignore_errors=True)


# ---------------------------------------------------------------------------------------------------------------
# Commands
# ---------------------------------------------------------------------------------------------------------------

def quiet_log():
    """Stop the runner from reading workflow commands (::error::, ::add-mask:: …) out of anything printed below:
    the report quotes text from the pull request."""
    if os.environ.get('GITHUB_ACTIONS') == 'true':
        token = secrets.token_hex(16)
        print(f'::stop-commands::{token}', flush=True)
        return token
    return None


def cmd_find(args):
    cfg = load_config()
    app_id = os.environ.get('SECURITY_GATE_APP_ID', '')
    if not app_id.isdigit():
        raise InspectionError('SECURITY_GATE_APP_ID is not set (repository variable: the numeric id of the security-gate app)')
    want, failed = [], []
    for name in cfg['repositories']:
        if args.repo and name != args.repo:
            continue
        try:
            gh = github_for(cfg, name)
            for pr in open_pulls(gh):
                if args.pr and int(pr['number']) != args.pr:
                    continue
                if args.force or needs_inspection(gh, pr, cfg, app_id):
                    want.append([name, int(pr['number'])])
        except InspectionError as e:                # one repository that cannot be listed does not hide the others
            failed.append(f'{name}: {e}')
    text = json.dumps(want)
    print(text)
    for f in failed:
        print('could not list ' + f, file=sys.stderr)
    if os.environ.get('GITHUB_OUTPUT'):
        with open(os.environ['GITHUB_OUTPUT'], 'a', encoding='utf-8') as f:
            f.write(f'prs={text}\n')
    return 1 if failed else 0


def poster(gh, cfg):
    def post(head, conclusion, ext, title, summary):
        gh.post('/check-runs', {'name': cfg['check_name'], 'head_sha': head, 'status': 'completed', 'conclusion': conclusion,
                                'external_id': ext, 'output': {'title': title, 'summary': summary}})
    return post


def parse_targets(text, cfg):
    items = json.loads(text)
    ok = isinstance(items, list) and all(isinstance(i, list) and len(i) == 2 and isinstance(i[0], str) and i[0] in cfg['repositories']
                                         and isinstance(i[1], int) and not isinstance(i[1], bool) and i[1] > 0 for i in items)
    if not ok:
        raise InspectionError('--prs must be a JSON list of [repository, number] for repositories in config.json')
    return items


def cmd_run(args):
    cfg = load_config()
    targets = parse_targets(args.prs, cfg)
    if not os.environ.get('GH_TOKEN'):
        raise InspectionError('GH_TOKEN is not set (the security-gate app token)')
    quiet_log()
    failed = 0
    for name, n in targets:
        # Each pull request in its own process with a time limit: one that cannot be inspected does not hold up the rest.
        try:
            r = subprocess.run([sys.executable, os.path.abspath(__file__), 'one', '--repo', name, '--pr', str(n)], timeout=cfg['per_pr_timeout_seconds'])
            ok = r.returncode == 0
        except subprocess.TimeoutExpired:
            ok = False
        if not ok:
            failed += 1
            try:                                   # the fail-closed verdict, posted from here if the child could not
                gh = github_for(cfg, name)
                pr = gh.get(f'/pulls/{n}')
                poster(gh, cfg)(pr['head']['sha'], 'failure', 'error', 'The inspection could not finish',
                                'The inspection of this commit ran out of time or stopped. This counts as a failure.')
                print(f'{name}#{n}: failure (timed out or stopped)')
            except InspectionError as e:
                print(f'{name}#{n}: could not post a verdict: {e}')
    return 1 if failed else 0


def cmd_one(args):
    cfg = load_config()
    gh = github_for(cfg, args.repo)
    print(f'{args.repo}#{args.pr}: ' + inspect_pull(gh, args.pr, for_repo(cfg, args.repo), poster(gh, cfg)))
    return 0


def cmd_dry_run(args):
    cfg = load_config()
    gh = github_for(cfg, args.repo)

    def show(head, conclusion, ext, title, summary):
        print(f'head {head}\nconclusion {conclusion}  [{ext}]\n{title}\n\n{summary}')

    quiet_log()
    print(f'{args.repo}#{args.pr}: ' + inspect_pull(gh, args.pr, for_repo(cfg, args.repo), show, any_state=args.any_state))
    return 0


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.strip().split('\n')[0])
    sub = ap.add_subparsers(dest='cmd', required=True)
    p = sub.add_parser('find'); p.add_argument('--repo', default=''); p.add_argument('--pr', type=int, default=0); p.add_argument('--force', action='store_true'); p.set_defaults(fn=cmd_find)
    p = sub.add_parser('run'); p.add_argument('--prs', required=True); p.set_defaults(fn=cmd_run)
    p = sub.add_parser('one'); p.add_argument('--repo', required=True); p.add_argument('--pr', type=int, required=True); p.set_defaults(fn=cmd_one)
    p = sub.add_parser('dry-run'); p.add_argument('--repo', required=True); p.add_argument('--pr', type=int, required=True); p.add_argument('--any-state', action='store_true'); p.set_defaults(fn=cmd_dry_run)
    args = ap.parse_args(argv)
    try:
        return args.fn(args)
    except InspectionError as e:
        print(f'pr_inspect.py: {e}', file=sys.stderr)
        return 1


if __name__ == '__main__':
    sys.exit(main())
