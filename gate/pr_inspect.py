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
import time
import hashlib

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import analyze  # noqa: E402
from analyze import Finding, RANK  # noqa: E402

HERE = os.path.dirname(os.path.abspath(__file__))
EMPTY_TREE = '4b825dc642cb6eb9a060e54bf8d69288fbee4904'
SHA_RE = re.compile(r'^[0-9a-f]{40}$')
REPO_RE = re.compile(r'^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$')
HUNK_RE = re.compile(rb'^@@ -\d+(?:,(\d+))? \+(\d+)(?:,(\d+))? @@')
# The only conclusions this program may post. "neutral" and "skipped" satisfy a required check on GitHub, so they
# are never used: anything that is not a clean pass is a failure.
CONCLUSIONS = ('success', 'failure')
STAMP = hashlib.sha1((analyze.ENGINE_VERSION + analyze.load_policy()['digest']).encode()).hexdigest()[:8]   # engine + policy: a change re-inspects everything
ACK_TOKEN = 'gate-ack:'


class InspectionError(Exception):
    """The inspection could not be completed. Always reported as a failure (fail closed)."""


class Stale(Exception):
    """The pull request moved on while it was being inspected. Nothing is posted; the next sweep takes the new head."""


# ---------------------------------------------------------------------------------------------------------------
# Configuration, read from this folder (default branch) only
# ---------------------------------------------------------------------------------------------------------------

def load_tsv(path, allow_empty=False):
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
    if not out and not allow_empty:
        raise InspectionError(f'{os.path.basename(path)} has no rules')
    return out


def load_config(folder=HERE):
    with open(os.path.join(folder, 'config.json'), encoding='utf-8') as f:
        cfg = json.load(f)
    cfg['policy'] = analyze.load_policy(folder)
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


def inspect_commits(gitdir, base, head, cfg, workdir):
    """Everything in `head` that is not in `base`, judged by gate/analyze.py. Returns (findings, stats). Every added line
    is read; a change too large to read is reported as 'incomplete', never as clean."""
    policy = cfg['policy']
    findings = []
    stats = {'files': 0, 'added_lines': 0, 'patch_bytes': 0, 'vendored_files': 0, 'generated_files': 0}
    paths = changed_paths(gitdir, base, head)
    stats['files'] = len(paths)
    if len(paths) > cfg['max_changed_paths']:
        return [Finding('limit', f"{len(paths)} files changed: too many to inspect automatically", severity='critical', context='path')], stats

    first_text = {}
    for status, old_mode, new_mode, path in paths:
        low = path.lower()
        lang, origin = analyze.path_info(path, policy)
        if origin == 'vendored' and status != 'D':
            stats['vendored_files'] += 1
        elif origin == 'generated' and status != 'D':
            stats['generated_files'] += 1
        for label, rx in cfg['protected']:
            if rx.search(path):
                removal = status == 'D' and (low.startswith('.github/workflows/') or low.endswith('codeowners'))
                findings.append(Finding('protected path', label, path, text={'A': 'added', 'D': 'deleted', 'M': 'changed', 'T': 'changed kind'}.get(status, status),
                                        severity='high' if removal else 'review', context='path'))
                break
        if new_mode == '120000':
            findings.append(Finding('file kind', 'symbolic link', path, severity='review', context='path'))
        elif new_mode == '160000':
            findings.append(Finding('file kind', 'link to another repository (submodule)', path, severity='review', context='path'))
        elif new_mode == '100755' and old_mode != '100755':
            findings.append(Finding('file kind', 'file made executable', path, severity='review', context='path'))
        elif status == 'T':
            findings.append(Finding('file kind', 'file changed kind', path, severity='review', context='path'))

    numstat = diff(gitdir, base, head, '--numstat', '-z')
    for row in numstat.split(b'\0'):
        if row.startswith(b'-\t-\t'):
            p = row[4:].decode('utf-8', 'surrogateescape')
            media = policy['image_font_media_rx'].search(p) is not None
            findings.append(Finding('binary', 'binary media file' if media else 'binary file (cannot be read here)', p,
                                    severity='info' if media else 'review', context='path'))

    patch = diff(gitdir, base, head, '--unified=0', timeout=300)
    stats['patch_bytes'] = len(patch)
    if len(patch) > cfg['max_patch_bytes']:
        findings.append(Finding('limit', f"the change is {len(patch) // 1000000} MB of text: too large to inspect automatically", severity='critical', context='path'))
        return findings, stats
    lines = added_lines(patch)
    stats['added_lines'] = len(lines)
    findings += analyze.analyze_added(lines, policy)
    findings += analyze.dependency_findings(lines, policy)
    # Third-party or generated content is not read line by line for ordinary patterns (see analyze.adjust), so a person is
    # asked once, for the whole import, instead of 26,000 times.
    if stats['vendored_files']:
        n = sum(1 for p, _, _ in lines if analyze.path_info(p, policy)[1] == 'vendored')
        findings.append(Finding('bulk import', 'third-party or minified files added or changed', f"{stats['vendored_files']} files, {n} lines",
                                severity='review', context='path'))
    return findings, stats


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
        last = None
        for attempt in range(1, API_TRIES + 1):
            req = urllib.request.Request(url, data=data, method=method, headers=headers)
            try:
                with urllib.request.urlopen(req, timeout=30) as r:
                    return json.loads(r.read().decode('utf-8') or 'null')
            except urllib.error.HTTPError as e:
                # 5xx, and 429 / secondary rate limits, are worth another try; any other answer is final
                last = f'GitHub API {method} {path.split("?")[0]} answered {e.code}'
                if not (e.code >= 500 or e.code == 429 or (e.code == 403 and e.headers.get('Retry-After'))):
                    raise InspectionError(last)
                wait = min(int(e.headers.get('Retry-After') or 0), 60) if e.code in (403, 429) else 0
            except (urllib.error.URLError, TimeoutError, ConnectionError) as e:
                last, wait = f'GitHub API {method} {path.split("?")[0]} could not be reached', 0
            if attempt < API_TRIES:
                time.sleep(max(wait, API_BACKOFF * attempt * attempt))
        raise InspectionError(last)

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

    def patch(self, path, body):
        return self.request('PATCH', path, body=body)


def acknowledged_by(gh, pr, cfg, digest):
    """The login of an owner (config.json "acknowledgers", matched by numeric id) whose LATEST decisive review is an
    approval of exactly this head commit whose text carries `gate-ack:<digest>`, or None. The digest names the exact set
    of findings the owner was shown, so an approval of one thing is not an approval of another. A comment does not replace
    an approval; a later "changes requested" or a dismissal withdraws it. The author cannot approve their own pull request."""
    head = pr['head']['sha']
    want = ACK_TOKEN + digest
    last = {}
    for r in gh.pages(f"/pulls/{pr['number']}/reviews"):
        if r.get('user') and r.get('state') in ('APPROVED', 'CHANGES_REQUESTED', 'DISMISSED'):
            last[int(r['user']['id'])] = r
    for uid, r in last.items():
        if (uid in cfg['ack_ids'] and uid != int(pr['user']['id']) and r['state'] == 'APPROVED' and r.get('commit_id') == head
                and want in (r.get('body') or '').split()):
            return r['user']['login']
    return None


def make_ext(state, digest, login=''):
    return '.'.join(['v2', STAMP, state, digest] + ([login] if login else []))


def parse_ext(ext):
    parts = (ext or '').split('.')
    if len(parts) < 4 or parts[0] != 'v2':
        return None
    return {'stamp': parts[1], 'state': parts[2], 'digest': parts[3], 'login': '.'.join(parts[4:])}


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


API_TRIES = 4                  # tries for one GitHub API call (5xx, rate limit, no connection), with a growing pause
API_BACKOFF = 2                # seconds; the pause before try n+1 is API_BACKOFF * n * n
RETRY_PAUSE = 20                # seconds between the two tries of a pull request whose process crashed
RETRY_ERROR_AFTER = 600        # seconds before a verdict of "could not finish" is tried again


def needs_inspection(gh, pr, cfg, app_id):
    """True when this head commit has no verdict yet, its verdict came from another engine or policy, its verdict was an
    error that is old enough to retry, or its verdict depends on an approval that has since appeared or been withdrawn."""
    chk = our_check(gh, pr['head']['sha'], cfg, app_id)
    if chk is None or chk.get('status') != 'completed':
        return True
    p = parse_ext(chk.get('external_id'))
    if p is None or p['stamp'] != STAMP:
        return True
    state = p['state']
    if state in ('clean', 'info', 'critical', 'incomplete'):
        return False
    if state == 'error':
        return _age_utc(chk.get('completed_at')) > RETRY_ERROR_AFTER
    acked = acknowledged_by(gh, pr, cfg, p['digest'])
    if state == 'ack':
        return acked is None                       # the approval was withdrawn, or it no longer matches
    return acked is not None                       # failing, and an owner has now approved this exact set on this commit


def _age_utc(ts):
    import calendar
    try:
        return time.time() - calendar.timegm(time.strptime(ts, '%Y-%m-%dT%H:%M:%SZ'))
    except (TypeError, ValueError):
        return 10 ** 9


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
    findings, stats = inspect_commits(gitdir, mb, head, cfg, workdir)
    stats['merge_base'] = mb
    return findings, stats


def clip(s, n=160):
    s = ''.join(ch if ch.isprintable() and ch != '`' else ' ' for ch in s).strip()
    return s if len(s) <= n else s[:n - 1] + '…'


SEV_TITLE = {'critical': 'Critical', 'high': 'High', 'review': 'Review required', 'info': 'Informational'}


def clip_path(p):
    return clip(p, 110)


def render_groups(groups, severity, limit):
    out = []
    mine = [g for g in groups if g['severity'] == severity]
    if not mine:
        return out
    out.append(f"### {SEV_TITLE[severity]} ({sum(g['count'] for g in mine)} matches, {len(mine)} distinct)")
    for g in mine[:limit]:
        files = len(g['files'])
        where = ', '.join(f"{clip_path(p)}:{n}" if n else clip_path(p) for p, n in g['samples'])
        more = '' if g['count'] <= len(g['samples']) else f" … {g['count']} matches in {files} file(s)"
        tag = g['label'] + (f" ({g['context']}" + (f", {g['origin']}" if g['origin'] else '') + ')' if g['kind'] == 'rule' else '')
        out.append(f"- **{tag}** {('`' + clip(g['text'], 140) + '`') if g['text'] and g['kind'] == 'rule' else clip(g['text'], 80)}  \n  {where}{more}")
    if len(mine) > limit:
        out.append(f"- … and {len(mine) - limit} more distinct items of this severity (all are counted in the digest)")
    return out


def audit_record(repo, number, head, base_ref, stats, findings, digest_, conclusion, state, policy, started):
    counts = {s: sum(1 for f in findings if f.severity == s) for s in analyze.SEVERITIES}
    return {
        'engine_version': analyze.ENGINE_VERSION, 'policy_version': policy['policy_version'], 'policy_digest': policy['digest'],
        'gate_commit': os.environ.get('GITHUB_SHA', 'local'), 'gate_run': os.environ.get('GITHUB_RUN_ID', ''),
        'repository': repo, 'pull_request': number, 'head_sha': head, 'merge_base_sha': stats.get('merge_base', ''), 'base_ref': base_ref,
        'files_changed': stats.get('files'), 'added_lines': stats.get('added_lines'), 'patch_bytes': stats.get('patch_bytes'),
        'findings_by_severity': counts, 'findings_digest': digest_, 'state': state, 'conclusion': conclusion,
        'started': started, 'finished': time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime()),
    }


def report(findings, acked, head, stats=None, ctx=None):
    """(conclusion, external_id, title, summary markdown, audit dict). Text from the pull request appears only inside
    code spans, clipped, with control characters and backticks removed.

    clean / only informational  -> success
    critical or incomplete      -> failure, and no approval clears it (remove the cause)
    high or review required     -> failure until an owner approves this exact commit AND names this exact digest"""
    ctx = ctx or {}
    policy = ctx.get('policy') or analyze.load_policy()
    stats = stats or {}
    dg = analyze.digest(findings)
    w = analyze.worst(findings)
    sev = analyze.SEVERITIES[w] if findings else 'none'
    counts = {s: sum(1 for f in findings if f.severity == s) for s in analyze.SEVERITIES}
    incomplete = any(f.kind == 'limit' for f in findings)
    groups = analyze.aggregate(findings)
    body = []
    for s_ in ('critical', 'high', 'review'):
        body += render_groups(groups, s_, 25)
    info_groups = [g for g in groups if g['severity'] == 'info']
    if info_groups:
        body.append(f"### Informational ({counts['info']} matches, {len(info_groups)} distinct) - these do not block")
        for g in info_groups[:8]:
            body.append(f"- {g['label']} ({g['context']}{', ' + g['origin'] if g['origin'] else ''}) x{g['count']} in {len(g['files'])} file(s): `{clip(g['text'], 100)}`")
        if len(info_groups) > 8:
            body.append(f"- … and {len(info_groups) - 8} more informational groups")
    listing = '\n'.join(body)
    if len(listing) > 52000:
        listing = listing[:52000] + '\n\n(list cut short; the digest above still covers every finding)'
    short = f"Commit `{head[:12]}`, engine {analyze.ENGINE_VERSION}, policy {policy['policy_version']}, digest `{dg}`."
    state, conclusion = 'clean', 'success'
    if not findings:
        title, summary = 'No flagged changes', f'Nothing in {short[0].lower() + short[1:]}'
    elif w == 0:
        state, title = 'info', f"Informational only ({counts['info']})"
        summary = f'{short}\n\nNothing here needs a person. These are listed so the record is complete.\n\n{listing}'
    elif incomplete or w == analyze.RANK['critical']:
        state, conclusion = ('incomplete' if incomplete else 'critical'), 'failure'
        title = ('Inspection incomplete: ' if incomplete else 'Critical: ') + f"{counts['critical']} item(s) that no approval clears"
        summary = (f'{short}\n\nThis cannot be approved from a review. Remove the cause (or, for an owner who means it, merge with the repository ruleset\'s own '
                   f'bypass, which is outside this gate and is recorded by GitHub).\n\n{listing}')
    elif acked:
        state = 'ack'
        title = f"{counts['high']} high, {counts['review']} review items, approved by @{acked}"
        summary = (f'{short}\n\n@{acked} approved this commit and named this digest. A new commit, a different set of findings, or a new engine or policy '
                   f'needs a new inspection and a new approval.\n\n{listing}')
    else:
        state, conclusion = 'review', 'failure'
        title = f"{SEV_TITLE['high' if counts['high'] else 'review']}: {counts['high']} high, {counts['review']} review required"
        summary = (f'{short}\n\nA person must read this. To approve: an owner listed in `gate/config.json` (not the author) submits an **Approve** review on '
                   f'this exact commit whose text contains `{ACK_TOKEN}{dg}`. The approval is void for any other commit or any other set of findings.\n\n{listing}')
    ext = make_ext(state, dg, acked or '') if state == 'ack' else make_ext(state, dg)
    audit = audit_record(ctx.get('repo', ''), ctx.get('number', 0), head, ctx.get('base_ref', ''), stats, findings, dg, conclusion, state, policy, ctx.get('started', ''))
    return conclusion, ext, title, summary, audit


def inspect_pull(gh, number, cfg, post, remote=None, any_state=False):
    """Inspect one pull request and hand the verdict to post(head_sha, conclusion, external_id, title, summary, audit).
    Any failure to finish is posted as a failure on the head commit: the gate fails closed. The verdict is only posted
    when the pull request still has the head commit that was inspected."""
    started = time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime())
    pr = gh.get(f'/pulls/{int(number)}')
    head = pr['head']['sha']
    if pr.get('state') != 'open' and not any_state:
        return 'skipped (not open)'
    if not targets_default_branch(pr):
        return 'skipped (not against the default branch)'
    ctx = {'repo': gh.repo, 'number': int(number), 'base_ref': pr['base']['ref'], 'started': started, 'policy': cfg['policy']}
    workdir = tempfile.mkdtemp(prefix='inspect-')
    try:
        try:
            findings, stats = fetch_and_inspect(gh, pr, cfg, workdir, remote)
            digest_ = analyze.digest(findings)
            acked = acknowledged_by(gh, pr, cfg, digest_) if findings else None
            conclusion, ext, title, summary, audit = report(findings, acked, head, stats, ctx)
        except Stale as e:
            return f'skipped ({e})'
        except InspectionError as e:
            conclusion, title = 'failure', 'The inspection could not finish'
            ext = make_ext('error', '0' * 16)
            summary = f'Commit `{head[:12]}` was not inspected: {clip(str(e), 300)}\n\nThis counts as a failure. It is tried again by the next sweep, or run it by hand.'
            audit = audit_record(gh.repo, int(number), head, pr['base']['ref'], {}, [], '0' * 16, conclusion, 'error', cfg['policy'], started)
        assert conclusion in CONCLUSIONS
        # The pull request may have moved while it was being read: a verdict is posted only for the commit that was read,
        # and only if that is still the head (a newer head gets its own inspection).
        again = gh.get(f'/pulls/{int(number)}')
        if again['head']['sha'] != head and not any_state:
            return f"skipped (head moved from {head[:12]} to {again['head']['sha'][:12]} during the inspection)"
        post(head, conclusion, ext, title, summary, audit)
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
    want, failed, seen = [], [], {}
    started = time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime())
    for name in cfg['repositories']:
        if args.repo and name != args.repo:
            continue
        try:
            gh = github_for(cfg, name)
            seen[name] = [0, 0]
            for pr in open_pulls(gh):
                if args.pr and int(pr['number']) != args.pr:
                    continue
                seen[name][0] += 1
                if args.force or needs_inspection(gh, pr, cfg, app_id):
                    want.append([name, int(pr['number'])])
                    seen[name][1] += 1
        except InspectionError as e:                # one repository that cannot be listed does not hide the others
            failed.append(f'{name}: {e}')
    rows = ''.join(f'| {n} | {a} | {b} |\n' for n, (a, b) in seen.items() if a or b)
    write_summary(f'## Queue\n\nSweep started {started} (engine {analyze.ENGINE_VERSION}, policy {analyze.load_policy()["policy_version"]}, stamp {STAMP}).\n\n'
                  f'{len(seen)} repositories listed, {sum(a for a, _ in seen.values())} open pull requests against a default branch, '
                  f'**{len(want)} to inspect**, {len(failed)} repositories that could not be listed.\n\n'
                  + ('| Repository | Open | To inspect |\n|---|---|---|\n' + rows if rows else '') + ''.join(f'\n- could not list `{f.split(":")[0]}`' for f in failed))
    text = json.dumps(want)
    print(text)
    for f in failed:
        print('could not list ' + f, file=sys.stderr)
    if os.environ.get('GITHUB_OUTPUT'):
        with open(os.environ['GITHUB_OUTPUT'], 'a', encoding='utf-8') as f:
            f.write(f'prs={text}\n')
    return 1 if failed else 0


def write_summary(markdown):
    """Append to the workflow run's summary page (queue and result visibility). Only the gate's own words and repository
    names and numbers go here, never text taken from a pull request."""
    path = os.environ.get('GITHUB_STEP_SUMMARY')
    if path:
        with open(path, 'a', encoding='utf-8') as f:
            f.write(markdown.rstrip('\n') + '\n')


def poster(gh, cfg):
    def post(head, conclusion, ext, title, summary, audit=None):
        # Two runs can overlap (a sweep and an event-driven run). If this app has already recorded this exact verdict on this
        # exact commit, a second copy adds nothing. Only the app's own check counts, so nothing a pull request creates can
        # stop a verdict from being posted.
        app_id = os.environ.get('SECURITY_GATE_APP_ID', '')
        if app_id.isdigit():
            mine = our_check(gh, head, cfg, app_id)
            if mine and mine.get('status') == 'completed' and mine.get('external_id') == ext and mine.get('conclusion') == conclusion:
                return 'already recorded'
        out = {'title': title[:250], 'summary': summary[:65000]}
        if audit:
            out['text'] = 'Audit record (machine readable)\n\n```json\n' + json.dumps(audit, indent=2, sort_keys=True) + '\n```\n'
        gh.post('/check-runs', {'name': cfg['check_name'], 'head_sha': head, 'status': 'completed', 'conclusion': conclusion,
                                'external_id': ext, 'output': out})
        return 'posted'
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
    rows = []
    for name, n in targets:
        # Each pull request in its own process with a time limit: one that cannot be inspected does not hold up the rest.
        # A process that crashes (a network error talking to GitHub, say) is tried once more before it is treated as failed.
        ok, took, outcome = False, 0.0, 'timed out or stopped'
        for attempt in (1, 2):
            t0 = time.time()
            try:
                r = subprocess.run([sys.executable, os.path.abspath(__file__), 'one', '--repo', name, '--pr', str(n)], timeout=cfg['per_pr_timeout_seconds'],
                                   stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
                sys.stdout.write(r.stdout)
                sys.stdout.flush()
                ok = r.returncode == 0
                outcome = (r.stdout.strip().splitlines() or ['no output'])[-1].split(': ', 1)[-1][:80] if ok else 'crashed'
            except subprocess.TimeoutExpired:
                ok, outcome = False, 'timed out'
            took += time.time() - t0
            if ok or attempt == 2 or outcome == 'timed out':
                break
            time.sleep(RETRY_PAUSE)
        rows.append(f'| {name}#{n} | {"ok" if ok else "FAILED"} | {took:.0f} s |')
        if not ok:
            failed += 1
            try:                                   # the fail-closed verdict, posted from here if the child could not
                gh = github_for(cfg, name)
                pr = gh.get(f'/pulls/{n}')
                poster(gh, cfg)(pr['head']['sha'], 'failure', make_ext('error', '0' * 16), 'The inspection could not finish',
                                'The inspection of this commit ran out of time or stopped. This counts as a failure.')
                print(f'{name}#{n}: failure (timed out or stopped)')
            except InspectionError as e:
                print(f'{name}#{n}: could not post a verdict: {e}')
    write_summary('## Results\n\n' + f'{len(targets)} pull requests, {failed} that could not finish (each of those was given a failing verdict). '
                  f'Finished {time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())}.\n\n| Pull request | Outcome | Time |\n|---|---|---|\n' + '\n'.join(rows))
    return 1 if failed else 0


def cmd_one(args):
    cfg = load_config()
    gh = github_for(cfg, args.repo)
    print(f'{args.repo}#{args.pr}: ' + inspect_pull(gh, args.pr, for_repo(cfg, args.repo), poster(gh, cfg)))
    return 0


def cmd_dry_run(args):
    cfg = load_config()
    gh = github_for(cfg, args.repo)

    def show(head, conclusion, ext, title, summary, audit=None):
        print(f'head {head}\nconclusion {conclusion}  [{ext}]\n{title}\n\n{summary}')
        if audit:
            print('\naudit ' + json.dumps(audit, sort_keys=True))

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
