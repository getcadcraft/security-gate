#!/usr/bin/env python3
"""Webhook receiver for the security gate: turns GitHub events into prompt inspections.

It listens for the organization's webhook (pull_request, pull_request_review, push), checks the signature, decides which
repository or pull request needs a look, and asks the gate to look by dispatching "Security inspection" in
getcadcraft/security-gate. It does nothing else:

  * It never reads pull request code, never runs anything from a pull request, and never posts a verdict. The verdict is
    still posted only by the keyless security-gate run (the app's check, issued to that workflow on main).
  * Its one credential can start workflows in security-gate and nothing more (a GitHub App installed on that one
    repository with "Actions: write", or a fine-grained token with the same reach). With it an intruder can ask for an
    inspection that was going to happen anyway. They cannot create a check, change a verdict, or read a private thing.
  * It is an accelerator. The ten-minute sweep stays the reconciliation: if this process is down, nothing is lost, the
    verdict is merely up to ten minutes later; if it dispatches twice, the gate records the verdict once.

Standard library only. Configuration is by environment variable (README.md in this folder).
"""
import base64
import calendar
import hashlib
import hmac
import json
import os
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

MAX_BODY = 1_000_000
PR_ACTIONS = {'opened', 'reopened', 'synchronize', 'ready_for_review', 'edited'}   # edited only counts when the base branch changed
REVIEW_ACTIONS = {'submitted', 'dismissed', 'edited'}
WORKFLOW = 'security-inspection.yml'
GATE_REPO = 'security-gate'


# ---------------------------------------------------------------------------------------------------------------
# Signature and event decision (pure functions)
# ---------------------------------------------------------------------------------------------------------------

def verify_signature(secret, body, header):
    """True only for a correct `sha256=<hex>` HMAC of exactly these bytes. Constant-time; no secret means nothing verifies."""
    if not secret or not header or not header.startswith('sha256='):
        return False
    want = hmac.new(secret, body, hashlib.sha256).hexdigest()
    return hmac.compare_digest(want, header[len('sha256='):])


def _d(x):
    return x if isinstance(x, dict) else {}


def decide(event, payload, owner, repositories):
    """The inspections an event calls for, as a list of (repo, pr_number or None). None means every open pull request of
    that repository (the gate skips the ones that already have a current verdict). Anything unexpected gives []."""
    payload = _d(payload)
    repo = _d(payload.get('repository'))
    name = repo.get('name')
    if _d(repo.get('owner')).get('login') != owner or not isinstance(name, str) or name not in repositories:
        return []
    default = repo.get('default_branch')
    if event == 'pull_request':
        pr, action = _d(payload.get('pull_request')), payload.get('action')
        n = pr.get('number')
        if action not in PR_ACTIONS or not isinstance(n, int) or isinstance(n, bool) or n <= 0:
            return []
        if action == 'edited' and 'base' not in _d(payload.get('changes')):
            return []                                                   # a new title or description changes no code
        if _d(pr.get('base')).get('ref') != default:
            return []                                                   # only pull requests against the default branch get a verdict
        return [(name, n)]
    if event == 'pull_request_review':
        pr = _d(payload.get('pull_request'))
        n = pr.get('number')
        if payload.get('action') not in REVIEW_ACTIONS or not isinstance(n, int) or isinstance(n, bool) or n <= 0:
            return []
        return [(name, n)] if _d(pr.get('base')).get('ref') == default else []
    if event == 'push':
        if not default or payload.get('ref') != f'refs/heads/{default}':
            return []
        if name == GATE_REPO:
            return [(None, None)]       # the engine or policy changed: every repository gets looked at again
        # The default branch moved: pull requests against it may be affected. One repository-level request, no per-PR flood.
        return [(name, None)]
    return []


# ---------------------------------------------------------------------------------------------------------------
# Credential for the dispatch: a GitHub App installation token (minted here) or a fine-grained token from a file
# ---------------------------------------------------------------------------------------------------------------

def b64url(b):
    return base64.urlsafe_b64encode(b).rstrip(b'=').decode()


def app_jwt(app_id, key_path, now=None):
    """RS256 JWT for the GitHub App, signed with the system's openssl (no third-party package)."""
    now = int(now or time.time())
    head = b64url(json.dumps({'alg': 'RS256', 'typ': 'JWT'}, separators=(',', ':')).encode())
    body = b64url(json.dumps({'iat': now - 60, 'exp': now + 9 * 60, 'iss': str(app_id)}, separators=(',', ':')).encode())
    msg = f'{head}.{body}'.encode()
    sig = subprocess.run(['openssl', 'dgst', '-sha256', '-sign', key_path], input=msg, stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=True).stdout
    return f'{head}.{body}.{b64url(sig)}'


class TokenSource:
    def __init__(self, api='https://api.github.com', app_id=None, key_path=None, installation_id=None, token_file=None):
        self.api, self.app_id, self.key_path, self.installation_id, self.token_file = api.rstrip('/'), app_id, key_path, installation_id, token_file
        self._tok, self._exp = None, 0
        self._lock = threading.Lock()

    def get(self):
        if self.token_file:
            with open(self.token_file, encoding='utf-8') as f:
                return f.read().strip()
        with self._lock:
            if self._tok and time.time() < self._exp - 120:
                return self._tok
            req = urllib.request.Request(f'{self.api}/app/installations/{int(self.installation_id)}/access_tokens', method='POST', data=json.dumps({
                'repositories': [GATE_REPO], 'permissions': {'actions': 'write'}}).encode(),    # asked for narrower than the app itself
                headers={'Authorization': 'Bearer ' + app_jwt(self.app_id, self.key_path), 'Accept': 'application/vnd.github+json', 'User-Agent': 'cadcraft-gate-receiver'})
            with urllib.request.urlopen(req, timeout=30) as r:
                out = json.loads(r.read().decode())
            self._tok = out['token']
            self._exp = calendar.timegm(time.strptime(out['expires_at'], '%Y-%m-%dT%H:%M:%SZ'))
            return self._tok


class Dispatcher:
    def __init__(self, owner, tokens, api='https://api.github.com', tries=4, backoff=2.0, sleep=time.sleep):
        self.owner, self.tokens, self.api, self.tries, self.backoff, self.sleep = owner, tokens, api.rstrip('/'), tries, backoff, sleep

    def dispatch(self, repo, pr):
        inputs = {'repo': repo or '', 'pr': str(pr) if pr else ''}
        body = json.dumps({'ref': 'main', 'inputs': inputs}).encode()
        url = f'{self.api}/repos/{self.owner}/{GATE_REPO}/actions/workflows/{WORKFLOW}/dispatches'
        last = None
        for attempt in range(1, self.tries + 1):
            try:
                req = urllib.request.Request(url, data=body, method='POST', headers={
                    'Authorization': 'Bearer ' + self.tokens.get(), 'Accept': 'application/vnd.github+json',
                    'X-GitHub-Api-Version': '2022-11-28', 'User-Agent': 'cadcraft-gate-receiver', 'Content-Type': 'application/json'})
                with urllib.request.urlopen(req, timeout=30):
                    return True
            except urllib.error.HTTPError as e:
                last = f'answered {e.code}'
                if e.code < 500 and e.code != 429:
                    return False                  # refused (bad credential, no such workflow): not worth repeating
            except (urllib.error.URLError, TimeoutError, ConnectionError, subprocess.CalledProcessError, KeyError, ValueError) as e:
                last = type(e).__name__
            if attempt < self.tries:
                self.sleep(self.backoff * attempt * attempt)
        sys.stderr.write(f'dispatch of {repo}#{pr} failed: {last}\n')
        return False


# ---------------------------------------------------------------------------------------------------------------
# Coalescing, duplicate delivery, and what the operator can see
# ---------------------------------------------------------------------------------------------------------------

class Queue:
    """Collects (repo, pr) requests, merges those that arrive within `debounce` seconds of each other, runs them one at a
    time, and keeps the counters that /healthz shows."""

    def __init__(self, dispatcher, debounce=15.0, clock=time.time, seen_ttl=3600):
        self.dispatcher, self.debounce, self.clock, self.seen_ttl = dispatcher, debounce, clock, seen_ttl
        self.pending = {}                     # (repo, pr) -> time it becomes due
        self.seen = {}                        # delivery id -> time
        self.lock = threading.Lock()
        self.stats = {'received': 0, 'ignored': 0, 'duplicate': 0, 'merged': 0, 'dispatched': 0, 'failed': 0,
                      'last_event': None, 'last_dispatch': None, 'last_failure': None}

    def offer(self, delivery_id, items):
        with self.lock:
            now = self.clock()
            for k in [k for k, t in self.seen.items() if now - t > self.seen_ttl]:
                del self.seen[k]
            self.stats['received'] += 1
            self.stats['last_event'] = now
            if delivery_id and delivery_id in self.seen:
                self.stats['duplicate'] += 1
                return 'duplicate'
            if delivery_id:
                self.seen[delivery_id] = now
            if not items:
                self.stats['ignored'] += 1
                return 'ignored'
            for it in items:
                if (None, None) in self.pending and it != (None, None):
                    self.stats['merged'] += 1          # a sweep of everything is already queued
                elif it == (None, None):
                    self.stats['merged'] += len(self.pending)
                    self.pending = {it: now + self.debounce}
                elif it in self.pending:
                    self.stats['merged'] += 1          # already waiting: the run will see the newest head anyway
                elif (it[0], None) in self.pending and it[1] is not None:
                    self.stats['merged'] += 1          # the whole repository is already queued
                else:
                    self.pending[it] = now + self.debounce
                    if it[1] is None:                  # a repository-level request makes that repository's single ones redundant
                        for k in [k for k in self.pending if k[0] == it[0] and k[1] is not None]:
                            del self.pending[k]
                            self.stats['merged'] += 1
            return 'queued'

    def due(self):
        now = self.clock()
        with self.lock:
            ready = sorted(k for k, t in self.pending.items() if t <= now)
            for k in ready:
                del self.pending[k]
            return ready

    def run_due(self):
        for repo, pr in self.due():
            ok = self.dispatcher.dispatch(repo, pr)
            with self.lock:
                if ok:
                    self.stats['dispatched'] += 1
                    self.stats['last_dispatch'] = self.clock()
                else:
                    self.stats['failed'] += 1
                    self.stats['last_failure'] = self.clock()

    def snapshot(self):
        with self.lock:
            return dict(self.stats, pending=len(self.pending), pending_items=[f'{r}#{p}' if p else (r or 'all') for r, p in sorted(self.pending, key=str)][:50])


# ---------------------------------------------------------------------------------------------------------------
# HTTP
# ---------------------------------------------------------------------------------------------------------------

def make_handler(secret, owner, repositories, queue):
    class Handler(BaseHTTPRequestHandler):
        server_version = 'gate-receiver'

        def log_message(self, *a):
            pass

        def reply(self, code, text='', ctype='text/plain'):
            data = text.encode()
            self.send_response(code)
            self.send_header('Content-Type', ctype)
            self.send_header('Content-Length', str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def do_GET(self):
            if self.path == '/healthz':
                self.reply(200, json.dumps(queue.snapshot(), sort_keys=True), 'application/json')
            else:
                self.reply(404)

        def do_POST(self):
            if self.path != '/webhook':
                return self.reply(404)
            try:
                n = int(self.headers.get('Content-Length', ''))
            except ValueError:
                return self.reply(411)
            if n < 0 or n > MAX_BODY:
                return self.reply(413)
            body = self.rfile.read(n)
            # Nothing is parsed, logged or acted on before the signature is right.
            if not verify_signature(secret, body, self.headers.get('X-Hub-Signature-256')):
                return self.reply(401)
            try:
                payload = json.loads(body.decode('utf-8'))
            except ValueError:
                return self.reply(400)
            event = self.headers.get('X-GitHub-Event', '')
            if event == 'ping':
                return self.reply(204)
            result = queue.offer(self.headers.get('X-GitHub-Delivery'), decide(event, payload, owner, repositories))
            self.reply(202, result)
    return Handler


def worker(queue, stop, every=1.0):
    while not stop.is_set():
        queue.run_due()
        stop.wait(every)


def main():
    cfg = json.load(open(os.environ.get('GATE_CONFIG', os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'gate', 'config.json'))))
    secret = open(os.environ['WEBHOOK_SECRET_FILE'], 'rb').read().strip()
    api = os.environ.get('GITHUB_API_URL', 'https://api.github.com')
    tokens = TokenSource(api, os.environ.get('APP_ID'), os.environ.get('APP_KEY_FILE'), os.environ.get('INSTALLATION_ID'), os.environ.get('DISPATCH_TOKEN_FILE'))
    queue = Queue(Dispatcher(cfg['owner'], tokens, api), debounce=float(os.environ.get('DEBOUNCE_SECONDS', '15')))
    stop = threading.Event()
    threading.Thread(target=worker, args=(queue, stop), daemon=True).start()
    srv = ThreadingHTTPServer((os.environ.get('BIND', '127.0.0.1'), int(os.environ.get('PORT', '8765'))),
                              make_handler(secret, cfg['owner'], set(cfg['repositories']), queue))
    try:
        srv.serve_forever()
    finally:
        stop.set()


if __name__ == '__main__':
    main()
