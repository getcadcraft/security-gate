#!/usr/bin/env python3
"""Tests for the webhook receiver. Run: python3 receiver/test_receiver.py"""
import base64
import hashlib
import hmac
import http.client
import json
import os
import subprocess
import sys
import tempfile
import threading
import unittest
import urllib.error
from http.server import ThreadingHTTPServer
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import webhook_receiver as rc  # noqa: E402

OWNER = 'getcadcraft'
REPOS = {'cadcraft', 'detailcraft', 'ports', 'security-gate'}
SECRET = b'top-secret'


def sign(body, secret=SECRET):
    return 'sha256=' + hmac.new(secret, body, hashlib.sha256).hexdigest()


def payload(action='opened', n=7, base='main', repo='cadcraft', owner=OWNER, **extra):
    p = {'action': action, 'pull_request': {'number': n, 'base': {'ref': base}}, 'repository': {'name': repo, 'owner': {'login': owner}, 'default_branch': 'main'}}
    p.update(extra)
    return p


class Signature(unittest.TestCase):
    def test_valid(self):
        b = b'{"a":1}'
        self.assertTrue(rc.verify_signature(SECRET, b, sign(b)))

    def test_every_way_to_be_wrong(self):
        b = b'{"a":1}'
        self.assertFalse(rc.verify_signature(SECRET, b + b' ', sign(b)))                 # body changed
        self.assertFalse(rc.verify_signature(SECRET, b, sign(b, b'other')))              # another secret
        self.assertFalse(rc.verify_signature(SECRET, b, sign(b)[len('sha256='):]))       # no prefix
        self.assertFalse(rc.verify_signature(SECRET, b, 'sha1=' + sign(b)[7:]))
        self.assertFalse(rc.verify_signature(SECRET, b, None))
        self.assertFalse(rc.verify_signature(SECRET, b, ''))
        self.assertFalse(rc.verify_signature(b'', b, sign(b, b'')))                      # an empty secret verifies nothing
        self.assertFalse(rc.verify_signature(None, b, sign(b)))


class Decide(unittest.TestCase):
    def d(self, event, p):
        return rc.decide(event, p, OWNER, REPOS)

    def test_pull_request_events_that_change_code(self):
        for a in ('opened', 'reopened', 'synchronize', 'ready_for_review'):
            self.assertEqual(self.d('pull_request', payload(a)), [('cadcraft', 7)], a)

    def test_pull_request_events_that_change_nothing_are_ignored(self):
        for a in ('labeled', 'assigned', 'closed', 'locked', 'review_requested', 'unlabeled', 'converted_to_draft', 'auto_merge_enabled'):
            self.assertEqual(self.d('pull_request', payload(a)), [], a)

    def test_edited_counts_only_when_the_base_changed(self):
        self.assertEqual(self.d('pull_request', payload('edited', changes={'title': {'from': 'x'}})), [])
        self.assertEqual(self.d('pull_request', payload('edited')), [])
        self.assertEqual(self.d('pull_request', payload('edited', changes={'base': {'ref': {'from': 'dev'}}})), [('cadcraft', 7)])

    def test_only_pull_requests_against_the_default_branch(self):
        self.assertEqual(self.d('pull_request', payload('opened', base='feature')), [])

    def test_unknown_owner_repository_or_shape_is_ignored(self):
        self.assertEqual(self.d('pull_request', payload(repo='website')), [])
        self.assertEqual(self.d('pull_request', payload(owner='someone-else')), [])
        for n in (0, -1, '7', 7.0, True, None):
            self.assertEqual(self.d('pull_request', payload(n=n)), [], repr(n))
        for p in (None, [], 'x', 5, {}, {'repository': 'x'}, {'repository': {'name': 'cadcraft'}}):
            self.assertEqual(self.d('pull_request', p), [])

    def test_reviews_reevaluate_the_pull_request(self):
        for a in ('submitted', 'dismissed', 'edited'):
            self.assertEqual(self.d('pull_request_review', payload(a)), [('cadcraft', 7)], a)
        self.assertEqual(self.d('pull_request_review', payload('created')), [])
        self.assertEqual(self.d('pull_request_review', payload('submitted', base='x')), [])

    def test_a_push_to_the_default_branch_requests_that_repository_once(self):
        p = {'ref': 'refs/heads/main', 'repository': payload()['repository']}
        self.assertEqual(self.d('push', p), [('cadcraft', None)])
        self.assertEqual(self.d('push', dict(p, ref='refs/heads/feature')), [])
        self.assertEqual(self.d('push', dict(p, ref='refs/tags/main')), [])

    def test_a_push_to_the_gate_itself_requests_everything(self):
        p = {'ref': 'refs/heads/main', 'repository': payload(repo='security-gate')['repository']}
        self.assertEqual(self.d('push', p), [(None, None)])

    def test_other_events_are_ignored(self):
        for e in ('issues', 'issue_comment', 'check_run', 'workflow_run', 'create', 'delete', 'fork', 'star', ''):
            self.assertEqual(self.d(e, payload()), [], e)


class FakeDispatcher:
    def __init__(self, ok=True):
        self.calls, self.ok = [], ok

    def dispatch(self, repo, pr):
        self.calls.append((repo, pr))
        return self.ok


class Clock:
    def __init__(self):
        self.t = 1000.0

    def __call__(self):
        return self.t


class Coalescing(unittest.TestCase):
    def setUp(self):
        self.clock, self.disp = Clock(), FakeDispatcher()
        self.q = rc.Queue(self.disp, debounce=15, clock=self.clock)

    def test_nothing_runs_before_the_debounce_then_once(self):
        self.assertEqual(self.q.offer('d1', [('cadcraft', 7)]), 'queued')
        self.q.run_due()
        self.assertEqual(self.disp.calls, [])
        self.clock.t += 16
        self.q.run_due()
        self.q.run_due()
        self.assertEqual(self.disp.calls, [('cadcraft', 7)])

    def test_a_burst_for_one_pull_request_is_one_dispatch(self):
        for i in range(10):
            self.q.offer(f'd{i}', [('cadcraft', 7)])
        self.clock.t += 16
        self.q.run_due()
        self.assertEqual(self.disp.calls, [('cadcraft', 7)])
        self.assertEqual(self.q.snapshot()['merged'], 9)

    def test_a_redelivered_event_is_ignored(self):
        self.assertEqual(self.q.offer('same', [('cadcraft', 7)]), 'queued')
        self.clock.t += 16
        self.q.run_due()
        self.assertEqual(self.q.offer('same', [('cadcraft', 7)]), 'duplicate')
        self.clock.t += 16
        self.q.run_due()
        self.assertEqual(len(self.disp.calls), 1)
        self.assertEqual(self.q.snapshot()['duplicate'], 1)

    def test_delivery_ids_are_forgotten_after_a_while(self):
        self.q.offer('same', [('cadcraft', 7)])
        self.clock.t += 3601
        self.assertEqual(self.q.offer('same', [('cadcraft', 7)]), 'queued')

    def test_different_pull_requests_are_all_dispatched_in_order(self):
        self.q.offer('a', [('cadcraft', 9)])
        self.q.offer('b', [('cadcraft', 7)])
        self.q.offer('c', [('detailcraft', 1)])
        self.clock.t += 16
        self.q.run_due()
        self.assertEqual(self.disp.calls, [('cadcraft', 7), ('cadcraft', 9), ('detailcraft', 1)])

    def test_a_repository_request_replaces_its_single_pull_requests(self):
        self.q.offer('a', [('cadcraft', 7)])
        self.q.offer('b', [('cadcraft', 8)])
        self.q.offer('c', [('cadcraft', None)])
        self.q.offer('d', [('cadcraft', 9)])                       # already covered
        self.clock.t += 16
        self.q.run_due()
        self.assertEqual(self.disp.calls, [('cadcraft', None)])

    def test_a_request_for_everything_replaces_all_others(self):
        self.q.offer('a', [('cadcraft', 7), ('ports', 3)])
        self.q.offer('b', [(None, None)])
        self.q.offer('c', [('detailcraft', 5)])
        self.clock.t += 16
        self.q.run_due()
        self.assertEqual(self.disp.calls, [(None, None)])

    def test_ignored_events_and_failures_are_counted(self):
        self.assertEqual(self.q.offer('x', []), 'ignored')
        bad = rc.Queue(FakeDispatcher(ok=False), debounce=0, clock=self.clock)
        bad.offer('y', [('cadcraft', 7)])
        bad.run_due()
        s = bad.snapshot()
        self.assertEqual((s['failed'], s['dispatched'], s['pending']), (1, 0, 0))
        self.assertIsNotNone(s['last_failure'])


class DispatchCalls(unittest.TestCase):
    class Tok:
        def get(self):
            return 'tok123'

    def run_dispatch(self, outcomes):
        seen, seq = [], list(outcomes)

        def fake(req, timeout=0):
            seen.append(req)
            o = seq.pop(0)
            if isinstance(o, Exception):
                raise o
            return mock.MagicMock()
        d = rc.Dispatcher(OWNER, self.Tok(), tries=4, backoff=0, sleep=lambda s: None)
        with mock.patch.object(rc.urllib.request, 'urlopen', fake):
            return d.dispatch('cadcraft', 7), seen

    def http(self, code):
        return urllib.error.HTTPError('u', code, 'm', {}, None)

    def test_what_is_sent(self):
        ok, seen = self.run_dispatch([None])
        self.assertTrue(ok)
        r = seen[0]
        self.assertEqual(r.full_url, 'https://api.github.com/repos/getcadcraft/security-gate/actions/workflows/security-inspection.yml/dispatches')
        self.assertEqual(json.loads(r.data), {'ref': 'main', 'inputs': {'repo': 'cadcraft', 'pr': '7'}})
        self.assertEqual(r.get_header('Authorization'), 'Bearer tok123')

    def test_everything_and_whole_repository_requests(self):
        d = rc.Dispatcher(OWNER, self.Tok(), tries=1, backoff=0, sleep=lambda s: None)
        seen = []
        with mock.patch.object(rc.urllib.request, 'urlopen', lambda req, timeout=0: seen.append(json.loads(req.data)) or mock.MagicMock()):
            d.dispatch(None, None)
            d.dispatch('ports', None)
        self.assertEqual(seen[0]['inputs'], {'repo': '', 'pr': ''})
        self.assertEqual(seen[1]['inputs'], {'repo': 'ports', 'pr': ''})

    def test_server_errors_are_retried(self):
        ok, seen = self.run_dispatch([self.http(502), self.http(503), None])
        self.assertTrue(ok)
        self.assertEqual(len(seen), 3)

    def test_a_refusal_is_final(self):
        for code in (401, 403, 404, 422):
            ok, seen = self.run_dispatch([self.http(code), None])
            self.assertFalse(ok)
            self.assertEqual(len(seen), 1, code)

    def test_gives_up_after_the_limit(self):
        ok, seen = self.run_dispatch([self.http(500)] * 4)
        self.assertFalse(ok)
        self.assertEqual(len(seen), 4)


class Credential(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp()
        cls.key = os.path.join(cls.tmp, 'k.pem')
        cls.pub = os.path.join(cls.tmp, 'p.pem')
        subprocess.run(['openssl', 'genrsa', '-out', cls.key, '2048'], check=True, capture_output=True)
        subprocess.run(['openssl', 'rsa', '-in', cls.key, '-pubout', '-out', cls.pub], check=True, capture_output=True)

    def test_the_jwt_is_a_valid_rs256_token_for_the_app(self):
        t = rc.app_jwt(12345, self.key, now=2_000_000_000)
        h, b, s = t.split('.')
        pad = lambda x: x + '=' * (-len(x) % 4)  # noqa: E731
        self.assertEqual(json.loads(base64.urlsafe_b64decode(pad(h))), {'alg': 'RS256', 'typ': 'JWT'})
        claims = json.loads(base64.urlsafe_b64decode(pad(b)))
        self.assertEqual(claims, {'iat': 2_000_000_000 - 60, 'exp': 2_000_000_000 + 540, 'iss': '12345'})
        self.assertLessEqual(claims['exp'] - claims['iat'], 600)                         # GitHub allows ten minutes at most
        sig = os.path.join(self.tmp, 'sig')
        open(sig, 'wb').write(base64.urlsafe_b64decode(pad(s)))
        ok = subprocess.run(['openssl', 'dgst', '-sha256', '-verify', self.pub, '-signature', sig], input=f'{h}.{b}'.encode(), capture_output=True)
        self.assertEqual(ok.returncode, 0, ok.stderr)
        bad = subprocess.run(['openssl', 'dgst', '-sha256', '-verify', self.pub, '-signature', sig], input=f'{h}.{b}x'.encode(), capture_output=True)
        self.assertNotEqual(bad.returncode, 0)

    def test_the_installation_token_is_asked_for_narrower_than_the_app(self):
        sent = []

        def fake(req, timeout=0):
            sent.append(req)
            return mock.MagicMock(__enter__=lambda s: mock.Mock(read=lambda: json.dumps({'token': 'T1', 'expires_at': '2099-01-01T00:00:00Z'}).encode()))
        src = rc.TokenSource(app_id=1, key_path=self.key, installation_id=99)
        with mock.patch.object(rc.urllib.request, 'urlopen', fake):
            self.assertEqual(src.get(), 'T1')
            self.assertEqual(src.get(), 'T1')                                            # cached, no second request
        self.assertEqual(len(sent), 1)
        self.assertEqual(json.loads(sent[0].data), {'repositories': ['security-gate'], 'permissions': {'actions': 'write'}})
        self.assertTrue(sent[0].get_header('Authorization').startswith('Bearer '))

    def test_a_token_file_is_read_each_time(self):
        f = os.path.join(self.tmp, 'tok')
        open(f, 'w').write('one\n')
        src = rc.TokenSource(token_file=f)
        self.assertEqual(src.get(), 'one')
        open(f, 'w').write('two\n')
        self.assertEqual(src.get(), 'two')


class Http(unittest.TestCase):
    def setUp(self):
        self.disp = FakeDispatcher()
        self.q = rc.Queue(self.disp, debounce=0)
        self.srv = ThreadingHTTPServer(('127.0.0.1', 0), rc.make_handler(SECRET, OWNER, REPOS, self.q))
        self.port = self.srv.server_address[1]
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()
        self.addCleanup(self.srv.shutdown)

    def post(self, body, sig='auto', event='pull_request', delivery='d1', path='/webhook', length=None):
        c = http.client.HTTPConnection('127.0.0.1', self.port, timeout=5)
        h = {'X-GitHub-Event': event, 'X-GitHub-Delivery': delivery, 'Content-Length': str(len(body) if length is None else length)}
        if sig == 'auto':
            sig = sign(body)
        if sig:
            h['X-Hub-Signature-256'] = sig
        c.request('POST', path, body=body, headers=h)
        r = c.getresponse()
        return r.status, r.read().decode()

    def test_a_signed_event_is_queued_and_dispatched(self):
        body = json.dumps(payload()).encode()
        self.assertEqual(self.post(body), (202, 'queued'))
        self.q.run_due()
        self.assertEqual(self.disp.calls, [('cadcraft', 7)])

    def test_nothing_unsigned_or_wrongly_signed_gets_anywhere(self):
        body = json.dumps(payload()).encode()
        self.assertEqual(self.post(body, sig=None)[0], 401)
        self.assertEqual(self.post(body, sig=sign(body, b'wrong'))[0], 401)
        self.assertEqual(self.post(b'not json', sig=sign(b'x'))[0], 401)                  # a bad body with a bad signature is 401, not 400
        self.q.run_due()
        self.assertEqual(self.disp.calls, [])
        self.assertEqual(self.q.snapshot()['received'], 0)

    def test_signed_garbage_is_rejected_after_the_signature(self):
        self.assertEqual(self.post(b'not json')[0], 400)

    def test_ping_and_unknown_paths_and_sizes(self):
        self.assertEqual(self.post(b'{}', event='ping')[0], 204)
        self.assertEqual(self.post(b'{}', path='/other')[0], 404)
        self.assertEqual(self.post(b'{}', length=rc.MAX_BODY + 1)[0], 413)

    def test_an_event_that_means_nothing_is_acknowledged_and_ignored(self):
        body = json.dumps(payload('labeled')).encode()
        self.assertEqual(self.post(body), (202, 'ignored'))
        self.q.run_due()
        self.assertEqual(self.disp.calls, [])

    def test_healthz_shows_the_queue(self):
        self.post(json.dumps(payload()).encode())
        c = http.client.HTTPConnection('127.0.0.1', self.port, timeout=5)
        c.request('GET', '/healthz')
        r = c.getresponse()
        s = json.loads(r.read())
        self.assertEqual((r.status, s['pending'], s['received'], s['pending_items']), (200, 1, 1, ['cadcraft#7']))


if __name__ == '__main__':
    unittest.main(verbosity=1)
