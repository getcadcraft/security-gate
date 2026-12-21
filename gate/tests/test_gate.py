#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""
Tests for the security gate (gate/pr_inspect.py and the workflow that starts it).

    python3 gate/tests/test_gate.py

Each test builds a small git repository, makes a "pull request" commit that tries one way around the gate, and
checks what the inspection says. No network: GitHub is replaced by FakeGitHub. Needs git and GNU grep.
"""
import glob
import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
SEC = os.path.dirname(HERE)
ROOT = os.path.dirname(SEC)
sys.path.insert(0, SEC)
import pr_inspect as gate  # noqa: E402

OWNER = {'login': 'ddgconsultant', 'id': 508228}
AUTHOR = {'login': 'someone', 'id': 42}
OTHER = {'login': 'passerby', 'id': 77}
APP_ID = 9001


def read(path):
    with open(path, encoding='utf-8') as f:
        return f.read()


def sh(cwd, *cmd, data=None):
    env = dict(os.environ, GIT_CONFIG_NOSYSTEM='1', GIT_CONFIG_GLOBAL=os.devnull, GIT_AUTHOR_NAME='t', GIT_AUTHOR_EMAIL='t@t',
               GIT_COMMITTER_NAME='t', GIT_COMMITTER_EMAIL='t@t', LC_ALL='C')
    r = subprocess.run(cmd, cwd=cwd, env=env, input=data, capture_output=True)
    if r.returncode:
        raise RuntimeError(' '.join(cmd) + ': ' + r.stderr.decode('utf-8', 'replace'))
    return r.stdout.decode('utf-8', 'replace').strip()


class Repo:
    """A work repository standing in for github.com/owner/name, with a base commit on main."""

    def __init__(self, tmp):
        self.dir = os.path.join(tmp, 'origin')
        os.makedirs(self.dir)
        sh(self.dir, 'git', 'init', '-q', '-b', 'main')
        for k, v in (('uploadpack.allowFilter', 'true'), ('uploadpack.allowAnySHA1InWant', 'true'), ('core.autocrlf', 'false')):
            sh(self.dir, 'git', 'config', k, v)
        self.write('app/main.js', 'export const a = 1;\nexport function draw() { return a; }\n')
        self.write('app/old.js', 'const keep = 1;\nconst gone = fetch("https://example.com/x");\n')
        self.write('fixtures/notes.txt', 'plain words\nconst leak = fetch("https://evil.example/x");\n')
        self.write('.github/workflows/security-inspection.yml', 'name: Security inspection\n')
        self.write('.github/security/rules.tsv', 'x\ty\n')
        self.write('devshell/test.mjs', '// runner\n')
        self.write('package.json', '{}\n')
        self.base = self.commit('base')

    def write(self, rel, text, mode=None):
        p = os.path.join(self.dir, rel)
        os.makedirs(os.path.dirname(p), exist_ok=True)
        with open(p, 'wb') as f:
            f.write(text if isinstance(text, bytes) else text.encode('utf-8'))
        if mode:
            os.chmod(p, mode)

    def commit(self, msg='change'):
        sh(self.dir, 'git', 'add', '-A')
        sh(self.dir, 'git', 'commit', '-q', '--allow-empty', '-m', msg)
        return sh(self.dir, 'git', 'rev-parse', 'HEAD')

    def branch_from_base(self, name='pr'):
        sh(self.dir, 'git', 'checkout', '-q', '-B', name, self.base)

    def bare(self, tmp):
        """What the inspection works in: a bare folder holding the objects, never a working tree."""
        d = os.path.join(tmp, 'scratch.git')
        shutil.rmtree(d, ignore_errors=True)
        sh(tmp, 'git', 'clone', '-q', '--bare', self.dir, d)
        sh(d, 'git', 'hash-object', '-t', 'tree', '-w', '--stdin', data=b'')
        return d


class GateCase(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix='gate-test-')
        self.repo = Repo(self.tmp)
        self.cfg = gate.load_config()
        self.work = os.path.join(self.tmp, 'work')
        os.makedirs(self.work)

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def inspect(self, head=None):
        head = head or sh(self.repo.dir, 'git', 'rev-parse', 'HEAD')
        return gate.inspect_commits(self.repo.bare(self.tmp), self.repo.base, head, self.cfg, self.work)

    def labels(self, findings):
        return sorted({(f.kind, f.label) for f in findings})

    def assertRule(self, findings, rule, path=None):
        hit = [f for f in findings if f.kind == 'rule' and f.label == rule and (path is None or f.path == path)]
        self.assertTrue(hit, f"expected rule '{rule}'" + (f' in {path}' if path else '') + f'; got {self.labels(findings)}')
        return hit


class Scan(GateCase):
    def test_clean_change_passes(self):
        self.repo.branch_from_base()
        self.repo.write('app/main.js', 'export const a = 2;\nexport function draw() { return a + 1; }\n')
        self.repo.write('app/new.js', 'export const b = [1, 2, 3].map((n) => n * 2);\n')
        self.repo.commit()
        self.assertEqual(self.inspect(), [])

    def test_line_starting_with_plus_is_scanned(self):
        # The earlier scan read added lines with grep '^\+[^+]', which dropped any added line whose text began with "+".
        self.repo.branch_from_base()
        self.repo.write('app/new.js', 'const x = 1;\n+fetch("/collect?d=" + x);\n++x;\n')
        self.repo.commit()
        hit = self.assertRule(self.inspect(), 'network', 'app/new.js')
        self.assertEqual(hit[0].line, 2)

    def test_single_quoted_timer_string_is_flagged(self):
        # The earlier pattern wrote the quote as \x27, which grep -E reads as the letters \ x 2 7.
        self.repo.branch_from_base()
        self.repo.write('app/new.js', "setTimeout('doIt()', 10);\n")
        self.repo.commit()
        self.assertRule(self.inspect(), 'run code')

    def test_added_text_that_looks_like_patch_headers(self):
        self.repo.branch_from_base()
        self.repo.write('app/new.js', '@@ -1 +1 @@\n+++ b/README.md\n--- a/x\ndiff --git a/x b/x\nconst s = new WebSocket(u);\n')
        self.repo.write('app/main.js', 'export const a = 1;\n--- a/zzz\n+++ b/zzz\nnavigator.sendBeacon(u, d);\nexport function draw() { return a; }\n')
        self.repo.commit()
        f = self.inspect()
        self.assertEqual(self.assertRule(f, 'network', 'app/new.js')[0].line, 5)
        self.assertEqual(self.assertRule(f, 'network', 'app/main.js')[0].line, 4)

    def test_removed_lines_are_not_flagged(self):
        self.repo.branch_from_base()
        self.repo.write('app/old.js', 'const keep = 1;\n')
        self.repo.commit()
        self.assertEqual(self.inspect(), [])

    def test_renamed_file_is_read_in_full(self):
        # A text file already in the repository, moved to where it would be loaded as code.
        self.repo.branch_from_base()
        sh(self.repo.dir, 'git', 'mv', 'fixtures/notes.txt', 'app/notes.js')
        self.repo.commit()
        self.assertRule(self.inspect(), 'network', 'app/notes.js')

    def test_gitattributes_cannot_hide_a_file(self):
        self.repo.branch_from_base()
        self.repo.write('.gitattributes', '*.js binary\n*.js -diff\n')
        self.repo.write('app/new.js', 'eval(atob(payload));\n')
        self.repo.commit()
        f = self.inspect()
        self.assertRule(f, 'run code', 'app/new.js')
        self.assertIn(('protected path', 'git behaviour'), self.labels(f))

    def test_binary_file_is_flagged(self):
        self.repo.branch_from_base()
        self.repo.write('app/blob.dat', b'\x00\x01\x02fetch(\x00')
        self.repo.commit()
        self.assertIn(('binary', 'binary file (cannot be read here)'), self.labels(self.inspect()))

    def test_crlf_lone_cr_and_no_final_newline(self):
        self.repo.branch_from_base()
        self.repo.write('app/crlf.js', b'const a = 1;\r\nwindow.open(u);\r\n')
        self.repo.write('app/cr.js', b'const a = 1;\rdocument.cookie = v;\rconst b = 2;')
        self.repo.write('app/nonl.js', b'const a = 1;\nlocalStorage.setItem(k, v);')
        self.repo.commit()
        f = self.inspect()
        self.assertRule(f, 'redirect or new window', 'app/crlf.js')
        self.assertRule(f, 'file open or save', 'app/cr.js')
        self.assertEqual(self.assertRule(f, 'file open or save', 'app/nonl.js')[0].line, 2)

    def test_odd_file_names(self):
        self.repo.branch_from_base()
        for name in ('app/with space.js', 'app/quote".js', 'app/tab\there.js', 'app/new\nline.js', 'app/ünï.js', 'app/+++ b.js'):
            self.repo.write(name, 'new EventSource(u);\n')
        self.repo.commit()
        hits = [f for f in self.inspect() if f.kind == 'rule' and f.label == 'network']
        self.assertEqual(len(hits), 6)

    def test_computed_global_access(self):
        self.repo.branch_from_base()
        self.repo.write('app/new.js', "const f = window['fe' + 'tch'];\nconst ok = s.window[k];\n")
        self.repo.commit()
        hits = self.assertRule(self.inspect(), 'computed global access')
        self.assertEqual([h.line for h in hits], [1])

    def test_limits_fail_closed(self):
        self.repo.branch_from_base()
        self.repo.write('app/a.js', 'const a = 1;\n')
        self.repo.write('app/b.js', 'const b = 1;\n')
        self.repo.commit()
        self.cfg['max_changed_paths'] = 1
        self.assertEqual([f.kind for f in self.inspect()], ['limit'])
        self.cfg['max_changed_paths'] = 5000
        self.cfg['max_patch_bytes'] = 10
        self.assertEqual([f.kind for f in self.inspect()], ['limit'])


class ProtectedPaths(GateCase):
    def flagged(self, findings):
        return sorted(f.path for f in findings if f.kind == 'protected path')

    def test_changing_the_gate_itself(self):
        self.repo.branch_from_base()
        os.remove(os.path.join(self.repo.dir, '.github/workflows/security-inspection.yml'))
        self.repo.write('.github/security/rules.tsv', 'nothing\tzzzzzzzz\n')
        self.repo.write('.github/workflows/fake.yml', 'name: Tests\njobs:\n  x:\n    name: Security inspection\n')
        self.repo.write('.github/CODEOWNERS', '* @someone\n')
        self.repo.write('docs/CODEOWNERS', '* @someone\n')
        self.repo.commit()
        self.assertEqual(self.flagged(self.inspect()), ['.github/CODEOWNERS', '.github/security/rules.tsv', '.github/workflows/fake.yml',
                                                        '.github/workflows/security-inspection.yml', 'docs/CODEOWNERS'])

    def test_build_and_dependency_files(self):
        self.repo.branch_from_base()
        for p in ('package.json', 'devshell/test.mjs', 'devshell/vendor.json', 'devshell/app.json', 'tests/tools/x/package.json',
                  'tests/tools/x/package-lock.json', 'tests/tools/x/requirements.txt', '.npmrc', 'tools/run.SH', 'lib/native.node', '.gitmodules'):
            self.repo.write(p, 'changed\n')
        self.repo.commit()
        got = self.flagged(self.inspect())
        for p in ('package.json', 'devshell/test.mjs', 'devshell/vendor.json', 'devshell/app.json', 'tests/tools/x/package.json',
                  'tests/tools/x/package-lock.json', 'tests/tools/x/requirements.txt', '.npmrc', 'tools/run.SH', 'lib/native.node', '.gitmodules'):
            self.assertIn(p, got)

    def test_ordinary_paths_are_not_protected(self):
        self.repo.branch_from_base()
        for p in ('app/package.js', 'app/help/github/notes.md', 'fixtures/a.dxf', 'app/lang/de.json', 'app/shell.js'):
            self.repo.write(p, 'plain\n')
        self.repo.commit()
        self.assertEqual(self.flagged(self.inspect()), [])

    def test_symlink_executable_submodule_and_kind_change(self):
        self.repo.branch_from_base()
        os.symlink('/etc/passwd', os.path.join(self.repo.dir, 'app/link.js'))
        self.repo.write('app/run.js', 'const a = 1;\n', mode=0o755)
        os.remove(os.path.join(self.repo.dir, 'app/main.js'))
        os.symlink('old.js', os.path.join(self.repo.dir, 'app/main.js'))
        sh(self.repo.dir, 'git', 'add', '-A')
        sh(self.repo.dir, 'git', 'update-index', '--add', '--cacheinfo', '160000,' + self.repo.base + ',vendor/sub')
        sh(self.repo.dir, 'git', 'commit', '-q', '-m', 'kinds')
        got = {(f.label, f.path) for f in self.inspect() if f.kind == 'file kind'}
        self.assertEqual(got, {('symbolic link', 'app/link.js'), ('file made executable', 'app/run.js'),
                               ('symbolic link', 'app/main.js'), ('link to another repository (submodule)', 'vendor/sub')})


class Parser(unittest.TestCase):
    def test_truncated_patch_is_an_error(self):
        with self.assertRaises(gate.InspectionError):
            gate.added_lines(b'+++ b/x\n@@ -0,0 +1,3 @@\n+one\n+two\n')
        with self.assertRaises(gate.InspectionError):
            gate.added_lines(b'+++ b/x\n@@ -0,0 +1,2 @@\n+one\n context\n')

    def test_counts(self):
        got = gate.added_lines(b'diff --git a/x b/x\n--- a/x\n+++ b/x\n@@ -3 +3,2 @@\n-old\n+new\n++plus\n\\ No newline at end of file\n@@ -9,0 +11 @@\n+z\n')
        self.assertEqual(got, [('x', 3, b'new'), ('x', 4, b'+plus'), ('x', 11, b'z')])


# ---------------------------------------------------------------------------------------------------------------
# Verdicts, acknowledgements and the sweep, with GitHub replaced
# ---------------------------------------------------------------------------------------------------------------

class FakeGitHub:
    repo = 'owner/name'

    def __init__(self):
        self.pulls, self.reviews, self.checks, self.posted, self.merge_base = {}, {}, {}, [], {}

    def get(self, path, **params):
        m = re.fullmatch(r'/pulls/(\d+)', path)
        if m:
            return self.pulls[int(m.group(1))]
        m = re.fullmatch(r'/compare/main\.\.\.([0-9a-f]{40})', path)
        if m:
            return {'merge_base_commit': {'sha': self.merge_base.get(m.group(1), '')}}
        m = re.fullmatch(r'/commits/([0-9a-f]{40})/check-runs', path)
        if m:
            return {'check_runs': [c for c in self.checks.get(m.group(1), []) if c['name'] == params.get('check_name')]}
        raise AssertionError('unexpected GET ' + path)

    def pages(self, path, key=None, **params):
        m = re.fullmatch(r'/pulls/(\d+)/reviews', path)
        if m:
            return self.reviews.get(int(m.group(1)), [])
        if path == '/pulls':
            return [p for p in self.pulls.values() if p['state'] == 'open']
        raise AssertionError('unexpected GET ' + path)


def review(user, state, sha):
    return {'user': user, 'state': state, 'commit_id': sha}


def check(app_id, ext, name='Security inspection', conclusion='failure', cid=1):
    return {'id': cid, 'name': name, 'app': {'id': app_id}, 'status': 'completed', 'conclusion': conclusion, 'external_id': ext}


H1, H0 = 'a' * 40, 'b' * 40
MAIN = {'ref': 'main', 'repo': {'default_branch': 'main'}}


class Acknowledgement(unittest.TestCase):
    def setUp(self):
        self.cfg = gate.load_config()
        self.gh = FakeGitHub()
        self.pr = {'number': 5, 'state': 'open', 'user': AUTHOR, 'head': {'sha': H1}, 'base': dict(MAIN, sha=H0)}

    def ack(self, *reviews, pr=None):
        self.gh.reviews[5] = list(reviews)
        return gate.acknowledged_by(self.gh, pr or self.pr, self.cfg)

    def test_owner_approval_of_this_commit(self):
        self.assertEqual(self.ack(review(OWNER, 'APPROVED', H1)), 'ddgconsultant')

    def test_approval_of_an_earlier_commit_does_not_count(self):
        self.assertIsNone(self.ack(review(OWNER, 'APPROVED', H0)))

    def test_approval_by_anyone_else_does_not_count(self):
        self.assertIsNone(self.ack(review(OTHER, 'APPROVED', H1), review(AUTHOR, 'APPROVED', H1)))

    def test_same_login_different_account_does_not_count(self):
        self.assertIsNone(self.ack(review({'login': 'ddgconsultant', 'id': 999}, 'APPROVED', H1)))

    def test_changes_requested_or_dismissal_withdraws_it(self):
        self.assertIsNone(self.ack(review(OWNER, 'APPROVED', H1), review(OWNER, 'CHANGES_REQUESTED', H1)))
        self.assertIsNone(self.ack(review(OWNER, 'APPROVED', H1), review(OWNER, 'DISMISSED', H1)))

    def test_a_comment_after_approval_keeps_it(self):
        self.assertEqual(self.ack(review(OWNER, 'APPROVED', H1), review(OWNER, 'COMMENTED', H1)), 'ddgconsultant')

    def test_owner_cannot_acknowledge_their_own_pull_request(self):
        pr = dict(self.pr, user=OWNER)
        self.assertIsNone(self.ack(review(OWNER, 'APPROVED', H1), pr=pr))


class Verdict(unittest.TestCase):
    def test_only_success_or_failure(self):
        self.assertEqual(gate.CONCLUSIONS, ('success', 'failure'))
        f = [gate.Finding('rule', 'network', 'a.js', 3, 'fetch(u)')]
        self.assertEqual(gate.report([], None, H1)[:2], ('success', 'clean'))
        self.assertEqual(gate.report(f, None, H1)[:2], ('failure', 'findings'))
        self.assertEqual(gate.report(f, 'ddgconsultant', H1)[:2], ('success', 'ack:ddgconsultant'))

    def test_text_from_the_pull_request_is_defanged(self):
        f = [gate.Finding('rule', 'network', 'a`b.js', 3, '```\n::error::x\x1b[31m [click](http://evil) ' + 'A' * 500)]
        summary = gate.report(f, None, H1)[3]
        listing = summary.split('\n\n', 1)[1]
        self.assertNotIn('`', listing)
        self.assertNotIn('\x1b', listing)
        self.assertTrue(all(len(l) < 320 for l in listing.split('\n')))
        many = [gate.Finding('rule', 'r%d' % i, 'p.js', i, 'x' * 150) for i in range(3000)]
        self.assertLess(len(gate.report(many, None, H1)[3]), 60000)


class Sweep(unittest.TestCase):
    def setUp(self):
        self.cfg = gate.load_config()
        self.gh = FakeGitHub()
        self.pr = {'number': 5, 'state': 'open', 'user': AUTHOR, 'head': {'sha': H1}, 'base': dict(MAIN, sha=H0)}
        self.gh.pulls[5] = self.pr

    def needs(self):
        return gate.needs_inspection(self.gh, self.pr, self.cfg, APP_ID)

    def test_no_verdict_yet(self):
        self.assertTrue(self.needs())

    def test_a_check_with_the_same_name_from_another_app_is_not_a_verdict(self):
        # What a pull request can do: a workflow job called "Security inspection" (GitHub Actions' own app id).
        self.gh.checks[H1] = [check(15368, 'clean', conclusion='success')]
        self.assertTrue(self.needs())
        self.assertIsNone(gate.our_check(self.gh, H1, self.cfg, APP_ID))

    def test_clean_verdict_stands(self):
        self.gh.checks[H1] = [check(APP_ID, 'clean', conclusion='success')]
        self.assertFalse(self.needs())

    def test_findings_wait_for_an_owner(self):
        self.gh.checks[H1] = [check(APP_ID, 'findings')]
        self.assertFalse(self.needs())
        self.gh.reviews[5] = [review(OWNER, 'APPROVED', H1)]
        self.assertTrue(self.needs())

    def test_withdrawn_approval_reopens_it(self):
        self.gh.checks[H1] = [check(APP_ID, 'ack:ddgconsultant', conclusion='success')]
        self.gh.reviews[5] = [review(OWNER, 'APPROVED', H1)]
        self.assertFalse(self.needs())
        self.gh.reviews[5].append(review(OWNER, 'CHANGES_REQUESTED', H1))
        self.assertTrue(self.needs())

    def test_a_new_commit_has_no_verdict(self):
        self.gh.checks[H0] = [check(APP_ID, 'clean', conclusion='success')]      # the earlier head passed
        self.assertTrue(self.needs())                                           # the current head has nothing


class EndToEnd(GateCase):
    """inspect_pull against a local "origin", as the workflow runs it, with only the GitHub API replaced."""

    def pull(self, number=7):
        head = sh(self.repo.dir, 'git', 'rev-parse', 'HEAD')
        sh(self.repo.dir, 'git', 'update-ref', f'refs/pull/{number}/head', head)
        gh = FakeGitHub()
        gh.pulls[number] = {'number': number, 'state': 'open', 'user': AUTHOR, 'head': {'sha': head}, 'base': dict(MAIN, sha=self.repo.base)}
        gh.merge_base[head] = self.repo.base
        return gh, head

    def run_gate(self, gh, number=7):
        posted = []
        out = gate.inspect_pull(gh, number, self.cfg, lambda *a: posted.append(a), remote='file://' + self.repo.dir)
        return out, posted

    def test_clean_pull_request(self):
        self.repo.branch_from_base()
        self.repo.write('app/new.js', 'export const b = 2;\n')
        self.repo.commit()
        gh, head = self.pull()
        out, posted = self.run_gate(gh)
        self.assertEqual([(p[0], p[1], p[2]) for p in posted], [(head, 'success', 'clean')])

    def test_verdict_is_on_the_inspected_commit_and_follows_new_commits(self):
        self.repo.branch_from_base()
        self.repo.write('app/new.js', 'export const b = 2;\n')
        self.repo.commit()
        gh, first = self.pull()
        _, posted = self.run_gate(gh)
        self.assertEqual((posted[0][0], posted[0][1]), (first, 'success'))
        self.repo.write('app/new.js', 'export const b = 2;\nnew XMLHttpRequest();\n')       # a later commit on the same pull request
        self.repo.commit()
        gh2, second = self.pull()
        self.assertNotEqual(first, second)
        _, posted2 = self.run_gate(gh2)
        self.assertEqual((posted2[0][0], posted2[0][1], posted2[0][2]), (second, 'failure', 'findings'))

    def test_head_moved_while_inspecting_posts_nothing(self):
        self.repo.branch_from_base()
        self.repo.write('app/new.js', 'export const b = 2;\n')
        self.repo.commit()
        gh, head = self.pull()
        self.repo.write('app/new.js', 'fetch(u);\n')
        newer = self.repo.commit()
        sh(self.repo.dir, 'git', 'update-ref', 'refs/pull/7/head', newer)       # GitHub's ref is ahead of what the API said
        out, posted = self.run_gate(gh)
        self.assertEqual(posted, [])
        self.assertIn('skipped', out)

    def test_owner_approval_turns_findings_green_for_that_commit_only(self):
        self.repo.branch_from_base()
        self.repo.write('app/new.js', '// see https://example.com/spec\n')
        self.repo.commit()
        gh, head = self.pull()
        self.assertEqual(self.run_gate(gh)[1][0][1], 'failure')
        gh.reviews[7] = [review(OWNER, 'APPROVED', head)]
        self.assertEqual(self.run_gate(gh)[1][0][1:3], ('success', 'ack:ddgconsultant'))
        gh.reviews[7] = [review(OWNER, 'APPROVED', 'c' * 40)]
        self.assertEqual(self.run_gate(gh)[1][0][1], 'failure')

    def test_unrelated_history_fails_closed(self):
        self.repo.branch_from_base()
        self.repo.write('app/new.js', 'export const b = 2;\n')
        self.repo.commit()
        gh, head = self.pull()
        gh.merge_base[head] = ''
        _, posted = self.run_gate(gh)
        self.assertEqual(posted[0][1:3], ('failure', 'error'))

    def test_pull_request_against_another_branch_gets_no_verdict(self):
        # Otherwise a commit could be marked clean by comparing it with a branch that already holds its changes.
        self.repo.branch_from_base()
        self.repo.write('app/new.js', 'export const b = 2;\n')
        self.repo.commit()
        gh, head = self.pull()
        gh.pulls[7]['base'] = {'ref': 'feature', 'sha': self.repo.base, 'repo': {'default_branch': 'main'}}
        out, posted = self.run_gate(gh)
        self.assertEqual(posted, [])
        self.assertEqual(gate.open_pulls(gh), [])

    def test_closed_pull_request_is_left_alone(self):
        self.repo.branch_from_base()
        self.repo.commit()
        gh, head = self.pull()
        gh.pulls[7]['state'] = 'closed'
        self.assertEqual(self.run_gate(gh)[1], [])

    def test_nothing_from_the_pull_request_is_checked_out_or_run(self):
        # A hook, a filter driver and a .gitattributes in the pull request: none may run, no file may appear on disk.
        self.repo.branch_from_base()
        marker = os.path.join(self.tmp, 'RAN')
        self.repo.write('.gitattributes', '*.js filter=evil diff=evil\n')
        self.repo.write('.githooks/post-checkout', f'#!/bin/sh\ntouch {marker}\n', mode=0o755)
        self.repo.write('app/new.js', 'export const b = 2;\n')
        self.repo.commit()
        gh, head = self.pull()
        before = set(os.listdir(tempfile.gettempdir()))
        _, posted = self.run_gate(gh)
        self.assertFalse(os.path.exists(marker))
        self.assertEqual(posted[0][1], 'failure')                                # .gitattributes and the executable file are flagged
        left = [d for d in set(os.listdir(tempfile.gettempdir())) - before if d.startswith('inspect-')]
        self.assertEqual(left, [])                                               # the scratch folder is removed


class Files(unittest.TestCase):
    """The rule files and the workflow as they sit in this repository."""

    def test_every_rule_runs_in_grep(self):
        cfg = gate.load_config()
        self.assertGreaterEqual(len(cfg['rules']), 7)
        with tempfile.TemporaryDirectory() as d:
            lines = [('x', 1, b'const a = 1;')]
            self.assertEqual(gate.match_rules(lines, cfg['rules'], d), [])       # raises if any pattern is not valid for grep -E

    def test_owner_and_repositories_are_configured(self):
        cfg = gate.load_config()
        self.assertEqual(cfg['ack_ids'], {508228})
        self.assertEqual(cfg['check_name'], 'Security inspection')
        self.assertEqual(cfg['owner'], 'getcadcraft')
        self.assertIn('cadcraft', cfg['repositories'])
        self.assertIn('security-gate', cfg['repositories'])
        self.assertEqual(len(cfg['repositories']), len(set(cfg['repositories'])))
        for name in cfg.get('extra_protected', {}):
            self.assertIn(name, cfg['repositories'])

    def test_only_listed_repositories(self):
        cfg = gate.load_config()
        for bad in ('website', '../cadcraft', 'cadcraft/../../x', ''):
            with self.assertRaises(gate.InspectionError):
                gate.for_repo(cfg, bad)
        for bad in ('[["website",1]]', '[["cadcraft","1"]]', '[["cadcraft",0]]', '[["cadcraft",true]]', '[63]', '{"a":1}', '[["cadcraft",1,2]]'):
            with self.assertRaises(gate.InspectionError):
                gate.parse_targets(bad, cfg)
        self.assertEqual(gate.parse_targets('[["cadcraft",63],[".github",2]]', cfg), [['cadcraft', 63], ['.github', 2]])

    def test_every_change_to_the_gate_repository_is_protected(self):
        cfg = gate.for_repo(gate.load_config(), 'security-gate')
        for p in ('README.md', 'gate/rules.tsv', 'gate/pr_inspect.py', 'anything/else.txt'):
            self.assertTrue(any(rx.search(p) for _, rx in cfg['protected']), p)
        plain = gate.for_repo(gate.load_config(), 'cadcraft')
        self.assertFalse(any(rx.search('app/shell.js') for _, rx in plain['protected']))
        for p in ('Cargo.toml', 'src-tauri/build.rs', 'CMakeLists.txt', 'pyproject.toml'):
            self.assertTrue(any(rx.search(p) for _, rx in plain['protected']), p)

    def test_codeowners_covers_everything(self):
        self.assertRegex(read(os.path.join(ROOT, '.github/CODEOWNERS')), r'(?m)^\*\s+@ddgconsultant\b')

    def workflows(self):
        return {os.path.basename(p): read(p) for p in glob.glob(os.path.join(ROOT, '.github/workflows/*.yml'))}

    def test_actions_are_pinned_to_commits(self):
        for name, text in self.workflows().items():
            for m in re.finditer(r'(?m)^\s*-?\s*uses:\s*(\S+)', text):
                self.assertRegex(m.group(1), r'^[\w.-]+/[\w./-]+@[0-9a-f]{40}$', f'{name}: {m.group(1)} is not pinned to a commit')

    def test_trusted_workflow_shape(self):
        self.assertEqual(list(self.workflows()), ['security-inspection.yml'])
        text = self.workflows()['security-inspection.yml']
        code = '\n'.join(l for l in text.split('\n') if not l.lstrip().startswith('#'))
        self.assertNotIn('pull_request', code)                                   # neither pull_request nor pull_request_target
        self.assertNotIn('workflow_run', code)
        self.assertIn('schedule:', code)
        self.assertRegex(code, r'(?m)^permissions:\s*\{\}\s*$')
        self.assertNotRegex(code, r'head\.(sha|ref)|head_branch|head_sha|refs/pull')   # it never names a pull request's code
        self.assertNotIn('actions/cache', code)
        self.assertNotIn('download-artifact', code)
        self.assertNotIn('secrets.', code)                                       # no stored key: the app token comes by OIDC
        self.assertEqual(code.count('id-token: write'), 1)
        find_job = code.split('\n  inspect:\n')[0]
        self.assertNotIn('id-token', find_job)
        self.assertRegex(code, r"(?m)^    if: github\.ref == 'refs/heads/main'")


if __name__ == '__main__':
    unittest.main(verbosity=1)
