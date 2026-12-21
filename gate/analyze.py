#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""
analyze.py: what an added line IS, before anyone decides whether it matters (engine 2.x).

The earlier engine matched substrings, so `/x/.test(s)` looked like a domain name and a link in a comment looked like a
network request. This reads each added line the way a reader would: which language the file is, which part of the line
is code, which a string, which a comment, and only then asks what the text means there. It never runs, imports or
evaluates anything from a pull request: input is text, output is Finding objects.

Severity (a decision about what a person must read, never a claim that someone is malicious):
    critical  a confirmed violation of a stated policy (for example a workflow that turns on pull_request_target)
    high      strong evidence of dangerous behaviour (download-and-run, a literal remote address in a request, an
              unpinned third-party action, script injection into a workflow)
    review    a security-sensitive change a person must approve (the .github folder, dependency manifests, a new
              request in executable code, a bulk import of third-party code)
    info      does not justify blocking a merge on its own (a link in a comment, a namespace URL, a property called .top)

Patterns here use Python's re. They are written without nested or overlapping repetition, long lines are cut into
overlapping windows rather than skipped, and the whole inspection runs under a hard time limit that fails closed.
"""
import hashlib
import json
import os
import re
from dataclasses import dataclass, field

HERE = os.path.dirname(os.path.abspath(__file__))
ENGINE_VERSION = '2.0.0'
SEVERITIES = ('info', 'review', 'high', 'critical')
RANK = {s: i for i, s in enumerate(SEVERITIES)}


@dataclass
class Finding:
    kind: str                 # 'rule' | 'protected path' | 'file kind' | 'binary' | 'bulk import' | 'limit'
    label: str                # rule name, path label, ...
    path: str = ''
    line: int = 0
    text: str = ''
    severity: str = 'review'
    context: str = ''         # code | string | comment | docs | data | markup | workflow | path
    origin: str = ''          # '' | vendored | generated | tests
    count: int = 1            # filled by aggregate()

    def fingerprint(self):
        norm = ' '.join(self.text.split())
        return f'{self.severity}|{self.kind}:{self.label}|{self.path}|{hashlib.sha1(norm.encode("utf-8", "replace")).hexdigest()[:12]}'


def load_policy(folder=HERE):
    with open(os.path.join(folder, 'policy.json'), encoding='utf-8') as f:
        raw = f.read()
    p = json.loads(raw)
    p['digest'] = hashlib.sha256(raw.encode('utf-8')).hexdigest()[:16]
    for k in ('vendored_path', 'generated_path', 'tests_path', 'docs_path', 'image_font_media'):
        p[k + '_rx'] = re.compile(p[k], re.I)
    p['generated_marker_rx'] = re.compile(p['generated_marker'], re.I)
    p['tld_rx'] = '|'.join(re.escape(t) for t in p['tlds'])
    return p


# ---------------------------------------------------------------------------------------------------------------
# What kind of file
# ---------------------------------------------------------------------------------------------------------------

EXT_LANG = {
    'js': 'js', 'mjs': 'js', 'cjs': 'js', 'jsx': 'js', 'ts': 'js', 'tsx': 'js', 'mts': 'js', 'cts': 'js',
    'html': 'html', 'htm': 'html', 'xhtml': 'html', 'svg': 'html', 'xml': 'html', 'ui': 'html', 'inc': 'html', 'php': 'html',
    'py': 'py', 'rb': 'py', 'pl': 'py', 'r': 'py', 'ex': 'py', 'exs': 'py',
    'sh': 'sh', 'bash': 'sh', 'zsh': 'sh', 'ps1': 'sh', 'bat': 'sh', 'cmd': 'sh',
    'yml': 'yaml', 'yaml': 'yaml', 'toml': 'yaml', 'ini': 'yaml', 'cfg': 'yaml', 'conf': 'yaml',
    'json': 'json', 'jsonc': 'json', 'json5': 'json', 'lock': 'json',
    'c': 'c', 'h': 'c', 'cc': 'c', 'cpp': 'c', 'cxx': 'c', 'hpp': 'c', 'hh': 'c', 'rs': 'c', 'go': 'c', 'java': 'c', 'kt': 'c',
    'cs': 'c', 'swift': 'c', 'm': 'c', 'mm': 'c', 'scala': 'c', 'dart': 'c', 'glsl': 'c', 'wgsl': 'c', 'lua': 'c',
    'csv': 'data', 'tsv': 'data', 'css': 'css', 'scss': 'css', 'less': 'css',
}


def path_info(path, policy, first_text=''):
    """(lang, origin) for a changed path. origin is '', 'vendored', 'generated' or 'tests'."""
    low = path.lower()
    base = low.rsplit('/', 1)[-1]
    ext = base.rsplit('.', 1)[-1] if '.' in base else ''
    if low.startswith('.github/workflows/') and ext in ('yml', 'yaml'):
        lang = 'workflow'
    elif low.startswith('.github/actions/') and ext in ('yml', 'yaml'):
        lang = 'workflow'
    elif policy['docs_path_rx'].search(path) and ext not in ('js', 'mjs', 'ts', 'py', 'sh', 'json', 'html'):
        lang = 'docs'
    else:
        lang = EXT_LANG.get(ext, 'other')
        if base in ('makefile', 'dockerfile', 'gemfile', 'rakefile', 'vagrantfile', 'jenkinsfile'):
            lang = 'sh'
    origin = ''
    if policy['vendored_path_rx'].search(path):
        origin = 'vendored'
    elif policy['generated_path_rx'].search(path) or policy['generated_marker_rx'].search(first_text[:300]):
        origin = 'generated'
    elif policy['tests_path_rx'].search(path):
        origin = 'tests'
    return lang, origin


# ---------------------------------------------------------------------------------------------------------------
# Which part of a line is code, a string or a comment
# ---------------------------------------------------------------------------------------------------------------

def segments(line, lang, state):
    """[(kind, text)] with kind in code | string | comment. `state` carries a block comment across the consecutive added
    lines of one hunk; at the start of a hunk nothing is known, and a line is read as code (the stricter reading)."""
    if lang == 'docs':
        return [('comment', line)]
    if lang == 'data':
        return [('string', line)]
    if lang == 'json':
        return [('string' if ch else 'code', t) for ch, t in _json_parts(line)]
    out, i, n = [], 0, len(line)
    hash_comments = lang in ('py', 'sh', 'yaml', 'workflow')
    slash_comments = lang in ('js', 'c', 'css', 'html')
    cur, cur_kind = [], 'code'

    def flush(kind=None):
        nonlocal cur, cur_kind
        if cur:
            out.append((cur_kind, ''.join(cur)))
        cur = []
        if kind:
            cur_kind = kind

    if state.get('block'):
        end = line.find('-->' if state.get('block') == 'html' else '*/')
        if end < 0:
            return [('comment', line)]
        out.append(('comment', line[:end + (3 if state['block'] == 'html' else 2)]))
        i = end + (3 if state['block'] == 'html' else 2)
        state['block'] = None
    while i < n:
        c = line[i]
        two = line[i:i + 2]
        if slash_comments and two == '//' and not (lang == 'html' and line[max(0, i - 1):i] == ':'):
            flush(); out.append(('comment', line[i:])); return out
        if lang == 'css' and two == '//':
            flush(); out.append(('comment', line[i:])); return out
        if (slash_comments or lang == 'css') and two == '/*':
            flush()
            end = line.find('*/', i + 2)
            if end < 0:
                out.append(('comment', line[i:])); state['block'] = 'c'; return out
            out.append(('comment', line[i:end + 2])); i = end + 2; cur_kind = 'code'; continue
        if lang == 'html' and line.startswith('<!--', i):
            flush()
            end = line.find('-->', i + 4)
            if end < 0:
                out.append(('comment', line[i:])); state['block'] = 'html'; return out
            out.append(('comment', line[i:end + 3])); i = end + 3; cur_kind = 'code'; continue
        if hash_comments and c == '#' and (i == 0 or line[i - 1] in ' \t;') :
            flush(); out.append(('comment', line[i:])); return out
        if lang == 'html':
            # markup is read as one piece by the markup rules; only comments are set apart
            cur.append(c); i += 1; continue
        if c in '"\'`':
            if lang in ('sh', 'py', 'yaml', 'workflow') and c == "'" and False:
                pass
            j = i + 1
            while j < n and line[j] != c:
                j += 2 if line[j] == '\\' else 1
            flush()
            out.append(('string', line[i + 1:j])); i = j + 1; cur_kind = 'code'; continue
        cur_kind = 'code'
        cur.append(c); i += 1
    flush()
    return out


def _json_parts(line):
    parts, i, n = [], 0, len(line)
    cur = []
    while i < n:
        if line[i] == '"':
            j = i + 1
            while j < n and line[j] != '"':
                j += 2 if line[j] == '\\' else 1
            if cur:
                parts.append((False, ''.join(cur))); cur = []
            parts.append((True, line[i + 1:j])); i = j + 1
        else:
            cur.append(line[i]); i += 1
    if cur:
        parts.append((False, ''.join(cur)))
    return parts


# ---------------------------------------------------------------------------------------------------------------
# Patterns
# ---------------------------------------------------------------------------------------------------------------

URL_RE = re.compile(r'(?<![A-Za-z0-9+.-])([A-Za-z][A-Za-z0-9+.-]{1,15})://([^\s\'"`<>\\)\]},;]{0,300})')
IPV4_RE = re.compile(r'(?<![\w.])((?:25[0-5]|2[0-4]\d|1?\d?\d)(?:\.(?:25[0-5]|2[0-4]\d|1?\d?\d)){3})(?![\w])')
SSH_RE = re.compile(r'(?<![\w.@-])[A-Za-z0-9._-]{1,32}@([A-Za-z0-9-]{1,63}(?:\.[A-Za-z0-9-]{1,63}){1,4}):[\w./~-]')
JS_URI_RE = re.compile(r'(?<![\w-])javascript:', re.I)
DATA_URI_RE = re.compile(r'(?<![\w-])data:(text/html|application/(javascript|x-javascript|ecmascript)|text/javascript|image/svg\+xml)', re.I)

NET_CALL_RE = re.compile(r'(?<![\w$.])fetch\s*\(|\.sendBeacon\s*\(|\bnew\s+(?:XMLHttpRequest|WebSocket|EventSource|WebTransport|RTCPeerConnection|SharedWorker)\b|(?<![\w$.])importScripts\s*\(|\bnavigator\.\w*[Bb]eacon\s*\(')
IMPORT_URL_RE = re.compile(r'\bimport\s*\(\s*[\'"`]https?:|\bfrom\s+[\'"]https?:')
NODE_NET_RE = re.compile(r'\b(?:require\s*\(\s*|from\s+|import\s*\(\s*)[\'"](?:node:)?(https?|net|tls|dgram|dns|http2|inspector|cluster)[\'"]')
NODE_EXEC_RE = re.compile(r'\b(?:require\s*\(\s*|from\s+|import\s*\(\s*)[\'"](?:node:)?(child_process|vm|worker_threads)[\'"]')
IPV6_VALUE_RE = re.compile(r'''(?<![\w:])\[?((?:[0-9a-f]{1,4}:){2,7}(?:[0-9a-f]{1,4})?|(?:[0-9a-f]{1,4}:){1,6}:[0-9a-f]{1,4})\]?(?![\w:])''', re.I)
ADDR_WORD_RE = re.compile(r'\b(?:host|hostname|addr|address|ip|server|endpoint|url|uri|remote|proxy|connect|dest|destination|target|peer|gateway|origin|socket)\w*\b', re.I)
SRC_USE_RE = re.compile(r'\.(?:src|href|action|data|srcdoc)\s*=(?!=)|\bsetAttribute\s*\(\s*,|\bwindow\.open\s*\(|\blocation(?:\.href|\.assign|\.replace)?\s*(?:=(?!=)|\()|\bnew\s+(?:Image|Audio|Worker)\s*\(|\bimport\s*\(|\bnavigator\.sendBeacon\s*\(')
EXEC_CALL_RE = re.compile(r'(?<![\w$.:])(?:exec|execSync|execFile|execFileSync|spawn|spawnSync|fork)\s*\(')
EVAL_RE = re.compile(r'(?<!\bfn\s)(?<!\bdef\s)(?<!\bfunction\s)(?<![\w$.:])eval\s*\(|\bnew\s+Function\b|(?<![\w$.])Function\s*\(')
TIMER_END_RE = re.compile(r'(?<![\w$.])set(?:Timeout|Interval)\s*\(\s*$')
DECODE_RE = re.compile(r'(?<![\w$.])atob\s*\(|Buffer\.from\([^)]{0,200},\s*[\'"]base64|String\.fromCharCode|\\x[0-9a-fA-F]{2}\\x[0-9a-fA-F]{2}\\x[0-9a-fA-F]{2}|\\u[0-9a-fA-F]{4}\\u[0-9a-fA-F]{4}\\u[0-9a-fA-F]{4}')
HTML_SINK_RE = re.compile(r'\.(?:innerHTML|outerHTML)\s*[+]?=|\binsertAdjacentHTML\s*\(|\bdocument\.write(?:ln)?\s*\(')
TAINT_RE = re.compile(r'\blocation\b|\.hash\b|\.search\b|URLSearchParams|\bevent\.data\b|\be\.data\b|\bpostMessage\b|document\.referrer|document\.URL|\bwindow\.name\b')
FS_WRITE_RE = re.compile(r'\bfs\.(?:write|append|unlink|rm|rename|copy|mkdir|truncate|chmod|symlink|createWriteStream)\w*|\bwriteFile(?:Sync)?\s*\(|\bunlinkSync\s*\(|\brmSync\s*\(')
FS_IMPORT_RE = re.compile(r'\b(?:require\s*\(\s*|from\s+)[\'"](?:node:)?fs(?:/promises)?[\'"]')
ENV_RE = re.compile(r'\bprocess\.env\b|\bos\.(?:homedir|userInfo)\s*\(|\bprocess\.(?:binding|dlopen)\b')
STORAGE_RE = re.compile(r'\b(?:indexedDB|localStorage|sessionStorage)\b|\bdocument\.cookie\b')
PICKER_RE = re.compile(r'\bshow(?:Save|Open)FilePicker\b|\bshowDirectoryPicker\b|\bFileSystem(?:Handle|WritableFileStream)\b|\bwebkitRequestFileSystem\b|\bnew\s+FileReader\b|\bcreateObjectURL\b')
COMPUTED_RE = re.compile(r'(?<![\w$.])(window|globalThis|document|navigator|self)\s*\[([^\]]{1,80})\]')
PLAIN_KEY_RE = re.compile(r'^\s*(?:\d+|\'[\w$.-]{0,40}\'|"[\w$.-]{0,40}")\s*$')
REDIRECT_RE = re.compile(r'\bwindow\.open\s*\(|\blocation\s*(?:\.href|\.assign|\.replace)?\s*=(?!=)|\blocation\.(?:assign|replace)\s*\(')
BASE64_RE = re.compile(r'[A-Za-z0-9+/]{200,}={0,2}')
CURL_PIPE_RE = re.compile(r'\b(?:curl|wget)\b[^|;&\n]{0,400}\|\s*(?:sudo\s+(?:-\w+\s+)?)?(?:ba|z|da|k)?sh\b|\b(?:ba|z|da|k)?sh\s+<\(\s*(?:curl|wget)\b|\biex\b.{0,40}\bDownloadString\b|\bInvoke-Expression\b.{0,60}\bWebClient\b', re.I)
CURL_RE = re.compile(r'(?<![\w-])(?:curl|wget|Invoke-WebRequest|iwr)\b', re.I)
MARKUP_SCRIPT_SRC_RE = re.compile(r'<script\b[^>]{0,300}\bsrc\s*=\s*[\'"]?\s*(?:https?:)?//([^\s\'"/>]+)', re.I)
MARKUP_FRAME_RE = re.compile(r'<(?:iframe|embed|object|frame)\b[^>]{0,300}\b(?:src|data)\s*=\s*[\'"]?\s*(?:https?:)?//([^\s\'"/>]+)', re.I)
MARKUP_LINK_RE = re.compile(r'<(?:link|img|video|audio|source|form)\b[^>]{0,300}\b(?:href|src|action)\s*=\s*[\'"]?\s*(?:https?:)?//([^\s\'"/>]+)', re.I)
MARKUP_REFRESH_RE = re.compile(r'<meta\b[^>]{0,200}http-equiv\s*=\s*[\'"]?refresh', re.I)
MARKUP_FRAME_ANY_RE = re.compile(r'<(?:iframe|embed|object|form)\b', re.I)

# workflow files
WF_DANGER_TRIGGER_RE = re.compile(r'(?:^|[\s\[,{])(pull_request_target|workflow_run)\b(?!\s*:\s*(?:#|$)\s*$)?')
WF_PERM_RE = re.compile(r'^\s*(?:permissions\s*:\s*(write-all)|(contents|packages|actions|checks|deployments|issues|pull-requests|statuses|security-events|id-token|attestations|discussions|pages|repository-projects)\s*:\s*write)\b')
WF_USES_RE = re.compile(r'^\s*-?\s*uses\s*:\s*[\'"]?([^\s\'"#]+)')
WF_SECRET_RE = re.compile(r'\$\{\{\s*secrets\.|secrets\s*:\s*inherit\b')
WF_INJECT_RE = re.compile(r'\$\{\{\s*(?:github\.event\.(?:issue|pull_request|comment|review|review_comment|head_commit|commits|pages|discussion|workflow_run|release)\b[^}]{0,120}\.(?:title|body|name|label|ref|message|email|login|head_ref|default_branch|description)\b|github\.head_ref|github\.event\.\w*\.head\.(?:ref|label|repo\.\w+))')
WF_ENV_ASSIGN_RE = re.compile(r'^\s*[A-Za-z_][A-Za-z0-9_]*\s*:\s*\$\{\{')
WF_SELFHOSTED_RE = re.compile(r'\bruns-on\s*:.*\bself-hosted\b|^\s*-\s*self-hosted\b', re.I)
WF_CACHE_RE = re.compile(r'\buses\s*:\s*[\'"]?(?:actions/cache|actions/upload-artifact|actions/download-artifact)@')
WF_CRED_RE = re.compile(r'\bpersist-credentials\s*:\s*[\'"]?true\b|ACTIONS_ALLOW_UNSECURE_COMMANDS|\bACTIONS_STEP_DEBUG\b')
SHA_PIN_RE = re.compile(r'@[0-9a-f]{40}$')

DEP_SPEC_REMOTE_RE = re.compile(r'(?:git\+|git://|github:|gitlab:|bitbucket:|https?://|file:|link:|ssh://)', re.I)


# ---------------------------------------------------------------------------------------------------------------
# Hosts
# ---------------------------------------------------------------------------------------------------------------

def host_of(authority):
    a = authority.split('/', 1)[0].split('?', 1)[0].split('#', 1)[0]
    a = a.rsplit('@', 1)[-1]
    if a.startswith('['):
        return a.split(']')[0].strip('[]').lower()
    return a.split(':', 1)[0].lower().strip('.')


def _suffix_match(host_path, entries):
    """host_path is "host" or "host/path". An entry is `host` (that host and its subdomains), `=host` (exactly that host,
    and www.), or `host/prefix` (that host and a path starting with that prefix, at a path boundary)."""
    h = host_path.lower()
    host = h.split('/', 1)[0]
    for e in entries:
        e = e.lower()
        if e.startswith('='):
            if host in (e[1:], 'www.' + e[1:]):
                return True
        elif '/' in e:
            if h == e or h.startswith(e.rstrip('/') + '/'):
                return True
        elif host == e or host.endswith('.' + e):
            return True
    return False


def classify_host(host, rest, policy):
    """'reference' | 'first-party' | 'private' | 'remote'."""
    hp = host + '/' + rest.lstrip('/')
    if _suffix_match(host, policy['reference_hosts']):
        return 'reference'
    if _suffix_match(hp, policy['first_party_hosts']):
        return 'first-party'
    if host.rsplit('.', 1)[-1] in ('invalid', 'test', 'example') and '.' in host:
        return 'reference'
    if '.' not in host and ':' not in host and not host.startswith('[') and not re.match(r'^\d+$', host) and host not in ('localhost',):
        return 'private'        # a single-label name ("http://x") reaches nothing on the internet
    if host in ('localhost', '::1') or host.endswith('.localhost') or re.match(r'^(127\.|10\.|192\.168\.|169\.254\.|172\.(1[6-9]|2\d|3[01])\.)', host) or host.rsplit('.', 1)[-1] in policy['private_tlds']:
        return 'private'
    return 'remote'


# ---------------------------------------------------------------------------------------------------------------
# One added line
# ---------------------------------------------------------------------------------------------------------------

def _chunks(text, size):
    if len(text) <= size:
        yield text
        return
    step = size - 400
    for i in range(0, len(text), step):
        yield text[i:i + size]


def _mk(sev, rule, text, ctx, **kw):
    return dict(severity=sev, label=rule, text=text, context=ctx, **kw)


def analyze_line(line, lang, origin, state, policy, path=''):
    """Findings for one added line, as dicts (severity, label, text, context). `state` is the hunk's block-comment state."""
    out = []
    if lang == 'workflow':
        out += _workflow_line(line, policy)
    segs = segments(line, lang, state)
    code_text = ' '.join(t for k, t in segs if k == 'code') if lang not in ('json', 'data', 'docs', 'html') else ''
    if lang == 'html':
        code_text = line
    codeish = lang in ('js', 'html', 'c', 'py', 'sh', 'workflow', 'other')

    # --- references to remote places: strings, comments, documents, data -----------------------------------------
    for kind, text in segs:
        if not text:
            continue
        ctx = 'docs' if lang == 'docs' else kind
        for chunk in _chunks(text, policy['max_line_chunk']):
            for m in URL_RE.finditer(chunk):
                out += _url_finding(m.group(1).lower(), m.group(2), ctx, lang, origin, code_text, policy)
            for m in IPV4_RE.finditer(chunk):
                out += _ip_finding(m.group(1), ctx, lang, code_text, policy, chunk, m.start())
            if ctx == 'string' and codeish:
                for m in IPV6_VALUE_RE.finditer(chunk):
                    v6 = m.group(1)
                    if re.search(r'[0-9]', v6) and v6.count(':') >= 3 and not v6.lower().startswith(('fe80', '::1')) and (chunk.strip(' \'"`') == m.group(0).strip() or ADDR_WORD_RE.search(code_text) or _uses_remote(code_text)):
                        out.append(_mk('high' if _uses_remote(code_text) else 'review', 'remote address', m.group(0), ctx, note='ipv6'))
            for m in SSH_RE.finditer(chunk):
                if ctx == 'string' and codeish:
                    out.append(_mk('review', 'remote address', m.group(0), ctx, note='ssh/scp style address'))
            if ctx == 'string' and codeish and (JS_URI_RE.search(chunk) or DATA_URI_RE.search(chunk)):
                sev = 'high' if NET_CALL_RE.search(code_text) or HTML_SINK_RE.search(code_text) else 'review'
                # a test's own module stub (data:text/javascript,export const x=...) that reaches nowhere: informational
                if origin == 'tests' and DATA_URI_RE.search(chunk) and not JS_URI_RE.search(chunk) and not re.search(r'://|\b(?:eval|fetch|XMLHttpRequest|WebSocket|Function|import)\s*\(', chunk):
                    sev = 'info'
                out.append(_mk(sev, 'script URL', chunk[:160], ctx))
            if ctx == 'string' and lang in ('js', 'c', 'py', 'sh', 'workflow', 'other', 'yaml', 'html'):
                out += _bare_host(chunk, ctx, code_text, policy)
            if len(chunk) >= 200 and ctx == 'string' and BASE64_RE.search(chunk):
                out.append(_mk('review' if lang not in ('json', 'data', 'docs') else 'info', 'embedded blob', chunk[:80] + '…', ctx))

    # --- what the executable text does ------------------------------------------------------------------------------
    if codeish and code_text:
        full = code_text if lang != 'html' else line
        strings_here = ' '.join(t for k, t in segs if k == 'string')
        # setTimeout("code as text", n): the string is the program
        timer_string = any(k == 'code' and TIMER_END_RE.search(t) and i + 1 < len(segs) and segs[i + 1][0] == 'string' for i, (k, t) in enumerate(segs))
        for chunk in _chunks(full, policy['max_line_chunk']):
            out += _code_findings(chunk, line, lang, origin, strings_here, policy, timer_string)
    if lang == 'html':
        out += _markup_findings(line, policy)
    return out


def _uses_remote(code_text):
    """True when the code around a string makes a request with it or loads it (fetch, a src assignment, import())."""
    return bool(NET_CALL_RE.search(code_text) or SRC_USE_RE.search(code_text) or IMPORT_URL_RE.search(code_text))


def _url_finding(scheme, authority, ctx, lang, origin, code_text, policy):
    host = host_of(authority)
    if scheme in ('http', 'https', 'ws', 'wss', 'ftp', 'ftps', 'sftp') or scheme not in ('file', 'chrome-extension', 'vscode', 'blob'):
        kind = classify_host(host, authority.split('/', 1)[1] if '/' in authority else '', policy)
    else:
        kind = 'remote'
    text = f'{scheme}://{authority[:120]}'
    # a namespace or a link: reading it does nothing
    if ctx in ('comment', 'docs', 'data'):
        return [_mk('info', 'remote address', text, ctx)]
    if lang in ('json', 'yaml', 'data', 'docs'):
        return [_mk('info', 'remote address', text, 'data')]
    used = _uses_remote(code_text)
    if kind == 'reference':
        return [_mk('review' if used else 'info', 'remote address', text, ctx)]
    if kind == 'private':
        return [_mk('review' if used else 'info', 'remote address', text, ctx)]
    if kind == 'first-party':
        return [_mk('review' if used else 'info', 'remote address', text, ctx)]
    # a remote host named in executable code
    if scheme in ('ssh', 'git', 'smb', 'nfs', 'rsync', 'telnet', 'redis', 'rediss', 'mongodb', 'mysql', 'postgres', 'postgresql', 'amqp', 'amqps', 'mqtt', 'mqtts', 'gopher', 'tftp', 'ldap', 'ldaps'):
        return [_mk('high' if used else 'review', 'remote address', text, ctx)]
    return [_mk('high' if used else 'review', 'remote address', text, ctx)]


def _ip_finding(ip, ctx, lang, code_text, policy, chunk, pos):
    if ctx in ('comment', 'docs', 'data') or lang in ('json', 'yaml', 'data', 'docs'):
        return [_mk('info', 'remote address', ip, ctx)]
    if ip.startswith(('127.', '0.0.0.0', '10.', '192.168.', '169.254.')) or re.match(r'^172\.(1[6-9]|2\d|3[01])\.', ip):
        return [_mk('info', 'remote address', ip, ctx)]
    # a dotted quad right after "v" or inside a version-like key is a version number
    before = chunk[max(0, pos - 12):pos].lower()
    if re.search(r'(version|ver|v|release|build)\W{0,3}$', before):
        return [_mk('info', 'remote address', ip, ctx)]
    used = _uses_remote(code_text)
    if used:
        return [_mk('high', 'remote address', ip, ctx)]
    # Not used for a request. A dotted quad inside running text ("see 6.6.4.5 for details", a section number) is not an
    # address. It is one when it stands alone as a value, has a port, or follows a scheme separator or a user@.
    end = pos + len(ip)
    after = chunk[end:end + 6]
    stands_alone = (pos == 0 or chunk[pos - 1] in '\'"`') and (not after or after[0] in '\'"`')
    named = bool(ADDR_WORD_RE.search(code_text))
    if re.match(r':\d{1,5}\b', after) or re.search(r'(//|@)$', chunk[max(0, pos - 2):pos]) or (stands_alone and named):
        return [_mk('review', 'remote address', ip, ctx)]
    return [_mk('info', 'remote address', ip, ctx, note='dotted number in text')]


def _bare_host(chunk, ctx, code_text, policy):
    out = []
    rx = re.compile(r'(?<![\w.@/-])((?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.){1,4}(?:' + policy['tld_rx'] + r'))(?![\w-])(?::\d{1,5})?(?=/|["\'\s]|$)', re.I)
    for m in rx.finditer(chunk):
        host = m.group(1).lower()
        if _suffix_match(host, policy['reference_hosts'] + policy['first_party_hosts']):
            continue
        used = _uses_remote(code_text)
        out.append(_mk('high' if used else 'info', 'remote address', host, ctx, note='host name without a scheme'))
    for m in re.finditer(r'(?<![\w-])([a-z0-9-]{1,63})\.(' + '|'.join(re.escape(t) for t in policy['private_tlds']) + r')(?![\w-])', chunk, re.I):
        out.append(_mk('review', 'remote address', m.group(0), ctx, note='private or onion name'))
    return out


def _code_findings(code, raw, lang, origin, strings, policy, timer_string=False):
    out = []
    net = NET_CALL_RE.search(code)
    remote_url = False
    for m in URL_RE.finditer(strings):
        h = host_of(m.group(2))
        if classify_host(h, '', policy) == 'remote':
            remote_url = True
    if net or IMPORT_URL_RE.search(raw):
        sev = 'high' if (remote_url or IMPORT_URL_RE.search(raw)) else 'review'
        out.append(_mk(sev, 'network request', raw.strip()[:160], 'code'))
    m = NODE_NET_RE.search(raw)
    if m:
        out.append(_mk('review', 'network request', raw.strip()[:160], 'code', note='node ' + m.group(1)))
    if NODE_EXEC_RE.search(raw):
        out.append(_mk('review', 'run code', raw.strip()[:160], 'code', note='child_process / vm'))
    if EXEC_CALL_RE.search(code):
        out.append(_mk('review', 'run code', raw.strip()[:160], 'code', note='starts a program'))
    ev = EVAL_RE.search(code) or timer_string
    dec = DECODE_RE.search(code)
    if ev and dec:
        out.append(_mk('high', 'run code', raw.strip()[:160], 'code', note='evaluates decoded text'))
    elif ev:
        out.append(_mk('review', 'run code', raw.strip()[:160], 'code', note='evaluates text'))
    elif dec:
        out.append(_mk('info', 'decoding', raw.strip()[:160], 'code'))
    if HTML_SINK_RE.search(code):
        out.append(_mk('review' if TAINT_RE.search(code) else 'info', 'html sink', raw.strip()[:160], 'code'))
    if CURL_PIPE_RE.search(raw):
        out.append(_mk('high', 'download and run', raw.strip()[:160], 'code'))
    elif lang in ('sh', 'workflow', 'py') and CURL_RE.search(code):
        out.append(_mk('review', 'network request', raw.strip()[:160], 'code', note='curl or wget'))
    if FS_WRITE_RE.search(code) or FS_IMPORT_RE.search(raw):
        out.append(_mk('info' if FS_IMPORT_RE.search(raw) and not FS_WRITE_RE.search(code) else 'review', 'file write', raw.strip()[:160], 'code'))
    if ENV_RE.search(code):
        out.append(_mk('info', 'environment access', raw.strip()[:160], 'code'))
    if STORAGE_RE.search(code):
        out.append(_mk('review' if 'document.cookie' in code else 'info', 'browser storage', raw.strip()[:160], 'code'))
    if PICKER_RE.search(code):
        out.append(_mk('info', 'file picker', raw.strip()[:160], 'code'))
    for m in COMPUTED_RE.finditer(raw if lang == 'js' else code):
        if not PLAIN_KEY_RE.match(m.group(2)):
            out.append(_mk('review', 'computed global access', m.group(0)[:100], 'code'))
    if REDIRECT_RE.search(code):
        out.append(_mk('info', 'redirect or new window', raw.strip()[:160], 'code'))
    return out


def _markup_findings(line, policy):
    out = []
    for rx, sev, label in ((MARKUP_SCRIPT_SRC_RE, 'high', 'remote script'), (MARKUP_FRAME_RE, 'high', 'remote frame')):
        for m in rx.finditer(line):
            h = m.group(1).lower().split(':')[0]
            k = classify_host(h, '', policy)
            if k in ('reference',):
                out.append(_mk('review', label, m.group(0)[:160], 'markup'))
            elif k == 'first-party':
                out.append(_mk('review', label, m.group(0)[:160], 'markup'))
            elif k == 'private':
                out.append(_mk('info', label, m.group(0)[:160], 'markup'))
            else:
                out.append(_mk(sev, label, m.group(0)[:160], 'markup'))
    for m in MARKUP_LINK_RE.finditer(line):
        h = m.group(1).lower().split(':')[0]
        k = classify_host(h, '', policy)
        out.append(_mk('info' if k in ('reference', 'private') else 'review', 'remote resource', m.group(0)[:160], 'markup'))
    if MARKUP_REFRESH_RE.search(line):
        out.append(_mk('review', 'redirect', line.strip()[:160], 'markup'))
    elif MARKUP_FRAME_ANY_RE.search(line) and not (MARKUP_FRAME_RE.search(line)):
        out.append(_mk('info', 'embedded frame or form', line.strip()[:160], 'markup'))
    return out


def _workflow_line(line, policy):
    out = []
    s = line.rstrip()
    stripped = s.lstrip()
    if stripped.startswith('#'):
        return out
    body = s.split(' #', 1)[0]
    if re.match(r'^\s*(on\s*:|pull_request_target\b|workflow_run\b|-\s*(pull_request_target|workflow_run)\b|\[.*\b(pull_request_target|workflow_run)\b.*\])', body) or re.match(r'^\s*(pull_request_target|workflow_run)\s*:', body) or re.search(r'\bon\s*:\s*\[?.*\b(pull_request_target|workflow_run)\b', body):
        if re.search(r'\b(pull_request_target|workflow_run)\b', body):
            out.append(_mk('critical', 'workflow trigger', s.strip()[:160], 'workflow', note='turns on pull_request_target or workflow_run, which GitHub blocks by default on public repositories and which runs with write access and secrets'))
    m = WF_PERM_RE.match(body)
    if m:
        out.append(_mk('high' if m.group(1) else 'review', 'workflow permission', s.strip()[:160], 'workflow'))
    m = WF_USES_RE.match(body)
    if m:
        ref = m.group(1)
        if not (ref.startswith('./') or ref.startswith('docker://')) and not SHA_PIN_RE.search(ref):
            out.append(_mk('high', 'unpinned action', ref[:120], 'workflow', note='third-party action not pinned to a full commit SHA'))
        if WF_CACHE_RE.search(body):
            out.append(_mk('review', 'cache or artifact', ref[:120], 'workflow'))
    if WF_SECRET_RE.search(body):
        out.append(_mk('review', 'workflow secret', s.strip()[:160], 'workflow'))
    if WF_INJECT_RE.search(body) and not WF_ENV_ASSIGN_RE.match(body):
        out.append(_mk('high', 'script injection', s.strip()[:160], 'workflow', note='untrusted text interpolated outside an env assignment'))
    if WF_SELFHOSTED_RE.search(body):
        out.append(_mk('high', 'self-hosted runner', s.strip()[:160], 'workflow'))
    if WF_CRED_RE.search(body):
        out.append(_mk('high', 'workflow credentials', s.strip()[:160], 'workflow'))
    return out


# ---------------------------------------------------------------------------------------------------------------
# Context adjustments
# ---------------------------------------------------------------------------------------------------------------

DOWNGRADE_IN_TESTS = {'network request', 'run code', 'file write', 'remote address', 'html sink', 'browser storage', 'computed global access', 'embedded blob'}
NEVER_DOWNGRADE = {'workflow trigger', 'download and run', 'script injection', 'unpinned action', 'self-hosted runner', 'workflow credentials', 'workflow permission'}


def adjust(sev, label, origin, note=''):
    """Third-party and generated content, and tests (which run with the network off), are read less closely for the
    patterns that are ordinary there. They are never excused from the findings that mean the same thing anywhere."""
    if label in NEVER_DOWNGRADE or sev in ('critical',):
        return sev
    if origin in ('vendored', 'generated'):
        if sev == 'review':
            return 'info'
        if sev == 'high' and label in ('remote address', 'embedded blob', 'computed global access'):
            return 'review'
        return sev
    if origin == 'tests' and label in DOWNGRADE_IN_TESTS:
        return {'high': 'review', 'review': 'info'}.get(sev, sev)
    return sev


def analyze_added(lines, policy):
    """lines: [(path, line_number, bytes)] in diff order. Returns [Finding]. Every added line is read; nothing is skipped."""
    out = []
    state = {}
    last = (None, None)
    first_text = {}
    for path, n, raw in lines:
        first_text.setdefault(path, raw.decode('utf-8', 'replace')[:300])
    info = {p: path_info(p, policy, t) for p, t in first_text.items()}
    for path, n, raw in lines:
        if last[0] != path or last[1] is None or n != last[1] + 1:
            state = {}
        last = (path, n)
        lang, origin = info[path]
        text = raw.decode('utf-8', 'replace')
        for d in analyze_line(text, lang, origin, state, policy, path):
            sev = adjust(d['severity'], d['label'], origin, d.get('note', ''))
            out.append(Finding(kind='rule', label=d['label'], path=path, line=n, text=d['text'], severity=sev, context=d['context'], origin=origin))
    return out


# ---------------------------------------------------------------------------------------------------------------
# Dependency manifests: a remote dependency is not a comment
# ---------------------------------------------------------------------------------------------------------------

def dependency_findings(lines, policy):
    out = []
    for path, n, raw in lines:
        base = path.rsplit('/', 1)[-1].lower()
        text = raw.decode('utf-8', 'replace')
        if base == 'package.json':
            m = re.match(r'^\s*"(@?[\w./-]+)"\s*:\s*"([^"]+)"', text)
            if m and DEP_SPEC_REMOTE_RE.match(m.group(2)) and not _in_scripts(text):
                out.append(Finding('rule', 'remote dependency', path, n, f'{m.group(1)}: {m.group(2)}'[:160], 'high', 'data'))
            if re.match(r'^\s*"(preinstall|install|postinstall|prepare|prepublish|prepack)"\s*:', text):
                out.append(Finding('rule', 'install script', path, n, text.strip()[:160], 'high', 'data'))
        elif base in ('package-lock.json', 'npm-shrinkwrap.json'):
            m = re.match(r'^\s*"resolved"\s*:\s*"([^"]+)"', text)
            if m:
                u = URL_RE.search(m.group(1))
                if not u or not _suffix_match(host_of(u.group(2)), policy['lockfile_hosts']):
                    out.append(Finding('rule', 'remote dependency', path, n, m.group(1)[:160], 'high', 'data'))
            if re.match(r'^\s*"hasInstallScript"\s*:\s*true', text):
                out.append(Finding('rule', 'install script', path, n, 'a locked package runs an install script', 'review', 'data'))
        elif re.match(r'requirements[^/]*\.(txt|in)$|.*\.requirements\.lock$', base):
            s = text.strip()
            if re.match(r'^(-e\s+)?(git\+|hg\+|svn\+|https?://|file:)', s) or re.match(r'^--(extra-)?index-url|^--find-links|^--trusted-host', s):
                out.append(Finding('rule', 'remote dependency', path, n, s[:160], 'high', 'data'))
        elif base in ('cargo.toml',):
            if re.search(r'\bgit\s*=', text):
                out.append(Finding('rule', 'remote dependency', path, n, text.strip()[:160], 'high', 'data'))
            else:
                pm = re.search(r'\bpath\s*=\s*"([^"]*)"', text)
                if pm:    # a path inside the repository is local; one that leaves it is not
                    outside = pm.group(1).startswith(('/', '~')) or '..' in pm.group(1).split('/') or re.match(r'^[A-Za-z]:', pm.group(1))
                    out.append(Finding('rule', 'remote dependency', path, n, text.strip()[:160], 'review' if outside else 'info', 'data'))
        elif base in ('gemfile',) and re.search(r'\b(git|github|path)\s*[:=]', text):
            out.append(Finding('rule', 'remote dependency', path, n, text.strip()[:160], 'high', 'data'))
    return out


def _in_scripts(text):
    return False


# ---------------------------------------------------------------------------------------------------------------
# Aggregation and the digest an approval is bound to
# ---------------------------------------------------------------------------------------------------------------

def aggregate(findings):
    """Group repeated matches. Returns a list of groups, most severe first; no finding is dropped: the group says how
    many matches it stands for, in how many files, and keeps samples. Nothing here changes a severity."""
    groups = {}
    for f in findings:
        norm = ' '.join(f.text.split())
        key = (f.severity, f.kind, f.label, f.context, f.origin, hashlib.sha1(norm.encode('utf-8', 'replace')).hexdigest()[:12] if f.kind == 'rule' else f.path)
        g = groups.setdefault(key, {'severity': f.severity, 'kind': f.kind, 'label': f.label, 'context': f.context, 'origin': f.origin,
                                    'text': f.text, 'count': 0, 'files': {}, 'samples': []})
        g['count'] += 1
        g['files'][f.path] = g['files'].get(f.path, 0) + 1
        if len(g['samples']) < 3:
            g['samples'].append((f.path, f.line))
    out = list(groups.values())
    out.sort(key=lambda g: (-RANK[g['severity']], -g['count'], g['label']))
    return out


def digest(findings):
    """A fingerprint of everything a person has to decide about: every finding above 'info', as (severity, rule, file,
    text), without line numbers. An approval carries it; any change to what is flagged changes it."""
    fp = sorted({f.fingerprint() for f in findings if RANK[f.severity] > RANK['info']})
    return hashlib.sha256('\n'.join(fp).encode('utf-8')).hexdigest()[:16]


def worst(findings):
    return max((RANK[f.severity] for f in findings), default=0)
