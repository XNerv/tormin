"""Shared helpers for c-readability-audit scripts.

Stateful C source stripper that produces a CODE MASK: True for characters in
code, False inside comments/strings (whitespace kept). All renames and token
comparisons run on the mask so comments and literals stay byte-identical.
"""
import os
import re

IDENT = re.compile(r'[A-Za-z_]\w*')
INCLUDE_DIR = re.compile(r'^#\s*(?:include|include_next|import)\b')
SKIP_DIR = re.compile(r'(^|[/\\])(third_party|vendor|build[^/\\]*|\.git|\.tmp|'
                      r'docs|node-cache)([/\\]|$)')


def _mask_include(line, base, out):
    """Blank <...>/"..." path regions of an #include line (they are not
    identifiers; counting them inflates the census and the collision check).
    `base` = absolute offset of the line start; `out` = bool list."""
    for mm in re.finditer(r'<[^>\n]*>?|"[^"\n]*"?', line):
        s, e = base + mm.start(), base + mm.end()
        out[s:e] = [False] * (e - s)


def mask(src):
    """Return (masked_str, bool_list): same length as src, comment/string
    interiors blanked (newlines kept). Positions are stable: regex on the
    masked text edits the original at identical offsets."""
    m = [True] * len(src)
    i, n = 0, len(src)
    while i < n:
        c = src[i]
        if c == '#' and (i == 0 or src[i - 1] == '\n'):
            eol = src.find('\n', i)
            eol = n if eol < 0 else eol
            if INCLUDE_DIR.match(src[i:eol]):
                _mask_include(src[i:eol], i, m)
                i = eol
                continue
        if c == '/' and i + 1 < n and src[i + 1] == '/':
            j = src.find('\n', i)
            j = n if j < 0 else j
            m[i:j] = [False] * (j - i)
            i = j
        elif c == '/' and i + 1 < n and src[i + 1] == '*':
            j = src.find('*/', i)
            j = n if j < 0 else j + 2
            m[i:j] = [False] * (j - i)
            i = j
        elif c in '"\'':
            q, j = c, i + 1
            while j < n and src[j] != q and src[j] != '\n':
                j += 2 if src[j] == '\\' else 1
            j = min(j + 1, n)
            m[i:j] = [False] * (j - i)
            i = j
        else:
            i += 1
    return ''.join(c if m[k] else (' ' if c != '\n' else '\n')
                   for k, c in enumerate(src)), m


def tokens(src):
    """Token stream for the diff verifier: comments blanked, each string
    literal collapsed to a crc32 sentinel token (identical literals ->
    identical token; any edit diverges)."""
    import zlib
    out, i, n = [], 0, len(src)
    while i < n:
        c = src[i]
        if c == '#' and (i == 0 or src[i - 1] == '\n'):
            eol = src.find('\n', i)
            eol = n if eol < 0 else eol
            if INCLUDE_DIR.match(src[i:eol]):
                out.append(' ')       # include lines carry no identities
                i = eol
                continue
        if c == '/' and i + 1 < n and src[i + 1] == '/':
            j = src.find('\n', i)
            i = n if j < 0 else j
        elif c == '/' and i + 1 < n and src[i + 1] == '*':
            j = src.find('*/', i)
            i = n if j < 0 else j + 2
        elif c in '"\'':
            q, j = c, i + 1
            while j < n and src[j] != q:
                j += 2 if src[j] == '\\' else 1
            out.append('\x01%08x' % (zlib.crc32(
                src[i:min(j + 1, n)].encode('utf-8', 'replace')) & 0xFFFFFFFF))
            i = j + 1
        else:
            out.append(c)
            i += 1
    return re.findall(r'\w+|[^\w\s]', ''.join(out))


def load_profile(path):
    """Machine contract for the run: raises on duplicate JSON keys (a
    hand-patched profile can carry a stale row json.load would silently
    drop — see verification.md)."""
    import json

    def _no_dup(pairs):
        keys = [k for k, _ in pairs]
        dups = {k for k in keys if keys.count(k) > 1}
        if dups:
            raise SystemExit(f'PROFILE ERROR: duplicate keys '
                             f'{sorted(dups)} in {path}')
        return dict(pairs)
    with open(path, encoding='utf-8-sig') as fh:
        return json.load(fh, object_pairs_hook=_no_dup)


def scope_cfg(profile_path, include_flag=None,
              fallback=('sources', 'include', 'tests', 'tools')):
    """(include_prefixes, exclude_re) — the profile's scope section drives
    it; an explicit --include flag wins over the profile. A malformed
    profile aborts here (duplicate-key lint), before any analysis."""
    inc = ([x.strip() for x in include_flag.split(',') if x.strip()]
           if include_flag else list(fallback))
    excl_re = None
    if profile_path and os.path.isfile(profile_path):
        sc = load_profile(profile_path).get('scope', {})
        if not include_flag:
            inc = sc.get('include', inc)
        ex = sc.get('exclude')
        if ex:
            excl_re = re.compile('|'.join(
                r'(^|[/\\])' + e.replace('.', r'\.').replace('*', r'[^/\\]*')
                for e in ex))
    return inc, excl_re


def default_profile():
    return os.path.join(os.path.dirname(os.path.abspath(__file__)),
                        '..', 'profiles', 'c-readability.json')


def walk(root, include, exclude_re=None, exts=('.c', '.h')):
    """Skip rules apply to the ROOT-RELATIVE path only — an absolute path
    containing 'build' or 'docs' (the usual home for scratch/CI trees) must
    not empty the walk (selftest t5)."""
    def bad(rel):
        t = rel + '/'
        return SKIP_DIR.search(t) or (exclude_re and exclude_re.search(t))
    for d, dirs, files in os.walk(root):
        rel_d = os.path.relpath(d, root).replace(os.sep, '/')
        if rel_d != '.':
            dirs[:] = [x for x in dirs if not bad(f'{rel_d}/{x}')]
        for f in files:
            if not f.endswith(exts):
                continue
            rel = f'{rel_d}/{f}' if rel_d != '.' else f
            if bad(rel):
                continue
            if include and not any(rel.startswith(i + '/') or rel == i
                                   for i in include):
                continue
            yield os.path.join(d, f), rel


def load(path):
    with open(path, encoding='utf-8-sig') as fh:
        return fh.read()


def lines_of(src):
    return src.splitlines(keepends=True)


def line_starts(masked):
    """Offset of each line start; pair with bisect for O(log n) lineno()."""
    import bisect

    class LineMap:
        def __init__(self, text):
            self.ls = [0] + [i + 1 for i, ch in enumerate(text) if ch == '\n']

        def lineno(self, pos):
            return bisect.bisect_right(self.ls, pos)
    return LineMap(masked)


def read_decisions(path):
    """decisions.csv -> list of dict rows (semicolon or comma separated)."""
    rows = []
    with open(path, encoding='utf-8-sig') as fh:
        head = fh.readline().strip()
        delim = ';' if head.count(';') > head.count(',') else ','
        cols = head.split(delim)
        for ln in fh:
            if not ln.strip():
                continue
            rows.append(dict(zip(cols, ln.rstrip('\r\n').split(delim))))
    return rows
