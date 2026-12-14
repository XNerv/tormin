"""Shared helpers for c-readability-audit scripts.

Stateful C source stripper that produces a CODE MASK: True for characters in
code, False inside comments/strings (whitespace kept). All renames and token
comparisons run on the mask so comments and literals stay byte-identical.
"""
import os
import re

IDENT = re.compile(r'[A-Za-z_]\w*')
SKIP_DIR = re.compile(r'(^|[/\\])(third_party|vendor|build[^/\\]*|\.git|\.tmp|'
                      r'docs|node-cache)([/\\]|$)')


def mask(src):
    """Return (masked_str, bool_list): same length as src, comment/string
    interiors blanked (newlines kept). Positions are stable: regex on the
    masked text edits the original at identical offsets."""
    m = [True] * len(src)
    i, n = 0, len(src)
    while i < n:
        c = src[i]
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


def walk(root, include, exclude_re=None, exts=('.c', '.h')):
    for d, dirs, files in os.walk(root):
        dirs[:] = [x for x in dirs if not SKIP_DIR.search(d + os.sep + x)
                   and (exclude_re is None or not exclude_re.search(
                       os.path.join(d, x)))]
        for f in files:
            if not f.endswith(exts):
                continue
            p = os.path.join(d, f)
            if SKIP_DIR.search(p) or (exclude_re and exclude_re.search(p)):
                continue
            rel = os.path.relpath(p, root).replace(os.sep, '/')
            if include and not any(rel.startswith(i + '/') or rel == i
                                   for i in include):
                continue
            yield p, rel


def load(path):
    with open(path, encoding='utf-8-sig') as fh:
        return fh.read()


def lines_of(src):
    return src.splitlines(keepends=True)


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
