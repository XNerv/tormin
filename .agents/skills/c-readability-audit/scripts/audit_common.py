"""audit_common.py — shared helpers for the c-readability-audit scripts.

Used by: inventory.py, apply_renames.py, token_check.py, report_skeleton.py,
selftest.py (import audit_common as common). Core contract: a stateful C
source stripper producing a CODE MASK — True for characters in code, False
inside comments/strings (whitespace kept). All renames and token comparisons
run on the mask so comments and literals stay byte-identical.
"""
import os
import re

IDENT = re.compile(r'[A-Za-z_]\w*')
INCLUDE_DIR = re.compile(r'^#\s*(?:include|include_next|import)\b')
# Safety FLOOR only — never in scope whatever the profile says (git internals,
# scratch, the skill's own tempdir family). Every other skip (third_party,
# vendor, docs, ...) comes from profile scope.exclude: the PROFILE is the one
# scope authority (selftest t16 proves docs is profile-governed, not baked).
FLOOR = re.compile(r'(^|[/\\])(\.git|\.tmp|build[^/\\]*)([/\\]|$)')
# The ONE word-boundary pattern shared by every script: a plain name never
# matches a .name/->name member access, and 'r' never bites 'xxdir'.
WORD = r'(?<![A-Za-z0-9_$.>])%s(?![A-Za-z0-9_$])'


def plain_hits(masked, mcode, name):
    """Code-region positions of the plain identifier `name`."""
    return [mm.start() for mm in re.finditer(WORD % re.escape(name), masked)
            if mcode[mm.start()]]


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


# Keys the profile MUST carry when it exists: there is no dual default — the
# profile is the machine authority for the run (selftest t15: missing = abort).
REQUIRED = (('scope', 'include'), ('scope', 'exclude'),
            ('workspace', 'tempdir'), ('placeholder_flags', 'regex'))


def config(path):
    """Load the profile file enforcing the duplicate- and required-key
    contracts; aborts BEFORE any analysis touches the repo."""
    if not (path and os.path.isfile(path)):
        raise SystemExit(f'PROFILE ERROR: profile not found: {path}')
    prof = load_profile(path)
    for trail in REQUIRED:
        d = prof
        for k in trail:
            if not isinstance(d, dict) or k not in d:
                raise SystemExit('PROFILE ERROR: missing key ' +
                                 '.'.join(trail) + f' in {path}')
            d = d[k]
    return prof


def scope_source(source):
    """Config dict passthrough; a path goes through config() when the file
    exists (strict contract), {} when it does not (documented fallbacks)."""
    if isinstance(source, dict):
        return source
    return config(source) if source and os.path.isfile(source) else {}


def scope_cfg(source, include_flag=None,
              fallback=('sources', 'include', 'tests', 'tools')):
    """(include_prefixes, exclude_re) from a config() dict or profile path;
    an explicit --include flag wins over the profile (one-off CI runs).
    A malformed or short profile aborts here, before any analysis."""
    prof = scope_source(source)
    sc = prof.get('scope', {}) if prof else {}
    inc = ([x.strip() for x in include_flag.split(',') if x.strip()]
           if include_flag else list(sc.get('include', fallback)))
    excl_re = None
    ex = sc.get('exclude')
    if ex:
        excl_re = re.compile('|'.join(
            r'(^|[/\\])' + e.replace('.', r'\.').replace('*', r'[^/\\]*')
            + r'([/\\]|$)' for e in ex))
    return inc, excl_re


def tempdir_of(source, fallback='build/c-readability'):
    prof = scope_source(source)
    return prof.get('workspace', {}).get('tempdir', fallback) if prof \
        else fallback


def placeholder_re(source, fallback='^x$'):
    """Phase-3 pre-flag regex — owned by the profile. The fallback matches
    NOTHING (a duplicated copy of the pattern is exactly the drift bug this
    reorg kills); a run without a profile simply has no pre-flags."""
    prof = scope_source(source)
    return re.compile(prof.get('placeholder_flags', {}).get('regex',
                                                            fallback)) \
        if prof else re.compile(fallback)


def default_profile():
    return os.path.join(os.path.dirname(os.path.abspath(__file__)),
                        '..', 'profiles', 'c-readability.json')


def walk(root, include, exclude_re=None, exts=('.c', '.h')):
    """Skip rules apply to the ROOT-RELATIVE path only — an absolute path
    containing 'build' or 'docs' (the usual home for scratch/CI trees) must
    not empty the walk (selftest t5)."""
    def bad(rel):
        t = rel + '/'
        return FLOOR.search(t) or (exclude_re and exclude_re.search(t))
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
    # newline='': preserve CRLF exactly (universal-newline mode would
    # silently convert CRLF -> LF, then save(newline='') would write the
    # converted text back - a byte change the token proof cannot see).
    with open(path, encoding='utf-8-sig', newline='') as fh:
        return fh.read()


def has_bom(path):
    """utf-8-sig read is lossy the other way: the BOM survives only if
    the writer puts it back (selftest t17)."""
    with open(path, 'rb') as fh:
        return fh.read(3) == b'\xef\xbb\xbf'


def save(path, text, bom):
    with open(path, 'w', encoding='utf-8-sig' if bom else 'utf-8',
              newline='') as fh:
        fh.write(text)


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
    """decisions.csv -> (rows, delimiter); delimiter needed by re-writers.
    Column semantics authority: the apply_renames.py docstring (the
    SKILL.md owner table points there); this function only parses. Rows:
    dict keyed by the header columns.
    RFC-4180 parsing (csv module): quoted fields may contain the delimiter,
    so citations with ';' are legal (round1 doctrine said never - the old
    split-nu parser silently mis-split them; a short/long row is now a
    NAMED error with its line number, never a silent zip-truncation:
    len(row) != len(cols), short rows as invalid as long ones)."""
    import csv
    rows = []
    with open(path, encoding='utf-8-sig', newline='') as fh:
        head = fh.readline()
        if not head.strip():
            return [], ';'
        delim = ';' if head.count(';') > head.count(',') else ','
        cols = head.rstrip('\r\n').split(delim)
        fh.seek(0)
        for i, row in enumerate(csv.reader(fh, delimiter=delim),
                                start=1):
            if not row or not ''.join(row).strip():
                continue
            if row == cols:          # mid-file header repeat (concat
                continue             # artifact): phantom, drop loudly
            if len(row) != len(cols):
                raise SystemExit(
                    f'LEDGER ERROR {path} line {i}: {len(row)} fields, '
                    f'header has {len(cols)} (quote your citations: '
                    'a bare delimiter inside an unquoted value splits '
                    'the row)')
            rows.append(dict(zip(cols, row)))
    return rows, delim


def write_decisions(path, rows, delim=';'):
    """Canonical re-writer (RFC-4180): union of header columns in first-
    seen order; values needing no quotes stay bare, so plain ledgers are
    byte-stable across round-trips (selftest t27)."""
    import csv
    cols = []
    for r in rows:
        for k in r:
            if k not in cols:
                cols.append(k)
    with open(path, 'w', encoding='utf-8', newline='') as fh:
        w = csv.writer(fh, delimiter=delim, lineterminator='\n')
        w.writerow(cols)
        for r in rows:
            w.writerow([r.get(c, '') for c in cols])
