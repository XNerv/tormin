"""doc_inventory.py — the declaration parser + doc-state inventory: the one
source of truth about what a file declares and how well it is documented.

Usage:
  python -B scripts/doc_inventory.py ROOT --new-round
  python -B scripts/doc_inventory.py ROOT --out ROUND/inventory.csv
  python -B scripts/doc_inventory.py ROOT --recon-only [--recon-dir DIR]
  python -B scripts/doc_inventory.py ROOT
            [--profile profiles/c-documentation.json]

ONE row per (file, entity, kind):

  file;entity;kind;class;decl_line;end_line;state;prose;missing;params;flags

kind:    file | func | typedef | macro | member | global.
class:   the doc_contract class the root-relative path matched (first match
         wins: excluded, api, test, tool, internal-header, implementation).
state:   full | partial (doc attached, required tags missing) | none (no doc
         comment) | exempt (the matrix asks for nothing here - a member of a
         test file, a function whose documented declaration lives elsewhere)
         | excluded (the path matches an excluded class).
prose:   'y' when an UNTAGGED comment is attached - migration material, not
         coverage: the repo (in)/(out) vocabulary already lives there.
missing: required tags absent, with the items when enumerable:
         `@param(stream,out)`, `@paramdir(buf)`.
flags:   static | def | proto | void | const | state | decl-elsewhere |
         grouped | trailing | fnptr.

Required tags come from the profile matrix, narrowed by the four rules of
references/detections/coverage-model.md: @return only for a non-void entity,
@param/@paramdir only when it has parameters, @par Invariants only when the
module carries file-scope mutable state, and a non-static definition whose
declaration lives in a non-excluded header of scope is documented THERE
(func_public), never twice.

apply_doc.py and doc_check.py import parse_file/annotate instead of carrying
their own parser; the shared lexer and CSV helpers come by import from
c-readability-audit/scripts/audit_common.py (copying them is forbidden).
"""
import argparse
import collections
import hashlib
import os
import re
import shutil
import sys

sys.dont_write_bytecode = True   # keep the tree git-clean while running

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.join(HERE, '..', '..', 'c-readability-audit',
                                'scripts'))
import audit_common as common

KW = set('''if else for while do switch return sizeof typedef struct union
enum const static extern volatile void int char short long unsigned signed
float double size_t uint8_t uint16_t uint32_t uint64_t bool _Bool _Atomic
_Complex goto break continue case default inline restrict NULL define
include ifdef ifndef endif pragma error warning undef'''.split())
TYPEWORD = re.compile(r'[A-Za-z_][\w \t\*\n]*')
QUAL = re.compile(r'\b(static|extern|inline|const|volatile)\b')
TAGRE = re.compile(r'@(brief|param|paramdir|return|retval|see|note|warning|'
                   r'code|endcode|name|file|addtogroup|ingroup|deprecated|'
                   r'todo|bug|par|details|private|protected|public)\b([^\n]*)')
FNSTART = re.compile(r'\)\s*\(')
FNPTR = re.compile(r'\(\s*\*{1,2}\s*([A-Za-z_]\w*)\s*\)')
CTRL = re.compile(r'\b(if|while|for|switch)\s*$')
WS = r'(?:[ \t\n]| )*'   # ws run, spelled safely
ARRSUF = re.compile(r'\s*\[[^\]]*\]\s*$')
DIRRE = re.compile(r'\(\s*(in|out|in\s*/\s*out|inout)\b')
GROUP = re.compile(r'@[{}]')
# This skill's machine contract, owned here: audit_common.config() is
# reached only to normalize a str profile (scope_files); its REQUIRED
# keys belong to c-readability-audit, and a profile of THIS skill that
# had to satisfy them would carry a key no script reads.
REQUIRED = (('scope', 'include'), ('scope', 'exclude'),
            ('workspace', 'tempdir'), ('layout', 'width'),
            ('doc_contract', 'classes'), ('doc_contract', 'matrix'),
            ('citations', 'pattern'), ('exemplar', 'path'),
            ('doxygen', 'config'), ('doxygen', 'binary'))


def config(path):
    """Profile load with the duplicate-key guard (shared) plus this skill's
    required keys: a partial profile aborts BEFORE any analysis touches the
    repo (selftest t22a-t22c)."""
    if not (path and os.path.isfile(path)):
        raise SystemExit(f'PROFILE ERROR: profile not found: {path}')
    prof = common.load_profile(path)
    for trail in REQUIRED:
        d = prof
        for k in trail:
            if not isinstance(d, dict) or k not in d:
                raise SystemExit('PROFILE ERROR: missing key ' +
                                 '.'.join(trail) + f' in {path}')
            d = d[k]
    return prof


def default_profile():
    return os.path.join(HERE, '..', 'profiles', 'c-documentation.json')


def class_table(prof):
    out = []
    for c in prof['doc_contract']['classes']:
        out.append((c['name'], [re.compile(p) for p in c.get('path', [])]))
    return out


def class_of(rel, table):
    for name, rx in table:
        if any(r.search(rel) for r in rx):
            return name
    return 'unclassified'


def tags_of(text):
    """{@tag: [rest-of-line, ...]} of one comment block ('@par Name' is a
    tag with an argument, so the invariant block is addressable)."""
    out = collections.defaultdict(list)
    for m in TAGRE.finditer(text):
        out['@' + m.group(1)].append(m.group(2).strip())
    for m in re.finditer(r'@par\s+(\w+)', text):
        out['@par ' + m.group(1)].append('')
    return out


def entries_of(text):
    """{param: full entry text}. An entry runs from its @param to the next
    @tag, because the project lets a sentence wrap - and the formatter reflows
    it: the exemplar's own `@param timeout_ms Whole-call budget (in; <= 0
    falls back to a built-in` / `60 s).` splits across two lines.
    A direction marker is therefore missing only when it
    is absent from the WHOLE entry, not from its first line."""
    out = {}
    for p in re.split(r'(?=@[a-zA-Z]+)', text):
        m = re.match(r'@param\s+([A-Za-z_]\w*)([\s\S]*)', p)
        if m:
            out[m.group(1)] = ' '.join(m.group(2).split())
    return out


def paramdir_entries(text):
    """{param: entry text} for standalone @paramdir lines (doc-style.md).
    A direction may also ride inside an @param entry; annotate accepts
    either form for the @paramdir requirement."""
    out = {}
    for p in re.split(r'(?=@[a-zA-Z]+)', text):
        m = re.match(r'@paramdir\s+([A-Za-z_]\w*)([\s\S]*)', p)
        if m:
            out[m.group(1)] = ' '.join(m.group(2).split())
    return out


def comment_spans(src):
    """[(start, end, text, is_doc)] for every comment; string interiors are
    skipped so a `/*` inside a literal never opens a block."""
    out, i, n = [], 0, len(src)
    while i < n:
        c = src[i]
        if c == '/' and i + 1 < n and src[i + 1] == '/':
            j = src.find('\n', i)
            j = n if j < 0 else j
            out.append((i, j, src[i:j], False))
            i = j
        elif c == '/' and i + 1 < n and src[i + 1] == '*':
            j = src.find('*/', i)
            j = n if j < 0 else j + 2
            out.append((i, j, src[i:j], src[i:j].startswith('/**')))
            i = j
        elif c in '"\'':
            q, j = c, i + 1
            while j < n and src[j] != q and src[j] != '\n':
                j += 2 if src[j] == '\\' else 1
            i = min(j + 1, n)
        else:
            i += 1
    return out


def depth_map(masked):
    depth, out = 0, []
    for ch in masked:
        out.append(depth)
        depth += 1 if ch == '{' else (-1 if ch == '}' else 0)
    return out


def match_block(masked, i, a='{', b='}'):
    depth = 0
    while i < len(masked):
        if masked[i] == a:
            depth += 1
        elif masked[i] == b:
            depth -= 1
            if depth == 0:
                return i + 1
        i += 1
    return len(masked)


def region_mask(masked, regions, n):
    inr = bytearray(n)
    for s, e in regions:
        inr[s:e] = b'\x01' * (e - s)
    return inr


def function_bodies(masked):
    """[(s,e)] of every brace block that IS a function body. Brace depth
    alone cannot tell a body from the `extern "C" {` wrapper, a struct body
    or an `if (x)` block - the signature can: the opening brace follows a
    ')' whose own '(' is not introduced by a control keyword."""
    out, i = [], 0
    while i < len(masked):
        c = masked[i]
        if c in '"\'':
            q, j = c, i + 1
            while j < len(masked) and masked[j] != q and masked[j] != '\n':
                j += 2 if masked[j] == '\\' else 1
            i = min(j + 1, len(masked))
            continue
        if c == '{':
            j = i - 1
            while j >= 0 and masked[j] in ' \t\n\r':
                j -= 1
            if j >= 0 and masked[j] == ')':
                k = match_paren_back(masked, j)
                if k >= 0 and not CTRL.search(masked[max(0, k - 40):k]):
                    e = match_block(masked, i)
                    out.append((i, e))
                    i = e
                    continue
        i += 1
    return out


def match_paren_back(masked, j):
    """Offset of the '(' matching the ')' at j, or -1."""
    depth, i = 0, j
    while i >= 0:
        if masked[i] == ')':
            depth += 1
        elif masked[i] == '(':
            depth -= 1
            if depth == 0:
                return i
        i -= 1
    return -1


def struct_bodies(masked):
    """[(parent, kind, body_start, body_end)] for struct/union/enum bodies;
    the parent is the tag, or the typedef name for an anonymous body."""
    out = []
    pat = re.compile(r'\b(struct|union|enum)\s+([A-Za-z_]\w*)?\s*\{')
    for m in pat.finditer(masked):
        bs = m.end() - 1
        be = match_block(masked, bs)
        nm = m.group(2) or ''
        if not nm:
            tail = masked[be:be + 160].split('\n')[0].split(';')[0]
            cand = declarator_name(tail)
            nm = cand if cand and cand not in KW else ''
        out.append((nm or m.group(1), m.group(1), bs, be))
    return out


def group_ranges(comments):
    """[(start, end)] of every @{ ... @} doc group, from the markers in
    comment text (a group documents everything it encloses)."""
    out, stack = [], []
    for s, e, text, _d in comments:
        for m in GROUP.finditer(text):
            if m.group(0) == '@{':
                stack.append(s)
            elif stack:
                out.append((stack.pop(), e))
    return out


def group_labels(comments, ranges):
    """[(start, end, labelled)] - labelled means the group carries its own
    @brief/@name, which is what satisfies @brief for everything it encloses
    (the exemplar's labelled @name group)."""
    out = []
    for s, e in ranges:
        text = ''.join(t for cs, ce, t, _d in comments
                       if cs >= s and ce <= max(s, e) + 1)
        prev = [c for c in comments if c[1] <= s]
        if prev:
            text = max(prev, key=lambda c: c[1])[2] + text
        tg = tags_of(text)
        out.append((s, e, bool(tg.get('@name') or tg.get('@brief'))))
    return out


def split_top(text, sep=','):
    """Split on `sep` at depth 0 - declarator lists, not parenthesised args."""
    out, depth, cur = [], 0, []
    for ch in text:
        if ch in '([{':
            depth += 1
        elif ch in ')]}':
            depth -= 1
        if ch == sep and depth == 0:
            out.append(''.join(cur))
            cur = []
            continue
        cur.append(ch)
    out.append(''.join(cur))
    return out


def declarator_name(chunk):
    """The identifier a declarator binds (offset-free form of
    declarator_named; used where only the name matters)."""
    return declarator_named(chunk)[0]


def sig_params(text):
    """Parameter names of the argument list of a signature or of a function
    pointer declarator: the list a `)(` introduces, else the last `(`."""
    m = list(FNSTART.finditer(text))
    if m:
        i = text.index('(', m[-1].end() - 1)
    else:
        i = text.rfind('(')
    if i < 0:
        return []
    return param_names(text, i + 1, match_block(text, i, '(', ')') - 1)


def param_names(text, lo, hi):
    inner = text[lo:hi]
    if not inner.strip():
        return []
    out = []
    for chunk in split_top(inner):
        if not chunk.strip():
            continue
        nm = declarator_name(chunk)
        if nm and nm not in KW:
            out.append(nm)
    return out if out != ['void'] else []


def top_semicolon(masked, i):
    """Offset of the first ';' at bracket depth 0 from i: a typedef whose
    body is a struct ends after the closing brace, not at the first member's
    semicolon (the bug that made the struct's first member the typedef name).
    """
    depth = 0
    while i < len(masked):
        ch = masked[i]
        if ch in '([{':
            depth += 1
        elif ch in ')]}':
            depth -= 1
        elif ch == ';' and depth == 0:
            return i
        i += 1
    return -1


def macro_regions(masked):
    """#define directives with their continuation lines: the replacement
    list is not a declaration, so no other pass may read a brace or a name
    inside it (a multi-line do{...}while(0) macro otherwise yields phantom
    globals and shifts the file-scope brace map)."""
    out, i = [], 0
    n = len(masked)
    while i < n:
        eol = masked.find('\n', i)
        eol = n if eol < 0 else eol
        if re.match(r'[ \t]*#[ \t]*define\b', masked[i:eol]):
            s, e = i, eol
            # Test only the LAST line of the accumulated range: testing
            # the whole text re-tests an earlier continuation line and
            # the region runs through every following #define, swallowing
            # the function that follows (pilot: test_rend.c load_hex
            # vanished behind the KAT_BLIND_* define chain).
            while e < n and masked[masked.rfind('\n', s, e) + 1:e] \
                    .rstrip().endswith('\\'):
                nxt = masked.find('\n', e + 1)
                e = n if nxt < 0 else nxt
            out.append((s, e))
            i = e
            continue
        i = eol + 1
    return out


def stmt_start(masked, top, pos):
    """Start offset of the file-scope construct containing pos: the line a
    doc comment must sit above (Allman return type included)."""
    seps = [x for x in (masked.rfind(';', 0, pos), masked.rfind('{', 0, pos),
                        masked.rfind('}', 0, pos)) if x >= 0 and not top[x]]
    start = max(seps) + 1 if seps else 0
    while start < pos and masked[start] in ' \t\n\r':
        start += 1
    return start


def decl_view(masked, regions):
    """`masked` with every preprocessor directive blanked out (newlines kept,
    offsets stable). A directive is not a declaration: an `#include` line
    left in the view makes the statement that follows it look like a
    preprocessor statement (the bug that hid `int tm_log_level`), and a
    do{...}while(0) macro body is neither a declaration nor a brace for the
    file-scope map."""
    return _blank(masked, macro_regions(masked) + directive_regions(masked))


def _blank(masked, regions):
    out = list(masked)
    for s, e in regions:
        for i in range(s, min(e, len(out))):
            if out[i] != '\n':
                out[i] = ' '
    return ''.join(out)


def directive_regions(masked):
    """Every preprocessor line, continuation chain included."""
    out, i, n = [], 0, len(masked)
    while i < n:
        eol = masked.find('\n', i)
        eol = n if eol < 0 else eol
        if re.match(r'[ \t]*#', masked[i:eol]):
            j = eol
            # Same last-line rule as macro_regions: testing the whole
            # accumulated text re-tests an earlier continuation line
            # and the region runs through following directives,
            # swallowing the declaration after them.
            while j < n and masked[masked.rfind('\n', i, j) + 1:j] \
                    .rstrip().endswith('\\'):
                j = masked.find('\n', j + 1)
                j = n if j < 0 else j
            out.append((i, j))
            i = j + 1
            continue
        i = eol + 1
    return out


def code_stream(src):
    """Every non-comment, non-whitespace character in document order.
    common.tokens() skips #include directive lines WHOLE, so an edit to
    the directive keyword is invisible there; this stream keeps it. mask()
    blanks the <...>/"..." region for BOTH streams - an include-path edit
    is caught by the build, not here. Second half of the Phase-4 gate,
    owned here so the writer and the checker prove the same thing."""
    masked, mcode = common.mask(src)
    return ''.join(c for c, keep in zip(masked, mcode)
                   if keep and not c.isspace())


# Content-addressed parse cache. doc_check parses every file once for the
# structural survey and then once again for EVERY LEDGER row - the pilot
# counted 1310 parses of 86 files, most of the run's wall time - so the
# answer is memoized by (rel, class, content), not by file name: an
# unchanged file is parsed once per process and a rewrite is a different
# key, so a stale entity can never be served. parse_file also feeds
# decl_index, a side effect the cache replays on a hit, and survey
# annotates the entities it gets, so every call hands out copies.
_PARSE_CACHE = {}
_PARSE_STATS = [0, 0]              # [calls, hits] - the CACHE line


def parse_stats():
    """(calls, hits) since process start; doc_check prints them."""
    return tuple(_PARSE_STATS)


def _copy_ent(ent):
    """A caller-owned copy of one cached entity: annotate and the state
    pass mutate in place - the cached raw parse must stay pristine."""
    e = dict(ent)
    e['params'] = list(ent['params'])
    e['flags'] = list(ent['flags'])
    if ent.get('cmt'):
        e['cmt'] = dict(ent['cmt'])
    return e


def parse_file(rel, src, cls, decl_index=None):
    """The parse of (rel, content), memoized - see the cache note. A hit
    replays the decl_index contribution, so the call is indistinguishable
    from a fresh parse (selftest t43)."""
    _PARSE_STATS[0] += 1
    # hash() is salted per process: use a stable digest so the key
    # stays content-addressed across restarts too.
    digest = hashlib.sha256(src.encode('utf-8', 'replace')).hexdigest()
    key = (rel, cls, len(src), digest, decl_index is not None)
    hit = _PARSE_CACHE.get(key)
    if hit is not None:
        _PARSE_STATS[1] += 1
        if decl_index is not None:
            for name in hit[4]:
                decl_index.setdefault(name, []).append(rel)
        return [_copy_ent(e) for e in hit[0]], hit[1], hit[2], hit[3]
    ents, masked, mcode, lm = _parse_body(rel, src, cls, decl_index)
    adds = [e['entity'] for e in ents
            if e['kind'] == 'func' and e['shape'] == 'proto']
    if not (rel.endswith('.h') and cls != 'excluded'):
        adds = []
    _PARSE_CACHE[key] = (ents, masked, mcode, lm, adds)
    return [_copy_ent(e) for e in ents], masked, mcode, lm


def _parse_body(rel, src, cls, decl_index=None):
    """Every declarable entity of one file: positions, shape, and the four
    comment regions attached to it (block/trailing x doc/prose)."""
    masked, mcode = common.mask(src)
    n = len(masked)
    lm = common.line_starts(masked)
    dv = decl_view(masked, ())
    bodies = function_bodies(dv)
    # interior only: the body's own braces stay file-scope separators, so a
    # declaration AFTER a function is still the start of a statement.
    top = region_mask(dv, [(s + 1, e - 1) for s, e in bodies], n)
    sbodies = struct_bodies(dv)
    in_struct = region_mask(masked, [(s, e) for _t, _k, s, e in sbodies], n)
    comments = comment_spans(src)
    groups = group_labels(comments, group_ranges(comments))
    in_group = region_mask(masked, [(s, e) for s, e, lab in groups if lab], n)
    ents = []

    def add(entity, kind, s, e, params=(), void=False, static=False,
            shape='', extra='', name_end=0):
        ents.append({'entity': entity, 'kind': kind, 's': s, 'e': e,
                     'name_end': name_end,
                     'params': list(params), 'void': void, 'static': static,
                     'shape': shape, 'extra': extra, 'class': cls,
                     'flags': []})

    for m in re.finditer(r'^[ \t]*#[ \t]*define[ \t]+([A-Za-z_]\w*)'
                         r'([ \t]*\([^()]*\))?', masked, re.M):
        eol = masked.find('\n', m.start())
        eol = n if eol < 0 else eol
        # The preprocessor splices a #define on a line-final backslash EVEN
        # when the backslash hides inside a comment - the masked stream blanks
        # it - so the continuation must be measured on the raw text. A doc
        # block must never land inside a macro's replacement list (pilot
        # (pilot round1): a masked multi-line trailing comment hid the
        # continuation and the next macro's block was spliced into this one).
        while eol < n and src[m.start():eol].rstrip('\n').endswith('\\'):
            nxt = masked.find('\n', eol + 1)
            eol = n if nxt < 0 else nxt
        # No value + the name of this file's #ifndef guard = include guard,
        # not a documentable constant - unless a doc comment sits
        # directly above the #define (whitespace only between them):
        # a migrated macro such as _CRT_SECURE_NO_WARNINGS then stays
        # in the inventory instead of vanishing once its trailing
        # comment moves to a block (round4). Include guards never
        # carry a doc block above the #define (the banner sits above
        # the #ifndef, with code between).
        guards = {g.group(1) for g in re.finditer(
            r'^[ \t]*#[ \t]*ifndef[ \t]+([A-Za-z_]\w*)', masked, re.M)}
        # judged on the RAW text: the masked stream blanks string
        # literals, so a mirror like #define X "name" (fs.c) would look
        # valueless and be mistaken for its own #ifndef include guard.
        value = src[m.end():eol].strip()
        _above_doc = any(c[1] <= m.start() and
                         not src[c[1]:m.start()].strip()
                         for c in comments)
        if (not m.group(2) and not value and m.group(1) in guards
                and not _above_doc):
            continue
        trail_on_line = [c for c in comments
                         if c[0] > m.end() and lm.lineno(c[0]) ==
                         lm.lineno(m.start())]
        e = min([c[0] for c in trail_on_line], default=eol)
        params = (param_names(masked, m.start(2) + 1,
                              match_block(masked, m.start(2), '(', ')') - 1)
                  if m.group(2) else [])
        add(m.group(1), 'macro', m.start(), e, params=params,
            extra='fnlike' if m.group(2) else '', name_end=m.end())

    for m in re.finditer(r'^[ \t]*typedef\b', masked, re.M):
        se = top_semicolon(dv, m.start())
        se = n if se < 0 else se + 1
        body = dv[m.start():se]
        nm = declarator_name(body)
        if nm and nm not in KW:
            add(nm, 'typedef', m.start(), se, params=sig_params(body),
                void=bool(FNSTART.search(body) and re.match(
                    WS + r'typedef' + WS + r'void' + WS + r'\(', body)),
                extra='fnptr' if FNSTART.search(body) else '')

    for m in common.IDENT.finditer(dv):
        nm = m.group(0)
        if nm in KW or top[m.start()] or in_struct[m.start()]:
            continue
        if not re.match(r'\s*\(', dv[m.end():m.end() + 3]):
            continue
        if m.start() and dv[max(0, m.start() - 2):m.start()].rstrip(
                ).endswith(('.', '->')):
            continue
        st = stmt_start(dv, top, m.start())
        pre = dv[st:m.start()]
        if not TYPEWORD.fullmatch(pre):
            continue
        iopen = dv.index('(', m.end())
        close = match_block(dv, iopen, '(', ')')
        after = dv[close:close + 400]
        nxt = re.match(r'[ \t\n]*(\S)', after)
        if not nxt:
            continue
        is_def = nxt.group(1) == '{'
        if not is_def and nxt.group(1) != ';':
            continue
        e = (match_block(dv, close + after.index('{')) if is_def
             else close + after.index(';') + 1)
        core = QUAL.sub(' ', pre)
        add(nm, 'func', st, e,
            params=param_names(dv, iopen + 1, close - 1),
            # `void *` is a pointer return, not a void function: the
            # star must not be allowed around the word (pilot: tm_malloc
            # and tm_memmem were classified void and their @return
            # flagged, hiding the real GAPs).
            void=bool(re.fullmatch(r'[ \t\n]*void[ \t\n]*', core)),
            static=bool(re.search(r'\bstatic\b', pre)),
            shape='def' if is_def else 'proto')

    for tag, what, bs, be in sbodies:
        for stmt, soff in split_top_off(dv[bs + 1:be - 1], bs + 1, ';'):
            if '{' in stmt:
                continue           # nested body: struct_bodies covers it
            typed = None
            for sub, off in split_top_off(stmt, soff):
                nm, noff = declarator_named(sub, off)
                if not nm or nm in KW:
                    continue
                pre = sub[:noff - off]
                has = bool(re.search(r'[A-Za-z_]\w*\s*\*?[\s\*]*$', pre))
                typed = has if typed is None else typed
                if not (has or typed or FNPTR.search(sub) or
                        what == 'enum'):
                    continue       # not a declarator: stray brace text
                add(f'{tag}.{nm}', 'member', noff,
                    # the region ends with the DECLARATOR, not with the name:
                    # the formatter can break `X = 0, /**< doc */` over two
                    # lines and the trailing doc must still belong to the
                    # member (pilot round1: a wire-constant enum member)
                    max(noff + len(nm), off + len(sub.rstrip())),
                    params=sig_params(sub),
                    # a void callback owes no @return - without this
                    # the gate would push a fabricated @return into
                    # the normative header
                    void=bool(FNPTR.search(sub) and
                              re.match(WS + r'void\b', sub)),
                    extra='fnptr' if FNPTR.search(sub) else '')

    seps = [i for i, ch in enumerate(dv)
            if ch in ';{}' and not top[i] and not in_struct[i]]
    prev = 0
    for sep in seps:
        stmt = dv[prev:sep]
        skip = (not stmt.strip() or stmt.lstrip().startswith('#')
                or re.match(r'[ \t\n]*(typedef|struct|union|enum)\b', stmt)
                or '(' in stmt.split('=')[0])
        if not skip:
            decl = stmt[:stmt.index('=')] if '=' in stmt else stmt
            got = []
            for chunk, off in split_top_off(decl, prev):
                nm, noff = declarator_named(chunk, off)
                if nm and nm not in KW:
                    got.append((nm, noff, chunk[:noff - off]))
            typed = any(re.search(r'[A-Za-z_]\w*\s*\*?[\s\*]*$', pre)
                        for _n, _o, pre in got[:1])
            for nm, noff, pre in got:
                if top[noff] or in_struct[noff]:
                    continue        # a local, not file-scope storage
                if typed or re.search(r'[A-Za-z_]\w*\s*\*?[\s\*]*$', pre):
                    add(nm, 'global', noff, noff + len(nm),
                        extra='const' if QUAL.search(pre) else '')
        prev = sep + 1

    ents.sort(key=lambda x: x['s'])
    # Stacked declarators (several entities on one physical line) bind
    # above-blocks POSITIONALLY (doc-style.md): the k-th block above the
    # line documents the k-th declarator. Claiming every above comment
    # for the first declarator left 2nd+ declarators `none` forever
    # (round4: 32 rows). Count declarators per line so the loop below
    # hands out one above comment per entity, in source order.
    # Group by DECLARATION STATEMENT, not physical line: a wrapped
    # declaration (`x[32],` / `B[32], id_digest[20];`) is one statement
    # whose above-blocks may describe its last declarators while its
    # first ones carry trailing glosses (ntor.h). Consecutive
    # entities belong to one statement when only a comma separates
    # them (no semicolon or brace in between).
    _stmt_id = []
    for _ei, _e in enumerate(ents):
        # Test on the MASKED stream: a comma in prose of an intervening
        # doc comment must not fuse two declarations into one statement.
        _gap = masked[ents[_ei - 1]['e']:_e['s']] if _ei else ''
        # Enum constants are independent declarations despite the
        # commas: each carries its own above-block (channel.h).
        _is_enum = (_ei and (ents[_ei - 1]['entity'].startswith('enum.')
                             or _e['entity'].startswith('enum.')))
        if _ei and not _is_enum and ',' in _gap and not any(
                ch in _gap for ch in ';{}'):
            _stmt_id.append(_stmt_id[-1])
        else:
            _stmt_id.append(len(set(_stmt_id)))
    _line_counts = collections.Counter(_stmt_id)
    _line_seen = collections.Counter()
    def _above_run(first_s):
        # The run of comment blocks directly above first_s, separated
        # only by whitespace (blank lines between stacked blocks are
        # part of the run; a block ending two lines up with a blank
        # line between it and the next block is still above the line).
        _ls = lm.ls[lm.lineno(first_s) - 1]
        cand = [c for c in comments if c[1] <= _ls]
        if not cand:
            return []
        run = [cand[-1]]
        if src[run[0][1]:_ls].strip():
            return []
        while True:
            prevs = [c for c in comments if c[1] <= run[0][0]]
            if not prevs:
                break
            prev = prevs[-1]
            if src[prev[1]:run[0][0]].strip():
                break
            run.insert(0, prev)
        return run
    used = set()
    _runs = {}
    # Trail first: a declarator already carrying a trailing gloss does
    # not also take an above-block from a stacked line's run - the
    # blocks above a wrapped declaration belong to the declarators
    # WITHOUT trailing glosses (ntor.h: blocks for B/id_digest sit
    # above a line whose first declarators x/X have trailing glosses).
    _trail_by_idx = {}
    for _ei, _ent in enumerate(ents):
        _el = lm.lineno(max(_ent['e'] - 1, 0))
        def _ct(c, _ent=_ent, _el=_el):
            if _ent['kind'] == 'macro':
                return False
            if c[0] < _ent['e'] - 1 or lm.lineno(c[0]) != _el:
                return False
            if src[_ent['e']:c[0]].strip(' \t') not in ('', ';', ','):
                return False
            _ln2 = lm.lineno(max(c[1] - 1, 0))
            _end = lm.ls[_ln2] if _ln2 < len(lm.ls) else len(src)
            return src[c[1]:_end].strip(' \t\r') == ''
        _ns = (ents[_ei + 1]['s'] if _ei + 1 < len(ents) else None)
        def _nlt(c, _ent=_ent, _ns=_ns):
            if (_ns is None or c[0] < _ent['e'] or c[0] >= _ns
                    or lm.lineno(c[0]) != lm.lineno(_ns)):
                return False
            return src[_ent['e']:c[0]].strip(' \t\r\n') == ','
        _trail_by_idx[_ei] = [c for c in comments
                              if id(c) not in used and
                              ((c[0] >= _ent['e'] - 1
                                and lm.lineno(c[0]) == _el) or
                               (_ent['kind'] == 'macro' and
                                _ent.get('name_end', 0) < c[0]
                                and c[1] <= _ent['e']) or
                               _ct(c) or _nlt(c))]
        for _c in _trail_by_idx[_ei]:
            used.add(id(_c))
    for _ei, ent in enumerate(ents):
        dl = _stmt_id[_ei]
        el = lm.lineno(max(ent['e'] - 1, 0))
        if _line_counts[dl] > 1:
            _pos = _line_seen[dl]
            _line_seen[dl] += 1
            if dl not in _runs:
                _first = ent['s']
                _last = ent['s']
                for _j in range(_ei + 1, len(ents)):
                    if _stmt_id[_j] == dl:
                        _last = ents[_j]['s']
                    else:
                        break
                _inter = [c for c in comments
                          if _first < c[0] < _last and c[3]]
                _runs[dl] = _above_run(_first) + _inter
            # A comment can only document a declarator that follows it:
            # an inter-declarator block belongs to the NEXT declarator,
            # never to the one that precedes it (rend_e2e.h X).
            _run = [c for c in _runs[dl] if id(c) not in used
                    and c[1] <= ent['s']]
            # Above-blocks go to declarators WITHOUT a trailing doc,
            # in source order; a declarator with a trailing gloss
            # leaves its run block for the next bare declarator.
            _has_trail_doc = any(c[3] for c in _trail_by_idx[_ei])
            above = _run[:1] if not _has_trail_doc else []
            if _has_trail_doc and _pos == 0:
                _line_seen[dl] -= 1  # do not consume a run slot
        else:
            above = [c for c in _above_run(ent['s']) if id(c) not in used]
        trail = _trail_by_idx[_ei]
        for c in above:
            used.add(id(c))
        attach(ent, above, trail, lm, masked)
        ent['grouped'] = bool(in_group[ent['s']])
    # The file banner is the CONTIGUOUS comment block at the top of the file:
    # the first line that carries any code ends it. Taking "every comment no
    # declaration claimed" instead would sweep in a trailing comment on an
    # #include line seven lines down and make the writer replace the whole
    # guard (selftest t3; the production case that the token-identity gate
    # caught on a production header).
    first_code = n
    for i, ln in enumerate(masked.splitlines()):
        if ln.strip():
            first_code = lm.ls[i]
            break
    lead = [c for c in comments if c[0] < first_code]
    banner = {'entity': rel, 'kind': 'file', 's': lead[0][0] if lead else 0,
              'e': lead[-1][1] if lead else 0, 'params': [], 'void': False,
              'static': False, 'shape': '', 'extra': '', 'class': cls,
              'flags': []}
    attach(banner, lead, [], lm, masked)
    banner['grouped'] = False
    ents.append(banner)
    ents.sort(key=lambda x: x['s'])
    # A member of a documented table inherits the table's @return (the
    # exemplar states the callback contract once for the whole struct).
    # It never inherits a @param: those are per-callback.
    for ent in ents:
        if ent['kind'] != 'member':
            continue
        host = next((t for t in ents if t['kind'] in ('typedef', 'global')
                     and t['s'] <= ent['s'] < t['e']), None)
        ent['inherit'] = host.get('tags', {}) if host else {}
    if decl_index is not None and rel.endswith('.h') and cls != 'excluded':
        for ent in ents:
            if ent['kind'] == 'func' and ent['shape'] == 'proto':
                decl_index.setdefault(ent['entity'], []).append(rel)
    for ent in ents:
        ent['decl_line'] = lm.lineno(ent['s'])
        ent['end_line'] = lm.lineno(max(ent['e'] - 1, 0))
    return ents, masked, mcode, lm


def attach(ent, above, trail, lm, masked):
    """Split the attached comments into the four regions the writer acts on
    and union the tags of every doc region."""
    doc = [c for c in above + trail if c[3]]
    prose = [c for c in above + trail if not c[3]]
    ent['cmt'] = {
        'above_doc': [c[:2] for c in above if c[3]],
        'above_prose': [c[:2] for c in above if not c[3]],
        'trail_doc': [c[:2] for c in trail if c[3]],
        'trail_prose': [c[:2] for c in trail if not c[3]],
    }
    ent['tags'] = tags_of(''.join(c[2] for c in doc))
    ent['entries'] = entries_of(''.join(c[2] for c in doc))
    ent['dir_entries'] = paramdir_entries(''.join(c[2] for c in doc))
    ent['has_doc'] = bool(doc)
    ent['has_prose'] = bool(prose)
    ent['trailing'] = bool(trail and not above)
    ent['trailing_doc'] = bool([c for c in trail if c[3]])


def required_tags(prof, ent, decl_index):
    m = prof['doc_contract']['matrix'].get(ent['class'], {})
    kind = ent['kind']
    if kind == 'member' and ent.get('extra') == 'fnptr':
        tags = list(m.get('member_fnptr', m.get('member', [])))
    else:
        tags = list(m.get(kind, []))
    if kind == 'file' and 'state' in ent['flags']:
        tags += [t for t in m.get('file_state', []) if t not in tags]
    if kind == 'func':
        if ent['void']:
            tags = [t for t in tags if t != '@return']
        if not ent['params']:
            tags = [t for t in tags if t not in ('@param', '@paramdir')]
        if (ent['shape'] == 'def' and not ent['static']
                and m.get('func_public') is not None
                and ent['entity'] in decl_index):
            tags = list(m['func_public'])
            ent['flags'].append('decl-elsewhere')
    if kind in ('member', 'typedef') and ent.get('extra') == 'fnptr':
        # the same two narrowings a function gets, for a callback: a void
        # callback owes no @return (the exemplar's void callbacks prove
        # it), and `(*f)(void)`
        # owes no @param
        if ent['void']:
            tags = [t for t in tags if t != '@return']
        if not ent['params']:
            tags = [t for t in tags if t not in ('@param', '@paramdir')]
    return tags


def annotate(prof, ent, decl_index):
    """state + missing + flags for one parsed entity (the inventory verdict)."""
    if ent['class'] == 'excluded':
        ent['state'], ent['missing'] = 'excluded', ''
        return ent
    if ent['kind'] == 'func':
        if ent['static']:
            ent['flags'].append('static')
        ent['flags'].append(ent['shape'])
        if ent['void']:
            ent['flags'].append('void')
    if ent['kind'] == 'global' and ent.get('extra') == 'const':
        ent['flags'].append('const')
    if ent.get('grouped'):
        ent['flags'].append('grouped')
    tags = ent.get('tags', {})
    req = required_tags(prof, ent, decl_index)
    miss = []
    # entries span their wrapped continuation lines (entries_of)
    ptext = ent.get('entries', {})
    dirtext = ent.get('dir_entries', {})
    for t in req:
        if t == '@param':
            bad = [p for p in ent.get('params', []) if p not in ptext]
        elif t == '@paramdir':
            # satisfied by a standalone @paramdir line OR by a direction
            # riding inside the @param entry (doc-style.md).
            bad = [p for p in ent.get('params', [])
                   if p not in dirtext and
                   (p not in ptext or not DIRRE.search(ptext[p]))]
            if bad:
                miss.append(t + '(' + ','.join(bad) + ')')
        elif t == '@return':
            if ('@return' not in tags and '@retval' not in tags
                    and '@return' not in ent.get('inherit', {})):
                miss.append(t)
        elif t == '@brief':
            if ('@brief' not in tags and not ent.get('grouped')
                    and not ent.get('trailing_doc')):
                miss.append(t)          # a labelled group covers @brief
        elif t not in tags:
            miss.append(t)
    ent['missing'] = ','.join(miss)
    if not req:
        ent['state'] = 'exempt'
    elif not miss:
        ent['state'] = 'full'
    elif ent.get('has_doc') or ent.get('grouped'):
        ent['state'] = 'partial'
    else:
        ent['state'] = 'none'
    if ent.get('trailing'):
        ent['flags'].append('trailing')
    if ent.get('extra') == 'fnptr':
        ent['flags'].append('fnptr')
    return ent


def _fold_protos(ents):
    """A prototype whose definition in the same file is fully documented
    is folded onto it: the contract lives at the definition (the engine
    already reports ALREADY for such rows), so counting the proto
    occurrence as a gap could never reach none=0 (round4: 31 rows).
    Only a def that is itself full folds; an undocumented def leaves
    the proto as the only place the contract can live."""
    defs = {e['entity']: e for e in ents
            if e['kind'] == 'func' and e.get('shape') == 'def'}
    for e in ents:
        if e['kind'] == 'func' and e.get('shape') == 'proto':
            d = defs.get(e['entity'])
            if d is not None and d.get('state') == 'full':
                e['state'] = 'full'
                e['missing'] = ''
                if 'folded' not in e['flags']:
                    e['flags'].append('folded')
    return ents


def scope_files(root, prof, include_flag=None):
    """In-scope files. The PROFILE is the scope authority; the shared
    walker's safety FLOOR is a directory rule that also bites a FILE named
    build*.c (a build script can sit in an ordinary source dir), so the
    scope is
    enumerated from the profile and then cross-checked against
    audit_common.walk: a divergence is printed, never swallowed (selftest
    proves the gate fires)."""
    prof = common.config(prof) if isinstance(prof, str) else prof
    inc, excl_re = common.scope_cfg(prof, include_flag)
    out, seen = {}, set()

    def bad(rel):
        t = rel + '/'
        return bool(excl_re and excl_re.search(t))
    dropped = []
    for base in inc:
        top = os.path.join(root, *base.split('/'))
        if not os.path.isdir(top):
            continue
        for d, dirs, files in os.walk(top):
            rel_d = os.path.relpath(d, root).replace(os.sep, '/')
            if rel_d != '.':
                dirs[:] = [x for x in dirs if not bad(f'{rel_d}/{x}')]
            for f in files:
                if not f.endswith(('.c', '.h')):
                    continue
                rel = f'{rel_d}/{f}' if rel_d != '.' else f
                if bad(rel) and not bad(rel_d + '/'):
                    dropped.append(rel)
                if bad(rel):
                    continue
                if rel in seen:
                    continue
                seen.add(rel)
                out[rel] = os.path.join(d, f)
    if dropped:
        print('# SCOPE WARNING: an exclude entry matches a SOURCE FILE, not '
              'a scratch directory: %s - narrow it (a directory rule), or a '
              'real file silently leaves the audit surface'
              % ', '.join(sorted(dropped)), file=sys.stderr)
    shared = {rel: p for p, rel in common.walk(root, inc, excl_re)}
    lost = sorted(set(out) - set(shared))
    if lost:
        # The profile enumeration above is the authority and already
        # recovered these files (the shared walker's safety FLOOR is a
        # directory rule that also bites a FILE named build*.c); this is
        # a note about the sibling, not a profile defect - unlike the
        # exclude warning above, which the profile must fix.
        print('# NOTE: shared walk dropped %d in-scope file(s) - '
              'recovered by profile enumeration: %s'
              % (len(lost), ', '.join(lost)), file=sys.stderr)
    extra = sorted(set(shared) - set(out))
    for rel in extra:
        out[rel] = shared[rel]
    return [(out[rel], rel) for rel in sorted(out)]


def declarator_named(text, base=0):
    """(name, absolute offset of the name) for one declarator: a function
    pointer names inside its parens, an array suffix and an initializer are
    stripped, otherwise the last identifier of the declaration part."""
    m = FNPTR.search(text)
    if m:
        return m.group(1), base + m.start(1)
    body = re.sub(r'\([^()]*(?:\([^()]*\)[^()]*)*\)', ' ', text)
    if '=' in body:
        body = body[:body.index('=')]
    body = ARRSUF.sub('', body.rstrip())
    last = None
    for mm in common.IDENT.finditer(body):
        if mm.group(0) not in KW:
            last = mm
    if last is None:
        return '', 0
    return last.group(0), base + last.start()


def split_top_off(text, base=0, sep=','):
    """[(chunk, absolute start)] - positions survive the split, so a writer
    can edit the declarator it found (the readability ledger needs the same
    property for ranges)."""
    out, depth, cur, start = [], 0, [], base
    for i, ch in enumerate(text):
        if ch in '([{':
            depth += 1
        elif ch in ')]}':
            depth -= 1
        if ch == sep and depth == 0:
            out.append((''.join(cur), start))
            cur = []
            start = base + i + 1
            continue
        cur.append(ch)
    out.append((''.join(cur), start))
    return out


INC_RE = re.compile(r'^[ \t]*#[ \t]*include[ \t]+"([^"]+)"', re.M)


def scope_subset(tree, seeds, with_deps=False):
    """The audit surface narrowed to individually named files: the engine
    runs on ONE file and its dependents, not only the whole tree. Seeds
    match by exact rel or by a unique basename suffix; --deps grows the
    set to the #include closure in BOTH directions - what a seed includes
    and what includes the seed - resolved by basename inside the tree,
    the rule the build's -I set enforces. An unresolvable seed is a note,
    never a silent drop (selftest t45)."""
    by_rel = {rel: path for path, rel in tree}
    want, notes = [], []
    for s in seeds:
        s = s.replace('\\', '/').strip().lstrip('./')
        if not s:
            continue
        hit = [s] if s in by_rel else sorted(
            r for r in by_rel if r.endswith('/' + s))
        if len(hit) != 1:
            notes.append('SEED %s: %s' % (
                s, 'not in the audit surface' if not hit
                else 'ambiguous: ' + ', '.join(hit[:6])))
            continue
        if hit[0] not in want:
            want.append(hit[0])
    if with_deps:
        base_map = collections.defaultdict(list)
        for rel in by_rel:
            base_map[rel.split('/')[-1]].append(rel)
        fwd, rev = {}, {}
        for rel, path in by_rel.items():
            for inc in INC_RE.findall(common.load(path)):
                base = inc.replace('\\', '/').split('/')[-1]
                cand = base_map.get(base)
                if not cand:
                    notes.append('INCLUDE %s: "%s" matches no in-scope '
                                 'file (system header?)' % (rel, inc))
                    continue
                same = [r for r in cand
                        if os.path.dirname(r) == os.path.dirname(rel)]
                tgt = same[0] if same else cand[0]
                fwd.setdefault(rel, set()).add(tgt)
                rev.setdefault(tgt, set()).add(rel)
        closure = set(want)
        stack = list(want)
        while stack:
            r = stack.pop()
            for nb in fwd.get(r, set()) | rev.get(r, set()):
                if nb not in closure:
                    closure.add(nb)
                    stack.append(nb)
        want = sorted(closure)
    return [(by_rel[r], r) for r in want], notes



def survey(root, prof, tree=None):
    """(rows, decl_index, nfiles): rows = [(rel, class, entities)] with every
    entity annotated. Headers are parsed first so a .c definition can learn
    whether its declaration already carries the doc (func_public rule)."""
    table = class_table(prof)
    tree = tree if tree is not None else scope_files(root, prof)
    decl_index = {}
    cache = {}
    for phase in (0, 1):
        for path, rel in tree:
            if phase == 0 and not rel.endswith('.h'):
                continue
            if rel not in cache:
                src = common.load(path)
                cls = class_of(rel, table)
                ents, masked, mcode, lm = parse_file(rel, src, cls,
                                                     decl_index
                                                     if phase == 0 else None)
                cache[rel] = (path, src, cls, ents, masked, mcode, lm)
    rows = []
    for path, rel in tree:
        _p, src, cls, ents, masked, mcode, lm = cache[rel]
        # annotate() has not run yet: 'const' lives in `extra` (set at
        # the global add), not in flags - testing flags here flagged
        # every const-only module as stateful.
        stateful = any(e['kind'] == 'global' and e.get('extra') != 'const'
                       for e in ents)
        for ent in ents:
            if ent['kind'] == 'file' and stateful and cls == 'implementation':
                ent['flags'].append('state')
            annotate(prof, ent, decl_index)
        _fold_protos(ents)
        rows.append((rel, cls, ents))
    return rows, decl_index, len(tree)


def annotate_file(prof, rel, src, decl_index=None):
    """parse_file + annotate for ONE file: the entry point for a checker or
    the selftest that needs states, not just positions."""
    cls = class_of(rel, class_table(prof))
    ents, masked, mcode, lm = parse_file(rel, src, cls, decl_index)
    stateful = (cls == 'implementation' and
                any(e['kind'] == 'global' and e.get('extra') != 'const'
                    for e in ents))
    for ent in ents:
        if ent['kind'] == 'file' and stateful:
            ent['flags'].append('state')
        annotate(prof, ent, decl_index or {})
    _fold_protos(ents)
    return ents, masked, mcode, lm


def csv_lines(rows):
    head = ['file;entity;kind;class;decl_line;end_line;state;prose;missing;'
            'params;flags']
    for rel, cls, ents in rows:
        for e in ents:
            head.append(';'.join([
                rel, e['entity'], e['kind'], e['class'], str(e['decl_line']),
                str(e['end_line']), e['state'],
                'y' if e.get('has_prose') else 'n', e['missing'],
                ','.join(e.get('params', [])),
                ','.join(dict.fromkeys(e['flags']))]))
    return head


def recon_lines(root, rows, prof):
    """recon/ caches: dialect census of the exemplar, the file banners, every
    citation the tree already carries, and the stateful modules."""
    banners, cites, dialect, state = [], [], [], []
    ex = os.path.join(root, *prof['exemplar']['path'].split('/'))
    if os.path.isfile(ex):
        census, first = collections.Counter(), {}
        for i, ln in enumerate(common.load(ex).splitlines(), 1):
            for m in TAGRE.finditer(ln):
                t = '@' + m.group(1)
                census[t] += 1
                first.setdefault(t, i)
        for t in sorted(census):
            dialect.append(f'{t}={census[t]} first@{first[t]}')
    else:
        dialect.append(f'EXEMPLAR MISSING;0;{prof["exemplar"]["path"]}')
    for rel, cls, ents in rows:
        path = os.path.join(root, *rel.split('/'))
        raw = common.load(path)
        cs = comment_spans(raw)
        if cs:
            s, e, text, doc = cs[0]
            banners.append('%s;%d;%s;%s' % (rel, raw.count('\n', 0, s) + 1,
                                            'doc' if doc else 'prose',
                                            ' '.join(text.split())[:110]))
        for s, e, text, _d in cs:
            for m in re.compile(prof['citations']['pattern']).finditer(text):
                cites.append('%s;%d;%s' % (rel, raw.count('\n', 0, s +
                                                          m.start()) + 1,
                                           m.group(0)))
        for e in ents:
            if e['kind'] == 'file' and 'state' in e['flags']:
                state.append(f'{rel};missing={e["missing"]}')
    return banners, cites, dialect, state


def write_recon(root, rdir, rows, prof):
    """`rdir` is the directory the caches are written INTO (a round's
    ROUND_DIR/recon, or the exact --recon-dir the caller named)."""
    os.makedirs(rdir, exist_ok=True)
    banners, cites, dialect, state = recon_lines(root, rows, prof)
    for name, lines in zip(('banners.txt', 'cites.txt', 'dialect.txt',
                            'state.txt'), (banners, cites, dialect, state)):
        with open(os.path.join(rdir, name), 'w', encoding='utf-8') as fh:
            fh.write('\n'.join(lines) + '\n')


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('root')
    ap.add_argument('--out')
    ap.add_argument('--include', default=None)
    ap.add_argument('--profile', default=default_profile())
    ap.add_argument('--recon-only', action='store_true')
    ap.add_argument('--recon-dir')
    ap.add_argument('--new-round', action='store_true')
    a = ap.parse_args()
    prof = config(a.profile)              # contract gate: bad profile, no run
    rows, _di, nf = survey(a.root, prof, scope_files(a.root, prof, a.include))
    if a.include:
        print('# --include overrides the profile scope for this run',
              file=sys.stderr)
    ne = sum(len(x[2]) for x in rows)
    tot = collections.Counter()
    per = collections.Counter()
    for rel, cls, ents in rows:
        for e in ents:
            tot[e['state']] += 1
            per[(cls, e['state'])] += 1
    if a.recon_only or a.new_round:
        if a.recon_dir:
            write_recon(a.root, a.recon_dir, rows, prof)
            print(f'# recon -> {a.recon_dir} (files={nf})', file=sys.stderr)
            if not a.new_round:
                return
    if a.new_round:
        base = os.path.join(a.root, *prof['workspace']['tempdir'].split('/'))
        prior = 0
        if os.path.isdir(base):
            for d in os.listdir(base):
                m = re.fullmatch(r'round(\d+)', d)
                if m:
                    prior = max(prior, int(m.group(1)))
        rdir = os.path.join(base, f'round{prior + 1}')
        if os.path.exists(rdir):
            raise SystemExit('ERROR: round directory %s already exists; '
                             'refusing to reuse it (stale files from an '
                             'aborted run would survive)' % rdir)
        os.makedirs(os.path.join(rdir, 'recon'), exist_ok=True)
        write_recon(a.root, os.path.join(rdir, 'recon'), rows, prof)
        with open(os.path.join(rdir, 'inventory.csv'), 'w',
                  encoding='utf-8') as fh:
            fh.write('\n'.join(csv_lines(rows)) + '\n')
        if prior and os.path.isfile(os.path.join(base, f'round{prior}',
                                                 'decisions.csv')):
            shutil.copy(os.path.join(base, f'round{prior}', 'decisions.csv'),
                        os.path.join(rdir, 'decisions-previous.csv'))
            print(f'# joined prior decisions: round{prior}', file=sys.stderr)
        print(f'# new round: {rdir} files={nf} entities={ne} '
              f'none={tot["none"]} partial={tot["partial"]} '
              f'full={tot["full"]} excluded={tot["excluded"]}',
              file=sys.stderr)
        return
    if a.out:
        os.makedirs(os.path.dirname(a.out) or '.', exist_ok=True)
        with open(a.out, 'w', encoding='utf-8') as fh:
            fh.write('\n'.join(csv_lines(rows)) + '\n')
    else:
        print('\n'.join(csv_lines(rows)))
    print(f'# files={nf} entities={ne} none={tot["none"]} '
          f'partial={tot["partial"]} full={tot["full"]} '
          f'excluded={tot["excluded"]}', file=sys.stderr)
    print('# ' + ' '.join(f'{c}/{s}={n}' for (c, s), n in sorted(per.items())),
          file=sys.stderr)


if __name__ == '__main__':
    main()
