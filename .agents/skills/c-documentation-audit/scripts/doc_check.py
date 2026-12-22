"""doc_check.py — the structural checker and the anchor adjudicator.

Usage:
  python -B scripts/doc_check.py ROUND/decisions.csv ROOT [--doxygen]
                        [--token-identity] [--base HEAD] [--out LEDGER.csv]
                        [--require-doxygen] [--profile profiles/...]
                        [--only F[,F]] [--deps]

Always on, cheap first (the order is owned by verification.md):
  1. LEDGER   - the decisions file itself: verdicts in the closed set, no
                text on a DOCUMENTED/EXCLUDED row, text AND anchors on every
                GAP/CONTRADICTORY row, expect sane, the entity present in
                the tree (by entity and kind; the claimed line is the
                writer's gate, apply_doc).
  2. TRACE    - every anchor resolves: `path:line[-line]` inside an existing
                file, `path#anchor` matching a real heading of an .md
                (GitHub slug, case-insensitive), `ADR-NNN` matching a file in
                docs/decisions/. An assertion with no resolvable anchor is
                rejected - never documented loosely (traceability.md).
  3. TOKENS   - --token-identity proves against git that the documentation
                pass moved NO code: for every changed in-scope file the token
                stream AND the non-comment character stream must be identical
                to the base. This is the Phase-4 gate, re-runnable as
                evidence.
  4. STRUCT   - the coverage matrix re-derived from the tree: rows whose
                state is not full/exempt/excluded (charged on full gate
                runs - no --only; a --only pilot reports them uncharged),
                plus the dialect rules the
                matrix cannot express: a tag inside a non-doc comment, a
                @param naming a parameter the declaration does not have,
                @return on a void function, a doc comment whose @brief merely
                repeats the entity name, a comment line over the width budget,
                tabs, trailing blanks, CR bytes.
  5. DOXYGEN  - --doxygen runs the project Doxyfile when the binary exists;
                its warnings become ledger lines (WARN_AS_ERROR already makes
                doxygen's exit code a gate). No binary: `EVIDENCE DEGRADED`
                is printed for report section 4 - a degraded gate is a
                finding, never a green check. --require-doxygen makes the
                missing binary an error (CI use).
  6. AGAINST  - --against B.csv is the double-blind worksheet for two
                independent authoring passes over the SAME surface: agree /
                clash / only-A / only-B keyed on (file, entity, kind) and
                judged on VERDICT + ANCHOR SET, never on prose - two authors
                of one truth do not type the same sentence, and scoring words
                would flag every row as a clash until the worksheet stopped
                being read. It decides nothing itself; a clash is adjudicated
                by reading the code at the anchors.
                c-readability-audit's diff_ledgers.py is NOT reused: it
                filters verdict == 'rename', so feeding it a documentation
                ledger yields an empty agree=0 worksheet that reads as
                conflict-free - a silent zero. The PROCEDURE (two workers,
                no merge without a worksheet) is the sister skill's.
  7. MERGE    - --merge ROUND_DIR joins the per-group worker ledgers
                (ROUND/decisions_*.csv) into ROUND/decisions.csv: a plain
                concatenation with ONE rule - two rows claiming the same
                (file, entity, kind) that differ in any adjudicated field
                (class, decl_line, verdict, text, anchors, expect) are a
                CONFLICT, the merge writes nothing and exits 1. It is not
                c-readability-audit's merge_ledgers.py and does not reuse it:
                that tool's lattice ranks rows by scope/range/new-name, which
                a documentation ledger does not have.

apply_doc.py imports resolve()/resolve_row(): the anchor adjudicator lives
here, in one place, and the writer refuses what this file cannot prove.
"""
import argparse
import collections
import os
import re
import subprocess
import sys

sys.dont_write_bytecode = True   # keep the tree git-clean while running

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.join(HERE, '..', '..', 'c-readability-audit',
                                'scripts'))
import audit_common as common
import apply_doc as w          # the writer owns the cell contract (unescape)
import doc_inventory as inv

VERDICTS = ('DOCUMENTED', 'GAP', 'CONTRADICTORY', 'EXCLUDED')
ANCHOR = re.compile(r'^(?:(?P<path>[A-Za-z0-9_.\-/]+)'
                    r'(?::(?P<lo>\d+)(?:-(?P<hi>\d+))?)?'
                    r'(?:#(?P<anch>[A-Za-z0-9_ .\-]+))?)$')
ADR = re.compile(r'^ADR-(\d{3})$')


def slug(text):
    """GitHub's heading slug: lower-case, punctuation dropped, blanks to '-'
    (underscores and digits survive - they carry spec notation)."""
    t = re.sub(r'[^\w\s-]', '', text.strip().lower())
    return re.sub(r'\s+', '-', t.strip())


_LOADS = {}
_LOAD_HITS = [0]


def _load(path):
    """common.load, memoized on (path, mtime, size): the ledger reads a
    file for every row and the structural pass reads the same files
    again, so the repeats are served from memory; a rewrite changes the
    key, so stale bytes are never answered (selftest t44)."""
    st = os.stat(path)
    key = (path, st.st_mtime_ns, st.st_size)
    if key in _LOADS:
        _LOAD_HITS[0] += 1
        return _LOADS[key]
    text = common.load(path)
    _LOADS[key] = text
    return text


_HEADINGS = {}


def _headings(path):
    """_headings_at, memoized on the same key: every citation of one .md
    would re-read and re-slug it otherwise."""
    st = os.stat(path)
    key = (path, st.st_mtime_ns, st.st_size)
    if key in _HEADINGS:
        return _HEADINGS[key]
    out = _headings_at(path)
    _HEADINGS[key] = out
    return out


def _headings_at(path):
    """Every addressable anchor of a markdown file. The vendored spec tree
    carries mdbook ids - `## AUTH tokens {#AUTH-tokens}`, sometimes without
    a space (`## OPEN_QUERY items{#OPEN-QUERY-items}`) - and the project
    cites those ids, so both the explicit id and the derived slug of the
    heading text address the same heading (traceability.md)."""
    out = set()
    try:
        for ln in common.load(path).splitlines():
            m = re.match(r'\s*(#{1,6})\s+(.*)', ln)
            if not m:
                continue
            text = m.group(2)
            for ids in re.findall(r'\{#([^}]+)\}', text):
                out.add(slug(ids))
            out.add(slug(re.sub(r'\s*\{#[^}]+\}', '', text)))
    except (OSError, UnicodeDecodeError):
        return None
    return out


def _adr(root, num):
    """ADR-NNN in either form the project writes: the bare id or
    the path docs/decisions/ADR-NNN - the file itself carries a title
    suffix, so the match is a prefix match."""
    d = os.path.join(root, 'docs', 'decisions')
    hit = [f for f in (os.listdir(d) if os.path.isdir(d) else [])
           if f.startswith('ADR-%s' % num) and f.endswith('.md')]
    return (bool(hit), '' if hit else 'no ADR file for ADR-%s' % num)


def resolve(root, ref):
    """(ok, why) for one anchor: the traceability contract, mechanical."""
    ref = ref.strip().rstrip('.,;')
    if not ref:
        return False, 'empty anchor'
    m = ADR.match(ref)
    if m:
        return _adr(root, m.group(1))
    m = ANCHOR.match(ref)
    if not m:
        return False, 'anchor %r does not match the grammar' % ref
    path = os.path.join(root, *m.group('path').split('/'))
    if not os.path.isfile(path):
        g = re.match(r'(?:docs/)?decisions/ADR-(\d{3})$', m.group('path'))
        if g:                      # the path form of an ADR reference: the
            return _adr(root, g.group(1))   # file carries a title suffix
        return False, 'no such file: %s' % m.group('path')
    lo, hi, anch = m.group('lo'), m.group('hi'), m.group('anch')
    if lo or hi:
        n = sum(1 for _l in open(path, encoding='utf-8', errors='replace'))
        a = int(lo or 1)
        b = int(hi or lo or 1)
        if b < a or b > n:
            return False, 'lines %s-%s outside %s (%d lines)' % (
                a, b, m.group('path'), n)
    if anch:
        if not path.endswith('.md'):
            return False, '#anchor on a non-markdown file: %s' % ref
        heads = _headings(path)
        if heads is None:
            return False, 'unreadable markdown: %s' % m.group('path')
        if slug(anch) not in heads:
            return False, 'no heading %r in %s' % (anch, m.group('path'))
    return True, ''


def resolve_row(root, row, prof):
    """The gate the writer calls: '' when the row may write, else the reason.
    The ledger truth is that a GAP or CONTRADICTORY row without resolvable
    anchors is an UNPROVEN assertion - rejected here, not warned about."""
    ver = row.get('verdict', '')
    if ver not in VERDICTS:
        return 'unknown verdict %r (use %s)' % (ver, '/'.join(VERDICTS))
    if ver in ('DOCUMENTED', 'EXCLUDED'):
        if (row.get('text') or '').strip():
            return 'nothing is written for %s, so text must be empty' % ver
        return ''
    if not (row.get('text') or '').strip():
        return 'verdict %s needs the comment text' % ver
    anchors = (row.get('anchors') or '').split()
    if not anchors:
        return ('no anchors: every assertion needs a file:line or spec '
                'citation (traceability.md)')
    for a in anchors:
        ok, why = resolve(root, a)
        if not ok:
            return why
    return ''


def ledger_problems(root, rows, prof, decl_index):
    out = []
    table = inv.class_table(prof)
    for r in rows:
        bad = resolve_row(root, r, prof)
        if bad:
            out.append('LEDGER %s [%s]: %s' % (r.get('file'),
                                               r.get('entity'), bad))
        exp = (r.get('expect') or '').strip()
        if exp and not exp.isdigit():
            out.append('LEDGER %s [%s]: expect %r is not a number'
                       % (r.get('file'), r.get('entity'), exp))
        # the writer's own cell contract, run early: a raw newline in a text
        # cell is a ledger bug, and learning it at apply time (after the
        # rollback) wastes a round. unescape() stays the single owner.
        if (r.get('verdict') or '').upper() in ('GAP', 'CONTRADICTORY'):
            try:
                w.unescape(r.get('text') or '')
            except ValueError as exc:
                out.append('LEDGER %s [%s]: %s' % (r.get('file'),
                                                   r.get('entity'), exc))
        if r.get('file') and not os.path.isfile(
                os.path.join(root, *r['file'].split('/'))):
            out.append('LEDGER %s: file not in the tree' % r['file'])
            continue
        if not r.get('file'):
            out.append('LEDGER: row without a file')
            continue
        cls = inv.class_of(r['file'], table)
        ents, _m, _mc, _lm = inv.parse_file(
            r['file'], _load(os.path.join(root, *r['file'].split('/'))),
            cls, decl_index)
        hit = {(e['entity'], e['kind']): e for e in ents}.get(
            (r.get('entity'), r.get('kind')))
        if hit is None:
            out.append('LEDGER %s [%s/%s]: entity not in the tree'
                       % (r['file'], r.get('entity'), r.get('kind')))
        else:
            # The repo leaves a blank line between the previous line and
            # every doc block (doc-style.md owns the prose); a ledger region
            # welded under the code above it is a defect the engine owns,
            # so the checker re-measures the spacing after the apply.
            src = _load(os.path.join(root, *r['file'].split('/')))
            for s0, _e0 in (hit.get('cmt') or {}).get('above_doc') or []:
                if w.needs_blank(src, s0):
                    out.append(
                        'LEDGER %s [%s/%s]: the doc block at line %d is '
                        'flush under the previous line - the repo leaves '
                        'a blank line above every block (doc-style.md)'
                        % (r['file'], r.get('entity'), r.get('kind'),
                           src.count('\n', 0, s0) + 1))
        # decl_line is NOT compared here: it addresses the INVENTORY
        # snapshot, and a successful apply shifts the lines below it by the
        # height of the comments it wrote (apply_doc checks it against the
        # pristine file). A stale ledger surfaces in the Phase-5 recount,
        # where an entity that is still 'none'/'partial' proves the row never
        # fired - which is what verification.md's accounting is for.
    return out


# ---- repo-dialect lint (doc-style.md): hard findings are charged through
# the mine/prior split; repo-style notes are printed but never charged.

PAR_RE = re.compile(r'@par[ \t]+([A-Za-z]\w*)')
SPEC_RE = re.compile(r'^[ \t]*\*[ \t]*(Spec|Pipeline):')
CITE_RE = re.compile(r'\bCite:')
ANCHOR_RE = re.compile(r'([A-Za-z0-9_./\\-]+\.(?:c|h|md)):(\d+)(?:-\d+)?')
FATAL_RE = re.compile(r'abort\(\)|fail-stop|\bfatal\b', re.I)
TAG_RE = re.compile(r'@(note|warning|par|code|endcode|brief|param'
                    r'|paramdir|return|see|file|name|details|ingroup'
                    r'|addtogroup)\b')
ARCH_RE = re.compile(r'bug hunt|removed on|\bformer\b|was renamed|formerly'
                     r'|round-\d', re.I)
ARCH_OK = re.compile(r'previously (?:owned|returned|seen|read|held)', re.I)
BANNER_RE = re.compile(r'^[ \t]*/\*[ \t]*([=\-*#~_])\1{2,}[ \t]*(.*?)'
                       r'[ \t]*\1+[ \t]*\*/[ \t]*$')
DOC1_RE = re.compile(r'^[ \t]*/\*\*.*\*/[ \t]*$')


def _words(text):
    return {w for w in re.findall(r'[a-z]{4,}', text.lower())}


def lint_dialect(root, rel, src, ents, prof):
    """Format rules the coverage matrix cannot express. Returns
    (hard, info): hard lines carry the 'DOC ' prefix so the round-charged
    mine/prior split owns them; 'LINT ' lines are notes, never charged."""
    hard, info = [], []
    dialect = prof.get('dialect') or {}
    par_ok = tuple(dialect.get('par_labels') or ())
    lang = dialect.get('second_language') or {}
    lang_rx = re.compile(lang['pattern']) if lang.get('pattern') else None
    arch_rx = ARCH_RE
    if dialect.get('archaeology_extra'):
        arch_rx = re.compile(ARCH_RE.pattern + '|' + '|'.join(
            re.escape(w) for w in dialect['archaeology_extra']), re.I)
    spans = list(inv.comment_spans(src))
    docs = [(s, e, t) for s, e, t, d in spans if d]
    prose = [(s, e, t) for s, e, t, d in spans if not d]

    def ln_of(off):
        return src.count('\n', 0, off) + 1
    # Welded doc blocks: a doc block welded directly under code reads
    # as one cramped run (doc-style.md owns the rule; apply_doc owns
    # the exemptions - stacked blocks and constant tables stay dense).
    # The ledger gate alone never saw the tree, so this is measured
    # here, on every structural run, not only for files a row touches.
    for off in w.spacing_offsets(src, ents):
        hard.append('DOC %s:%d: doc block welded under the previous line '
                    '- one blank line separates documented declarations '
                    '(doc-style.md)' % (rel, ln_of(off)))
    for s, e, text in docs:
        base = ln_of(s)
        tag = None
        for i, raw in enumerate(text.splitlines()):
            n = base + i
            line = raw.strip()
            mp = PAR_RE.search(line)
            if mp and par_ok and mp.group(1) not in par_ok:
                hard.append('DOC %s:%d: @par %s - the repo label vocabulary '
                            'is %s (doc-style.md)'
                            % (rel, n, mp.group(1), ', '.join(par_ok)))
            ms = SPEC_RE.match(line)
            if ms and '@par' not in line:
                hard.append('DOC %s:%d: a bare %s: line - use @par %s or a '
                            'parenthetical citation (doc-style.md)'
                            % (rel, n, ms.group(1), ms.group(1)))
            if CITE_RE.search(line):
                hard.append('DOC %s:%d: the citation label "Cite:" - the '
                            'repo cites bare (doc-style.md)' % (rel, n))
            mt = TAG_RE.search(line)
            if mt:
                tag = mt.group(1)
            if (tag not in ('note', 'warning', 'par', 'code', 'endcode')
                    and lang_rx is not None and lang_rx.search(line)):
                hard.append('DOC %s:%d: %s outside @note/@warning/'
                            '@par/@code/@endcode - technical prose is '
                            'English (doc-style.md)'
                            % (rel, n, lang.get('name', 'Non-English')))
        if '@note' in text and '@warning' not in text and \
                FATAL_RE.search(text):
            hard.append('DOC %s:%d: @note carries a fatal contract - '
                        '@warning owns that (doc-style.md)' % (rel, base))
        for path, num in ANCHOR_RE.findall(text):
            tgt = os.path.join(root, *path.replace('\\', '/').split('/'))
            if not os.path.isfile(tgt):
                continue          # the ledger TRACE gate owns path validity
            tl = _load(tgt).splitlines()
            try:
                hit = tl[int(num) - 1].strip()
            except IndexError:
                hit = ''
            if not hit or all(c in '};){) ' for c in hit):
                hard.append('DOC %s:%d: anchor %s:%s lands on %r - a '
                            'citation must point at real content '
                            '(traceability.md)'
                            % (rel, base, path, num, hit or 'blank'))
    # documented twice: a block and an adjacent prose comment telling the
    # same thing (coverage-model.md: the contract lives in one comment).
    for ds, de, dt in docs:
        dl = ln_of(de - 1)
        for ps, pe, pt in prose:
            pl = ln_of(ps)
            if ps < de or pl < dl or pl - dl > 1:
                continue
            a, b = _words(dt), _words(pt)
            if len(a | b) >= 3 and len(a & b) >= 0.6 * len(a | b):
                hard.append('DOC %s:%d: documented twice - the block and '
                            'the prose at :%d say substantially the same '
                            'thing (doc-style.md)' % (rel, ln_of(ds), pl))
    # stacked one-line blocks over a multi-declarator line: the writer's
    # binding is positional, so more blocks than declarators is a hard lie.
    lines = src.splitlines()
    i = 0
    while i < len(lines):
        if DOC1_RE.match(lines[i]) and '@brief' in lines[i]:
            run_n, j = 0, i
            while j < len(lines) and DOC1_RE.match(lines[j]) and \
                    '@brief' in lines[j]:
                run_n += 1
                j += 1
                while j < len(lines) and not lines[j].strip():
                    j += 1
            stmt = lines[j].strip() if j < len(lines) else ''
            if run_n > 1 and stmt and ';' in stmt and '{' not in stmt and \
                    '}' not in stmt and not stmt.startswith('#'):
                decls = len(inv.split_top(stmt[:stmt.index(';')], ','))
                if run_n > decls:
                    hard.append('DOC %s:%d: %d stacked doc blocks over %d '
                                'declarator(s) - one block is bound to '
                                'nothing' % (rel, i + 1, run_n, decls))
            i = j if j > i else i + 1
            continue
        i += 1
    # repo-style notes (never charged): legacy shapes the next content
    # round migrates; they only prove the direction of travel.
    hosts = {}
    for ent in ents:
        if ent['kind'] != 'member':
            continue
        host = ent['entity'].split('.')[0]
        c = ent.get('cmt', {})
        if c.get('trail_doc'):
            hosts.setdefault(host, set()).add('trail')
        if c.get('above_doc') and set(ent.get('tags', {}) or {}) <= {'@brief'}:
            hosts.setdefault(host, set()).add('above')
    for host in sorted(hosts):
        if len(hosts[host]) == 2:
            info.append('LINT %s: %s mixes /**< */ members with above-block '
                        'members - pick one per file (doc-style.md)'
                        % (rel, host))
    # The declared banner pair comes from the profile
    # (dialect.banner_families); the hardcoded pair is only the fallback
    # when a profile does not declare one.
    fams = dialect.get('banner_families')
    for i, ln in enumerate(lines, 1):
        mb = BANNER_RE.match(ln)
        if mb:
            ch, title = mb.group(1), mb.group(2).strip()
            # Measure the LEADING run only: a banner carries a trailing
            # run too (often padded to the column), so counting every
            # occurrence of the character on the line double-counts it
            # and flags every legitimate two-sided banner.
            lead = re.match(r'^[ \t]*/\*[ \t]*([=\-*#~_])(\1*)', ln)
            run = len(lead.group(1)) + len(lead.group(2)) if lead else 0
            if fams:
                ok = any(f.get('char') == ch and
                         ((f.get('count') is not None and
                           run == f['count']) or
                          (f.get('min') is not None and
                           run >= f['min'])) and
                         (not f.get('title_prefix') or
                          title.startswith(f['title_prefix']))
                         for f in fams)
            else:
                ok = (ch == '=' and run >= 8 and
                      title.startswith('Section ')) or (ch == '-' and
                                                         run >= 3)
            if not ok:
                info.append('LINT %s:%d: banner family outside '
                            'the two families the project declares '
                            '(major-section, sub-level)'
                            % (rel, i))
    for s, e, text, _d in spans:
        if arch_rx.search(text) and not ARCH_OK.search(text):
            info.append('LINT %s:%d: archaeological comment - move it to the '
                        'commit message or CHANGELOG, keep the current why '
                        '(doc-style.md)' % (rel, ln_of(s)))
    return hard, info


def style_problems(root, rel, src, ents, width):
    """The dialect rules the matrix cannot express (doc-style.md owns the
    prose; this function owns the check)."""
    out = []
    masked, mcode = common.mask(src)
    lm = common.line_starts(masked)
    for i, ln in enumerate(src.splitlines(), 1):
        if '\t' in ln:
            out.append('STYLE %s:%d: tab in a source line' % (rel, i))
        if ln != ln.rstrip() and ln.strip():
            out.append('STYLE %s:%d: trailing blank(s)' % (rel, i))
        if '\r' in ln:
            out.append('STYLE %s:%d: CR byte (BARR-C 3.6.a is LF-only)'
                       % (rel, i))
    # Over-width is a property of a doc-comment line, not of a line that
    # happens to carry a tag: a continuation line without '@' is still
    # comment prose, and the old '@' heuristic never measured it.
    for s, e, text, isdoc in inv.comment_spans(src):
        if not isdoc:
            continue
        base = src.count('\n', 0, s) + 1
        for j, ln in enumerate(text.splitlines()):
            if len(ln.rstrip()) > width:
                out.append('STYLE %s:%d: doc line over %d cols (%d)'
                           % (rel, base + j, width, len(ln.rstrip())))
    for s, e, text, isdoc in inv.comment_spans(src):
        tagged = bool(re.search(r'@(brief|param|return|file|see|note|warning'
                                r'|par|name)\b', text))
        if tagged and not isdoc:
            out.append('DOC %s:%d: Doxygen tags inside a /* comment - the '
                       'block is not documentation'
                       % (rel, src.count('\n', 0, s) + 1))
    for ent in ents:
        if ent['kind'] not in ('func', 'member', 'typedef'):
            continue
        tags = ent.get('tags', {})
        for line in tags.get('@param', []):
            nm = line.strip().split(' ')[0] if line.strip() else ''
            if nm and nm not in ent.get('params', []) and '@' not in nm:
                out.append('DOC %s:%d: @param %s is not a parameter of %s'
                           % (rel, ent['decl_line'], nm, ent['entity']))
        if '@return' in tags and ent['kind'] == 'func' and ent.get('void'):
            out.append('DOC %s:%d: @return on the void function %s'
                       % (rel, ent['decl_line'], ent['entity']))
        for b in tags.get('@brief', []):
            t = b.strip().rstrip('.').lower()
            if t and t in (ent['entity'].split('.')[-1].lower(),
                           ent['entity'].lower()):
                out.append('DOC %s:%d: @brief of %s repeats its name - '
                           'decoration, not documentation'
                           % (rel, ent['decl_line'], ent['entity']))
    return out


def structural(root, prof, tree=None):
    """Inventory recomputed from the tree + the style pass. Returns
    (rows, findings, totals, repo-notes). Called AFTER the ledger gate:
    cheap first, the order owned by verification.md."""
    rows, _di, _n = inv.survey(root, prof, tree)
    width = int(prof['layout']['width'])
    findings, tot = [], collections.Counter()
    worklist = []
    info = []
    for rel, cls, ents in rows:
        src = _load(os.path.join(root, *rel.split('/')))
        findings += style_problems(root, rel, src, ents, width)
        hard_d, info_d = lint_dialect(root, rel, src, ents, prof)
        findings += hard_d
        info += info_d
        for e in ents:
            tot[e['state']] += 1
            if e['state'] in ('none', 'partial'):
                worklist.append(';'.join([rel, e['entity'], e['kind'], cls,
                                          str(e['decl_line']), e['state'],
                                          e['missing']]))
    return rows, findings + worklist, tot, info


def token_identity(root, prof, base='HEAD', tree=None):
    """The Phase-4 gate as re-runnable evidence: no in-scope file may have
    moved a code token. Needs git; compares the worktree against BASE."""
    tree = tree if tree is not None else inv.scope_files(root, prof)
    try:
        diff = subprocess.run(['git', 'diff', '--name-only', base, '--'],
                              capture_output=True, text=True, cwd=root)
    except OSError as exc:
        print('TOKENS: git diff failed (%s) - the proof did not run' % exc)
        return 1
    if diff.returncode != 0:
        print('TOKENS: git diff %s failed (rc=%d) - the proof did not run'
              % (base, diff.returncode))
        return 1
    changed = diff.stdout.split()
    problems, same = 0, 0
    for _p, rel in tree:
        if rel not in changed:
            continue
        old = subprocess.run(['git', 'show', '%s:%s' % (base, rel)],
                             capture_output=True, cwd=root)
        if old.returncode != 0:
            print('TOKENS %s: not in %s (a new file: documentation must '
                  'never add one)' % (rel, base))
            problems += 1
            continue
        before = old.stdout.decode('utf-8', 'replace')
        after = _load(os.path.join(root, *rel.split('/')))
        if common.tokens(before) != common.tokens(after):
            print('TOKENS %s: token stream CHANGED - documentation moved a '
                  'token' % rel)
            problems += 1
        elif inv.code_stream(before) != inv.code_stream(after):
            print('TOKENS %s: non-comment characters CHANGED' % rel)
            problems += 1
        else:
            same += 1
    print('TOKEN-IDENTITY: %d documented file(s) proved, %d problems '
          '(base %s)' % (same, problems, base))
    return problems


def run_doxygen(root, prof, require=False):
    cfg = os.path.join(root, *prof['doxygen']['config'].split('/'))
    binary = prof['doxygen']['binary']
    exe = _which(binary)
    if not os.path.isfile(cfg):
        print('DOXYGEN: config %s not found' % prof['doxygen']['config'])
        return 1 if require else 0
    if not exe:
        print('EVIDENCE DEGRADED: doxygen binary %r not found - the '
              'documentation gate did not run; record it in report section 4'
              % binary)
        return 1 if require else 0
    p = subprocess.run([exe, cfg], capture_output=True, text=True,
                       cwd=os.path.dirname(cfg))
    rx = re.compile(prof['doxygen'].get('warning',
                                        r'^([^:]+):(\d+):.*warning:(.*)$'))
    n = 0
    for ln in (p.stdout + p.stderr).splitlines():
        m = rx.match(ln.strip())
        if m:
            n += 1
            print('DOXYWARN %s:%s: %s' % (m.group(1).replace('\\', '/'),
                                          m.group(2), m.group(3).strip()))
        elif 'warning:' in ln or 'error:' in ln:
            n += 1
            print('DOXYGEN %s' % ln)
    print('DOXYGEN: rc=%d, %d warning line(s) (WARN_AS_ERROR makes rc a gate)'
          % (p.returncode, n))
    return p.returncode or (1 if n else 0)


def _which(binary):
    import shutil
    if os.path.sep in binary or os.path.altsep in binary:
        return binary if os.path.isfile(binary) else None
    return shutil.which(binary)


def compare(path_a, path_b):
    """Double-blind worksheet for two documentation ledgers over one surface.
    Prints the adjudication table, decides nothing."""
    def keyed(p):
        # What a double-blind can compare: the VERDICT and the ANCHOR SET -
        # what is claimed and where it is proved. Two authors never type the
        # same sentence, so scoring prose would call every row a clash and
        # teach the adjudicator to ignore this worksheet.
        return {(r.get('file', ''), r.get('entity', ''), r.get('kind', '')):
                (r.get('verdict', ''),
                 ' '.join((r.get('text') or '').split()),
                 tuple(sorted((r.get('anchors') or '').split())))
                for r in common.read_decisions(p)[0]}
    ka, kb = keyed(path_a), keyed(path_b)
    agree, clash, only_a, only_b = [], [], [], []
    for k in sorted(set(ka) | set(kb)):
        if k in ka and k in kb:
            (agree if ka[k][0] == kb[k][0] and ka[k][2] == kb[k][2]
             else clash).append(k)
        elif k in ka:
            only_a.append(k)
        else:
            only_b.append(k)
    print('agree=%d clash=%d only-A=%d only-B=%d'
          % (len(agree), len(clash), len(only_a), len(only_b)))
    for tag, items in (('clash (adjudicate against the code)', clash),
                       ('only-A', only_a), ('only-B', only_b)):
        if not items:
            continue
        print('## %s' % tag)
        for f, e, k in items:
            a = ka.get((f, e, k), ('', '', ()))
            b = kb.get((f, e, k), ('', '', ()))
            if tag.startswith('clash'):
                why = 'verdict' if a[0] != b[0] else 'anchors'
                print('- %s %s/%s [%s differ]: A=%s %s | B=%s %s'
                      % (f, e, k, why, a[0], ' '.join(a[2]),
                         b[0], ' '.join(b[2])))
                print('    A: %s' % a[1][:100])
                print('    B: %s' % b[1][:100])
            else:
                side = a if tag == 'only-A' else b
                print('- %s %s/%s: %s %s :: %s'
                      % (f, e, k, side[0], ' '.join(side[2]),
                         side[1][:100]))
    return len(clash) + len(only_a) + len(only_b)


def merge(round_dir):
    """Join ROUND/decisions_*.csv worker ledgers into ROUND/decisions.csv,
    or refuse: two rows claiming one (file, entity, kind) with different text
    is a CONFLICT and nothing is written."""
    R = round_dir.rstrip('/\\') + os.sep
    parts = sorted(x for x in os.listdir(R)
                   if x.startswith('decisions_') and x.endswith('.csv')
                   and 'previous' not in x)
    if not parts:
        print('MERGE: no decisions_*.csv worker ledgers in %s' % R)
        return 1
    def claim(r):
        # adjudicated fields: any difference is a conflict, not a
        # first-wins merge (verdict/anchors/decl_line drift silently
        # otherwise).
        return (r.get('class', ''), r.get('decl_line', ''),
                r.get('verdict', ''), r.get('text', ''),
                r.get('anchors', ''), r.get('expect', ''))
    rows, conflicts, seen = [], [], {}
    for fn in parts:
        for r in common.read_decisions(R + fn)[0]:
            k = (r.get('file', ''), r.get('entity', ''), r.get('kind', ''))
            if k in seen:
                if claim(seen[k][1]) != claim(r):
                    conflicts.append((k, seen[k][0], fn))
                continue           # the same claim twice is one row
            seen[k] = (fn, r)
            rows.append(r)
    for k, a, b in conflicts:
        print('CONFLICT %s %s/%s claimed by %s and %s' % (k[0], k[1], k[2],
                                                         a, b))
    if conflicts:
        print('MERGE: %d conflict(s), NOTHING written - adjudicate, rerun'
              % len(conflicts))
        return 1
    rows.sort(key=lambda r: (r.get('file', ''), int(r.get('decl_line')
                                                    or 0), r.get('entity',
                                                                  '')))
    common.write_decisions(R + 'decisions.csv', rows)
    print('MERGE: %d rows from %d ledger(s), 0 conflicts' % (len(rows),
                                                            len(parts)))
    return 0


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('decisions', nargs='?', default=None)
    ap.add_argument('root', nargs='?', default='.')
    ap.add_argument('--merge', metavar='ROUND_DIR', default=None,
                    help='join worker ledgers into ROUND_DIR/decisions.csv')
    ap.add_argument('--against', default=None,
                    help='second ledger: double-blind worksheet only')
    ap.add_argument('--doxygen', action='store_true')
    ap.add_argument('--require-doxygen', action='store_true')
    ap.add_argument('--token-identity', action='store_true')
    ap.add_argument('--base', default='HEAD')
    ap.add_argument('--out')
    ap.add_argument('--only', default=None,
                    help='audit only these files (comma list of rels or '
                         'unique basenames): one file and its dependents')
    ap.add_argument('--deps', action='store_true',
                    help='with --only: grow the selection to the #include '
                         'closure, both directions')
    ap.add_argument('--profile', default=inv.default_profile())
    a = ap.parse_args()
    fails = 0
    if a.merge:
        sys.exit(1 if merge(a.merge) else 0)
    prof = inv.config(a.profile)          # contract gate: bad profile, no run
    if not prof.get('dialect'):
        print("LINT profile: no 'dialect' block - @par vocabulary, the "
              "second-language gate and archaeology extras are dormant "
              "(declare them; name the gap in report section 4)")
    if a.against:
        if not (a.decisions and os.path.isfile(a.decisions)):
            raise SystemExit('ERROR: --against needs two ledgers')
        sys.exit(1 if compare(a.decisions, a.against) else 0)
    if not a.decisions:
        raise SystemExit('ERROR: decisions.csv required (or use --merge)')
    ledger_missing = a.decisions and not os.path.isfile(a.decisions)
    rows = [] if ledger_missing else common.read_decisions(a.decisions)[0]
    tree = inv.scope_files(a.root, prof)
    if a.only:
        tree, notes = inv.scope_subset(tree, a.only.split(','), a.deps)
        for n in notes:
            print('  ' + n)
        kept = {rel for _p, rel in tree}
        rows = [r for r in rows if r.get('file') in kept]
        print('SCOPE: --only selected %d file(s), kept %d ledger row(s)'
              % (len(tree), len(rows)))
    if ledger_missing:
        # A ledger path was given but cannot be read: never a green
        # 'structural pass only' - the gate did not see this round.
        print('LEDGER ERROR: %s not found - the given ledger is unreadable'
              % a.decisions)
        fails += 1
    elif rows:
        led = ledger_problems(a.root, rows, prof, {})
        print('LEDGER: %d rows, %d problems' % (len(rows), len(led)))
        for ln in led[:60]:
            print('  ' + ln)
        fails += len(led)
    else:
        print('LEDGER: decisions.csv has 0 rows - structural pass only')
    if a.token_identity:
        fails += token_identity(a.root, prof, a.base, tree)
    _f, worklist, tot, infos = structural(a.root, prof, tree)
    findings = [x for x in worklist if x.startswith(('STYLE ', 'DOC '))]
    gaps = [x for x in worklist if not x.startswith(('STYLE ', 'DOC '))]
    print('STRUCTURAL: files=%d none=%d partial=%d full=%d exempt=%d '
          'excluded=%d, style findings=%d'
          % (len(tree), tot['none'], tot['partial'], tot['full'],
             tot['exempt'], tot['excluded'], len(findings)))
    print('FORMAT LINT: %d repo-style note(s), not charged (schedule '
          'with the next content round)' % len(infos))
    for ln in infos:
        print('  ' + ln)
    # A dialect violation in a file THIS round touched is a failure; one in a
    # file it did not is a pre-existing finding - listed for section 4, never
    # charged to the run (verification.md's red-gate protocol: reproduce on the
    # baseline first). Without the split the gate could never go green while
    # the exemplar itself carries defects.
    touched = {r.get('file') for r in rows if r.get('file')}
    mine, prior = [], []
    for ln in findings:
        rel = ln.split(' ', 2)[1].split(':')[0]
        (mine if rel in touched else prior).append(ln)
    for ln in mine[:60]:
        print('  ' + ln)
    if prior:
        print('  PRE-EXISTING (not this round, report section 4): %d' %
              len(prior))
        for ln in prior[:12]:
            print('    ' + ln)
    if a.out:
        os.makedirs(os.path.dirname(a.out) or '.', exist_ok=True)
        with open(a.out, 'w', encoding='utf-8') as fh:
            fh.write('file;entity;kind;class;decl_line;state;missing\n')
            fh.write('\n'.join(gaps) + '\n')
        print('WORKLIST: %d entity row(s) -> %s' % (len(gaps), a.out))
    # Full gate (no --only): structural gaps are failures, so GREEN
    # means the worklist is empty. A --only run is a pilot over a
    # narrowed surface: its gaps are reported, not charged.
    if a.only:
        print('STRUCTURAL GAPS: %d not charged (--only pilot)' % len(gaps))
    else:
        print('STRUCTURAL GAPS: %d charged to the gate' % len(gaps))
        for ln in gaps[:60]:
            print('  GAP ' + ln)
        fails += len(gaps)
    fails += len(mine)
    if a.doxygen or a.require_doxygen:
        rc = run_doxygen(a.root, prof, a.require_doxygen)
        if rc:
            fails += 1
    calls, hits = inv.parse_stats()
    print('CACHE: parse %d/%d hit(s), loads %d repeat(s) - an unchanged '
          'file is parsed once per run' % (hits, calls, _LOAD_HITS[0]))
    print('doc_check: %s' % ('GREEN' if not fails else
                             'PROBLEMS: %d' % fails))
    sys.exit(1 if fails else 0)


if __name__ == '__main__':
    main()
