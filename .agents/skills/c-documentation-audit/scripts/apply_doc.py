"""apply_doc.py — transactional, decisions-driven doc-comment writer.

Usage:
  python -B scripts/apply_doc.py ROUND/decisions.csv ROOT [--dry] [--recount]
                        [--format] [--profile profiles/c-documentation.json]
                        [--only F[,F]] [--deps]

DECISIONS.csv columns (the documentation ledger):

  file;entity;kind;class;decl_line;verdict;text;anchors;expect

  verdict DOCUMENTED    - the matrix is already satisfied; nothing is written.
  verdict GAP           - required tags absent: `text` is written.
  verdict CONTRADICTORY - the comment disagrees with the code: `text`
                          REPLACES it. The code is never touched (decision D4).
  verdict EXCLUDED      - outside the coverage model; nothing is written.
  text   - the doc block, one tag per line, newlines ESCAPED as the two
           characters backslash-n (a raw newline in a cell is a named error).
            A literal backslash-n inside the content (e.g. a C string
            in an @code block) is written as backslash-backslash-n and is
            restored to a single backslash-n; an unescaped backslash-n is
            always a line break.
            The engine owns /**, the ' * ' continuations, the @param padding
            and the 80-column wrap (doc-style.md): no worker hand-aligns.
  anchors- whitespace-separated file:line, file:line-line, path#anchor or
           ADR-NNN references that prove every assertion in `text`
           (traceability.md). doc_check.resolve adjudicates; an unresolved
           anchor aborts the row before a byte is written.
  expect - regions this row writes (1, or 0 for DOCUMENTED/EXCLUDED).

Engine contract (the load-bearing promises):
  * COMMENT-ONLY WRITE, PROVEN. Every planned file must keep an identical
    token stream AND an identical non-comment character stream; if either
    differs the file is left byte-intact and the error is logged. This is the
    INVERSE of c-readability-audit's token_check: there the code changed and
    its tokens had to move with it; here the code must not move at all.
  * Only comment regions are touched: an attached doc block is REPLACED, an
    attached UNTAGGED prose comment is replaced by its migrated form (the
    ledger text must carry the prose's information - the (in)/(out)/(in/out)
    vocabulary is the repo's, not ours), otherwise a block is INSERTED above
    the declaration at its own indent. A macro or a struct member whose
    requirement is a one-line brief takes the trailing `/**< ... */` form;
    when that line cannot fit the width the block form is used instead.
  * Per file, ALL rows are validated (entity present at decl_line, region
    computable, anchors resolve, expect matches) before any byte is
    written; one mismatch keeps the whole file intact and logs ERROR.
    Width is not in that set: an over-width composed line logs WARN and
    stands - a citation is never broken to fit (CODING_STYLE rule 4).
  * The WRITE PHASE is atomic: every planned file is opened r+b as a
    PREFLIGHT before the first save; one unopenable target aborts the run
    with NOTHING WRITTEN - a tree with some files documented and some
    pristine can never exist.
  * the formatter does NOT run by default: it reflows comment prose
    (ReflowComments is on in the
     project's formatter config), which splits a spec
    citation off its visual line (CODING_STYLE rule 4). --format opts in and
    then re-proves token identity on the formatted bytes.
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
import doc_inventory as inv
import doc_check as chk

TAGLINE_RE = re.compile(r'^(@param)\s+([A-Za-z_]\w*)(.*)$')


def unescape(text):
    """Ledger cell -> list of lines. Raw newlines are an error: the cell
    would break every line-oriented reader of the round directory."""
    if '\n' in text or '\r' in text:
        raise ValueError('raw newline in ledger text (use the \\n escape)')
    # Split only on an UNESCAPED backslash-n, then collapse the doubled
    # backslash a literal backslash-n was written with. Splitting on every
    # backslash-n shredded a C string inside an @code block (round6: the
    # tormin.h banner's "%s\n" became two lines).
    return [part.replace('\\\\', '\\')
            for part in re.split(r'(?<!\\)\\n', text)]


code_stream = inv.code_stream     # one proof, one owner (doc_inventory)


def wrap_fill(body, p0, pk, width):
    """Greedy fill. p0 and pk carry their own trailing space. A word that
    does not fit moves WHOLE to the next line; a word that cannot fit even
    alone (an atomic citation - CODING_STYLE rule 4 keeps the page on the
    visual line) stays and is reported as an overflow, never hyphenated.
    Returns (lines, overflowed)."""
    words = [w for w in body.split(' ') if w]
    out, cur, pref, over = [], '', p0, False
    for w in words:
        if cur and len(pref) + len(cur) + 1 + len(w) > width:
            out.append((pref + cur).rstrip())
            pref, cur = pk, ''
        cur = (cur + ' ' + w) if cur else w
        if len(pref) + len(cur) > width and ' ' not in cur:
            over = True
    out.append((pref + cur).rstrip())
    return [x for x in out if x.strip()], over


def compose_block(lines, indent, width, continuation=' * '):
    """Ledger text -> the repo doc block, no trailing newline (doc-style.md
    owns the prose rules; this function owns their mechanics):

    * the first content line rides on the /** line; a bare
      @file opens the block on its own line;
    * @param carries one space after the name - the exemplar never pads -
      and an entry's continuation aligns under its OWN text column;
    * every other tag, and plain prose, wraps at the ' * ' column: the
      exemplar does not hang continuations under @brief or @return text;
    * a bullet under @par wraps two columns in, under its own dash text;
    * the layout is derived, never supplied: two workers cannot produce two
      shapes of the same decision.
    """
    # `continuation` is the profile's layout.continuation (default ' * '):
    # the marker between the indent and the wrapped text.
    star = ' ' * indent + continuation
    open_ = ' ' * indent + '/** '
    out, overflow = [], False
    in_code = False
    for i, raw in enumerate(lines):
        # @code content is verbatim: indentation is the code, and a line
        # starting with '-' is code, not a bullet. Reflowing it destroys
        # the example (round6: the banner's @code body was dedented and
        # its string literals split).
        if in_code and (not raw.split() or raw.split()[0] != '@endcode'):
            out.append((star + raw.rstrip()).rstrip())
            continue
        s = ' '.join(raw.split())
        if not s:
            out.append(star.rstrip())
            continue
        p0 = star
        if i == 0 and s != '@file':
            p0 = open_
        elif i == 0:
            out.append(' ' * indent + '/**')
            p0 = star
        tag = s.split(' ')[0]
        rest = s[len(tag):].strip()
        if tag == '@param' and rest:
            pname = rest.split(' ')[0]
            rest = rest[len(pname):].strip()
            head = '@param %s ' % pname
            hang = True
        elif tag.startswith('@') or tag == '-':
            head = tag + ' ' if tag.startswith('@') else '- '
            hang = tag == '-'
            if tag == '@code':
                in_code = True
            elif tag == '@endcode':
                in_code = False
        else:
            head, rest = '', s
            hang = False
        p0 += head
        pk = (star + ' ' * (len(p0) - len(star))) if hang else star
        if len(pk) > width - 16:
            pk = star
        # the last content line carries the closer: reserve its three columns
        # now, or a line that fit in 80 leaves the file at 81 - which is a
        # finding doc_check names, and the writer must not need a fix-up round
        lim = width - 3 if i == len(lines) - 1 else width
        ls, ov = wrap_fill(rest, p0, pk, lim)
        out.extend(ls)
        overflow = overflow or ov
    if out and len(out[-1]) + 3 > width:
        overflow = True          # the closer would cross the budget
    return '\n'.join(out) + ' */', overflow


def compose_trailing(lines, col, width):
    """The one-line form for a constant or a struct member - the
    exemplar's constant table is this shape.
    No leading indent: the writer splices it where a comment already sits,
    or after the declarator. Too wide for the budget -> None: the caller
    falls back to a block above."""
    body = ' '.join(x.strip() for x in lines if x.strip())
    if body.startswith('@brief '):
        body = body[len('@brief '):]
    line = '/**< ' + body + ' */'
    return None if col + 1 + len(line) > width else line


def region_for(ent, mode):
    """(start, end) of the comment region to REPLACE, or (None, None) when
    the entity carries no comment and the writer must INSERT."""
    c = ent['cmt']
    if mode == 'trailing':
        for key in ('trail_doc', 'trail_prose'):
            if c[key]:
                return c[key][0][0], c[key][0][1]
        return None, None
    for key in ('above_doc', 'above_prose'):
        if c[key]:
            return (min(x[0] for x in c[key]), max(x[1] for x in c[key]))
    return None, None


def needs_blank(src, s):
    """True when an above-block spliced at offset s would land flush under
    code.  The repo leaves one blank line between the previous line and
    every doc block (doc-style.md); flush is legal only at file start,
    directly under an opening brace, or under a preprocessor conditional.
    Blank lines are invisible to the token and code-stream gates, so the
    extra newline cannot move a token."""
    if s <= 0:
        return False
    ls = src.rfind('\n', 0, s) + 1
    if ls != s:
        return False                      # splice would land mid-line
    prev_end = ls - 1
    if prev_end < 0:
        return False                      # file start
    prev_start = src.rfind('\n', 0, prev_end) + 1
    ps = src[prev_start:prev_end].strip()
    if not ps or ps.endswith('{'):
        return False
    if re.match(r'#\s*(if|ifdef|ifndef|else|elif)\b', ps):
        return False
    return True


def spacing_offsets(src, ents):
    """Line-start offsets where one blank line must be inserted above a
    welded doc block (doc-style.md owns the rule; this function owns the
    exemptions).  A weld is worth fixing only when the block is welded
    to CODE, not when the density is the point:
    * previous line is another comment line (stacked blocks bound
      positionally to one declaration line, or a group) - keep flush;
    * a single-line block over a `#define` (a constant table - the
      one-line-per-entry scan is the organization, not a defect).
    File start, '{' and preprocessor conditionals stay flush via
    needs_blank.  The checker charges what this returns; the spacing
    pass inserts exactly one newline per offset and re-proves both
    streams, so the repair never rewrites a word of prose."""
    lines = src.splitlines()
    out = set()
    for ent in ents:
        for s0, _e0 in (ent.get('cmt') or {}).get('above_doc') or []:
            if not needs_blank(src, s0):
                continue
            ls = src.rfind('\n', 0, s0) + 1
            if ls <= 1:
                continue
            prev = src[src.rfind('\n', 0, ls - 1) + 1:ls - 1].strip()
            if prev.startswith(('/*', '*')):
                continue                  # stacked / grouped blocks
            # Constant table: a block over a #define whose previous
            # declaration is also a #define is one entry of a run -
            # the scan density is the organization, multi-line entries
            # included (a single-line-only exemption split cert.h's
            # table in half).
            if ent.get('kind') == 'macro' and ls > 0:
                decl_ln = src.find('\n', _e0) + 1
                decl = src[decl_ln:].split('\n', 1)[0].strip() \
                    if decl_ln < len(src) else ''
                if decl.startswith('#define') and \
                        re.match(r'#\s*define\b', prev):
                    continue
            out.add(ls)
    return sorted(out)

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('decisions', nargs='?')
    ap.add_argument('root')
    ap.add_argument('--dry', action='store_true')
    ap.add_argument('--recount', action='store_true')
    ap.add_argument('--format', action='store_true')
    ap.add_argument('--spacing', action='store_true',
                    help='whitespace-only pass: insert one blank line above '
                         'every welded doc block (no decisions file, no '
                         'prose rewritten); pairs with --only/--dry')
    ap.add_argument('--clang-format', default=None)
    ap.add_argument('--only', default=None,
                    help='write only rows of these files (comma list of '
                         'rels or unique basenames): one file at a time')
    ap.add_argument('--deps', action='store_true',
                    help='with --only: grow the selection to the #include '
                         'closure, both directions')
    ap.add_argument('--profile', default=inv.default_profile())
    a = ap.parse_args()
    prof = inv.config(a.profile)          # contract gate: bad profile, no run
    if a.spacing:
        # In spacing mode the single positional is the ROOT (there is
        # no ledger): apply_doc.py --spacing ROOT [--only f] [--dry].
        # argparse fills the required 'root' first, so the single
        # positional already sits there; accept it in either slot.
        a.root = a.root or a.decisions
        a.decisions = None
        return _spacing_pass(a, prof)
    if not a.decisions:
        ap.error('decisions.csv is required (or use --spacing)')
    rows = common.read_decisions(a.decisions)[0]
    width = int(prof['layout']['width'])
    matrix = prof['doc_contract']['matrix']
    log, plan, written = [], {}, 0

    if a.recount:
        for r in rows:
            r['expect'] = '0' if r.get('verdict') in (
                'DOCUMENTED', 'EXCLUDED') else '1'
        common.write_decisions(a.decisions, rows)
        print('recount: expect rewritten on %d rows' % len(rows))
        return

    if a.only:
        tree, notes = inv.scope_subset(inv.scope_files(a.root, prof),
                                       a.only.split(','), a.deps)
        for n in notes:
            log.append('SCOPE ' + n)
        kept = {rel for _p, rel in tree}
        outside = sorted({r['file'] for r in rows
                          if r.get('file') and r['file'] not in kept})
        rows = [r for r in rows if r.get('file') in kept]
        print('SCOPE: --only keeps %d row(s); %d row file(s) outside the '
              'selection: %s' % (len(rows), len(outside),
                                 ', '.join(outside) or '-'))
    byfile = collections.defaultdict(list)
    for r in rows:
        if r.get('verdict') in ('DOCUMENTED', 'EXCLUDED'):
            if (r.get('expect') or '0').strip() not in ('0', ''):
                log.append('ERROR %s [%s]: expect must be 0 for verdict %s'
                           % (r['file'], r['entity'], r['verdict']))
            elif (r.get('text') or '').strip():
                log.append('ERROR %s [%s]: nothing is written for %s, so text '
                           'must be empty' % (r['file'], r['entity'],
                                              r['verdict']))
            elif (r.get('verdict') == 'DOCUMENTED'
                  and any(not chk.resolve(a.root, x)[0]
                          for x in (r.get('anchors') or '').split())):
                log.append('ERROR %s [%s]: DOCUMENTED cites an anchor that '
                           'does not resolve - the verdict is a claim too'
                           % (r['file'], r['entity']))
            continue
        if r.get('verdict') not in ('GAP', 'CONTRADICTORY'):
            log.append('ERROR %s [%s]: unknown verdict %r'
                       % (r['file'], r['entity'], r.get('verdict')))
            continue
        byfile[r['file']].append(r)

    for rel, rules in sorted(byfile.items()):
        path = os.path.join(a.root, *rel.split('/'))
        if not os.path.isfile(path):
            log.append('ERROR %s: not found' % rel)
            continue
        src = common.load(path)
        cls = inv.class_of(rel, inv.class_table(prof))
        ents, masked, mcode, lm = inv.parse_file(rel, src, cls, {})
        index = {(e['entity'], e['kind']): e for e in ents}
        edits, ok = [], True
        for r in rules:
            ent = index.get((r['entity'], r['kind']))
            if ent is None:
                ok = False
                log.append('ERROR %s [%s/%s]: entity not in the tree (stale '
                           'ledger - re-run doc_inventory)'
                           % (rel, r['entity'], r['kind']))
                continue
            if (r.get('decl_line') or str(ent['decl_line'])) != \
                    str(ent['decl_line']):
                if ent.get('has_doc'):
                    log.append('ALREADY %s [%s]: a doc region is attached at '
                               'line %d - this ledger already fired (the '
                               'apply runs on the pristine tree)'
                               % (rel, r['entity'], ent['decl_line']))
                    continue
                ok = False
                log.append('ERROR %s [%s]: decl_line %s != tree line %d and '
                           'no doc region is attached (stale ledger - re-run '
                           'doc_inventory)'
                           % (rel, r['entity'], r.get('decl_line'),
                              ent['decl_line']))
                continue
            bad = chk.resolve_row(a.root, r, prof)
            if bad:
                ok = False
                log.append('ERROR %s [%s]: %s' % (rel, r['entity'], bad))
                continue
            try:
                lines = unescape(r.get('text', ''))
            except ValueError as exc:
                ok = False
                log.append('ERROR %s [%s]: %s' % (rel, r['entity'], exc))
                continue
            if not ''.join(lines).strip():
                ok = False
                log.append('ERROR %s [%s]: verdict %s carries no text'
                           % (rel, r['entity'], r['verdict']))
                continue
            for tag in ('*/', '/*'):
                if tag in r.get('text', ''):
                    ok = False
                    log.append('ERROR %s [%s]: text carries %r - it would '
                               'close or open a comment' % (rel, r['entity'],
                                                            tag))
                    continue
            indent = ent_indent(ent, masked, lm)
            one_brief = matrix.get(cls, {}).get(ent['kind']) == ['@brief']
            mode, body = 'above', None
            if one_brief and ent['kind'] in ('macro', 'member'):
                col = ent['e'] - lm.ls[lm.lineno(ent['e'] - 1) - 1]
                # a #define trailing comment that touches the wall makes
                # the formatter can reflow the block comment across escaped
                # newlines with no fixed point (a chunk-size macro in prod):
                # keep macros ten columns inside; members are stable at
                # the wall (the exemplar's aligned /**< */ runs pass the gate).
                cap = width - 10 if ent['kind'] == 'macro' else width
                body = compose_trailing(lines, col, cap)
                if body is not None:
                    mode = 'trailing'
            if body is None:
                body, over = compose_block(
                    lines, indent, width,
                    (prof.get('layout') or {}).get('continuation')
                    or ' * ')
                if over:
                    log.append('WARN %s [%s]: a citation wider than %d cols '
                               'stands alone on its line (CODING_STYLE '
                               'rule 4)' % (rel, r['entity'], width))
            # A non-first declarator on a stacked line must take the
            # trailing form (after its own declarator). An above-block
            # would land at the line start, between declarators, at the
            # continuation indent - splitting the declaration (round4
            # ntor.h). If the trailing form does not fit, refuse the
            # row and keep the file intact instead of mangling it.
            _ls0 = lm.ls[ent['decl_line'] - 1]
            _stacked = (ent['kind'] in ('member', 'global')
                        and ',' in src[_ls0:ent['s']])
            if _stacked and mode != 'trailing':
                _tb = compose_trailing(
                    lines,
                    ent['e'] - lm.ls[lm.lineno(ent['e'] - 1) - 1],
                    width - 10 if ent['kind'] == 'macro' else width)
                if _tb is None:
                    ok = False
                    log.append('ERROR %s [%s]: stacked declarator - trailing '
                               'form does not fit and an above-block would '
                               'split the declaration; row held'
                               % (rel, r['entity']))
                    continue
                body, mode = _tb, 'trailing'
            s, e = region_for(ent, mode)
            had_trail = region_for(ent, 'trailing')[0] is not None
            if mode == 'trailing' and s is not None and \
                    lm.lineno(s) != lm.lineno(max(e - 1, 0)) and \
                    src[e:].split('\n', 1)[0].strip():
                mode = 'above'          # never cut a multi-line trailing
                s, e = region_for(ent, mode)   # away from its macro
            if mode == 'above' and s is not None:
                ls0 = lm.ls[lm.lineno(s) - 1]
                if src[ls0:s].strip():
                    s = e = None        # above-comment mid-line: keep the
                    # line intact, insert over the decl
                else:
                    s = ls0             # a REPLACE starts at column 0: the
                    # composed body carries its own indent, so an old block
                    # written deeper (the pre-C3 8-col shape) must not add
                    # its prefix to the new one (stacked 4+4 pushed 84 cols)

            if s is None:                    # nothing attached: INSERT
                if mode == 'trailing':
                    s = e = ent['e']
                    t = e
                    while t < len(src) and src[t] in ' \t':
                        t += 1
                    if t < len(src) and src[t] in ';,':
                        s = e = t + 1   # the trailing form sits AFTER the
                                        # ';' or ',' (the exemplar has 0 pre-;)
                    body = ' ' + body.strip()
                else:
                    s = lm.ls[ent['decl_line'] - 1]
                    if ent['kind'] != 'member':
                        s = logical_start(src, lm, s)
                    e = s
                    body = body + '\n'   # column 0 splice:
                    # the declaration line keeps its own
                    # indent; padding it here doubled it (16-col members)
            edits.append((s, e, body, r, mode, ent['s']))
            if mode == 'trailing' and not had_trail and \
                    (ent.get('cmt') or {}).get('above_doc'):
                # Form conversion above -> trailing: the old block must
                # go with the new gloss, or the member is documented
                # twice.  Symmetric to the trail-drop below; a drop is
                # part of the row's one region, never a second one.
                ds = min(x[0] for x in ent['cmt']['above_doc'])
                de = max(x[1] for x in ent['cmt']['above_doc'])
                while ds > 0 and src[ds - 1] in ' \t':
                    ds -= 1
                while de < len(src) and src[de] in ' \t':
                    de += 1
                if de < len(src) and src[de] == '\n' and \
                        (ds == 0 or src[ds - 1] == '\n'):
                    de += 1             # block alone on its lines: the
                                        # emptied lines go whole
                edits.append((ds, de, '', r, 'above-drop', ent['s']))
            if mode == 'above':
                # the fallback to a block above must also consume the old
                # trailing comment (the margin or the width said no to a
                # trailing form): block + surviving prose is 'documented
                # twice', charged by the gate (pilot proto.h x30).
                tr = region_for(ent, 'trailing')
                if tr[0] is not None:
                    ds, de = tr
                    while ds > 0 and src[ds - 1] in ' \t':
                        ds -= 1
                    de2 = de
                    while de2 < len(src) and src[de2] in ' \t':
                        de2 += 1
                    if (de2 < len(src) and src[de2] == '\n'
                            and (ds == 0 or src[ds - 1] == '\n')):
                        de = de2 + 1     # comment alone on its line:
                        # the emptied line goes whole; with code before
                        # it the newline must stay or lines would merge
                    else:
                        de = de2
                    edits.append((ds, de, '', r, 'trail-drop', ent['s']))
            exp = (r.get('expect') or '1').strip()
            if exp.isdigit() and int(exp) != 1:
                ok = False
                log.append('ERROR %s [%s]: expect=%s but the row writes 1 '
                           'region' % (rel, r['entity'], exp))
        if not ok:
            log.append('SKIPPED-FILE %s: all rows rolled back' % rel)
            continue
        # Same-position stacked inserts keep the DECLARATOR order: the
        # blocks above a multi-declarator line bind to the declarators
        # positionally, so the splice must run right-to-left by entity
        # position (pilot util.h: tm_buf blocks came out [off][len][cap]
        # over `len, cap, off` because the ledger order drove the splice).
        edits.sort(key=lambda x: (x[0], x[5]), reverse=True)
        clash = [edits[i + 1][1] for i in range(len(edits) - 1)
                 if edits[i + 1][1] > edits[i][0]]
        if clash:
            log.append('ERROR %s: %d rows claim overlapping comment regions '
                       '(ledger not disjoint)' % (rel, len(clash)))
            continue
        out = src
        for s, e, body, _r, _m, _es in edits:
            # The repo leaves a blank line above every doc block
            # (doc-style.md).  Judge the landing from the text that will
            # really sit before the '/**': the prefix (with any indent the
            # region leaves behind rolled into the body) plus the newline
            # the body may carry itself.  Trailing /**< */ forms are in-line
            # and exempt; file start, '{' and conditionals stay flush.
            sep = ''
            if (body.lstrip().startswith('/**') and
                    not body.lstrip().startswith('/**<')):
                _lead = len(body) - len(body.lstrip('\n'))
                _j = s
                while _j > 0 and out[_j - 1] in ' \t':
                    _j -= 1
                _pre = out[:_j] + body[:_lead]
                if _pre.endswith('\n') and needs_blank(_pre + 'x', len(_pre)):
                    body = out[_j:s] + body.lstrip('\n')
                    s = _j
                    sep = '\n'
            out = out[:s] + sep + body + out[e:]
        if common.tokens(out) != common.tokens(src):
            log.append('ERROR %s: TOKEN-IDENTITY FAILED (a token moved); the '
                       'file is left byte-intact' % rel)
            continue
        if code_stream(out) != code_stream(src):
            log.append('ERROR %s: CODE STREAM CHANGED (the text touched a '
                       'preprocessor line or a code region); file intact'
                       % rel)
            continue
        if not a.dry and edits:
            plan[rel] = (path, out, common.has_bom(path), src)
        written += sum(1 for _s, _e, _b, _r, _m, _x in edits
                       if _m not in ('trail-drop', 'above-drop'))
        for s, e, body, r, mode, _es in edits:
            if mode in ('trail-drop', 'above-drop'):
                log.append('DROPPED %s [%s/%s] %s (%s)'
                           % (rel, r['entity'], r['kind'],
                              r['verdict'], mode))
                continue
            log.append('APPLIED %s [%s/%s] x1 %s (%s, %s)'
                       % (rel, r['entity'], r['kind'], r['verdict'], mode,
                          'replaced' if s != e else 'inserted'))
    _write_plan(a, prof, plan, log)
    print('\n'.join(log) + '\nTOTAL doc-comment regions written: %d%s'
          % (written, ' (dry-run)' if a.dry else ''))
    sys.exit(1 if any(l.startswith(('ERROR', 'SKIPPED')) for l in log) else 0)


def _write_plan(a, prof, plan, log):
    """Atomic write phase shared by the ledger apply and the spacing
    pass: every planned file is opened r+b as a PREFLIGHT before the
    first save, so a mixed tree can never exist (both callers)."""
    if not plan:
        return
    handles, locked = [], []
    for rel, (path, _o, _b, _s) in sorted(plan.items()):
        try:
            handles.append((rel, open(path, 'r+b')))
        except OSError as exc:
            locked.append('%s: %s' % (rel, exc.strerror or exc))
    if locked:
        for _rel, fh in handles:
            fh.close()
        log.append('ERROR preflight: cannot open for writing: '
                   + ' | '.join(locked))
        log.append('NOTHING WRITTEN: the preflight aborts the whole run '
                   '(tree byte-intact) - close the holders, rerun')
        return
    for _rel, fh in handles:
        fh.close()
    for rel, (path, out, bom, _src) in sorted(plan.items()):
        common.save(path, out, bom)
    if a.format:
        log.append(_format(a, prof, plan))


def _spacing_pass(a, prof):
    """--spacing: insert one blank line above every welded doc block
    (spacing_offsets owns the worth-it exemptions).  No ledger, no
    prose touched: each planned file is re-proved on both streams
    before it joins the atomic write plan, and a file whose proof
    fails is left intact and logged.  Pilot on --only first: the
    diff is the adjudication."""
    tree = inv.scope_files(a.root, prof)
    if a.only:
        tree, notes = inv.scope_subset(tree, a.only.split(','), a.deps)
        for n in notes:
            print('  ' + n)
    log, plan, written = [], {}, 0
    for path, rel in tree:
        src = common.load(path)
        cls = inv.class_of(rel, inv.class_table(prof))
        ents, _m, _mc, _lm = inv.parse_file(rel, src, cls, {})
        offs = spacing_offsets(src, ents)
        if not offs:
            continue
        out = src
        for s in sorted(offs, reverse=True):
            out = out[:s] + '\n' + out[s:]
        if common.tokens(out) != common.tokens(src) or \
                code_stream(out) != code_stream(src):
            log.append('ERROR %s: spacing insert moved a token/code '
                       'stream; file left intact' % rel)
            continue
        if not a.dry:
            plan[rel] = (path, out, common.has_bom(path), src)
        written += len(offs)
        log.append('SPACING %s: %d blank line(s) inserted above welded '
                   'doc block(s)' % (rel, len(offs)))
    _write_plan(a, prof, plan, log)
    print('\n'.join(log) + '\nTOTAL blank lines inserted: %d%s'
          % (written, ' (dry-run)' if a.dry else ''))
    return 1 if any(l.startswith('ERROR') for l in log) else 0


def _col(text, off):
    i = text.rfind('\n', 0, off) + 1
    j = i
    while j < len(text) and text[j] in ' \t':
        j += 1
    return j - i


def logical_start(src, lm, off):
    """The first physical line of the logical line at off: a construct
    continued with a trailing backslash takes its block above the WHOLE
    construct, never between continuation lines (pilot round: a masked
    join)."""
    ln = lm.lineno(off)
    while ln > 1 and src[lm.ls[ln - 2]:
                           lm.ls[ln - 1]].rstrip('\n').endswith('\\'):
        ln -= 1
    return lm.ls[ln - 1]


def ent_indent(ent, masked, lm):
    """The column the declaration text starts at: the doc block inherits it,
    so a declaration inside extern "C" gets an indented banner."""
    ln = lm.lineno(ent['s'])
    ls = lm.ls[ln - 1]
    seg = masked[ls:ent['s']]
    return len(seg) - len(seg.lstrip())


def ent_line_start(masked, lm, off):
    return lm.ls[lm.lineno(off) - 1]


def _format(a, prof, plan):
    import shutil
    cf = a.clang_format
    if not cf:
        cf = shutil.which((prof.get('formatter') or {}).get('binary',
                                                            'clang-format'))
    if not cf or not os.path.isfile(cf):
        return ('ERROR --format: clang-format not found (pass '
                '--clang-format PATH); the files were written unformatted')
    # The formatter's args come from the profile, not hardcoded here.
    args = (prof.get('formatter') or {}).get('args') or ['-i',
                                                         '--style=file']
    cmd = [sys.executable, cf] if cf.endswith('.py') else [cf]
    p = subprocess.run([*cmd, *args, *[plan[rel][0] for rel in plan]],
                       capture_output=True, text=True)
    if p.returncode != 0:
        return 'ERROR clang-format rc=%d %s' % (p.returncode,
                                                (p.stderr or '')[:300])
    # Re-prove BOTH streams: tokens() skips whole #include lines, so a
    # drift that only moves a directive keyword is invisible there.
    drift = [rel for rel in sorted(plan)
             if common.tokens(common.load(plan[rel][0])) !=
             common.tokens(plan[rel][3]) or
             code_stream(common.load(plan[rel][0])) !=
             code_stream(plan[rel][3])]
    if drift:
        return ('ERROR --format: drift after formatting in %s - the '
                'formatted bytes differ from the planned write (the '
                'files were written; do not treat the round as green)'
                % ', '.join(drift[:4]))
    return ('FORMATTED and re-proved: %d files, 0 token/code-stream drift'
            % len(plan))


if __name__ == '__main__':
    sys.exit(main())
