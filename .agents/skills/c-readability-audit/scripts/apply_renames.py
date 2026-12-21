"""apply_renames.py — transactional, decisions-driven rename engine.

Usage:
  python apply_renames.py DECISIONS.csv ROOT [--dry]
                          [--profile profiles/c-readability.json]
  Modes that rewrite DECISIONS.csv instead of code (run one at a time,
  before the apply pass; each is idempotent):
    --recount         expect := the engine's true final_hits count
                      (run on the pristine tree - after apply the hits
                      are legitimately gone)
    --close-residue   append stateless rows for every code position no
                      row claims (file-domain row when the target is not
                      live in the file, ranged gap rows when it is);
                      families with a keep row, a rename row or several
                      targets are reported, never auto-renamed
    --format          after writing, run clang-format -i over the changed
                      files (renames change line widths; the formatter
                      owns formatting) and re-run the token proof

DECISIONS.csv columns: file;name;kind;verdict;new;citation[;scope]
                         [;range][;expect]
  verdict rename -> all code occurrences of `name` in `scope` become `new`
  verdict keep   -> untouched (inventory/report use)
  verdict follow -> diff-verification companion (token_check), no action here
  file="*" fans the rule out to every in-scope file (tree-wide propagation
    for functions/members/public names: one decision, all consumers); files
    where the name does not occur are skipped silently; an empty fan-out is
    an error, never a silent no-op.
  scope: "func" (default; every function that declares name) or "file".
  range: "lo-hi" explicit lines — REQUIRED when one identifier carries
    several entities in a file (one rule per ENTITY; overlapping ranges of
    the same name are applied as given, disjointness is the writer's duty).
  expect: integer; per rule it is the final hit count for that file, and for
    file="*" rules the sum over ALL files; validated before any write.

Transactionality: per file, ALL rules are validated (occurrence found,
collision absent, expect matched) on in-memory text before anything is
written. One invalid rule keeps the whole file byte-intact and logs ERROR.
The write phase is atomic too: every planned file is opened r+b as a
PREFLIGHT before the first save; one unopenable target (locked file,
NTFS-compressed surprise) aborts the WHOLE run with NOTHING WRITTEN -
a mixed applied/pristine tree can never exist (round1: PermissionError
mid-write left 30 files renamed and 30 pristine).
A declaration site NARROWS scope=func rules to the declaring functions but
is not a gate: an extern-referenced global has no decl in the consumer file
and `expect` carries the count promise. Renames touch code regions only
(comments, strings and #include paths are blanked by the mask and byte-
identical) with word boundaries both ends; a plain name never matches a
`.name`/`->name` access nor a struct-body member declaration (both are the
member domain; kind==member rows own them). kind==member rows rename the member
accesses AND the member declarations inside struct bodies; their collision
domain is the set of members of the same struct (locals are a different
namespace and never block a member). A source's utf-8 BOM (if any) is
preserved on write.
"""
import argparse
import collections
import os
import re
import shutil
import subprocess
import sys

sys.dont_write_bytecode = True   # keep the tree git-clean while running

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import audit_common as common

B = common.WORD          # the shared plain-identifier boundary pattern
MEM = r'(?:\.|->)\s*%s\b'                              # member access
DECL = r'[\w_]\s*\*?\s*\b%s\b\s*(?:=|;|\[|,|\))'      # declaration-ish site


def composite_bodies(masked, kinds=('struct', 'union')):
    """(start, end) of every struct/union body: start just after '{',
    end at the MATCHING '}' (brace-counted, so nested bodies are
    complete - the old [^}]* regex truncated at the first nested '}'
    and saw 'struct' only, never 'union'). Enum bodies are excluded:
    enumerators are constants, not members."""
    bodies = []
    pat = re.compile(r'\b(?:' + '|'.join(kinds) +
                     r')\s+\w*\s*\{|\b(?:' + '|'.join(kinds) +
                     r')\s*\{')
    for m in pat.finditer(masked):
        depth, i = 1, m.end()
        while i < len(masked) and depth:
            depth += 1 if masked[i] == '{' else (-1 if masked[i] == '}'
                                                  else 0)
            i += 1
        if depth == 0:
            bodies.append((m.end(), i - 1))
    return bodies


def func_spans(masked):
    """[start,end) of every top-level function body (depth returns to 0)."""
    spans, depth, start = [], 0, 0
    for i, ch in enumerate(masked):
        if ch == '{':
            if depth == 0:
                start = i
            depth += 1
        elif ch == '}':
            depth -= 1
            if depth == 0:
                spans.append((start, i + 1))
    return spans


def span_of(spans, masked, h):
    """Function range containing position h; a signature position belongs to
    the body whose '{' follows the next ')' (no brace in between)."""
    for s, e in spans:
        if s <= h < e:
            return s, e
    for s, e in sorted(spans):
        if s > h and '{' not in masked[h:s] and \
                masked[h:s].rstrip().endswith(')'):
            return s, e
    return 0, len(masked)


def member_sites(masked, mcode, name):
    """Member rename targets: `.name`/`->name` accesses plus bare `name`
    occurrences inside struct bodies (the declarations)."""
    pos = [mm.end() - len(name) for mm in
           re.finditer(MEM % re.escape(name), masked)
           if mcode[mm.end() - len(name)]]
    for s, e in composite_bodies(masked):
        for d in re.finditer(B % re.escape(name), masked[s:e]):
            p = s + d.start()
            if mcode[p]:
                pos.append(p)
    return sorted(set(pos))  # nested bodies contain inner ones


def final_hits(masked, mcode, lm, spans, r):
    """Positions the rule ACTUALLY renames: member sites; plain hits cut by
    an explicit range; func-scope hits narrowed to the declaring functions
    (all of them when the file holds no decl site). THE single counting
    truth — both expect gates (per-file and tree-wide sum) and the writer
    read it, so a validated count can never differ from the bytes written
    (audit finding P3.10: the tree-wide sum used to be a raw count)."""
    old = r['name']
    if r.get('kind') == 'member':
        return member_sites(masked, mcode, old)
    hits = common.plain_hits(masked, mcode, old)
    # A bare identifier inside a struct body is a MEMBER declaration: it
    # belongs to the member domain only. A plain row renaming it while
    # '.name' consumers stay breaks compilation (production round1:
    # tm_hsstream.rx decl renamed, its ->rx users left behind).
    bodies = composite_bodies(masked)
    hits = [h for h in hits if not any(a <= h < b for a, b in bodies)]
    if r.get('range'):
        lo, hi = (int(x) for x in r['range'].split('-'))
        return [h for h in hits if lo <= lm.lineno(h) <= hi]
    if r.get('scope', 'func') == 'func':
        keep = [(h,) + span_of(spans, masked, h) for h in hits]
        decl = [h for h, _hs, _he in keep if re.search(
            DECL % re.escape(old), masked[max(0, h - 60):h + 1])]
        return ([h for h, hs, he in keep
                 if any(hs <= dh < he for dh in decl)] if decl
                else [h for h, _, _ in keep])
    return hits


VERDICTS = ('rename', 'keep', 'follow')


def _validate_rows(path, rows):
    """Named ledger errors, before any mode touches code or the ledger:
    an unknown verdict is never silently ignored (exit 0 with the row
    dropped) and a rename row missing 'new'/'name'/'file' is never a
    bare KeyError. Row numbers count the header as line 1."""
    for i, r in enumerate(rows, start=2):
        v = r.get('verdict', '')
        if v not in VERDICTS:
            raise SystemExit(
                f'LEDGER ERROR {path} line {i}: unknown verdict '
                f'{v!r} (expected one of: {"|".join(VERDICTS)})')
        for field in ('file', 'name'):
            if not (r.get(field) or '').strip():
                raise SystemExit(
                    f'LEDGER ERROR {path} line {i}: {v} row missing '
                    f'required field {field!r}')
        if v == 'rename' and not (r.get('new') or '').strip():
            raise SystemExit(
                f'LEDGER ERROR {path} line {i}: rename row '
                f"{r.get('name')!r} missing required field 'new'")


def _owning_ids(masked, mcode, old):
    """Identifiers of the struct/union body (or bodies) that actually
    DECLARE `old` - the member collision domain. Members of other
    composite types in the same file are a different namespace and
    never block (docstring: 'same struct', not 'any struct').
    No declaring body in this file (access-only): empty - the
    declaring file is checked when it is processed."""
    ids = set()
    for s, e in composite_bodies(masked):
        if any(mcode[s + d.start()] for d in re.finditer(
                B % re.escape(old), masked[s:e])):
            ids.update(common.IDENT.findall(masked[s:e]))
    return ids


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('decisions')
    ap.add_argument('root')
    ap.add_argument('--dry', action='store_true')
    ap.add_argument('--recount', action='store_true')
    ap.add_argument('--close-residue', action='store_true')
    ap.add_argument('--format', action='store_true')
    ap.add_argument('--clang-format', default=None)
    ap.add_argument('--profile', default=common.default_profile())
    a = ap.parse_args()
    prof = common.config(a.profile)         # contract gate: bad profile, no run
    rows = common.read_decisions(a.decisions)[0]
    _validate_rows(a.decisions, rows)
    if a.recount or a.close_residue:
        if a.recount:
            n = _recount(a, rows, prof)
            common.write_decisions(a.decisions, rows)
            print(f'recount: expect rewritten on {n} rename rows')
        else:
            added, notes = _close_rows(a, rows, prof)
            common.write_decisions(a.decisions, rows + added)
            print('close-residue: %d rows added, %d notes' %
                  (len(added), len(notes)))
            for m in notes:
                print('  note:', m)
        sys.exit(0)
    inc, excl_re = common.scope_cfg(prof)

    # fan out file=* rules; keep the instances grouped for the sum-expect
    tree = None
    expanded = []
    wild_total = collections.defaultdict(lambda: [0, None])
    for r in rows:
        if r.get('verdict') == 'rename' and r.get('file') == '*':
            if tree is None:
                tree = [rel for _p, rel in common.walk(a.root, inc, excl_re)]
            if not tree:
                raise SystemExit(f'ERROR: file=* rules matched no files in '
                                 f'scope (include={inc}); no silent no-op')
            for rel in tree:
                rr = dict(r)
                rr['file'] = rel
                rr['wild'] = '1'
                expanded.append(rr)
        else:
            expanded.append(r)
    rows = expanded

    log = []
    # wildcard expect = tree-wide sum over final_hits — the SAME positions
    # the writer renames (was a raw count: P3.10); masked files cached,
    # so the per-file pass below re-uses this walk. Checked BEFORE any write.
    _cc = {}

    def _ctx(rel):
        if rel not in _cc:
            masked, mcode = _mask(a.root, rel)
            _cc[rel] = (masked, mcode, common.line_starts(masked),
                        func_spans(masked))
        return _cc[rel]
    for key, grp in _wild_groups(rows):
        exp = grp[0].get('expect', '').strip()
        if exp.isdigit():
            tot = sum(len(final_hits(*_ctx(r['file']), r)) for r in grp)
            if tot != int(exp):
                msg = (f'count mismatch tree-wide matched={tot} expect={exp}')
                for r in grp:
                    r['wild_fail'] = msg
                log.append(f'ERROR [* {grp[0]["name"]}->'
                           f'{grp[0]["new"]}]: {msg} (rule dropped)')
    byfile = collections.defaultdict(list)
    for r in rows:
        if r.get('verdict') == 'rename':
            byfile[r['file']].append(r)
    total = 0
    writes = {}
    for rel, rules in sorted(byfile.items()):
        rules = [r for r in rules if not r.get('wild_fail')]
        if not rules:
            continue
        path = os.path.join(a.root, *rel.split('/'))
        if not os.path.isfile(path):
            log.append(f'ERROR {rel}: not found')
            continue
        src = common.load(path)
        bom = common.has_bom(path)
        if rel in _cc:
            masked, mcode, lm, spans = _cc[rel]
        else:
            masked, mcode = common.mask(src)
            spans = func_spans(masked)
            lm = common.line_starts(masked)
            _cc[rel] = (masked, mcode, lm, spans)
        # brace depth per char, to find file-scope identifiers
        depth, dmap = 0, []
        for ch in masked:
            dmap.append(depth)
            depth += 1 if ch == '{' else (-1 if ch == '}' else 0)
        # Allman signature parameters sit at brace-depth 0 but are
        # function-scoped: they must not block renames in other functions
        sig_names = set()
        for s, _e in spans:
            prev_end = max([x for _p, x in spans if x <= s] + [0])
            msig = re.search(r'\((.*)\)\s*(?:\n\s*)?$', masked[prev_end:s])
            if msig:
                sig_names.update(common.IDENT.findall(msig.group(1)))
        file_scope = {mm.group(0) for mm in common.IDENT.finditer(masked)
                      if dmap[mm.start()] == 0 and mm.group(0)
                      not in sig_names}

        plan, ok = [], True
        for r in rules:
            old, new = r['name'], r['new']
            mem = r.get('kind') == 'member'
            hits = final_hits(masked, mcode, lm, spans, r)
            if mem:
                clash = _owning_ids(masked, mcode, old)
            elif r.get('range'):
                lo, hi = (int(x) for x in r['range'].split('-'))
                clash = (set(file_scope) | set(common.IDENT.findall(
                    masked[lm.ls[lo - 1]:lm.ls[min(hi, len(lm.ls) - 1)]])))
            elif r.get('scope', 'func') == 'func':
                clash = set(file_scope)
                for h in common.plain_hits(masked, mcode, old):
                    s, e = span_of(spans, masked, h)
                    clash.update(common.IDENT.findall(masked[s:e]))
            else:
                clash = set(common.IDENT.findall(masked))
            if new in clash:
                ok = False
                log.append(f'ERROR {rel} [{old}->{new}]: collision with live '
                           f'identifier in scope')
                continue
            if not hits:
                if r.get('wild'):
                    continue  # tree-wide rule: this file simply does not use it
                ok = False
                log.append(f'ERROR {rel} [{old}->{new}]: no occurrence')
                continue
            exp = r.get('expect', '').strip()
            if not r.get('wild') and exp.isdigit() and int(exp) != len(hits):
                ok = False
                log.append(f'ERROR {rel} [{old}->{new}]: count mismatch '
                           f'matched={len(hits)} expect={exp}')
                continue
            plan.append((r, hits))
        if not ok:
            log.append(f'SKIPPED-FILE {rel}: all rules rolled back')
            continue
        # Two rules claiming one position would splice the SAME spot twice
        # (second splice runs on already-edited text and swallows a byte:
        # free(cons) -> free(doc;). Ledger rows must be disjoint by design;
        # this gate makes a violation abort the file instead of corrupting.
        dup = [h for h, k in collections.Counter(
               h for _r, hs in plan for h in hs).items() if k > 1]
        if dup:
            log.append(f'ERROR {rel}: {len(dup)} positions claimed twice by '
                       f"rename rules (ledger not disjoint)")
            log.append(f'SKIPPED-FILE {rel}: all rules rolled back')
            continue
        edits = sorted([(h, len(r['name']), r['new']) for r, hits in plan
                        for h in hits], reverse=True)
        out = src
        for h, ln, new in edits:
            out = out[:h] + new + out[h + ln:]
        for r, hits in plan:
            log.append(f'APPLIED {rel} [{r["name"]}->{r["new"]}] x{len(hits)}')
            total += len(hits)
        if not a.dry:
            writes[rel] = (path, out, bom)
    if writes:
        locked = []
        for rel, (path, _o, _b) in sorted(writes.items()):
            try:
                fh = open(path, 'r+b')
            except OSError as exc:
                locked.append(f'{rel}: {exc.strerror or exc}')
                continue
            fh.close()
        if locked:
            log.append('ERROR preflight: cannot open for writing: '
                       + ' | '.join(locked))
            log.append('NOTHING WRITTEN: preflight aborts the whole run'
                       ' (tree byte-intact) - close holders, fix '
                       'attributes, rerun')
            writes = {}
        elif a.format and not _resolve_clang_format(a):
            # Preflight the formatter BEFORE the first byte is written:
            # a missing/broken formatter must abort the whole run
            # byte-intact, not leave a written-but-unformatted tree.
            log.append('ERROR --format: clang-format not found '
                       '(pass --clang-format PATH)')
            log.append('NOTHING WRITTEN: --format preflight aborts '
                        'the whole run (tree byte-intact)')
            writes = {}
        else:
            for rel, (path, out, bom) in sorted(writes.items()):
                common.save(path, out, bom)
            if a.format:
                cf = _resolve_clang_format(a)
                if not cf:
                    log.append('ERROR --format: clang-format not found '
                               '(pass --clang-format PATH)')
                else:
                    p = subprocess.run(
                        [cf, '-i', '--style=file',
                         *[w[0] for w in writes.values()]],
                        capture_output=True, text=True)
                    if p.returncode != 0:
                        log.append('ERROR clang-format rc=%d %s' % (
                            p.returncode, (p.stderr or '')[:300]))
                    else:
                        q = subprocess.run(
                            [sys.executable, '-B', os.path.join(
                                os.path.dirname(
                                    os.path.abspath(__file__)),
                                'token_check.py'), a.decisions, a.root,
                             '--profile', a.profile],
                            capture_output=True, text=True)
                        tail = (q.stdout + q.stderr).strip().splitlines()
                        log.append('FORMATTED and re-proved: rc=%d %s'
                                   % (q.returncode,
                                      tail[-1] if tail else '?'))
                        if q.returncode != 0:
                            log.append('ERROR token proof failed after '
                                       'formatting')

    print('\n'.join(log) + f'\nTOTAL renamed occurrences: {total}'
          f'{" (dry-run)" if a.dry else ""}')
    sys.exit(1 if any(l.startswith(('ERROR', 'SKIPPED')) for l in log) else 0)


def _resolve_clang_format(a):
    """Usable clang-format path or None: an explicit --clang-format
    must be an executable file; otherwise PATH lookup."""
    if a.clang_format:
        return (a.clang_format if os.path.isfile(a.clang_format)
                and os.access(a.clang_format, os.X_OK) else None)
    return shutil.which('clang-format')


def _mask(root, rel):
    return common.mask(common.load(os.path.join(root, *rel.split('/'))))


def _wild_groups(rows):
    """[(sort-safe key, [instances])] for wildcard rules, by (name,new)."""
    g = collections.OrderedDict()
    for r in rows:
        if r.get('wild'):
            g.setdefault((r['name'], r['new']), []).append(r)
    return [(k, v) for k, v in g.items()]


def _ctx(root, rel, cache):
    if rel not in cache:
        masked, mcode = _mask(root, rel)
        cache[rel] = (masked, mcode, common.line_starts(masked),
                      func_spans(masked))
    return cache[rel]


def _instances(a, rows, prof):
    tree = None
    out = []
    for r in rows:
        if r.get('file') == '*':
            if tree is None:
                inc, excl_re = common.scope_cfg(prof)
                tree = [rel for _p, rel in common.walk(a.root, inc,
                        excl_re)]
            for rel in tree:
                rr = dict(r)
                rr['file'] = rel
                rr['wild'] = '1'
                out.append(rr)
        else:
            out.append(r)
    return out, tree or []


def _recount(a, rows, prof):
    inst, _tree = _instances(a, rows, prof)
    cache = {}
    grp = collections.defaultdict(list)
    n = 0
    for r in rows:
        if r.get('verdict') != 'rename':
            continue
        if r.get('file') == '*':
            grp[(r['name'], r['new'], r.get('kind'))].append(r)
            continue
        try:
            r['expect'] = str(len(final_hits(
                *_ctx(a.root, r['file'], cache), r)))
        except OSError:
            r['expect'] = ''
        n += 1
    for key, rs in sorted(grp.items(), key=str):
        tot = 0
        for rr in inst:
            if ((rr['name'], rr['new'], rr.get('kind')) == key and
                    rr.get('verdict') == 'rename'):
                try:
                    tot += len(final_hits(
                        *_ctx(a.root, rr['file'], cache), rr))
                except OSError:
                    pass
        for r in rs:
            r['expect'] = str(tot)
            n += 1
    return n


def _family(a, rel, old, rename_rows, rows, cache):
    """(dom, gap, new, lm, masked) for one file+spelling; None when no
    business (un-ranged keep governs it); ('multi', news) when targets
    disagree. rename_rows: the instances claiming positions in rel."""
    try:
        masked, mcode, lm, spans = _ctx(a.root, rel, cache)
    except OSError:
        return None
    for k in rows:
        if (k.get('verdict') == 'keep' and k.get('name') == old
                and k.get('file') in (rel, '*') and not k.get('range')):
            return None
    news = {r['new'] for r in rename_rows}
    if len(news) != 1:
        return ('multi', sorted(news))
    new = news.pop()
    dom = set(common.plain_hits(masked, mcode, old))
    dom |= set(member_sites(masked, mcode, old))
    for k in rows:
        if (k.get('verdict') == 'keep' and k.get('name') == old
                and k.get('file') == rel and k.get('range')):
            lo, hi = (int(x) for x in k['range'].split('-'))
            dom = {p for p in dom if not lo <= lm.lineno(p) <= hi}
    claimed = set()
    for g in rename_rows:
        claimed |= set(final_hits(masked, mcode, lm, spans, g))
    return dom, dom - claimed, new, lm, masked


def _gap_rows(rel, old, new, gap, lm):
    """Ranged rows over the gap lines; gap lines never mix with claimed
    lines in practice (claims are per-function), and the duplicate-claim
    gate aborts the file loudly if they ever do."""
    out = []
    lines = sorted({lm.lineno(p) for p in gap})
    iv = []
    for ln in lines:
        if iv and ln - iv[-1][1] <= 6:
            iv[-1][1] = ln
        else:
            iv.append([ln, ln])
    for lo, hi in iv:
        out.append({
            'file': rel, 'name': old, 'kind': 'use',
            'verdict': 'rename', 'new': new, 'scope': 'func',
            'range': '%d-%d' % (lo, hi),
            'citation': 'engine close-residue, ranged [P1.2]',
            'expect': str(len([p for p in gap
                              if lo <= lm.lineno(p) <= hi]))})
    return out


def _close_rows(a, rows, prof):
    inst, tree = _instances(a, rows, prof)
    cache = {}
    added = []
    notes = []
    demote = set()
    byfile = collections.defaultdict(
        lambda: collections.defaultdict(list))
    for r in inst:
        if r.get('verdict') == 'rename':
            byfile[r['file']][r['name']].append(r)
    for rel, olds in sorted(byfile.items()):
        for old, grp in sorted(olds.items()):
            res = _family(a, rel, old, grp, rows, cache)
            if res is None:
                continue
            if res[0] == 'multi':
                notes.append('%s: %s several targets %s - manual' %
                             (rel, old, res[1]))
                continue
            dom, gap, new, lm, masked = res
            if not gap:
                continue
            if re.search('\\b' + re.escape(new) + '\\b', masked):
                added += _gap_rows(rel, old, new, gap, lm)
                continue
            added.append({
                'file': rel, 'name': old, 'kind': 'use',
                'verdict': 'rename', 'new': new, 'scope': 'file',
                'range': '', 'expect': str(len(dom)),
                'citation': 'engine close-residue [P1.2]'})
            for g in grp:
                if not g.get('wild'):
                    demote.add((g['file'], old, g.get('kind')))
    for r in rows:
        if ((r.get('file'), r.get('name'), r.get('kind')) in demote
                and r.get('verdict') == 'rename'):
            r['verdict'] = 'follow'
            r['citation'] = (r.get('citation', '')
                             + ' [superseded by closure row]').strip()
    return added, notes


if __name__ == '__main__':
    main()
