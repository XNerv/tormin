"""apply_renames.py — transactional, decisions-driven rename engine.

Usage:
  python apply_renames.py DECISIONS.csv ROOT [--dry] [--round-dir build/c-readability/roundN]

DECISIONS.csv columns: file;name;kind;verdict;new;citation[;scope][;range][;expect]
  verdict rename  -> all code occurrences of `name` in `scope` become `new`
  verdict keep    -> untouched (inventory/report use)
  scope: "func" (default; every function that declares name) or "file".
  file="*" fans the rule out to every in-scope file (tree-wide propagation
  for functions/members/public names: one decision, all consumers); files
  where the name does not occur are skipped silently.
  expect: integer; per rule it is the final hit count for that file, and for
  file="*" rules the sum over ALL files (validated before any write).

Transactionality: per file, ALL rules are validated (declaration found,
collision absent, at least one occurrence) on in-memory text before anything
is written. One invalid rule keeps the whole file byte-intact and logs ERROR.
Renames touch code regions only (comments/strings byte-identical) with word
boundaries both ends; a plain name never matches a `.name`/`->name` member
access — members are renamed via kind==member rows, which target the accesses
AND struct declarations (true word ends, so `.r` cannot bite `xxdir`).
"""
import argparse
import collections
import os
import re
import sys

sys.dont_write_bytecode = True   # keep the tree git-clean while running

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import rba_common as R

B = r'(?<![A-Za-z0-9_$.>])%s(?![A-Za-z0-9_$])'      # plain identifier
MEM = r'(?:[.>])\s*%s\b'                              # member access
# declaration-ish: type token directly before the name on the line
DECL = r'[\w_]\s*\*?\s*\b%s\b\s*(?:=|;|\[|,|\))'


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
    the body whose { follows the next ) (no brace in between)."""
    for s, e in spans:
        if s <= h < e:
            return s, e
    for s, e in sorted(spans):
        if s > h and '{' not in masked[h:s] and \
                masked[h:s].rstrip().endswith(')'):
            return s, e
    return 0, len(masked)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('decisions')
    ap.add_argument('root')
    ap.add_argument('--dry', action='store_true')
    ap.add_argument('--profile', default=R.default_profile())
    a = ap.parse_args()
    rows = R.read_decisions(a.decisions)
    inc, excl_re = R.scope_cfg(a.profile, None)
    tree = None
    expanded = []
    saw_wild = False
    for r in rows:
        if r.get('verdict') == 'rename' and r.get('file') == '*':
            if tree is None:
                tree = [rel for _p, rel in R.walk(a.root, inc, excl_re)]
            saw_wild = True
            for rel in tree:
                rr = dict(r)
                rr['file'] = rel
                rr['wild'] = '1'
                expanded.append(rr)
        else:
            expanded.append(r)
    if saw_wild and not any(x.get('wild') for x in expanded):
        raise SystemExit('ERROR: file=* rules matched no files in scope '
                         f'(include={inc}); refusing a silent no-op')
    rows = expanded
    # wildcard expect = tree-wide sum; validated in a pre-pass so a mismatch
    # drops the rule everywhere BEFORE any file is written (transactional)
    wild_expect = {}
    for idx, r in enumerate(rows):
        if r.get('wild') and r.get('expect', '').strip().isdigit():
            tot = 0
            for rel in {x['file'] for x in rows
                        if x.get('wild') and x['name'] == r['name']}:
                p = os.path.join(a.root, *rel.split('/'))
                if os.path.isfile(p):
                    masked, mcode = R.mask(R.load(p))
                    tot += sum(1 for mm in re.finditer(
                        B % re.escape(r['name']), masked)
                        if mcode[mm.start()])
            wild_expect[(r['name'], r['new'])] = (int(r['expect']), tot)
            if int(r['expect']) != tot:
                for x in rows:
                    if x.get('wild') and x['name'] == r['name']:
                        x['wild_fail'] = f'count mismatch tree-wide matched=' \
                            f'{tot} expect={r["expect"]}'
    byfile = collections.defaultdict(list)
    for r in rows:
        if r.get('verdict') == 'rename':
            byfile[r['file']].append(r)
    log, total = [], 0
    for (old, new), (exp, tot) in sorted(wild_expect.items()):
        if exp != tot:
            log.append(f'ERROR [* {old}->{new}]: count mismatch tree-wide '
                       f'matched={tot} expect={exp} (rule dropped)')
    for rel, rules in sorted(byfile.items()):
        rules = [r for r in rules if not r.get('wild_fail')]
        if not rules:
            continue
        path = os.path.join(a.root, *rel.split('/'))
        if not os.path.isfile(path):
            log.append(f'ERROR {rel}: not found')
            continue
        src = R.load(path)
        masked, mcode = R.mask(src)
        spans = func_spans(masked)
        depth, dmap = 0, []
        for ch in masked:
            dmap.append(depth)
            depth += 1 if ch == '{' else (-1 if ch == '}' else 0)
        # file-scope identifiers: everything outside function bodies
        file_scope = {mm.group(0) for mm in R.IDENT.finditer(masked)
                      if dmap[mm.start()] == 0}
        lstart = [0] + [i + 1 for i, ch in enumerate(masked) if ch == '\n']

        def lineno(p):
            import bisect
            return bisect.bisect_right(lstart, p)
        plan, ok = [], True
        for r in rules:
            old, new = r['name'], r['new']
            mem = r.get('kind') == 'member'
            pat = (MEM if mem else B) % re.escape(old)
            hits = [mm.end() - len(old) if mem else mm.start() for mm in
                    re.finditer(pat, masked)
                    if mcode[mm.end() - len(old) if mem else mm.start()]]
            if r.get('range'):
                lo, hi = (int(x) for x in r['range'].split('-'))
                hits = [h for h in hits if lo <= lineno(h) <= hi]
                clash = (set(file_scope) |
                         {mm.group(0) for mm in R.IDENT.finditer(
                             masked[lstart[lo - 1]:lstart[min(hi,
                                                              len(lstart) - 1)
                                                           ]])})
            elif r.get('scope', 'func') == 'func':
                clash = set(file_scope)
                for h in hits:
                    s, e = span_of(spans, masked, h)
                    clash |= {mm.group(0)
                              for mm in R.IDENT.finditer(masked[s:e])}
            else:
                clash = set(R.IDENT.findall(masked))
            if new in clash:
                ok = False
                log.append(f'ERROR {rel} [{old}->{new}]: collision with live '
                           f'identifier in scope')
                continue
            if not hits:
                if r.get('wild'):
                    continue  # tree-wide rule: file simply does not use it
                ok = False
                log.append(f'ERROR {rel} [{old}->{new}]: no occurrence')
                continue
            if r.get('range'):
                pass  # hits already narrowed to the explicit range
            elif r.get('scope', 'func') == 'func':
                keep = []
                for h in hits:
                    hs, he = span_of(spans, masked, h)
                    keep.append((h, hs, he))
                # extend within declaring functions only when decl present
                decl = [h for h, _, _ in keep if re.search(
                    (MEM % re.escape(old)) if mem
                    else DECL % re.escape(old), masked[h - 60:h + 1])]
                if decl:
                    hits = [h for h, hs, he in keep
                            if any(hs <= dh < he for dh in decl)]
                else:
                    hits = [h for h, _, _ in keep]  # no decl site anywhere
                    # in this file: act as file-scope (rename all hits); the
                    # collision set above already covered every touched span
            if not r.get('wild') and r.get('expect', '').strip().isdigit() \
                    and \
                    int(r['expect']) != len(hits):
                ok = False
                log.append(f'ERROR {rel} [{old}->{new}]: count mismatch '
                           f'matched={len(hits)} expect={r["expect"]}')
                continue
            plan.append((r, hits))
        if not ok:
            log.append(f'SKIPPED-FILE {rel}: all rules rolled back')
            continue
        edits = [(h, len(r['name']), r['new']) for r, hits in plan
                 for h in hits]
        out = src
        for h, ln, new in sorted(edits, reverse=True):
            out = out[:h] + new + out[h + ln:]
        for r, hits in plan:
            log.append(f'APPLIED {rel} [{r["name"]}->{r["new"]}] '
                       f'x{len(hits)}')
            total += len(hits)
        if not a.dry:
            with open(path, 'w', encoding='utf-8', newline='') as fh:
                fh.write(out)
    rep = sys.stdout
    rep.write('\n'.join(log) + f'\nTOTAL renamed occurrences: {total}'
                       f'{" (dry-run)" if a.dry else ""}\n')
    sys.exit(1 if any(l.startswith('ERROR') or l.startswith('SKIPPED')
                      for l in log) else 0)


if __name__ == '__main__':
    main()
