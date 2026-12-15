"""apply_renames.py — transactional, decisions-driven rename engine.

Usage:
  python apply_renames.py DECISIONS.csv ROOT [--dry]
                          [--profile profiles/c-readability.json]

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
A declaration site NARROWS scope=func rules to the declaring functions but
is not a gate: an extern-referenced global has no decl in the consumer file
and `expect` carries the count promise. Renames touch code regions only
(comments, strings and #include paths are blanked by the mask and byte-
identical) with word boundaries both ends; a plain name never matches a
`.name`/`->name` member access. kind==member rows rename the member
accesses AND the member declarations inside struct bodies; their collision
domain is the set of members of the same struct (locals are a different
namespace and never block a member). A source's utf-8 BOM (if any) is
preserved on write.
"""
import argparse
import collections
import os
import re
import sys

sys.dont_write_bytecode = True   # keep the tree git-clean while running

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import audit_common as common

B = common.WORD          # the shared plain-identifier boundary pattern
MEM = r'(?:[.>])\s*%s\b'                              # member access
DECL = r'[\w_]\s*\*?\s*\b%s\b\s*(?:=|;|\[|,|\))'      # declaration-ish site
STRUCT = re.compile(r'struct\s+\w*\s*\{([^}]*)\}')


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
    for m in STRUCT.finditer(masked):
        for d in re.finditer(B % re.escape(name), m.group(1)):
            p = m.start(1) + d.start()
            if mcode[p]:
                pos.append(p)
    return pos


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


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('decisions')
    ap.add_argument('root')
    ap.add_argument('--dry', action='store_true')
    ap.add_argument('--profile', default=common.default_profile())
    a = ap.parse_args()
    prof = common.config(a.profile)         # contract gate: bad profile, no run
    rows = common.read_decisions(a.decisions)[0]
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
        struct_ids = set()
        for m in STRUCT.finditer(masked):
            struct_ids.update(common.IDENT.findall(m.group(1)))

        plan, ok = [], True
        for r in rules:
            old, new = r['name'], r['new']
            mem = r.get('kind') == 'member'
            hits = final_hits(masked, mcode, lm, spans, r)
            if mem:
                clash = struct_ids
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
        edits = sorted([(h, len(r['name']), r['new']) for r, hits in plan
                        for h in hits], reverse=True)
        out = src
        for h, ln, new in edits:
            out = out[:h] + new + out[h + ln:]
        for r, hits in plan:
            log.append(f'APPLIED {rel} [{r["name"]}->{r["new"]}] x{len(hits)}')
            total += len(hits)
        if not a.dry:
            common.save(path, out, bom)
    print('\n'.join(log) + f'\nTOTAL renamed occurrences: {total}'
          f'{" (dry-run)" if a.dry else ""}')
    sys.exit(1 if any(l.startswith(('ERROR', 'SKIPPED')) for l in log) else 0)


def _mask(root, rel):
    return common.mask(common.load(os.path.join(root, *rel.split('/'))))


def _wild_groups(rows):
    """[(sort-safe key, [instances])] for wildcard rules, by (name,new)."""
    g = collections.OrderedDict()
    for r in rows:
        if r.get('wild'):
            g.setdefault((r['name'], r['new']), []).append(r)
    return [(k, v) for k, v in g.items()]


if __name__ == '__main__':
    main()
