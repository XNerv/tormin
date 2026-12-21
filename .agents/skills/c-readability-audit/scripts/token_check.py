"""token_check.py — mechanical proof that a diff changed NAMES only.

Usage:
  python token_check.py DECISIONS.csv ROOT [--base HEAD]
  python token_check.py DECISIONS.csv ROOT --residue   # old names must be gone

For every file changed vs BASE, compares the token streams (comments blanked,
string literals collapsed to crc32 sentinels — see audit_common.tokens). Each
token difference must be a mapped rename pair from DECISIONS.csv
(verdict==rename rows: name->new, plus optional extra_pairs rows:
verdict=follow, for same-entity companions like r2->resp2). Anything else —
token count drift, unmapped substitution, literal divergence — is a problem.

Exit 0 = every difference explained; exit 1 = problems listed.

Uncommitted-only by default: with --base HEAD the proof covers the
working tree against HEAD, i.e. UNCOMMITTED changes. Committed renames
produce an empty diff against HEAD - an empty diff is NOT proof and
this tool aborts (non-zero) instead of reporting files:0 problems:0.
To prove committed changes, pass --base <pre-rename commit>. Any git
failure (not a repo, bad base, unreadable blob) also aborts non-zero.
"""
import argparse
import collections
import difflib
import os
import re
import subprocess
import sys

sys.dont_write_bytecode = True   # keep the tree git-clean while running

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import audit_common as common


def _git_run(args, cwd, what):
    try:
        p = subprocess.run(args, capture_output=True, text=True, cwd=cwd)
    except OSError as exc:
        raise SystemExit(f'GIT ERROR: {what} could not run: {exc}')
    if p.returncode != 0:
        raise SystemExit(f'GIT ERROR: {what} failed (rc={p.returncode}): '
                         f'{(p.stderr or "").strip()[:300]}')
    return p


def _git_changed(root, base):
    p = _git_run(['git', 'diff', '--name-only', base, '--'], root,
                 f'git diff --name-only {base} --')
    names = p.stdout.split()
    if not names:
        raise SystemExit(
            f'GIT ERROR: git diff --name-only {base} -- returned no '
            'changed files (empty diff is not proof: renames are '
            'committed, base is wrong, or the tree is clean). Run '
            'token_check on UNCOMMITTED changes, or pass --base '
            '<pre-rename commit> to prove committed changes.')
    return names


def _git_show(root, base, rel):
    try:
        p = subprocess.run(['git', 'show', f'{base}:{rel}'],
                           capture_output=True, cwd=root)
    except OSError as exc:
        raise SystemExit(f'GIT ERROR: git show {base}:{rel} '
                         f'could not run: {exc}')
    if p.returncode != 0:
        err = (p.stderr or b'').decode('utf-8', 'replace')
        raise SystemExit(f'GIT ERROR: git show {base}:{rel} failed '
                         f'(rc={p.returncode}): {err.strip()[:300]}')
    return p.stdout.decode('utf-8', 'replace')


def ident_stream(src):
    # Identifier tokens with their LINE numbers (code regions only).
    # Line-based: clang-format reflow never moves an identifier to a
    # different line, so positional claims survive formatting.
    masked, _m = common.mask(src)
    lm = common.line_starts(masked)
    return [(m.group(0), lm.lineno(m.start()))
            for m in common.IDENT.finditer(masked)]


def positional(a, prof, rename_rows):
    # P3.8: every token PAIR the git diff shows must be CLAIMED at
    # that line by a rename rule of the same file/name/new (stars
    # fanned). The pair-set mode cannot see a site edited by a rule
    # whose domain excludes it (round1 MEM [.>] bug: n > buf renamed
    # as a member access - same spelling pair, wrong position).
    # Chains justify through intermediate targets of the same file.
    import apply_renames as ar
    inc, excl_re = common.scope_cfg(prof)
    tree = [rel for _p, rel in common.walk(a.root, inc, excl_re)]
    claims = collections.defaultdict(dict)
    cache = {}
    changed = _git_changed(a.root, a.base)
    for r in rename_rows:
        files = tree if r['file'] == '*' else [r['file']]
        for rel in files:
            if rel not in cache:
                p = os.path.join(a.root, *rel.split('/'))
                if not os.path.isfile(p):
                    cache[rel] = None
                    continue
                base_src = _git_show(a.root, a.base, rel)
                masked, mcode = common.mask(base_src)
                cache[rel] = (masked, mcode,
                                common.line_starts(masked),
                                ar.func_spans(masked))
            if cache[rel] is None:
                continue
            masked, mcode, lm, spans = cache[rel]
            rr = dict(r)
            rr['file'] = rel
            rr['wild'] = '1' if r['file'] == '*' else ''
            try:
                hs = ar.final_hits(masked, mcode, lm, spans, rr)
            except Exception:
                continue
            if not hs:
                continue
            s = claims[rel].setdefault((r['name'], r['new']), set())
            s.update(lm.lineno(h) for h in hs)
    problems = 0
    for f in changed:
        if not f.lower().endswith(('.c', '.h')):
            continue
        p = os.path.join(a.root, *f.split('/'))
        old = _git_show(a.root, a.base, f)
        new = common.load(p)
        ia, ib = ident_stream(old), ident_stream(new)
        ops = difflib.SequenceMatcher(None, [x for x, _n in ia],
                                       [y for y, _n in ib]
                                       ).get_opcodes()
        for tag, i1, i2, j1, j2 in ops:
            if tag == 'equal':
                continue
            xa, xb = ia[i1:i2], ib[j1:j2]
            if len(xa) != len(xb):
                print('POSITIONAL NON-RENAMES %s [%s] x%d->y%d' %
                    (f, tag, len(xa), len(xb)))
                problems += 1
                continue
            for (x, lx), (y, _ly) in zip(xa, xb):
                if x == y:
                    continue
                c = claims.get(f, {})
                ok = lx in c.get((x, y), ())
                if not ok:
                    ok = any(lx in c.get((x, z), ())
                             and (z, y) in c
                             for z in {t for _n, t in c})
                if not ok:
                    print('UNJUSTIFIED %s %s->%s @%d' %
                          (f, x, y, lx))
                    problems += 1
    print('positional problems:', problems)
    return problems


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('decisions', nargs='+')
    ap.add_argument('root')
    ap.add_argument('--base', default='HEAD')
    ap.add_argument('--residue', action='store_true')
    ap.add_argument('--positional', action='store_true')
    ap.add_argument('--profile', default=common.default_profile())
    a = ap.parse_args()
    prof = common.config(a.profile)         # contract gate: bad profile, no run
    maps = collections.defaultdict(lambda: collections.defaultdict(set))
    renames = []           # (file, old, new) for --residue
    keeps = collections.defaultdict(set)
    for dfile in a.decisions:
        for r in common.read_decisions(dfile)[0]:
            if r.get('verdict') in ('rename', 'follow'):
                maps[r['file']][r['name']].add(r['new'])
                if r.get('verdict') == 'rename':
                    renames.append((r['file'], r['name'], r['new'], r))
            if r.get('verdict') == 'keep':
                keeps[r['file']].add(r['name'])
    # transitive closure: names touched by sub-round chains (j->off->offset
    # and any chain length: iterate to a fixed point, not one 2-hop join)
    done = False
    while not done:
        done = True
        for per in maps.values():
            for x, ys in list(per.items()):
                for y in list(ys):
                    for z in per.get(y, ()):
                        if z not in ys:
                            ys.add(z)
                            done = False
    problems = 0
    if a.positional:
        sys.exit(1 if positional(a, prof, [t[3] for t in renames])
                 else 0)
    if a.residue:
        # A residue is an occurrence of a renamed name that NO rename
        # row claims. Claims are engine truth (final_hits): member rows
        # own member sites and struct decls, ranges cut plain hits - so
        # a bare local under a member-only row is a DIFFERENT entity,
        # not a residue (production round1: 41 false positives came from
        # counting plain_hits for member rules too).
        inc, excl_re = common.scope_cfg(prof)
        tree = [rel for _p, rel in common.walk(a.root, inc, excl_re)]
        import apply_renames as ar
        res = 0
        cache = {}
        # Per-RULE leftover semantics: final_hits(row) on the CURRENT text
        # is exactly what the row still has to rename. After a complete
        # apply every claim is empty -> residue 0. Unclaimed tokens of the
        # same spelling are a DIFFERENT entity (its own keep/rename row
        # governs it) - never a residue of this row (production round1:
        # plain_hits-for-everything printed 41 such false positives).
        targets = collections.defaultdict(set)   # (rel, ismem) -> names WRITTEN
        star_targets = set()
        for _f, _o, nw, _r in renames:
            if _f == '*':
                star_targets.add((nw, _r.get('kind') == 'member'))
            else:
                targets[(_f, _r.get('kind') == 'member')].add(nw)
        for f, old, _new, r in renames:
            mem = r.get('kind') == 'member'
            if old in keeps.get(f, ()) or old in keeps.get('*', ()):
                continue
            for rel in (tree if f == '*' else [f]):
                if old in {t for t, m in star_targets if m == mem} or \
                        old in targets.get((rel, mem), ()):
                    continue   # chained spelling: written by another row
                    # (its correctness belongs to the diff proof)
                p = os.path.join(a.root, *rel.split('/'))
                if not os.path.isfile(p):
                    continue
                if rel not in cache:
                    masked, mcode = common.mask(common.load(p))
                    cache[rel] = (masked, mcode,
                                  common.line_starts(masked),
                                  ar.func_spans(masked))
                masked, mcode, lm, spans = cache[rel]
                rr = dict(r)
                rr['file'] = rel
                if f == '*':
                    rr['wild'] = '1'
                n = len(ar.final_hits(masked, mcode, lm, spans, rr))
                if n and (f == '*' or rel == f):
                    res += 1
                    print(f'RESIDUE {rel}: {old} x{n}')
        print(f'residue problems: {res}')
        sys.exit(1 if res else 0)
    changed = _git_changed(a.root, a.base)
    for f in changed:
        p = os.path.join(a.root, *f.split('/'))
        if not p.lower().endswith(('.c', '.h')):
            continue
        old = _git_show(a.root, a.base, f)
        new = common.load(p)
        ta, tb = common.tokens(old), common.tokens(new)
        for tag, i1, i2, j1, j2 in difflib.SequenceMatcher(
                None, ta, tb).get_opcodes():
            if tag == 'equal':
                continue
            xa, xb = ta[i1:i2], tb[j1:j2]
            if len(xa) != len(xb):
                print(f'NON-RENAMES {f} [{tag}]: {xa[:5]} -> {xb[:5]}')
                problems += 1
                continue
            for x, y in zip(xa, xb):
                if x == y or y in maps.get(f, {}).get(x, ()) or \
                        y in maps.get('*', {}).get(x, ()):
                    continue
                print(f'ILLEGAL TOKEN CHANGE {f}: {x} -> {y}')
                problems += 1
    print(f'files: {len(changed)}, problems: {problems}')
    sys.exit(1 if problems else 0)


if __name__ == '__main__':
    main()
