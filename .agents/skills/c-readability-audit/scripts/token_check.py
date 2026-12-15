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


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('decisions', nargs='+')
    ap.add_argument('root')
    ap.add_argument('--base', default='HEAD')
    ap.add_argument('--residue', action='store_true')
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
                    renames.append((r['file'], r['name'], r['new']))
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
    if a.residue:
        # pure tree check: no git needed, safe for scratch dirs
        inc, excl_re = common.scope_cfg(prof)
        tree = [rel for _p, rel in common.walk(a.root, inc, excl_re)]
        res = 0
        for f, old, _new in renames:
            if old in keeps.get(f, ()) or old in keeps.get('*', ()):
                continue
            for rel in (tree if f == '*' else [f]):
                p = os.path.join(a.root, *rel.split('/'))
                if not os.path.isfile(p):
                    continue
                masked, mcode = common.mask(common.load(p))
                n = len(common.plain_hits(masked, mcode, old))
                if n and (f == '*' or rel == f):
                    res += 1
                    print(f'RESIDUE {rel}: {old} x{n}')
        print(f'residue problems: {res}')
        sys.exit(1 if res else 0)
    changed = subprocess.run(
        ['git', 'diff', '--name-only', a.base, '--'],
        capture_output=True, text=True, cwd=a.root).stdout.split()
    for f in changed:
        p = os.path.join(a.root, *f.split('/'))
        if not p.lower().endswith(('.c', '.h')):
            continue
        old = subprocess.run(['git', 'show', f'{a.base}:{f}'],
                             capture_output=True, text=True,
                             cwd=a.root).stdout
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
