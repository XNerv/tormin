"""token_check.py — mechanical proof that a diff changed NAMES only.

Usage:
  python token_check.py DECISIONS.csv ROOT [--base HEAD]

For every file changed vs BASE, compares the token streams (comments blanked,
string literals collapsed to crc32 sentinels — see rba_common.tokens). Each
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
import subprocess
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import rba_common as R


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('decisions')
    ap.add_argument('root')
    ap.add_argument('--base', default='HEAD')
    a = ap.parse_args()
    maps = collections.defaultdict(lambda: collections.defaultdict(set))
    for r in R.read_decisions(a.decisions):
        if r.get('verdict') in ('rename', 'follow'):
            maps[r['file']][r['name']].add(r['new'])
    changed = subprocess.run(
        ['git', 'diff', '--name-only', a.base, '--'],
        capture_output=True, text=True, cwd=a.root).stdout.split()
    problems = 0
    for f in changed:
        p = os.path.join(a.root, *f.split('/'))
        if not p.lower().endswith(('.c', '.h')):
            continue
        old = subprocess.run(['git', 'show', f'{a.base}:{f}'],
                             capture_output=True, text=True,
                             cwd=a.root).stdout
        new = R.load(p)
        ta, tb = R.tokens(old), R.tokens(new)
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
                if x == y or y in maps.get(f, {}).get(x, ()):
                    continue
                print(f'ILLEGAL TOKEN CHANGE {f}: {x} -> {y}')
                problems += 1
    print(f'files: {len(changed)}, problems: {problems}')
    sys.exit(1 if problems else 0)


if __name__ == '__main__':
    main()
