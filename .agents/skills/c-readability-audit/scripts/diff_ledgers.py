"""diff_ledgers.py — double-blind comparison of two worker ledgers.

Usage: python diff_ledgers.py A.csv B.csv [--out REPORT.md]

Compares rename decisions by (name, kind, file-compatibility): same
file, or either side *. agree / clash / only-A / only-B; the output
is the adjudication worksheet (round1 doubleblind.md shape). It
decides nothing itself.
"""
import argparse
import collections
import os
import sys

sys.dont_write_bytecode = True
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import audit_common as common


def renames(path):
    out = collections.defaultdict(set)
    for r in common.read_decisions(path)[0]:
        if r.get('verdict') == 'rename':
            out[(r['name'], r.get('kind'), r['file'])].add(r['new'])
    return out


def compatible(f1, f2):
    return f1 == f2 or f1 == '*' or f2 == '*'


def fmt(nm, k, t):
    return '- %s %s/%s -> %s' % (nm, k[1], k[2], sorted(t))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('a')
    ap.add_argument('b')
    ap.add_argument('--out')
    a = ap.parse_args()
    ra, rb = renames(a.a), renames(a.b)
    names = sorted({k[0] for k in ra} | {k[0] for k in rb})
    agree, clash, only_a, only_b = [], [], [], []
    for nm in names:
        ia = [(k, t) for k, t in ra.items() if k[0] == nm]
        ib = [(k, t) for k, t in rb.items() if k[0] == nm]
        used_b = set()
        for k1, t1 in ia:
            matched = False
            for j, (k2, t2) in enumerate(ib):
                if k1[1] != k2[1] or not compatible(k1[2], k2[2]):
                    continue
                used_b.add(j)
                matched = True
                if t1 == t2:
                    agree.append((nm, k1, t1))
                else:
                    clash.append((nm, k1, t1, k2, t2))
            if not matched:
                only_a.append((nm, k1, t1))
        for j, (k2, t2) in enumerate(ib):
            if j not in used_b:
                only_b.append((nm, k2, t2))
    lines = ['# double-blind diff', '']
    lines.append('agree=%d clash=%d only-A=%d only-B=%d' %
        (len(agree), len(clash), len(only_a), len(only_b)))
    lines += ['', '## clashes (adjudicate by naming source)']
    for nm, k1, t1, k2, t2 in clash:
        lines.append('- %s %s/%s: %s  vs  %s/%s: %s' %
            (nm, k1[1], k1[2], sorted(t1),
             k2[1], k2[2], sorted(t2)))
    lines += ['', '## only-A']
    for nm, k, t in only_a:
        lines.append(fmt(nm, k, t))
    lines += ['', '## only-B']
    for nm, k, t in only_b:
        lines.append(fmt(nm, k, t))
    text = '\n'.join(lines) + '\n'
    if a.out:
        with open(a.out, 'w', encoding='utf-8') as fh:
            fh.write(text)
    else:
        print(text, end='')


if __name__ == '__main__':
    main()
