"""merge_ledgers.py — official multi-worker ledger merge (round1 v2).

Usage: python merge_ledgers.py ROUND_DIR

Reads every ROUND_DIR/decisions*.csv except the output decisions.csv
and decisions-previous.csv (the prior round's ledger, never an input).
Files named decisions_fix* are REPAIR ledgers: their (file,name,kind)
keys supersede worker rows (the old rows become keep annotations).
Lattice per (file, name, member-domain): scope=file row > scope=func
row > range rows; same-target twins demote to follow; different-target
overlap is a CONFLICT (exit 1, listed in merge-report.txt). Star rows
absorb same-domain per-file rows with the identical target; a
per-file row against a different star target is a conflict (root
reviews the split; the star applies this round).
"""
import argparse
import collections
import glob
import os
import re
import sys

sys.dont_write_bytecode = True
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import audit_common as common

COLS = ['file', 'name', 'kind', 'verdict', 'new', 'citation',
        'scope', 'range', 'expect']


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('round_dir')
    a = ap.parse_args()
    R = a.round_dir.rstrip('/\\') + os.sep
    names = sorted(os.path.basename(x) for x in glob.glob(
        R + 'decisions*.csv'))
    names = [n for n in names
             if n not in ('decisions.csv', 'decisions-previous.csv')]
    if not names:
        raise SystemExit(
            'ERROR: no input ledgers in ' + a.round_dir +
            ' (expected decisions*.csv other than decisions.csv / '
            'decisions-previous.csv); refusing to write an empty '
            'decisions.csv')
    names.sort(key=lambda n: (not n.startswith('decisions_fix'), n))
    rows = []
    for fn in names:
        for r in common.read_decisions(R + fn)[0]:
            d = {c: r.get(c, '') for c in COLS}
            d['_s'] = fn
            rows.append(d)
    fixk = {(d['file'], d['name'], d['kind']) for d in rows
                if d['_s'].startswith('decisions_fix')}
    ren, ann, dropped = [], [], 0
    for d in rows:
        if d['verdict'] == 'rename' and not d['_s'].startswith(
                'decisions_fix') and (d['file'], d['name'],
                d['kind']) in fixk:
            d['verdict'] = 'keep'
            d['citation'] = d['citation'] + ' [SUPERSEDED by repair'
            d['citation'] = d['citation'] + ' row]'.replace('[ [', '[')
            dropped += 1
        ann_or_ren = d
        if d['verdict'] == 'rename':
            ren.append(d)
        else:
            ann.append(d)
    conflicts = []

    def demote(d, why):
        t = dict(d)
        t['verdict'] = 'follow'
        t['citation'] = d['citation'] + ' [merge absorb: ' + why + ']'
        ann.append(t)
        ren.remove(d)
    grp = collections.defaultdict(list)
    for d in ren:
        if d['file'] != '*':
            grp[(d['file'], d['name'], d['kind'] == 'member')].append(d)
    kept_a = []
    for key, rs in sorted(grp.items(), key=str):
        plain = [d for d in rs if not d['range']]
        ranged = [d for d in rs if d['range']]
        base = None
        for d in plain:
            if d['scope'] == 'file':
                base = d          # file-domain is the superset
                break
        if base is None:
            for d in plain:
                if d['scope'] == 'func':
                    base = d
                    break
        if base is None and plain:
            base = plain[0]
        chosen = []
        if base is not None:
            chosen.append(base)
            for d in plain:
                if d is base:
                    continue
                if d['new'] == base['new']:
                    demote(d, 'same-domain same-target twin')
                else:
                    conflicts.append((d, base, 'same domain'))
                    # dropped (production lattice): the base applies;
            for d in ranged:
                if d['new'] == base['new'] and base['scope'] == 'file':
                    demote(d, 'file-domain rule covers this range')
                else:
                    chosen.append(d)   # entity split by range, or a
                                     # gap row over a func-narrowed
                                     # base (NOT a superset: keep)
        else:
            sig_r = set()
            seen = []
            for d in ranged:
                sig = (d['range'], d['new'])
                if sig in sig_r:
                    demote(d, 'twin rule same range and target')
                    continue
                sig_r.add(sig)
                chosen.append(d)
                lo, hi = (int(x) for x in d['range'].split('-'))
                for a2, b2, o in seen:
                    if lo <= b2 and a2 <= hi and o['new'] != d['new']:
                        conflicts.append((d, o, 'range overlap'))
                seen.append((lo, hi, d))
        kept_a.extend(chosen)
    star_rows = [d for d in ren if d['file'] == '*']
    kept = []
    for d in kept_a:
        hit = next((s for s in star_rows
                       if s['name'] == d['name'] and
                          (s['kind'] == 'member') ==
                          (d['kind'] == 'member')), None)
        if hit is None:
            kept.append(d)
        elif hit['new'] == d['new']:
            demote(d, 'fan-out star covers this file')
            kept.append(hit) if hit not in kept else None
        else:
            conflicts.append((d, hit, 'star vs file target'))
            # star wins this round; the per-file split is reported
    out = ann + kept + [s for s in star_rows if s not in kept]
    merged = [{c: d.get(c, '') for c in COLS}
              for d in sorted(out, key=lambda x: (x['file'], x['name'],
                                                   x['kind']))]
    common.write_decisions(R + 'decisions.csv', merged)
    with open(R + 'merge-report.txt', 'w', encoding='utf-8') as fh:
        fh.write('sources: %s\n' % ', '.join(names))
        fh.write('rows in: %d  renames kept: %d  superseded: %d\n'%
            (len(rows), len([d for d in out if d["verdict"] ==
             "rename"]), dropped))
        fh.write('conflicts: %d\n' % len(conflicts))
        for d, b, w in conflicts:
            fh.write('  CONFLICT %s %s %s %s->%s vs %s (%s)\n' %
                (w, d['file'], d['name'], d['kind'], d['new'],
                 b['new'], b['citation'][:60]))
    print('%d rows, %d renames, %d conflicts, %d superseded' %
          (len(out), len([d for d in out if d["verdict"] ==
           "rename"]), len(conflicts), dropped))
    sys.exit(1 if conflicts else 0)


if __name__ == '__main__':
    main()
