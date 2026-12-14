"""inventory.py — one-pass identifier inventory + spec-banner recon cache.

Usage:
  python inventory.py ROOT --out build/c-readability/roundN/inventory.csv
                        [--include sources,include,tests,tools] [--recon-only]

Emits ONE aggregated row per (file, name, kind):
  file;name;kind;count;decl_lines
Kinds (lexical heuristics — the audit re-checks per occurrence): macro, typedef,
type (struct/enum/union tag), func (definition), call, param, global, local,
member (.x/->x uses and in-struct declarations).
"""
import argparse
import collections
import os
import re
import sys

sys.dont_write_bytecode = True   # keep the tree git-clean while running

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import rba_common as R

KW = set('''if else for while do switch return sizeof typedef struct union enum
const static extern volatile void int char short long unsigned signed float
double size_t uint8_t uint16_t uint32_t uint64_t bool goto break continue case
default inline restrict NULL define include ifdef ifndef endif pragma'''.split())
DECL = re.compile(
    r'(?<![\w.])([A-Za-z_]\w*)\s*(?:\[[^\]]*\])?\s*(?:=|;|,)')
FUNCDEF = re.compile(r'^([A-Za-z_][\w \t\*]*?)?([A-Za-z_]\w*)\s*\(')
MEMBER = re.compile(r'(?:\.|->)\s*([A-Za-z_]\w*)')


def sig_params(src_m):
    """(start,end,[(name,span)]) of Allman/K&R function signatures."""
    out = []
    for m in re.finditer(r'([A-Za-z_]\w*)\s*\(([^{;()]*(?:\([^()]*\)[^{;()]*)*?)'
                         r'\s*\)\s*(?:\n\s*)?\{', src_m):
        if m.group(1) in KW:
            continue  # for/while/if are not signatures
        names = []
        for d in re.finditer(r'([A-Za-z_]\w*)\s*(?:\[[^\]]*\])?\s*(?:,|$|\))',
                             ' ' + m.group(2) + ')'):
            if d.group(1) not in KW and not d.group(1).isdigit():
                # minus 1: the sentinel space prepended to m.group(2)
                names.append((d.group(1), m.start(2) + d.start(1) - 1,
                              m.start(2) + d.end(1) - 1))
        out.append((names))
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('root')
    ap.add_argument('--out')
    ap.add_argument('--include', default=None)
    ap.add_argument('--profile',
                    default=os.path.join(os.path.dirname(os.path.abspath(
                        __file__)), '..', 'profiles', 'c-readability.json'))
    ap.add_argument('--recon-only', action='store_true')
    a = ap.parse_args()
    inc = ([x.strip() for x in a.include.split(',') if x.strip()]
           if a.include else ['sources', 'include', 'tests', 'tools'])
    excl_re = None
    if os.path.isfile(a.profile):
        prof = R.load_profile(a.profile)      # duplicate-key lint fires here
        sc = prof.get('scope', {})
        if not a.include:                       # CLI flag wins over profile
            inc = sc.get('include', inc)
        ex = sc.get('exclude')
        if ex:
            excl_re = re.compile('|'.join(
                r'(^|[/\\])' + e.replace('.', r'\.').replace(
                    '*', r'[^/\\]*') for e in ex))
            print(f'# profile scope: include={inc} exclude={ex}',
                  file=sys.stderr)
    rows = collections.defaultdict(lambda: [0, []])
    banner = re.compile(r'(docs?/[^\s]+\.md|\b[\w.-]+\.md\b|torspec|RFC\s?\d'
                        r'|NIST|\bspec\b|\bMUST\b)')
    nfiles = 0
    for path, rel in R.walk(a.root, inc, excl_re):
        src = R.load(path)
        src_m, _ = R.mask(src)
        nfiles += 1
        if a.recon_only:
            for i, ln in enumerate(R.lines_of(src), 1):   # RAW text: banners
                # live in comments, which mask() erases
                if banner.search(ln):
                    print(f'{rel};{i};{ln.strip()[:100]}')
            continue
        in_sig = set()
        struct_rng = [(m.start(1), m.end(1))
                      for m in re.finditer(r'struct\s+\w*\s*\{([^}]*)\}',
                                          src_m)]
        for names in sig_params(src_m):
            for nm, s, e in names:
                rows[(rel, nm, 'param')][0] += 1
                if len(rows[(rel, nm, 'param')][1]) < 4:
                    rows[(rel, nm, 'param')][1].append(
                        src_m.count('\n', 0, s) + 1)
                in_sig.add((s, e))
        # brace depth per char: global vs local
        depth, dmap = 0, []
        for ch in src_m:
            dmap.append(depth)
            depth += 1 if ch == '{' else (-1 if ch == '}' else 0)
        for m in R.IDENT.finditer(src_m):
            nm = m.group(0)
            if nm in KW or nm.isdigit():
                continue
            if m.start() and src_m[m.start() - 1].isdigit():
                continue  # integer-suffix u/U/l/L (e.g. 1u), not identifiers
            pos = m.start()
            line_head = src_m.rfind('\n', 0, pos) + 1
            line = src_m[line_head:]
            before = src_m[line_head:pos]
            if any(s <= pos < e for s, e in in_sig):
                continue  # already counted as param
            if any(s <= pos < e for s, e in struct_rng):
                rows[(rel, nm, 'member')][0] += 1
                if len(rows[(rel, nm, 'member')][1]) < 4:
                    rows[(rel, nm, 'member')][1].append(
                        src_m.count('\n', 0, pos) + 1)
                continue  # counted once, as member decl
            if re.match(r'^\s*#\s*define\s+\w*$', before):
                kind = 'macro'
            elif re.match(r'^\s*typedef\b', line) and not before.strip():
                kind = 'typedef'
            elif re.search(r'(?:\.|->)\s*$', before):
                continue  # member handled below
            elif re.match(r'^\s*(struct|union|enum)\s+$', before):
                kind = 'type'
            elif re.match(r'^[A-Za-z_][\w \t\*]*?\b' + re.escape(nm) +
                          r'\s*\(', line) and not before.strip()[:1].isspace(
                          ) and dmap[pos] == 0 and line.strip().startswith(nm):
                kind = 'func'          # definition: name at line start
            elif line[pos - line_head + len(nm):].lstrip().startswith('('):
                kind = 'call'
            elif dmap[pos] == 0 and (
                    re.match(r'^[\w \t\*]*(?:const\s+|static\s+)*[\w_]+\s*\*?\s*$',
                             before) or
                    re.search(r'[*\s,]' + re.escape(nm) + r'\s*(?:=|;|\[|,)',
                              line)):
                kind = 'global'
            elif re.match(r'^[\w \t\*]*[\w_]+\s*\*?\s*$', before) or re.search(
                    r'[,\s(]' + re.escape(nm) + r'\s*(?:=|;|\[|,)', line):
                kind = 'local'
            else:
                kind = 'use'
            key = (rel, nm, kind)
            rows[key][0] += 1
            if len(rows[key][1]) < 4:
                rows[key][1].append(src_m.count('\n', 0, pos) + 1)
        for m in MEMBER.finditer(src_m):
            rows[(rel, m.group(1), 'member')][0] += 1
            if len(rows[(rel, m.group(1), 'member')][1]) < 4:
                rows[(rel, m.group(1), 'member')][1].append(
                    src_m.count('\n', 0, m.start()) + 1)
    if not a.recon_only:
        if a.out:
            os.makedirs(os.path.dirname(a.out) or '.', exist_ok=True)
        out = sys.stdout if not a.out else open(a.out, 'w', encoding='utf-8')
        out.write('file;name;kind;count;decl_lines\n')
        for (f, nm, k), (c, dl) in sorted(rows.items()):
            out.write(f'{f};{nm};{k};{c};{":".join(map(str, dl))}\n')
        if a.out:
            out.close()
    if not a.recon_only:
        one = sum(c for (f, n, k), (c, dl) in rows.items() if len(n) == 1)
        print(f'# files: {nfiles}, identifiers: {len(rows)}, '
              f'1-char occurrences: {one}', file=sys.stderr)
    else:
        print(f'# files: {nfiles}', file=sys.stderr)


if __name__ == '__main__':
    main()
