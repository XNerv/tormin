"""inventory.py — one-pass identifier inventory + spec-banner recon cache.

Usage:
  python inventory.py ROOT --out build/c-readability/roundN/inventory.csv
  python inventory.py ROOT --recon-only [--recon-dir DIR]
  python inventory.py ROOT --new-round           # bootstrap the next round

Emits ONE aggregated row per (file, name, kind):
  file;name;kind;count;decl_lines;flags
Kinds (lexical heuristics — the audit re-checks per occurrence): macro,
typedef, type (struct/enum/union tag), func (definition OR prototype at
file scope), call, param, global, local, member (.x/->x uses AND
struct/union-body declarations, nested bodies included), use
(read of unknown role — a use is not an entity kind;
decisions.rows address the ENTITY via its decl site, kind is a review hint).
flags: 'placeholder' for the role-test pre-pointer — the regex lives ONLY
in the profile (placeholder_flags.regex); a flag is a POINTER for Phase 3,
never a verdict.
"""
import argparse
import collections
import os
import re
import shutil
import sys

sys.dont_write_bytecode = True   # keep the tree git-clean while running

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import audit_common as common

KW = set('''if else for while do switch return sizeof typedef struct union enum
const static extern volatile void int char short long unsigned signed float
double size_t uint8_t uint16_t uint32_t uint64_t bool _Bool _Atomic _Complex
goto break continue case default inline restrict NULL define include ifdef
ifndef endif pragma'''.split())
MEMBER = re.compile(r'(?:\.|->)\s*([A-Za-z_]\w*)')
# placeholder pre-flag regex: the PROFILE owns it (placeholder_flags.regex,
# loaded in main into PH_RE) — no copy here; a diverging duplicate silently
# under-flagged the bare buf/data shapes the audit doctrine depends on.
PH_RE = None        # compiled in main(); None = no profile = no pre-flags


def sig_params(src_m):
    """(start,end,[(name,span)]) of Allman/K&R function signatures."""
    out = []
    for m in re.finditer(r'([A-Za-z_]\w*)\s*\(([^{;()]*(?:\([^()]*\)'
                         r'[^{;()]*)*?)\s*\)\s*(?:\n\s*)?\{', src_m):
        if m.group(1) in KW:
            continue  # for/while/if are not signatures
        names = []
        for d in re.finditer(r'([A-Za-z_]\w*)\s*(?:\[[^\]]*\])?\s*(?:,|$|\))',
                             ' ' + m.group(2) + ')'):
            if d.group(1) not in KW:
                # minus 1: the sentinel space prepended to m.group(2)
                names.append((d.group(1), m.start(2) + d.start(1) - 1,
                              m.start(2) + d.end(1) - 1))
        out.append((names))
    return out


def csv_lines(rows):
    head = ['file;name;kind;count;decl_lines;flags']
    for (f, nm, k), (c, dl, _fl) in sorted(rows.items()):
        fl = ('placeholder' if PH_RE is not None and len(nm) >= 2 and
              PH_RE.match(nm) else '')
        head.append(f'{f};{nm};{k};{c};{":".join(map(str, dl))};{fl}')
    return head


def totals(rows):
    one = sum(c for (_f, n, _k), (c, _dl, _fl) in rows.items()
              if len(n) == 1)
    flagged = len({(f, n) for (f, n, _k) in rows
                   if PH_RE is not None and len(n) >= 2 and PH_RE.match(n)})
    return one, flagged


def collect(root, inc, excl_re, want_rows=True, want_recon=False):
    rows = collections.defaultdict(lambda: [0, [], ''])
    banners, libs, vectors = [], [], []
    banner_re = re.compile(r'(docs?/[^\s]+\.md|\b[\w.-]+\.md\b|torspec|'
                           r'RFC\s?\d|NIST|\bspec\b|\bMUST\b)')
    hexvec = re.compile(r'(0x[0-9a-fA-F]{2},\s*){6,}|"[0-9a-fA-F]{24,}"')
    nfiles = 0
    for path, rel in common.walk(root, inc, excl_re):
        src = common.load(path)
        src_m, _ = common.mask(src)
        LM = common.line_starts(src_m)
        nfiles += 1
        if want_recon:
            # RAW lines: banners live in comments, which mask() erases
            for i, ln in enumerate(common.lines_of(src), 1):
                # in comments, which mask() erases
                st = ln.strip()
                if banner_re.search(st):
                    banners.append(f'{rel};{i};{st[:100]}')
                if common.INCLUDE_DIR.match(st):
                    libs.append(f'{rel};{i};{st[:90]}')
            for i, ln in enumerate(src_m.splitlines(), 1):
                if hexvec.search(ln):
                    vectors.append(f'{rel};{i};{ln.strip()[:90]}')
            if not want_rows:
                continue
        if not want_rows:
            continue
        in_sig = set()
        # struct/union bodies, brace-counted so nested bodies are
        # complete (the old [^}]* regex stopped at the first nested '}'
        # and saw 'struct' only). Enum bodies are not members.
        struct_rng = []
        for _m in re.finditer(
                r'\b(?:struct|union)\s+\w*\s*\{|'
                r'\b(?:struct|union)\s*\{', src_m):
            _depth, _i = 1, _m.end()
            while _i < len(src_m) and _depth:
                _depth += 1 if src_m[_i] == '{' else (
                    -1 if src_m[_i] == '}' else 0)
                _i += 1
            if _depth == 0:
                struct_rng.append((_m.end(), _i - 1))
        for names in sig_params(src_m):
            for nm, s, e in names:
                rows[(rel, nm, 'param')][0] += 1
                if len(rows[(rel, nm, 'param')][1]) < 4:
                    rows[(rel, nm, 'param')][1].append(LM.lineno(s))
                in_sig.add((s, e))
        # brace depth per char: global vs local
        depth, dmap = 0, []
        for ch in src_m:
            dmap.append(depth)
            depth += 1 if ch == '{' else (-1 if ch == '}' else 0)
        for m in common.IDENT.finditer(src_m):
            nm = m.group(0)
            if nm in KW:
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
                    rows[(rel, nm, 'member')][1].append(LM.lineno(pos))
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
                          r'\s*\(', line) and dmap[pos] == 0:
                # file-scope identifier followed by '(' = definition or
                # prototype (Allman two-line or single-line with type)
                kind = 'func'
            elif line[pos - line_head + len(nm):].lstrip().startswith('('):
                kind = 'call'
            elif dmap[pos] == 0 and (
                    re.match(r'^[\w \t\*]*(?:const\s+|static\s+)*'
                             r'[\w_]+\s*\*?\s*$', before) or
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
                rows[key][1].append(LM.lineno(pos))
        for m in MEMBER.finditer(src_m):
            rows[(rel, m.group(1), 'member')][0] += 1
            if len(rows[(rel, m.group(1), 'member')][1]) < 4:
                rows[(rel, m.group(1), 'member')][1].append(LM.lineno(
                    m.start()))
    return rows, (banners, libs, vectors), nfiles


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('root')
    ap.add_argument('--out')
    ap.add_argument('--include', default=None)
    ap.add_argument('--profile', default=common.default_profile())
    ap.add_argument('--recon-only', action='store_true')
    ap.add_argument('--recon-dir')
    ap.add_argument('--new-round', action='store_true')
    a = ap.parse_args()
    global PH_RE
    prof = common.config(a.profile)      # bad profile, no run
    PH_RE = common.placeholder_re(prof)
    inc, excl_re = common.scope_cfg(prof, a.include)
    if inc != [x.strip() for x in (a.include or '').split(',') if x.strip()]:
        print(f'# profile scope: include={inc}', file=sys.stderr)

    if a.new_round:
        temp = prof['workspace']['tempdir']
        base = os.path.join(a.root, *temp.split('/'))
        prior = 0
        if os.path.isdir(base):
            for d in os.listdir(base):
                mm = re.fullmatch(r'round(\d+)', d)
                if mm:
                    prior = max(prior, int(mm.group(1)))
        rdir = os.path.join(base, f'round{prior + 1}')
        os.makedirs(os.path.join(rdir, 'recon'), exist_ok=True)
        rows, recon, nf = collect(a.root, inc, excl_re, want_recon=True)
        for kind, lines in zip(('banners', 'libs', 'vectors'), recon):
            with open(os.path.join(rdir, 'recon', kind + '.txt'), 'w',
                      encoding='utf-8') as fh:
                fh.write('\n'.join(lines) + '\n')
        with open(os.path.join(rdir, 'inventory.csv'), 'w',
                  encoding='utf-8') as fh:
            fh.write('\n'.join(csv_lines(rows)) + '\n')
        one, _flagged = totals(rows)
        if prior and os.path.isfile(os.path.join(base, f'round{prior}',
                                                 'decisions.csv')):
            shutil.copy(os.path.join(base, f'round{prior}', 'decisions.csv'),
                        os.path.join(rdir, 'decisions-previous.csv'))
            print(f'# joined prior decisions: round{prior}', file=sys.stderr)
        print(f'# new round: {rdir}  files={nf} identifiers={len(rows)} '
              f'1-char-occurrences={one}', file=sys.stderr)
        return

    if a.recon_only:
        _, (banners, libs, vectors), nf = collect(a.root, inc, excl_re,
                                                  want_rows=False,
                                                  want_recon=True)
        if a.recon_dir:
            os.makedirs(a.recon_dir, exist_ok=True)
            for kind, lines in zip(('banners', 'libs', 'vectors'),
                                   (banners, libs, vectors)):
                with open(os.path.join(a.recon_dir, kind + '.txt'), 'w',
                          encoding='utf-8') as fh:
                    fh.write('\n'.join(lines) + '\n')
            print(f'# recon -> {a.recon_dir} (files={nf})', file=sys.stderr)
        else:
            print('\n'.join(banners))
        return

    rows, _, nf = collect(a.root, inc, excl_re)
    if a.out:
        os.makedirs(os.path.dirname(a.out) or '.', exist_ok=True)
        with open(a.out, 'w', encoding='utf-8') as out:
            out.write('\n'.join(csv_lines(rows)) + '\n')
    else:
        print('\n'.join(csv_lines(rows)))
    one, flagged = totals(rows)
    print(f'# files: {nf}, identifiers: {len(rows)}, 1-char occurrences: '
          f'{one}, placeholder-flagged: {flagged}', file=sys.stderr)


if __name__ == '__main__':
    main()
