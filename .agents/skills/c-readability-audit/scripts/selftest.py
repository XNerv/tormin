"""selftest.py — the skill's own regression harness. Run at Phase 1.

Usage: python selftest.py            # exit 0 all green, 1 lists failures

Tests the MECHANICAL contract only (the judgment is Phase 3 of the run):
mask correctness (token-level, not char-level), include-path blanking,
transactionality, lexical scope collisions, expect gates (per-rule AND
tree-wide), wildcard fan-out, residue, chained-rename closure and unmapped
diffs (git scratch), comment/string byte-identity, member renames (decl +
accesses, member-domain collisions), comma-delimited ledgers, new-round
bootstrap, profile contract (keys, regex ownership, exclude authority), BOM
round-trip, python house style (the tooling checks itself: t18). Scratch
lives under build/c-readability/selftest-tmp (git-ignored). NOTE: never
hand this directory's files to a C formatter — clang-format on .py
mangles it (see verification.md pitfall list).
"""
import os
import shutil
import subprocess
import sys

sys.dont_write_bytecode = True   # keep the tree git-clean while running

HERE = os.path.dirname(os.path.abspath(__file__))
SCRATCH = os.path.join(HERE, '..', '..', '..', '..', 'build',
                       'c-readability', 'selftest-tmp')
sys.path.insert(0, HERE)
import audit_common as common

FAILS = []


def check(name, cond):
    print(('PASS ' if cond else 'FAIL ') + name)
    if not cond:
        FAILS.append(name)


def run(script, *args):
    p = subprocess.run([sys.executable, '-B', os.path.join(HERE, script),
                        *args], capture_output=True, text=True)
    return p.returncode, p.stdout + p.stderr


def mkfile(rel, text):
    p = os.path.join(SCRATCH, *rel.split('/'))
    os.makedirs(os.path.dirname(p), exist_ok=True)
    with open(p, 'w', encoding='utf-8', newline='') as fh:
        fh.write(text)
    return p


def main():
    shutil.rmtree(SCRATCH, ignore_errors=True)
    os.makedirs(SCRATCH, exist_ok=True)
    # scope profile matching the fixture layout (the real profile's include
    # is sources/include/tests/tools and would filter the scratch away).
    # It carries the FULL machine contract (config REQUIRED keys): scripts
    # abort on a partial profile, so the fixture must be a complete one.
    PROF = mkfile('r/scope.json',
                  '{"scope": {"include": ["src", "d", "w", "m"], '
                  '"exclude": ["build*"]}, '
                  '"workspace": {"tempdir": "build/c-readability"}, '
                  '"placeholder_flags": {"regex": '
                  '"^(buf|buf2|data|data2|tmp|tmp2|val|ret|res|result|'
                  'temp|flag|dummy)$"}}')

    # t1: mask contract
    s = ('#include <stdio.h>\n'
         'int h = 2; /* h in comment */\n'
         'const char *m = "h string h";\n'
         'int f(void) { return h; }\n')
    m, mc = common.mask(s)
    check('t1a length-preserving', len(m) == len(s))
    check('t1b idempotent', common.mask(m)[0] == m)
    check('t1c include path blanked', 'stdio' not in m and '<' not in m)
    check('t1d comment blanked, code h kept',
          len([x for x in common.IDENT.findall(m) if x == 'h']) == 2)
          # not chars: 'char' also contains an h
    check('t1e string interior blanked', 'string' not in m)

    # t2: token stream — reflow-proof, literal-stable
    ta = common.tokens('int x=1;\nchar*s="abc";\n')
    tb = common.tokens('  int   x  =  1 ;\n\n char * s = "abc" ;\n')
    check('t2a whitespace reflow neutral', ta == tb)
    check('t2b literal edit diverges',
          common.tokens('char*s="abc";') != common.tokens('char*s="abd";'))

    # t3: transactionality — collisions keep every file byte-intact
    mkfile('src/a.c', 'static int pos;\n'
           'int foo (int n)\n{\n    int i = 0, p = n;\n'
           '    while (i < p) i++;\n    pos += i;\n    return p;\n}\n')
    mkfile('src/b.c', 'int foo (int n);\n'
           'int bar (void) { int cur = 0; return foo(cur); }\n')
    fa = os.path.join(SCRATCH, 'src', 'a.c')
    fb = os.path.join(SCRATCH, 'src', 'b.c')
    before = common.load(fa), common.load(fb)
    mkfile('r/collide.csv',
           'file;name;kind;verdict;new;citation;scope\n'
           'src/a.c;p;use;rename;pos;c\n'
           'src/b.c;cur;use;rename;foo;taken elsewhere\n')
    rc, o = run('apply_renames.py', os.path.join(SCRATCH, 'r/collide.csv'),
                SCRATCH)
    check('t3a exit != 0', rc != 0)
    check('t3b all files byte-intact',
          (common.load(fa), common.load(fb)) == before)

    # t4: collisions are lexical, not whole-file
    mkfile('src/q.c', 'int fn (void) { int q = 1; return q; }\n'
           'int other (void) { int cur = 2; return cur; }\n')
    mkfile('r/scope.csv',
           'file;name;kind;verdict;new;citation;scope\n'
           'src/q.c;q;use;rename;cur;no clash in this func\n')
    rc, o = run('apply_renames.py', os.path.join(SCRATCH, 'r/scope.csv'),
                SCRATCH)
    check('t4a cross-function name does not block',
          rc == 0 and 'int cur = 1;' in common.load(os.path.join(
              SCRATCH, 'src/q.c')))
    mkfile('src/q.c', 'int fn (void) { int q2 = 0, cur = 1; return cur+q2; }\n')
    mkfile('r/scope2.csv',
           'file;name;kind;verdict;new;citation;scope\n'
           'src/q.c;cur;use;rename;q2;clash q2 is alive in fn\n')
    rc, o = run('apply_renames.py', os.path.join(SCRATCH, 'r/scope2.csv'),
                SCRATCH)
    check('t4b same-function clash blocks', rc != 0 and 'collision' in o)

    # t5: expect-count gate + wildcard fan-out
    mkfile('src/c.c', 'int main(void){ return foo(1); }\n')
    mkfile('src/a.c', 'static int pos;\n'
           'int foo (int n)\n{\n    int i = 0, p = n;\n'
           '    while (i < p) i++;\n    pos += i;\n    return p;\n}\n')
    mkfile('src/b.c', 'int foo (int n);\n'
           'int bar (void) { int cur = 0; return foo(cur); }\n')
    mkfile('r/wild.csv',
           'file;name;kind;verdict;new;citation;scope;expect\n'
           '*;foo;func;rename;baz;public rename;file;4\n')
    rc, o = run('apply_renames.py', os.path.join(SCRATCH, 'r/wild.csv'),
                SCRATCH, '--profile', PROF)
    check('t5a wildcard fans out (expect=4 sum)',
          rc == 0 and 'baz' in common.load(os.path.join(SCRATCH, 'src/c.c'))
          and 'baz' in common.load(fa))
    a_before = common.load(fa)
    rc, o = run('apply_renames.py', os.path.join(SCRATCH, 'r/wild.csv'),
                SCRATCH, '--profile', PROF)   # now 4 renamed -> tot 0 vs 4
    check('t5b wildcard expect mismatch aborts without partial writes',
          rc != 0 and 'mismatch' in o and common.load(fa) == a_before)

    # t6: residue mode (git-free)
    mkfile('r/one.csv',
           'file;name;kind;verdict;new;citation;scope\n'
           'src/c.c;baz;func;rename;qux;next pass;file\n')
    rc, o = run('token_check.py', os.path.join(SCRATCH, 'r/one.csv'),
                SCRATCH, '--residue', '--profile', PROF)
    check('t6a residue detected before apply', rc != 0 and 'RESIDUE' in o)
    run('apply_renames.py', os.path.join(SCRATCH, 'r/one.csv'), SCRATCH,
        '--profile', PROF)
    rc, o = run('token_check.py', os.path.join(SCRATCH, 'r/one.csv'),
                SCRATCH, '--residue', '--profile', PROF)
    check('t6b residue zero after apply', rc == 0 and 'problems: 0' in o)

    # t7: new-round bootstrap
    rc, o = run('inventory.py', SCRATCH, '--new-round', '--profile', PROF)
    r1 = os.path.join(SCRATCH, 'build', 'c-readability', 'round1')
    check('t7a round dir + artifacts',
          rc == 0 and os.path.isfile(os.path.join(r1, 'inventory.csv'))
          and os.path.isfile(os.path.join(r1, 'recon', 'banners.txt'))
          and os.path.isfile(os.path.join(r1, 'recon', 'libs.txt')))

    # t8: malformed profile aborts before any analysis
    mkfile('r/bad.json', '{"scope": {"include": ["a"]}, "K": 1, "K": 2}')
    rc, o = run('inventory.py', SCRATCH, '--profile',
                os.path.join(SCRATCH, 'r/bad.json'))
    check('t8 duplicate-key profile aborts',
          rc != 0 and 'DUPLICATE KEYS' in o.upper())

    # t9: disjoint ranges of one name + signature-param exemption
    mkfile('src/f.c',
           'int fa (void) { int v = 1; return v; }\n'
           'int fb (void) { int v = 2; return v; }\n'
           'int fc (int body) { return body; }\n'
           'int fn (void) { int q = 1; return q; }\n')
    mkfile('r/range.csv',
           'file;name;kind;verdict;new;citation;range\n'
           'src/f.c;v;use;rename;x9;entity A;1-1\n'
           'src/f.c;v;use;rename;y9;entity B;2-2\n'
           'src/f.c;q;use;rename;body;sig-param exempt;4-4\n')
    rc, o = run('apply_renames.py', os.path.join(SCRATCH, 'r/range.csv'),
                SCRATCH, '--profile', PROF)
    t = common.load(os.path.join(SCRATCH, 'src/f.c'))
    check('t9 disjoint ranges + sig-param exempt',
          rc == 0 and 'int x9 = 1' in t and 'int y9 = 2' in t and
          'int body = 1' in t and 'fc (int body)' in t)

    # t10: member rename touches accesses AND declarations; a local of the
    # same new name does NOT block (different namespace); a member clash does
    mkfile('m/m.c',
           'struct pt { int x, y; };\n'
           'int use (void) { struct pt p; int x = 1; p.x = x; p.y = 2;\n'
           '    return p.x + p.y + x; }\n')
    mkfile('r/mem.csv',
           'file;name;kind;verdict;new;citation;scope\n'
           'm/m.c;x;member;rename;col;no local clash needed;file\n')
    rc, o = run('apply_renames.py', os.path.join(SCRATCH, 'r/mem.csv'),
                SCRATCH, '--profile', PROF)
    t = common.load(os.path.join(SCRATCH, 'm/m.c'))
    check('t10a member decl+access renamed, locals untouched',
          rc == 0 and 'int col, y;' in t and 'p.col = x;' in t and
          'int x = 1;' in t and 'return p.col + p.y + x;' in t)
    mkfile('r/mem2.csv',
           'file;name;kind;verdict;new;citation;scope\n'
           'm/m.c;y;member;rename;col;clashes with member col now;file\n')
    rc, o = run('apply_renames.py', os.path.join(SCRATCH, 'r/mem2.csv'),
                SCRATCH, '--profile', PROF)
    check('t10b member-vs-member clash blocks', rc != 0 and 'collision' in o)

    # t11: token_check diff mode with git history + chained renames
    # (j->off this round, off->offset next: both CSVs together must close)
    repo = os.path.join(SCRATCH, 'gitrepo')
    mkfile('gitrepo/src/n.c', 'int main(void) { int j = 0; j++; return j; }\n')
    env = dict(os.environ, GIT_AUTHOR_NAME='t', GIT_AUTHOR_EMAIL='t@t',
               GIT_COMMITTER_NAME='t', GIT_COMMITTER_EMAIL='t@t')
    for cmd in (['git', 'init', '-q', '.'], ['git', 'add', '.'],
                ['git', 'commit', '-q', '-m', 'base']):
        subprocess.run(cmd, cwd=repo, env=env, capture_output=True)
    mkfile('r/chain1.csv',
           'file;name;kind;verdict;new;citation;scope\n'
           'src/n.c;j;use;rename;off;first hop;file\n')
    mkfile('r/chain2.csv',
           'file;name;kind;verdict;new;citation;scope\n'
           'src/n.c;off;use;rename;offset;second hop;file\n')
    run('apply_renames.py', os.path.join(SCRATCH, 'r/chain1.csv'), repo,
        '--profile', PROF)
    run('apply_renames.py', os.path.join(SCRATCH, 'r/chain2.csv'), repo,
        '--profile', PROF)
    rc, o = run('token_check.py', os.path.join(SCRATCH, 'r/chain1.csv'),
                os.path.join(SCRATCH, 'r/chain2.csv'), repo)
    check('t11a chained renames close transitively',
          rc == 0 and 'problems: 0' in o)
    # an unmapped extra identifier must be caught
    with open(os.path.join(repo, 'src', 'n.c'), 'a', encoding='utf-8') as fh:
        fh.write('int helper(void){ return 1; }\n')
    rc, o = run('token_check.py', os.path.join(SCRATCH, 'r/chain1.csv'),
                os.path.join(SCRATCH, 'r/chain2.csv'), repo)
    check('t11b unmapped token change is illegal',
          rc != 0 and ('NON-RENAMES' in o or 'ILLEGAL' in o))

    # t12: apply keeps comments and strings byte-identical (core doctrine,
    # never asserted end-to-end until now)
    mkfile('src/k.c', '/* v in comment */\nchar *s = "v in string";\n'
           'int v (void) { return 0; }\n')
    mkfile('r/k.csv',
           'file;name;kind;verdict;new;citation;scope\n'
           'src/k.c;v;func;rename;val;code only;file\n')
    rc, o = run('apply_renames.py', os.path.join(SCRATCH, 'r/k.csv'),
                SCRATCH, '--profile', PROF)
    t = common.load(os.path.join(SCRATCH, 'src/k.c'))
    check('t12 comments/strings untouched, code renamed',
          rc == 0 and '/* v in comment */' in t and '"v in string"' in t
          and 'int val (void)' in t)

    # t13: per-rule expect gate (non-wildcard branch) + t14 comma CSVs +
    # the plain-name-never-matches-a-member shield
    mkfile('src/l.c', 'struct o { int p; };\n'
           'int fn (void) { struct o s; int p = 1; s.p = p;'
           ' return p + s.p; }\n')
    mkfile('r/l.csv',
           'file,name,kind,verdict,new,citation,scope,expect\n'
           'src/l.c,p,use,rename,q9,comma csv;expect lies,func,99\n')
    rc, o = run('apply_renames.py', os.path.join(SCRATCH, 'r/l.csv'),
                SCRATCH, '--profile', PROF)
    check('t13a comma-delimited CSV parses, expect mismatch blocks',
          rc != 0 and 'count mismatch' in o)
    mkfile('r/l2.csv',
           'file;name;kind;verdict;new;citation;scope\n'
           'src/l.c;p;use;rename;q9;locals only;func\n')
    rc, o = run('apply_renames.py', os.path.join(SCRATCH, 'r/l2.csv'),
                SCRATCH, '--profile', PROF)
    t = common.load(os.path.join(SCRATCH, 'src/l.c'))
    check('t13b plain rename never bites .p member',
          rc == 0 and 'int q9 = 1' in t and 's.p = q9' in t and
          'struct o { int p; };' in t)

    # t14: placeholder flags come from the PROFILE regex (a hard copy used
    # to diverge and silently under-flagged the bare buf/data shapes that
    # the Phase-3 mocknet-data doctrine leans on)
    mkfile('src/ph.c', 'int f (void)\n{\n    char *buf[4];\n'
           '    char *data[8];\n    return buf[0] + data[0];\n}\n')
    rc, o = run('inventory.py', SCRATCH, '--profile', PROF)
    prows = [ln for ln in o.splitlines()
             if ';buf;' in ln or ';data;' in ln]
    check('t14 profile regex flags bare buf/data',
          rc == 0 and len(prows) >= 2 and
          all(ln.endswith('placeholder') for ln in prows))

    # t15: the profile is the machine authority — partial or absent: abort
    mkfile('r/short.json',
           '{"scope": {"include": ["src"], "exclude": []}}')
    rc, o = run('inventory.py', SCRATCH, '--profile',
                os.path.join(SCRATCH, 'r/short.json'))
    check('t15a missing profile key aborts before analysis',
          rc != 0 and 'MISSING KEY' in o.upper())
    rc, o = run('apply_renames.py', os.path.join(SCRATCH, 'r/l2.csv'),
                SCRATCH, '--profile', os.path.join(SCRATCH, 'r/none.json'))
    check('t15b absent profile file aborts (no dual defaults)',
          rc != 0 and 'PROFILE NOT FOUND' in o.upper())

    # t16: scope skips are profile-driven — nothing about docs is baked in
    mkfile('docs/x.c', 'int docvar = 1;\n')
    mkfile('r/docsin.json',
           '{"scope": {"include": ["docs"], "exclude": []}, '
           '"workspace": {"tempdir": "build/c-readability"}, '
           '"placeholder_flags": {"regex": "^(zzz)$"}}')
    rc, o = run('inventory.py', SCRATCH, '--profile',
                os.path.join(SCRATCH, 'r/docsin.json'))
    check('t16a docs walkable when the profile does not exclude it',
          rc == 0 and 'docvar' in o)
    mkfile('r/docsout.json',
           '{"scope": {"include": ["docs"], "exclude": ["docs"]}, '
           '"workspace": {"tempdir": "build/c-readability"}, '
           '"placeholder_flags": {"regex": "^(zzz)$"}}')
    rc, o = run('inventory.py', SCRATCH, '--profile',
                os.path.join(SCRATCH, 'r/docsout.json'))
    check('t16b the exclude list (not the code) governs',
          rc == 0 and 'docvar' not in o)

    # t17: a BOM'd source survives apply in its own encoding (no diff noise)
    p17 = mkfile('src/bom.c', 'int f (void) { int zz = 1; return zz; }\n')
    with open(p17, 'rb') as fh:
        raw17 = fh.read()
    with open(p17, 'wb') as fh:
        fh.write(b'\xef\xbb\xbf' + raw17)
    mkfile('r/bom.csv', 'file;name;kind;verdict;new;citation;scope\n'
           'src/bom.c;zz;use;rename;qq;bom roundtrip;func\n')
    rc, o = run('apply_renames.py', os.path.join(SCRATCH, 'r/bom.csv'),
                SCRATCH, '--profile', PROF)
    with open(p17, 'rb') as fh:
        head17 = fh.read(3)
    check('t17 utf-8 BOM preserved by the writer',
          rc == 0 and head17 == b'\xef\xbb\xbf' and 'qq' in common.load(p17))

    # t18 python_house_style: the tooling obeys its own doctrine —
    # style holds by assertion, not discipline. Fully dynamic: the file
    # LIST comes from the directory (a new script is covered with no edit
    # here), and library-vs-script is decided STRUCTURALLY by the __main__
    # guard, never by a name list; the shared module's own name is
    # likewise derived, not hardcoded. Rules: header docstring
    # 'name.py <emdash> role'; every executable script carries the bridge
    # (import the one library module as `common`); <=80 cols, no tabs
    # /trailing ws, final newline.
    bad_head, bad_bridge, bad_wrap = [], [], []
    names = sorted(x for x in os.listdir(HERE) if x.endswith('.py'))
    texts = {nm: common.load(os.path.join(HERE, nm)) for nm in names}
    libs = {nm[:-3] for nm in names
            if "__name__ == '__main__'" not in texts[nm]}
    if len(libs) != 1:
        bad_bridge.append('library-count=' + str(len(libs)))
    bridge = sorted(libs)[0] if libs else 'audit_common'  # fallback
    for nm in names:
        text = texts[nm]
        ls = text.splitlines()
        if not ls[0].startswith('"""' + nm + ' \u2014 '):
            bad_head.append(nm)
        if (not text.endswith('\n')
                or any(len(l) > 80 or '\t' in l or l != l.rstrip()
                       for l in ls)):
            bad_wrap.append(nm)
        if nm[:-3] in libs:
            # real imports are lines; the docstring may MENTION the module
            if any(l.startswith(('import ' + bridge, 'from ' + bridge))
                   for l in ls):
                bad_bridge.append(nm)   # library must not import itself
            continue
        if ('sys.dont_write_bytecode = True' not in text
                or 'sys.path.insert(0,' not in text
                or not any(l.startswith('import ' + bridge + ' as common')
                           for l in ls)):
            bad_bridge.append(nm)
    t18bad = sorted(set(bad_head + bad_bridge + bad_wrap))
    check('t18 python_house_style (header/bridge/80col/eof)'
          + ('' if not t18bad else ' offenders=' + ','.join(t18bad)),
          not t18bad)

    print('-' * 50)
    msg = 'SELFTEST GREEN' if not FAILS else 'SELFTEST FAILED: ' + '; '.join(
        FAILS)
    print(msg)
    sys.exit(1 if FAILS else 0)


if __name__ == '__main__':
    main()
