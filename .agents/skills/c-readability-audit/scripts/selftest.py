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
lives under <skill>/build/c-readability/selftest-tmp - ONE level
up from scripts/ (the script's own directory), never a fixed 4x
'..' to a presumed repo root: a copied skill writes inside its own
copy, whatever depth it sits at (git-ignored). NOTE: never
hand this directory's files to a C formatter — clang-format on .py
mangles it (see verification.md pitfall list).
"""
import os
import shutil
import subprocess
import sys

sys.dont_write_bytecode = True   # keep the tree git-clean while running

HERE = os.path.dirname(os.path.abspath(__file__))
SCRATCH = os.path.normpath(os.path.join(
    HERE, '..', 'build', 'c-readability', 'selftest-tmp'))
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
           'src/a.c;p;use;rename;pos;c;func\n'
           'src/b.c;cur;use;rename;foo;taken elsewhere;func\n')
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
           'src/q.c;q;use;rename;cur;no clash in this func;func\n')
    rc, o = run('apply_renames.py', os.path.join(SCRATCH, 'r/scope.csv'),
                SCRATCH)
    check('t4a cross-function name does not block',
          rc == 0 and 'int cur = 1;' in common.load(os.path.join(
              SCRATCH, 'src/q.c')))
    mkfile('src/q.c', 'int fn (void) { int q2 = 0, cur = 1; return cur+q2; }\n')
    mkfile('r/scope2.csv',
           'file;name;kind;verdict;new;citation;scope\n'
           'src/q.c;cur;use;rename;q2;clash q2 is alive in fn;func\n')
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

    # t19 disjointness gate: a malformed ledger claiming one position for
    # two rules (twin local+use rows) must ABORT the file, never splice
    # twice - the round1 production byte-swallow bug (free(cons) became
    # free(doc; because the second edit sliced already-edited text).
    p19 = mkfile('src/twin.c',
                 'int f (void)\n{\n    char cons[4];\n    use(cons);\n'
                 '    return cons[0];\n}\n')
    mkfile('r/twin.csv', 'file;name;kind;verdict;new;citation;scope;range\n'
           'src/twin.c;cons;local;rename;doc;a;func;1-9\n'
           'src/twin.c;cons;use;rename;doc;b;func;1-9\n')
    rc19, o19 = run('apply_renames.py', os.path.join(SCRATCH, 'r/twin.csv'),
                    SCRATCH, '--profile', PROF)
    kept19 = 'cons' in common.load(p19) and 'doc' not in common.load(p19)
    check('t19 duplicate positions abort the file (no byte swallow)',
          rc19 == 1 and 'claimed twice' in o19 and kept19)

    # t20 struct-body doctrine: a plain rule must never rename the bare
    # member declaration inside a struct body while leaving '.name'
    # consumers - that mismatch breaks compilation (round1 production:
    # tm_hsstream.rx decl grabbed by the rx;local row).
    p20 = mkfile('src/sbody.c',
                 'int f (void)\n{\n    struct s {\n        int zz;\n'
                 '    } v;\n    v.zz = 1;\n    int zz = 0;\n    zz++;\n'
                 '    v.zz = zz;\n    return zz;\n}\n')
    mkfile('r/sbody.csv',
           'file;name;kind;verdict;new;citation;scope\n'
           'src/sbody.c;zz;local;rename;qq;byte counter;func\n')
    rc20, _o20 = run('apply_renames.py',
                     os.path.join(SCRATCH, 'r/sbody.csv'), SCRATCH,
                     '--profile', PROF)
    t20 = common.load(p20)
    check('t20 plain rule spares struct-body decls and .name uses',
          rc20 == 0 and 'int qq = 0;' in t20 and 'int zz;' in t20
          and 'v.zz = qq;' in t20)

    # t21 comparison-vs-member: 'n > zz' is NOT a member access. The
    # round1 production bug MEM = [.>] matched '>' alone and corrupted
    # every 'x > name' consumer of a starred member; the token diff
    # cannot see it (same old->new pair) - only the compiler did.
    p21 = mkfile('src/cmp.c',
                 'struct T {\n    int zz;\n};\nint f (struct T * t)\n'
                 '{\n    int n = 0, zz = 1;\n    if (n > zz)\n'
                 '        zz++;\n    t->zz = zz;\n    return zz;\n}\n')
    mkfile('r/cmp.csv', 'file;name;kind;verdict;new;citation\n'
           'src/cmp.c;zz;member;rename;qq;member rule test\n')
    rc21, _o21 = run('apply_renames.py',
                     os.path.join(SCRATCH, 'r/cmp.csv'), SCRATCH,
                     '--profile', PROF)
    t21 = common.load(p21)
    check('t21 bare > is not member access (comparison survives)',
          rc21 == 0 and 'n > zz' in t21 and 't->qq' in t21
          and '    int qq;' in t21 and 'return zz;' in t21)

    # t22 --recount: expect := engine truth, no manual count hunts.
    mkfile('g/z.c', 'int f (void)\n{\n    int zz = 0;\n'
                 '    zz++;\n    return zz;\n}\n')
    mkfile('r/rc.csv', 'file;name;kind;verdict;new;citation;scope;'
           'range;expect\n'
           'g/z.c;zz;local;rename;qq;count promise;func;;99\n')
    rc, o = run('apply_renames.py', os.path.join(SCRATCH, 'r/rc.csv'),
                SCRATCH, '--recount', '--profile', PROF)
    rr22, _d = common.read_decisions(os.path.join(SCRATCH, 'r/rc.csv'))
    rc, o = run('apply_renames.py', os.path.join(SCRATCH, 'r/rc.csv'),
                SCRATCH, '--dry', '--profile', PROF)
    check('t22 --recount rewrites expect to the engine truth',
          rc == 0 and rr22 and rr22[0].get('expect') == '3')

    # t23 --close-residue: unclaimed code positions get a stateless
    # file-domain row (original demoted); a second run adds nothing.
    mkfile('h/gap.c', 'int f (void)\n{\n    int zz = 0;\n'
                 '    zz++;\n    return zz;\n}\nint filler (void)\n'
                 '{\n    return 7;\n}\nint g (void)\n'
                 '{\n    return zz + zz;\n}\n\n\n')
    mkfile('r/gap.csv', 'file;name;kind;verdict;new;citation;scope;'
           'range;expect\n'
           'h/gap.c;zz;local;rename;qq;counters;func;;3\n')
    rc, o = run('apply_renames.py', os.path.join(SCRATCH, 'r/gap.csv'),
                SCRATCH, '--close-residue', '--profile', PROF)
    rr23, _d = common.read_decisions(os.path.join(SCRATCH, 'r/gap.csv'))
    added23 = [r for r in rr23 if 'close-residue' in str(r)]
    demoted = [r for r in rr23 if r.get('name') == 'zz' and
               r.get('verdict') == 'follow']
    rc, o = run('apply_renames.py', os.path.join(SCRATCH, 'r/gap.csv'),
                SCRATCH, '--profile', PROF)
    t23 = common.load(os.path.join(SCRATCH, 'h', 'gap.c'))
    rc2, o2 = run('token_check.py', os.path.join(SCRATCH, 'r/gap.csv'),
                  SCRATCH, '--residue', '--profile', PROF)
    rc3, o3 = run('apply_renames.py', os.path.join(SCRATCH, 'r/gap.csv'),
                  SCRATCH, '--close-residue', '--profile', PROF)
    check('t23 --close-residue covers gaps, idempotent, residue 0',
          rc == 0 and added23 and demoted and 'return qq + qq;' in t23
          and 'residue problems: 0' in o2 and '0 rows added' in o3)

    # t24 ledgers are real CSV: a quoted citation may hold the
    # delimiter; a field-count break is a NAMED error with line number.
    mkfile('r/semi.csv',
           'file;name;kind;verdict;new;citation;scope\n'
           'g/z.c;qq;use;keep;;"held, split-proof";file\n')
    rc, o = run('apply_renames.py', os.path.join(SCRATCH, 'r/semi.csv'),
                SCRATCH, '--dry', '--profile', PROF)
    rows24, _d = common.read_decisions(os.path.join(SCRATCH, 'r/semi.csv'))
    ok24 = (rc == 0 and len(rows24) == 1 and
            'held' in rows24[0].get('citation', ''))
    mkfile('r/bad.csv', 'file;name;kind\nx.c;zz;local;EXTRA\n')
    rc, o = run('apply_renames.py', os.path.join(SCRATCH, 'r/bad.csv'),
                SCRATCH, '--dry', '--profile', PROF)
    check('t24 quoted citations parse; field drift is named',
          ok24 and rc == 1 and 'LEDGER ERROR' in o and 'line 2' in o)

    # t25 positional proof: a fabricated same-pair wrong-position edit
    # (the round1 MEM [.>] shape) is invisible to pair mode and
    # obvious to --positional.
    mkfile('gitrepo/src/p.c',
           'int f (void)\n{\n    struct T {\n        int zz;\n'
           '    } t;\n    int n = 0, zz = 3;\n    t.zz = zz;\n'
           '    if (n > zz)\n        n = 1;\n    return n + t.zz;\n}\n')
    env25 = dict(os.environ, GIT_AUTHOR_NAME='t', GIT_AUTHOR_EMAIL='t@t',
                 GIT_COMMITTER_NAME='t', GIT_COMMITTER_EMAIL='t@t')
    for cmd in (['git', 'add', '.'], ['git', 'commit', '-q', '-m', 'p']):
        subprocess.run(cmd, cwd=os.path.join(SCRATCH, 'gitrepo'),
                       env=env25, capture_output=True)
    mkfile('r/pos.csv', 'file;name;kind;verdict;new;citation\n'
           'src/p.c;zz;member;rename;qq;member rule\n')
    repo25 = os.path.join(SCRATCH, 'gitrepo')
    rc, o = run('apply_renames.py', os.path.join(SCRATCH, 'r/pos.csv'),
                repo25, '--profile', PROF)
    p25 = os.path.join(repo25, 'src', 'p.c')
    txt25 = common.load(p25).replace('n > zz', 'n > qq')
    with open(p25, 'w', encoding='utf-8', newline='') as fh:
        fh.write(txt25)
    csv25 = os.path.join(SCRATCH, 'r', 'pos.csv')
    rcA, oA = run('token_check.py', csv25, repo25, '--profile', PROF)
    rcB, oB = run('token_check.py', csv25, repo25, '--positional',
                  '--profile', PROF)
    check('t25 positional catches what pair mode cannot see',
          rcA == 0 and rcB == 1 and 'UNJUSTIFIED' in oB)

    # t26 preflight: one unopenable target aborts the WHOLE write
    # phase; no file gets written (mixed trees are the round1 scar).
    mkfile('k/a.c', 'int a (void)\n{\n    int aa = 1;\n    return aa;\n}\n')
    mkfile('k/b.c', 'int b (void)\n{\n    int aa = 2;\n    return aa;\n}\n')
    mkfile('r/pf.csv', 'file;name;kind;verdict;new;citation;scope\n'
           'k/a.c;aa;local;rename;bb;x;func\n'
           'k/b.c;aa;local;rename;bb;x;func\n')
    import stat as stat26
    pb = os.path.join(SCRATCH, 'k', 'b.c')
    os.chmod(pb, stat26.S_IREAD)
    rc, o = run('apply_renames.py', os.path.join(SCRATCH, 'r/pf.csv'),
                SCRATCH, '--profile', PROF)
    os.chmod(pb, stat26.S_IWRITE | stat26.S_IREAD)
    ka = common.load(os.path.join(SCRATCH, 'k', 'a.c'))
    check('t26 preflight abort leaves every file byte-intact',
          rc == 1 and 'preflight' in o and 'int aa' in ka)

    # t27 merge_ledgers: supersede + twin absorb, official tool.
    mkfile('mr/src/w.c', 'int f (void)\n{\n    int ww = 0;\n'
                 '    ww++;\n    return ww;\n}\n')
    mkfile('mr/decisionsW.csv',
           'file;name;kind;verdict;new;citation;scope\n'
           'src/w.c;ww;local;rename;xx;worker;func\n'
           'src/w.c;ww;use;follow;xx;sibling;func\n')
    mkfile('mr/decisions_fix_z.csv',
           'file;name;kind;verdict;new;citation;scope\n'
           'src/w.c;ww;local;rename;yy;ROOT repair;func\n')
    rc, o = run('merge_ledgers.py', os.path.join(SCRATCH, 'mr'))
    merged27, _d = common.read_decisions(os.path.join(SCRATCH, 'mr',
                                                   'decisions.csv'))
    ren27 = [r for r in merged27 if r.get('verdict') == 'rename' and
             r.get('file') == 'src/w.c' and r.get('new') == 'yy']
    rcf, of = run('apply_renames.py', os.path.join(SCRATCH, 'mr',
                    'decisions.csv'), os.path.join(SCRATCH, 'mr'),
                  '--dry', '--profile', PROF)
    check('t27 merge_ledgers supersedes and absorbs twins',
          len(ren27) == 1 and rcf == 0)

    # t28 diff_ledgers: the double-blind worksheet counts.
    mkfile('db/A.csv', 'file;name;kind;verdict;new;citation\n'
           'src/w.c;ww;local;rename;xx;a\n'
           'src/w.c;ab;local;rename;cd;only-a\n')
    mkfile('db/B.csv', 'file;name;kind;verdict;new;citation\n'
           'src/w.c;ww;local;rename;zz2;b\n'
           'src/w.c;cd;local;rename;ef;only-b\n')
    rc, o = run('diff_ledgers.py', os.path.join(SCRATCH, 'db', 'A.csv'),
                os.path.join(SCRATCH, 'db', 'B.csv'))
    check('t28 diff_ledgers classifies agree/clash/only',
          'clash=1' in o and 'only-A=1' in o and 'only-B=1' in o)


    # t29 scratch stays inside this skill's own copy (READ-8): one
    # level up from scripts/, never a fixed 4x '..' to a repo root.
    check('t29 scratch is inside the skill directory',
          os.path.abspath(SCRATCH).startswith(
              os.path.dirname(HERE) + os.sep))

    # t30 CRLF survives load() (READ-2): universal newlines used to
    # silently convert CRLF -> LF, then save() wrote LF back.
    p30 = mkfile('src/crlf.c', 'int f (void) { int zz = 1;\r\n'
                 '    return zz;\r\n}\n')
    check('t30 load preserves CRLF byte-for-byte',
          common.load(p30).count('\r\n') == 2)

    # t31 short rows are named errors, not zip-truncation (READ-3).
    mkfile('r/shortrow.csv', 'file;name;kind;verdict\n'
           'src/crlf.c;zz;use\n')
    rc, o = run('apply_renames.py', os.path.join(SCRATCH, 'r/shortrow.csv'),
                SCRATCH, '--dry', '--profile', PROF)
    check('t31 short ledger row aborts with LEDGER ERROR',
          rc != 0 and 'LEDGER ERROR' in o and 'line 2' in o)

    # t32 merge refuses an empty input set (READ-4): neither a bare
    # empty dir nor a decisions-previous.csv-only dir may produce a
    # 1-byte decisions.csv with exit 0.
    os.makedirs(os.path.join(SCRATCH, 'empty_merge'), exist_ok=True)
    rc, o = run('merge_ledgers.py', os.path.join(SCRATCH, 'empty_merge'))
    mkfile('mrprev/decisions-previous.csv',
           'file;name;kind;verdict;new;citation\n'
           'src/w.c;ww;local;rename;xx;prior\n')
    rc2, o2 = run('merge_ledgers.py', os.path.join(SCRATCH, 'mrprev'))
    check('t32 merge with no inputs writes nothing and exits non-zero',
          rc != 0 and rc2 != 0 and not os.path.exists(
              os.path.join(SCRATCH, 'empty_merge', 'decisions.csv'))
          and not os.path.exists(os.path.join(SCRATCH, 'mrprev',
              'decisions.csv')))

    # t33 unknown verdicts / missing 'new' are named errors (READ-5),
    # never silent exit-0 or a bare KeyError.
    mkfile('src/badverdict.c', 'int f (void) { int zz = 1; return zz; }\n')
    mkfile('r/badverdict.csv',
           'file;name;kind;verdict;new;citation;scope\n'
           'src/badverdict.c;zz;use;renmae;qq;typo;func\n')
    before33 = common.load(os.path.join(SCRATCH, 'src', 'badverdict.c'))
    rc, o = run('apply_renames.py',
                os.path.join(SCRATCH, 'r/badverdict.csv'), SCRATCH,
                '--dry', '--profile', PROF)
    mkfile('r/noname.csv',
           'file;name;kind;verdict;new;citation;scope\n'
           'src/badverdict.c;zz;use;rename;;no new;func\n')
    rc2, o2 = run('apply_renames.py', os.path.join(SCRATCH, 'r/noname.csv'),
                  SCRATCH, '--dry', '--profile', PROF)
    check('t33 verdict and missing new abort by name, file intact',
          rc != 0 and 'unknown verdict' in o
          and rc2 != 0 and "missing required field 'new'" in o2
          and common.load(os.path.join(SCRATCH, 'src', 'badverdict.c'))
          == before33)

    # t34 accounting is equality on 1-char hits only (READ-7).
    def _rs(name, before, cur, log):
        mkfile(name + '/before.csv',
               'file;name;kind;count;decl_lines;flags\n' + before)
        mkfile(name + '/inventory.csv',
               'file;name;kind;count;decl_lines;flags\n' + cur)
        mkfile(name + '/apply.log', log)
        return run('report_skeleton.py', os.path.join(SCRATCH, name),
                   '--before', os.path.join(SCRATCH, name, 'before.csv'))
    _rc, _o = _rs('rs_ok', 'src/x.c;a;use;2;1;\n',
                  'src/x.c;a;use;1;1;\n',
                  'APPLIED src/x.c [a->alpha] x2\n'
                  'APPLIED src/x.c [longname->newname] x9\n')
    _rc2, _o2 = _rs('rs_bad', 'src/x.c;a;use;2;1;\n',
                    'src/x.c;a;use;2;1;\n',
                    'APPLIED src/x.c [a->alpha] x10\n')
    check('t34 accounting equality, 1-char only',
          'delta=1' in _o and 'MATCH' in _o and 'MISMATCH' in _o2)

    # t35 union + nested struct bodies, owning-struct collision
    # (READ-9, READ-11): union members rename; a name that exists
    # only in ANOTHER struct does not block.
    mkfile('u/u.c', 'union U { int x; int y; };\n'
           'struct Outer { struct Inner { int z; }; int w; };\n'
           'int f (void) { union U u; struct Outer o; u.x = 1;\n'
           '    return u.x; }\n')
    mkfile('r/u.csv', 'file;name;kind;verdict;new;citation;scope\n'
           'u/u.c;x;member;rename;xx;union;file\n')
    rc, o = run('apply_renames.py', os.path.join(SCRATCH, 'r/u.csv'),
                SCRATCH, '--profile', PROF)
    tu = common.load(os.path.join(SCRATCH, 'u', 'u.c'))
    mkfile('u/u2.c', 'struct A { int x; int a; };\n'
           'struct B { int y; int xx; };\n'
           'int g (void) { struct A a; a.x = 1; return a.x; }\n')
    mkfile('r/u2.csv', 'file;name;kind;verdict;new;citation;scope\n'
           'u/u2.c;x;member;rename;xx;only in B;file\n')
    rc2, o2 = run('apply_renames.py', os.path.join(SCRATCH, 'r/u2.csv'),
                  SCRATCH, '--profile', PROF)
    mkfile('u/u3.c', 'struct O { struct I { int z; }; int w; };\n'
           'int h (void) { struct O o; o.z = 1; return o.z; }\n')
    mkfile('r/u3.csv', 'file;name;kind;verdict;new;citation;scope\n'
           'u/u3.c;z;member;rename;zz;nested;file\n')
    rc3, o3 = run('apply_renames.py', os.path.join(SCRATCH, 'r/u3.csv'),
                  SCRATCH, '--profile', PROF)
    check('t35 union/nested members rename; other-struct name free',
          rc == 0 and 'int xx;' in tu and 'u.xx = 1;' in tu
          and rc2 == 0 and 'a.xx = 1;' in common.load(
              os.path.join(SCRATCH, 'u', 'u2.c'))
          and rc3 == 0 and 'int zz;' in common.load(
              os.path.join(SCRATCH, 'u', 'u3.c')))

    # t36 --format preflights clang-format BEFORE writing (READ-10).
    mkfile('fmt/f.c', 'int f (void) { int zz = 1; return zz; }\n')
    mkfile('r/fmt.csv', 'file;name;kind;verdict;new;citation;scope\n'
           'fmt/f.c;zz;use;rename;qq;format preflight;func\n')
    before36 = common.load(os.path.join(SCRATCH, 'fmt', 'f.c'))
    rc, o = run('apply_renames.py', os.path.join(SCRATCH, 'r/fmt.csv'),
                SCRATCH, '--format', '--clang-format',
                os.path.join(SCRATCH, 'no-such-clang-format'),
                '--profile', PROF)
    check('t36 missing clang-format aborts before any write',
          rc != 0 and 'ERROR --format' in o
          and common.load(os.path.join(SCRATCH, 'fmt', 'f.c')) == before36)

    # t37 git failure / empty diff is an abort, never green (READ-1).
    for cmd in (['git', 'add', '.'], ['git', 'commit', '-q', '-m', 'clean']):
        subprocess.run(cmd, cwd=os.path.join(SCRATCH, 'gitrepo'),
                       env=dict(os.environ, GIT_AUTHOR_NAME='t',
                                GIT_AUTHOR_EMAIL='t@t',
                                GIT_COMMITTER_NAME='t',
                                GIT_COMMITTER_EMAIL='t@t'),
                       capture_output=True)
    rc, o = run('token_check.py', csv25, repo25, '--profile', PROF)
    rc2, o2 = run('token_check.py', csv25, repo25, '--base', 'nope',
                  '--profile', PROF)
    check('t37 clean-tree and bad-base token_check abort',
          rc != 0 and 'GIT ERROR' in o and 'no changed files' in o
          and rc2 != 0 and 'GIT ERROR' in o2)

    # t38 the real profile placeholder regex flags value / tmp1x
    # (READ-15); t39 docs no longer claim profile enforcement or
    # a nonexistent --profile where there is none (READ-6/12/14).
    import re as re38
    _prof38 = common.load_profile(os.path.join(HERE, '..', 'profiles',
                                               'c-readability.json'))
    _re38 = re38.compile(_prof38['placeholder_flags']['regex'])
    _merge_doc = common.load(os.path.join(HERE, 'merge_ledgers.py'))
    _ver = common.load(os.path.join(HERE, '..', 'references',
                                    'detections', 'verification.md'))
    check('t38 placeholder regex flags value and tmp1x',
          _re38.match('value') and _re38.match('tmp1x')
          and not _re38.match('recognized'))
    check('t39 doc claims qualified (no merge --profile; positional)',
          '[--profile' not in _merge_doc.split('"""')[1]
          and '--positional' in _ver and 'diff_ledgers.py' in _ver)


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
