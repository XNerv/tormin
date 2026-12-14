"""selftest.py — the skill's own regression harness. Run at Phase 1.

Usage: python selftest.py            # exit 0 all green, 1 lists failures

Tests the MECHANICAL contract only (the judgment is Phase 3 of the run):
mask correctness, include-path blanking, transactionality, scope-collision
precision, expect-count gate, wildcard fan-out, residue, new-round
bootstrap. Scratch lives under build/c-readability/selftest-tmp (ignored).
"""
import os
import shutil
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
SCRATCH = os.path.join(HERE, '..', '..', '..', '..', 'build',
                       'c-readability', 'selftest-tmp')
sys.dont_write_bytecode = True
sys.path.insert(0, HERE)
import rba_common as R          # noqa: E402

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
    p = os.path.join(SCRATCH, rel)
    os.makedirs(os.path.dirname(p), exist_ok=True)
    with open(p, 'w', encoding='utf-8', newline='') as fh:
        fh.write(text)
    return p


def main():
    shutil.rmtree(SCRATCH, ignore_errors=True)
    os.makedirs(SCRATCH, exist_ok=True)
    # a scope profile matching the fixture layout (default profile would
    # filter everything: its include is sources/include/tests/tools)
    PROF = mkfile('r/scope.json',
                  '{"scope": {"include": ["src", "d", "w"], "exclude": '
                  '["build*"]}}')

    # t1: mask contract
    s = ('#include <stdio.h>\n'
         'int h = 2; /* h in comment */\n'
         'const char *m = "h string h";\n'
         'int f(void) { return h; }\n')
    m, mc = R.mask(s)
    check('t1a length-preserving', len(m) == len(s))
    check('t1b idempotent', R.mask(m)[0] == m)
    check('t1c include path blanked', 'stdio' not in m and '<' not in m)
    check('t1d comment blanked, code h kept',
          m.count('h') == 3)   # decl h, return h, param? = 2 sites + decl
    check('t1e string interior blanked', 'string' not in m)

    # t2: token stream — reflow-proof, literal-stable
    ta = R.tokens('int x=1;\nchar*s="abc";\n')
    tb = R.tokens('  int   x  =  1 ;\n\n char * s = "abc" ;\n')
    check('t2a whitespace reflow neutral', ta == tb)
    check('t2b literal edit diverges',
          R.tokens('char*s="abc";') != R.tokens('char*s="abd";'))

    # fixtures: two source files + a header
    fa = mkfile('src/a.c',
                'static int pos;\n'
                'int foo (int n)\n{\n    int i = 0, p = n;\n'
                '    while (i < p) i++;\n    pos += i;\n    return p;\n}\n')
    fb = mkfile('src/b.c',
                'int foo (int k);\n'
                'int bar (void) { int cur = 0; return foo(cur); }\n')

    # t3: transactionality — a collision rule must keep the file intact
    d = mkfile('r/collide.csv',
               'file;name;kind;verdict;new;citation;scope\n'
               'src/a.c;p;use;rename;pos;c\n'
               'src/b.c;cur;use;rename;foo;taken elsewhere\n')
    before = R.load(fa), R.load(fb)
    rc, o = run('apply_renames.py', os.path.join(SCRATCH, 'r/collide.csv'),
                SCRATCH)
    check('t3a exit != 0', rc != 0)
    check('t3b all files byte-intact',
          (R.load(fa), R.load(fb)) == before)

    # t4: lexical-scope collision is precise, not whole-file:
    # renaming `q` to `cur` in a.c is FINE (cur is alive only in b.c)
    mkfile('src/q.c',
           'int fn (void) { int q = 1; return q; }\n'
           'int other (void) { int cur = 2; return cur; }\n')
    mkfile('r/scope.csv',
           'file;name;kind;verdict;new;citation;scope\n'
           'src/q.c;q;use;rename;cur;no clash in this func\n')
    rc, o = run('apply_renames.py', os.path.join(SCRATCH, 'r/scope.csv'),
                SCRATCH)
    check('t4a cross-function name does not block', rc == 0 and
          'int cur = 1;' in R.load(os.path.join(SCRATCH, 'src/q.c')))
    # ... but a same-function clash DOES block
    mkfile('r/scope2.csv',
           'file;name;kind;verdict;new;citation;scope\n'
           'src/q.c;cur;use;rename;q2;clash: q2 is alive in fn\n'
           'src/q.c;q2;use;keep;;K4;\n')
    mkfile('src/q.c', 'int fn (void) { int q2=0, cur=1; return cur+q2; }\n')
    rc, o = run('apply_renames.py', os.path.join(SCRATCH, 'r/scope2.csv'),
                SCRATCH)
    check('t4b same-function clash blocks', rc != 0 and 'collision' in o)

    # t5: expect-count gate + wildcard fan-out
    mkfile('src/c.c', 'int main(void){ return foo(1); }\n')
    mkfile('src/a.c', 'static int pos;\n'
           'int foo (int n)\n{\n    int i = 0, p = n;\n'
           '    while (i < p) i++;\n    pos += i;\n    return p;\n}\n')
    mkfile('r/wild.csv',
           'file;name;kind;verdict;new;citation;scope;expect\n'
           '*;foo;func;rename;baz;public rename;file;4\n')
    rc, o = run('apply_renames.py', os.path.join(SCRATCH, 'r/wild.csv'),
                SCRATCH, '--profile', PROF)
    ok5a = ('baz' in R.load(os.path.join(SCRATCH, 'src/c.c'))
            and 'baz' in R.load(os.path.join(SCRATCH, 'src/a.c')) and rc == 0)
    check('t5a wildcard fans out (expect=4 sum)', ok5a)
    # re-run: tree-wide count is now 0 vs expect 4 -> rule dropped, exit !=0
    a_before = R.load(os.path.join(SCRATCH, 'src/a.c'))
    rc, o = run('apply_renames.py', os.path.join(SCRATCH, 'r/wild.csv'),
                SCRATCH, '--profile', PROF)
    check('t5b wildcard expect mismatch aborts without partial writes',
          rc != 0 and 'mismatch' in o and
          R.load(os.path.join(SCRATCH, 'src/a.c')) == a_before)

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
    check('t6b residue zero after apply', rc == 0 and 'zero' in o.lower()
          or 'residue problems: 0' in o)

    # t7: new-round bootstrap
    rc, o = run('inventory.py', SCRATCH, '--new-round')
    r1 = os.path.join(SCRATCH, 'build', 'c-readability', 'round1')
    check('t7a round dir + artifacts',
          rc == 0 and os.path.isfile(os.path.join(r1, 'inventory.csv'))
          and os.path.isfile(os.path.join(r1, 'recon', 'banners.txt'))
          and os.path.isfile(os.path.join(r1, 'recon', 'libs.txt')))
    rc, o = run('inventory.py', SCRATCH, '--out', r1 + '/inv2.csv')
    check('t7b plain inventory runs', rc == 0)

    # t8: malformed profile aborts before any analysis
    mkfile('r/bad-profile.json', '{"scope": {"include": ["a"]}, '
                                 '"K": 1, "K": 2}')
    rc, o = run('inventory.py', SCRATCH, '--profile',
                os.path.join(SCRATCH, 'r/bad-profile.json'))
    check('t8 duplicate-key profile aborts', rc != 0 and
          'DUPLICATE KEYS' in o.upper())

    print('-' * 50)
    msg = 'SELFTEST GREEN' if not FAILS else 'SELFTEST FAILED: ' + '; '.join(
        FAILS)
    print(msg)
    sys.exit(1 if FAILS else 0)


if __name__ == '__main__':
    main()
