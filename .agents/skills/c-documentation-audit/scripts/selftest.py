"""selftest.py — the skill's own regression harness. Run at Phase 1.

Usage: python -B scripts/selftest.py  # exit 0 all green, 1 lists failures

Proves the MECHANICAL contract only (the judgment belongs to Phase 3 of a
run): the shared lexer is imported and not re-implemented; the declaration
parser sees prototypes, Allman definitions, static/void shape, macro guards,
struct members, enum constants and function pointers; the doc-state matrix
narrows correctly; the writer touches comment regions ONLY and proves it
(token stream AND non-comment character stream); a ledger row without a
resolvable anchor cannot write; the write phase is atomic per file and
tree-wide; a second apply is a no-op; --new-round bootstraps; the profile
contract aborts on a partial file; a missing doxygen degrades the evidence
loudly instead of faking a gate; and the tooling obeys the repo style it
preaches (t26). Scratch lives under build/c-documentation/selftest-tmp
(git-ignored). Never hand this directory's .py files to the formatter: the C
formatter mangles them while keeping them parseable (verification.md).
"""
import json
import os
import re
import shutil
import subprocess
import sys

sys.dont_write_bytecode = True   # keep the tree git-clean while running

HERE = os.path.dirname(os.path.abspath(__file__))
SCRATCH = os.path.join(HERE, '..', '..', '..', '..', 'build',
                       'c-documentation', 'selftest-tmp')
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.join(HERE, '..', '..', 'c-readability-audit',
                                'scripts'))
import audit_common as common
import doc_inventory as inv
import doc_check as chk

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


HEAD = ('file;entity;kind;class;decl_line;verdict;text;anchors;expect\n')


def read_ledger(path):
    """decisions.csv -> (rows, delimiter), the shared reader's contract."""
    return common.read_decisions(path)


def main():
    shutil.rmtree(SCRATCH, ignore_errors=True)
    os.makedirs(SCRATCH, exist_ok=True)
    # A fixture profile: the FULL machine contract (config aborts on a
    # partial one) over a scratch layout, with a mocknet path to prove the
    # excluded class and a matrix that mirrors the real profile.
    matrix = {
        'api': {'file': ['@file', '@brief'],
                'func': ['@brief', '@param', '@paramdir', '@return'],
                'typedef': ['@brief'], 'macro': ['@brief'],
                'member': ['@brief'], 'global': ['@brief']},
        'internal-header': {'file': ['@file', '@brief'],
                            'func': ['@brief', '@param', '@paramdir',
                                     '@return'],
                            'typedef': ['@brief'], 'macro': ['@brief'],
                            'member': ['@brief'], 'global': ['@brief']},
        'implementation': {'file': ['@file', '@brief'],
                           'file_state': ['@par Invariants'],
                           'func': ['@brief', '@param', '@paramdir',
                                    '@return'],
                           'func_public': [], 'typedef': ['@brief'],
                           'macro': ['@brief'], 'member': [],
                           'global': ['@brief']},
        'excluded': {},
    }
    mkfile('src/keep.c', '')
    PROF = mkfile('fix.json', json.dumps({
        'name': 'fixture', 'profile_version': 1,
        'scope': {'include': ['src'], 'exclude': ['build']},
        'workspace': {'tempdir': 'build/c-documentation'},
        'layout': {'width': 80, 'continuation': ' * '},
        'exemplar': {'path': 'src/api.h'},
        'doxygen': {'config': 'docs/doxygen/Doxyfile',
                    'binary': 'doxygen-not-here'},
        'formatter': {'binary': 'clang-format-not-here',
                      'args': ['-i', '--style=file']},
        'citations': {'pattern': r'(?:docs|src)/[A-Za-z0-9_.\-/]+\.'
                                 r'(?:md|c|h)(?::\d+(?:-\d+)?)?'
                                 r'(?:#[^,;)\]]+)?|ADR-\d{3}'},
        'dialect': {
            'par_labels': ['Spec', 'Pipeline', 'Invariants'],
            'second_language': {
                'name': 'Portuguese',
                'pattern': '[\xe3\xf5\xe1\xe0\xe2\xe9\xea\xed\xf3\xf4\xfa\xe7'
                           '\xC3\xD5\xC1\xC0\xC2\xC9\xCA\xCD\xD3\xD4\xDA\xC7]'},
            'archaeology_extra': ['anteriormente']},
        'doc_contract': {'classes': [
            {'name': 'excluded', 'path': ['/mocknet']},
            {'name': 'api', 'path': ['^src/api\\.h$']},
            {'name': 'internal-header', 'path': ['\\.h$']},
            {'name': 'implementation', 'path': ['\\.c$']}],
            'matrix': matrix}}, indent=1))
    prof = inv.config(PROF)
    mkfile('docs/spec/packet.md', '# Packet Frame Format\n\nprose\n\n'
         '## FrameID\n\nmore\n\n## SESSION KEY READY\n\nx\n')

    # t1: the shared library is IMPORTED, never copied
    names = sorted(x for x in os.listdir(HERE) if x.endswith('.py'))
    texts = {nm: common.load(os.path.join(HERE, nm)) for nm in names}
    stolen = [nm for nm in names if nm != 'audit_common.py' and re.search(
        r'^def (mask|tokens|walk|load_profile|read_decisions)\b',
        texts[nm], re.M)]
    check('t1 no copy of audit_common in the skill scripts', not stolen)

    # t2: the declaration view ignores preprocessor text and macro bodies
    src = ('#include <stdio.h>\n'
           '#define REPEAT(x) do { \\\n'
           '    int phantom = (x); \\\n'
           '    use(phantom); \\\n'
           '} while (0)\n'
           'int real_global = 1;\n')
    ents, masked, mcode, lm = inv.annotate_file(prof, 'src/t2.c', src)
    got = sorted((e['entity'], e['kind']) for e in ents)
    check('t2a include and macro body are not declarations',
          ('real_global', 'global') in got and
          not any(e[0] in ('phantom', 'use', 'REPEAT') and e[1] == 'global'
                  for e in got))
    check('t2b the macro itself is a macro row',
          ('REPEAT', 'macro') in got)

    # t3: the file banner is what no declaration claimed; the first
    # declaration keeps its own doc block
    src = ('/* module banner */\n#ifndef T3\n#define T3\n'
           '/** @brief First thing. */\nint first (void);\n#endif\n')
    ents, *_ = inv.annotate_file(prof, 'src/t3.h', src)
    byk = {e['kind']: e for e in ents if e['kind'] in ('file', 'func')}
    check('t3 banner row and declaration row do not steal each other',
          byk['file']['state'] == 'none' and
          byk['file'].get('has_doc') is False and
          byk['func'].get('has_doc') is True and
          byk['func']['entity'] == 'first')
    check('t3b the first declaration keeps its doc',
          byk['func']['entity'] == 'first' and byk['func']['state']
          == 'partial')

    # t4: shapes - prototype, Allman definition, static, void
    src = ('int proto (int a, char * b);\n'
           'static int\n'
           'helper (void)\n{\n    return 0;\n}\n'
           'void\ndriver (int * out)\n{\n    *out = helper();\n}\n')
    ents, *_ = inv.annotate_file(prof, 'src/t4.c', src)
    f = {e['entity']: e for e in ents if e['kind'] == 'func'}
    check('t4a prototype shape and params',
          f['proto']['shape'] == 'proto' and f['proto']['params'] == ['a',
                                                                     'b'])
    check('t4b Allman two-line definition, static and void flags',
          f['helper']['shape'] == 'def' and 'static' in f['helper']['flags']
          and 'void' not in f['helper']['flags'] and f['driver']['void']
          and f['helper']['params'] == [])
    check('t4c a call inside a body is never a definition',
          'use' not in f and len(f) == 3)

    # t5: members, enum constants, function-pointer members
    src = ('typedef struct\n{\n    int x, y; /* pair */\n} pt_t;\n'
           'enum\n{\n    E_A = 1,\n    E_B\n};\n'
           'typedef struct\n{\n    int (*cb)(void * ctx, int n);\n} api_t;\n')
    ents, *_ = inv.annotate_file(prof, 'src/t5.h', src)
    m = {e['entity']: e for e in ents if e['kind'] == 'member'}
    check('t5a two declarators on one line are two members',
          ('pt.x' in m or 'pt_t.x' in m) and len(
              [k for k in m if k.endswith('.y')]) == 1)
    check('t5b enum constants are member rows',
          any(k.endswith('E_A') for k in m) and any(k.endswith('E_B')
                                                    for k in m))
    fn = [e for e in ents if e['entity'].endswith('.cb')]
    check('t5c a function-pointer member names itself and its parameters',
          len(fn) == 1 and fn[0]['params'] == ['ctx', 'n'] and
          'fnptr' in fn[0]['flags'])

    # t6: macros - include guard skipped, fnlike formals, trailing doc
    src = ('#ifndef T6_H\n#define T6_H\n'
           '#define LIMIT 8  /**< The cap. */\n'
           '#define IS_VAR(x) ((x) > 4)\n#endif\n')
    ents, *_ = inv.annotate_file(prof, 'src/t6.h', src)
    mac = {e['entity']: e for e in ents if e['kind'] == 'macro'}
    check('t6a include guard is not a documentable constant',
          'T6_H' not in mac)
    check('t6b a function-like macro carries its formals',
          mac['IS_VAR']['params'] == ['x'])
    check('t6c a trailing /**< */ satisfies @brief',
          mac['LIMIT']['state'] == 'full' and mac['LIMIT']['trailing'])

    # t7: matrix narrowing
    src = ('/** @brief No params here. */\nvoid a (void);\n'
           '/** @brief Reads b.\n * @param b Flag (in). */\nint b (int b);\n')
    ents, *_ = inv.annotate_file(prof, 'src/t7.h', src)
    f = {e['entity']: e for e in ents if e['kind'] == 'func'}
    check('t7a no @return demanded of a void function, no @param of ()',
          f['a']['state'] == 'full')
    check('t7b @return still demanded of a non-void function',
          f['b']['state'] == 'partial' and '@return' in f['b']['missing'])
    src = ('int public_fn (int x);\n')
    mkfile('src/t7b.h', src)
    mkfile('src/t7b.c', 'int\npublic_fn (int x)\n{\n    return x;\n}\n'
           'static int\npriv (int y)\n{\n    return y;\n}\n')
    rows, di, nf = inv.survey(SCRATCH, prof, inv.scope_files(SCRATCH, prof))
    idx = {(rel, e['entity'], e['kind']): e for rel, cls, ents in rows
           for e in ents}
    check('t7c a definition documented at its declaration is exempt',
          idx[('src/t7b.c', 'public_fn', 'func')]['state'] == 'exempt' and
          'decl-elsewhere' in idx[('src/t7b.c', 'public_fn',
                                   'func')]['flags'])
    check('t7d a static definition keeps the full requirement',
          idx[('src/t7b.c', 'priv', 'func')]['state'] == 'none')

    # t8: the prose column is migration material, not coverage
    mkfile('src/t8.h', '/* do the thing: x (in). */\nint t8_fn (int x);\n')
    rows, di, _n = inv.survey(SCRATCH, prof, inv.scope_files(SCRATCH, prof))
    e = {(rel, x['entity']): x for rel, c, ents in rows for x in ents
         if x['kind'] == 'func'}[('src/t8.h', 't8_fn')]
    check('t8 prose above a declaration: state none, prose y',
          e['state'] == 'none' and e.get('has_prose'))

    # t9: composition - block form, alignment, atomic citation, width
    lines = ['@brief Read one packet from the stream, consuming what fits when'
             ' more is needed and never less than a header.',
             '@param stream Bytes (inout: consumed when 1 returned).',
             '@return 0 ok, see docs/spec/packet.md#frame-and-packet-'
             'format-notes-for-link-v4-framing.']
    body, over = __import__('apply_doc').compose_block(lines, 4, 80)
    ls = body.splitlines()
    check('t9a block shape and repo continuation',
          ls[0].startswith('    /** @brief ') and
          all(l.startswith('     * ') for l in ls[1:]))
    check('t9b a prose continuation sits at the star column, not hung'
          ' under the tag text',
          any(l == '     * needed and never less than a header.'
              for l in ls))
    check('t9c every line fits the budget except an atomic citation',
          all(len(l) <= 80 for l in ls if 'packet.md' not in l) and
          (any(len(l) > 80 for l in ls) == over))
    # the closing ' */' must never push the last line over the budget: the
    # production case: a 78-column multi-word line became 81
    bclose, oclose = __import__('apply_doc').compose_block(
        ['@brief CERT_KEY_TYPE: what the certified 32 bytes mean '
         '(TM_KEYTYPE_*).'], 4, 80)
    check('t9f the reserved closer columns keep every line inside 80',
          all(len(l) <= 80 for l in bclose.splitlines()) and
          bclose.rstrip().endswith(' */') and not oclose)
    check('t9c2 the block is closed on the last tag line'
          , ls[-1].endswith(' */'))
    body2, over2 = __import__('apply_doc').compose_block(
        ['@param stream Bytes (inout: consumed when 1 returned, more than a'
         ' few words of prose to force the wrap).'], 4, 80)
    check('t9d the second line of an entry is aligned to its text column',
          body2.splitlines()[1].startswith('     *               '))
    body3, over3 = __import__('apply_doc').compose_block(
        ['@return see docs/spec/packet.md#a-heading-name-that-is-far-too-long-'
         'to-fit-inside-the-column-budget-here'], 4, 80)
    check('t9e an atomic citation moves whole and reports overflow',
          body3.splitlines()[-1].endswith('too-long-'
                                          'to-fit-inside-the-column-'
                                          'budget-here */')
          or over3)

    # t10: the trailing form and its width fallback
    ad = __import__('apply_doc')
    check('t10a a short member brief takes the trailing form',
          ad.compose_trailing(['@brief The cap.'], 20, 80)
          == '/**< The cap. */')
    check('t10b a long one falls back to a block (the caller sees None)',
          ad.compose_trailing(['@brief ' + 'x' * 70], 20, 80) is None)

    # t11: the writer inserts above and proves token identity
    mkfile('src/w1.c', 'int\nhelper (int n)\n{\n    return n + 1;\n}\n')
    mkfile('r/t11.csv', HEAD + 'src/w1.c;helper;func;implementation;1;GAP;'
         '@brief Add one to n.\\n@param n Count (in).\\n@return n plus one.'
         ';src/w1.c:4;1\n')
    before = common.load(os.path.join(SCRATCH, 'src/w1.c'))
    rc, o = run('apply_doc.py', os.path.join(SCRATCH, 'r/t11.csv'), SCRATCH,
                '--profile', PROF)
    t = common.load(os.path.join(SCRATCH, 'src/w1.c'))
    check('t11a insert above the declaration',
          rc == 0 and t.startswith('/** @brief Add one to n.') and
          'int\nhelper' in t)
    check('t11b the code stream never moved',
          inv.code_stream(before) == inv.code_stream(t) and
          common.tokens(before) == common.tokens(t))

    # t12b: the banner region is the TOP block only - a trailing comment on an
    # #include line below the guard must never be swallowed into it (the
    # production case: the writer would have replaced
    # #ifndef/#define/#include with a comment; the token gate caught it).
    mkfile('src/wb.h', '/* module banner */\n#ifndef WB_H\n#define WB_H\n'
         '#include <stdint.h> /* TM_X for params */\n'
         '/** @brief Thing. */\nint f (void);\n#endif\n')
    mkfile('r/t12b.csv', HEAD +
           'src/wb.h;src/wb.h;file;internal-header;1;GAP;@file\\n@brief '
           'Banner only.;src/wb.h:1;1\n')
    rc, o = run('apply_doc.py', os.path.join(SCRATCH, 'r/t12b.csv'), SCRATCH,
                '--profile', PROF)
    tb = common.load(os.path.join(SCRATCH, 'src/wb.h'))
    check('t12b the banner write keeps the guard, include and its note',
          rc == 0 and '#ifndef WB_H' in tb and
          '#include <stdint.h> /* TM_X for params */' in tb and
          tb.count('@brief') == 2)

    # t12: an attached PROSE block is replaced by its migrated form, never
    # left behind as a duplicate comment
    mkfile('src/w2.c', '/* add one: n (in). */\nint\nhelper (int n)\n'
           '{\n    return n;\n}\n')
    mkfile('r/t12.csv', HEAD + 'src/w2.c;helper;func;implementation;2;GAP;'
         '@brief Add one to n.\\n@param n Count (in).\\n@return n plus one.'
         ';src/w2.c:5;1\n')
    rc, o = run('apply_doc.py', os.path.join(SCRATCH, 'r/t12.csv'), SCRATCH,
                '--profile', PROF)
    t = common.load(os.path.join(SCRATCH, 'src/w2.c'))
    check('t12 prose migration replaces, it does not stack',
          rc == 0 and t.count('helper') == 1 and '/** @brief' in t and
          '/* add one' not in t)

    # t13: a trailing prose comment on a member becomes /**< */ in place
    mkfile('src/w3.h', 'typedef struct\n{\n    int y; /* ordinate */\n} s_t;\n')
    mkfile('r/t13.csv', HEAD +
           'src/w3.h;%s.y;member;internal-header;3;GAP;@brief Ordinate.;'
           'src/w3.h:3;1\n'.replace('%s.y', 's_t.y'))
    rc, o = run('apply_doc.py', os.path.join(SCRATCH, 'r/t13.csv'), SCRATCH,
                '--profile', PROF)
    t = common.load(os.path.join(SCRATCH, 'src/w3.h'))
    check('t13 a trailing comment migrates in the same column',
          rc == 0 and re.search(r'int y;\s+/\*\*< Ordinate\. \*/', t) and
          '/* ordinate */' not in t)

    # t30: the blank-line rule above every block (doc-style.md spacing)
    mkfile('src/w7.h', '#ifndef W7_H\n#define W7_H\nint a (void);\n'
           'int b (void);\n#endif\n')
    mkfile('r/t30.csv', HEAD +
           'src/w7.h;a;func;internal-header;3;GAP;@brief A.;src/w7.h:3;1\n'
           'src/w7.h;b;func;internal-header;4;GAP;@brief B.;src/w7.h:4;1\n')
    rc, o = run('apply_doc.py', os.path.join(SCRATCH, 'r/t30.csv'), SCRATCH,
                '--profile', PROF)
    t = common.load(os.path.join(SCRATCH, 'src/w7.h'))
    check('t30a a block under a #define leaves a blank line',
          rc == 0 and '#define W7_H\n\n/** @brief A.' in t)
    check('t30b a block under code leaves a blank line',
          'int a (void);\n\n/** @brief B.' in t)
    rc, o = run('doc_check.py', os.path.join(SCRATCH, 'r/t30.csv'), SCRATCH,
                '--profile', PROF)
    check('t30c spaced ledger blocks pass the checker',
          'flush under' not in o)
    open(os.path.join(SCRATCH, 'src/w7.h'), 'w', encoding='utf-8',
         newline='').write(t.replace('int a (void);\n\n/**',
                                     'int a (void);\n/**'))
    rc, o = run('doc_check.py', os.path.join(SCRATCH, 'r/t30.csv'), SCRATCH,
                '--profile', PROF)
    check('t30d the checker flags a block welded under the line above',
          rc == 1 and 'flush under' in o and 'w7.h' in o)
    # t30e/t30f: the struct-member fallback keeps its legal flush (under
    # the opening brace) and spaces the second member (under code).
    mkfile('src/w8.h', 'typedef struct\n{\n    int m1;\n    int m2;\n'
           '} s7_t;\n')
    mkfile('r/t30b.csv', HEAD +
           'src/w8.h;s7_t.m1;member;internal-header;3;GAP;@brief ' +
           'w' * 75 + ';src/w8.h:3;1\n' +
           'src/w8.h;s7_t.m2;member;internal-header;4;GAP;@brief ' +
           'w' * 75 + ';src/w8.h:4;1\n')
    rc, o = run('apply_doc.py', os.path.join(SCRATCH, 'r/t30b.csv'), SCRATCH,
                '--profile', PROF)
    t8 = common.load(os.path.join(SCRATCH, 'src/w8.h'))
    check('t30e a member block flush under the brace stays flush',
          rc == 0 and '{\n    /** @brief ' in t8)
    check('t30f a member block under code leaves a blank line',
          'int m1;\n\n    /** @brief ' in t8)

    # t42: a value-bearing #define that shares its name with the file's
    # #ifndef is a real constant, not the include guard (pilot fs.c:
    # the masked stream blanks the string literal and hid the value).
    W20 = ('#ifndef W20_H\n#define W20_H\n'
           '#ifndef W20_NAME\n#define W20_NAME \"fixture-cache\"\n'
           '#endif\nint w20 (void);\n#endif\n')
    mkfile('src/w20.h', W20)
    mkfile('r/t42.csv', HEAD
           + 'src/w20.h;W20_NAME;macro;internal-header;4;GAP;'
           + '@brief cache subdir mirror.;src/w20.h:4;1\n')
    rc, o = run('apply_doc.py', os.path.join(SCRATCH, 'r/t42.csv'),
                SCRATCH, '--profile', PROF)
    check('t42 a mirrored #define name is documented, not guard-skipped',
          rc == 0 and 'W20_NAME' in o and 'not in the tree' not in o
          and 'subdir mirror' in common.load(os.path.join(
              SCRATCH, 'src/w20.h')))

    # t41: a macro whose trailing form does not fit (margin) falls back
    # to a block above AND drops the old trailing prose: no double doc
    # and no whitespace-only tail (pilot proto.h TOR_CACHE_CHUNK x30).
    W19 = ('#define TOR_BIG 4096 /* staging size, in bytes, for cache '
           'file I/O and retransmit accounting totals */\n'
           '#define TOR_SMALL 8\n')
    mkfile('src/w19.h', W19)
    mkfile('r/t41.csv', HEAD
           + 'src/w19.h;TOR_BIG;macro;internal-header;1;CONTRADICTORY;'
           + '@brief staging size, in bytes, for cache I/O and total.'
           + ';src/w19.h:1;1\n')
    rc, o = run('apply_doc.py', os.path.join(SCRATCH, 'r/t41.csv'),
                SCRATCH, '--profile', PROF)
    t = common.load(os.path.join(SCRATCH, 'src/w19.h'))
    check('t41 a fallback above consumes the old trailing prose',
          rc == 0 and t.count('staging size') == 1
          and t.splitlines()[0].lstrip().startswith('/** @brief')
          and '#define TOR_BIG 4096' in t.splitlines()
          and '/* staging' not in t)

    # t39: replacing an ABOVE block written at the wrong indent (the
    # pre-fix 8-col shape) must not stack the old prefix on the new
    # indent - a REPLACE starts at column 0, the body carries its own.
    W17 = ('typedef struct\n{\n'
           '    /** @brief Old shape at the wrong column. */\n'
           '        int x;\n} s17_t;\n')
    mkfile('src/w17.h', W17)
    mkfile('r/t39.csv', HEAD
           + 'src/w17.h;s17_t.x;member;internal-header;4;CONTRADICTORY;'
           + '"@brief ' + 'wilbur ' * 9 + 'long.";src/w17.h:4;1\n')
    rc, o = run('apply_doc.py', os.path.join(SCRATCH, 'r/t39.csv'),
                SCRATCH, '--profile', PROF)
    t = common.load(os.path.join(SCRATCH, 'src/w17.h'))
    ls = t.splitlines()
    oi = next(i for i, l in enumerate(ls) if l.lstrip().startswith('/**'))
    di = len(ls[oi]) - len(ls[oi].lstrip())
    dc = len(ls[oi + 1]) - len(ls[oi + 1].lstrip())
    check('t39 an above REPLACE re-indents from column 0 at one shape',
          rc == 0 and di == dc - 1 and max(len(l) for l in ls) <= 80
          and 'Old shape' not in t)

    # t40: a long brief above a deeply nested member fits the 80-col
    # wall (pilot: the wrap budget is the absolute column).
    W18 = ('typedef struct\n{\n    struct\n    {\n        int y;\n'
           '    } inner;\n} s18_t;\n')
    mkfile('src/w18.h', W18)
    mkfile('r/t40.csv', HEAD
           + 'src/w18.h;inner.y;member;internal-header;5;GAP;'
           + '"@brief ' + 'waldo ' * 14 + 'tail.";src/w18.h:5;1\n')
    rc, o = run('apply_doc.py', os.path.join(SCRATCH, 'r/t40.csv'),
                SCRATCH, '--profile', PROF)
    t = common.load(os.path.join(SCRATCH, 'src/w18.h'))
    check('t40 composed doc lines never pass the width wall',
          rc == 0 and max(len(l) for l in t.splitlines()) <= 80
          and re.search(r'^\s*/\*\* @brief waldo', t, re.M))

    # t31: a macro continued with backslashes whose trailing comment hides
    # those backslashes (the masked stream erases them): the block must
    # never splice into the replacement list (pilot round1).
    BS = chr(92)
    mkfile('src/w9.h', '#ifndef W9_H\n#define W9_H\n'
           '#define W9_OC 4   /* INTRODUCE padded, MUST NOT exceed '
           + BS + '\n * (docs/spec/packet.md:1-2)                      '
           + BS + '\n * packet.md:462-472) */\n'
           'int w9 (void);\n#endif\n')
    mkfile('r/t31.csv', HEAD +
           'src/w9.h;W9_OC;macro;internal-header;3;GAP;@brief Introduce '
           'body limit.;src/w9.h:3;1\n')
    rc, o = run('apply_doc.py', os.path.join(SCRATCH, 'r/t31.csv'),
                SCRATCH, '--profile', PROF)
    t = common.load(os.path.join(SCRATCH, 'src/w9.h'))
    check('t31a a multi-line trailing macro comment is replaced whole',
          rc == 0 and re.search(r'#define W9_OC 4\s+/\*\*< Introduce '
                                r'body limit\. \*/\nint w9 \(void\);', t))

    # t31b: a too-wide brief goes ABOVE the macro, prose kept (never cut
    # into the replacement list).
    mkfile('src/w9b.h', '#ifndef W9B_H\n#define W9B_H\n'
           '#define W9B_B 7   /* sel */\nint w9b (void);\n#endif\n')
    mkfile('r/t31b.csv', HEAD +
           'src/w9b.h;W9B_B;macro;internal-header;3;GAP;@brief '
           + 'wilbur ' * 12 + ';src/w9b.h:3;1\n')
    rc, o = run('apply_doc.py', os.path.join(SCRATCH, 'r/t31b.csv'),
                SCRATCH, '--profile', PROF)
    t = common.load(os.path.join(SCRATCH, 'src/w9b.h'))
    check('t31b a too-wide block goes above the macro and the '
          'old prose is dropped',
          rc == 0 and re.search(r'\n/\*\* @brief wilbur', t)
          and '#define W9B_B 7\n' in t and 'sel' not in t
          and not re.search(r'#define W9B_B 7\s+/\*\*', t))

    # t32: the trailing form sits AFTER the ';' (the exemplar has zero
    # pre-semicolon trailing comments; the pilot spliced before it).
    mkfile('src/w10.h', 'typedef struct\n{\n    int b;\n} s9_t;\n')
    mkfile('r/t32.csv', HEAD +
           'src/w10.h;s9_t.b;member;internal-header;3;GAP;@brief Replica '
           'index.;src/w10.h:3;1\n')
    rc, o = run('apply_doc.py', os.path.join(SCRATCH, 'r/t32.csv'),
                SCRATCH, '--profile', PROF)
    t = common.load(os.path.join(SCRATCH, 'src/w10.h'))
    check('t32 the trailing form lands after the semicolon',
          rc == 0 and re.search(r'int b;\s*/\*\*< Replica index\. \*/',
                                t) and not re.search(r'int b\s+/\*\*<', t))

    # t33: blocks stacked over a multi-declarator line bind positionally
    # to the declarators, never to the ledger order (pilot util.h).
    mkfile('src/w11.h', 'typedef struct\n{\n    size_t len, cap, off;\n'
           '} s10_t;\n')
    mkfile('r/t33.csv', HEAD +
           'src/w11.h;s10_t.cap;member;internal-header;3;GAP;@brief '
           'Allocation size.;src/w11.h:3;1\n'
           'src/w11.h;s10_t.len;member;internal-header;3;GAP;@brief '
           'Total bytes written.;src/w11.h:3;1\n'
           'src/w11.h;s10_t.off;member;internal-header;3;GAP;@brief '
           'Prefix already consumed.;src/w11.h:3;1\n')
    rc, o = run('apply_doc.py', os.path.join(SCRATCH, 'r/t33.csv'),
                SCRATCH, '--profile', PROF)
    t = common.load(os.path.join(SCRATCH, 'src/w11.h'))
    check('t33 stacked blocks bind to the declarators positionally',
          rc == 0 and 0 < t.index('Total bytes') < t.index('Allocation')
          < t.index('Prefix already'))

    # t34-t38: the format gates (doc-style.md). The file must be touched
    # by the ledger, so each defect rides a row of its own file.
    mkfile('src/w12.h', '#ifndef W12_H\n#define W12_H\n'
           '/** @brief Thing.\n * @par The block is kept verbatim.\n */\n'
           'typedef int w12_t;\nint w12 (void);\n#endif\n')
    mkfile('r/t34.csv', HEAD +
           'src/w12.h;w12;func;internal-header;7;GAP;@brief W twelve.;'
           'src/w12.h:7;1\n')
    rc, o = run('doc_check.py', os.path.join(SCRATCH, 'r/t34.csv'),
                SCRATCH, '--profile', PROF)
    check('t34 @par with a prose label is charged to the round',
          rc == 1 and '@par The' in o)

    mkfile('src/w13.h', '#ifndef W13_H\n#define W13_H\n'
           '/** @brief Rng.\n * Cite: docs/spec/packet.md:1\n'
           ' * Spec: docs/spec/packet.md:3\n */\nint w13 (void);\n#endif\n')
    mkfile('r/t35.csv', HEAD +
           'src/w13.h;w13;func;internal-header;7;GAP;@brief W thirteen.;'
           'src/w13.h:7;1\n')
    rc, o = run('doc_check.py', os.path.join(SCRATCH, 'r/t35.csv'),
                SCRATCH, '--profile', PROF)
    check('t35a the Cite: label is charged', rc == 1 and 'Cite:' in o)
    check('t35b a bare Spec: line is charged', 'bare Spec' in o)

    mkfile('src/w14c.c', 'static int pad;\n' * 145 + '/* w14c */\nvoid '
           'w14c (void)\n{\n}\n')
    mkfile('src/w14.h', '#ifndef W14_H\n#define W14_H\n/** @brief W '
           'fourteen.\n * See src/w14c.c:149.\n */\nint w14 (void);\n'
           '#endif\n')
    mkfile('r/t36.csv', HEAD +
           'src/w14.h;w14;func;internal-header;6;GAP;@brief W fourteen.;'
           'src/w14.h:6;1\n')
    rc, o = run('doc_check.py', os.path.join(SCRATCH, 'r/t36.csv'),
                SCRATCH, '--profile', PROF)
    check('t36 an anchor landing on a brace is charged',
          rc == 1 and 'lands on' in o)

    mkfile('src/w15.h', '#ifndef W15_H\n#define W15_H\n'
           '/** @brief Select granularity in pumps. */\n'
           '#define W15_MS 20  /* select granularity in pumps */\n'
           '#endif\n')
    mkfile('r/t37.csv', HEAD +
           'src/w15.h;W15_MS;macro;internal-header;4;DOCUMENTED;;'
           'src/w15.h:4;0\n')
    rc, o = run('doc_check.py', os.path.join(SCRATCH, 'r/t37.csv'),
                SCRATCH, '--profile', PROF)
    check('t37 block plus redundant trailing prose is charged',
          rc == 1 and 'documented twice' in o)

    mkfile('src/w16.c', '/** @brief Rng draw.\n'
           ' * @note Fail-stop: calls abort() with no backend.\n */\n'
           'void w16a (void)\n{\n}\n'
           '/** @brief Funcao auxiliar de teste. (n\xe3o documentada) */\n'
           'int w16b (void)\n{\n    return 0;\n}\n'
           '/** @brief Spare hook.\n'
           ' * @note Fun\xe7\xe3o opcional no teste.\n */\n'
           'void w16d (void)\n{\n}\n'
           '/* ~~~ notas ~~~ */\nint w16c;\n')
    mkfile('r/t38.csv', HEAD +
           'src/w16.c;w16c;global;implementation;19;GAP;@brief Counter.;'
           'src/w16.c:19;1\n')
    rc, o = run('doc_check.py', os.path.join(SCRATCH, 'r/t38.csv'),
                SCRATCH, '--profile', PROF)
    check('t38a a fatal contract in @note demands @warning',
          rc == 1 and '@warning owns' in o)
    check('t38b PT outside the exempt tags charged, inside exempt',
          o.count('Portuguese outside') == 1)
    check('t38c an off-family banner is a note, not a charge',
          'banner family' in o)

    # t14: transactionality - one bad row keeps the file byte-intact
    mkfile('src/w4.c', '/** @brief A. */\nstatic int a (void)\n'
           '{\n    return 1;\n}\nstatic int b (void)\n{\n    return 2;\n}\n')
    good = ('src/w4.c;a;func;implementation;2;GAP;@brief A rewritten.;'
            'src/w4.c:4;1\n')
    bad = 'src/w4.c;nosuch;func;implementation;6;GAP;@brief B.;src/w4.c:7;1\n'
    mkfile('r/t14.csv', HEAD + good + bad)
    before = common.load(os.path.join(SCRATCH, 'src/w4.c'))
    rc, o = run('apply_doc.py', os.path.join(SCRATCH, 'r/t14.csv'), SCRATCH,
                '--profile', PROF)
    check('t14 a missing entity rolls the whole file back',
          rc == 1 and 'SKIPPED-FILE' in o and
          common.load(os.path.join(SCRATCH, 'src/w4.c')) == before)

    # t15: the write phase is atomic across FILES (preflight)
    mkfile('src/w5a.c', 'static int a (void)\n{\n    return 1;\n}\n')
    mkfile('src/w5b.c', 'static int b (void)\n{\n    return 2;\n}\n')
    mkfile('r/t15.csv', HEAD +
           'src/w5a.c;a;func;implementation;1;GAP;@brief A.;src/w5a.c:2;1\n'
           'src/w5b.c;b;func;implementation;1;GAP;@brief B.;src/w5b.c:2;1\n')
    import stat as stat15
    pb = os.path.join(SCRATCH, 'src', 'w5b.c')
    os.chmod(pb, stat15.S_IREAD)
    a5 = common.load(os.path.join(SCRATCH, 'src/w5a.c'))
    rc, o = run('apply_doc.py', os.path.join(SCRATCH, 'r/t15.csv'), SCRATCH,
                '--profile', PROF)
    os.chmod(pb, stat15.S_IWRITE | stat15.S_IREAD)
    check('t15 one unopenable file aborts the whole run (no mixed tree)',
          rc == 1 and 'preflight' in o and
          common.load(os.path.join(SCRATCH, 'src/w5a.c')) == a5)

    # t16: the ledger contract - an unanchored assertion cannot write
    mkfile('src/w6.c', 'static int a (void)\n{\n    return 1;\n}\n')
    mkfile('r/t16a.csv', HEAD +
           'src/w6.c;a;func;implementation;1;GAP;@brief A.;;1\n')
    before = common.load(os.path.join(SCRATCH, 'src/w6.c'))
    rc, o = run('apply_doc.py', os.path.join(SCRATCH, 'r/t16a.csv'), SCRATCH,
                '--profile', PROF)
    check('t16a GAP without anchors is rejected before writing',
          rc == 1 and 'no anchors' in o and
          common.load(os.path.join(SCRATCH, 'src/w6.c')) == before)
    mkfile('r/t16b.csv', HEAD +
           'src/w6.c;a;func;implementation;1;GAP;@brief A.;src/w6.c:99;1\n')
    rc, o = run('apply_doc.py', os.path.join(SCRATCH, 'r/t16b.csv'), SCRATCH,
                '--profile', PROF)
    check('t16b an anchor past the end of the file is rejected',
          rc == 1 and 'outside' in o)
    mkfile('r/t16c.csv', HEAD +
           'src/w6.c;a;func;implementation;1;DOCUMENTED;@brief text on a '
           'row that writes nothing;src/w6.c:2;0\n')
    rc, o = run('doc_check.py', os.path.join(SCRATCH, 'r/t16c.csv'), SCRATCH,
                '--profile', PROF)
    check('t16c DOCUMENTED must carry no text (expect 0)',
          rc == 1 and 'must be empty' in o)
    rc, o = run('apply_doc.py', os.path.join(SCRATCH, 'r/t16c.csv'), SCRATCH,
                '--profile', PROF)
    check('t16e the writer refuses the same shape doc_check names',
          rc == 1 and 'must be empty' in o)
    mkfile('r/t16d.csv', HEAD +
           'src/w6.c;a;func;implementation;1;REWRITE;@brief A.;src/w6.c:2;1\n')
    rc, o = run('apply_doc.py', os.path.join(SCRATCH, 'r/t16d.csv'), SCRATCH,
                '--profile', PROF)
    check('t16d an unknown verdict is a named error',
          rc == 1 and 'unknown verdict' in o)

    # t17: anchor resolution against real files and real headings
    chk = __import__('doc_check')
    check('t17a a file:line inside the file resolves',
          chk.resolve(SCRATCH, 'src/w6.c:2')[0])
    check('t17b a markdown heading resolves case-insensitively (slug)',
          chk.resolve(SCRATCH, 'docs/spec/packet.md#FRAMEID')[0] and
          chk.resolve(SCRATCH, 'docs/spec/packet.md#session key ready')[0])
    check('t17c an invented heading is rejected',
          not chk.resolve(SCRATCH, 'docs/spec/packet.md#no-such-heading')[0])
    check('t17d an invented file is rejected',
          not chk.resolve(SCRATCH, 'src/nope.c:1')[0])
    check('t17e a line range must exist',
          not chk.resolve(SCRATCH, 'docs/spec/packet.md:40-60')[0])
    # mdbook carries explicit ids (`## X {#id}`, sometimes with no space) and
    # the repo cites THOSE; an ADR may be written as a path or as a bare id.
    mkfile('docs/spec/ids.md', '# T\n\n## AUTH tokens {#AUTH-tokens}\n\n'
         'x\n\n## OPEN_QUERY items{#OPEN-QUERY-items}\n\ny\n')
    mkfile('docs/decisions/ADR-013-x.md', '# ADR-013\n')
    check('t17f an mdbook {#id} anchor resolves in both spellings',
          chk.resolve(SCRATCH, 'docs/spec/ids.md#AUTH-tokens')[0] and
          chk.resolve(SCRATCH, 'docs/spec/ids.md#OPEN-QUERY-items')[0] and
          chk.resolve(SCRATCH, 'docs/spec/ids.md#auth-tokens')[0])
    check('t17g an ADR resolves as a path or as a bare id, and a missing one '
          'still fails',
          chk.resolve(SCRATCH, 'docs/decisions/ADR-013')[0] and
          chk.resolve(SCRATCH, 'ADR-013')[0] and
          not chk.resolve(SCRATCH, 'docs/decisions/ADR-099')[0])

    # t18: expect gate - a row that promises two regions may not write one
    mkfile('src/w8.c', 'static int a (void)\n{\n    return 1;\n}\n')
    mkfile('r/t18.csv', HEAD +
           'src/w8.c;a;func;implementation;1;GAP;@brief A.;src/w8.c:2;2\n')
    before = common.load(os.path.join(SCRATCH, 'src/w8.c'))
    rc, o = run('apply_doc.py', os.path.join(SCRATCH, 'r/t18.csv'), SCRATCH,
                '--profile', PROF)
    check('t18 expect mismatch aborts the file',
          rc == 1 and 'expect=2' in o and
          common.load(os.path.join(SCRATCH, 'src/w8.c')) == before)
    mkfile('r/t18b.csv', HEAD +
           'src/w8.c;a;func;implementation;1;GAP;@brief A.;src/w8.c:2;\n')
    rc, o = run('apply_doc.py', os.path.join(SCRATCH, 'r/t18b.csv'), SCRATCH,
                '--recount', '--profile', PROF)
    rr, _d = read_ledger(os.path.join(SCRATCH, 'r/t18b.csv'))
    check('t18b --recount rewrites the ledger, never the code',
          rc == 0 and rr[0]['expect'] == '1' and
          common.load(os.path.join(SCRATCH, 'src/w8.c')) == before)

    # t19: a second apply is a no-op, not a double comment
    mkfile('src/w9.c', 'static int a (void)\n{\n    return 1;\n}\n')
    mkfile('r/t19.csv', HEAD +
           'src/w9.c;a;func;implementation;1;GAP;@brief A.;src/w9.c:2;1\n')
    run('apply_doc.py', os.path.join(SCRATCH, 'r/t19.csv'), SCRATCH,
        '--profile', PROF)
    once = common.load(os.path.join(SCRATCH, 'src/w9.c'))
    rc, o = run('apply_doc.py', os.path.join(SCRATCH, 'r/t19.csv'), SCRATCH,
                '--profile', PROF)
    twice = common.load(os.path.join(SCRATCH, 'src/w9.c'))
    check('t19 re-applying is a no-op (ALREADY, zero regions)',
          rc == 0 and once == twice and 'regions written: 0' in o and
          'ALREADY' in o)

    # t20: text that would break out of the comment region is refused
    mkfile('src/w0.c', 'static int a (void)\n{\n    return 1;\n}\n')
    mkfile('r/t20.csv', HEAD +
           'src/w0.c;a;func;implementation;1;GAP;"@brief A. */ int evil()";'
           'src/w0.c:2;1\n')
    before = common.load(os.path.join(SCRATCH, 'src/w0.c'))
    rc, o = run('apply_doc.py', os.path.join(SCRATCH, 'r/t20.csv'), SCRATCH,
                '--profile', PROF)
    check('t20 a comment terminator in the ledger text never reaches the file',
          rc == 1 and 'close or open a comment' in o and
          common.load(os.path.join(SCRATCH, 'src/w0.c')) == before)

    # t21: --new-round bootstraps the round directory
    rc, o = run('doc_inventory.py', SCRATCH, '--new-round', '--profile', PROF)
    r1 = os.path.join(SCRATCH, 'build', 'c-documentation', 'round1')
    check('t21 round dir + inventory + recon caches',
          rc == 0 and os.path.isfile(os.path.join(r1, 'inventory.csv')) and
          os.path.isfile(os.path.join(r1, 'recon', 'banners.txt')) and
          os.path.isfile(os.path.join(r1, 'recon', 'dialect.txt')) and
          os.path.isfile(os.path.join(r1, 'recon', 'cites.txt')))

    # t29: the accounting line must be able to say MISMATCH. Comparing only
    # the `none` count with `<=` forgave a round that wrote regions which
    # never fired, and a fix that moves `partial` (not `none`) looked like
    # nothing happened.
    acct = os.path.join(SCRATCH, 'acct')
    mkfile('acct/inv-b.csv', 'file;entity;kind;class;decl_line;state;missing;'
           'prose\nsrc/w9.c;a;func;implementation;1;none;;n\n'
           'src/w9.c;b;func;implementation;1;none;;n\n'
           'src/w9.c;c;func;implementation;1;partial;@return;n\n'
           'src/w9.c;d;func;implementation;1;full;;n\n')
    mkfile('acct/inv-c.csv', 'file;entity;kind;class;decl_line;state;missing;'
           'prose\nsrc/w9.c;a;func;implementation;1;full;;n\n'
           'src/w9.c;b;func;implementation;1;full;;n\n'
           'src/w9.c;c;func;implementation;1;full;;n\n'
           'src/w9.c;d;func;implementation;1;full;;n\n')
    mkfile('acct/decisions.csv', HEAD +
           'src/w9.c;a;func;implementation;1;GAP;@brief A. @return int.;src/w'
           '9.c:1;1\n'
           'src/w9.c;b;func;implementation;1;GAP;@brief B. @return int.;src/w'
           '9.c:1;1\n'
           'src/w9.c;c;func;implementation;1;GAP;@return int.;src/w9.c:1;1\n'
           'src/w9.c;d;func;implementation;1;CONTRADICTORY;@brief D says wha'
           't the code does.;src/w9.c:1;1\n')
    mkfile('acct/apply.log', 'APPLIED src/w9.c [a] x1 GAP\n'
           'APPLIED src/w9.c [b] x1 GAP\nAPPLIED src/w9.c [c] x1 GAP\n'
           'APPLIED src/w9.c [d] x1 CONTRADICTORY\n')
    rc, o = run('report_skeleton.py', os.path.join(SCRATCH, 'acct'),
                '--before', os.path.join(acct, 'inv-b.csv'), '--current',
                os.path.join(acct, 'inv-c.csv'), '--root', SCRATCH)
    check('t29a moved + state-neutral rows must equal the regions written',
          rc == 0 and 'moved=3' in o and 'rows=1' in o and
          'apply.log)=4 MATCH' in o)
    mkfile('acct/apply.log', 'APPLIED src/w9.c [a] x1 GAP\n'
           'APPLIED src/w9.c [b] x1 GAP\nAPPLIED src/w9.c [c] x1 GAP\n'
           'APPLIED src/w9.c [d] x1 CONTRADICTORY\n'
           'APPLIED src/w9.c [e] x1 GAP\n')
    rc, o = run('report_skeleton.py', os.path.join(SCRATCH, 'acct'),
                '--before', os.path.join(acct, 'inv-b.csv'), '--current',
                os.path.join(acct, 'inv-c.csv'), '--root', SCRATCH)
    check('t29b a region that never fired is a MISMATCH, not a shrug',
          'MISMATCH' in o and 'regions_written(apply.log)=5' in o)

    # t22: the profile is the machine authority
    mkfile('short.json', json.dumps({'scope': {'include': ['src'],
                                               'exclude': []}}))
    rc, o = run('doc_inventory.py', SCRATCH, '--profile',
                os.path.join(SCRATCH, 'short.json'))
    check('t22a a missing profile key aborts before analysis',
          rc != 0 and 'MISSING KEY' in o.upper())
    mkfile('dup.json', '{"scope": {"include": ["src"], "exclude": []},'
           ' "K": 1, "K": 2}')
    rc, o = run('doc_inventory.py', SCRATCH, '--profile',
                os.path.join(SCRATCH, 'dup.json'))
    check('t22b a duplicate key aborts (json would keep the last silently)',
          rc != 0 and 'DUPLICATE' in o.upper())
    rc, o = run('doc_inventory.py', SCRATCH, '--profile',
                os.path.join(SCRATCH, 'none.json'))
    check('t22c no profile file: abort, never a dual default',
          rc != 0 and 'NOT FOUND' in o.upper())
    mkfile('src/mocknet_x.h', 'int mock_fn (void);\n')
    rows, di, _n = inv.survey(SCRATCH, prof, inv.scope_files(SCRATCH, prof))
    e = [x for rel, cls, ents in rows for x in ents
         if rel == 'src/mocknet_x.h' and x['kind'] == 'func']
    check('t22d the excluded class removes the entity from the gate',
          len(e) == 1 and e[0]['state'] == 'excluded')

    mkfile('docs/doxygen/Doxyfile', 'PROJECT_NAME = "fixture"\n')
    # t23: the doxygen gate degrades loudly, never silently
    mkfile('r/t23.csv', HEAD +
           'src/w6.c;a;func;implementation;1;DOCUMENTED;;src/w6.c:2;0\n')
    rc, o = run('doc_check.py', os.path.join(SCRATCH, 'r/t23.csv'), SCRATCH,
                '--profile', PROF, '--doxygen')
    check('t23a a missing doxygen prints EVIDENCE DEGRADED and does not lie',
          'EVIDENCE DEGRADED' in o)
    rc, o = run('doc_check.py', os.path.join(SCRATCH, 'r/t23.csv'), SCRATCH,
                '--profile', PROF, '--require-doxygen')
    check('t23b --require-doxygen makes the missing binary a gate failure',
          rc == 1)

    # t24: the style pass catches the dialect errors the matrix cannot see
    mkfile('src/s1.h', '/* @brief tagged inside a plain comment */\n'
           'int s1 (int x);\n')
    mkfile('src/s2.h', '/** @brief Wrong parameter name here.\n'
           ' * @param zzz Not in the signature.\n'
           ' * @return Nothing, on a void function.\n'
           ' */\nvoid s2 (int x);\n')
    mkfile('src/s3.h', '/** @brief s3.\n * @param x Value (in). */\n'
           'int s3 (int x);\n')
    prof2 = json.loads(common.load(PROF))
    rc, o = run('doc_check.py', os.path.join(SCRATCH, 'r/t23.csv'), SCRATCH,
                '--profile', PROF)
    check('t24 findings name tags in /* */, a wrong @param, @return on void'
          ' and a brief that repeats the name',
          'tags inside a /* comment' in o and '@param zzz is not a parameter'
          in o and '@return on the void function' in o and
          'repeats its name' in o)

    # t25: token-identity proof against git
    repo = os.path.join(SCRATCH, 'gitrepo')
    mkfile('gitrepo/src/g1.c', 'static int a (void)\n{\n    return 1;\n}\n')
    mkfile('gitrepo/docs/x.md', '# H\n\n## FrameID\n\ntext\n')
    env = dict(os.environ, GIT_AUTHOR_NAME='t', GIT_AUTHOR_EMAIL='t@t',
               GIT_COMMITTER_NAME='t', GIT_COMMITTER_EMAIL='t@t')
    for cmd in (['git', 'init', '-q', '.'], ['git', 'add', '.'],
                ['git', 'commit', '-q', '-m', 'base']):
        subprocess.run(cmd, cwd=repo, env=env, capture_output=True)
    prof3 = json.loads(common.load(PROF))
    prof3['scope']['include'] = ['src']
    P3 = os.path.join(repo, 'fix.json')
    with open(P3, 'w', encoding='utf-8') as fh:
        json.dump(prof3, fh, indent=1)
    mkfile('gitrepo/r/g.csv', HEAD +
           'src/g1.c;a;func;implementation;1;GAP;@brief A one-liner.;'
           'docs/x.md#frameid;1\n')
    rc, o = run('apply_doc.py', os.path.join(repo, 'r/g.csv'), repo,
                '--profile', P3)
    rc2, o2 = run('doc_check.py', os.path.join(repo, 'r/g.csv'), repo,
                  '--profile', P3, '--token-identity', '--only', 'g1.c')
    check('t25a the documentation pass proves token identity against HEAD',
          rc == 0 and rc2 == 0 and '0 problems' in o2)
    # a hand edit that moves a token must be caught by the same proof
    p = os.path.join(repo, 'src', 'g1.c')
    with open(p, 'w', encoding='utf-8', newline='') as fh:
        fh.write(common.load(p).replace('return 1;', 'return 2;'))
    rc3, o3 = run('doc_check.py', os.path.join(repo, 'r/g.csv'), repo,
                  '--profile', P3, '--token-identity', '--only', 'g1.c')
    check('t25b a code edit under cover of documentation is caught',
          rc3 == 1 and 'CHANGED' in o3.upper())

    # t28: worker-ledger merge - concatenation, and a conflict writes nothing
    mkfile('mg/decisions_a.csv', HEAD +
           'src/w6.c;a;func;implementation;1;GAP;@brief A text.;x;1\n')
    mkfile('mg/decisions_b.csv', HEAD +
           'src/w6.c;b;func;implementation;1;GAP;@brief B text.;x;1\n'
           'src/w6.c;a;func;implementation;1;GAP;@brief A text.;x;1\n')
    rc, o = run('doc_check.py', '--merge', os.path.join(SCRATCH, 'mg'))
    mrows, _d = read_ledger(os.path.join(SCRATCH, 'mg', 'decisions.csv'))
    mkfile('mg/decisions_c.csv', HEAD +
           'src/w6.c;a;func;implementation;1;GAP;@brief A DIFFERENT.;x;1\n')
    before28 = common.load(os.path.join(SCRATCH, 'mg', 'decisions.csv'))
    rc2, o2 = run('doc_check.py', '--merge', os.path.join(SCRATCH, 'mg'))
    check('t28 merge joins ledgers, absorbs twins, refuses conflicts',
          rc == 0 and len(mrows) == 2 and rc2 == 1 and 'CONFLICT' in o2 and
          common.load(os.path.join(SCRATCH, 'mg', 'decisions.csv')) ==
          before28)

    # t27: double-blind worksheet over a documentation ledger. Agreement is
    # verdict + anchors, never prose: two authors of the same truth write
    # different sentences, and a worksheet that called every row a clash would
    # be ignored by the adjudicator it exists to serve.
    mkfile('db/A.csv', HEAD +
           'src/w6.c;a;func;implementation;1;GAP;@brief One phrasing.;x;1\n'
           'src/w6.c;b;func;implementation;1;GAP;@brief Only A.;x;1\n'
           'src/w6.c;c;func;implementation;1;GAP;@brief C says one.;x;1\n')
    mkfile('db/B.csv', HEAD +
           'src/w6.c;a;func;implementation;1;GAP;@brief Another '
           'sentence.;x;1\n'
           'src/w6.c;c;func;implementation;1;CONTRADICTORY;@brief C says '
           'another.;x;1\n'
           'src/w6.c;d;func;implementation;1;GAP;@brief Only B.;x;1\n')
    rc, o = run('doc_check.py', os.path.join(SCRATCH, 'db/A.csv'), SCRATCH,
                '--against', os.path.join(SCRATCH, 'db/B.csv'),
                '--profile', PROF)
    check('t27 diff of two doc ledgers names agree/clash/only',
          'agree=1' in o and 'clash=1' in o and 'only-A=1' in o and
          'only-B=1' in o and '[verdict differ]' in o and rc == 1 and
          'A: @brief One phrasing.' not in o)

    # t26: repo style of the tooling itself (the skill obeys its own doctrine)
    bad_head, bad_bridge, bad_wrap = [], [], []
    libs = {nm[:-3] for nm in names
            if "__name__ == '__main__'" not in texts[nm]}
    bridge = sorted(libs)[0] if libs else 'audit_common'
    for nm in names:
        ls = texts[nm].splitlines()
        if not ls[0].startswith('"""' + nm + ' \u2014 '):
            bad_head.append(nm)
        if (not texts[nm].endswith('\n')
                or any(len(l) > 80 or '\t' in l or l != l.rstrip()
                       for l in ls)):
            bad_wrap.append(nm)
        if nm[:-3] in libs:
            if any(l.startswith(('import ' + bridge, 'from ' + bridge,
                                 'import doc_', 'from doc_'))
                   for l in ls):
                bad_bridge.append(nm)
            continue
        if ('sys.dont_write_bytecode = True' not in texts[nm]
                or 'sys.path.insert(0,' not in texts[nm]
                or not any(l.startswith('import ' + bridge + ' as common')
                           for l in ls)):
            bad_bridge.append(nm)
    t26bad = sorted(set(bad_head + bad_bridge + bad_wrap))
    check('t26 python repo style (header/bridge/80col/eof)'
          + ('' if not t26bad else ' offenders=' + ','.join(t26bad)),
          not t26bad)

    # t43: the content-addressed parse cache (re-execution speed). A file
    # parsed twice in one run is parsed once; callers may annotate their
    # entities without poisoning the cached answer; and a hit still feeds
    # decl_index exactly like a fresh parse.
    c0, h0 = inv.parse_stats()
    s43 = '#define T43K 1\nint t43f(int a);\n'
    e1 = inv.parse_file('t43.h', s43, 'header', {})
    c1, h1 = inv.parse_stats()
    e2 = inv.parse_file('t43.h', s43, 'header', {})
    c2, h2 = inv.parse_stats()
    check('t43 second parse of the same content is a cache hit',
          h1 == h0 and h2 == h1 + 1 and c2 == c1 + 1 and
          [x['entity'] for x in e1[0]] == [x['entity'] for x in e2[0]])
    e1[0][0]['flags'].append('poison')
    e3, _, _, _ = inv.parse_file('t43.h', s43, 'header', None)
    check('t43b entities are caller-owned copies',
          'poison' not in e3[0]['flags'])
    i1, i2 = {}, {}
    inv.parse_file('t43.h', s43, 'header', i1)
    inv.parse_file('t43.h', s43, 'header', i2)
    check('t43c a cache hit replays the decl_index feed',
          i1 == i2 == {'t43f': ['t43.h']})

    # t44: doc_check._load memoizes by (path, mtime, size) - the ledger
    # reads each file once per row, and a rewrite must never read stale.
    p44 = mkfile('t44/inc.h', 'int t44(void);\n')
    a1 = chk._load(p44)
    a2 = chk._load(p44)
    check('t44 repeat loads are served from memory', a1 is a2)
    mkfile('t44/inc.h', 'long t44b(void);\n')
    check('t44b a rewrite changes the key, never a stale read',
          't44b' in chk._load(p44) and 'int t44(' not in chk._load(p44))

    # t45: scope_subset - the engine runs on one file and its dependents,
    # and an unresolvable seed is a note, never a silent drop.
    mkfile('t45/sources/a.c', '#include "a.h"\n#include "util.h"\n'
           'int a(void);\n')
    mkfile('t45/sources/a.h', '#ifndef A_H\n#define A_H\n#endif\n')
    mkfile('t45/sources/b.c', '#include "a.h"\nint b(void);\n')
    mkfile('t45/sources/util.h', '#define U 1\nint u(void);\n')
    tree45 = [(os.path.join(SCRATCH, 't45', 'sources', f), 'sources/' + f)
              for f in ('a.c', 'a.h', 'b.c', 'util.h')]
    sub, _n45 = inv.scope_subset(tree45, ['a.c'])
    check('t45 seeds-only selects exactly the seed',
          [r for _p, r in sub] == ['sources/a.c'])
    subd, _n45 = inv.scope_subset(tree45, ['a.c'], with_deps=True)
    check('t45b --deps closes the include graph both ways',
          sorted(r for _p, r in subd) ==
          ['sources/a.c', 'sources/a.h', 'sources/b.c', 'sources/util.h'])
    _s, n45b = inv.scope_subset(tree45, ['zz.c'])
    check('t45c an unresolvable seed is a printed note, never silent',
          len(n45b) == 1 and 'not in the audit surface' in n45b[0])

    # t46: --only/--deps end to end - LEDGER rows and the STRUCTURAL walk
    # narrow together; apply --only writes one file and names the outside.
    mkfile('t46/src/only.c', '#include "only.h"\nint only_f(void);\n')
    mkfile('t46/src/only.h', 'int only_f(void);\n')
    mkfile('t46/src/other.c', 'int other_f(void);\n')
    mkfile('t46/R/decisions.csv', HEAD +
           'src/only.c;only_f;func;implementation;2;GAP;'
           '@brief One.;src/only.h:1;1\n'
           'src/other.c;other_f;func;implementation;1;GAP;'
           '@brief Two.;src/only.h:1;1\n')
    rc, o = run('doc_check.py', os.path.join(SCRATCH, 't46/R/decisions.csv'),
                os.path.join(SCRATCH, 't46'), '--only', 'only.c',
                '--deps', '--profile', PROF)
    check('t46 --only --deps narrows LEDGER and STRUCTURAL together',
          rc == 0 and 'SCOPE: --only selected 2 file(s)' in o and
          'kept 1 ledger row' in o)
    rc, o = run('apply_doc.py', os.path.join(SCRATCH, 't46/R/decisions.csv'),
                os.path.join(SCRATCH, 't46'), '--dry', '--only', 'only.c',
                '--profile', PROF)
    check('t46b apply --only writes one file, reports the outside row',
          rc == 0 and 'keeps 1 row(s)' in o and 'src/other.c' in o)


    # t47: the families carry their evidence as <exemplar basename>:N
    # citations, and the exemplar moves with every content round - when it
    # does, the docs start lying. The guard checks bounds and blank ranges
    # over a fixture (selftest stays repo-free), then runs over the real
    # tree when the current directory has one: exemplar path and the
    # load-bearing quote map come from the profile; absent = dormant.
    def cite_guard(fam_dir, exemplar_path):
        if not (os.path.isdir(fam_dir) and os.path.isfile(exemplar_path)):
            return None
        import re as _re
        src = open(exemplar_path, encoding='utf-8',
                   errors='replace').read().split('\n')
        bad = []
        rx = _re.compile(_re.escape(os.path.basename(exemplar_path))
                         + r':(\d+)(?:-(\d+))?')
        for f in sorted(os.listdir(fam_dir)):
            if not f.endswith('.md'):
                continue
            doc = open(os.path.join(fam_dir, f), encoding='utf-8').read()
            for m in rx.finditer(doc):
                lo = int(m.group(1))
                hi = int(m.group(2) or m.group(1))
                if (lo < 1 or hi < lo or hi > len(src)
                        or not any(src[i - 1].strip()
                                   for i in range(lo, hi + 1))):
                    bad.append('%s cites %s' % (f, m.group(0)))
        return bad

    mkfile('t47/references/x.md', 'evidence proj.h:2 and proj.h:4-6\n')
    mkfile('t47/include/proj/proj.h', 'a\nb\n\n\n')
    g47 = cite_guard(os.path.join(SCRATCH, 't47', 'references'),
                     os.path.join(SCRATCH, 't47', 'include', 'proj',
                                  'proj.h'))
    check('t47 citation guard catches a blank/over-range cite',
          g47 == ['x.md cites proj.h:4-6'])
    g47n = cite_guard(os.path.join(SCRATCH, 't47', 'nope'),
                      os.path.join(SCRATCH, 't47', 'nope'))
    check('t47b the guard skips when there is no exemplar', g47n is None)
    cwd47 = os.getcwd()
    fam47 = os.path.join(cwd47, '.agents', 'skills',
                         'c-documentation-audit', 'references',
                         'detections')
    pf47 = os.path.join(cwd47, '.agents', 'skills',
                        'c-documentation-audit', 'profiles',
                        'c-documentation.json')
    prof47 = (json.load(open(pf47, encoding='utf-8'))
              if os.path.isfile(pf47) else None)
    exe47 = (os.path.join(cwd47, prof47['exemplar']['path'])
             if prof47 and prof47.get('exemplar') else None)
    # absent exemplar = dormant: never open() a path that is not there
    # (the comment above promised this; the want47 gate below must too).
    have47 = bool(exe47 and os.path.isfile(exe47))
    g47r = cite_guard(fam47, exe47) if have47 else None
    check('t47c every family citation lands on real exemplar lines',
          g47r is None or g47r == [])
    want47 = ([tuple(w) for w in
               (prof47.get('dialect') or {}).get('exemplar_quotes', [])]
              if have47 else [])
    if want47:
        src47 = open(exe47, encoding='utf-8',
                     errors='replace').read().split('\n')
        miss47 = [w for w in want47
                  if w[1] not in '\n'.join(src47[w[0] - 1:w[0] + 3])]
        check('t47d the load-bearing exemplar quotes still hold',
              not miss47)
    else:
        check('t47d the load-bearing exemplar quotes still hold', True)

    # t48: a given-but-missing ledger fails - never a green structural
    # pass over a ledger the checker never saw (DOC-3).
    rc, o = run('doc_check.py', os.path.join(SCRATCH, 'no-such.csv'),
                SCRATCH, '--profile', PROF)
    check('t48 a given-but-missing ledger is an error, not green',
          rc == 1 and 'LEDGER ERROR' in o and 'not found' in o)

    # t49: structural gaps charge a full gate run; a --only pilot
    # reports them uncharged (DOC-3).
    mkfile('t49/src/x.h', 'int x49 (int v);\n')
    mkfile('t49/R/x.csv', HEAD +
           'src/x.h;x49;func;internal-header;1;GAP;@brief X.;'
           'src/x.h:1;1\n')
    rc, o = run('doc_check.py', os.path.join(SCRATCH, 't49/R/x.csv'),
                os.path.join(SCRATCH, 't49'), '--profile', PROF)
    check('t49a full gate charges structural gaps',
          rc == 1 and 'STRUCTURAL GAPS' in o and 'charged to the gate' in o)
    rc, o = run('doc_check.py', os.path.join(SCRATCH, 't49/R/x.csv'),
                os.path.join(SCRATCH, 't49'), '--only', 'x.h',
                '--profile', PROF)
    check('t49b --only pilot reports gaps uncharged',
          rc == 0 and 'not charged (--only pilot)' in o)

    # t50: a const-only .c file is not stateful - the state check runs
    # before annotate() sets the const flag, so it must read `extra`
    # (DOC-4).
    ents, *_ = inv.annotate_file(prof, 'src/constonly.c',
                                 'const int ONLY50 = 1;\n'
                                 'static int f50 (void)\n{\n    return 1;\n}\n')
    fe = [e for e in ents if e['kind'] == 'file'][0]
    check('t50 const-only module owes no @par Invariants',
          'state' not in fe['flags'] and
          '@par Invariants' not in fe['missing'])
    ents, *_ = inv.annotate_file(prof, 'src/mutonly.c',
                                 'int MUT50 = 1;\n'
                                 'static int f50b (void)\n{\n'
                                 '    return 1;\n}\n')
    fe = [e for e in ents if e['kind'] == 'file'][0]
    check('t50b a mutable global still makes the module stateful',
          'state' in fe['flags'])

    # t51: a standalone @paramdir satisfies the @paramdir requirement
    # (DOC-5); @param alone, without a direction, does not.
    ents, *_ = inv.annotate_file(
        prof, 'src/pd51.h',
        '/** @brief Do it.\n * @param v Value.\n * @paramdir v (in).\n'
        ' * @return 0 ok. */\nint pd51 (int v);\n')
    fe = [e for e in ents if e['kind'] == 'func'][0]
    check('t51 standalone @paramdir counts',
          fe['state'] == 'full' and fe['missing'] == '')
    ents, *_ = inv.annotate_file(prof, 'src/pd51b.h',
                                 '/** @brief Do it.\n * @param v Value.\n'
                                 ' * @return 0 ok. */\nint pd51b (int v);\n')
    fe = [e for e in ents if e['kind'] == 'func'][0]
    check('t51b @param without a direction still owes @paramdir',
          '@paramdir(v)' in fe['missing'])

    # t52: merge conflicts on any adjudicated field, not only text
    # (DOC-11).
    mkfile('mg2/decisions_a.csv', HEAD +
           'src/w6.c;a;func;implementation;1;GAP;@brief A.;x;1\n')
    mkfile('mg2/decisions_b.csv', HEAD +
           'src/w6.c;a;func;implementation;2;GAP;@brief A.;x;1\n')
    rc, o = run('doc_check.py', '--merge',
                os.path.join(SCRATCH, 'mg2'))
    check('t52 decl_line-only difference is a merge conflict',
          rc == 1 and 'CONFLICT' in o and
          not os.path.isfile(os.path.join(SCRATCH, 'mg2',
                                           'decisions.csv')))
    mkfile('mg3/decisions_a.csv', HEAD +
           'src/w6.c;a;func;implementation;1;GAP;@brief A.;x;1\n')
    mkfile('mg3/decisions_b.csv', HEAD +
           'src/w6.c;a;func;implementation;1;GAP;@brief A.;y;1\n')
    rc, o = run('doc_check.py', '--merge',
                os.path.join(SCRATCH, 'mg3'))
    check('t52b anchors-only difference is a merge conflict',
          rc == 1 and 'CONFLICT' in o)

    # t53: token_identity fails when git itself fails (DOC-12).
    check('t53 token_identity fails on an unknown git base',
          chk.token_identity(repo, prof3, 'no-such-ref-xyz') == 1)
    import tempfile as tf53
    rc, o = run('report_skeleton.py', os.path.join(SCRATCH, 'acct'),
                '--before', os.path.join(acct, 'inv-b.csv'), '--current',
                os.path.join(acct, 'inv-c.csv'),
                '--root', tf53.mkdtemp())
    check('t53b report_skeleton prints head=? outside a git repo',
          'head=?' in o)

    # t54: the shipped profile declares func_public for test/tool too,
    # so a definition documented at its declaration is exempt there
    # exactly as in implementation (DOC-13).
    real_prof = json.load(open(os.path.join(HERE, '..', 'profiles',
                                     'c-documentation.json'),
                                    encoding='utf-8'))
    check('t54 test/tool matrices declare func_public',
          real_prof['doc_contract']['matrix']['test'].get('func_public')
          == [] and
          real_prof['doc_contract']['matrix']['tool'].get('func_public')
          == [])

    # t55: --format drift is an ERROR (exit 1), and both streams are
    # re-proved - a directive-keyword edit is invisible to tokens()
    # alone (DOC-6, DOC-8).
    import types as types55
    ad55 = __import__('apply_doc')
    p55 = mkfile('f55/src/f55.c',
                 '#include <x.h>\nstatic int f55 (void)\n{\n'
                 '    return 1;\n}\n')
    src55 = common.load(p55)
    fake55 = mkfile('f55/fake.py',
                    'import sys\n'
                    'p = sys.argv[-1]\n'
                    't = open(p).read().replace('
                    "'return 1;', 'return 2;')\nopen(p, 'w').write(t)\n")
    r55 = ad55._format(types55.SimpleNamespace(clang_format=fake55),
                       {'formatter': {'binary': 'fake',
                                       'args': ['-i', '--style=file']}},
                       {'src/f55.c': (p55, src55, False, src55)})
    check('t55 token drift after --format is an ERROR',
          r55.startswith('ERROR') and 'drift' in r55)
    mkfile('f55/src/f55.c', src55)
    fake55b = mkfile('f55/fake2.py',
                     'import sys\n'
                     'p = sys.argv[-1]\n'
                     "t = open(p).read().replace('#include', '#includ')\n"
                     "open(p, 'w').write(t)\n")
    r55b = ad55._format(types55.SimpleNamespace(clang_format=fake55b),
                        {'formatter': {'binary': 'fake',
                                        'args': ['-i', '--style=file']}},
                        {'src/f55.c': (p55, src55, False, src55)})
    check('t55b code-stream-only drift after --format is an ERROR',
          r55b.startswith('ERROR') and 'drift' in r55b)

    # t56: the banner pair is measured from the profile, not hardcoded
    # (DOC-17).
    hard56, info56 = chk.lint_dialect(
        SCRATCH, 'src/b56.h',
        '/* ==== Nope ==== */\n/* ---- */\nint b56;\n', [],
        {'dialect': {'banner_families': [{'char': '-', 'count': 4}]}})
    check('t56 profile-declared banner pair is enforced',
          len(info56) == 1 and 'banner family' in info56[0])
    # t56b: the run is measured on the LEADING dashes only - a trailing
    # run padded to the column must not double-count and flag a
    # legitimate two-sided banner (round5: every sub-banner in the tree).
    _h56b, info56b = chk.lint_dialect(
        SCRATCH, 'src/b56b.h',
        '/* --- addresses ' + '-' * 57 + ' */\n'
        '/* ---- opaque handles ---- */\n'
        '/* ---------- relay side ---------- */\n'
        'int b56b;\n',
        [], {'dialect': {'banner_families': [{'char': '-', 'min': 3}]}})
    check('t56b leading-run banner with padded trailing run passes',
          info56b == [])
    # t56c: an exact 'count' still means the leading run, not the total.
    _h56c, info56c = chk.lint_dialect(
        SCRATCH, 'src/b56c.h',
        '/* ---- */\n/* ----- title ----- */\nint b56c;\n', [],
        {'dialect': {'banner_families': [{'char': '-', 'count': 4}]}})
    check('t56c count matches the leading run exactly',
          len(info56c) == 1 and 'banner family' in info56c[0])
    # t56d: an over-width doc continuation line without '@' is charged
    # too (the old check only measured lines carrying a tag).
    sp56d = chk.style_problems(
        SCRATCH, 'src/w56d.h',
        '/** @brief Short.\n * a continuation line with no tag that runs '
        'well past the eighty column budget for this fixture.\n */\n'
        'int w56d;\n', [], 80)
    check('t56d over-width doc continuation without a tag is charged',
          any('over 80 cols' in s for s in sp56d))
    # t64: a list continuation starting with '-1' is prose, not a bullet:
    # the dash is content (round6: the engine ate the -1 of the return
    # convention from the tormin.h banner).
    b64, _o64 = __import__('apply_doc').compose_block(
        ['- A call that can fail returns 0 on success and',
         '  -1 (or NULL) on failure; consult last_error().'], 0, 80)
    check('t64 a continuation starting -1 keeps its value',
          '-1 (or NULL)' in b64)
    # t65: @code content is verbatim and a literal backslash-n in a C
    # string survives the ledger escape round-trip (round6: "%s\n" was
    # split into two lines and the example body was dedented).
    cell65 = ('@brief Example.\\n@code\\n    fprintf(stderr, "%s\\\\n", '
              'err());\\n    return 1;\\n@endcode')
    lines65 = __import__('apply_doc').unescape(cell65)
    check('t65a doubled backslash-n restores one literal backslash-n',
          lines65[2] == '    fprintf(stderr, "%s\\n", err());')
    b65, _o65 = __import__('apply_doc').compose_block(lines65, 0, 80)
    check('t65b @code body keeps indentation and the string literal',
          ' *     fprintf(stderr, "%s\\n", err());' in b65)

    # t57: compose_block honours the profile continuation (DOC-18).
    body57, _ = ad55.compose_block(
        ['@brief A long brief that will wrap onto a second line when '
         'composed at eighty columns wide for the fixture.'], 0, 80,
        continuation=' | ')
    check('t57 profile continuation drives the wrap column',
          body57.splitlines()[1].startswith(' | '))

    # t58: stacked declarators - above-blocks distribute positionally
    # (round4: the first declarator claimed every block above the line).
    src58 = ('typedef struct\n{\n'
             '    /** @brief First. */\n\n'
             '    /** @brief Second. */\n\n'
             '    /** @brief Third. */\n'
             '    int a, b, c;\n} s58_t;\n')
    ents, *_ = inv.annotate_file(prof, 'src/t58.h', src58)
    m58 = {e['entity']: e for e in ents if e['kind'] == 'member'}
    check('t58 stacked above-blocks credit every declarator in order',
          all(m58[k]['state'] == 'full' for k in m58
              if k.endswith(('.a', '.b', '.c'))))
    src58b = ('typedef struct\n{\n'
              '    /** @brief Only first. */\n'
              '    int a, b, c;\n} s58b_t;\n')
    ents, *_ = inv.annotate_file(prof, 'src/t58b.h', src58b)
    m58b = {e['entity']: e for e in ents if e['kind'] == 'member'}
    check('t58b one block above a stacked line credits only the first',
          sum(1 for k, v in m58b.items() if v['state'] == 'full'
              and k.endswith(('.a', '.b', '.c'))) == 1)

    # t59: a wrapped declarator list writes the trailing gloss on the
    # NEXT declarator's line (ntor.h shape): it belongs to the
    # declarator that precedes it, not to the next one.
    src59 = ('typedef struct\n{\n'
             '    uint8_t x[32], /**< Ephemeral secret. */ X[32],\n'
             '        /**< Ephemeral public key. */ B[32], id_digest[20];\n'
             '} s59_t;\n')
    ents, *_ = inv.annotate_file(prof, 'src/t59.h', src59)
    m59 = {e['entity']: e for e in ents if e['kind'] == 'member'}
    check('t59 wrapped trailing glosses credit their preceding declarator',
          m59['s59_t.x']['state'] == 'full'
          and m59['s59_t.X']['state'] == 'full'
          and m59['s59_t.B']['state'] == 'none')

    # t60: a prototype folds onto a fully documented definition in the
    # same file (round4: 31 folded prototypes counted as gaps forever).
    src60 = ('static int helper (int a);\n'
             '/** @brief Helper.\n'
             ' * @param a Input (in).\n'
             ' * @return 0 on success. */\n'
             'static int\nhelper (int a)\n{\n    return a;\n}\n')
    ents, *_ = inv.annotate_file(prof, 'src/t60.c', src60)
    f60 = {e['shape']: e for e in ents
           if e['kind'] == 'func' and e['entity'] == 'helper'}
    check('t60 prototype folds onto a documented definition',
          f60['proto']['state'] == 'full' and 'folded' in f60['proto']['flags'])
    src60b = ('static int helper2 (int a);\n'
              'static int\nhelper2 (int a)\n{\n    return a;\n}\n')
    ents, *_ = inv.annotate_file(prof, 'src/t60b.c', src60b)
    f60b = {e['shape']: e for e in ents
            if e['kind'] == 'func' and e['entity'] == 'helper2'}
    check('t60b undocumented definition leaves the prototype a gap',
          f60b['proto']['state'] == 'none')

    # t61: a valueless #define that reuses a guard name mid-file is a
    # real macro (round4 _CRT_SECURE_NO_WARNINGS vanished after its
    # trailing comment was migrated to a block above).
    src61 = ('#ifndef W61_H\n#define W61_H\n'
             '#ifndef _CRT_SECURE_NO_WARNINGS\n'
             '/** @brief Suppress deprecation warnings. */\n'
             '#define _CRT_SECURE_NO_WARNINGS\n#endif\n'
             'int w61 (void);\n#endif\n')
    ents, *_ = inv.annotate_file(prof, 'src/t61.h', src61)
    mac61 = {e['entity']: e for e in ents if e['kind'] == 'macro'}
    check('t61 documented guard-named macro stays in the inventory',
          '_CRT_SECURE_NO_WARNINGS' in mac61
          and mac61['_CRT_SECURE_NO_WARNINGS']['state'] == 'full'
          and 'W61_H' not in mac61)

    # t62: an above-block between two declarators of one statement
    # documents the LATER declarator (rend_e2e.h X shape).
    src62 = ('typedef struct\n{\n'
             '    uint8_t x[32],\n'
             '        /** @brief Public half of x. */\n'
             '        X[32];\n} s62_t;\n')
    ents, *_ = inv.annotate_file(prof, 'src/t62.h', src62)
    m62 = {e['entity']: e for e in ents if e['kind'] == 'member'}
    check('t62 inter-declarator block credits the later declarator',
          m62['s62_t.X']['state'] == 'full')

    # t63: the engine never splits a stacked declaration: a short gloss
    # lands as a trailing form, a long one refuses the row and keeps
    # the file byte-intact (round4 ntor.h damage).
    mkfile('src/w63.h', 'typedef struct\n{\n    int a, b;\n} s63_t;\n')
    mkfile('r/t63.csv', HEAD
           + 'src/w63.h;s63_t.b;member;internal-header;3;GAP;'
           + '@brief Second.;src/w63.h:3;1\n')
    rc, o = run('apply_doc.py', os.path.join(SCRATCH, 'r/t63.csv'),
                SCRATCH, '--profile', PROF)
    t63 = common.load(os.path.join(SCRATCH, 'src/w63.h'))
    check('t63a a short stacked gloss lands trailing',
          rc == 0 and 'int a, b; /**< Second. */' in t63.replace('\n', ' ')
          or rc == 0 and '/**< Second. */' in t63
          and 'int a, b;' in t63)
    mkfile('src/w63b.h', 'typedef struct\n{\n    int a, b;\n} s63b_t;\n')
    mkfile('r/t63b.csv', HEAD
           + 'src/w63b.h;s63b_t.b;member;internal-header;3;GAP;@brief '
           + 'wilbur ' * 10 + 'long.;src/w63b.h:3;1\n')
    rc, o = run('apply_doc.py', os.path.join(SCRATCH, 'r/t63b.csv'),
                SCRATCH, '--profile', PROF)
    check('t63b a long stacked gloss refuses instead of splitting',
          rc == 1 and common.load(os.path.join(
              SCRATCH, 'src/w63b.h')) ==
          'typedef struct\n{\n    int a, b;\n} s63b_t;\n')

    # t67: spacing_offsets charges a welded prototype block but keeps
    # the two densities that are the point - stacked blocks and a
    # constant table (pilot: channel.h vs cell.h).
    src67 = ('#ifndef T67_H\n#define T67_H\n'
             '/** @brief First. */\nint t67_first (void);\n'
             '/** @brief Second. */\nint t67_second (void);\n\n'
             '/** @brief Command 0. */\n#define T67_CMD0 0\n'
             '/** @brief Command 1. */\n#define T67_CMD1 1\n'
             'typedef struct\n{\n'
             '    /** @brief Field. */\n    int f;\n} t67_t;\n#endif\n')
    ents67, *_ = inv.annotate_file(prof, 'src/t67.h', src67)
    offs67 = __import__('apply_doc').spacing_offsets(src67, ents67)
    check('t67 welded prototypes charged, table run and brace flush kept',
          len(offs67) == 2
          and [src67[:o].count('\n') for o in offs67] == [2, 4])
    # t68: the checker charges a weld on a structural run, not only
    # for files a ledger row touches.
    hard68, _i68 = chk.lint_dialect(
        SCRATCH, 'src/t67.h', src67, ents67, prof)
    check('t68 lint_dialect charges the welded block',
          any('welded' in h for h in hard68))
    # t69: --spacing inserts exactly one blank line, proves both
    # streams, and is idempotent on a second run.
    mkfile('src/w69.h', '#ifndef W69_H\n#define W69_H\n'
                        '/** @brief First. */\nint w69_first (void);\n'
                        '/** @brief Second. */\nint w69_second (void);\n'
                        '#endif\n')
    rc, o = run('apply_doc.py', '--spacing', SCRATCH, '--only', 'w69.h',
                '--profile', PROF)
    t69 = common.load(os.path.join(SCRATCH, 'src/w69.h'))
    check('t69 --spacing inserts one blank and re-proves',
          rc == 0 and 'int w69_first (void);\n\n/** @brief Second.' in t69)
    rc, o = run('apply_doc.py', '--spacing', SCRATCH, '--only', 'w69.h',
                '--profile', PROF)
    check('t69b second --spacing run is a no-op',
          rc == 0 and 'TOTAL blank lines inserted: 0' in o
          and common.load(os.path.join(SCRATCH, 'src/w69.h')) == t69)
    # t70: a function after a chain of multi-line string #defines is
    # still a declaration (pilot: test_rend.c load_hex vanished behind
    # the KAT_BLIND_* defines - macro_regions tested the whole
    # accumulated text instead of the last line).
    src70 = ('#define T70_A "aaa" \\\n    "bbb"\n'
             '#define T70_B "ccc" \\\n    "ddd"\n\n'
             'static void\nt70_helper (void)\n{\n}\n')
    ents70, *_ = inv.annotate_file(prof, 'src/t70.c', src70)
    check('t70 function after multi-line string defines is parsed',
          any(e['entity'] == 't70_helper' and e['kind'] == 'func'
              and e['shape'] == 'def' for e in ents70))
    # t71: a parameter named `line` is a parameter (KW drop hid it),
    # and a `void *` return is not a void function (pilot: tm_line_len
    # and tm_malloc were both misclassified, hiding real GAPs).
    src71 = ('size_t t71_len (const char * line, const char * end);\n'
             'void * t71_alloc (size_t n);\n'
             'void t71_void (void);\n')
    ents71, *_ = inv.annotate_file(prof, 'src/t71.h', src71)
    m71 = {e['entity']: e for e in ents71}
    check('t71 param named line and void* return classify correctly',
          'line' in m71['t71_len']['params']
          and not m71['t71_alloc']['void']
          and m71['t71_void']['void'])
    print('-' * 50)

    print('SELFTEST GREEN' if not FAILS else 'SELFTEST FAILED: '
          + '; '.join(FAILS))
    sys.exit(1 if FAILS else 0)


if __name__ == '__main__':
    main()
