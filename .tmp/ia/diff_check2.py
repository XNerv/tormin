# Diff verifier v2: HEAD -> worktree per changed file. Code tokens only
# (comments/strings blanked, whitespace ignored: reflow-proof). Every token
# difference must be an identifier rename 1-char -> mapped new name.
import subprocess
import re
import sys

sys.path.insert(0, '.')

def blank(src):
    out = []
    i, n = 0, len(src)
    while i < n:
        c = src[i]
        if c == '/' and i + 1 < n and src[i + 1] == '/':
            j = src.find('\n', i)
            j = n if j < 0 else j
            out.append(' ' * (j - i))
            i = j
        elif c == '/' and i + 1 < n and src[i + 1] == '*':
            j = src.find('*/', i)
            j = n if j < 0 else j + 2
            out.append(''.join(ch if ch == '\n' else ' ' for ch in src[i:j]))
            i = j
        elif c in '"\'':
            q = c
            j = i + 1
            while j < n:
                if src[j] == '\\':
                    j += 2
                    continue
                if src[j] == q:
                    j += 1
                    break
                if src[j] == '\n':
                    break
                j += 1
            seg = src[i:j]
            # sentinel token: identical content -> identical token
            out.append('\x01%08x' % (hash(seg) & 0xFFFFFFFF))
            i = j
        else:
            out.append(c)
            i += 1
    return ''.join(out)


def toks(src):
    return re.findall(r'\w+|[^\w\s]', blank(src))


files = subprocess.run(['git', 'diff', '--name-only', '--', 'sources', 'include',
                        'tests', 'tools'],
                       capture_output=True, text=True).stdout.split()

maps = {}
for rep in ('.tmp/ia/apply3.txt', '.tmp/ia/apply_r2.txt'):
    for ln in open(rep, encoding='utf-8-sig').read().splitlines():
        m = re.search(r'(?:SEG|MEMBER|GLOBAL)\s+(\S+) \[(\w+)->(\w+)\]', ln)
        if m:
            maps.setdefault(m.group(1).replace('\\', '/'), {}) \
                .setdefault(m.group(2), set()).add(m.group(3))
# paired follow-along: r2 (2-char) travels with the r rename, same entity
maps.setdefault('tests/unit/test_ntor.c', {}).setdefault('r2', set()).add(
    'resp2')
# rc (round-1 name of the recognized flag) -> final name, same entity
maps.setdefault('tests/unit/test_circuit.c', {}).setdefault('rc',
                                                           set()).add(
    'recognized')

problems = 0
for f in files:
    old = subprocess.run(['git', 'show', f'HEAD:{f}'], capture_output=True,
                         text=True).stdout
    new = open(f.replace('/', '\\'), encoding='utf-8').read()
    ta, tb = toks(old), toks(new)
    sm = difflib = __import__('difflib').SequenceMatcher(None, ta, tb)
    for tag, i1, i2, j1, j2 in sm.get_opcodes():
        if tag == 'equal':
            continue
        xa, xb = ta[i1:i2], tb[j1:j2]
        if len(xa) != len(xb):
            print(f"NON-RENAMES {f} opcode {tag}: {xa[:6]} -> {xb[:6]}")
            problems += 1
            continue
        bad = None
        for x, y in zip(xa, xb):
            if x == y:
                continue
            if y in maps.get(f, {}).get(x, ()) and (
                    re.fullmatch(r'[A-Za-z]', x) or x in ('r2', 'rc')):
                continue
            bad = (x, y)
            break
        if bad:
            print(f"ILLEGAL TOKEN CHANGE {f}: {bad[0]} -> {bad[1]} "
                  f"({tag} {xa[:4]}...)")
            problems += 1

print(f"files: {len(files)}, problems: {problems}")
sys.exit(1 if problems else 0)
