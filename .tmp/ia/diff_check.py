# Diff verifier: for every changed source line, the ONLY difference must be
# identifier text (1-char old -> mapped new). Any other change (operator,
# literal, call target, line count) is reported.
import subprocess
import re
import sys

files = subprocess.run(['git', 'diff', '--name-only', '--', 'sources', 'include',
                        'tests', 'tools'],
                       capture_output=True, text=True).stdout.split()

# legal token->{names} maps per file, from the apply report
import json, collections
maps = collections.defaultdict(lambda: collections.defaultdict(set))
for ln in open('.tmp/ia/apply3.txt', encoding='utf-8-sig').read().splitlines():
    m = re.search(r'(?:SEG|MEMBER|GLOBAL)\s+(\S+) \[(\w)->(\w+)\]', ln)
    if m:
        maps[m.group(1).replace('\\', '/')][m.group(2)].add(m.group(3))

def toks(s):
    return re.findall(r'\w+|[^\w\s]', s)

def code_toks(s):
    # blank comments/strings? NO - keep strings (they are code bytes), strip
    # comments only, then tokenize ignoring whitespace.
    import io
    out = []
    i, n = 0, len(s)
    while i < n:
        c = s[i]
        if c == '/' and i + 1 < n and s[i+1] == '/':
            j = s.find('\n', i)
            j = n if j < 0 else j
            i = j
        elif c == '/' and i + 1 < n and s[i+1] == '*':
            j = s.find('*/', i)
            j = n if j < 0 else j + 2
            i = j
        else:
            out.append(c)
            i += 1
    return toks(''.join(out))

problems = 0
for f in files:
    old = subprocess.run(['git', 'show', f'HEAD:{f}'], capture_output=True,
                         text=True).stdout.split('\n')
    new = open(f.replace('/', '\\'), encoding='utf-8').read().split('\n')
    if len(old) != len(new):
        print(f"LINECOUNT DIFF {f}: {len(old)} vs {len(new)}")
        problems += 1
        continue
    mapping = maps.get(f, {})
    for i, (a, b) in enumerate(zip(old, new), 1):
        if a == b:
            continue
        ta, tb = toks(a), toks(b)
        if len(ta) != len(tb):
            print(f"TOKEN COUNT DIFF {f}:{i}:\n  -{a}\n  +{b}")
            problems += 1
            continue
        ok = True
        for x, y in zip(ta, tb):
            if x == y:
                continue
            # a rename is legal only: x is 1-char and y in mapping[x]
            if re.fullmatch(r'[A-Za-z]', x) and y in mapping.get(x, ()):
                continue
            ok = False
            break
        if not ok:
            print(f"NON-RENAME CHANGE {f}:{i}:\n  -{a}\n  +{b}")
            problems += 1

print(f"files: {len(files)}, problems: {problems}")
sys.exit(1 if problems else 0)
