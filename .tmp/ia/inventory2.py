# Single-character identifier inventory for tormin project code (v2).
# Stateful scan: blanks comments, string and char literals across lines,
# ignores <...> and "..." in preprocessor directives, then reports every
# standalone 1-letter identifier (plain or struct-member) with context.
import os
import re
import sys

ROOT = os.path.abspath(sys.argv[1] if len(sys.argv) > 1 else ".")
DIRS = ["sources", "include", "tests", "tools"]
EXTS = (".c", ".h")

def blank(src: str) -> str:
    out = []
    i = 0
    n = len(src)
    while i < n:
        c = src[i]
        if c == '/' and i + 1 < n and src[i+1] == '/':
            j = src.find('\n', i)
            j = n if j < 0 else j
            out.append(' ' * (j - i))
            i = j
        elif c == '/' and i + 1 < n and src[i+1] == '*':
            j = src.find('*/', i)
            j = n if j < 0 else j + 2
            seg = src[i:j]
            out.append(''.join(ch if ch == '\n' else ' ' for ch in seg))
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
            out.append(seg[0] + ''.join(ch if ch == '\n' else ' ' for ch in seg[1:]))
            i = j
        else:
            out.append(c)
            i += 1
    return ''.join(out)

re_plain = re.compile(r"(?<![A-Za-z0-9_.])([A-Za-z])(?![A-Za-z0-9_])")
re_member = re.compile(r"(?:\.|->)\s*([A-Za-z])(?![A-Za-z0-9_])")

rows = []
for d in DIRS:
    for dirpath, dirnames, filenames in os.walk(os.path.join(ROOT, d)):
        for fn in sorted(filenames):
            if not fn.endswith(EXTS):
                continue
            path = os.path.join(dirpath, fn)
            rel = os.path.relpath(path, ROOT).replace("\\", "/")
            with open(path, encoding="utf-8", errors="replace") as f:
                src = f.read()
            cleaned = blank(src)
            for i, (raw, code) in enumerate(zip(src.splitlines(),
                                                 cleaned.splitlines()), 1):
                stripped = code.strip()
                if not stripped:
                    continue
                is_pp = stripped.startswith("#")
                scan = code
                if is_pp:
                    scan = re.sub(r"<[^>\n]*>|\"[^\"\n]*\"", " ", code)
                seen = set()
                for m in re_plain.finditer(scan):
                    seen.add(m.start(1))
                    rows.append((rel, i, m.group(1), "#" if is_pp else " ", raw.strip()))
                for m in re_member.finditer(scan):
                    if m.start(1) in seen:
                        continue
                    rows.append((rel, i, m.group(1), "M", raw.strip()))

print(f"TOTAL {len(rows)}")
from collections import Counter
for k, v in sorted(Counter(r[2] for r in rows).items()):
    print(f"  {k}: {v}")
print()
for rel, i, tok, pp, ctx in rows:
    print(f"{rel}:{i}:{pp} [{tok}] {ctx}")
