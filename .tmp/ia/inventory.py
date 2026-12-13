# Single-character identifier inventory for tormin project code.
# Strips comments/strings/chars, then reports every 1-letter identifier
# token with file:line and the surrounding (stripped) line context.
import os
import re
import sys

ROOT = os.path.abspath(sys.argv[1] if len(sys.argv) > 1 else ".")
DIRS = ["sources", "include", "tests", "tools"]
EXTS = (".c", ".h")

re_strip = re.compile(
    r'("(?:\\.|[^"\\])*")'      # string literal
    r"|('(?:\\.|[^'\\])*')"    # char literal
    r"|//[^\n]*"               # line comment
    r"|/\*.*?\*/"              # block comment
    , re.S)

def strip_code(line_in: str) -> str:
    return re_strip.sub(lambda m: m.group(1) or m.group(2) or "", line_in)

re_ident = re.compile(
    r"(?<![A-Za-z0-9_$_.])([A-Za-z])(?![A-Za-z0-9_$])"   # plain identifier
    r"|(?:(?<=\.)|(?<=->))([A-Za-z])(?![A-Za-z0-9_$])"   # struct member access
    )

def is_preproc(line: str) -> bool:
    return line.lstrip().startswith("#")

rows = []
for d in DIRS:
    for dirpath, dirnames, filenames in os.walk(os.path.join(ROOT, d)):
        for fn in sorted(filenames):
            if not fn.endswith(EXTS):
                continue
            path = os.path.join(dirpath, fn)
            rel = os.path.relpath(path, ROOT).replace("\\", "/")
            with open(path, encoding="utf-8", errors="replace") as f:
                lines = f.read().splitlines()
            for i, raw in enumerate(lines, 1):
                code = strip_code(raw)
                if not code.strip():
                    continue
                for m in re_ident.finditer(code):
                    tok = m.group(1) or m.group(2)
                    # skip macro-arg-like use in preproc lines? keep, flag it
                    rows.append((rel, i, tok, "#" if is_preproc(code) else " ",
                                 code.strip()))

print(f"TOTAL {len(rows)}")
from collections import Counter
cnt = Counter(r[2] for r in rows)
for k in sorted(cnt):
    print(f"  {k}: {cnt[k]}")
print()
for rel, i, tok, pp, ctx in rows:
    print(f"{rel}:{i}:{pp} [{tok}] {ctx}")
