# Static Mermaid checks

Mermaid checks in this skill are static and read-only. They do not invoke
`mmdc` or any other renderer, do not create an image, and do not generate SVG
files. They are not part of profile execution.

A small standard-library check can screen Markdown for unterminated Mermaid
fences and unknown initial diagram declarations. Run it from a directory whose
Markdown you want to inspect, with bytecode writing disabled:

```text
PYTHONDONTWRITEBYTECODE=1 python - <<'PY'
from pathlib import Path
import re
import sys

fence = chr(96) * 3
allowed = re.compile(
    r"(graph|sequenceDiagram|classDiagram|stateDiagram|erDiagram|journey|gantt|pie|gitGraph)\b"
)
errors = []
for path in Path(".").rglob("*.md"):
    inside = False
    first = False
    for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        stripped = line.strip()
        if not inside and stripped == fence + "mermaid":
            inside = True
            first = True
            continue
        if inside and stripped == fence:
            inside = False
            continue
        if inside and first and stripped:
            first = False
            if not allowed.match(stripped):
                errors.append("%s:%d: unknown Mermaid declaration" % (path, number))
    if inside:
        errors.append("%s: unterminated Mermaid fence" % path)
if errors:
    print("\n".join(errors))
    sys.exit(1)
print("Static Mermaid checks passed; no files were generated.")
PY
```

On Windows, set the equivalent environment variable in the shell or set
`sys.dont_write_bytecode = True` before running the check. The check reads text
only; it does not write reports, caches, images, or SVG files. For general
Markdown link validation, use the [operator guide](../README.md).
