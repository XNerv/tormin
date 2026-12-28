from __future__ import annotations

import json
import re
from collections import defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
SOURCE_ROOTS = [ROOT / "sources", ROOT / "include", ROOT / "tests"]
INCLUDE_RE = re.compile(r'^\s*#\s*include\s*([<"])([^>"]+)[>"]', re.MULTILINE)


def rel(path: Path) -> str:
    return path.resolve().relative_to(ROOT).as_posix()


def resolve_include(including: Path, spelling: str, delimiter: str) -> Path | None:
    if delimiter == "<":
        candidates = [ROOT / "include" / spelling, ROOT / "sources" / "tormin" / spelling]
    else:
        candidates = [including.parent / spelling, ROOT / "include" / spelling,
                      ROOT / "sources" / "tormin" / spelling]
    for candidate in candidates:
        try:
            candidate = candidate.resolve()
            candidate.relative_to(ROOT)
        except (ValueError, OSError):
            continue
        if candidate.is_file():
            return candidate
    return None


files = []
for source_root in SOURCE_ROOTS:
    if source_root.exists():
        files.extend(p for p in source_root.rglob("*") if p.suffix in {".c", ".h"})
files = sorted(set(files), key=lambda p: rel(p))
records = {}
for path in files:
    text = path.read_text(encoding="utf-8", errors="replace")
    includes = []
    for match in INCLUDE_RE.finditer(text):
        delimiter, spelling = match.groups()
        target = resolve_include(path, spelling, delimiter)
        includes.append({
            "include": spelling,
            "kind": "quoted" if delimiter == '"' else "angle",
            "resolved": rel(target) if target else None,
        })
    records[rel(path)] = {"includes": includes}

edges = []
unresolved = []
for source, record in records.items():
    for include in record["includes"]:
        target = include["resolved"]
        if target:
            edges.append({"from": source, "to": target, "include": include["include"]})
        elif include["kind"] == "quoted":
            unresolved.append({"from": source, "include": include["include"]})

def module_name(path: str) -> str:
    parts = path.split("/")
    if path.startswith("sources/tormin/protocol/"):
        return "/".join(parts[:4])
    if path.startswith("sources/tormin-cli/backends/"):
        return "/".join(parts[:4])
    return "/".join(parts[:2])


module_edges = defaultdict(set)
for edge in edges:
    source_module = module_name(edge["from"])
    target_module = module_name(edge["to"])
    if source_module != target_module:
        module_edges[source_module].add(target_module)

output = {
    "root": str(ROOT),
    "file_count": len(files),
    "files": records,
    "edges": edges,
    "unresolved_quoted_includes": unresolved,
    "module_edges": {k: sorted(v) for k, v in sorted(module_edges.items())},
}
out = Path(__file__).resolve().parent.parent / "include-graph.json"
out.write_text(json.dumps(output, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
print(json.dumps({
    "files": len(files),
    "edges": len(edges),
    "unresolved_quoted": len(unresolved),
    "module_edges": len(module_edges),
    "output": str(out),
}, indent=2))
