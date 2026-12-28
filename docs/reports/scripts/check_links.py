from pathlib import Path
import re
import sys
from urllib.parse import unquote

ROOT = Path(__file__).resolve().parents[3]
BASES = [
    ROOT / 'docs' / 'architecture',
    ROOT / 'docs' / 'reports',
    ROOT / 'docs' / 'diagrams',
]
files = []
for base in BASES:
    files.extend(base.rglob('*.md'))
    files.extend(base.rglob('*.html'))
patterns = [
    re.compile(r'(?<!!)\[[^]]*\]\((?:<([^>]+)>|([^)]+))\)'),
    re.compile(r'(?:href|src)=["\']([^"\']+)["\']'),
]
missing = []
checked = 0
for file in files:
    text = file.read_text(encoding='utf-8')
    targets = []
    for pattern in patterns:
        for match in pattern.finditer(text):
            target = next((group for group in match.groups() if group is not None), None)
            if target:
                targets.append(target.strip())
    for target in targets:
        target = target.split('#', 1)[0].split('?', 1)[0].strip()
        if not target or target.startswith(('http://', 'https://', 'mailto:', 'data:', 'javascript:')):
            continue
        target = unquote(target).replace('\\', '/')
        candidate = (file.parent / target).resolve()
        checked += 1
        if not candidate.exists():
            missing.append((file.relative_to(ROOT).as_posix(), target))
print(f'Checked {checked} local links in {len(files)} Markdown/HTML files')
if missing:
    for file, target in missing:
        print(f'MISSING {file}: {target}')
    sys.exit(1)
print('All local links resolve')
