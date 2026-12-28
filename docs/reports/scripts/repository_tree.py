from pathlib import Path
import subprocess

ROOT = Path(__file__).resolve().parents[3]
SKIP = ('third_party/', 'build/', 'docs/torspec/', '.agents/')
files = subprocess.check_output(['git', 'ls-files'], cwd=ROOT, text=True).splitlines()
files = sorted(set(f for f in files if not f.startswith(SKIP) and not f.startswith('/')))
tree = {}
for name in files:
    node = tree
    parts = name.split('/')
    for part in parts[:-1]:
        node = node.setdefault(part, {})
    node[parts[-1]] = None

lines = [
    'projeto-02/',
    '  First-party tracked source tree; vendored and generated trees are summarized below.',
    '',
]

def render(node, prefix=''):
    names = sorted(node, key=lambda n: (node[n] is None, n.lower()))
    for index, name in enumerate(names):
        last = index == len(names) - 1
        connector = '└── ' if last else '├── '
        is_dir = isinstance(node[name], dict)
        lines.append(prefix + connector + name + ('/' if is_dir else ''))
        if is_dir:
            render(node[name], prefix + ('    ' if last else '│   '))

render(tree)
lines += [
    '',
    'Summarized trees (not application source):',
    '  third_party/       vendored OpenSSL 3.2.3 sources, headers, libraries and Windows DLLs',
    '  docs/torspec/      read-only vendored Tor specifications',
    '  build/             generated CMake profiles, objects, logs and install artifacts',
    '  .agents/           repository audit skill/tooling, not product runtime code',
    '  docs/              project documentation and generated analysis artifacts',
    '',
    'Root generated/untracked observations: smoke.obj and vc140.pdb were present in the initial directory listing; they are not tracked first-party source files.',
    '',
]
(ROOT / 'docs' / 'reports' / 'repository-tree.txt').write_text('\n'.join(lines), encoding='utf-8')
print(f'Wrote hierarchical tree for {len(files)} tracked first-party files')
