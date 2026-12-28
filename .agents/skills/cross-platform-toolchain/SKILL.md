---
name: cross-platform-toolchain
description: Verify and execute portable compiler toolchain profiles with confined, opt-in project-local tools.
---

# cross-platform-toolchain

Use this skill to inspect and run a toolchain without tying it to a repository.
It supports `windows-msvc`, `linux-gcc`, `linux-clang`, and `macos-clang`.
It never installs a compiler and never needs a repository-specific library,
CMake target, or build setting.

## Constraints that come first

- `project_root` must be an existing directory. Every relative output, artifact,
  command working directory, and installation path is resolved and checked so
  it cannot escape that directory. `.tools` must not be a symbolic link.
- Tool lookup is local first: `<project_root>/.tools/`, then the system `PATH`.
- `verify_tools.py` checks `cmake`, `ninja`, `clang-format`, `clang-tidy`, and
  `doxygen`; it also checks profile prerequisites such as `ctest` and compilers.
  Missing required tools and compilers are blockers. Missing optional tools are
  reported as warnings. Nothing is installed by verification.
- `tool_versions` is an object mapping tool names to version constraints.
  Supported constraints are exact versions, `3.x`/`3.*` wildcards, and
  comma-separated `>=`, `<=`, `>`, `<`, `=`, `==`, and `!=` comparisons.
- `run_profile.py` uses argv arrays and `shell=False`. It records commands,
  artifacts, tests, blockers, `installed_tools`, and `tool_paths` as JSON.
  It accepts `configure_preset` and `build_preset` for CMake preset workflows.
- `install_tools.py` is opt-in. It accepts only non-compiler tools, requires an
  exact version and SHA-256 in a manifest, writes only below `.tools`, and does
  not elevate privileges. Existing local tools require `--confirm-overwrite`.
  Failed installations remove staging files and roll back committed changes.
- `--install-missing` is an explicit bootstrap opt-in: it downloads only
  non-compiler tools absent from `.tools`, even when they exist on `PATH`.
  Compilers are skipped and remain blockers during verification.

## Quick start

Run the scripts from this skill's `scripts` directory, or invoke them by their
absolute path. An input file can contain:

```json
{
  "project_root": ".",
  "profile": "linux-gcc",
  "tool_versions": {
    "cmake": ">=3.20,<4",
    "ninja": "1.x",
    "clang-format": ">=17"
  },
  "source_dir": ".",
  "build_dir": ".tools/build"
}
```

```text
python scripts/verify_tools.py --input input.json
python scripts/run_profile.py --input input.json --output report.json
```

The input schema is [schema/input.schema.json](schema/input.schema.json); the
report schema is [schema/output.schema.json](schema/output.schema.json). The
six report fields are declared in both schemas. In the input schema they are
optional, read-only compatibility fields and are not trusted as authorization
or as a source of tool paths.

## Profiles and references

- [windows-msvc](profiles/windows-msvc.md)
- [linux-gcc](profiles/linux-gcc.md)
- [linux-clang](profiles/linux-clang.md)
- [macos-clang](profiles/macos-clang.md)
- [Operator guide](README.md)
- [Common tools](references/common-tools.md)
- [Library consumption](references/library-consumption.md)
- [Static Mermaid checks](references/mermaid-checks.md)

Each profile contains one JSON code block with `prerequisites`, `commands`,
`artifacts`, and `expected_tests`. Input arrays named `commands`, `artifacts`,
or `tests` replace the corresponding profile declaration. Placeholders include
`{project_root}`, `{source_dir}`, `{build_dir}`, and resolved
tool names such as `{cmake}` and `{ctest}`.

## Project-local installation

Installation is a separate, explicit operation. A manifest inside
`project_root` maps each selected tool to an exact `version`, a 64-character
`sha256`, a `source`, and an `executable`. The source can be an HTTP(S) URL or
a local file inside `project_root`; archives may be `zip`, `tar`, `tar.gz`,
`tar.bz2`, or `tar.xz`. See the [operator guide](README.md#project-local-installation)
for the complete manifest example and rollback behavior.

```text
python scripts/install_tools.py --input input.json --manifest tools.json --install ninja
```

Omitting both `--install` and `--install-missing` is an error. Compilers are
never valid installation targets. Use `--confirm-overwrite` only after explicitly
confirming replacement of an existing project-local tool.

## Validation

Validate Python with `ast.parse` or with bytecode writing disabled; do not use
an in-place syntax check that creates `__pycache__`. Validate both JSON schemas,
parse every profile JSON block, and check relative Markdown links. The
Mermaid reference describes static checks only: do not invoke a Mermaid CLI and
do not generate SVG files.
