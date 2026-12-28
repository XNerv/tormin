# cross-platform-toolchain

A project-independent toolchain skill for verifying tools, executing portable
profiles, and optionally installing non-compiler tools inside a project. It uses
only Python's standard library at runtime.

## Directory layout

```text
.agents/skills/cross-platform-toolchain/
  SKILL.md
  README.md
  profiles/
    windows-msvc.md
    linux-gcc.md
    linux-clang.md
    macos-clang.md
  scripts/
    verify_tools.py
    install_tools.py
    run_profile.py
  references/
    common-tools.md
    library-consumption.md
    mermaid-checks.md
  schema/
    input.schema.json
    output.schema.json
```

## Verify tools

From this directory, run:

```text
python scripts/verify_tools.py --input input.json
```

Or provide the values directly:

```text
python scripts/verify_tools.py --project-root . --profile linux-gcc \
  --tool-version 'cmake=>=3.20,<4' --tool-version 'ninja=1.x'
```

The verifier checks `cmake`, `ninja`, `clang-format`, `clang-tidy`, and
`doxygen`, plus `ctest` and the compilers declared by the selected profile.
It reports missing tools without installing them. Required tools and compilers
produce blockers; optional tools produce warnings. A version constraint that
cannot be evaluated is a blocker rather than a silent pass.

The input object requires `project_root` and `tool_versions`; `profile` is
optional for verification. `tool_versions` maps tool names to strings such as
`3.28.3`, `3.x`, `>=3.20,<4`, or `!=3.28.0`. Numeric components are compared;
prerelease/build suffixes are retained in the report but do not affect ordering.

## Profiles

| Profile | Compiler prerequisites | Workflow |
| --- | --- | --- |
| [windows-msvc](profiles/windows-msvc.md) | `cl` | CMake + Ninja + CTest |
| [linux-gcc](profiles/linux-gcc.md) | `gcc`, `g++` | CMake + Ninja + CTest |
| [linux-clang](profiles/linux-clang.md) | `clang`, `clang++` | CMake + Ninja + CTest |
| [macos-clang](profiles/macos-clang.md) | `clang`, `clang++` | CMake + Ninja + CTest |

Every profile declares `prerequisites`, `commands`, `artifacts`, and
`expected_tests` in its JSON block. The commands are generic examples, not
project configuration. Callers can replace `commands`, `artifacts`, and `tests`
with their own arrays. No compiler is installed by any script; a missing
compiler is always a blocker for a profile that requires it.

## Path and command safety

`project_root` must exist and be a directory. Relative paths are resolved beneath
it; absolute paths and `..` attempts that resolve outside it are rejected.
Symbolic links that resolve outside the root are rejected as well. `.tools` must
be a real directory, not a symbolic link. Report output paths are confined by
the same rule.

Commands are arrays, never shell strings. `run_profile.py` calls
`subprocess.run(..., shell=False)`, uses a bounded timeout, captures bounded
output, and records the resolved argv, working directory, return code, and
status. A failed required command stops later profile commands. Artifact paths
are checked after execution. Tests can reference a command by name or provide
their own argv array.

The available placeholders are `{project_root}`, `{source_dir}`, `{build_dir}`,
and resolved tool placeholders such as `{cmake}`, `{ninja}`,
`{ctest}`, `{clang_format}`, and `{doxygen}`. `source_dir` defaults to `.` and
`build_dir` defaults to `.tools/build`; both are caller-configurable.

## Project-local installation

Installation is never a side effect of verification or profile execution unless
`install_missing` is explicitly enabled. It requires all of the following:

1. `--install TOOL` (repeatable or comma-separated), or `--install-missing`, as
   an explicit opt-in.
2. `--manifest FILE`, where `FILE` is inside `project_root`.
3. An exact numeric `version` and a 64-character hexadecimal `sha256` for every
   selected tool.
4. A `source` that is an HTTP(S) URL or a local file inside `project_root`.
5. An `executable` relative path inside the extracted payload.

Only `cmake`, `ninja`, `clang-format`, `clang-tidy`, `doxygen`, and `ctest` are
installation targets. Compilers are never installed: explicit installation
rejects them, while bootstrap skips them and leaves them as verification
blockers. The installer does not invoke a package manager, `sudo`, a Windows
elevation verb, or a shell, and it does not request administrator privileges.

`--install-missing` checks only the project-local directory, even when a tool
exists on `PATH`, and downloads just the missing non-compiler artifacts from the
manifest into `.tools`. A repeated bootstrap reports that no download is needed.

A manifest has this shape (the checksum and payload are illustrative and must
be replaced with real pinned values):

```json
{
  "tools": {
    "ninja": {
      "version": "1.0.0",
      "source": "payload/ninja-1.0.0",
      "sha256": "REPLACE_WITH_64_HEX_CHARACTERS",
      "archive": "none",
      "filename": "ninja",
      "executable": "ninja"
    }
  }
}
```

For an archive, omit `filename` and set `archive` to `zip`, `tar`, `tar.gz`,
`tar.bz2`, or `tar.xz`. `executable` might then be `bin/ninja`. Archive members
must be regular files or directories; absolute paths, `..`, links, devices, and
other special members are rejected. Downloads are limited to 100 MiB.

The installer writes only below `<project_root>/.tools/`. Its layout is
`.tools/<tool>/<version>/...` plus `.tools/tool-paths.json`, which records the
active executable relative to `.tools`. It downloads and extracts into a
temporary directory inside `.tools`, verifies the source hash before extraction,
and commits only after every selected tool has staged successfully. A failure
removes partial files and restores replaced destinations and the previous
active-path mapping.

An existing destination or active local tool is not overwritten unless the
caller explicitly supplies `--confirm-overwrite`. For example:

```text
python scripts/install_tools.py --project-root . --manifest tools.json \
  --install cmake,ninja --confirm-overwrite
```

Omitting both installation flags always fails closed. A repeated install without
confirmation therefore refuses to overwrite; a repeated profile run is read-only
apart from the project commands it was explicitly given.

## Execution and JSON reports

```text
python scripts/run_profile.py --input input.json --output report.json
```

Resolution order is exactly:

1. `<project_root>/.tools/` (the active mapping or `.tools/bin`);
2. the system `PATH`.

A local tool that is present but has an invalid mapping is a blocker, not a
reason to silently select a different tool. If no local tool exists, the system
lookup is used. `tool_paths` records the selected path or `null` for every
checked tool.

### CMake presets and bootstrap

The input may contain `configure_preset` and `build_preset` together. The runner
then uses `cmake --preset <name>` and `cmake --build --preset <name>` instead of
the profile's configure/build commands. Set `build_dir` to the preset's binary
directory when artifacts or CTest results are checked. Custom `commands` cannot
be combined with presets.

Set `install_missing` to `true` and `install_manifest` to the manifest path to
bootstrap missing local tools before verification. The equivalent CLI flags are
`--install-missing`, `--manifest`, `--configure-preset`, and `--build-preset`.
These options are opt-in; without them, execution never downloads tools.

Every report contains `commands`, `artifacts`, `tests`, `blockers`,
`installed_tools`, and `tool_paths`, as well as `status`, `project_root`,
`profile`, `tool_versions`, `tool_checks`, and `warnings`. Verification and
profile execution leave `installed_tools` empty unless bootstrap explicitly
installed tools; a successful installation reports the installed tool records.
The machine-readable contracts are
[schema/input.schema.json](schema/input.schema.json) and
[schema/output.schema.json](schema/output.schema.json).

## Validation and references

Validate Python syntax without cache files by parsing source with `ast.parse`,
or by setting `PYTHONDONTWRITEBYTECODE=1` (or `sys.dont_write_bytecode = True`)
before imports. Parse both schemas as JSON and validate report instances with a
JSON Schema validator. Check every relative Markdown link against the files in
this directory. The requested scenario tests are missing-tool verification,
successful pinned installation, repeated execution/install behavior, and failed
installation cleanup.
Bootstrap, repeated bootstrap, compiler exclusion, and CMake preset scenarios
are also covered.

See [common tools](references/common-tools.md) for tool-specific notes,
[library consumption](references/library-consumption.md) for dependency-
neutral integration guidance, and [static Mermaid checks](references/mermaid-checks.md)
for checks that never generate SVG files.
