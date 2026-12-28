# Common tools

The skill treats tools as replaceable executables, not as project dependencies.
The verifier always checks `cmake`, `ninja`, `clang-format`, `clang-tidy`, and
`doxygen`; a profile can additionally require `ctest` and its compiler tools.

| Tool | Version probe | Purpose in this skill |
| --- | --- | --- |
| `cmake` | `cmake --version` | Configure and build through caller-supplied argv |
| `ninja` | `ninja --version` | Build backend prerequisite |
| `ctest` | `ctest --version` | Run the profile's expected tests |
| `clang-format` | `clang-format --version` | Optional formatting checks |
| `clang-tidy` | `clang-tidy --version` | Optional static analysis checks |
| `doxygen` | `doxygen --version` | Optional documentation checks |
| `gcc`, `g++`, `clang`, `clang++` | `--version` | Required only by the matching profile |
| `cl` | `cl` | Required by the Windows MSVC profile |

A missing required tool or compiler is a blocker. An optional missing tool is
shown in `tool_checks` and `warnings`; it is never downloaded automatically.
Compilers are never installation targets. Use the operating system's normal,
unprivileged compiler installation process outside this skill when a compiler
is needed.

## Resolution and versions

For each tool, the resolver checks the active mapping in
`.tools/tool-paths.json` and executables in `.tools/bin` before searching
`PATH`. A local executable is preferred even when a system executable has the
same name. An invalid local mapping is reported instead of being bypassed.

Constraints are strings in `tool_versions`. Exact versions, numeric wildcards,
and comma-separated comparisons are supported. For example, `>=3.20,<4` means
at least 3.20 and below 4.0, while `1.x` means any 1.x release. The report keeps
the detected version and the constraint so a mismatch is visible.

All probes and profile commands use argument arrays and no shell. Timeouts and
output limits keep a broken tool from producing an unbounded report. See the
[operator guide](../README.md) for the input and output schemas.
