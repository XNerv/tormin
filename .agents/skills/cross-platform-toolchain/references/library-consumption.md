# Library consumption

This reference is deliberately dependency-neutral. The skill does not name a
library, package, repository, CMake target, or project setting. A caller supplies
the commands that consume dependencies through the input `commands` array.

## Generic integration patterns

A CMake project can express a package lookup with a caller-provided command or
configuration containing `find_package(<PackageName> ...)`. A pkg-config-based
project can express compiler flags through its own build command using
`pkg-config --cflags --libs <module>`. These are documentation patterns only;
the profile runner does not invent package names or targets.

When a dependency is downloaded, treat it as untrusted input:

- use an exact version and a verified checksum;
- keep every write below the caller-approved project directory;
- reject archive paths that are absolute or contain `..`;
- do not follow links or special archive members;
- do not use administrator privileges or a system package manager through this
  skill;
- record the resulting artifact and test status in the JSON report.

The project-local installer implements these rules for its non-compiler tool
manifest. It does not automatically consume project libraries. Library
consumption remains an explicit project command so that changing repositories
never changes this skill.

## Artifacts and tests

Declare expected artifacts as paths relative to `project_root`, or as absolute
paths that resolve inside it. Declare expected tests as a reference to a command
name or as a separate argv array. A missing required artifact, a failed required
command, or a failed expected test is recorded as a blocker. Optional artifacts
and commands produce warnings instead.

See [common tools](common-tools.md) for resolution rules and the
[operator guide](../README.md) for the complete report contract.
