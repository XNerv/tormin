# tormin architecture deliverables

Start with the [architecture analysis](architecture.md), [component catalog](components.md), and [repository/CMake inventory](repository-and-cmake.md).

## Main artifacts

- [Repository tree](../reports/repository-tree.txt) — hierarchical first-party tracked files, with vendored and generated trees summarized separately.
- [Diagram index](../diagrams/README.md) — 18 Mermaid sources covering context, components, dependencies, sequences, data flow, states, activities, runtime, repository, and CMake.
- [Validation report](../reports/validation.md) — static checks, Chrome results, and explicit validation boundaries.
- [Protocol execution report](../reports/protocol-execution.md) — detailed protocol ownership and execution evidence.
- [CLI, backends, and tests report](../reports/cli-backends-tests.md) — CLI, backend, and test evidence.
- [Build inventory](../reports/build-inventory.md) — detailed target and source dependency evidence.

## Scope

This is a static source-level analysis. It does not claim a fresh CMake configure/build, a live Tor network test, or runtime validation of the C application. No application source files were modified. Documentation and supporting analysis artifacts are organized under `docs/`.

The documentation is limited to Mermaid diagram sources and Markdown analysis artifacts.
