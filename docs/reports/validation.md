# Validation report

Date: 2026-12-27. Generated documentation and supporting analysis artifacts are organized under `docs/`.

## Documentation structure

- 18 Mermaid source files are present in `../diagrams`.
- Architecture analysis is organized under `../architecture`.
- Detailed analysis and validation reports are organized under `../reports`.

## Static source and build analysis

- First-party include scan: 98 C/header files, 302 resolved include edges, zero unresolved quoted includes.
- Current CMake inventory: 23 declared targets with CLI and tests without fuzz; 30 with fuzz; 3 in the base-only configuration.
- Existing generated build trees were treated as historical/stale evidence, not as current build results.
- No application source was edited. No fresh CMake configure, compile, install, CTest, or live Tor network test was run. `cmake` was not available on the current shell PATH.

## Mermaid and link checks

- All 18 Mermaid source files are present and use standard node, state, and subgraph declarations.
- Problematic semicolons and spaced node/decision labels were normalized.
- All local Markdown links resolve.
- Mermaid CLI rendering was not run; validation is limited to static syntax-pattern and reference checks.

## Remaining boundaries

These checks cover documentation structure only. They do not prove C application interoperability, backend socket behavior, allocation-failure behavior, CMake build success, Mermaid rendering, or live Tor network behavior. The static observations in `../architecture/architecture.md` remain candidates for focused mock-backend follow-up tests.
