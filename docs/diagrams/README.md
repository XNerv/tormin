# Architecture and build diagrams — Mermaid

Each diagram is maintained as an editable Mermaid source (`.mmd`). No rendering step is required.

| Diagram | Mermaid source |
|---|---|
| C4 system context | [01-system-context.mmd](01-system-context.mmd) |
| Container and component architecture | [02-container-component.mmd](02-container-component.mmd) |
| Module dependency graph | [03-module-dependencies.mmd](03-module-dependencies.mmd) |
| Startup and regular stream sequence | [04-sequence-startup-stream.mmd](04-sequence-startup-stream.mmd) |
| Channel and circuit sequence | [05-sequence-channel-circuit.mmd](05-sequence-channel-circuit.mmd) |
| Directory bootstrap sequence | [06-sequence-directory-bootstrap.mmd](06-sequence-directory-bootstrap.mmd) |
| Onion v3 sequence | [07-sequence-onion.mmd](07-sequence-onion.mmd) |
| Data flow | [08-data-flow.mmd](08-data-flow.mmd) |
| Channel state machine | [09-state-channel.mmd](09-state-channel.mmd) |
| Circuit liveness state | [09b-state-circuit.mmd](09b-state-circuit.mmd) |
| Stream state machine | [10-state-stream.mmd](10-state-stream.mmd) |
| Regular activity workflows | [11-activity-regular.mmd](11-activity-regular.mmd) |
| Onion activity workflow | [12-activity-onion.mmd](12-activity-onion.mmd) |
| Runtime architecture | [13-runtime.mmd](13-runtime.mmd) |
| Repository structure | [14-repository-structure.mmd](14-repository-structure.mmd) |
| CMake target dependency graph | [15-cmake-targets.mmd](15-cmake-targets.mmd) |
| Error and shutdown sequence | [16-sequence-error-shutdown.mmd](16-sequence-error-shutdown.mmd) |
| CLI activity and precedence | [17-activity-cli.mmd](17-activity-cli.mmd) |

## Evidence and interpretation

- Compile/include relationships were mechanically extracted into `../reports/include-graph.json`: 98 first-party C/header files, 302 resolved include edges, and zero unresolved quoted includes.
- Link-time and runtime relationships are labeled separately in the module graph. They are architectural summaries, not a claim that every include edge is a runtime call.
- `cli.up = 1` is shown after the first hop is appended and before EXTEND2 completion. It is a liveness gate, not proof of a complete three-hop circuit.
- Product code is synchronous and creates no worker threads. The mocknet integration is the explicit threaded test exception.
- Generated `build/` trees are historical/stale relative to the current CMake source and are not used to override current declarations.
