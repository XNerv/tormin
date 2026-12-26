# Network diagnostics toolkit

Diagnostics and proof-capture scripts in this directory are never compiled or
run by the build. The library takes behavior only from parameters; these tools
and tests sit outside it.

- `hsdump.c` - offline diagnostic for a captured v3 hidden-service descriptor:
  `hsdump <file> <onion56[.onion]> [period]` runs the blind-key derivation,
  outer parse, certificate check, signature check and decryption stages and
  prints each stage result. The optional period is a time-period index (default
  20775), not minutes. The tool is built by hand, not by CMake.
- `proof_capture.ps1` / `proof_annotate.ps1` - regenerate the screen-capture
  evidence in `docs/screens/` (see `docs/RUNNING-PROOF.md`).

## Recipes

1. **Which extend/position fails?** Run a live scenario binary
   (`build\lt_live.exe` or `build\lt_onion.exe`) and read its log: it names
   each step (CREATE2 / EXTENDED2 dest=N / DESTROY reason) and timings.
   - DESTROY reason 11 = downstream teardown propagation (a relay converts
     every propagated destroy to DESTROYED toward the client; judge by
     TIMING + which dest failed, not by the reason byte).
   - ~250 ms fail = rejected at that hop; multi-second = connect/handshake
     attempt failure downstream.
2. **Cell tracing**: `build\tormin-cli.exe --trace cells` (relay-cell summary)
   or `--trace wire` (TLS record sizes) on stderr at `-v`.
3. **Isolating a target relay**: run `build\tormin-cli.exe --build-only`
   repeatedly, or use the mocknet integration test to iterate without network.
4. **Directory rate limits**: the bootstrap cache lives under
   `%TEMP%\tormin-cache` (`consensus.txt`, `keysall_N.txt`, `md_<hex>.txt`);
   deleting the cached consensus forces a refetch. Keep at least 10 minutes
   between live scenarios to respect authority throttling.
5. **Mocknet expectations**: `tests/support/mocknet_*.c` is the reference for
   relay-side behavior differences; keep the mock strict-to-spec, never mirror
   implementation bugs.
