# Network diagnostics toolkit

Recipes that previously lived as environment switches inside the library
(now removed; the library takes behavior only from parameters):

1. **Which extend/position fails?** run the live scenario binary with the
   network; the log names each step (CREATED2 / EXTENDED2 dest=N / DESTROY
   reason) and timings. Interpretation guide:
   - DESTROY reason 11 = downstream teardown propagation (a relay converts
     every propagated destroy to DESTROYED toward the client; judge by
     TIMING + which dest failed, not by the reason byte).
   - ~250 ms fail = rejected at that hop; multi-second = connect/handshake
     attempt failure downstream.
2. **Cell tracing**: `tormin-cli.exe --trace cells` (relay-cell summary) or
   `--trace wire` (TLS record sizes) on stderr at -v.
3. **Isolating a target relay**: `tormin-cli.exe --build-only` repeatedly; or use
   the mocknet integration test to iterate without network.
4. **Directory rate limits**: bootstrap caches under %TEMP%\tormin-cache;
   delete "consensus.txt" to force refetch; keep >= 10 min between live
   scenarios to respect authority throttling.
5. The mocknet mesh (tests/support/mocknet_*.c) is the reference for
   relay-side behavior differences: keep the mock strict-to-spec, never
   mirror bugs.
