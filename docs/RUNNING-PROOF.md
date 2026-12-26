# tormin - proof of operation (real screen captures)

The images in `docs/screens/` are actual desktop captures of the binaries in
this repository running on 2026-12-06 (Windows x64, MSVC, vendored OpenSSL
3.2). They are not re-typeset from a transcript: `tools/diag/proof_capture.ps1`
launches the real console windows and grabs their pixels (`CopyFromScreen`,
1:1); `tools/diag/proof_annotate.ps1` only adds a header, highlight boxes
and a legend below the screenshot - never over the evidence. The untouched
pixels are kept in `docs/screens/raw/`.

The pack is dated evidence, not a substitute for a current run. Re-run the
capture scripts after a code change; the commands and annotations in
`proof_annotate.ps1` describe the captured runs, so review them when a
capture is refreshed.

## 1. Deterministic BDD suite (no network)

![test suite](screens/suite.png)

`ctest --test-dir build -j 8 --output-on-failure` (the capture shows the
15/15 result of that run: 14 unit tests plus the mocknet integration). The
current suite has the same 14 unit executables and the mocknet integration,
all selected by the `unit` and `integ` labels. Wire-format KATs, the
mock-network end-to-end echo and the onion envelope cross-validation run
through the ADR-013 backend interfaces (real winsock transport against
localhost).

## 2. A live circuit on the real Tor network

![live circuit](screens/circuit.png)

`build\tormin-cli.exe -v --fetch http://checkip.amazonaws.com/ --timeout 60000`:
directory bootstrap, then CREATE2/EXTENDED2 with ntor-v3 (htype 3, 129-byte
create bodies, 509-byte CREATE2 cells) at every hop. The established path
in this run was `HetznerStrongRelay -> yourPrivacyMatter -> Quintex342`.

The capture records the exit status of that older run and its embedded
annotation is part of the image. The current clearnet `--fetch` success path
prints the page and exits 0 (`sources/tormin-cli/main.c`); the live HTTP
acceptance evidence is section 3.

## 3. Real HTTP through the exit (live acceptance)

![live http](screens/http.png)

`lt_live.exe tests\fixtures`: bootstrap + quorum-verified consensus, 3-hop
circuit, HTTP echo through the exit - the Tor-side answer (`204.8.96.100`)
differs from the direct address (`177.80.133.156`). The capture records
PASSED with 15 BDD checks and exit 0; the current `tests/live/lt_live.c` is
the source of truth for assertions.

## 4. Onion services v3, end to end

![onion session](screens/onion.png)

`lt_onion.exe tests\fixtures`: descriptor fetched over a dedicated BEGIN_DIR
circuit, the two-layer envelope decrypted (crypto backend, including the
ed25519 group operations from the protocol), hs-ntor introduction ACKed,
RENDEZVOUS2 joined, and the service's full HTML page delivered over the
rendezvous stream - delimited by the test itself. The capture records PASSED
with 14 live checks and exit 0.

## 5. SOCKS5 front-end

![socks listener](screens/socks.png)

`tormin-cli.exe --socks 127.0.0.1:19150`: bootstraps and binds the listener
(CONNECT + RESOLVE/RESOLVE-PTR extensions), sharing the client core above.

## Refreshing the pack

1. Build with `scripts\build.cmd`.
2. Run `tools\diag\proof_capture.ps1` (optionally with
   `-Keys suite,circuit,http,onion,socks`) to rewrite `docs/screens/raw/`.
3. Run `tools\diag\proof_annotate.ps1` to regenerate the annotated images in
   `docs/screens/`; adjust its per-shot commands, highlight positions and
   legend if the output changed.

For the current list of unimplemented protocol features and known gaps, see
`docs/COMPLIANCE.md`, `docs/decisions/ADR-010-scope.md` and
`docs/decisions/ADR-012-onion-v3-client.md`; for the gate set, see
`docs/COMPLIANCE.md`.
