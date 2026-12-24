# tormin - proof of operation (real screen captures)

Every image here is an actual PrintScreen of a live desktop window, taken
while the binaries in this repository ran on 2026-12-06 (Windows x64, MSVC,
vendored OpenSSL 3.2). Nothing is re-typeset from a transcript:
`tools/diag/proof_capture.ps1` launches the real console windows and grabs
their pixels (`CopyFromScreen`, 1:1); `tools/diag/proof_annotate.ps1` only
adds highlight boxes and a legend below the screenshot - never over the
evidence. The untouched pixels are kept in `docs/screens/raw/` for the audit
chain.

## 1. Deterministic BDD suite (no network)

![test suite](screens/suite.png)

`ctest -j 8 --output-on-failure`: 15/15 passed (14 unit + the mocknet
integration), 0 failed, 0.79 s real. Wire-format KATs, the mock-network
end-to-end echo and the onion envelope cross-validation all run through the
ADR-013 backend interfaces (real winsock transport against localhost).

## 2. A live circuit on the real Tor network

![live circuit](screens/circuit.png)

`tormin-cli.exe -v --fetch http://checkip.amazonaws.com/`: directory
bootstrap, then CREATE2/EXTENDED2 with ntor-v3 (htype 3, 129-byte create
bodies, 509-byte CREATE2 cells) at every hop. The established path this run:
`HetznerStrongRelay -> yourPrivacyMatter -> Quintex342`. This capture
predates the 2026-12-09 fetch fixes; the current success path exits 0 (see
below).

## 3. Real HTTP through the exit (live acceptance)

![live http](screens/http.png)

`lt_live.exe`: bootstrap + quorum-verified consensus, 3-hop circuit, HTTP
echo through the exit - the Tor-side answer (`204.8.96.100`) differs from
the direct address (`177.80.133.156`). PASSED: 15 checks, exit 0.

## 4. Onion services v3, end to end

![onion session](screens/onion.png)

`lt_onion.exe`: descriptor fetched over a dedicated BEGIN_DIR circuit, the
two-layer envelope decrypted (crypto backend, including the ed25519 group
ops extracted from the protocol), hs-ntor introduction ACKed, RENDEZVOUS2
joined, and the service's FULL HTML page (9.8 KB) delivered over the
rendezvous stream - delimited by the test itself. PASSED: 14 checks, exit 0.

## 5. SOCKS5 front-end

![socks listener](screens/socks.png)

`tormin-cli.exe --socks 127.0.0.1:19150`: bootstraps and binds the listener
(CONNECT + RESOLVE/RESOLVE-PTR extensions), sharing the client core above.

## Open issues recorded here rather than papered over

* FIXED 2026-12-09 (audit items 1a/1b): `--fetch` (i) never cleared its
  exit code - the success path printed the page but left `rc = 1` - and
  (ii) the facade's header/body split scanned only for LF LF, so a normal
  CRLF-CRLF-terminated response had its whole body dropped (the page did
  arrive on the stream; it was erased at parse). Both fixed: `--fetch`
  now prints the body and exits 0 (live checkip: page printed, exit 0),
  and the CLI additionally reaches `.onion` URLs through the v3 onion
  client (`--fetch http://<name>.onion/`, ADR-012 machinery).
* `tormin-cli --build-only` FIXED 2026-12-09 (audit item B4/F9): it
  (want_port 0) starved path selection ("no valid md") - the exit filter
  asked the microdescriptor port summary about port 0. The filter is inert
  when no port is wanted; verified live (guard/middle/exit all picked,
  "circuit ready"). The same pass closed the fail-open short-circuit that
  let an md without a p-line pose as an exit (COMPLIANCE F9).
* Follow-ups are tracked by the code and these documents, not by these
  images: rerun `tools/diag/proof_capture.ps1` + `proof_annotate.ps1` after
  a build to regenerate the pack from a fresh run (the captures above
  predate the 2026-12-09 fetch fixes; shot 2's window would now exit 0).

Standards in force: BARR-C:2018 + CERT C spine (see `docs/COMPLIANCE.md`
and the CI gate); layout and interfaces per ADR-013; the onion protocol
corner cases in ADR-012.
