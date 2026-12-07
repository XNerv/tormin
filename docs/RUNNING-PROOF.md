# tormin - proof of operation (real screen captures)

Every image here is an actual PrintScreen of a live desktop window, taken
while the binaries in this repository ran on 2026-12-06 (Windows x64, MSVC,
vendored OpenSSL 3.2). This supersedes the earlier rendered-transcript pack:
nothing is re-typeset. `tools/diag/proof_capture.ps1` launches the real
console windows and grabs their pixels (`CopyFromScreen`, 1:1); `tools/
diag/proof_annotate.ps1` only adds highlight boxes and the legend below the
screenshot - never over the evidence. The untouched pixels are kept in
`docs/screens/raw/` for the audit chain.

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
`HetznerStrongRelay -> yourPrivacyMatter -> Quintex342`. See the honesty
section for why this window ends in `exit 1`.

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

## Honesty section - state of this working tree (2026-12-06)

* Two known regressions live in the uncommitted restructure (ADR-013
  backend split): the CLI `--fetch` runs the whole pipeline but does not
  print the body (`exit 1` in shot 2 - the same fetch passes inside
  `lt_live`/`lt_onion`); and `tormin-cli --build-only` (want_port 0)
  starves path selection ("no valid md") - found while preparing these
  captures, recorded here, not papered over.
* The tree also carries the c-security-audit WIP (15 uncommitted files:
  BARR-C:2018 configs, COMPLIANCE.md, the audit skill).
* Capture caveats: window chrome and the desktop sliver at the right edge
  are part of the real pixels; no crop was applied to hide anything.
* Commands, timestamps and results are reproducible: rerun
  `tools/diag/proof_capture.ps1` + `proof_annotate.ps1` after a build.
