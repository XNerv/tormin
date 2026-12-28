# Optional parser fuzz lane

`TORMIN_BUILD_FUZZ` defaults to `OFF`. Enable it with a compiler that provides
libFuzzer, normally Clang, and enable the matching sanitizer runtime:

```sh
cmake -S . -B <fuzz-build> -DTORMIN_BUILD_FUZZ=ON -DTORMIN_FUZZ_SANITIZE=ON
cmake --build <fuzz-build>
```

The module rejects unsupported compilers only when this option is explicitly
enabled. It builds a separate `tormin_fuzz` library with
`-fsanitize=fuzzer-no-link` and links each harness with `-fsanitize=fuzzer`;
the normal `tormin` target is not changed. `TORMIN_FUZZ_SANITIZE=ON` (the default)
adds ASan and UBSan only to the fuzz library and harnesses. Setting it to `OFF`
selects a coverage-only build; CMake warns that sanitizer findings will not be
detected. No network or crypto backend is registered.

## Coverage

- `fuzz_util`: `tm_parse_num`, `tm_parse_u64_prefix`, `tm_parse_portlist`, and
  `tm_portlist_allows`.
- `fuzz_consensus`: `tm_consensus_parse` and `tm_consensus_free`.
- `fuzz_authkeys`: `tm_authkeys_parse` and `tm_authkeys_free`.
- `fuzz_torcert`: `tm_torcert_parse`.
- `fuzz_hs_desc`: `tm_hs_desc_parse_outer` and `tm_hs_desc_free`.
- `fuzz_microdesc`: `tm_microdesc_parse` and `tm_microdesc_free`.

The six harnesses cover the entry points listed above. The remaining limitation is
deep successful-certificate coverage for `tm_authkeys_parse`: with `tm_if` unset, the
crypto dispatcher rejects RSA/SHA-1 verification, so parsing stops at that
verification step. A backend-enabled authority-key lane is still needed for
successful certificate admission. The other parsers do not require a backend.

## Regression seeds

The consensus corpus includes `crash-587b48f129772e44f8ec9f53aa8f2e22b1a23730`
as a permanent regression seed for bounded datetime parsing. The 162-byte input
ends with a bare `fresh-until` keyword and previously triggered an ASan
heap-buffer-overflow in `strlen`. Keep this seed in the corpus: every fresh fuzz
run copies it into the temporary corpus, and ASan/UBSan must not report a memory
error. The unit scenario in `tests/unit/test_consensus.c` covers the same boundary
conditions for `valid-after`, `fresh-until`, and `valid-until`.

Notable parser entry points without a dedicated harness are `tm_ip4_parse`,
`tm_http_status_parse`, `tm_certs_cell_parse`, and `tm_hs_desc_parse_inner`.
Network and cryptographic verification paths also remain outside this pure-parser
lane; these are coverage gaps, not evidence that the existing targets are exhaustive.
The 3.35 MB live consensus fixture also exceeds the 1 MiB harness input cap;
full live-document coverage needs a separate large-input strategy.

Text harnesses use a bounded NUL-terminated copy (at most 1 MiB). Consensus and
outer-descriptor documents remain borrowed until their parsed state is freed;
microdescriptor documents are adopted and released only by
`tm_microdesc_free`.

The consensus, authority-key, outer-descriptor, and microdescriptor targets use
their grammar-specific files in `tests/fuzz/dictionaries/`. Numeric and DER
inputs intentionally do not use keyword dictionaries; their seeds and binary
mutations are more appropriate. The DER corpus includes valid certificates and
minimized truncated extension/signature boundary seeds. Exact duplicate seed
contents are skipped by the runner. Use `--minimize` with a fresh artifact directory
to merge each corpus into a coverage-preserving minimized copy using libFuzzer's
`-merge=1`.

## Execution profiles

`tests/fuzz/run_fuzz.py` owns the budgets so CI, local runs, and scheduled runs
cannot drift into different target lists. Times below are per-target libFuzzer
`-max_total_time` values; `max_len` is an upper bound, not a forced input size.

| Target | max_len | CI / Smoke | Extended | Scheduled |
|---|---:|---:|---:|---:|
| fuzz_util | 1024 | 1 s | 30 s | 300 s |
| fuzz_consensus | 16384 | 2 s | 120 s | 900 s |
| fuzz_authkeys | 4096 | 2 s | 120 s | 900 s |
| fuzz_torcert | 4096 | 1 s | 30 s | 300 s |
| fuzz_hs_desc | 8192 | 2 s | 120 s | 900 s |
| fuzz_microdesc | 4096 | 2 s | 60 s | 600 s |

CI uses short smoke budgets rather than the former five seconds per target.
Extended and scheduled runs give the deeper text parsers more time, while the
numeric and DER targets receive shorter budgets because their seeds already
reach their useful parser paths quickly. Two independent targets run concurrently
by default; use `--jobs 1` on a constrained runner. Each process has per-input
timeout, RSS, and allocation limits, plus a hard outer timeout.

Examples (paths are relative to the repository root):

```sh
python3 tests/fuzz/run_fuzz.py --build-dir <fuzz-build> --profile ci
python3 tests/fuzz/run_fuzz.py --build-dir <fuzz-build> --profile extended
python3 tests/fuzz/run_fuzz.py --build-dir <fuzz-build> --profile scheduled \
  --corpus-root build/fuzz-corpus
python3 tests/fuzz/run_fuzz.py --build-dir <fuzz-build> --minimize \
  --artifact-dir build/fuzz-minimized
```

CI and extended runs copy unique seeds into a temporary corpus, leaving
`tests/fuzz/corpus/` unchanged. Scheduled runs use `--corpus-root` to retain
generated units; the GitHub workflow caches that directory between scheduled
runs. Use a fresh artifact directory for minimization or repeated local runs.

Each target has an isolated log, `result.json`, artifact directory, and summary
entry. A nonzero exit, outer timeout, sanitizer diagnostic, or crash/timeout/
OOM/leak artifact fails the pipeline. All targets are attempted before the
runner returns failure, so one target cannot mask another. `summary.json`
aggregates results; failed targets also get `reproduce.txt` with the original
command and direct commands for each preserved reproduction input.

## CI fuzz lane

`.github/workflows/clang-sanitize-fuzz.yml` defines an Ubuntu Clang 19 job for
ASan/UBSan unit tests and a second job for libFuzzer. Pushes and pull requests
use the CI profile. A weekly schedule uses the scheduled profile and persistent
corpus cache; `workflow_dispatch` can explicitly select ci, extended, or
scheduled. Logs, summaries, and crash artifacts are uploaded even when a target
fails. The `fuzz_authkeys` backend limitation above remains separate coverage
work, not a reason to hide or ignore its results.
