# Optional parser fuzz lane

`TORMIN_BUILD_FUZZ` defaults to `OFF`. Enable it with a compiler that provides
libFuzzer, normally Clang:

```sh
cmake -S . -B <fuzz-build> -DTORMIN_BUILD_FUZZ=ON
cmake --build <fuzz-build>
```

The module rejects unsupported compilers only when this option is explicitly
enabled. It builds a separate `tormin_fuzz` library with
`-fsanitize=fuzzer-no-link` and links each harness with `-fsanitize=fuzzer`;
the normal `tormin` target is not changed. No network or crypto backend is
registered.

## Coverage

- `fuzz_util`: `tm_parse_num`, `tm_parse_u64_prefix`, and `tm_parse_portlist`.
- `fuzz_consensus`: `tm_consensus_parse` and `tm_consensus_free`.
- `fuzz_authkeys`: `tm_authkeys_parse` and `tm_authkeys_free`.
- `fuzz_torcert`: `tm_torcert_parse`.
- `fuzz_hs_desc`: `tm_hs_desc_parse_outer` and `tm_hs_desc_free`.
- `fuzz_microdesc`: `tm_microdesc_parse` and `tm_microdesc_free`.

All eight requested entry points are called. The remaining limitation is deep
successful-certificate coverage for `tm_authkeys_parse`: with `tm_if` unset, the
crypto dispatcher rejects RSA/SHA-1 verification, so parsing stops at that
verification step. A backend-enabled authority-key lane is still needed for
successful certificate admission. The other parsers do not require a backend.

Text harnesses use a bounded NUL-terminated copy (at most 1 MiB). Consensus and
outer-descriptor documents remain borrowed until their parsed state is freed;
microdescriptor documents are adopted and released only by
`tm_microdesc_free`.

## CI fuzz lane

`.github/workflows/clang-sanitize-fuzz.yml` defines an Ubuntu Clang 19 job for
ASan/UBSan and a second job for libFuzzer. The fuzz job configures
`TORMIN_BUILD_FUZZ=ON` with tests and CLI disabled, builds all six harnesses,
and runs each target for a bounded five-second libFuzzer session against its
focused corpus in `tests/fuzz/corpus/<target>`. The per-target seeds exercise
valid document structure as well as malformed inputs; `-runs=1` is only a corpus
smoke check and is not used for fuzzing. For a longer local run, use
`-max_total_time=60` instead of `5`.

The `fuzz_authkeys` seed is structurally complete, but without a registered
crypto backend it still stops at RSA/SHA-1 verification. A backend-enabled
authority-key lane remains a separate coverage improvement.
