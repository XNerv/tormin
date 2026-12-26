# tools/smoke

Hand-run sanity probes, never compiled by the build (the CMakeLists contract:
tools are diagnostics only):

- `smoke.c` - OpenSSL headers, libraries and DLLs reachable through an MSVC
  x64 toolchain prompt.
- `hkdfprobe.c` - HKDF extract+expand against the RFC 5869 vectors.
- `edprobe.c` - one-shot Ed25519 signing path.

Run from this directory in an x64 Native Tools prompt:

    cl /I ..\..\third_party\src\openssl-3.2.3\include smoke.c ..\..\third_party\libssl.lib ..\..\third_party\libcrypto.lib ws2_32.lib crypt32.lib

The OpenSSL DLLs live in `third_party\bin` and must be on PATH when a probe
runs.
