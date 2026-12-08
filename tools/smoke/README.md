# tools/smoke

Hand-run sanity probes, never compiled by the build (the CMakeLists
contract: tools are diagnostics only). Kept here are the ones that still
answer a question: `smoke.c` (toolchain: OpenSSL headers+libs+DLLs via
MSVC), `hkdfprobe.c` (HKDF extract+expand vs the RFC 5869 vectors),
`edprobe.c` (one-shot Ed25519 signing path). Session-specific bisect
probes were pruned 2026-12-08; their text lives in git history.

    cl /I ..\..\third_party\src\openssl-3.2.3\include smoke.c ..\..\third_party\libssl.lib ..\..\third_party\libcrypto.lib
