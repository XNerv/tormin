# Detection family: crypto-api (cryptographic API misuse)

## Purpose
The highest-leverage security rule for a network library: crypto primitives come from a vetted
library seam, hand-written wire parsers are length-guarded, secrets are cleared, and randomness is
a CSPRNG. Auditing how the project USES the crypto layer — never re-implementing it — is in scope;
auditing the third-party crypto library itself is out of scope (state that in the matrix).

## Patterns to look for
- Primitive seam: confirm every digest/cipher/MAC/key-agreement call goes through the project's
  crypto adapter (this repo: a backend seam + `EVP_*` only). Any in-tree implementation of AES/SHA
  tables, `rotl32`, S-boxes, or modular arithmetic in protocol code is CWE-327, severity high.
- Hand-written wire/DER parsing: incremental `p += n` with `n` from the document, and no check that
  `p + n <= end` before each read. Real example: the CERTS directory key-cert DER reader at
  `sources/tormin/protocol/tor-spec/cert.c` (fixed-stride memcpy walks over document bytes) — the
  #1 fuzzing target of this codebase even when currently correct.
- Secret clearing: circuit keys, handshake secrets, SRP material must be zeroed before free through
  a non-optimizable helper (`memset_s`/`SecureZeroMemory`/`explicit_bzero`); plain `memset` before
  `free` can be elided. Trace the teardown path of each key-holding struct (circuit hops, ntor
  state) — grep `\bfree\s*\(` near key structs and read the function, not the line.
- Randomness: `\b(rand|srand|random)\s*\(` anywhere in protocol code is CWE-338 (clang-tidy
  `cert-msc30-c`/`cert-msc51-cpp` are C++-side; the grep is authoritative for C). Acceptable
  sources: OS CSPRNG via the backend seam.
- Comparisons: secret compares must be constant-time (`CRYPTO_memcmp`-class); `memcmp` on a MAC or
  auth token is a finding.
- Legacy algorithms: SHA-1 for the relay digest rollover is SPEC-MANDATED (Tor circuit duplicates) —
  record as a justified deviation, not a finding.

## Confirming evidence required
Show the call chain reaches untrusted bytes or key material; show the guard is absent on that exact
path (helpers above the parse may already bound it); for DER/length walks, exhibit the length field
that drives `p += n` unbounded.

## Common false positives
- Calling the crypto adapter from inside the adapter itself (whitelist the seam).
- `memcmp` on non-secret fields (circuit IDs, digests used as map keys) — no timing oracle for a
  remote attacker on those; downgrade to note.
- OpenSSL headers included by the core — check ADR: OS/library access may live only in backends
  (there is usually a CI purity gate; do not re-report what the gate enforces).
