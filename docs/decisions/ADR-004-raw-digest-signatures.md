# ADR-004 — Directory RSA signatures are PKCS#1 over the RAW digest

Date: 2026-11-17. Status: accepted.
Context: EVP_DigestVerify (with DigestInfo) always fails on real consensus
signatures. The netdoc signature objects are RSA PKCS#1 v1.5 block-types
over the digest itself (as produced by tor-gencert key-certs), not
DigestInfo-wrapped ASN.1.
Decision: verify = RSA_public_decrypt raw + SHA-1/SHA-256 digest compare.
Links: docs/torspec/spec/dir-spec/consensus-formats.md (signature-object format),
docs/torspec/spec/dir-spec/netdoc.md#signing (online https://spec.torproject.org/dir-spec/netdoc.html#signing)
