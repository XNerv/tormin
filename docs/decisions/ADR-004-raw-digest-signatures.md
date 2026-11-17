# ADR-004 — Directory RSA signatures are PKCS#1 over the RAW digest

Status: accepted.
Context: EVP_DigestVerify (with DigestInfo) always fails on real consensus
signatures. The netdoc signature objects are RSA PKCS#1 v1.5 block-types
over the digest itself (as produced by tor-gencert key-certs), not
DigestInfo-wrapped ASN.1.
Decision: verify = RSA_public_decrypt raw + SHA-1/SHA-256 digest compare.
Links: https://spec.torproject.org/dir-spec/tor-spec.txt-2.html (signature
objects), cert-spec cross-references.
