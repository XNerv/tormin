# ADR-008 — Microdescriptor batches: ascending unpadded-b64 URLs, concatenated responses

Date: 2026-11-17. Status: accepted.
Context: directory servers cap URL length, and the spec allows up to 92
microdescriptor digests per request. Batched /tor/micro/d/<d1>-<d2>...
responses are documents concatenated in digest order, without separators.
Decision: batch ≤ 64 digests per GET, sorted ascending by raw digest value;
split documents on the canonical "onion-key" first-line invariant; verify each
doc's SHA-256 against the requested digest and discard mismatches.
The 64 cap keeps the request line inside the 4 KB HTTP_REQ_BUF staging
(64*44+32 bytes) while leaving room below the spec's 92-digest ceiling; the
resulting URLs (up to ~2.8 KB) are within the spec's toleration. The ascending
sort orders the raw digest values, deterministic and canonical; the microdesc
URL section fixes no ordering rule, and every returned document is matched
by its own digest, so response order never matters
(sources/tormin/protocol/dir-spec/microdesc.c).
Links: docs/torspec/spec/dir-spec/general-use-http-urls.md,
docs/torspec/spec/dir-spec/directory-cache-operation.md#download-md-from-auth,
docs/torspec/spec/dir-spec/computing-microdescriptors.md.
