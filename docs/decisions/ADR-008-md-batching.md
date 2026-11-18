# ADR-008 — Microdescriptor batches: ascending unpadded-b64 URLs, concatenated responses

Status: accepted.
Context: directory servers cap URL length (~1 KB) and answer batched
/tor/micro/d/<d1>-<d2>... with documents concatenated in digest order,
without separators.
Decision: batch ≤ 20 digests per GET, sorted ascending; split documents on
the canonical "onion-key" first-line invariant; verify each doc's SHA-256
against the requested digest and discard mismatches.
Links: torspec/spec/dir-spec/general-use-http-urls.md,
torspec/spec/dir-spec/computing-microdescriptors.md (docs-relative; online
https://spec.torproject.org/dir-spec/general-use-http-urls.html#tor-micro-d)
