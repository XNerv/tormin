# ADR-008 — Microdescriptor batches: ascending unpadded-b64 URLs, concatenated responses

Date: 2026-11-17. Status: accepted (amended 2026-12-09).
Context: directory servers cap URL length (~1 KB) and answer batched
/tor/micro/d/<d1>-<d2>... with documents concatenated in digest order,
without separators.
Decision: batch ≤ 20 digests per GET, sorted ascending; split documents on
the canonical "onion-key" first-line invariant; verify each doc's SHA-256
against the requested digest and discard mismatches.
Amendment (2026-12-09): the batch ceiling is now ≤ 64 digests per GET.
The spec cap is 92 (docs/torspec/spec/dir-spec/directory-cache-operation.md,
URL-size rules), and 64 unpadded-b64 digests keep the request line inside
the 4 KB HTTP_REQ_BUF staging (64*44+32 bytes); round trips matter for the
first-use ed-id discovery (ADR-012 decision 7). Sorting, concatenation and
per-document digest rules are unchanged.
Links: docs/torspec/spec/dir-spec/general-use-http-urls.md,
docs/torspec/spec/dir-spec/computing-microdescriptors.md (online https://spec.torproject.org/dir-spec/general-use-http-urls.html#tor-micro-d)
