# Detection family: spec-traceability (code ↔ normative specification)

## Purpose
A security profile catches bad C; this family catches good C doing the wrong protocol. Every
MUST / MUST NOT / SHOULD in the implemented specification must map to a code anchor, and every
conscious omission must be in a deviation registry — an untracked omission (e.g. a MUST NOT
handshake side-channel the auditor assumed was out of scope) is exactly how protocol bugs hide.

## Patterns to look for
- Locate the vendored/cited spec (here: `docs/torspec/` clone and `docs/spec-map.md`). If neither
  exists, the finding is the absence of the map (severity medium), not the protocol audit itself.
- Extract normative verbs from the spec sections the project claims to implement:
  `grep -E "\b(MUST NOT|MUST|SHOULD)\b" $(find docs/torspec -name '*.md')` and build a
  MUST→symbol table. Spot-check the load-bearing ones per book: channel handshake ordering,
  EXTEND2/CREATE2 field encodings, link4 CircID width, ntor-v3 KDF digest widths, SENDME window
  accounting, and the client MUST NOT authenticate (AUTH_CHALLENGE).
- Cross-check the deviation registry: this repo keeps its documented profile deviations in
  `docs/COMPLIANCE.md` section 1 — every row must also appear, with the same wording, in the
  run's compliance matrix, and each MUST NOT omitted there must have a code comment or ADR
  proving the omission path (e.g. padding, LinkAuth, congestion control).
- Anchor comments: module file banners citing spec sections (the repo's own convention) — banners
  that drifted from what the code does are findings; run 3 random banners vs. 3 random functions.

## Confirming evidence required
Quote the spec sentence (with its file/section), the code symbol claimed to implement it, and the
gap between them. For MUST NOTs, show the prohibited action does not exist anywhere in the path
(grep the message type / command value).

## Common false positives
- OPTIONAL / MAY language read as MUST (Tor spec is dense; re-read the section context).
- Deprecated/obsolete chapters (`obsolete-*.md` in tor-spec) — implement NOTHING there; a
  "missing feature" against an obsolete page is noise.
- Version negotiation: a MUST applying only to link protocol 3 is satisfied by version-gated code;
  verify the gate, don't demand both branches.
