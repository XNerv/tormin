# ADR-011 — Exit policy: summary guesses client-side, relay enforces

Date: 2026-11-18. Status: accepted.

Context: microdescriptors carry only a port SUMMARY ("p accept|reject
PortList", at most once, "to most addresses"), while exact ordered
exitpatterns live in full descriptors, which this client never fetches.
The spec explicitly describes the client situation as guessing
(computing-microdescriptors.md#item:p:approximate).

Decision:
- Client circuit selection: exit eligible for port P only if the summary
  lists P as open for public space.
- Client stream open: same port-level guess; no address-level guessing -
  the exit's own view of "most addresses" decides.
- Policy engine semantics: accept-summary = default closed over public
  space; reject-summary = default open over public space; explicit
  addrspec rules (descriptor form) match first, in order; private-use
  space per item:p:public-ipv4; malformed input fails closed.
- The mocknet exit enforces its policy and answers REASON_EXITPOLICY, so
  the guess-then-learn path is exercised end-to-end offline.

Links: docs/torspec/spec/dir-spec/computing-microdescriptors.md (#item:p,
#item:p:public-ipv4), docs/torspec/spec/dir-spec/server-descriptor-format.md
(#item:accept), docs/torspec/spec/tor-spec/closing-streams.md (reason 4,
REASON_EXITPOLICY).
