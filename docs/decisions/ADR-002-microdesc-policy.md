# ADR-002 — Exit policy comes from microdescriptors in md-flavored consensus

Date: 2026-11-17. Status: accepted.
Context: consensus flavor "microdesc" contains no p-lines (policy lines
belong to full descriptors). Path selection that filters by descriptor p
would exclude every exit.
Decision: eligibility filters by flags only; the concrete port policy is
checked against the candidate's microdescriptor p-line (builder stage).
Links: docs/torspec/spec/dir-spec/consensus-formats.md,
docs/torspec/spec/dir-spec/computing-microdescriptors.md#item:p (online https://spec.torproject.org/dir-spec/consensus-formats.html and
https://spec.torproject.org/dir-spec/computing-microdescriptors.html)
