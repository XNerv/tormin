# ADR-002 — Exit policy comes from microdescriptors in md-flavored consensus

Status: accepted.
Context: consensus flavor "microdesc" contains no p-lines (policy lines
belong to full descriptors). Path selection that filters by descriptor p
would exclude every exit.
Decision: eligibility filters by flags only; the concrete port policy is
checked against the candidate's microdescriptor p-line (builder stage).
Links: torspec/spec/dir-spec/consensus-formats.md,
torspec/spec/dir-spec/computing-microdescriptors.md#item-p (docs-relative; online
https://spec.torproject.org/dir-spec/consensus-formats.html and
https://spec.torproject.org/dir-spec/computing-microdescriptors.html)
