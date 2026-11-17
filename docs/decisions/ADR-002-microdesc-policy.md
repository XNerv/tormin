# ADR-002 — Exit policy comes from microdescriptors in md-flavored consensus

Status: accepted.
Context: consensus flavor "microdesc" contains no p-lines (policy lines
belong to full descriptors). Path selection that filters by descriptor p
would exclude every exit.
Decision: eligibility filters by flags only; the concrete port policy is
checked against the candidate's microdescriptor p-line (builder stage).
Links: https://spec.torproject.org/dir-spec/consensus-formats.html ,
https://spec.torproject.org/dir-spec/microdesc-format.html#item:p
