# Decision records - format

One file per decision: `ADR-NNN-kebab-slug.md`, numbered in order of
first acceptance. Fixed layout (see ADR-012 for a worked example):

    # ADR-NNN — Title (one line, the decision in the imperative)
    Date: YYYY-MM-DD. Status: proposed | accepted | superseded by ADR-XXX.
    Context: what forced a choice (symptom, evidence, spec tension).
    Decision: the rule the code follows, stated so a reader can check
    the implementation against it without re-deriving it.
    Consequences: optional - what the rule buys and costs.
    Links: files in this repo (repository-root paths) and the spec
    anchors or online URLs that pin the decision.

The inline labels may equally be written as `## Section` headers (ADR-012
is the worked example of that form).

A decision is never silently rewritten: if the rule changes, append an
`Amendment (YYYY-MM-DD):` paragraph or supersede the file. Non-normative facts
(paths, symbol names, line numbers, counts, links) are corrected in place so
the record stays accurate. Code comments cite these files instead of restating
history; when an ADR cites code, it gives the full path.
