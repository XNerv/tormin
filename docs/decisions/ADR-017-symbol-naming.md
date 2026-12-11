# ADR-017 — Symbol naming: the tm_ tag, the spec's abbreviations, and the
# rename scope

Date: 2026-12-11. Status: accepted.

Context: the codebase tags internal symbols `tm_` (the tormin module tag -
"Tor minimal"), a scheme inherited whole from the first import with no
record; identifiers mixing spec vocabulary (HDATA, LS, VER, CM, SRV) with
local abbreviations (nops, ioc, tmd, eds) were being re-litigated piecemeal
in reviews, and the audit's BARR-C 4.1 findings (globals/typedefs) needed
a settled scope. An inventory of 2026-12-11 measured ~5,800 `tm_`
occurrences and zero exported `tm_` names (the public surface is
`tormin_*` alone, ADR-013/rule 11).

Decision: keep `tm_` for all non-public symbols (renaming to `tormin_`
would rewrite 5,800 sites for zero namespace gain - both are equally
reserved-safe; dropping it would force mass-static and break the test
seams). Abbreviations: keep the SPEC's own vocabulary verbatim where the
spec uses it (HDATA, LS, CM, VER, SRV, md/HSDir - citing the spec page
makes them self-documenting); local contractions are collected in
docs/GLOSSARY.md with their coinage site, and new code must add a row
when it coins one (the two documented traps: `nops` = number-of-hops,
and `VER`'s dual reading - handshake verification string vs version).
The BARR-C rename pass keeps its already-declared scope: globals to
`g_`/`gp_` and typedefs to `_t` (or a recorded deviation for `tm_`-style
typedefs) at the public-adjacent seams only - no prefix churn beyond that,
and struct members must not fake the global prefixes (`g_i`/`m_i` in the
onion client to be renamed with that pass).

Consequences: identifier review has a rule instead of a debate; the
GLOSSARY is the onboarding map; the phase-5 rename checklist gains the
`g_i`/`m_i` members and stays otherwise unchanged.
Links: docs/GLOSSARY.md, docs/CODING_STYLE.md (rules 10/11),
docs/COMPLIANCE.md (naming family), ADR-013.
