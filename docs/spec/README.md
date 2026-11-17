# Official Tor specification (local mirror)

Verbatim copy of the books this code implements, for offline reading and for
the citations used in comments, ADRs and tests. Canonical, always-current
source: https://spec.torproject.org/ — the website is the authority; this
mirror is a convenience snapshot synced 2026-11-17 from the torspec repository.

    tor-spec/          main wire protocol (cells, circuits, streams, handshakes)
    dir-spec/          directory protocol (consensus, microdescs, HTTP URLs)
    path-spec/         path selection rules
    guard-spec/        guard node behavior
    vanguards-spec/    vanguard checks (reference; not implemented yet)
    padding-spec/      padding machines (reference; not implemented yet)
    intro/             specification overview
    cert-spec.md       certificate formats (single-page book)
    socks-extensions.md SOCKS5 RESOLVE extensions
    glossary.md        shared terminology

Citation convention in this repository: code comments and docs cite
"<book>/<page>.md" (resolvable here offline) and the online URL
"https://spec.torproject.org/<book>/<page>.html" for external readers.
Do not edit these files; refresh by re-copying from the upstream checkout.
