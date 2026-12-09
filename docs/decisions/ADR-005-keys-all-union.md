# ADR-005 — /tor/keys/all answers partial views; fetch must union authorities

Date: 2026-11-17. Status: accepted.
Context: a single authority serves only the key-certs it knows; a client
that trusts the first answer may never reach quorum on the consensus it
fetches from elsewhere.
Decision: fetch /tor/keys/all across authorities sequentially and merge by
fingerprint until a quorum set is present; cache merged state.
Links: docs/torspec/spec/dir-spec/general-use-http-urls.md (online https://spec.torproject.org/dir-spec/general-use-http-urls.html#tor-keys)
