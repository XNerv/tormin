# Detection family: protocol-notation (spec survey + catalog)

## Purpose
Find, per file, WHICH protocol/pattern the code implements, so spec notation is
identified from the repo's own evidence — never from a remembered generic rule.

## Patterns to look for
- File banners and citations: `grep -nE '(spec|RFC|MUST|per [a-z-]+\.md|torspec|
  datatracker)'` over code comments; each hit anchors K1 eligibility for that file.
- Protocol version strings embedded in code often NAME their primitives
  (`"ntor-curve25519-sha256-1"` = ntor + curve25519 + SHA-256): three notation
  families in one file.
- Vendored spec directories and their declared versions; a snapshot's file/line
  citations are only valid while the snapshot commit is unchanged — record the
  snapshot id in report §0.
- Linked crypto libraries (openssl/sodium/mbedTLS includes in sources + build
  files): each brings its own symbol culture (`BIGNUM`, `OSSL_PARAM` arrays...).
- Test vectors (NIST/RFC) in tests: the letters manipulating them belong to the
  standard's formula (K1/K2 via the vector's own citation in the test comment).

Reference catalog (WHERE to look; never evidence):

| Family | Typical protected notation |
| :--- | :--- |
| Tor ntor handshake | `x,X`/`y,Y` KEYGEN pairs, `b,B` relay onion keypair, `K`, `M`, `CM`, `VER`, `G` base point, `h`/`H` tagged hash, `ID`/`NODEID` |
| Tor hidden services | `D0/Df/Db` digest chain, `Ko/Kf/Kb/Ka` key streams, `H` intro hash, `B` = service ntor pubkey |
| Tor key-blinding / v3 addr | `A'` blinded public, `R`=`rB`, `S`=`r+hash(R,A',M)ah mod l`, `l`/ℓ group order, `h` blind factor, `rho` |
| X25519/Curve25519 (RFC 7748) | Montgomery pseudocode `x1,x2,z2,u,k`, curve consts `d`,`a24` |
| EdDSA/Ed25519 (RFC 8032) | `A`,`B`,`k`,`r`,`R`,`S`,`h`,`l`,`s`/`a`, coords `x,y` |
| Classic DH | `x`/`y` private, `X`/`Y`=`g^x`, `K` shared, `g`,`p`,`q` |
| HMAC/HKDF | `K`,`m`/`M`,`T` |
| Encodings (RFC 4648) | none — the spec gives the ALPHABET (data), not a symbol |
| TLS 1.3 (RFC 8446) | mostly multi-char names; do NOT pattern-match from the rows above |

## Confirming evidence required
The spec passage text (quote), its file:line, and the code expression where the
letter plays that passage's role. "Resembles the catalog" is a non-verdict: it
means go fetch the passage.

## Common false positives
- Same letter, different formula: `K` in a key-derivation section vs `K` as a
  generic counter fixture. Only the passage the FILE cites protects it.
- Notation drift across spec versions: an older snapshot uses `s` for what the
  code calls `sk`; match the VERSION the repo vendors, and say so.
- Spec-adjacent prose in comments (`// R = rho B`) describing a renamed local:
  keep comment and code consistent — when the CODE entity is not the spec's R,
  the rename stands and the comment is corrected manually (logged in §4).
