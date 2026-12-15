# Glossary of project abbreviations

One row per term; the Mark column gives SPEC TERM (the vocabulary comes
from the torspec clone) or LOCAL (coined in this tree). The (nN) markers
point to the numbered notes below, which carry the exact spec paths
(all under `docs/torspec/spec/`) or the coining site.

## Parameter vocabulary (2026-12-11 clarity pass)

Single-letter parameters are reserved for loop counters and for `n` as
byte/element count (CODING_STYLE rule 10); everything else says what it
carries: `buf` (tm_buf storage), `src`/`dst` (byte movers), `text`
(input text), `line`/`pos`/`cur` (walkers), `offset` (byte distance from
a buffer's start — never abbreviated to `off` for a variable, where it
reads as the boolean "off"; the `tm_buf` member `.off` stays, the struct
qualifier resolves it), `disp` (vtable dispatch
local), `cons`/`boot`/`auth`/`relay`/`intro`/`desc`/`doc`/`scratch`
(the SHA3/KDF preimage accumulator), `ch`/`cli`/`circ`/`stream`/`tls`/
`conn`/`sock` (handles by type), `value` (integer operand), `ranges`
(port-range array), `left`/`right` (comparison pair). New parameters
reuse this table before coining anything (ADR-017).

| Term | Meaning | Mark |
|---|---|---|
| tm_ | module tag: Tor + minimal | LOCAL (n1) |
| hs | hidden service (onion service) | SPEC TERM (n2) |
| rp | rendezvous point | SPEC TERM (n3) |
| sid | stream id | LOCAL (n4) |
| nops | number of hops | LOCAL (n5) |
| hd / HDATA | handshake data envelope | SPEC TERM (n6) |
| LS | link specifier | SPEC TERM (n7) |
| CM | ntor handshake message | SPEC TERM (n8) |
| VER | verification string / version | SPEC TERM (n9) |
| nd | netdoc keyword prefix | LOCAL (n10) |
| cons / boot | consensus / bootstrap | LOCAL (n11) |
| mds / tmd | microdescs / target microdesc | LOCAL (n12) |
| oc / ioc | onion / introduction circuit | LOCAL (n13) |
| be | big-endian order | SPEC TERM (n14) |
| cap | capacity (buffer/budget) | LOCAL (n15) |
| dig | digest | LOCAL (n16) |
| ctr | AES counter mode | LOCAL (n17) |
| kdf | key-derivation function | SPEC TERM (n18) |
| srv | shared-random value | SPEC TERM (n19) |
| eds | HSDir ed25519 ids cache | LOCAL (n20) |
| e2e | end-to-end cell layer | SPEC TERM (n21) |

## Public API parameter vocabulary (include/tormin/tormin.h)

The public header spells handles out in full words instead of the
internal abbreviations above. Single-letter names stay reserved for
loop counters and `n` as byte/element count (CODING_STYLE rule 10);
scripts/ci.ps1 gates this mechanically with clang-tidy
readability-identifier-length over the header (IgnoredNames n/i/j/k).

| Term | Meaning | Mark |
|---|---|---|
| client | client handle (tormin) | LOCAL (n22) |
| stream | stream handle (tormin_stream) | reused from the 2026-12-11 table |
| rend | rendezvous handle (tormin_onion) | LOCAL (n23) |
| sock | transport handle (tormin_handle) | reused from the 2026-12-11 table |
| tls | TLS session handle (void *) | reused from the 2026-12-11 table |
| ctx | opaque context handle (md/aes/TLS contexts) | LOCAL (n24) |
| msg | message bytes (crypto input) | reused from protocol/ convention |
| scalar | ed25519 secret scalar (blinding input) | LOCAL (n25) |
| millis | milliseconds (clock sleep budget) | LOCAL (n26) |
| offset | byte distance from a buffer's start (write/read cursor where a `pos` walker is already taken in scope); the bare `off` is not a variable name (n27) | LOCAL (n27) |
| payload | wire-cell body bytes passed to the oc/ioc send side (n28) | LOCAL (n28) |
| body | the decoded payload bytes of a relay cell; in do_extend, the EXTEND2 cell body (LINK_SPEC list + handshake data) | SPEC TERM (n29) |

## Parameter vocabulary

Duplicated by the 2026-12-11 pass; merged into the section of the same
name above (2026-12-13 readability audit) — one concept, one entry.


## Notes

n1  tormin module tag - Tor + minimal - kept on all non-public internal
    symbols (CODING_STYLE rule 10); the public API uses tormin_ (rule 11).
n2  glossary.md#hidden-service; the rend-spec book end to end.
n3  glossary.md ("Rendezvous point: A relay connecting a client to a
    hidden service"); used as a variable in rend_client.c rp_oc().
n4  short for the wire field StreamID, tor-spec/opening-streams.md; the
    shorthand itself is client.c / client_internal.h local.
n5  "number of hops" - reads like "no-op", deliberate; coined as
    tm_circuit_nops() (tor-spec/circuit.c), mirrored by oc->nops in
    rend-spec/rend_client.c.
n6  the HTYPE + HDATA_LEN + HDATA envelope,
    tor-spec/create-created-cells.md; local buffer `hd` in tor-spec/build.c.
n7  LSTYPE/LSLEN/LSPEC lists, tor-spec/create-created-cells.md (NSPEC);
    client rule in docs/decisions/ADR-006-extend2-link-specifiers.md.
n8  "CM -- A message it wants to send as part of its handshake",
    tor-spec/create-created-cells.md:352.
n9  Dual; read from context. (a) The optional shared verification string
    of the ntor handshake, create-created-cells.md:353; tormin's ntor-v3
    value "circuit extend" per ADR-003 (T3_VER in ntor.c). (b) Any
    ordinary version field: the SOCKS VER octet (socks-extensions.md),
    the ntor-v3 HTYPE 0x0003 (create-created-cells.md:50),
    network-status-version (dir-spec/netdoc.md).
n10 Prefix of the TOR_ND_* netdoc keyword defines in common/proto.h,
    over the vocabulary of dir-spec/netdoc.md. bootstrap.c also keeps a
    file-local `nd` counting "new digests" gathered per microdesc batch;
    prefer the netdoc reading in cross-file prose.
n11 Handle shorthand: tm_consensus (dir-spec/consensus.h), tm_bootstrap
    (dir-spec/bootstrap.h).
n12 mds: microdescriptor batches (tm_boot_fetch_mds, dir-spec/bootstrap.c);
    tmd: the chosen hop's tm_microdesc in tor-spec/build.c.
n13 rend-spec/rend_client.c struct tm_oc: one onion circuit; `ioc` is the
    introduction circuit instance.
n14 "in big-endian (\"network\") order", intro/conventions.md:49; the `_be`
    value suffix is common/net.h local.
n15 Output-buffer size or budget limit parameter, e.g. tm_buf, tm_recv_nb.
n16 Local variable for a SHA256/SHA3 digest output (bootstrap.c, rend.c).
n17 Name in tm_aes*_ctr_* (tor-spec/crypto.h) for the spec's "AES in
    counter mode, with an IV of all 0 bytes", tor-spec/preliminaries.md:61.
n18 KDF-RFC5869 (also KDF-TOR), tor-spec/setting-circuit-keys.md;
    implementation tm_kdf_rfc5869 (crypto.c).
n19 Shared-random values: rend-spec/shared-random.md, srv-spec/protocol.md;
    parsed in dir-spec/consensus.c, consumed by rend.c HSDir ranking.
n20 rend-spec/rend_client.c:133 g_eds: per-consensus-index cache of
    ed25519 identities (all-zero entry = unusable HSDir candidate).
n21 The end-to-end relay-cell layer of the rendezvous protocol,
    rend-spec/rendezvous-protocol.md:94-117; rend-spec/rend_e2e.h.
n22 Public client handle (tormin); full word by choice - the header is
    the only surface external consumers see (CODING_STYLE rule 11).
n23 Public rendezvous handle (tormin_onion); the internal oc/ioc pair
    stays inside protocol/rend-spec/.
n24 Opaque context handle shared by the md/aes/TLS structs of section 2;
    each struct's @brief says which context it carries.
n25 ed25519 secret scalar; the spec notation [h](s*B)
    (rend-spec/keyblinding-scheme.md#blindedkeys) stays in the @brief
    formula, the parameter says what it carries.
n26 Clock sleep budget in milliseconds; replaces the 2-char ms so the
    readability-identifier-length gate needs no exception.
n27 offset: the byte-distance cursor (2026-12-13 ruling). The truncated
    `off` is banned as a variable name (it reads as the boolean off);
    tree-wide `off` variables became `offset`. tm_buf's member `.off`
    (util.h) stays: the struct qualifier disambiguates it, and renaming a
    core-type member is a separate interface change (COMPLIANCE phase-5).
n28 payload: the DATA-cell body bytes on the client send side; replaces the
    generic `data` parameter in protocol/rend-spec/rend_client.c (readability
    audit round 4). The tm_cell member `data` is public interface (phase-5).
n29 body: tor-spec/create-created-cells.md#EXTEND names the EXTEND2 cell
    contents "body". Round 4 had replaced mocknet_run's generic `data` with
    `scenario` in one file-wide rule, but the same identifier carried THREE
    entities there; round 4b split them: do_extend's parameter is the
    EXTEND2 body (spec word), the encode/decode sites are cell `payload`
    (n28). The blanket file-scope rename of one name over several entities
    is now a named failure mode in the skill (SKILL.md Phase 3).
