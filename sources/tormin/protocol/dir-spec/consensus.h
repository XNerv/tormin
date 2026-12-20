/**
 * @file
 * @brief The parsed netdoc consensus (microdesc flavor): relay rows, the
 * dynamic known-flags bits, the shared-random preamble values and the
 * detached authority signatures.
 * Line items: docs/torspec/spec/dir-spec/consensus-formats.md; document and
 * signature grammar: docs/torspec/spec/dir-spec/netdoc.md; raw-digest
 * signatures: docs/decisions/ADR-004-raw-digest-signatures.md.
 * A caller must know three things before any prototype below: a
 * tm_consensus borrows the document it was parsed from and must not
 * outlive it; a signature whose keys match no key in the set is skipped
 * rather than reported as bad; and tm_consensus_verify only counts, with
 * the majority gate left to the caller (see
 * docs/decisions/ADR-005-keys-all-union.md and
 * docs/decisions/ADR-010-scope.md). */
#ifndef TORMIN_CONSENSUS_H
#define TORMIN_CONSENSUS_H
#include <stdint.h>
#include "../common/util.h"
#include "authcerts.h"

/** @brief Hard ceiling on the relay rows one consensus may hold, so a
 * hostile document cannot grow the table without bound. */
#define TM_CONS_MAX_RELAYS 12000

/** @brief One relay as the consensus describes it: identity, reachability,
 * bandwidth, flags and port policies.
 * Flag membership is positional: flagbits bit i means the s line carried
 * the flag spelled at position i of the known-flags line, so a flag absent
 * from that line can never read as set. */
typedef struct
{
    /** @brief Nickname from the r line, NUL-terminated within 24 bytes. */
    char nick[24];
    /** @brief RSA identity digest from the r line: SHA1 of the DER identity
     * key,
     * decoded from unpadded base64 (out: 20 bytes). */
    uint8_t digest[20]; /* SHA1(DER K_rsa relay) (r-line, hex) */
    /** @brief ed25519 identity key from the id line (out: 32 bytes); all zero
     * when the line was absent or did not decode. */
    uint8_t ed_pub[32]; /* id-line; zero if absent */
    /** @brief 1 when ed_pub holds a key decoded from an id ed25519 line, 0 when
     * it does not; lookups skip the rows without one. */
    int has_ed;
    /** @brief IPv4 address from the r line, NUL-terminated within 64 bytes. */
    char address[64];
    /** @brief ORPort from the r line: the port circuits extend to (in: port
     * number). */
    uint16_t orport;
    /** @brief DirPort from the r line (in: port number); 0 means the relay
     * publishes no directory port, which rules out fetching its descriptor over
     * HTTP from it. */
    uint16_t dirport; /* r-line DirPort; 0 = no directory port (item:r) */
    /** @brief m line: the 32-byte SHA-256 digest of the microdescriptor of this
     * relay; all zero when the line was absent or did not decode. */
    uint8_t mdigest[32]; /* m-line: SHA-256 digest of the microdescriptor */
    /** @brief w-line Bandwidth value normalised to kilobits per second (0 =
     * unknown); a G or M suffix in the document scales the parsed number. */
    uint64_t bandwidth; /* w-line, Kbit/s (0 = unknown) */
    /** @brief Positional flag mask: bit i is set when the s line carried the
     * flag spelled at position i of the known-flags line. */
    uint64_t flagbits; /* positional mask from known-flags */
    /** @brief pr line: highest HSDir subprotocol the relay advertises, taken as
     * the upper bound of an HSDir=lo-hi range (0 = none). */
    uint8_t hsdir_proto; /* pr line: highest HSDir subprotocol advertised, 0 =
                        none */
    /** @brief p accept port ranges of a full-descriptor consensus, heap-owned
     * by
     * the row and released by tm_consensus_free; NULL when the relay published
     * none. */
    tm_port_range * accept;
    size_t          n_accept /**< Number of ranges in accept. */;
    /** @brief p reject port ranges of a full-descriptor consensus, heap-owned
     * by
     * the row and released by tm_consensus_free; NULL when the relay published
     * none. */
    tm_port_range * reject;
    size_t          n_reject /**< Number of ranges in reject. */;
} tm_cons_relay;

/** @brief A parsed consensus: validity window, shared-random values, the
 * known-flags vocabulary, the relay table and the authority signature rows. */
typedef struct
{
    /** @brief consensus-method number the document declared; 0 when the item
     * was
     * absent. */
    int method;
    /** @brief valid-until instant in unix UTC seconds: after it the consensus
     * must not be used. */
    /** @brief valid-after instant in unix UTC seconds: before it the consensus
     * is not yet current. */
    /** @brief fresh-until instant in unix UTC seconds: the document may still
     * be
     * served as fresh until then. */
    int64_t valid_after, fresh_until, valid_until; /* unix UTC */
    /** @brief shared-rand-current-value of the preamble: the 256-bit value from
     * the NUM_REVEALS then base64 line (out: 32 bytes).
     * The pair of these values comes from shared-rand-previous-value and
     * shared-rand-current-value; when one line is absent or undecodable the
     * matching has_sr_ flag stays 0 and the onion-service HSDir selection falls
     * back to the SR-less client rule. */
    uint8_t sr_cur[32];
    /** @brief 1 when sr_cur holds a decoded value, 0 when the current-value
     * line
     * was absent or undecodable. */
    int has_sr_cur;
    /** @brief shared-rand-previous-value of the preamble: the 256-bit value of
     * the NUM_REVEALS then base64 line (out: 32 bytes). */
    uint8_t sr_prev[32];
    /** @brief 1 when sr_prev holds a decoded value, 0 when the previous-value
     * line was absent or undecodable. */
    int has_sr_prev;
    /** @brief Heap table of the flag spellings from the known-flags line,
     * indexed by bit position, NUL-terminated, at most TOR_ND_KNOWN_FLAGS_MAX
     * entries; released by tm_consensus_free. */
    const char * flag_names[64];
    int          n_flags /**< Number of spellings filled in flag_names. */;
    /** @brief Heap array of relay rows, grown as r lines arrive and released by
     * tm_consensus_free. */
    tm_cons_relay * relays;
    /** @brief Rows in use in relays, that is, r lines accepted so far. */
    /** @brief Rows allocated in relays: CONS_GROW_INIT on the first push, then
     * doubled. */
    size_t n, cap;
    /** @brief Borrowed pointer to the document bytes: never copied and never
     * freed here, and read again at verification time, so the document must
     * outlive this struct. */
    const char * doc;
    /** @brief Byte length of the borrowed document as it was handed to the
     * parse. */
    size_t dlen;
    /* signatures */
    struct
    {
        /** @brief Signing-key fingerprint named by the same line (out: 20
         * bytes),
         * matched against tm_authkey.sign_digest. */
        /** @brief Authority identity fingerprint of one directory-signature
         * line,
         * decoded from hex (out: 20 bytes), matched against
         * tm_authkey.fingerprint. */
        uint8_t identity[20], signing[20];
        /** @brief 1 when the line spelled the algorithm sha256, 0 when it used
         * the
         * sha1 default. */
        int sha256;
        /** @brief Decoded SIGNATURE Object that follows the line (in; bytes the
         * consensus owns and tm_consensus_free releases). */
        const uint8_t * sig;
        size_t          sig_len /**< Byte length of sig. */;
    } sigs[32];
    /** @brief Signature rows collected, capped at TOR_ND_SIGNATURES_MAX; rows
     * past the cap are ignored rather than rejected. */
    int nsig;
    /** @brief Byte length of what was signed: every byte of doc up to the first
     * directory-signature keyword plus its one space, fixed on the first
     * signature line seen. */
    size_t signed_prefix_len; /* up to "directory-signature" + 1 space */
} tm_consensus;

/** @brief Put a consensus into the empty state, ready for parse or free.
 * @param cons Consensus to empty (out; zeroed, which is also a valid input
 * to tm_consensus_free). */
void tm_consensus_init (tm_consensus * cons);
/** @brief Release the relay table, the port policies of every relay, the
 * flag-name strings and the signature buffers, then return the struct to
 * the empty state.
 * @param cons Consensus to release (in/out; zeroed on return and safe to
 * reuse; the borrowed doc pointer is only forgotten, since the document
 * belongs to the caller and is never freed here). */
void tm_consensus_free (tm_consensus * cons);
/** @brief Parse a consensus netdoc into a caller-owned table.
 * @param cons Table to fill (out; on failure it self-cleans back to the
 * empty state, so the caller has nothing to release).
 * @param doc Document bytes (in; owned by the caller, but referenced by
 * cons for as long as cons lives).
 * @param len Byte count of doc (in).
 * @return 0 when the document carried every mandatory item, -1 on malformed
 * input or when a port-policy line could not allocate. */
int tm_consensus_parse (tm_consensus * cons, const char * doc, size_t len);
/** @brief Ask whether a relay carries a named flag.
 * @param cons Consensus that owns the known-flags vocabulary (in).
 * @param relay Row to test (in; must be a row of cons - its flagbits are
 * read).
 * @param name Flag spelling to look up (in; NUL-terminated, it is scanned
 * for its length).
 * @return 1 when that flag bit is set on the row, and 0 when the bit is
 * clear or the name is not in the known-flags line. */
int tm_cons_flag (tm_consensus * cons, const tm_cons_relay * relay,
                  const char * name);
/** @brief Count the consensus signatures that verify against a key the
 * certificate set knows.
 * A signature whose identity is unknown, whose signing digest disagrees, or
 * that carries no bytes is skipped without failing the call; whether the
 * count suffices is decided by the caller
 * (docs/decisions/ADR-005-keys-all-union.md,
 * docs/decisions/ADR-010-scope.md).
 * @param cons Parsed consensus (in; only its document pointer, signed
 * prefix and signature rows are read).
 * @param auth Authority key set from tm_authkeys_fetch (in; consulted
 * through tm_authkeys_find).
 * @return Number of signatures that verified, 0 when none did, and -1 when
 * no signed prefix was recorded at all. */
int tm_consensus_verify (tm_consensus * cons, const tm_authkeys * auth);
/** @brief Find the relay row whose ed25519 identity equals a key.
 * @param cons Consensus to search (in; rows are walked in table order).
 * @param ed_id ed25519 identity to match (in; 32 bytes, rows without a key
 * are skipped).
 * @return The matching row, owned by cons and valid until it is freed, or
 * NULL when no row carries that key. */
tm_cons_relay * tm_consensus_find_ed (tm_consensus * cons,
                                      const uint8_t  ed_id[32]);
/* 1 if the relay policy allows connecting to port */
/* NOTE: exit-policy decisions are made by the policy engine (policy.h,
 * ADR-011); the former tm_exit_allows summary helper was dead code and was
 * removed 2026-12-09. */

#endif
