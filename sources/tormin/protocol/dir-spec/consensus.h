/**
 * @file
 * @brief Parsed netdoc consensus state for the microdesc-flavor relay layout:
 * relay rows, positional known-flags bits, shared-random preamble values and
 * detached authority signatures.
 *
 * Line items: docs/torspec/spec/dir-spec/consensus-formats.md;
 * microdesc-flavor r and m items:
 * docs/torspec/spec/dir-spec/computing-consensus.md#flavor:microdesc and
 * docs/torspec/spec/dir-spec/computing-consensus.md#item:md:m; document and
 * signature grammar:
 * docs/torspec/spec/dir-spec/netdoc.md; raw-digest signatures:
 * docs/decisions/ADR-004-raw-digest-signatures.md.
 *
 * A caller must know three things before any prototype below: a tm_consensus
 * borrows the document it was parsed from and must not outlive that document;
 * a signature whose keys match no key in the set is skipped rather than
 * reported as bad; and tm_consensus_verify() only counts, with the majority
 * gate left to the caller (see docs/decisions/ADR-005-keys-all-union.md and
 * docs/decisions/ADR-010-scope.md).
 *
 * The parser checks network-status-version 3 and vote-status consensus
 * prefixes but does not enforce token boundaries or validate the microdesc
 * flavor token. Fixed-size relay base64 fields use decoded length as their
 * gate; decoder errors are not independently rejected.
 */
#ifndef TORMIN_CONSENSUS_H
#define TORMIN_CONSENSUS_H
#include <stdint.h>
#include "../common/util.h"
#include "authcerts.h"

/**
 * @brief Hard ceiling on the active relay rows in one consensus.
 *
 * The allocated relay-array capacity can exceed this value when it doubles.
 */
#define TM_CONS_MAX_RELAYS 12000

/**
 * @brief One relay as the consensus describes it: identity, reachability,
 * bandwidth, flags and port policies.
 * Flag membership is positional: flagbits bit i means the s line carried
 * the flag spelled at position i of the known-flags line, so a flag absent
 * from that line can never read as set.
 * Only the first TOR_ND_KNOWN_FLAGS_MAX names are represented; later names
 * cannot set flagbits. Fixed-size base64 fields are written by tm_b64_exact():
 * a decoded length equal to the field size is accepted even when the decoder
 * also reports an error, while a failed length check leaves the field
 * unchanged.
 * The accept/reject arrays are compact tm_parse_portlist() results; malformed
 * port lists are ignored and port bounds are narrowed to uint16_t.
 */
typedef struct
{
    /**
     * @brief Nickname from the r line, NUL-terminated within 24 bytes.
     */
    char nick[24];

    /**
     * @brief RSA identity digest from the microdesc-flavor r line (20 bytes),
     * decoded from unpadded base64. The normative value is SHA1 of the DER
     * (Distinguished Encoding Rules) identity key; see
     * docs/torspec/spec/dir-spec/computing-consensus.md#item:md:r.
     */
    uint8_t digest[20];

    /**
     * @brief ed25519 identity key from an id ed25519 line (32 bytes), decoded
     * from unpadded base64; initially zero. The fixed-length decoder writes
     * only a 32-byte result and leaves prior bytes unchanged on a length-check
     * failure.
     */
    uint8_t ed_pub[32];

    /**
     * @brief Set after a successful fixed-length decode of an id ed25519 line;
     * initially 0. Lookups skip rows with has_ed == 0; a later malformed line
     * does not clear the flag.
     */
    int has_ed;

    /**
     * @brief IPv4 address from the r line, NUL-terminated within 64 bytes.
     */
    char address[64];

    /**
     * @brief TCP ORPort from the r line, stored in host order. The parsed int
     * is narrowed to uint16_t without a 0..65535 range check.
     */
    uint16_t orport;

    /**
     * @brief TCP DirPort from the r line, stored in host order; 0 means the
     * relay publishes no directory port. The parsed int is narrowed to
     * uint16_t without a range check; an absent conversion also leaves zero.
     */
    uint16_t dirport;

    /**
     * @brief m line: the 32-byte SHA-256 digest of this relay's
     * microdescriptor, decoded from unpadded base64; initially zero. The
     * fixed-length decoder writes only a 32-byte result and leaves prior bytes
     * unchanged on a length-check failure. See
     * docs/torspec/spec/dir-spec/computing-consensus.md#item:md:m.
     */
    uint8_t mdigest[32];

    /**
     * @brief Bandwidth estimate parsed from the w line (0 = unknown).
     *
     * Unsuffixed consensus values are kilobytes per second, as specified by
     * docs/torspec/spec/dir-spec/consensus-formats.md#item:w. The
     * implementation parses a decimal prefix with strtoull(); an immediate M
     * suffix multiplies it by 1000 and a G suffix by 1000000. Those suffixes
     * and malformed-input handling are local behavior, not the specification's
     * plain 32-bit decimal grammar.
     */
    uint64_t bandwidth;

    /**
     * @brief Positional flag mask: bit i is set when the s line carried the
     * flag spelled at position i of the known-flags line.
     */
    uint64_t flagbits;

    /**
     * @brief HSDir subprotocol value from the pr line (0 = no accepted value).
     *
     * The parser searches for HSDir= and stores the upper bound for
     * HSDir=lo-hi. Values outside 1..255 are ignored; a later accepted pr value
     * overwrites the previous one. HSDir=2 is required for v3 descriptors; see
     * docs/torspec/spec/rend-spec/hsdesc.md.
     */
    uint8_t hsdir_proto;

    /**
     * @brief Heap array of p accept port ranges; owned by the row and released
     * by tm_consensus_free; NULL when no ranges have been appended.
     */
    tm_port_range * accept;

    /**
     * @brief Number of ranges in accept.
     */
    size_t n_accept;

    /**
     * @brief Heap array of p reject port ranges; owned by the row and released
     * by tm_consensus_free; NULL when no ranges have been appended.
     */
    tm_port_range * reject;

    /**
     * @brief Number of ranges in reject.
     */
    size_t n_reject;
} tm_cons_relay;

/**
 * @brief A parsed consensus: validity window, shared-random values, the
 * known-flags vocabulary, the relay table and the authority signature rows.
 */
typedef struct
{
    /**
     * @brief consensus-method number declared by the document; 0 when the item
     * was absent or declared 0. A present malformed value rejects parsing.
     */
    int method;

    /**
     * @brief valid_after, fresh_until and valid_until instants in Unix UTC
     * seconds.
     *
     * All are zero when absent. A valid-after or valid-until conversion
     * failure rejects parsing; a fresh-until conversion failure is ignored and
     * leaves its zero value. Calendar ranges are not validated, and
     * tm_boot_load_consensus does not use fresh_until for its validity gate.
     */
    int64_t valid_after, fresh_until, valid_until;

    /**
     * @brief Current shared-random value (32 bytes), decoded from base64.
     *
     * The current and previous values are decoded independently. Missing or
     * malformed lines leave the corresponding has_sr_* flag 0; consumers apply
     * docs/torspec/spec/rend-spec/shared-random.md for missing-value handling.
     */
    uint8_t sr_cur[32];

    /**
     * @brief 1 when sr_cur holds a value decoded to exactly 32 bytes; 0 when
     * the current-value line was absent or decoding/length checking failed.
     */
    int has_sr_cur;

    /**
     * @brief Previous shared-random value (32 bytes), decoded independently of
     * sr_cur.
     */
    uint8_t sr_prev[32];

    /**
     * @brief 1 when sr_prev holds a value decoded to exactly 32 bytes; 0 when
     * the previous-value line was absent or decoding/length checking failed.
     */
    int has_sr_prev;

    /**
     * @brief Array of up to 64 heap-owned, NUL-terminated flag spellings from
     * the known-flags line, indexed by bit position; released by
     * tm_consensus_free.
     */
    const char * flag_names[64];

    /**
     * @brief Number of initialized spellings in flag_names, capped at
     * TOR_ND_KNOWN_FLAGS_MAX.
     */
    int n_flags;

    /**
     * @brief Heap array of relay rows, grown as r lines arrive and released by
     * tm_consensus_free; NULL before the first row is pushed.
     */
    tm_cons_relay * relays;

    /**
     * @brief Active relay count and allocated relay-array capacity.
     *
     * n is the valid prefix length; cap is the allocated slot count. The first
     * growth uses CONS_GROW_INIT and later growth doubles.
     */
    size_t n, cap;

    /**
     * @brief Borrowed pointer to the document bytes: never copied and never
     * freed here, and read again at verification time, so the document must
     * outlive this struct.
     */
    const char * doc;

    /**
     * @brief Byte length of the borrowed document as it was handed to the
     * parse.
     */
    size_t dlen;

    /**
     * @brief Detached directory-signature rows, capped at
     * TOR_ND_SIGNATURES_MAX; later rows are ignored.
     */
    struct
    {
        /**
         * @brief Authority identity and signing-key fingerprints for one
         * directory-signature row.
         *
         * identity is decoded from hex (20 bytes) and matched against
         * tm_authkey.fingerprint; signing is decoded from hex (20 bytes) and
         * matched against tm_authkey.sign_digest.
         */
        uint8_t identity[20], signing[20];

        /**
         * @brief 1 only when the algorithm token is exactly sha256;
         * 0 otherwise.
         *
         * The parser recognizes only that token as an algorithm. An explicit
         * algorithm token other than exact sha256 (including sha1 or an unknown
         * token) remains in the fingerprint fields instead of being skipped as
         * required by docs/torspec/spec/dir-spec/consensus-formats.md
         * (#item:directory-signature). Rows reaching verification with this
         * flag clear use SHA-1.
         */
        int sha256;

        /**
         * @brief Owned decoded SIGNATURE object bytes, released by
         * tm_consensus_free(). The object scanner does not compare BEGIN/END
         * labels and does not gate base64 errors. A missing END consumes the
         * rest of the document and can leave a zero-length or partially decoded
         * row.
         */
        const uint8_t * sig;

        /**
         * @brief Byte length of sig.
         */
        size_t sig_len;
    } sigs[32];

    /**
     * @brief Signature rows collected, capped at TOR_ND_SIGNATURES_MAX; rows
     * past the cap are ignored rather than rejected.
     */
    int nsig;

    /**
     * @brief Byte length of the signed prefix through the first recorded
     * directory-signature keyword and one following byte (normally the space);
     * zero when no signed prefix was recorded.
     */
    size_t signed_prefix_len;
} tm_consensus;

/**
 * @brief Put a consensus into the empty state, ready for parse or free.
 * @param cons Consensus storage (out; zeroed without releasing prior
 *             allocations; a zeroed value is valid input to
 *             tm_consensus_free).
 */
void tm_consensus_init (tm_consensus * cons);

/**
 * @brief Release the relay table, the port policies of every relay, the
 * flag-name strings and the signature buffers, then return the struct to
 * the empty state.
 * @param cons Consensus to release (in/out; zeroed on return and safe to
 *             reuse; the borrowed doc pointer is only forgotten, since the
 *             document belongs to the caller and is never freed here).
 */
void tm_consensus_free (tm_consensus * cons);

/**
 * @brief Parse a consensus netdoc into a caller-owned table.
 * @param cons Consensus storage (out; zeroed at entry without releasing prior
 *             allocations; on failure the new partial state is freed and
 *             zeroed).
 * @param doc Document bytes (in; owned by the caller and referenced by cons
 *            for as long as cons lives. The parser uses sscanf()/strto*() on
 *            slices, so a readable NUL sentinel must follow the document,
 *            normally at doc[len]).
 * @param len Byte count of doc (in).
 * @return 0 when the required preamble lines are found and no fatal error
 *         occurs; -1 for missing required preamble lines, a version/vote-status
 *         prefix mismatch, a present consensus-method/valid-after/valid-until
 *         value that fails its parser, a signature fingerprint hex decode
 *         failure, or a relay port-policy array growth failure. The r parser
 *         expects the microdesc-flavor layout (nickname, identity, publication
 *         date/time, address, ORPort and optional DirPort); rows with fewer
 *         than six conversions are skipped. A bad r identity, relay-table
 *         exhaustion, or relay-array growth failure ends relay processing but
 *         still returns 0. fresh-until and port-list parse errors are ignored.
 *         A truncated signature object is not itself a parse error; its decoded
 *         bytes may be partial.
 * @note Fingerprint scanning copies at most 40 hexadecimal digits into a
 *       NUL-filled staging buffer: overlong fields are truncated and short
 *       fields fail decoding. The version and vote-status checks are prefix
 *       checks and do not enforce token boundaries or validate a microdesc
 *       flavor token. Unrecognized signature algorithms are not skipped as
 *       required by docs/torspec/spec/dir-spec/consensus-formats.md
 *       (#item:directory-signature).
 */
int tm_consensus_parse (tm_consensus * cons, const char * doc, size_t len);

/**
 * @brief Ask whether a relay carries a named flag.
 * @param cons Consensus that owns the known-flags vocabulary (in).
 * @param relay Row to test (in; must be a row of cons - its flagbits are
 *              read).
 * @param name Flag spelling to look up (in; NUL-terminated, it is scanned
 *             for its length).
 * @return 1 when that flag bit is set on the row, and 0 when the bit is
 *         clear or the name is not in the known-flags line.
 */
int tm_cons_flag (tm_consensus * cons, const tm_cons_relay * relay,
                  const char * name);

/**
 * @brief Count the consensus signature rows that verify against a key the
 * certificate set knows.
 * A signature whose identity is unknown or whose signing digest disagrees is
 * skipped. Every other row is passed to the selected RSA verifier; only a 0
 * result is counted, and a nonzero result (including rejection of an empty
 * signature) does not produce a separate error return. Whether the count
 * suffices is decided by the caller
 * (docs/decisions/ADR-005-keys-all-union.md,
 * docs/decisions/ADR-010-scope.md). The count is per row and does not
 * deduplicate authorities.
 * @param cons Parsed consensus (in; only its document pointer, signed
 *             prefix and signature rows are read).
 * @param auth Initialized authority key set (in; rows are located through
 *             tm_authkeys_find(), then sign_digest and sign_der are read from
 *             the matching key).
 * @return Number of signature rows that verified, 0 when none did, and -1
 *         when no signed prefix was recorded at all.
 */
int tm_consensus_verify (tm_consensus * cons, const tm_authkeys * auth);

/**
 * @brief Find the relay row whose ed25519 identity equals a key.
 * @param cons Consensus to search (in; rows are walked in table order).
 * @param ed_id ed25519 identity to match (in; 32 bytes, rows without a key
 *              are skipped).
 * @return The matching row, owned by cons and valid until cons is freed,
 *         reinitialized/reparsed, or its relay array is reallocated, or NULL
 *         when no row carries that key.
 */
tm_cons_relay * tm_consensus_find_ed (tm_consensus * cons,
                                      const uint8_t  ed_id[32]);
/*
 * Exit-policy decisions are made by the policy engine
 * (sources/tormin/protocol/dir-spec/policy.h and
 * docs/decisions/ADR-011-exit-policy.md); no relay-policy helper is declared
 * here.
 */

#endif
