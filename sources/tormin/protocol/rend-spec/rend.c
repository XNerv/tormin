/**
 * @file sources/tormin/protocol/rend-spec/rend.c
 * @brief v3 onion services PHASE A: address codec, key blinding, HSDir
 * (hidden service directory) selection, descriptor fetch planning and
 * outer-descriptor parsing.
 * Implements [ONIONADDRESS] [SUBCRED] [TIME-PERIODS] [WHERE-HSDESC]
 * [CLIENTFETCH],
 * [urls], [addr-validation] and [DESC-OUTER] from the vendored torspec clone
 * (docs/spec-map.md).
 * Specification paths beginning spec/ are relative to docs/torspec/.
 * Descriptor decryption is PHASE B: nothing here decrypts the encrypted
 * layers. Status-returning functions use TM_HS_OK, TM_HS_ERR or
 * TM_HS_ERR_NOBLIND
 * (sources/tormin/protocol/rend-spec/rend.h); other functions have their own
 * return contracts.
 * Fetch-phase time values come from the consensus valid-after, never the local
 * clock; the period helpers accept explicit times.
 * @par Invariants
 * The only file-scope data objects are the const tables B32 and BLIND_B_STR:
 * initialized statically, never reset, and readable by any thread.
 */
#include <string.h>
#include <stdlib.h>
#include <stdio.h>
#include "rend.h"
#include "../dir-spec/bootstrap.h"
#include "../tor-spec/cert.h"
#include "../tor-spec/crypto.h"
#include "../dir-spec/dirhttp.h"
#include "../common/proto.h"
#include "../common/ifaces.h"

/**
 * @brief Lower-case RFC 4648 base32 alphabet used for encoding, with padding
 * omitted; the index is the 5-bit value. Decoding also accepts upper-case
 * letters.
 */
static const char B32[] = "abcdefghijklmnopqrstuvwxyz234567";

/**
 * @brief [KEYBLIND] preimage element B: the ed25519 base point as its ASCII
 * decimal-coordinate tuple.
 * These tuple bytes enter the blinding hash, not a 32-byte point encoding;
 * the Edwards-group product fixes the x sign.
 */
static const char BLIND_B_STR[] =
    "(1511222134953540077250115140958853151145401269304185720604611328394984776"
    "2202, 46316835694926478169428394003475163141307993866256225615783033603165"
    "251855960)";

static void put_int8 (uint8_t out8[8], uint64_t value);
static int  sha3_blob (const uint8_t * buf, size_t n, uint8_t out[32]);
static int  hs_checksum (const uint8_t pubkey32[32], uint8_t out2[2]);
static int  hs_payload_verify (const uint8_t raw[35], uint8_t pubkey32[32]);
static int  hsdirs_rank (const tm_consensus * cons, uint64_t period,
                         const uint8_t blinded[32], const uint8_t * sr32,
                         int anon, const uint8_t (*eds)[32], tm_hs_hsdirs * out);
static int  pem_object (const uint8_t * doc, size_t len, const uint8_t * from,
                        const char * label, const uint8_t ** out_raw,
                        size_t * out_len);
static const uint8_t * line_arg (const uint8_t * line, size_t line_step,
                                 size_t skip, size_t * arg_len);

/* --- addresses --------------------------------------------------------- */

/**
 * @brief Map one base32 character to its 5-bit value.
 * @param ch One character of an onion address (in).
 * @return 0..31 for a-z, A-Z and 2-7; -1 for any other byte.
 */
static int
b32_val (char ch)
{
    if (ch >= 'a' && ch <= 'z')
        return ch - 'a';
    if (ch >= 'A' && ch <= 'Z')
        return ch - 'A';
    if (ch >= '2' && ch <= '7')
        return 26 + (ch - '2');
    return -1;
}

/**
 * @brief Extract the i-th 5-bit group of a big-endian bit string.
 * @param buf Big-endian bit string (in; enough bytes must be accessible for
 *            group i).
 * @param i Zero-based 5-bit group index (in).
 * @return The group value, 0..31.
 */
static unsigned
b5_at (const uint8_t * buf, size_t i)
{
    size_t   bit   = i * 5;
    unsigned value = 0;
    for (size_t k = 0; k < 5; k++)
    {
        size_t pos = bit + k;
        value =
            (value << 1) | (unsigned) ((buf[pos / 8] >> (7 - (pos % 8))) & 1u);
    }
    return value;
}

/**
 * @brief Write a 5-bit value into the i-th group of a big-endian bit string,
 * leaving the other bits untouched.
 * @param buf Big-endian bit string (in/out: enough bytes must be accessible
 *            for group i; only its 5 bits change).
 * @param i Zero-based 5-bit group index (in).
 * @param value Group value to write, 0..31 (in).
 */
static void
b5_put (uint8_t * buf, size_t i, unsigned value)
{
    size_t bit = i * 5;
    for (size_t k = 0; k < 5; k++)
    {
        size_t   pos  = bit + k;
        unsigned bitv = (unsigned) ((value >> (4 - k)) & 1u);
        unsigned mask = 1u << (7 - (pos % 8));
        buf[pos / 8]  = (uint8_t) (((unsigned) buf[pos / 8] & ~mask) |
                                  (bitv << (7 - (pos % 8))));
    }
}

/**
 * @brief Compute the two-byte onion-address CHECKSUM of a 32-byte identity
 * key.
 * CHECKSUM = SHA3_256(prefix | PUBKEY | VERSION)[:2]
 * spec/rend-spec/encoding-onion-addresses.md#rend-spec-v3.txt-6
 * @param pubkey32 KP_hs_id identity key (in: 32 bytes; must be non-NULL).
 * @param out2 Two leading digest bytes (out: 2 bytes; must be non-NULL).
 * @return TM_HS_OK on success; TM_HS_ERR when the hash context or a digest
 * step failed.
 */
static int
hs_checksum (const uint8_t pubkey32[32], uint8_t out2[2])
{
    /* CHECKSUM = SHA3_256(".onion checksum" | PUBKEY | VERSION)[:2]
     * (spec/rend-spec/encoding-onion-addresses.md#rend-spec-v3.txt-6)
     */
    uint8_t blob[33], dig[32];
    memcpy(blob, pubkey32, 32);
    blob[32] = (uint8_t) TM_HS_VERSION;
    {
        tm_md * ctx = tm_md_new_sha3_256();
        if (!ctx)
            return TM_HS_ERR;
        if (tm_md_update(ctx, TM_HS_CHECKSUM_PREFIX,
                         sizeof TM_HS_CHECKSUM_PREFIX - 1) ||
            tm_md_update(ctx, blob, sizeof blob) ||
            tm_md_final(ctx, dig, sizeof dig))
        {
            tm_md_free(ctx);
            return TM_HS_ERR;
        }
        tm_md_free(ctx);
    }
    out2[0] = dig[0];
    out2[1] = dig[1];
    return TM_HS_OK;
}

int
tm_hs32_encode (const uint8_t pubkey32[32], char * out57)
{
    uint8_t raw[35];
    if (!pubkey32 || !out57)
        return TM_HS_ERR;
    memcpy(raw, pubkey32, 32);
    if (hs_checksum(pubkey32, raw + 32))
        return TM_HS_ERR;
    raw[34] = (uint8_t) TM_HS_VERSION;
    for (size_t i = 0; i < TM_HS_B32_LEN; i++)
        out57[i] = B32[b5_at(raw, i)];
    out57[TM_HS_B32_LEN] = 0;
    return TM_HS_OK;
}

/**
 * @brief Validate the decoded 35-byte onion payload: version byte, checksum,
 * torsion-free key.
 * @param raw PUBKEY | CHECKSUM | VERSION payload (in: 35 bytes).
 * @param pubkey32 The identity key, copied after version and checksum pass but
 *                 before the torsion check (out: 32 bytes; must be non-NULL;
 *                 it may be written even when validation fails).
 * @return TM_HS_OK only when version, checksum and torsion check all pass;
 * TM_HS_ERR otherwise.
 */
static int
hs_payload_verify (const uint8_t raw[35], uint8_t pubkey32[32])
{
    uint8_t sum[2];
    if (raw[34] != (uint8_t) TM_HS_VERSION)
        return TM_HS_ERR;
    if (hs_checksum(raw, sum))
        return TM_HS_ERR;
    if (sum[0] != raw[32] || sum[1] != raw[33])
        return TM_HS_ERR;
    memcpy(pubkey32, raw, 32);
    /* [addr-validation]: fetch only after this check; the torsion test is
     * part of it
     * (spec/rend-spec/deriving-keys.md#addr-validation)
     */
    if (tm_hs_no_torsion(pubkey32) != 1)
        return TM_HS_ERR;
    return TM_HS_OK;
}

int
tm_hs32_decode (const char * onion56, uint8_t pubkey32[32])
{
    uint8_t raw[35];
    size_t  n;
    if (!onion56 || !pubkey32)
        return TM_HS_ERR;
    n = strlen(onion56);
    if (n == TM_HS_B32_LEN + (sizeof TM_HS_ONION_SUFFIX - 1) &&
        !memcmp(onion56 + TM_HS_B32_LEN, TM_HS_ONION_SUFFIX,
                sizeof TM_HS_ONION_SUFFIX - 1))
        n = TM_HS_B32_LEN; /* the ".onion" label carries no bits */
    if (n != TM_HS_B32_LEN)
        return TM_HS_ERR; /* 56 chars = 35 bytes, unpadded */
    memset(raw, 0, sizeof raw);
    for (size_t i = 0; i < TM_HS_B32_LEN; i++)
    {
        int value = b32_val(onion56[i]);
        if (value < 0)
            return TM_HS_ERR;
        b5_put(raw, i, (unsigned) value);
    }
    return hs_payload_verify(raw, pubkey32);
}

/* --- ed25519 group ops: implemented by the crypto backend ---------------
 * (field/group arithmetic and the torsion check moved to
 *  backends/crypto/openssl.c verbatim; the framing and the clamp stay here,
 *  per spec/rend-spec/deriving-keys.md#addr-validation and
 *  spec/rend-spec/keyblinding-scheme.md#scheme). */

int
tm_hs_no_torsion (const uint8_t pubkey[32])
{
    if (!tm_if || !tm_if->crypto)
        return -1;
    return tm_if->crypto->ed25519_no_torsion(pubkey);
}
/* --- SUBCRED / KEYBLIND -------------------------------------------------- */

/**
 * @brief Encode a 64-bit integer as the big-endian INT_8 wire form
 * (eight-octet integer encoding).
 * @param out8 Eight output bytes (out: 8 bytes).
 * @param value Integer to encode (in).
 */
static void
put_int8 (uint8_t out8[8], uint64_t value)
{
    /* INT_8: multi-byte integers are big-endian
     * (spec/intro/conventions.md#integers) */
    for (int i = 0; i < 8; i++)
        out8[i] = (uint8_t) (value >> (8 * (7 - i)));
}

/**
 * @brief SHA3-256 of a byte blob, in house result-code form.
 * @param buf Input bytes (in).
 * @param n Input length in bytes (in).
 * @param out Digest (out: 32 bytes; must be non-NULL).
 * @return TM_HS_OK on success; TM_HS_ERR when the provider failed.
 */
static int
sha3_blob (const uint8_t * buf, size_t n, uint8_t out[32])
{
    return tm_sha3_256(buf, n, out) ? TM_HS_ERR : TM_HS_OK;
}

int
tm_hs_credential (const uint8_t pubkey32[32], uint8_t out32[32])
{
    /* N_hs_cred = SHA3_256("credential" | public-identity-key)
     * (spec/rend-spec/deriving-keys.md#SUBCRED) */
    tm_buf scratch;
    int    rc;
    tm_buf_init(&scratch);
    tm_buf_put(&scratch, TM_HS_CRED_STRING, sizeof TM_HS_CRED_STRING - 1);
    tm_buf_put(&scratch, pubkey32, 32);
    rc = sha3_blob(scratch.bytes, scratch.len, out32);
    tm_buf_free(&scratch);
    return rc;
}

int
tm_hs_blind_len (const uint8_t pubkey[32], uint64_t period,
                 uint32_t period_minutes, uint8_t blinded_pub[32],
                 uint8_t subcred_out[32])
{
    int     rc = TM_HS_ERR, blind_ok = 0;
    uint8_t dig[32], pn[8], pl[8];
    tm_buf  scratch;
    tm_buf_init(&scratch);
    if (!pubkey || !blinded_pub)
        return TM_HS_ERR;
    if (!tm_if || !tm_if->crypto)
        return TM_HS_ERR_NOBLIND;
    /* [KEYBLIND] preimage order:
     * "Derive temporary signing key" | INT_1(0) | pubkey | B |
     * "key-blind" | INT_8(period) | INT_8(period_minutes)
     * (spec/rend-spec/keyblinding-scheme.md#scheme).
     * The "optional secret" s is unused by v3 onion services, so it
     * contributes zero bytes here. */
    put_int8(pn, period);
    put_int8(pl, period_minutes ? period_minutes : TM_HS_PERIOD_MINUTES);
    tm_buf_put(&scratch, TM_HS_BLIND_STRING, sizeof TM_HS_BLIND_STRING - 1);
    tm_buf_putc(&scratch, 0); /* INT_1(0) */
    tm_buf_put(&scratch, pubkey, 32);
    tm_buf_put(&scratch, BLIND_B_STR, sizeof BLIND_B_STR - 1);
    tm_buf_put(&scratch, TM_HS_BLIND_NONCE, sizeof TM_HS_BLIND_NONCE - 1);
    tm_buf_put(&scratch, pn, 8);
    tm_buf_put(&scratch, pl, 8);
    do
    {
        if (sha3_blob(scratch.bytes, scratch.len, dig))
            break;
        /* the ed25519 clamp, verbatim from
         * spec/rend-spec/keyblinding-scheme.md#scheme */
        dig[0]  = (uint8_t) (dig[0] & 248);
        dig[31] = (uint8_t) (dig[31] & 63);
        dig[31] = (uint8_t) (dig[31] | 64);
        /* [h]A via the backend group op; the clamped little-endian scalar
         * is interpreted by the backend. */
        if (tm_if->crypto->ed25519_blind(pubkey, dig, 32, blinded_pub))
            break;
        blind_ok = 1; /* the KEYBLIND step itself succeeded */
        if (subcred_out)
        {
            /* N_hs_subcred = SHA3_256("subcredential" | N_hs_cred |
             * blinded-public-key)
             * (spec/rend-spec/deriving-keys.md#SUBCRED) */
            uint8_t cred[32];
            scratch.len = 0;
            scratch.off = 0;
            if (tm_hs_credential(pubkey, cred))
                break;
            tm_buf_put(&scratch, TM_HS_SUBCRED_STRING,
                       sizeof TM_HS_SUBCRED_STRING - 1);
            tm_buf_put(&scratch, cred, 32);
            tm_buf_put(&scratch, blinded_pub, 32);
            if (sha3_blob(scratch.bytes, scratch.len, subcred_out))
                break;
        }
        rc = TM_HS_OK;
    } while (0);
    tm_buf_free(&scratch);
    /* a failure before or inside the blinding step reports NOBLIND: the caller
     * must degrade rather than ship a document indexed by a wrong key; a later
     * subcredential failure remains TM_HS_ERR */
    if (rc == TM_HS_ERR && !blind_ok)
        rc = TM_HS_ERR_NOBLIND;
    return rc;
}

int
tm_hs_blind (const uint8_t pubkey[32], uint64_t period, uint8_t blinded_pub[32],
             uint8_t subcred_out[32])
{
    return tm_hs_blind_len(pubkey, period, TM_HS_PERIOD_MINUTES, blinded_pub,
                           subcred_out);
}

/* --- time periods -------------------------------------------------------- */

uint64_t
tm_hs_period_of_minutes (int64_t minutes_since_epoch, uint32_t period_minutes)
{
    /* "Time periods start at the Unix epoch ... dividing [the minutes since
     * the epoch] by the time period. However ... we subtract a rotation time
     * offset of 12 voting periods ... before dividing"
     * (spec/rend-spec/deriving-keys.md#TIME-PERIODS) */
    int64_t minutes_per_period =
        period_minutes ? (int64_t) period_minutes : TM_HS_PERIOD_MINUTES;
    int64_t shifted = minutes_since_epoch - TM_HS_ROTATION_OFFSET_MINUTES;
    int64_t q       = shifted / minutes_per_period;
    if (shifted % minutes_per_period != 0 && shifted < 0)
        q--; /* floor, not truncation */
    return q < 0 ? 0 : (uint64_t) q;
}

uint64_t
tm_hs_period_of_time (int64_t unix_seconds, uint32_t period_minutes)
{
    return tm_hs_period_of_minutes(unix_seconds / 60, period_minutes);
}

/* --- HSDir selection ----------------------------------------------------- */

/**
 * @brief One entry of the HSDir ring pool: the relay node-index digest plus
 * its consensus slot.
 */
typedef struct
{
    /**
     * @brief Node-index digest used for ring ordering.
     */
    uint8_t idx[32];

    /**
     * @brief Zero-based index into cons->relays.
     */
    int relay;
} hs_node;

/**
 * @brief qsort comparator ordering the ring pool by node-index digest.
 * @param a Pointer to the first hs_node (in).
 * @param b Pointer to the second hs_node (in).
 * @return memcmp of the two 32-byte index digests.
 */
static int
node_cmp (const void * a, const void * b)
{
    const hs_node * left  = a;
    const hs_node * right = b;

    return memcmp(left->idx, right->idx, 32);
}

int
tm_hs_hsdir_srv (const tm_consensus * cons, const uint8_t ** out,
                 const uint8_t ** other)
{
    int64_t valid_after_minutes, minutes_in_day;
    if (!cons || !out)
        return TM_HS_ERR;
    *out = NULL;
    if (other)
        *other = NULL;
    if (!cons->has_sr_cur)
        return TM_HS_OK; /* [client-disaster] path */
    /* [CLIENTFETCH]: the current time period always, and the SR value that
     * belongs with it: in the segment between a new time period and a new SRV
     * (the "-" spans) the current SRV, in the segment between a new SRV and a
     * new time period (the "=" spans) the previous SRV
     * (spec/rend-spec/deriving-keys.md#CLIENTFETCH).
     * SR values are computed at 00:00 UTC every day
     * (spec/srv-spec/protocol.md#midnight-utc).
     * Periods rotate at the 720-minute offset, so the span follows from the
     * minutes into the day
     * of the consensus valid-after
     * (spec/rend-spec/deriving-keys.md#CLIENTFETCH: consensus
     * time, never the local clock).
     */
    valid_after_minutes = cons->valid_after / 60;
    minutes_in_day      = valid_after_minutes % (int64_t) TM_HS_PERIOD_MINUTES;
    if (minutes_in_day >= TM_HS_ROTATION_OFFSET_MINUTES)
    {
        *out = cons->sr_cur; /* the "-" span: current SRV, current period */
        if (other)
            *other = cons->has_sr_prev ? cons->sr_prev : NULL;
        return TM_HS_OK;
    }
    *out = cons->has_sr_prev ? cons->sr_prev
                             : cons->sr_cur; /* the "=" span: previous SRV */
    if (other)
        *other = cons->sr_cur;
    return TM_HS_OK;
}

int
tm_hs_hsdirs_fetch (const tm_consensus * cons, uint64_t period,
                    const uint8_t blinded[32], const uint8_t * sr32,
                    tm_hs_hsdirs * out)
{
    return hsdirs_rank(cons, period, blinded, sr32, 0, NULL, out);
}

int
tm_hs_hsdirs_fetch_anon (const tm_consensus * cons, uint64_t period,
                         const uint8_t blinded[32], const uint8_t * sr32,
                         tm_hs_hsdirs * out)
{
    return hsdirs_rank(cons, period, blinded, sr32, 1, NULL, out);
}

/**
 * @brief Rank anonymous-route HSDir candidates with an explicit ed25519
 * identity table.
 * @param cons Parsed consensus (in; must be non-NULL).
 * @param period Time period to rank for (in).
 * @param blinded Blinded service key (in: 32 bytes; must be non-NULL).
 * @param sr32 Shared-random value (in: 32 bytes; may be NULL for the disaster
 *             value).
 * @param eds Consensus-indexed KP_relayid_ed rows (in; may be NULL; an all-zero
 *            row means unknown, NULL keeps the consensus has_ed rule).
 * @param out Ranked candidate set (out: must be non-NULL).
 * @return TM_HS_OK when the set was built (out->n may be 0); TM_HS_ERR on
 * NULL required arguments, digest failure, or allocation failure.
 */
int
tm_hs_hsdirs_fetch_anon_ed (const tm_consensus * cons, uint64_t period,
                            const uint8_t blinded[32], const uint8_t * sr32,
                            const uint8_t (*eds)[32], tm_hs_hsdirs *   out)
{
    return hsdirs_rank(cons, period, blinded, sr32, 1, eds, out);
}

/* --- hsdirs_rank helpers -------------------------------------------------- */

/**
 * @brief Decide whether a consensus relay may hold descriptors: the HSDir flag
 * and, when the pr lines advertise a subprotocol below 2, rejection of that
 * relay.
 * A consensus whose pr lines say nothing (hsdir_proto 0) is taken at the flag's
 * word.
 * @param cons Parsed consensus (in; must be non-NULL).
 * @param i Zero-based consensus relay index (in).
 * @return 1 when the relay is an HSDir, 0 otherwise.
 */
static int
hs_hsdir_eligible (const tm_consensus * cons, size_t i)
{
    if (!tm_cons_flag((tm_consensus *) cons, &cons->relays[i], "HSDir"))
        return 0;
    /* [HSDIR]: descriptors live on servers with the HSDir flag; a nonzero pr
     * subprotocol below 2 is rejected (spec/rend-spec/hsdesc.md);
     * a consensus whose pr lines say nothing (hsdir_proto 0) is taken
     * at the flag's word. */
    if (cons->relays[i].hsdir_proto && cons->relays[i].hsdir_proto < 2)
        return 0;
    return 1;
}

/**
 * @brief Decide whether relay i can be placed on the ring: its ed25519
 * identity must be known.
 * @param cons Parsed consensus (in; must be non-NULL).
 * @param eds Identity table (in; may be NULL).
 * @param i Zero-based consensus relay index (in).
 * @return Nonzero when the identity is known, 0 when unknown. With eds NULL,
 *         the consensus has_ed flag is used; otherwise only the eds row is
 *         inspected, and a nonzero row is required.
 */
static int
hs_node_known (const tm_consensus * cons, const uint8_t (*eds)[32], size_t i)
{
    uint8_t acc = 0;
    if (!eds)
        return cons->relays[i].has_ed;
    for (int k = 0; k < 32; k++)
        acc |= eds[i][k];
    return acc != 0;
}

/**
 * @brief Scan the first count entries of a ranked set for one relay (the
 * already-chosen test of the replica skip rule).
 * @param out Candidate set built so far (in).
 * @param count Entries filled so far (in).
 * @param idx Consensus relay index sought (in).
 * @return 1 when idx appears among the first count entries, 0 otherwise.
 */
static int
hs_out_has (const tm_hs_hsdirs * out, int count, int idx)
{
    for (int i = 0; i < count; i++)
        if (out->idx[i] == idx)
            return 1;
    return 0;
}

/**
 * @brief Derive the [client-disaster] shared-random value used when the
 * consensus carries no SRV.
 * SRV = SHA3_256(literal | INT_8(period_length) | INT_8(period_num))
 * spec/rend-spec/shared-random.md#client-disaster
 * @param scratch Reused SHA3 accumulator (in/out: length reset, bytes
 *                appended).
 * @param pl INT_8 period length (in: 8 bytes).
 * @param pn INT_8 period number (in: 8 bytes).
 * @param out32 Derived value (out: 32 bytes).
 * @return TM_HS_OK on success; TM_HS_ERR when the digest failed.
 */
static int
hs_disaster_value (tm_buf * scratch, const uint8_t pl[8], const uint8_t pn[8],
                   uint8_t out32[32])
{
    scratch->len = 0;
    tm_buf_put(scratch, TM_HS_SRDISASTER_STRING,
               sizeof TM_HS_SRDISASTER_STRING - 1);
    tm_buf_put(scratch, pl, 8);
    tm_buf_put(scratch, pn, 8);
    return sha3_blob(scratch->bytes, scratch->len, out32);
}

/**
 * @brief Compute hs_relay_index(node) for one relay on the ring.
 * SHA3_256(node-idx | node_identity | shared_random_value | INT_8(period_num) |
 * INT_8(period_length))
 * spec/rend-spec/deriving-keys.md#WHERE-HSDESC
 * @param scratch Reused SHA3 accumulator (in/out: length reset, bytes
 *                appended).
 * @param node_id ed25519 identity key (in: 32 bytes).
 * @param srv Shared-random value (in: 32 bytes).
 * @param pn INT_8 period number (in: 8 bytes).
 * @param pl INT_8 period length (in: 8 bytes).
 * @param out32 Index digest (out: 32 bytes).
 * @return TM_HS_OK on success; TM_HS_ERR when the digest failed.
 */
static int
hs_node_index (tm_buf * scratch, const uint8_t node_id[32],
               const uint8_t srv[32], const uint8_t pn[8], const uint8_t pl[8],
               uint8_t out32[32])
{
    scratch->len = 0;
    tm_buf_put(scratch, "node-idx", sizeof "node-idx" - 1);
    tm_buf_put(scratch, node_id, 32);
    tm_buf_put(scratch, srv, 32);
    tm_buf_put(scratch, pn, 8);
    tm_buf_put(scratch, pl, 8);
    return sha3_blob(scratch->bytes, scratch->len, out32);
}

/**
 * @brief Compute hs_service_index(replicanum) for one replica of the service.
 * SHA3_256(store-at-idx | blinded | INT_8(replicanum) | INT_8(period_length) |
 * INT_8(period_num))
 * spec/rend-spec/deriving-keys.md#WHERE-HSDESC
 * @param scratch Reused SHA3 accumulator (in/out: length reset, bytes
 *                appended).
 * @param blinded Blinded service key (in: 32 bytes; must be non-NULL).
 * @param rn INT_8 replica number (in: 8 bytes).
 * @param pl INT_8 period length (in: 8 bytes).
 * @param pn INT_8 period number (in: 8 bytes).
 * @param out32 Index digest (out: 32 bytes).
 * @return TM_HS_OK on success; TM_HS_ERR when the digest failed.
 */
static int
hs_service_index (tm_buf * scratch, const uint8_t blinded[32],
                  const uint8_t rn[8], const uint8_t pl[8], const uint8_t pn[8],
                  uint8_t out32[32])
{
    scratch->len = 0;
    tm_buf_put(scratch, "store-at-idx", sizeof "store-at-idx" - 1);
    tm_buf_put(scratch, blinded, 32);
    tm_buf_put(scratch, rn, 8);
    tm_buf_put(scratch, pl, 8);
    tm_buf_put(scratch, pn, 8);
    return sha3_blob(scratch->bytes, scratch->len, out32);
}

/**
 * @brief Build the indexed ring pool: the hs_relay_index of every eligible
 * HSDir with a known identity, in consensus order.
 * node_identity is the ed25519 identity key: the eds row when given, else the
 * consensus id line.
 * @param cons Parsed consensus (in).
 * @param eds Identity table (in; may be NULL).
 * @param srv Shared-random value (in: 32 bytes).
 * @param pn INT_8 period number (in: 8 bytes).
 * @param pl INT_8 period length (in: 8 bytes).
 * @param scratch Reused SHA3 accumulator (in/out).
 * @param nodes Pool filled in consensus order (out).
 * @return Number of pool entries filled; -1 when a digest failed.
 */
static int
hs_ring_index (const tm_consensus * cons, const uint8_t (*eds)[32],
               const uint8_t srv[32], const uint8_t pn[8], const uint8_t pl[8],
               tm_buf * scratch, hs_node * nodes)
{
    int n = 0;
    for (size_t i = 0; i < cons->n; i++)
    {
        if (!hs_hsdir_eligible(cons, i))
            continue;
        if (!hs_node_known(cons, eds, i))
            continue; /* cannot place the relay on the ring */
        if (hs_node_index(scratch, eds ? eds[i] : cons->relays[i].ed_pub, srv,
                          pn, pl, nodes[n].idx))
            return -1;
        nodes[n].relay = (int) i;
        n++;
    }
    return n;
}

/**
 * @brief Fill the ranked replicas: each replica takes up to spread-fetch
 * relays starting at the first ring index greater than or equal to
 * hs_service_index(replica), wrapping to the first entry when necessary and
 * skipping relays already chosen for a lower replica.
 * spec/rend-spec/deriving-keys.md#WHERE-HSDESC
 * @param scratch Reused SHA3 accumulator (in/out).
 * @param nodes Ring pool sorted by index (in).
 * @param n Pool entry count (in).
 * @param blinded Blinded service key (in: 32 bytes).
 * @param pl INT_8 period length (in: 8 bytes).
 * @param pn INT_8 period number (in: 8 bytes).
 * @param out Candidate set (out: entries appended, replica
 *            1..TM_HS_N_REPLICAS).
 * @param chosen Running entry count (in/out).
 * @return TM_HS_OK; TM_HS_ERR when a service-index digest failed.
 */
static int
hs_ring_pick_replicas (tm_buf * scratch, const hs_node * nodes, int n,
                       const uint8_t blinded[32], const uint8_t pl[8],
                       const uint8_t pn[8], tm_hs_hsdirs * out, int * chosen)
{
    for (int rep = 1; rep <= TM_HS_N_REPLICAS && *chosen < TM_HS_HSDIRS_MAX;
         rep++)
    {
        uint8_t sidx[32], rn[8];
        int     pos = -1, got = 0;
        put_int8(rn, (uint64_t) rep);
        if (hs_service_index(scratch, blinded, rn, pl, pn, sidx))
            return TM_HS_ERR;
        for (int i = 0; i < n; i++)
        {
            if (memcmp(nodes[i].idx, sidx, 32) >= 0)
            {
                pos = i;
                break;
            }
        }
        if (pos < 0)
            pos = 0; /* the ring wraps past the last index */
        for (int k = 0; k < n && got < TM_HS_SPREAD_FETCH; k++)
        {
            int j = (pos + k) % n;
            if (hs_out_has(out, *chosen, nodes[j].relay))
                continue;
            out->idx[*chosen]     = nodes[j].relay;
            out->replica[*chosen] = rep;
            (*chosen)++;
            got++;
            if (*chosen >= TM_HS_HSDIRS_MAX)
                break;
        }
    }
    return TM_HS_OK;
}

/**
 * @brief Append the remaining HSDir relays as fetch fallback, in ring order,
 * marked replica 0.
 * Without anon only eligible, known-identity relays publishing a DirPort are
 * kept; over the anonymous BEGIN_DIR route every eligible, known-identity relay
 * in the ring is considered, DirPort or not.
 * @param cons Parsed consensus (in).
 * @param nodes Ring pool sorted by index (in).
 * @param n Pool entry count (in).
 * @param anon Anonymous-route sweep flag (in; nonzero lifts the DirPort
 *             filter).
 * @param out Candidate set (out: entries appended with replica 0).
 * @param chosen Running entry count (in/out).
 */
static void
hs_ring_sweep (const tm_consensus * cons, const hs_node * nodes, int n,
               int anon, tm_hs_hsdirs * out, int * chosen)
{
    for (int i = 0; i < n && *chosen < TM_HS_HSDIRS_MAX; i++)
    {
        if (!anon && !cons->relays[nodes[i].relay].dirport)
            continue;
        if (hs_out_has(out, *chosen, nodes[i].relay))
            continue;
        out->idx[*chosen]     = nodes[i].relay;
        out->replica[*chosen] = 0;
        (*chosen)++;
    }
}

/**
 * @brief Append the HSDir relays whose identity no microdescriptor supplied,
 * as unranked fallback entries marked replica 0.
 * They may still hold a copy; a 404 costs one dedicated three-hop BEGIN_DIR
 * circuit.
 * @param cons Parsed consensus (in).
 * @param eds Identity table (in: relays whose identity is known are skipped).
 * @param out Candidate set (out: entries appended with replica 0).
 * @param chosen Running entry count (in/out).
 */
static void
hs_ring_sweep_unranked (const tm_consensus * cons, const uint8_t (*eds)[32],
                        tm_hs_hsdirs * out, int * chosen)
{
    for (size_t i = 0; i < cons->n && *chosen < TM_HS_HSDIRS_MAX; i++)
    {
        if (!hs_hsdir_eligible(cons, i))
            continue;
        if (hs_node_known(cons, eds, i))
            continue; /* already in the ranked pool */
        if (hs_out_has(out, *chosen, (int) i))
            continue;
        out->idx[*chosen]     = (int) i;
        out->replica[*chosen] = 0;
        (*chosen)++;
    }
}

/**
 * @brief Rank the HSDir candidate set for one (period, blinded key, SRV)
 * triple.
 * Zeroes out, derives the disaster value when sr32 is NULL, indexes and sorts
 * the ring, picks the replicas, then sweeps the fallback. The unranked sweep
 * runs only with an eds table.
 * @param cons Parsed consensus (in; must be non-NULL).
 * @param period Time-period number (in); the period length is always
 *               TM_HS_PERIOD_MINUTES.
 * @param blinded Blinded service key (in: 32 bytes; must be non-NULL).
 * @param sr32 Shared-random value (in: 32 bytes; may be NULL for the
 *             [client-disaster] value).
 * @param anon Anonymous-route flag (in, 0 filters the fallback by DirPort).
 * @param eds Consensus-indexed identity rows (in, may be NULL: keep the
 *            consensus has_ed rule).
 * @param out Candidate set (out: zeroed on entry when cons, blinded and out are
 *            non-NULL, then filled).
 * @return TM_HS_OK when the set was built (out->n may be 0 when no HSDir
 * qualifies). TM_HS_ERR on NULL cons, blinded or out, digest or allocation
 * failure. When out is non-NULL but another required pointer is NULL, out is
 * left untouched.
 * @note After argument validation, out is zeroed; a later failure can leave
 *       partial idx/replica entries, and out->n is meaningful only on success.
 */
static int
hsdirs_rank (const tm_consensus * cons, uint64_t period,
             const uint8_t blinded[32], const uint8_t * sr32, int anon,
             const uint8_t (*eds)[32], tm_hs_hsdirs * out)
{
    int       rc = TM_HS_ERR, n = 0, chosen = 0;
    hs_node * nodes = NULL;
    /* eds[i] gives the ed25519 identity of consensus relay i, or all zeros
     * when unknown. A consensus at method 38 may carry no id ed25519 lines
     * (spec/dir-spec/converting-to-ed25519.md#dir-spec.txt-C);
     * the identity then reaches the client only inside the microdescriptor
     * (spec/dir-spec/computing-microdescriptors.md#item:id:ed25519),
     * and the client-side engine supplies the table from fetched
     * microdescriptors. eds == NULL keeps the historical rule: the consensus's
     * own has_ed.
     */
    uint8_t srv[32], pl[8], pn[8];
    tm_buf  scratch;
    tm_buf_init(&scratch);
    if (!cons || !blinded || !out)
    {
        tm_buf_free(&scratch);
        return TM_HS_ERR;
    }
    do
    {
        memset(out, 0, sizeof *out);
        put_int8(pl, TM_HS_PERIOD_MINUTES);
        put_int8(pn, period);
        if (sr32)
        {
            memcpy(srv, sr32, 32);
        }
        else if (hs_disaster_value(&scratch, pl, pn, srv))
        {
            break; /* the [client-disaster] value could not be derived */
        }
        nodes = tm_calloc((cons->n + 1) * sizeof *nodes);
        if (!nodes)
            break;
        n = hs_ring_index(cons, eds, srv, pn, pl, &scratch, nodes);
        if (n < 0)
            break; /* a relay index digest failed */
        if (!n)
        {
            rc = TM_HS_OK; /* no HSDir relays at all: the caller reports failure
                            */
            break;
        }
        qsort(nodes, (size_t) n, sizeof *nodes, node_cmp);
        if (hs_ring_pick_replicas(&scratch, nodes, n, blinded, pl, pn, out,
                                  &chosen))
            break; /* a service index digest failed */
        hs_ring_sweep(cons, nodes, n, anon, out, &chosen);
        if (eds)
            hs_ring_sweep_unranked(cons, eds, out, &chosen);
        out->n = chosen;
        rc     = TM_HS_OK;
    } while (0);
    free(nodes);
    tm_buf_free(&scratch);
    return rc;
}

/* --- URL and fetch ------------------------------------------------------- */

int
tm_hs_url (const uint8_t blinded[32], char * url, size_t cap)
{
    /* GET /tor/hs/<version>/<z>; the legacy ".z" suffix is explicitly not
     * supported for these URLs
     * (spec/rend-spec/deriving-keys.md#urls) */
    char * b64 = tm_b64_enc(blinded, 32);
    int    rc  = TM_HS_ERR;
    if (!b64)
        return TM_HS_ERR;
    if (snprintf(url, cap, TOR_DIR_HS3_PREFIX "%s", b64) < (int) cap)
        rc = TM_HS_OK;
    free(b64);
    return rc;
}

/* sources/tormin/protocol/rend-spec/rend.h declares only the base variant;
 * prototype the ed-aware fetch below
 * so the call inside tm_hs_fetch_phase is not an implicit declaration. */
int tm_hs_fetch_phase_ed (tm_bootstrap * boot, const char * onion_address,
                          int phase, uint64_t * period_out, uint8_t blinded[32],
                          uint8_t        subcred[32], const uint8_t (*eds)[32],
                          tm_hs_hsdirs * out);

int
tm_hs_fetch_phase (tm_bootstrap * boot, const char * onion_address, int phase,
                   uint64_t * period_out, uint8_t blinded[32],
                   uint8_t subcred[32], tm_hs_hsdirs * out)
{
    return tm_hs_fetch_phase_ed(boot, onion_address, phase, period_out, blinded,
                                subcred, NULL, out);
}

/**
 * @brief One [CLIENTFETCH] fetch phase: derive blinded key, subcredential and
 * ranked candidate set for the phase period, with an explicit ed25519 identity
 * table.
 * Phase 0 is the current consensus period with the paired SRV, 1 the same
 * period with the neighbour SRV, 2 the previous period, 3 the next; time comes
 * from the consensus valid-after, never the clock.
 * spec/rend-spec/deriving-keys.md#CLIENTFETCH
 * @param boot Bootstrap state (in: must be non-NULL and loaded with a
 *             non-empty consensus).
 * @param onion_address NUL-terminated service address, 56 base32 characters,
 *                      optional exact ".onion" suffix (in; must be non-NULL).
 * @param phase Fetch phase number (in: 0..3).
 * @param period_out Period actually used (out: written only on success; may be
 *                  NULL).
 * @param blinded Blinded service key (out: 32 bytes; must be non-NULL).
 * @param subcred Subcredential (out: 32 bytes; must be non-NULL).
 * @param eds Consensus-indexed identity rows (in: 32 bytes per row; may be
 *            NULL, in which case consensus has_ed is used; an all-zero row
 *            means unknown).
 * @param out Ranked candidate set (out: must be non-NULL).
 * @return TM_HS_OK on success; TM_HS_ERR_NOBLIND when blinding cannot be
 *         performed; TM_HS_ERR for other blinding failures, NULL arguments,
 *         phase outside
 *         0..3, undecodable address, unloaded bootstrap, phase 2 at period 0,
 *         or candidate-selection failure.
 * @note The selected SRV is reused for every phase; phase 1 substitutes the
 *       alternative when present. blinded, subcred, and out can be modified
 *       before a later failure; period_out is written only on success.
 */
int
tm_hs_fetch_phase_ed (tm_bootstrap * boot, const char * onion_address,
                      int phase, uint64_t * period_out, uint8_t blinded[32],
                      uint8_t        subcred[32], const uint8_t (*eds)[32],
                      tm_hs_hsdirs * out)
{
    /* One [CLIENTFETCH]/[OVERLAPPING-DESCS] phase of the fetch plan, in the
     * same order the [CLIENTFETCH] phases use for the HTTP path
     * (spec/rend-spec/deriving-keys.md#CLIENTFETCH):
     * phase 0 = current period + current SRV, phase 1 = current period +
     * neighbour SRV (when one exists), phase 2 = previous period, phase 3 =
     * next period. Time values come from the consensus, never the clock
     * (spec/rend-spec/deriving-keys.md#CLIENTFETCH). Candidates
     * keep the [WHERE-HSDESC] ring
     * ranking but with the DirPort filter lifted: every fetch here goes over
     * a BEGIN_DIR circuit
     * (spec/rend-spec/deriving-keys.md#urls). */
    uint8_t         pubkey32[32];
    const uint8_t * srv_cur = NULL, *srv_alt = NULL;
    const uint8_t * sr;
    uint64_t        cur_period, phase_period;
    int             blind_rc;
    if (!boot || !onion_address || !blinded || !subcred || !out)
        return TM_HS_ERR;
    if (phase < 0 || phase > 3)
        return TM_HS_ERR;
    if (tm_hs32_decode(onion_address, pubkey32) != TM_HS_OK)
        return TM_HS_ERR;
    if (!boot->loaded || boot->cons.n == 0)
        return TM_HS_ERR;
    cur_period =
        tm_hs_period_of_time(boot->cons.valid_after, TM_HS_PERIOD_MINUTES);
    if (tm_hs_hsdir_srv(&boot->cons, &srv_cur, &srv_alt) != TM_HS_OK)
        return TM_HS_ERR;
    sr = (phase == 1 && srv_alt) ? srv_alt : srv_cur;
    phase_period =
        (phase == 0 || phase == 1)
            ? cur_period
            : (phase == 2 ? (cur_period ? cur_period - 1 : 0) : cur_period + 1);
    if (phase == 2 && cur_period == 0)
        return TM_HS_ERR; /* nothing before the first period */
    blind_rc = tm_hs_blind_len(pubkey32, phase_period, TM_HS_PERIOD_MINUTES,
                               blinded, subcred);
    if (blind_rc != TM_HS_OK)
        return blind_rc;
    if (tm_hs_hsdirs_fetch_anon_ed(&boot->cons, phase_period, blinded, sr, eds,
                                   out) != TM_HS_OK)
        return TM_HS_ERR;
    if (period_out)
        *period_out = phase_period;
    return TM_HS_OK;
}

/* --- outer descriptor ([DESC-OUTER]) -------------------------------------- */

/**
 * @brief Extract one PEM (Privacy-Enhanced Mail) armored Object from the
 * descriptor document, in result-code form. Armor markers are searched as
 * byte strings, not required to begin at a line start.
 * @param doc Whole document (in).
 * @param len Document length in bytes (in).
 * @param from Scan start (in: a pointer into doc).
 * @param label Armor keyword (in).
 * @param out_raw Raw base64 payload (out: aliases doc; must be non-NULL).
 * @param out_len Payload length in bytes (out; must be non-NULL).
 * @return TM_HS_OK when the Object was extracted; TM_HS_ERR otherwise.
 */
static int
pem_object (const uint8_t * doc, size_t len, const uint8_t * from,
            const char * label, const uint8_t ** out_raw, size_t * out_len)
{
    return tm_pem_block(doc, len, from, label, out_raw, out_len) ? TM_HS_ERR
                                                                 : TM_HS_OK;
}

/**
 * @brief Skip a descriptor line's keyword and whitespace and return its single
 * argument.
 * @param line Input line (in).
 * @param line_step Total span of the line in bytes, terminator included (in).
 * @param skip Bytes of keyword to step over before the argument (in).
 * @param arg_len Argument length in bytes (out: always written, 0 when NULL is
 *                returned; must be non-NULL).
 * @return Pointer to the first argument byte inside line, or NULL when the
 * line holds no argument.
 */
static const uint8_t *
line_arg (const uint8_t * line, size_t line_step, size_t skip, size_t * arg_len)
{
    size_t cur = skip, end;
    while (cur < line_step && (line[cur] == ' ' || line[cur] == '\t'))
        cur++;
    end = cur;
    while (end < line_step && line[end] != ' ' && line[end] != '\t' &&
           line[end] != '\r' && line[end] != '\n')
        end++;
    *arg_len = end - cur;
    return end > cur ? line + cur : NULL;
}

/**
 * @brief Advance past the line containing the end of an Object payload.
 * The scan starts at raw + rawlen and normally steps over the closing END
 * line; label is accepted for call symmetry and unused.
 * @param doc Whole document (in: bounds the scan).
 * @param len Document length in bytes (in).
 * @param raw Payload start (in: the END line is searched from raw + rawlen).
 * @param rawlen Payload length in bytes (in).
 * @param label Armor keyword (in; unused).
 * @return Pointer just past the closing END line, or doc + len when no
 * newline remains.
 */
static const uint8_t *
skip_object (const uint8_t * doc, size_t len, const uint8_t * raw,
             size_t rawlen, const char * label)
{
    /* step over the closing "-----END <label>-----" line
     * (spec/dir-spec/netdoc.md#netdoc-structure) */
    const uint8_t *cur = raw + rawlen, *end = doc + len;
    (void) label;
    while (cur < end && *cur != '\n')
        cur++;
    return cur < end ? cur + 1 : end;
}

int
tm_hs_desc_parse_outer (const uint8_t * doc, size_t len, tm_hs_desc * out)
{
    const uint8_t *pos, *end;
    size_t         line_step = 0;
    int            saw_cert = 0, saw_rev = 0, saw_super = 0, saw_sig = 0;
    if (!doc || !out)
        return TM_HS_ERR;
    memset(out, 0, sizeof *out);
    out->doc     = doc;
    out->doc_len = len;
    pos          = doc;
    end          = doc + len;
    while (pos < end && (*pos == '\r' || *pos == '\n'))
        pos++;
    /* The first item must be "hs-descriptor" SP version-number NL; "Current
     * version is 3"
     * (spec/rend-spec/hsdesc-outer.md#rend-spec-v3.txt-2.4) */
    {
        size_t          arg_len = 0;
        const uint8_t * arg;
        char            num_text[24];
        if ((size_t) (end - pos) < sizeof TOR_HS_KEYWORD ||
            memcmp(pos, TOR_HS_KEYWORD, sizeof TOR_HS_KEYWORD - 1))
            return TM_HS_ERR;
        arg = line_arg(pos, (size_t) (end - pos), sizeof TOR_HS_KEYWORD - 1,
                       &arg_len);
        if (!arg || arg_len >= sizeof num_text)
            return TM_HS_ERR;
        memcpy(num_text, arg, arg_len);
        num_text[arg_len] = 0;
        out->version      = strtoull(num_text, NULL, 10);
        if (out->version != TM_HS_VERSION)
            return TM_HS_ERR;
    }
    while (pos < end)
    {
        const char * nl =
            (const char *) memchr(pos, '\n', (size_t) (end - pos));
        size_t ll = nl ? (size_t) (nl - pos) : (size_t) (end - pos);
        line_step = ll + (size_t) ((pos + ll) < end ? 1 : 0);
        if (ll >= sizeof TOR_HS_LIFETIME - 1 &&
            !memcmp(pos, TOR_HS_LIFETIME, sizeof TOR_HS_LIFETIME - 1))
        {
            /* "descriptor-lifetime" SP LifetimeMinutes NL; LifetimeMinutes
             * must be between 30 and 720
             * (spec/rend-spec/hsdesc-outer.md#rend-spec-v3.txt-2.4)
             */
            size_t          arg_len = 0;
            const uint8_t * arg =
                line_arg(pos, line_step, sizeof TOR_HS_LIFETIME - 1, &arg_len);
            char num_text[24];
            if (!arg || arg_len >= sizeof num_text)
                return TM_HS_ERR;
            memcpy(num_text, arg, arg_len);
            num_text[arg_len]     = 0;
            out->lifetime_minutes = strtoull(num_text, NULL, 10);
            if (out->lifetime_minutes < TM_HS_LIFETIME_MIN ||
                out->lifetime_minutes > TM_HS_LIFETIME_MAX)
                return TM_HS_ERR;
            pos += line_step;
            continue;
        }
        if (ll >= sizeof TOR_HS_CERT - 1 &&
            !memcmp(pos, TOR_HS_CERT, sizeof TOR_HS_CERT - 1))
        {
            /* "descriptor-signing-key-cert" NL certificate NL; a second
             * certificate is rejected
             * (spec/rend-spec/hsdesc-outer.md#rend-spec-v3.txt-2.4)
             */
            tm_buf          der;
            tm_torcert      cert;
            const uint8_t * after  = pos + line_step;
            const uint8_t * raw    = NULL;
            size_t          rawlen = 0;
            if (saw_cert)
                return TM_HS_ERR;
            if (after > end ||
                pem_object(doc, len, after, "ED25519 CERT", &raw, &rawlen))
                return TM_HS_ERR;
            tm_buf_init(&der);
            if (tm_b64_dec((const char *) raw, rawlen, &der) ||
                der.len < TOR_CERT_MIN_DER ||
                tm_torcert_parse(der.bytes, der.len, &cert))
            {
                tm_buf_free(&der);
                return TM_HS_ERR;
            }
            memcpy(out->signing_pub, cert.certified, 32); /* KP_hs_desc_sign */
            out->has_signing_pub = 1;
            if (cert.has_ext_ed_key)
            {
                memcpy(out->cert_blinded, cert.ext_ed_key, 32);
                out->has_cert_blinded = 1;
            }
            free((void *) out->cert_der);
            out->cert_der =
                der.bytes; /* owned by the tm_hs_desc; tm_hs_desc_free() */
            out->cert_der_len = der.len;
            saw_cert          = 1;
            pos = skip_object(doc, len, raw, rawlen, "ED25519 CERT");
            continue;
        }
        if (ll >= sizeof TOR_HS_REV - 1 &&
            !memcmp(pos, TOR_HS_REV, sizeof TOR_HS_REV - 1))
        {
            size_t          arg_len = 0;
            const uint8_t * arg =
                line_arg(pos, line_step, sizeof TOR_HS_REV - 1, &arg_len);
            char num_text[24];
            if (!arg || arg_len >= sizeof num_text)
                return TM_HS_ERR;
            memcpy(num_text, arg, arg_len);
            num_text[arg_len] = 0;
            /* "Implementations MUST be able to parse 64-bit values for these
             * counters"
             * (spec/rend-spec/hsdesc-outer.md#rend-spec-v3.txt-2.4)
             */
            out->revision_counter = strtoull(num_text, NULL, 10);
            saw_rev               = 1;
            pos += line_step;
            continue;
        }
        if (ll >= sizeof TOR_HS_SUPER - 1 &&
            !memcmp(pos, TOR_HS_SUPER, sizeof TOR_HS_SUPER - 1))
        {
            /* "superencrypted" NL encrypted-string; a second blob is rejected.
             * The blob is base64 inside BEGIN/END MESSAGE armor
             * (spec/rend-spec/hsdesc-outer.md#rend-spec-v3.txt-2.4).
             * PHASE B decrypts; we keep the served bytes only.
             */
            const uint8_t * raw    = NULL;
            size_t          rawlen = 0;
            if (saw_super)
                return TM_HS_ERR;
            if (pos + line_step > end ||
                pem_object(doc, len, pos + line_step, "MESSAGE", &raw, &rawlen))
                return TM_HS_ERR;
            out->superenc     = raw;
            out->superenc_len = rawlen;
            saw_super         = 1;
            pos               = skip_object(doc, len, raw, rawlen, "MESSAGE");
            continue;
        }
        if (ll >= sizeof TOR_HS_SIG - 1 &&
            !memcmp(pos, TOR_HS_SIG, sizeof TOR_HS_SIG - 1) &&
            (ll == sizeof TOR_HS_SIG - 1 || pos[sizeof TOR_HS_SIG - 1] == ' '))
        {
            /* "signature" SP signature NL; a second signature is rejected
             * (spec/rend-spec/hsdesc-outer.md#rend-spec-v3.txt-2.4).
             * The payload is base64 either on the line or in a SIGNATURE
             * Object; an "ed25519" key-type argument is accepted but not
             * required, since the page spells neither.
             */
            size_t          arg_len = 0;
            const uint8_t * arg =
                line_arg(pos, line_step, sizeof TOR_HS_SIG - 1, &arg_len);
            if (saw_sig)
                return TM_HS_ERR;
            /* "A signature of all previous fields": the covered bytes stop at
             * the start of this line
             * (spec/rend-spec/hsdesc-outer.md#rend-spec-v3.txt-2.4)
             */
            out->signed_prefix_len = (size_t) (pos - doc);
            if (arg && arg_len >= 7 && !memcmp(arg, "ed25519", 7))
            {
                out->sig_type_ed25519 = 1;
                arg = line_arg(pos, line_step, sizeof TOR_HS_SIG - 1 + 8,
                               &arg_len);
            }
            if (arg && arg_len)
            {
                out->sig     = arg;
                out->sig_len = arg_len;
            }
            else
            {
                const uint8_t * raw    = NULL;
                size_t          rawlen = 0;
                if (pos + line_step > end ||
                    pem_object(doc, len, pos + line_step, "SIGNATURE", &raw,
                               &rawlen))
                    return TM_HS_ERR;
                out->sig     = raw;
                out->sig_len = rawlen;
                pos          = skip_object(doc, len, raw, rawlen, "SIGNATURE");
                saw_sig      = 1;
                continue;
            }
            saw_sig = 1;
            pos += line_step;
            continue;
        }
        /* unknown item: ignore it
         * (spec/dir-spec/netdoc.md#netdoc-extensibility)
         */
        pos += line_step;
    }
    /* Required items: a valid lifetime, cert, revision-counter, superencrypted
     * blob and signature; a repeated revision-counter uses the last value.
     * (spec/rend-spec/hsdesc-outer.md#rend-spec-v3.txt-2.4) */
    if (out->lifetime_minutes == 0 || !saw_cert || !saw_rev || !saw_super ||
        !saw_sig)
        return TM_HS_ERR;
    if (!out->has_signing_pub)
        return TM_HS_ERR;
    return TM_HS_OK;
}

void
tm_hs_desc_free (tm_hs_desc * desc)
{
    if (!desc)
        return;
    free((void *) desc->cert_der);
    memset(desc, 0, sizeof *desc);
}

int
tm_hs_desc_check_cert (const tm_hs_desc * desc, const uint8_t blinded32[32])
{
    tm_torcert cert;
    if (!desc || !blinded32 || !desc->cert_der)
        return TM_HS_ERR;
    /* The certificate cross-certifies the short-term descriptor signing key
     * with the blinded public key; the type must be [08]. The extension is
     * compared when present, but this function accepts a missing extension
     * (spec/rend-spec/hsdesc-outer.md#rend-spec-v3.txt-2.4 and
     * spec/cert-spec.md#ed-certs) */
    if (desc->cert_der_len < TOR_CERT_MIN_DER ||
        tm_torcert_parse(desc->cert_der, desc->cert_der_len, &cert))
        return TM_HS_ERR;
    if (cert.cert_type != TM_CERTTYPE_BLINDED_ID_V_SIGNING)
        return TM_HS_ERR;
    if (tm_torcert_verify(desc->cert_der, desc->cert_der_len, blinded32))
        return TM_HS_ERR;
    if (cert.has_ext_ed_key && memcmp(cert.ext_ed_key, blinded32, 32))
        return TM_HS_ERR;
    return TM_HS_OK;
}

int
tm_hs_desc_verify_sig (const tm_hs_desc * desc)
{
    int    rc = TM_HS_ERR;
    tm_buf msg, sig;
    if (!desc || !desc->has_signing_pub || !desc->sig)
        return TM_HS_ERR;
    tm_buf_init(&msg);
    tm_buf_init(&sig);
    /* "A signature of all previous fields, using the signing key in the
     * descriptor-signing-key-cert line, prefixed by the string 'Tor onion
     * service descriptor sig v3'". The page gives a prefix string and no other
     * framing, so the signed message is the prefix followed by every document
     * byte up to but excluding the signature keyword line
     * (spec/rend-spec/hsdesc-outer.md#rend-spec-v3.txt-2.4). */
    do
    {
        if (tm_buf_put(&msg, TM_HS_DESC_SIG_PREFIX,
                       sizeof TM_HS_DESC_SIG_PREFIX - 1))
            break;
        if (tm_buf_put(&msg, desc->doc, desc->signed_prefix_len))
            break;
        if (tm_b64_dec((const char *) desc->sig, desc->sig_len, &sig) ||
            sig.len != TM_ED_SIG_LEN)
            break;
        if (tm_ed25519_verify(desc->signing_pub, msg.bytes, msg.len,
                              sig.bytes) == 0)
            rc = TM_HS_OK;
    } while (0);
    tm_buf_free(&msg);
    tm_buf_free(&sig);
    return rc;
}
