/* tormin - v3 onion services, PHASE A: address codec, key blinding, HSDir
 * selection and descriptor fetch. Descriptor decryption is PHASE B; nothing
 * here touches the encrypted layers.
 *
 * Normative home for every rule below is the read-only torspec clone, cited
 * file:line inside docs/torspec/ (module map: docs/spec-map.md):
 *   rend-spec/encoding-onion-addresses.md                [ONIONADDRESS]
 *   rend-spec/deriving-keys.md   [SUBCRED] [TIME-PERIODS] [WHERE-HSDESC]
 *                                [OVERLAPPING-DESCS] [FETCHUPLOADDESC]
 *                                [CLIENTFETCH] [DIRUPLOAD] [urls]
 *                                [addr-validation]
 *   rend-spec/shared-random.md   [PUB-SHAREDRANDOM] [client-disaster]
 *   rend-spec/keyblinding-scheme.md                      [KEYBLIND]
 *   rend-spec/hsdesc-outer.md                            [DESC-OUTER]
 *   dir-spec/general-use-http-urls.md, dir-spec/client-operation.md,
 *   dir-spec/netdoc.md, intro/conventions.md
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

/* base32 alphabet: RFC 4648, lower case, padding omitted
 * (docs/torspec/spec/intro/conventions.md:85-87) */
static const char B32[] = "abcdefghijklmnopqrstuvwxyz234567";

/* [KEYBLIND] preimage element B. keyblinding-scheme.md:52-54 prints the two
 * decimal coordinates of the ed25519 base point; :66 restates that preimage
 * element as the quoted tuple. The quoted ASCII tuple is therefore the bytes
 * that enter the hash - not a 32-byte point encoding. This is the paragraph
 * that settles the representation, and with it the x sign: [KEYBLIND] defines
 * the blinded key as A' = hA (:84) on the Edwards group, so the encoding keeps
 * the sign of x that the group product produces; the Montgomery route, where a
 * fixed square-root rule would be needed, is never taken. */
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

/* the i-th 5-bit group of a big-endian bit string */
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

static int
hs_checksum (const uint8_t pubkey32[32], uint8_t out2[2])
{
    /* CHECKSUM = SHA3_256(".onion checksum" | PUBKEY | VERSION)[:2]
     * (docs/torspec/spec/rend-spec/encoding-onion-addresses.md:11,16-17) */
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
     * part of it (docs/torspec/spec/rend-spec/deriving-keys.md:450-468) */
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
 *  per rend-spec/deriving-keys.md and keyblinding-scheme.md). */

int
tm_hs_no_torsion (const uint8_t pubkey[32])
{
    if (!tm_if || !tm_if->crypto)
        return -1;
    return tm_if->crypto->ed25519_no_torsion(pubkey);
}
/* --- SUBCRED / KEYBLIND -------------------------------------------------- */

static void
put_int8 (uint8_t out8[8], uint64_t value)
{
    /* INT_8: multi-byte integers are big-endian
     * (docs/torspec/spec/intro/conventions.md:48-57) */
    for (int i = 0; i < 8; i++)
        out8[i] = (uint8_t) (value >> (8 * (7 - i)));
}

static int
sha3_blob (const uint8_t * buf, size_t n, uint8_t out[32])
{
    return tm_sha3_256(buf, n, out) ? TM_HS_ERR : TM_HS_OK;
}

int
tm_hs_credential (const uint8_t pubkey32[32], uint8_t out32[32])
{
    /* wire form cited in rend.h;
     * (docs/torspec/spec/rend-spec/deriving-keys.md:28-35) */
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
    /* wire preimage order per rend.h; the "optional secret" s of
     * docs/torspec/spec/rend-spec/keyblinding-scheme.md:59 is unused by v3
     * onion services, so it contributes zero bytes here (:63-66). */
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
        /* the ed25519 clamp, verbatim from keyblinding-scheme.md:68-72 */
        dig[0]  = (uint8_t) (dig[0] & 248);
        dig[31] = (uint8_t) (dig[31] & 63);
        dig[31] = (uint8_t) (dig[31] | 64);
        /* [h]A via the backend group op; k = le(s) is built there */
        if (tm_if->crypto->ed25519_blind(pubkey, dig, 32, blinded_pub))
            break;
        blind_ok = 1; /* the KEYBLIND step itself succeeded */
        if (subcred_out)
        {
            /* N_hs_subcred = SHA3_256("subcredential" | N_hs_cred |
             * blinded-public-key)
             * (docs/torspec/spec/rend-spec/deriving-keys.md:22-26) */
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
    /* a failure inside the blinding step itself reports NOBLIND: the caller
     * must degrade rather than ship a document indexed by a wrong key */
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
     * (docs/torspec/spec/rend-spec/deriving-keys.md:73-79) */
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

typedef struct
{
    uint8_t idx[32];
    int     relay;
} hs_node;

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
     * (docs/torspec/spec/rend-spec/deriving-keys.md:238-262).
     * SR values are computed at 00:00 UTC every day
     * (docs/torspec/spec/srv-spec/protocol.md:91-97) while periods rotate at
     * the 720-minute offset, so the span follows from the minutes into the day
     * of the consensus valid-after (deriving-keys.md:132-134: consensus time,
     * never the local clock). */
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

/* tm_hs_hsdirs_fetch_anon with an explicit identity table: eds in:
 * consensus-indexed KP_relayid_ed rows, an all-zero row meaning unknown
 * (the microdescriptor route, docs/torspec/spec/dir-spec/
 * computing-microdescriptors.md:312-325); NULL keeps the consensus's own
 * has_ed rule. TM_HS_OK / TM_HS_ERR. */
int
tm_hs_hsdirs_fetch_anon_ed (const tm_consensus * cons, uint64_t period,
                            const uint8_t blinded[32], const uint8_t * sr32,
                            const uint8_t (*eds)[32], tm_hs_hsdirs *   out)
{
    return hsdirs_rank(cons, period, blinded, sr32, 1, eds, out);
}

/* --- hsdirs_rank helpers -------------------------------------------------- */

/* the flag + subprotocol test shared by every HSDir sweep:
 * the HSDir flag is the relay-level statement that this router is a
 * hidden service directory (consensus-formats.md:765; the
 * subprotocol name of the same fact is HSDir=2,
 * subprotocol-versioning.md:47). */
static int
hs_hsdir_eligible (const tm_consensus * cons, size_t i)
{
    if (!tm_cons_flag((tm_consensus *) cons, &cons->relays[i], "HSDir"))
        return 0;
    /* [HSDIR]: descriptors live on servers with the HSDir flag AND the
     * HSDir=2 subprotocol (docs/torspec/spec/rend-spec/hsdesc.md:5-8);
     * a consensus whose pr lines say nothing (hsdir_proto 0) is taken
     * at the flag's word. */
    if (cons->relays[i].hsdir_proto && cons->relays[i].hsdir_proto < 2)
        return 0;
    return 1;
}

/* whether relay i can be placed on the ring: relays without an ed25519
 * identity cannot be indexed and are skipped; with an eds table (the
 * microdescriptor-supplied identities), an all-zero row means unknown. */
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

/* is consensus relay idx already among the first count entries of out?
 * (the "already chosen" scan of the replica skip rule) */
static int
hs_out_has (const tm_hs_hsdirs * out, int count, int idx)
{
    for (int i = 0; i < count; i++)
        if (out->idx[i] == idx)
            return 1;
    return 0;
}

/* [client-disaster]: with no shared random value to match a period
 * against, clients and services generate their own:
 * SHA3_256("shared-random-disaster" | INT_8(period_length) |
 * INT_8(period))
 * (docs/torspec/spec/rend-spec/shared-random.md:22-38). pl/pn: those two
 * values as INT_8 encodings (docs/torspec/spec/rend-spec/deriving-keys.md:
 * 69-79); scratch: reused SHA3 accumulator. TM_HS_OK / TM_HS_ERR. */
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

/* hs_relay_index(node) = SHA3_256("node-idx" | node_identity |
 * shared_random_value | INT_8(period_num) | INT_8(period_length))
 * (docs/torspec/spec/rend-spec/deriving-keys.md:169-174). pn/pl: INT_8
 * encodings; srv: the 32-byte shared random value; scratch: reused SHA3
 * accumulator. TM_HS_OK / TM_HS_ERR. */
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

/* hs_service_index(replicanum) = SHA3_256("store-at-idx" |
 * blinded_public_key | INT_8(replicanum) | INT_8(period_length) |
 * INT_8(period_num))
 * (docs/torspec/spec/rend-spec/deriving-keys.md:150-158). rn/pl/pn: INT_8
 * encodings; scratch: reused SHA3 accumulator. TM_HS_OK / TM_HS_ERR. */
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

/* the ring's indexed pool: hs_relay_index of every eligible relay whose
 * identity is known, in consensus order, into nodes[]; returns the count,
 * or -1 when a digest failed. node_identity for the ring: from the eds
 * table when given (microdescriptor-supplied), else the consensus id line
 * itself (deriving-keys.md:177: "node_identity is the ed25519 identity
 * key"). srv/pn/pl: the SR value and the INT_8 period encodings
 * (docs/torspec/spec/rend-spec/deriving-keys.md:69-79,169-174); scratch:
 * reused SHA3 accumulator. */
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

/* replicas in order; within a replica the nodes whose indices
 * immediately follow hs_service_index(replicanum); relays already
 * chosen for a lower-numbered replica are skipped over
 * (docs/torspec/spec/rend-spec/deriving-keys.md:151-158,180-192).
 * pl/pn: INT_8 encodings of the period length and number; scratch: reused
 * SHA3 accumulator. Appends to out through *chosen; returns TM_HS_ERR when
 * a digest failed. */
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

/* then, as the lookup-robustness allowance of [FETCHUPLOADDESC]
 * permits, the remaining HSDir-flagged relays in ring order
 * (docs/torspec/spec/rend-spec/deriving-keys.md:196-246). Only relays
 * that publish a directory port can answer a plain-HTTP directory
 * request at all (consensus-formats.md item:r: "DirPort ... or 0 for
 * 'none'"); over the anonymous BEGIN_DIR route (anon != 0) every HSDir
 * answers, DirPort or not
 * (docs/torspec/spec/tor-spec/opening-streams.md#opening-a-directory-stream,
 * PHASE B). */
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

/* relays whose identity no microdescriptor was available for: keep
 * them in the anonymous fallback sweep, unranked (they may still
 * hold a copy; a 404 costs one dedicated three-hop BEGIN_DIR
 * circuit - ADR-012 decision 1) */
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

static int
hsdirs_rank (const tm_consensus * cons, uint64_t period,
             const uint8_t blinded[32], const uint8_t * sr32, int anon,
             const uint8_t (*eds)[32], tm_hs_hsdirs * out)
{
    int       rc = TM_HS_ERR, n = 0, chosen = 0;
    hs_node * nodes = NULL;
    /* eds[i] gives the ed25519 identity of consensus relay i, or all zeros
     * when unknown. A consensus at method 38 may carry no id ed25519 lines
     * (docs/torspec/spec/dir-spec/converting-to-ed25519.md; the identity then
     * reaches the client only inside the microdescriptor
     * docs/torspec/spec/dir-spec/computing-microdescriptors.md:312-325), and
     * the client-side engine supplies the table from fetched microdescriptors.
     * eds == NULL keeps the historical rule: the consensus's own has_ed. */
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
     * (docs/torspec/spec/rend-spec/deriving-keys.md:429-437) */
    char * b64 = tm_b64_enc(blinded, 32);
    int    rc  = TM_HS_ERR;
    if (!b64)
        return TM_HS_ERR;
    if (snprintf(url, cap, TOR_DIR_HS3_PREFIX "%s", b64) < (int) cap)
        rc = TM_HS_OK;
    free(b64);
    return rc;
}

/* rend.h declares only the base variant; prototype the ed-aware fetch below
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

int
tm_hs_fetch_phase_ed (tm_bootstrap * boot, const char * onion_address,
                      int phase, uint64_t * period_out, uint8_t blinded[32],
                      uint8_t        subcred[32], const uint8_t (*eds)[32],
                      tm_hs_hsdirs * out)
{
    /* One [CLIENTFETCH]/[OVERLAPPING-DESCS] phase of the fetch plan, in the
     * same order the [CLIENTFETCH] phases use for the HTTP path
     * (docs/torspec/spec/rend-spec/deriving-keys.md:108-123,236-246):
     * phase 0 = current period + current SRV, phase 1 = current period +
     * neighbour SRV (when one exists), phase 2 = previous period, phase 3 =
     * next period. Time values come from the consensus, never the clock
     * (deriving-keys.md:132-134). Candidates keep the [WHERE-HSDESC] ring
     * ranking but with the DirPort filter lifted: every fetch here goes over
     * a BEGIN_DIR circuit (deriving-keys.md:434-435, PHASE B). */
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

static int
pem_object (const uint8_t * doc, size_t len, const uint8_t * from,
            const char * label, const uint8_t ** out_raw, size_t * out_len)
{
    return tm_pem_block(doc, len, from, label, out_raw, out_len) ? TM_HS_ERR
                                                                 : TM_HS_OK;
}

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

/* the line after the Object that begins at *from */
static const uint8_t *
skip_object (const uint8_t * doc, size_t len, const uint8_t * raw,
             size_t rawlen, const char * label)
{
    /* step over the closing "-----END <label>-----" line (netdoc.md:69-71) */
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
    /* "hs-descriptor" SP version-number NL, at start exactly once; "Current
     * version is 3" (docs/torspec/spec/rend-spec/hsdesc-outer.md:8-14) */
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
            /* "descriptor-lifetime" SP LifetimeMinutes NL, exactly once, and
             * LifetimeMinutes is between 30 and 720
             * (docs/torspec/spec/rend-spec/hsdesc-outer.md:16-25) */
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
            /* "descriptor-signing-key-cert" NL certificate NL, exactly once
             * (docs/torspec/spec/rend-spec/hsdesc-outer.md:30-38) */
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
             * counters" (docs/torspec/spec/rend-spec/hsdesc-outer.md:42-56) */
            out->revision_counter = strtoull(num_text, NULL, 10);
            saw_rev               = 1;
            pos += line_step;
            continue;
        }
        if (ll >= sizeof TOR_HS_SUPER - 1 &&
            !memcmp(pos, TOR_HS_SUPER, sizeof TOR_HS_SUPER - 1))
        {
            /* "superencrypted" NL encrypted-string, exactly once; the blob is
             * base64 inside BEGIN/END MESSAGE armor (hsdesc-outer.md:60-68).
             * PHASE B decrypts; we keep the served bytes only. */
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
            /* "signature" SP signature NL, exactly once, at end
             * (docs/torspec/spec/rend-spec/hsdesc-outer.md:71-73). The payload
             * is base64 either on the line or in a SIGNATURE Object; an
             * "ed25519" key-type argument is accepted but not required, since
             * the page spells neither. */
            size_t          arg_len = 0;
            const uint8_t * arg =
                line_arg(pos, line_step, sizeof TOR_HS_SIG - 1, &arg_len);
            if (saw_sig)
                return TM_HS_ERR;
            /* "A signature of all previous fields": the covered bytes stop at
             * the start of this line
             * (docs/torspec/spec/rend-spec/hsdesc-outer.md:75) */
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
        pos += line_step; /* unknown item: ignore it (dir-spec/netdoc.md
                      #netdoc-extensibility) */
    }
    /* multiplicity: version at start once, lifetime, cert, revision-counter,
     * superencrypted and signature exactly once
     * (docs/torspec/spec/rend-spec/hsdesc-outer.md:10,18,32,44,63,73) */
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
     * with the blinded public key; the type must be [08] and the blinded
     * public key must be present as the signing-key extension
     * (docs/torspec/spec/rend-spec/hsdesc-outer.md:34-38,
     * docs/torspec/spec/cert-spec.md:186) */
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
     * byte up to and including the signature keyword line
     * (docs/torspec/spec/rend-spec/hsdesc-outer.md:71-79). */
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
