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

static void b64_be (uint8_t out8[8], uint64_t v);
static int  sha3_blob (const uint8_t * p, size_t n, uint8_t out[32]);
static int  hs_checksum (const uint8_t pubkey32[32], uint8_t out2[2]);
static int  hs_payload_verify (const uint8_t raw[35], uint8_t pubkey32[32]);
static int  hs_desc_served_ok (const tm_buf * body, const uint8_t blinded[32]);
static int  hsdirs_rank (const tm_consensus * c, uint64_t period,
                         const uint8_t blinded[32], const uint8_t * sr32,
                         int anon, const uint8_t (*eds)[32], tm_hs_hsdirs * out);
static int  pem_object (const uint8_t * doc, size_t len, const uint8_t * from,
                        const char * label, const uint8_t ** out_raw,
                        size_t * out_len);
static const uint8_t * line_arg (const uint8_t * line, size_t llen, size_t skip,
                                 size_t * alen);

/* --- addresses --------------------------------------------------------- */

static int
b32_val (char c)
{
    if (c >= 'a' && c <= 'z')
        return c - 'a';
    if (c >= 'A' && c <= 'Z')
        return c - 'A';
    if (c >= '2' && c <= '7')
        return 26 + (c - '2');
    return -1;
}

/* the i-th 5-bit group of a big-endian bit string */
static unsigned
b5_at (const uint8_t * b, size_t i)
{
    size_t   bit = i * 5;
    unsigned v   = 0;
    for (size_t k = 0; k < 5; k++)
    {
        size_t pos = bit + k;
        v = (v << 1) | (unsigned) ((b[pos / 8] >> (7 - (pos % 8))) & 1u);
    }
    return v;
}

static void
b5_put (uint8_t * b, size_t i, unsigned v)
{
    size_t bit = i * 5;
    for (size_t k = 0; k < 5; k++)
    {
        size_t   pos  = bit + k;
        unsigned bitv = (unsigned) ((v >> (4 - k)) & 1u);
        unsigned mask = 1u << (7 - (pos % 8));
        b[pos / 8]    = (uint8_t) (((unsigned) b[pos / 8] & ~mask) |
                                (bitv << (7 - (pos % 8))));
    }
}

static int
hs_checksum (const uint8_t pubkey32[32], uint8_t out2[2])
{
    /* CHECKSUM = SHA3_256(".onion checksum" | PUBKEY | VERSION)[:2]
     * (docs/torspec/spec/rend-spec/encoding-onion-addresses.md:11,16-17) */
    uint8_t buf[33], dig[32];
    memcpy(buf, pubkey32, 32);
    buf[32] = (uint8_t) TM_HS_VERSION;
    {
        tm_md * h = tm_md_new_sha3_256();
        if (!h)
            return TM_HS_ERR;
        if (tm_md_update(h, TM_HS_CHECKSUM_PREFIX,
                         sizeof TM_HS_CHECKSUM_PREFIX - 1) ||
            tm_md_update(h, buf, sizeof buf) || tm_md_final(h, dig, sizeof dig))
        {
            tm_md_free(h);
            return TM_HS_ERR;
        }
        tm_md_free(h);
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
    /* [addr-validation]: the client MUST validate before it fetches, and the
     * torsion component is part of that validation
     * (docs/torspec/spec/rend-spec/deriving-keys.md:450-468) */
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
        int v = b32_val(onion56[i]);
        if (v < 0)
            return TM_HS_ERR;
        b5_put(raw, i, (unsigned) v);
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
b64_be (uint8_t out8[8], uint64_t v)
{
    /* INT_8: multi-byte integers are big-endian
     * (docs/torspec/spec/intro/conventions.md:48-57) */
    for (int i = 0; i < 8; i++)
        out8[i] = (uint8_t) (v >> (8 * (7 - i)));
}

static int
sha3_blob (const uint8_t * p, size_t n, uint8_t out[32])
{
    return tm_sha3_256(p, n, out) ? TM_HS_ERR : TM_HS_OK;
}

int
tm_hs_credential (const uint8_t pubkey32[32], uint8_t out32[32])
{
    /* N_hs_cred = SHA3_256("credential" | public-identity-key)
     * (docs/torspec/spec/rend-spec/deriving-keys.md:28-35) */
    tm_buf b;
    int    rc;
    tm_buf_init(&b);
    tm_buf_put(&b, TM_HS_CRED_STRING, sizeof TM_HS_CRED_STRING - 1);
    tm_buf_put(&b, pubkey32, 32);
    rc = sha3_blob(b.b, b.len, out32);
    tm_buf_free(&b);
    return rc;
}

int
tm_hs_blind_len (const uint8_t pubkey[32], uint64_t period,
                 uint32_t period_minutes, uint8_t blinded_pub[32],
                 uint8_t subcred_out[32])
{
    int     rc = TM_HS_ERR, blind_ok = 0;
    uint8_t dig[32], pn[8], pl[8];
    tm_buf  b;
    tm_buf_init(&b);
    if (!pubkey || !blinded_pub)
        return TM_HS_ERR;
    if (!tm_if || !tm_if->crypto)
        return TM_HS_ERR_NOBLIND;
    /* h = SHA3_256(BLIND_STRING | A | s | B | N) where BLIND_STRING =
     * "Derive temporary signing key" | INT_1(0) and N = "key-blind" |
     * INT_8(period-number) | INT_8(period_length)
     * (docs/torspec/spec/rend-spec/keyblinding-scheme.md:63-66). The "optional
     * secret" s of :59 is unused by v3 onion services, so it contributes zero
     * bytes here. */
    b64_be(pn, period);
    b64_be(pl, period_minutes ? period_minutes : TM_HS_PERIOD_MINUTES);
    tm_buf_put(&b, TM_HS_BLIND_STRING, sizeof TM_HS_BLIND_STRING - 1);
    tm_buf_putc(&b, 0); /* INT_1(0) */
    tm_buf_put(&b, pubkey, 32);
    tm_buf_put(&b, BLIND_B_STR, sizeof BLIND_B_STR - 1);
    tm_buf_put(&b, TM_HS_BLIND_NONCE, sizeof TM_HS_BLIND_NONCE - 1);
    tm_buf_put(&b, pn, 8);
    tm_buf_put(&b, pl, 8);
    do
    {
        if (sha3_blob(b.b, b.len, dig))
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
            b.len = 0;
            b.off = 0;
            if (tm_hs_credential(pubkey, cred))
                break;
            tm_buf_put(&b, TM_HS_SUBCRED_STRING,
                       sizeof TM_HS_SUBCRED_STRING - 1);
            tm_buf_put(&b, cred, 32);
            tm_buf_put(&b, blinded_pub, 32);
            if (sha3_blob(b.b, b.len, subcred_out))
                break;
        }
        rc = TM_HS_OK;
    } while (0);
    tm_buf_free(&b);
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
    int64_t pm =
        period_minutes ? (int64_t) period_minutes : TM_HS_PERIOD_MINUTES;
    int64_t shifted = minutes_since_epoch - TM_HS_ROTATION_OFFSET_MINUTES;
    int64_t q       = shifted / pm;
    if (shifted % pm != 0 && shifted < 0)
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
    const hs_node *x = a, *y = b;
    return memcmp(x->idx, y->idx, 32);
}

int
tm_hs_hsdir_srv (const tm_consensus * c, const uint8_t ** out,
                 const uint8_t ** other)
{
    int64_t vm, into;
    if (!c || !out)
        return TM_HS_ERR;
    *out = NULL;
    if (other)
        *other = NULL;
    if (!c->has_sr_cur)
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
    vm   = c->valid_after / 60;
    into = vm % (int64_t) TM_HS_PERIOD_MINUTES;
    if (into >= TM_HS_ROTATION_OFFSET_MINUTES)
    {
        *out = c->sr_cur; /* the "-" span: current SRV, current period */
        if (other)
            *other = c->has_sr_prev ? c->sr_prev : NULL;
        return TM_HS_OK;
    }
    *out = c->has_sr_prev ? c->sr_prev
                          : c->sr_cur; /* the "=" span: previous SRV */
    if (other)
        *other = c->sr_cur;
    return TM_HS_OK;
}

int
tm_hs_hsdirs_fetch (const tm_consensus * c, uint64_t period,
                    const uint8_t blinded[32], const uint8_t * sr32,
                    tm_hs_hsdirs * out)
{
    return hsdirs_rank(c, period, blinded, sr32, 0, NULL, out);
}

int
tm_hs_hsdirs_fetch_anon (const tm_consensus * c, uint64_t period,
                         const uint8_t blinded[32], const uint8_t * sr32,
                         tm_hs_hsdirs * out)
{
    return hsdirs_rank(c, period, blinded, sr32, 1, NULL, out);
}

int
tm_hs_hsdirs_fetch_anon_ed (const tm_consensus * c, uint64_t period,
                            const uint8_t blinded[32], const uint8_t * sr32,
                            const uint8_t (*eds)[32], tm_hs_hsdirs *   out)
{
    return hsdirs_rank(c, period, blinded, sr32, 1, eds, out);
}

static int
hsdirs_rank (const tm_consensus * c, uint64_t period, const uint8_t blinded[32],
             const uint8_t * sr32, int anon, const uint8_t (*eds)[32],
             tm_hs_hsdirs * out)
{
    int       rc = TM_HS_ERR, n = 0, chosen = 0, bail = 0;
    hs_node * nodes = NULL;
    /* eds[i] gives the ed25519 identity of consensus relay i, or all zeros
     * when unknown. A consensus at method 38 may carry no id ed25519 lines
     * (docs/torspec/spec/dir-spec/converting-to-ed25519.md; the identity then
     * reaches the client only inside the microdescriptor
     * docs/torspec/spec/dir-spec/computing-microdescriptors.md:312-325), and
     * the client-side engine supplies the table from fetched microdescriptors.
     * eds == NULL keeps the historical rule: the consensus's own has_ed. */
    (void) eds;
    uint8_t srv[32], pl[8], pn[8];
    tm_buf  b;
    tm_buf_init(&b);
    if (!c || !blinded || !out)
    {
        tm_buf_free(&b);
        return TM_HS_ERR;
    }
    do
    {
        memset(out, 0, sizeof *out);
        b64_be(pl, TM_HS_PERIOD_MINUTES);
        b64_be(pn, period);
        if (sr32)
        {
            memcpy(srv, sr32, 32);
        }
        else
        {
            /* [client-disaster]: with no shared random value to match a period
             * against, clients and services generate their own:
             * SHA3_256("shared-random-disaster" | INT_8(period_length) |
             * INT_8(period))
             * (docs/torspec/spec/rend-spec/shared-random.md:22-38) */
            tm_buf_put(&b, TM_HS_SRDISASTER_STRING,
                       sizeof TM_HS_SRDISASTER_STRING - 1);
            tm_buf_put(&b, pl, 8);
            tm_buf_put(&b, pn, 8);
            if (sha3_blob(b.b, b.len, srv))
                break;
            b.len = 0;
        }
        nodes = tm_calloc((c->n + 1) * sizeof *nodes);
        if (!nodes)
            break;
        for (size_t i = 0; i < c->n && !bail; i++)
        {
            /* the HSDir flag is the relay-level statement that this router is a
             * hidden service directory (consensus-formats.md:765; the
             * subprotocol name of the same fact is HSDir=2,
             * subprotocol-versioning.md:47). Relays without an ed25519 identity
             * cannot be indexed and are skipped. */
            if (!tm_cons_flag((tm_consensus *) c, &c->r[i], "HSDir"))
                continue;
            /* [HSDIR]: descriptors live on servers with the HSDir flag AND the
             * HSDir=2 subprotocol (docs/torspec/spec/rend-spec/hsdesc.md:5-8);
             * a consensus whose pr lines say nothing (hsdir_proto 0) is taken
             * at the flag's word. */
            if (c->r[i].hsdir_proto && c->r[i].hsdir_proto < 2)
                continue;
            {
                /* node_identity for the ring: from the eds table when given
                 * (microdescriptor-supplied), else the consensus id line itself
                 * (deriving-keys.md:177: "node_identity is the ed25519 identity
                 * key") */
                const uint8_t * node_id = eds ? eds[i] : c->r[i].ed_pub;
                int             known   = 1;
                if (eds)
                {
                    uint8_t acc = 0;
                    for (int k = 0; k < 32; k++)
                        acc |= node_id[k];
                    known = acc != 0;
                }
                else
                {
                    known = c->r[i].has_ed;
                }
                if (!known)
                    continue; /* cannot place the relay on the ring */
                b.len = 0;
                /* hs_relay_index(node) = SHA3_256("node-idx" | node_identity |
                 * shared_random_value | INT_8(period_num) |
                 * INT_8(period_length))
                 * (docs/torspec/spec/rend-spec/deriving-keys.md:169-174) */
                tm_buf_put(&b, "node-idx", sizeof "node-idx" - 1);
                tm_buf_put(&b, node_id, 32);
                tm_buf_put(&b, srv, 32);
                tm_buf_put(&b, pn, 8);
                tm_buf_put(&b, pl, 8);
                if (sha3_blob(b.b, b.len, nodes[n].idx))
                {
                    bail = 1;
                    break;
                }
                nodes[n].relay = (int) i;
                n++;
            }
        }
        if (bail)
            break;
        if (!n)
        {
            rc = TM_HS_OK; /* no HSDir relays at all: the caller reports failure
                            */
            break;
        }
        qsort(nodes, (size_t) n, sizeof *nodes, node_cmp);
        /* replicas in order; within a replica the nodes whose indices
         * immediately follow hs_service_index(replicanum); relays already
         * chosen for a lower-numbered replica are skipped over
         * (docs/torspec/spec/rend-spec/deriving-keys.md:151-158,180-192) */
        for (int rep = 1;
             rep <= TM_HS_N_REPLICAS && chosen < TM_HS_HSDIRS_MAX && !bail;
             rep++)
        {
            uint8_t sidx[32], rn[8];
            int     pos = -1, got = 0;
            b64_be(rn, (uint64_t) rep);
            b.len = 0;
            tm_buf_put(&b, "store-at-idx", sizeof "store-at-idx" - 1);
            tm_buf_put(&b, blinded, 32);
            tm_buf_put(&b, rn, 8);
            tm_buf_put(&b, pl, 8);
            tm_buf_put(&b, pn, 8);
            if (sha3_blob(b.b, b.len, sidx))
            {
                bail = 1;
                break;
            }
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
                int j = (pos + k) % n, dup = 0;
                for (int s = 0; s < chosen; s++)
                    if (out->idx[s] == nodes[j].relay)
                        dup = 1;
                if (dup)
                    continue;
                out->idx[chosen]     = nodes[j].relay;
                out->replica[chosen] = rep;
                chosen++;
                got++;
                if (chosen >= TM_HS_HSDIRS_MAX)
                    break;
            }
        }
        if (bail)
            break;
        /* then, as the lookup-robustness allowance of [FETCHUPLOADDESC]
         * permits, the remaining HSDir-flagged relays in ring order
         * (docs/torspec/spec/rend-spec/deriving-keys.md:196-246). Only relays
         * that publish a directory port can answer a plain-HTTP directory
         * request at all (consensus-formats.md item:r: "DirPort ... or 0 for
         * 'none'"); over the anonymous BEGIN_DIR route (anon != 0) every HSDir
         * answers, DirPort or not
         * (docs/torspec/spec/tor-spec/opening-streams.md#opening-a-directory-stream,
         * PHASE B). */
        for (int i = 0; i < n && chosen < TM_HS_HSDIRS_MAX; i++)
        {
            int dup = 0;
            if (!anon && !c->r[nodes[i].relay].dirport)
                continue;
            for (int s = 0; s < chosen; s++)
                if (out->idx[s] == nodes[i].relay)
                    dup = 1;
            if (dup)
                continue;
            out->idx[chosen]     = nodes[i].relay;
            out->replica[chosen] = 0;
            chosen++;
        }
        if (eds)
        {
            /* relays whose identity no microdescriptor was available for: keep
             * them in the anonymous fallback sweep, unranked (they may still
             * hold a copy; a 404 costs one dedicated three-hop BEGIN_DIR
             * circuit - ADR-012 decision 1) */
            for (size_t i = 0; i < c->n && chosen < TM_HS_HSDIRS_MAX; i++)
            {
                uint8_t acc = 0;
                int     dup = 0;
                if (!tm_cons_flag((tm_consensus *) c, &c->r[i], "HSDir"))
                    continue;
                if (c->r[i].hsdir_proto && c->r[i].hsdir_proto < 2)
                    continue;
                for (int k = 0; k < 32; k++)
                    acc |= eds[i][k];
                if (acc)
                    continue; /* already in the ranked pool */
                for (int s2 = 0; s2 < chosen; s2++)
                    if (out->idx[s2] == (int) i)
                        dup = 1;
                if (dup)
                    continue;
                out->idx[chosen]     = (int) i;
                out->replica[chosen] = 0;
                chosen++;
            }
        }
        out->n = chosen;
        rc     = TM_HS_OK;
    } while (0);
    free(nodes);
    tm_buf_free(&b);
    return rc;
}

/* --- URL and fetch ------------------------------------------------------- */

int
tm_hs_url (const uint8_t blinded[32], char * url, size_t cap)
{
    /* download with an HTTP GET of /tor/hs/<version>/<z>, z the base64 of the
     * blinded public key and version "3"; the legacy ".z" suffix is explicitly
     * not supported for these URLs
     * (docs/torspec/spec/rend-spec/deriving-keys.md:429-437) */
    char * b  = tm_b64_enc(blinded, 32);
    int    rc = TM_HS_ERR;
    if (!b)
        return TM_HS_ERR;
    if (snprintf(url, cap, TOR_DIR_HS3_PREFIX "%s", b) < (int) cap)
        rc = TM_HS_OK;
    free(b);
    return rc;
}

int
tm_hs_fetch (const char * onion_address, tm_bootstrap * boot, tm_buf * out_desc,
             int timeout_ms)
{
    uint8_t        pub[32], blinded[32], subcred[32];
    const uint8_t *srp = NULL, *sralt = NULL;
    uint64_t       tp;
    int64_t        deadline;
    int            tries = 0;
    tm_hs_hsdirs   cand;
    if (!onion_address || !boot || !out_desc)
        return TM_HS_ERR;
    /* [addr-validation] comes first: a client MUST validate the address before
     * it fetches a descriptor, and MUST refuse otherwise
     * (docs/torspec/spec/rend-spec/deriving-keys.md:450-454) */
    if (tm_hs32_decode(onion_address, pub) != TM_HS_OK)
        return TM_HS_ERR;
    if (!boot->loaded || boot->cons.n == 0)
        return TM_HS_ERR;
    deadline =
        tm_mono_ms() + (timeout_ms > 0 ? timeout_ms : HS_FETCH_BUDGET_MS);
    /* time values are consensus values, never the system clock
     * (docs/torspec/spec/rend-spec/deriving-keys.md:132-134,200-206) */
    tp = tm_hs_period_of_time(boot->cons.valid_after, TM_HS_PERIOD_MINUTES);
    if (tm_hs_hsdir_srv(&boot->cons, &srp, &sralt) != TM_HS_OK)
        return TM_HS_ERR;
    /* Phase A asks directories over their plain HTTP directory port; a relay
     * without one cannot answer (consensus-formats.md item:r), and the great
     * majority of today's HSDirs publish none. The anonymous BEGIN_DIR circuit
     * route that [urls] prescribes is PHASE B. */
    {
        int reachable = 0;
        for (size_t i = 0; i < boot->cons.n; i++)
            if (tm_cons_flag(&boot->cons, &boot->cons.r[i], "HSDir") &&
                boot->cons.r[i].dirport)
                reachable++;
        if (!reachable)
        {
            tm_log(TM_LOG_W,
                   "no HSDir with a directory port in this consensus");
            return TM_HS_ERR;
        }
    }
    /* [CLIENTFETCH]/[OVERLAPPING-DESCS]: the current period; the neighbouring
     * periods only as a fallback, because services publish two overlapping
     * descriptors so a consensus or clock a period apart can still hit
     * (docs/torspec/spec/rend-spec/deriving-keys.md:108-123,236-246) */
    for (int phase = 0; phase < 4; phase++)
    {
        const uint8_t * sr  = (phase == 1 && sralt) ? sralt : srp;
        uint64_t        per = (phase == 0 || phase == 1)
                                  ? tp
                                  : (phase == 2 ? (tp ? tp - 1 : 0) : tp + 1);
        int             br;
        if (phase == 2 && tp == 0)
            continue;
        br = tm_hs_blind_len(pub, per, TM_HS_PERIOD_MINUTES, blinded, subcred);
        if (br == TM_HS_ERR_NOBLIND)
            return TM_HS_ERR_NOBLIND; /* never guess */
        if (br != TM_HS_OK)
            return TM_HS_ERR;
        if (tm_hs_hsdirs_fetch(&boot->cons, per, blinded, sr, &cand) !=
            TM_HS_OK)
            return TM_HS_ERR;
        for (int i = 0; i < cand.n && tries < TM_HS_TRIES_MAX; i++)
        {
            const tm_cons_relay * r = &boot->cons.r[cand.idx[i]];
            tm_buf                body;
            char                  url[96];
            int                   status = 0, left;
            if (!r->dirport)
                continue; /* nothing to ask on: DirPort is 0 */
            if (tm_hs_url(blinded, url, sizeof url) != TM_HS_OK)
                return TM_HS_ERR;
            left = (int) (deadline - tm_mono_ms());
            if (left < HS_FETCH_MIN_LEFT_MS)
                return TM_HS_ERR;
            if (left > HS_FETCH_ATTEMPT_MS)
                left = HS_FETCH_ATTEMPT_MS;
            tries++;
            tm_buf_init(&body);
            /* plain HTTP on the directory port, exactly as the microdescriptor
             * fetch does (docs/torspec/spec/dir-spec/general-use-http-urls.md,
             * dir-spec/client-operation.md#download-ns; HTTP 1.0 minimum per
             * dir-spec/standards-compliance.md:5) */
            if (tm_http_get(r->address, r->dirport, url, &body, &status,
                            left) == 0 &&
                status == 200 && hs_desc_served_ok(&body, blinded) == TM_HS_OK)
            {
                tm_buf_put(out_desc, body.b, body.len);
                tm_buf_free(&body);
                return TM_HS_OK;
            }
            tm_buf_free(&body);
            /* 404 means "not here; ask another directory"
             * (dir-spec/client-operation.md,
             * dir-spec/standards-compliance.md:169) */
            if (tm_mono_ms() + HS_FETCH_MIN_LEFT_MS > deadline)
                return TM_HS_ERR;
        }
    }
    return TM_HS_ERR;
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
     * same order tm_hs_fetch uses for the HTTP path
     * (docs/torspec/spec/rend-spec/deriving-keys.md:108-123,236-246):
     * phase 0 = current period + current SRV, phase 1 = current period +
     * neighbour SRV (when one exists), phase 2 = previous period, phase 3 =
     * next period. Time values come from the consensus, never the clock
     * (deriving-keys.md:132-134). Candidates keep the [WHERE-HSDESC] ring
     * ranking but with the DirPort filter lifted: every fetch here goes over
     * a BEGIN_DIR circuit (deriving-keys.md:434-435, PHASE B). */
    uint8_t         pub[32];
    const uint8_t * srp = NULL, *sralt = NULL;
    const uint8_t * sr;
    uint64_t        tp, per;
    int             br;
    if (!boot || !onion_address || !blinded || !subcred || !out)
        return TM_HS_ERR;
    if (phase < 0 || phase > 3)
        return TM_HS_ERR;
    if (tm_hs32_decode(onion_address, pub) != TM_HS_OK)
        return TM_HS_ERR;
    if (!boot->loaded || boot->cons.n == 0)
        return TM_HS_ERR;
    tp = tm_hs_period_of_time(boot->cons.valid_after, TM_HS_PERIOD_MINUTES);
    if (tm_hs_hsdir_srv(&boot->cons, &srp, &sralt) != TM_HS_OK)
        return TM_HS_ERR;
    sr  = (phase == 1 && sralt) ? sralt : srp;
    per = (phase == 0 || phase == 1)
              ? tp
              : (phase == 2 ? (tp ? tp - 1 : 0) : tp + 1);
    if (phase == 2 && tp == 0)
        return TM_HS_ERR; /* nothing before the first period */
    br = tm_hs_blind_len(pub, per, TM_HS_PERIOD_MINUTES, blinded, subcred);
    if (br != TM_HS_OK)
        return br;
    if (tm_hs_hsdirs_fetch_anon_ed(&boot->cons, per, blinded, sr, eds, out) !=
        TM_HS_OK)
        return TM_HS_ERR;
    if (period_out)
        *period_out = per;
    return TM_HS_OK;
}

/* --- outer descriptor ([DESC-OUTER]) -------------------------------------- */

static int
pem_object (const uint8_t * doc, size_t len, const uint8_t * from,
            const char * label, const uint8_t ** out_raw, size_t * out_len)
{
    char           head[64];
    const uint8_t *p, *end = doc + len, *s, *e;
    if (from > end)
        return TM_HS_ERR;
    snprintf(head, sizeof head, "-----BEGIN %s-----", label);
    p = (const uint8_t *) tm_memmem(from, (size_t) (end - from), head,
                                    strlen(head));
    if (!p)
        return TM_HS_ERR;
    s = p + strlen(head);
    while (s < end && (*s == '\r' || *s == '\n'))
        s++;
    snprintf(head, sizeof head, "-----END %s-----", label);
    e = (const uint8_t *) tm_memmem(s, (size_t) (end - s), head, strlen(head));
    if (!e)
        return TM_HS_ERR; /* begin and end lines name the same keyword
                            (docs/torspec/spec/dir-spec/netdoc.md:118) */
    *out_raw = s;
    *out_len = (size_t) (e - s);
    return TM_HS_OK;
}

static const uint8_t *
line_arg (const uint8_t * line, size_t llen, size_t skip, size_t * alen)
{
    size_t i = skip, j;
    while (i < llen && (line[i] == ' ' || line[i] == '\t'))
        i++;
    j = i;
    while (j < llen && line[j] != ' ' && line[j] != '\t' && line[j] != '\r' &&
           line[j] != '\n')
        j++;
    *alen = j - i;
    return j > i ? line + i : NULL;
}

/* the line after the Object that begins at *from */
static const uint8_t *
skip_object (const uint8_t * doc, size_t len, const uint8_t * raw,
             size_t rawlen, const char * label)
{
    /* step over the closing "-----END <label>-----" line (netdoc.md:69-71) */
    const uint8_t *q = raw + rawlen, *end = doc + len;
    (void) label;
    while (q < end && *q != '\n')
        q++;
    return q < end ? q + 1 : end;
}

int
tm_hs_desc_parse_outer (const uint8_t * doc, size_t len, tm_hs_desc * out)
{
    const uint8_t *p, *end;
    size_t         llen     = 0;
    int            saw_cert = 0, saw_rev = 0, saw_super = 0, saw_sig = 0;
    if (!doc || !out)
        return TM_HS_ERR;
    memset(out, 0, sizeof *out);
    out->doc     = doc;
    out->doc_len = len;
    p            = doc;
    end          = doc + len;
    while (p < end && (*p == '\r' || *p == '\n'))
        p++;
    /* "hs-descriptor" SP version-number NL, at start exactly once; "Current
     * version is 3" (docs/torspec/spec/rend-spec/hsdesc-outer.md:8-14) */
    {
        size_t          al = 0;
        const uint8_t * a;
        char            tmp[24];
        if ((size_t) (end - p) < sizeof TOR_HS_KEYWORD ||
            memcmp(p, TOR_HS_KEYWORD, sizeof TOR_HS_KEYWORD - 1))
            return TM_HS_ERR;
        a = line_arg(p, (size_t) (end - p), sizeof TOR_HS_KEYWORD - 1, &al);
        if (!a || al >= sizeof tmp)
            return TM_HS_ERR;
        memcpy(tmp, a, al);
        tmp[al]      = 0;
        out->version = strtoull(tmp, NULL, 10);
        if (out->version != TM_HS_VERSION)
            return TM_HS_ERR;
    }
    while (p < end)
    {
        const char * nl = (const char *) memchr(p, '\n', (size_t) (end - p));
        size_t       ll = nl ? (size_t) (nl - p) : (size_t) (end - p);
        llen            = ll + (size_t) ((p + ll) < end ? 1 : 0);
        if (ll >= sizeof TOR_HS_LIFETIME - 1 &&
            !memcmp(p, TOR_HS_LIFETIME, sizeof TOR_HS_LIFETIME - 1))
        {
            /* "descriptor-lifetime" SP LifetimeMinutes NL, exactly once, and
             * LifetimeMinutes is between 30 and 720
             * (docs/torspec/spec/rend-spec/hsdesc-outer.md:16-25) */
            size_t          al = 0;
            const uint8_t * a =
                line_arg(p, llen, sizeof TOR_HS_LIFETIME - 1, &al);
            char tmp[24];
            if (!a || al >= sizeof tmp)
                return TM_HS_ERR;
            memcpy(tmp, a, al);
            tmp[al]               = 0;
            out->lifetime_minutes = strtoull(tmp, NULL, 10);
            if (out->lifetime_minutes < TM_HS_LIFETIME_MIN ||
                out->lifetime_minutes > TM_HS_LIFETIME_MAX)
                return TM_HS_ERR;
            p += llen;
            continue;
        }
        if (ll >= sizeof TOR_HS_CERT - 1 &&
            !memcmp(p, TOR_HS_CERT, sizeof TOR_HS_CERT - 1))
        {
            /* "descriptor-signing-key-cert" NL certificate NL, exactly once
             * (docs/torspec/spec/rend-spec/hsdesc-outer.md:30-38) */
            tm_buf          der;
            tm_torcert      tc;
            const uint8_t * after  = p + llen;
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
                tm_torcert_parse(der.b, der.len, &tc))
            {
                tm_buf_free(&der);
                return TM_HS_ERR;
            }
            memcpy(out->signing_pub, tc.certified, 32); /* KP_hs_desc_sign */
            out->has_signing_pub = 1;
            if (tc.has_ext_ed_key)
            {
                memcpy(out->cert_blinded, tc.ext_ed_key, 32);
                out->has_cert_blinded = 1;
            }
            free((void *) out->cert_der);
            out->cert_der =
                der.b; /* owned by the tm_hs_desc; tm_hs_desc_free() */
            out->cert_der_len = der.len;
            saw_cert          = 1;
            p = skip_object(doc, len, raw, rawlen, "ED25519 CERT");
            continue;
        }
        if (ll >= sizeof TOR_HS_REV - 1 &&
            !memcmp(p, TOR_HS_REV, sizeof TOR_HS_REV - 1))
        {
            size_t          al = 0;
            const uint8_t * a  = line_arg(p, llen, sizeof TOR_HS_REV - 1, &al);
            char            tmp[24];
            if (!a || al >= sizeof tmp)
                return TM_HS_ERR;
            memcpy(tmp, a, al);
            tmp[al] = 0;
            /* "Implementations MUST be able to parse 64-bit values for these
             * counters" (docs/torspec/spec/rend-spec/hsdesc-outer.md:42-56) */
            out->revision_counter = strtoull(tmp, NULL, 10);
            saw_rev               = 1;
            p += llen;
            continue;
        }
        if (ll >= sizeof TOR_HS_SUPER - 1 &&
            !memcmp(p, TOR_HS_SUPER, sizeof TOR_HS_SUPER - 1))
        {
            /* "superencrypted" NL encrypted-string, exactly once; the blob is
             * base64 inside BEGIN/END MESSAGE armor (hsdesc-outer.md:60-68).
             * PHASE B decrypts; we keep the served bytes only. */
            const uint8_t * raw    = NULL;
            size_t          rawlen = 0;
            if (saw_super)
                return TM_HS_ERR;
            if (p + llen > end ||
                pem_object(doc, len, p + llen, "MESSAGE", &raw, &rawlen))
                return TM_HS_ERR;
            out->superenc     = raw;
            out->superenc_len = rawlen;
            saw_super         = 1;
            p                 = skip_object(doc, len, raw, rawlen, "MESSAGE");
            continue;
        }
        if (ll >= sizeof TOR_HS_SIG - 1 &&
            !memcmp(p, TOR_HS_SIG, sizeof TOR_HS_SIG - 1) &&
            (ll == sizeof TOR_HS_SIG - 1 || p[sizeof TOR_HS_SIG - 1] == ' '))
        {
            /* "signature" SP signature NL, exactly once, at end
             * (docs/torspec/spec/rend-spec/hsdesc-outer.md:71-73). The payload
             * is base64 either on the line or in a SIGNATURE Object; an
             * "ed25519" key-type argument is accepted but not required, since
             * the page spells neither. */
            size_t          al = 0;
            const uint8_t * a  = line_arg(p, llen, sizeof TOR_HS_SIG - 1, &al);
            if (saw_sig)
                return TM_HS_ERR;
            /* "A signature of all previous fields": the covered bytes stop at
             * the start of this line
             * (docs/torspec/spec/rend-spec/hsdesc-outer.md:75) */
            out->signed_prefix_len = (size_t) (p - doc);
            if (a && al >= 7 && !memcmp(a, "ed25519", 7))
            {
                out->sig_type_ed25519 = 1;
                a = line_arg(p, llen, sizeof TOR_HS_SIG - 1 + 8, &al);
            }
            if (a && al)
            {
                out->sig     = a;
                out->sig_len = al;
            }
            else
            {
                const uint8_t * raw    = NULL;
                size_t          rawlen = 0;
                if (p + llen > end ||
                    pem_object(doc, len, p + llen, "SIGNATURE", &raw, &rawlen))
                    return TM_HS_ERR;
                out->sig     = raw;
                out->sig_len = rawlen;
                p            = skip_object(doc, len, raw, rawlen, "SIGNATURE");
                saw_sig      = 1;
                continue;
            }
            saw_sig = 1;
            p += llen;
            continue;
        }
        p += llen; /* unknown item: ignore it (dir-spec/netdoc.md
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
tm_hs_desc_free (tm_hs_desc * d)
{
    if (!d)
        return;
    free((void *) d->cert_der);
    memset(d, 0, sizeof *d);
}

int
tm_hs_desc_check_cert (const tm_hs_desc * d, const uint8_t blinded32[32])
{
    tm_torcert tc;
    if (!d || !blinded32 || !d->cert_der)
        return TM_HS_ERR;
    /* The certificate cross-certifies the short-term descriptor signing key
     * with the blinded public key; the type must be [08] and the blinded
     * public key must be present as the signing-key extension
     * (docs/torspec/spec/rend-spec/hsdesc-outer.md:34-38,
     * docs/torspec/spec/cert-spec.md:186) */
    if (d->cert_der_len < TOR_CERT_MIN_DER ||
        tm_torcert_parse(d->cert_der, d->cert_der_len, &tc))
        return TM_HS_ERR;
    if (tc.cert_type != TM_CERTTYPE_BLINDED_ID_V_SIGNING)
        return TM_HS_ERR;
    if (tm_torcert_verify(d->cert_der, d->cert_der_len, blinded32))
        return TM_HS_ERR;
    if (tc.has_ext_ed_key && memcmp(tc.ext_ed_key, blinded32, 32))
        return TM_HS_ERR;
    return TM_HS_OK;
}

int
tm_hs_desc_verify_sig (const tm_hs_desc * d)
{
    int    rc = TM_HS_ERR;
    tm_buf msg, sig;
    if (!d || !d->has_signing_pub || !d->sig)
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
        if (tm_buf_put(&msg, d->doc, d->signed_prefix_len))
            break;
        if (tm_b64_dec((const char *) d->sig, d->sig_len, &sig) ||
            sig.len != TM_ED_SIG_LEN)
            break;
        if (tm_ed25519_verify(d->signing_pub, msg.b, msg.len, sig.b) == 0)
            rc = TM_HS_OK;
    } while (0);
    tm_buf_free(&msg);
    tm_buf_free(&sig);
    return rc;
}

static int
hs_desc_served_ok (const tm_buf * body, const uint8_t blinded[32])
{
    tm_hs_desc d;
    int        rc;
    if (body->len > TM_HS_DESC_MAX)
        return TM_HS_ERR; /* 50k accept cap,
                            hsdesc-outer.md:82-83 */
    if (tm_hs_desc_parse_outer(body->b, body->len, &d) != TM_HS_OK)
        return TM_HS_ERR;
    rc = tm_hs_desc_check_cert(&d, blinded);
    if (rc == TM_HS_OK)
    {
        rc = tm_hs_desc_verify_sig(&d);
        if (rc != TM_HS_OK)
            /* the certificate bound this document to the service, but the
             * trailing signature did not verify under the reading of
             * hsdesc-outer.md:75-79 implemented here: reported, never ignored
             */
            tm_log(TM_LOG_W, "descriptor signature did not verify");
    }
    tm_hs_desc_free(&d);
    return rc;
}
