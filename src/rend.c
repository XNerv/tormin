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
#include "tormin/rend.h"
#include "tormin/bootstrap.h"
#include "tormin/cert.h"
#include "tormin/crypto.h"
#include "tormin/dirhttp.h"
#include "tormin/proto.h"
#include <openssl/bn.h>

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

/* p = 2^255 - 19, and l, the prime order the appendix assumes of B
 * (docs/torspec/spec/rend-spec/keyblinding-scheme.md:57) */
#define FP_HEX "7fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffed"
#define FL_HEX "1000000000000000000000000000000014def9dea2f79cd65812631a5cf5d3ed"

typedef struct {
    BIGNUM *x, *y, *z, *t; /* extended twisted-Edwards coordinates */
} tm_ge;

typedef struct {
    BN_CTX *ctx;
    BIGNUM *p, *d, *d2, *one, *zero, *two, *sqm1, *l;
} tm_curve;

static void b64_be(uint8_t out8[8], uint64_t v);
static int sha3_blob(const uint8_t *p, size_t n, uint8_t out[32]);
static int cv_init(tm_curve *cv);
static void cv_free(tm_curve *cv);
static int ge_alloc(tm_ge *g);
static void ge_free(tm_ge *g);
static void ge_copy(const tm_ge *srcg, tm_ge *dst);
static void ge_identity(tm_curve *cv, tm_ge *g);
static int ge_add(tm_curve *cv, const tm_ge *p, const tm_ge *q, tm_ge *r);
static int ge_scalarmult(tm_curve *cv, const tm_ge *p, const BIGNUM *k, tm_ge *r);
static int ge_decode(tm_curve *cv, const uint8_t in32[32], tm_ge *g);
static int ge_encode(tm_curve *cv, const tm_ge *g, uint8_t out32[32]);
static int ge_is_identity(tm_curve *cv, const tm_ge *g, int *out);
static int hs_checksum(const uint8_t pubkey32[32], uint8_t out2[2]);
static int hs_payload_verify(const uint8_t raw[35], uint8_t pubkey32[32]);
static int hs_desc_served_ok(const tm_buf *body, const uint8_t blinded[32]);
static int hsdirs_rank(const tm_consensus *c, uint64_t period, const uint8_t blinded[32],
                       const uint8_t *sr32, int anon, const uint8_t (*eds)[32],
                       tm_hs_hsdirs *out);
static int pem_object(const uint8_t *doc, size_t len, const uint8_t *from, const char *label,
                      const uint8_t **out_raw, size_t *out_len);
static const uint8_t *line_arg(const uint8_t *line, size_t llen, size_t skip, size_t *alen);

/* --- addresses --------------------------------------------------------- */

static int b32_val(char c) {
    if (c >= 'a' && c <= 'z') return c - 'a';
    if (c >= 'A' && c <= 'Z') return c - 'A';
    if (c >= '2' && c <= '7') return 26 + (c - '2');
    return -1;
}

/* the i-th 5-bit group of a big-endian bit string */
static unsigned b5_at(const uint8_t *b, size_t i) {
    size_t bit = i * 5;
    unsigned v = 0;
    for (size_t k = 0; k < 5; k++) {
        size_t pos = bit + k;
        v = (v << 1) | (unsigned)((b[pos / 8] >> (7 - (pos % 8))) & 1u);
    }
    return v;
}

static void b5_put(uint8_t *b, size_t i, unsigned v) {
    size_t bit = i * 5;
    for (size_t k = 0; k < 5; k++) {
        size_t pos = bit + k;
        unsigned bitv = (unsigned)((v >> (4 - k)) & 1u);
        unsigned mask = 1u << (7 - (pos % 8));
        b[pos / 8] = (uint8_t)(((unsigned)b[pos / 8] & ~mask) | (bitv << (7 - (pos % 8))));
    }
}

static int hs_checksum(const uint8_t pubkey32[32], uint8_t out2[2]) {
    /* CHECKSUM = SHA3_256(".onion checksum" | PUBKEY | VERSION)[:2]
     * (docs/torspec/spec/rend-spec/encoding-onion-addresses.md:11,16-17) */
    uint8_t buf[33], dig[32];
    memcpy(buf, pubkey32, 32);
    buf[32] = (uint8_t)TM_HS_VERSION;
    {
        tm_md *h = tm_md_new_sha3_256();
        if (!h) return TM_HS_ERR;
        if (tm_md_update(h, TM_HS_CHECKSUM_PREFIX, sizeof TM_HS_CHECKSUM_PREFIX - 1) ||
            tm_md_update(h, buf, sizeof buf) || tm_md_final(h, dig, sizeof dig)) {
            tm_md_free(h);
            return TM_HS_ERR;
        }
        tm_md_free(h);
    }
    out2[0] = dig[0];
    out2[1] = dig[1];
    return TM_HS_OK;
}

int tm_hs32_encode(const uint8_t pubkey32[32], char *out57) {
    uint8_t raw[35];
    if (!pubkey32 || !out57) return TM_HS_ERR;
    memcpy(raw, pubkey32, 32);
    if (hs_checksum(pubkey32, raw + 32)) return TM_HS_ERR;
    raw[34] = (uint8_t)TM_HS_VERSION;
    for (size_t i = 0; i < TM_HS_B32_LEN; i++)
        out57[i] = B32[b5_at(raw, i)];
    out57[TM_HS_B32_LEN] = 0;
    return TM_HS_OK;
}

static int hs_payload_verify(const uint8_t raw[35], uint8_t pubkey32[32]) {
    uint8_t sum[2];
    if (raw[34] != (uint8_t)TM_HS_VERSION) return TM_HS_ERR;
    if (hs_checksum(raw, sum)) return TM_HS_ERR;
    if (sum[0] != raw[32] || sum[1] != raw[33]) return TM_HS_ERR;
    memcpy(pubkey32, raw, 32);
    /* [addr-validation]: the client MUST validate before it fetches, and the
     * torsion component is part of that validation
     * (docs/torspec/spec/rend-spec/deriving-keys.md:450-468) */
    if (tm_hs_no_torsion(pubkey32) != 1) return TM_HS_ERR;
    return TM_HS_OK;
}

int tm_hs32_decode(const char *onion56, uint8_t pubkey32[32]) {
    uint8_t raw[35];
    size_t n;
    if (!onion56 || !pubkey32) return TM_HS_ERR;
    n = strlen(onion56);
    if (n == TM_HS_B32_LEN + (sizeof TM_HS_ONION_SUFFIX - 1) &&
        !memcmp(onion56 + TM_HS_B32_LEN, TM_HS_ONION_SUFFIX, sizeof TM_HS_ONION_SUFFIX - 1))
        n = TM_HS_B32_LEN;                    /* the ".onion" label carries no bits */
    if (n != TM_HS_B32_LEN) return TM_HS_ERR; /* 56 chars = 35 bytes, unpadded */
    memset(raw, 0, sizeof raw);
    for (size_t i = 0; i < TM_HS_B32_LEN; i++) {
        int v = b32_val(onion56[i]);
        if (v < 0) return TM_HS_ERR;
        b5_put(raw, i, (unsigned)v);
    }
    return hs_payload_verify(raw, pubkey32);
}

/* --- ed25519 curve arithmetic ------------------------------------------- */
/* Field arithmetic runs on OpenSSL bignums; group elements are extended
 * twisted-Edwards quadruples with a = -1 and the complete hwcd-3 law, so one
 * routine serves both addition and doubling. Constant-time is not required:
 * the scalar is the public period hash and the point is a public key
 * (docs/torspec/spec/rend-spec/keyblinding-scheme.md:44-47,84). */

static int cv_init(tm_curve *cv) {
    int ok = 1;
    memset(cv, 0, sizeof *cv);
    cv->ctx = BN_CTX_new();
    cv->p = BN_new();
    cv->d = BN_new();
    cv->d2 = BN_new();
    cv->one = BN_new();
    cv->zero = BN_new();
    cv->two = BN_new();
    cv->sqm1 = BN_new();
    cv->l = BN_new();
    if (!cv->ctx || !cv->p || !cv->d || !cv->d2 || !cv->one || !cv->zero || !cv->two ||
        !cv->sqm1 || !cv->l) {
        cv_free(cv);
        return TM_HS_ERR;
    }
    ok = ok && BN_hex2bn(&cv->p, FP_HEX) && BN_hex2bn(&cv->l, FL_HEX);
    ok = ok && BN_one(cv->one) && BN_set_word(cv->zero, 0) && BN_set_word(cv->two, 2);
    if (ok) {
        /* d = -121665 / 121666 mod p */
        BIGNUM *a = BN_new(), *b = BN_new(), *inv = BN_new(), *neg = BN_new();
        ok = a && b && inv && neg;
        if (ok) ok = BN_set_word(a, 121665) && BN_set_word(b, 121666);
        if (ok) ok = BN_mod_inverse(inv, b, cv->p, cv->ctx) != NULL;
        if (ok) ok = BN_mod_mul(cv->d, a, inv, cv->p, cv->ctx);
        if (ok) ok = BN_sub(neg, cv->zero, cv->d) && BN_nnmod(cv->d, neg, cv->p, cv->ctx);
        BN_free(a);
        BN_free(b);
        BN_free(inv);
        BN_free(neg);
    }
    if (ok) ok = BN_mod_add(cv->d2, cv->d, cv->d, cv->p, cv->ctx);
    if (ok) {
        /* sqrt(-1) = 2^((p-1)/4) mod p */
        BIGNUM *e = BN_new();
        ok = e != NULL;
        if (ok) ok = BN_copy(e, cv->p) && BN_sub_word(e, 1);
        if (ok) BN_rshift(e, e, 2);
        if (ok) ok = BN_mod_exp(cv->sqm1, cv->two, e, cv->p, cv->ctx);
        BN_free(e);
    }
    if (!ok) {
        cv_free(cv);
        return TM_HS_ERR;
    }
    return TM_HS_OK;
}

static void cv_free(tm_curve *cv) {
    if (cv->ctx) BN_CTX_free(cv->ctx);
    BN_free(cv->p);
    BN_free(cv->d);
    BN_free(cv->d2);
    BN_free(cv->one);
    BN_free(cv->zero);
    BN_free(cv->two);
    BN_free(cv->sqm1);
    BN_free(cv->l);
    memset(cv, 0, sizeof *cv);
}

static int ge_alloc(tm_ge *g) {
    memset(g, 0, sizeof *g);
    g->x = BN_new();
    g->y = BN_new();
    g->z = BN_new();
    g->t = BN_new();
    return g->x && g->y && g->z && g->t;
}

static void ge_free(tm_ge *g) {
    BN_free(g->x);
    BN_free(g->y);
    BN_free(g->z);
    BN_free(g->t);
    memset(g, 0, sizeof *g);
}

static void ge_copy(const tm_ge *srcg, tm_ge *dst) {
    BN_copy(dst->x, srcg->x);
    BN_copy(dst->y, srcg->y);
    BN_copy(dst->z, srcg->z);
    BN_copy(dst->t, srcg->t);
}

static void ge_identity(tm_curve *cv, tm_ge *g) {
    BN_copy(g->x, cv->zero);
    BN_copy(g->y, cv->one);
    BN_copy(g->z, cv->one);
    BN_copy(g->t, cv->zero);
}

static int ge_add(tm_curve *cv, const tm_ge *p, const tm_ge *q, tm_ge *r) {
    int ok = -1;
    BIGNUM *A = NULL, *B = NULL, *C = NULL, *D = NULL, *E = NULL, *F = NULL, *G = NULL,
           *H = NULL;
    BN_CTX_start(cv->ctx);
    A = BN_CTX_get(cv->ctx);
    B = BN_CTX_get(cv->ctx);
    C = BN_CTX_get(cv->ctx);
    D = BN_CTX_get(cv->ctx);
    E = BN_CTX_get(cv->ctx);
    F = BN_CTX_get(cv->ctx);
    G = BN_CTX_get(cv->ctx);
    H = BN_CTX_get(cv->ctx);
    if (!H) goto done;
    if (!BN_mod_sub(A, p->y, p->x, cv->p, cv->ctx)) goto done;
    if (!BN_mod_sub(B, q->y, q->x, cv->p, cv->ctx)) goto done;
    if (!BN_mod_mul(A, A, B, cv->p, cv->ctx)) goto done; /* A = (Y1-X1)(Y2-X2) */
    if (!BN_mod_add(B, p->y, p->x, cv->p, cv->ctx)) goto done;
    if (!BN_mod_add(C, q->y, q->x, cv->p, cv->ctx)) goto done;
    if (!BN_mod_mul(B, B, C, cv->p, cv->ctx)) goto done; /* B = (Y1+X1)(Y2+X2) */
    if (!BN_mod_mul(C, p->t, cv->d2, cv->p, cv->ctx)) goto done;
    if (!BN_mod_mul(C, C, q->t, cv->p, cv->ctx)) goto done; /* C = T1*2d*T2 */
    if (!BN_mod_add(D, q->z, q->z, cv->p, cv->ctx)) goto done;
    if (!BN_mod_mul(D, p->z, D, cv->p, cv->ctx)) goto done; /* D = Z1*2*Z2 */
    if (!BN_mod_sub(E, B, A, cv->p, cv->ctx)) goto done;
    if (!BN_mod_sub(F, D, C, cv->p, cv->ctx)) goto done;
    if (!BN_mod_add(G, D, C, cv->p, cv->ctx)) goto done;
    if (!BN_mod_add(H, B, A, cv->p, cv->ctx)) goto done;
    if (!BN_mod_mul(r->x, E, F, cv->p, cv->ctx)) goto done;
    if (!BN_mod_mul(r->y, G, H, cv->p, cv->ctx)) goto done;
    if (!BN_mod_mul(r->t, E, H, cv->p, cv->ctx)) goto done;
    if (!BN_mod_mul(r->z, F, G, cv->p, cv->ctx)) goto done;
    ok = 0;
done:
    BN_CTX_end(cv->ctx);
    return ok;
}

static int ge_scalarmult(tm_curve *cv, const tm_ge *p, const BIGNUM *k, tm_ge *r) {
    int ok = -1;
    tm_ge acc, addend, tmp;
    memset(&acc, 0, sizeof acc);
    memset(&addend, 0, sizeof addend);
    memset(&tmp, 0, sizeof tmp);
    if (!ge_alloc(&acc) || !ge_alloc(&addend) || !ge_alloc(&tmp)) goto done;
    ge_identity(cv, &acc);
    ge_copy(p, &addend);
    for (int i = 0; i < 256; i++) {
        if (BN_is_bit_set(k, i)) {
            if (ge_add(cv, &acc, &addend, &tmp)) goto done;
            ge_copy(&tmp, &acc);
        }
        if (ge_add(cv, &addend, &addend, &tmp)) goto done;
        ge_copy(&tmp, &addend);
    }
    ge_copy(&acc, r);
    ok = 0;
done:
    ge_free(&acc);
    ge_free(&addend);
    ge_free(&tmp);
    return ok;
}

/* decode a 32-byte point: y little-endian, bit 255 = sign of x */
static int ge_decode(tm_curve *cv, const uint8_t in32[32], tm_ge *g) {
    int ok = -1, bad = 0;
    uint8_t le[32];
    unsigned sign;
    BIGNUM *y = BN_new(), *y2 = BN_new(), *u = BN_new(), *v = BN_new(), *x = BN_new();
    BIGNUM *chk = BN_new(), *iv = BN_new(), *e = BN_new(), *negu = BN_new();
    if (!y || !y2 || !u || !v || !x || !chk || !iv || !e || !negu) goto done;
    memcpy(le, in32, 32);
    sign = (unsigned)(le[31] >> 7);
    le[31] = (uint8_t)(le[31] & 0x7f);
    if (!BN_lebin2bn(le, 32, y) || !BN_nnmod(y, y, cv->p, cv->ctx)) goto done;
    if (!BN_mod_sqr(y2, y, cv->p, cv->ctx)) goto done;
    if (!BN_sub(u, y2, cv->one)) goto done; /* u = y^2 - 1 */
    if (!BN_nnmod(u, u, cv->p, cv->ctx)) goto done;
    if (!BN_mod_mul(v, cv->d, y2, cv->p, cv->ctx)) goto done;
    if (!BN_mod_add(v, v, cv->one, cv->p, cv->ctx)) goto done; /* v = d*y^2 + 1 */
    if (BN_is_zero(v)) goto done; /* y = +-1/d^0.5: no point above it */
    if (!BN_mod_inverse(iv, v, cv->p, cv->ctx)) goto done;
    if (!BN_mod_mul(x, u, iv, cv->p, cv->ctx)) goto done; /* x^2 = u/v */
    /* p = 5 mod 8, so a square root is x^((p+3)/8), off by sqrt(-1) at worst */
    if (!BN_copy(e, cv->p)) goto done;
    if (!BN_add_word(e, 3)) goto done;
    if (!BN_rshift(e, e, 3)) goto done;
    if (!BN_mod_exp(x, x, e, cv->p, cv->ctx)) goto done;
    if (!BN_mod_sqr(chk, x, cv->p, cv->ctx)) goto done;
    if (!BN_mod_mul(chk, chk, v, cv->p, cv->ctx)) goto done;
    if (BN_cmp(chk, u) != 0) {
        if (!BN_sub(negu, cv->p, u)) goto done;
        if (BN_cmp(chk, negu) != 0) goto done; /* not a square: not on the curve */
        if (!BN_mod_mul(x, x, cv->sqm1, cv->p, cv->ctx)) goto done;
        if (!BN_mod_sqr(chk, x, cv->p, cv->ctx)) goto done;
        if (!BN_mod_mul(chk, chk, v, cv->p, cv->ctx)) goto done;
        if (BN_cmp(chk, u) != 0) goto done;
    }
    if (BN_is_zero(x) && sign) goto done; /* non-canonical encoding */
    bad = (int)((unsigned)(BN_is_odd(x) ? 1 : 0) != sign);
    if (bad && !BN_sub(x, cv->p, x)) goto done;
    if (!BN_copy(g->x, x)) goto done;
    if (!BN_copy(g->y, y)) goto done;
    if (!BN_copy(g->z, cv->one)) goto done;
    if (!BN_mod_mul(g->t, x, y, cv->p, cv->ctx)) goto done;
    ok = 0;
done:
    BN_free(y);
    BN_free(y2);
    BN_free(u);
    BN_free(v);
    BN_free(x);
    BN_free(chk);
    BN_free(iv);
    BN_free(e);
    BN_free(negu);
    return ok;
}

static int ge_encode(tm_curve *cv, const tm_ge *g, uint8_t out32[32]) {
    int ok = -1;
    BIGNUM *zi = BN_new(), *x = BN_new(), *y = BN_new();
    uint8_t le[32];
    if (!zi || !x || !y) goto done;
    if (BN_is_zero(g->z)) goto done;
    if (!BN_mod_inverse(zi, g->z, cv->p, cv->ctx)) goto done;
    if (!BN_mod_mul(x, g->x, zi, cv->p, cv->ctx)) goto done;
    if (!BN_mod_mul(y, g->y, zi, cv->p, cv->ctx)) goto done;
    memset(le, 0, sizeof le);
    if (!BN_bn2lebinpad(y, le, 32)) goto done;
    if (BN_is_odd(x)) le[31] = (uint8_t)(le[31] | 0x80);
    memcpy(out32, le, 32);
    ok = 0;
done:
    BN_free(zi);
    BN_free(x);
    BN_free(y);
    return ok;
}

static int ge_is_identity(tm_curve *cv, const tm_ge *g, int *out) {
    int ok = -1;
    BIGNUM *zi = BN_new(), *x = BN_new(), *y = BN_new();
    *out = 0;
    if (!zi || !x || !y) goto done;
    if (!BN_is_zero(g->z)) {
        if (!BN_mod_inverse(zi, g->z, cv->p, cv->ctx)) goto done;
        if (!BN_mod_mul(x, g->x, zi, cv->p, cv->ctx)) goto done;
        if (!BN_mod_mul(y, g->y, zi, cv->p, cv->ctx)) goto done;
    } else {
        if (!BN_copy(x, g->x) || !BN_copy(y, g->y)) goto done;
    }
    *out = BN_is_zero(x) && BN_is_one(y);
    ok = 0;
done:
    BN_free(zi);
    BN_free(x);
    BN_free(y);
    return ok;
}

int tm_hs_no_torsion(const uint8_t pubkey[32]) {
    int res = -1, idn = 0;
    tm_curve cv;
    tm_ge p, q;
    memset(&p, 0, sizeof p);
    memset(&q, 0, sizeof q);
    if (cv_init(&cv)) return -1;
    if (!ge_alloc(&p) || !ge_alloc(&q)) goto done;
    if (ge_decode(&cv, pubkey, &p)) goto done;
    /* "multiply it by the ed25519 group order and ensure that the result is
     * the ed25519 identity element"
     * (docs/torspec/spec/rend-spec/deriving-keys.md:466-468) */
    if (ge_scalarmult(&cv, &p, cv.l, &q)) goto done;
    if (ge_is_identity(&cv, &q, &idn)) goto done;
    res = idn ? 1 : 0;
done:
    ge_free(&p);
    ge_free(&q);
    cv_free(&cv);
    return res;
}

/* --- SUBCRED / KEYBLIND -------------------------------------------------- */

static void b64_be(uint8_t out8[8], uint64_t v) {
    /* INT_8: multi-byte integers are big-endian
     * (docs/torspec/spec/intro/conventions.md:48-57) */
    for (int i = 0; i < 8; i++)
        out8[i] = (uint8_t)(v >> (8 * (7 - i)));
}

static int sha3_blob(const uint8_t *p, size_t n, uint8_t out[32]) {
    return tm_sha3_256(p, n, out) ? TM_HS_ERR : TM_HS_OK;
}

int tm_hs_credential(const uint8_t pubkey32[32], uint8_t out32[32]) {
    /* N_hs_cred = SHA3_256("credential" | public-identity-key)
     * (docs/torspec/spec/rend-spec/deriving-keys.md:28-35) */
    tm_buf b;
    int rc;
    tm_buf_init(&b);
    tm_buf_put(&b, TM_HS_CRED_STRING, sizeof TM_HS_CRED_STRING - 1);
    tm_buf_put(&b, pubkey32, 32);
    rc = sha3_blob(b.b, b.len, out32);
    tm_buf_free(&b);
    return rc;
}

int tm_hs_blind_len(const uint8_t pubkey[32], uint64_t period, uint32_t period_minutes,
                    uint8_t blinded_pub[32], uint8_t subcred_out[32]) {
    int rc = TM_HS_ERR, blind_ok = 0;
    uint8_t dig[32], pn[8], pl[8];
    tm_curve cv;
    tm_ge p, q;
    tm_buf b;
    BIGNUM *k = NULL;
    memset(&p, 0, sizeof p);
    memset(&q, 0, sizeof q);
    tm_buf_init(&b);
    if (!pubkey || !blinded_pub) return TM_HS_ERR;
    if (cv_init(&cv)) return TM_HS_ERR_NOBLIND;
    if (!ge_alloc(&p) || !ge_alloc(&q) || !(k = BN_new())) goto done;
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
    if (sha3_blob(b.b, b.len, dig)) goto done;
    /* the ed25519 clamp, verbatim from keyblinding-scheme.md:68-72 */
    dig[0] = (uint8_t)(dig[0] & 248);
    dig[31] = (uint8_t)(dig[31] & 63);
    dig[31] = (uint8_t)(dig[31] | 64);
    if (!BN_lebin2bn(dig, 32, k)) goto done;
    if (ge_decode(&cv, pubkey, &p)) goto done;    /* not a curve point */
    if (ge_scalarmult(&cv, &p, k, &q)) goto done; /* A' = hA (:84) */
    if (ge_encode(&cv, &q, blinded_pub)) goto done;
    blind_ok = 1; /* the KEYBLIND step itself succeeded */
    if (subcred_out) {
        /* N_hs_subcred = SHA3_256("subcredential" | N_hs_cred |
         * blinded-public-key)
         * (docs/torspec/spec/rend-spec/deriving-keys.md:22-26) */
        uint8_t cred[32];
        b.len = 0;
        b.off = 0;
        if (tm_hs_credential(pubkey, cred)) goto done;
        tm_buf_put(&b, TM_HS_SUBCRED_STRING, sizeof TM_HS_SUBCRED_STRING - 1);
        tm_buf_put(&b, cred, 32);
        tm_buf_put(&b, blinded_pub, 32);
        if (sha3_blob(b.b, b.len, subcred_out)) goto done;
    }
    rc = TM_HS_OK;
done:
    if (k) BN_free(k);
    ge_free(&p);
    ge_free(&q);
    cv_free(&cv);
    tm_buf_free(&b);
    /* a failure inside the blinding step itself reports NOBLIND: the caller
     * must degrade rather than ship a document indexed by a wrong key */
    if (rc == TM_HS_ERR && !blind_ok) rc = TM_HS_ERR_NOBLIND;
    return rc;
}

int tm_hs_blind(const uint8_t pubkey[32], uint64_t period, uint8_t blinded_pub[32],
                uint8_t subcred_out[32]) {
    return tm_hs_blind_len(pubkey, period, TM_HS_PERIOD_MINUTES, blinded_pub, subcred_out);
}

/* --- time periods -------------------------------------------------------- */

uint64_t tm_hs_period_of_minutes(int64_t minutes_since_epoch, uint32_t period_minutes) {
    /* "Time periods start at the Unix epoch ... dividing [the minutes since
     * the epoch] by the time period. However ... we subtract a rotation time
     * offset of 12 voting periods ... before dividing"
     * (docs/torspec/spec/rend-spec/deriving-keys.md:73-79) */
    int64_t pm = period_minutes ? (int64_t)period_minutes : TM_HS_PERIOD_MINUTES;
    int64_t shifted = minutes_since_epoch - TM_HS_ROTATION_OFFSET_MINUTES;
    int64_t q = shifted / pm;
    if (shifted % pm != 0 && shifted < 0) q--; /* floor, not truncation */
    return q < 0 ? 0 : (uint64_t)q;
}

uint64_t tm_hs_period_of_time(int64_t unix_seconds, uint32_t period_minutes) {
    return tm_hs_period_of_minutes(unix_seconds / 60, period_minutes);
}

/* --- HSDir selection ----------------------------------------------------- */

typedef struct {
    uint8_t idx[32];
    int relay;
} hs_node;

static int node_cmp(const void *a, const void *b) {
    const hs_node *x = a, *y = b;
    return memcmp(x->idx, y->idx, 32);
}

int tm_hs_hsdir_srv(const tm_consensus *c, const uint8_t **out, const uint8_t **other) {
    int64_t vm, into;
    if (!c || !out) return TM_HS_ERR;
    *out = NULL;
    if (other) *other = NULL;
    if (!c->has_sr_cur) return TM_HS_OK; /* [client-disaster] path */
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
    vm = c->valid_after / 60;
    into = vm % (int64_t)TM_HS_PERIOD_MINUTES;
    if (into >= TM_HS_ROTATION_OFFSET_MINUTES) {
        *out = c->sr_cur; /* the "-" span: current SRV, current period */
        if (other) *other = c->has_sr_prev ? c->sr_prev : NULL;
        return TM_HS_OK;
    }
    *out = c->has_sr_prev ? c->sr_prev : c->sr_cur; /* the "=" span: previous SRV */
    if (other) *other = c->sr_cur;
    return TM_HS_OK;
}

int tm_hs_hsdirs_fetch(const tm_consensus *c, uint64_t period, const uint8_t blinded[32],
                       const uint8_t *sr32, tm_hs_hsdirs *out) {
    return hsdirs_rank(c, period, blinded, sr32, 0, NULL, out);
}

int tm_hs_hsdirs_fetch_anon(const tm_consensus *c, uint64_t period, const uint8_t blinded[32],
                            const uint8_t *sr32, tm_hs_hsdirs *out) {
    return hsdirs_rank(c, period, blinded, sr32, 1, NULL, out);
}

int tm_hs_hsdirs_fetch_anon_ed(const tm_consensus *c, uint64_t period,
                               const uint8_t blinded[32], const uint8_t *sr32,
                               const uint8_t (*eds)[32], tm_hs_hsdirs *out) {
    return hsdirs_rank(c, period, blinded, sr32, 1, eds, out);
}

static int hsdirs_rank(const tm_consensus *c, uint64_t period, const uint8_t blinded[32],
                       const uint8_t *sr32, int anon, const uint8_t (*eds)[32],
                       tm_hs_hsdirs *out) {
    int rc = TM_HS_ERR, n = 0, chosen = 0;
    hs_node *nodes = NULL;
    /* eds[i] gives the ed25519 identity of consensus relay i, or all zeros
     * when unknown. A consensus at method 38 may carry no id ed25519 lines
     * (docs/torspec/spec/dir-spec/converting-to-ed25519.md; the identity then
     * reaches the client only inside the microdescriptor
     * docs/torspec/spec/dir-spec/computing-microdescriptors.md:312-325), and
     * the client-side engine supplies the table from fetched microdescriptors.
     * eds == NULL keeps the historical rule: the consensus's own has_ed. */
    (void)eds;
    uint8_t srv[32], pl[8], pn[8];
    tm_buf b;
    tm_buf_init(&b);
    if (!c || !blinded || !out) {
        tm_buf_free(&b);
        return TM_HS_ERR;
    }
    memset(out, 0, sizeof *out);
    b64_be(pl, TM_HS_PERIOD_MINUTES);
    b64_be(pn, period);
    if (sr32) {
        memcpy(srv, sr32, 32);
    } else {
        /* [client-disaster]: with no shared random value to match a period
         * against, clients and services generate their own:
         * SHA3_256("shared-random-disaster" | INT_8(period_length) |
         * INT_8(period))
         * (docs/torspec/spec/rend-spec/shared-random.md:22-38) */
        tm_buf_put(&b, TM_HS_SRDISASTER_STRING, sizeof TM_HS_SRDISASTER_STRING - 1);
        tm_buf_put(&b, pl, 8);
        tm_buf_put(&b, pn, 8);
        if (sha3_blob(b.b, b.len, srv)) goto done;
        b.len = 0;
    }
    nodes = tm_calloc((c->n + 1) * sizeof *nodes);
    if (!nodes) goto done;
    for (size_t i = 0; i < c->n; i++) {
        /* the HSDir flag is the relay-level statement that this router is a
         * hidden service directory (consensus-formats.md:765; the subprotocol
         * name of the same fact is HSDir=2, subprotocol-versioning.md:47).
         * Relays without an ed25519 identity cannot be indexed and are
         * skipped. */
        if (!tm_cons_flag((tm_consensus *)c, &c->r[i], "HSDir")) continue;
        /* [HSDIR]: descriptors live on servers with the HSDir flag AND the
         * HSDir=2 subprotocol (docs/torspec/spec/rend-spec/hsdesc.md:5-8); a
         * consensus whose pr lines say nothing (hsdir_proto 0) is taken at the
         * flag's word. */
        if (c->r[i].hsdir_proto && c->r[i].hsdir_proto < 2) continue;
        {
            /* node_identity for the ring: from the eds table when given
             * (microdescriptor-supplied), else the consensus id line itself
             * (deriving-keys.md:177: "node_identity is the ed25519 identity
             * key") */
            const uint8_t *node_id = eds ? eds[i] : c->r[i].ed_pub;
            int known = 1;
            if (eds) {
                uint8_t acc = 0;
                for (int k = 0; k < 32; k++)
                    acc |= node_id[k];
                known = acc != 0;
            } else {
                known = c->r[i].has_ed;
            }
            if (!known) continue; /* cannot place the relay on the ring */
            b.len = 0;
            /* hs_relay_index(node) = SHA3_256("node-idx" | node_identity |
             * shared_random_value | INT_8(period_num) | INT_8(period_length))
             * (docs/torspec/spec/rend-spec/deriving-keys.md:169-174) */
            tm_buf_put(&b, "node-idx", sizeof "node-idx" - 1);
            tm_buf_put(&b, node_id, 32);
            tm_buf_put(&b, srv, 32);
            tm_buf_put(&b, pn, 8);
            tm_buf_put(&b, pl, 8);
            if (sha3_blob(b.b, b.len, nodes[n].idx)) goto done;
            nodes[n].relay = (int)i;
            n++;
        }
    }
    if (!n) {
        rc = TM_HS_OK; /* no HSDir relays at all: the caller reports failure */
        goto done;
    }
    qsort(nodes, (size_t)n, sizeof *nodes, node_cmp);
    /* replicas in order; within a replica the nodes whose indices immediately
     * follow hs_service_index(replicanum); relays already chosen for a
     * lower-numbered replica are skipped over
     * (docs/torspec/spec/rend-spec/deriving-keys.md:151-158,180-192) */
    for (int rep = 1; rep <= TM_HS_N_REPLICAS && chosen < TM_HS_HSDIRS_MAX; rep++) {
        uint8_t sidx[32], rn[8];
        int pos = -1, got = 0;
        b64_be(rn, (uint64_t)rep);
        b.len = 0;
        tm_buf_put(&b, "store-at-idx", sizeof "store-at-idx" - 1);
        tm_buf_put(&b, blinded, 32);
        tm_buf_put(&b, rn, 8);
        tm_buf_put(&b, pl, 8);
        tm_buf_put(&b, pn, 8);
        if (sha3_blob(b.b, b.len, sidx)) goto done;
        for (int i = 0; i < n; i++) {
            if (memcmp(nodes[i].idx, sidx, 32) >= 0) {
                pos = i;
                break;
            }
        }
        if (pos < 0) pos = 0; /* the ring wraps past the last index */
        for (int k = 0; k < n && got < TM_HS_SPREAD_FETCH; k++) {
            int j = (pos + k) % n, dup = 0;
            for (int s = 0; s < chosen; s++)
                if (out->idx[s] == nodes[j].relay) dup = 1;
            if (dup) continue;
            out->idx[chosen] = nodes[j].relay;
            out->replica[chosen] = rep;
            chosen++;
            got++;
            if (chosen >= TM_HS_HSDIRS_MAX) break;
        }
    }
    /* then, as the lookup-robustness allowance of [FETCHUPLOADDESC] permits,
     * the remaining HSDir-flagged relays in ring order
     * (docs/torspec/spec/rend-spec/deriving-keys.md:196-246). Only relays that
     * publish a directory port can answer a plain-HTTP directory request at all
     * (consensus-formats.md item:r: "DirPort ... or 0 for 'none'"); over the
     * anonymous BEGIN_DIR route (anon != 0) every HSDir answers, DirPort or
     * not (docs/torspec/spec/tor-spec/opening-streams.md#opening-a-directory-stream,
     * PHASE B). */
    for (int i = 0; i < n && chosen < TM_HS_HSDIRS_MAX; i++) {
        int dup = 0;
        if (!anon && !c->r[nodes[i].relay].dirport) continue;
        for (int s = 0; s < chosen; s++)
            if (out->idx[s] == nodes[i].relay) dup = 1;
        if (dup) continue;
        out->idx[chosen] = nodes[i].relay;
        out->replica[chosen] = 0;
        chosen++;
    }
    if (eds) {
        /* relays whose identity no microdescriptor was available for: keep
         * them in the anonymous fallback sweep, unranked (they may still hold
         * a copy; a 404 costs one one-hop circuit) */
        for (size_t i = 0; i < c->n && chosen < TM_HS_HSDIRS_MAX; i++) {
            uint8_t acc = 0;
            int dup = 0;
            if (!tm_cons_flag((tm_consensus *)c, &c->r[i], "HSDir")) continue;
            if (c->r[i].hsdir_proto && c->r[i].hsdir_proto < 2) continue;
            for (int k = 0; k < 32; k++)
                acc |= eds[i][k];
            if (acc) continue; /* already in the ranked pool */
            for (int s2 = 0; s2 < chosen; s2++)
                if (out->idx[s2] == (int)i) dup = 1;
            if (dup) continue;
            out->idx[chosen] = (int)i;
            out->replica[chosen] = 0;
            chosen++;
        }
    }
    out->n = chosen;
    rc = TM_HS_OK;
done:
    free(nodes);
    tm_buf_free(&b);
    return rc;
}

/* --- URL and fetch ------------------------------------------------------- */

int tm_hs_url(const uint8_t blinded[32], char *url, size_t cap) {
    /* download with an HTTP GET of /tor/hs/<version>/<z>, z the base64 of the
     * blinded public key and version "3"; the legacy ".z" suffix is explicitly
     * not supported for these URLs
     * (docs/torspec/spec/rend-spec/deriving-keys.md:429-437) */
    char *b = tm_b64_enc(blinded, 32);
    int rc = TM_HS_ERR;
    if (!b) return TM_HS_ERR;
    if (snprintf(url, cap, TOR_DIR_HS3_PREFIX "%s", b) < (int)cap) rc = TM_HS_OK;
    free(b);
    return rc;
}

int tm_hs_fetch(const char *onion_address, tm_bootstrap *boot, tm_buf *out_desc,
                int timeout_ms) {
    uint8_t pub[32], blinded[32], subcred[32];
    const uint8_t *srp = NULL, *sralt = NULL;
    uint64_t tp;
    int64_t deadline;
    int tries = 0;
    tm_hs_hsdirs cand;
    if (!onion_address || !boot || !out_desc) return TM_HS_ERR;
    /* [addr-validation] comes first: a client MUST validate the address before
     * it fetches a descriptor, and MUST refuse otherwise
     * (docs/torspec/spec/rend-spec/deriving-keys.md:450-454) */
    if (tm_hs32_decode(onion_address, pub) != TM_HS_OK) return TM_HS_ERR;
    if (!boot->loaded || boot->cons.n == 0) return TM_HS_ERR;
    deadline = tm_mono_ms() + (timeout_ms > 0 ? timeout_ms : HS_FETCH_BUDGET_MS);
    /* time values are consensus values, never the system clock
     * (docs/torspec/spec/rend-spec/deriving-keys.md:132-134,200-206) */
    tp = tm_hs_period_of_time(boot->cons.valid_after, TM_HS_PERIOD_MINUTES);
    if (tm_hs_hsdir_srv(&boot->cons, &srp, &sralt) != TM_HS_OK) return TM_HS_ERR;
    /* Phase A asks directories over their plain HTTP directory port; a relay
     * without one cannot answer (consensus-formats.md item:r), and the great
     * majority of today's HSDirs publish none. The anonymous BEGIN_DIR circuit
     * route that [urls] prescribes is PHASE B. */
    {
        int reachable = 0;
        for (size_t i = 0; i < boot->cons.n; i++)
            if (tm_cons_flag(&boot->cons, &boot->cons.r[i], "HSDir") && boot->cons.r[i].dirport)
                reachable++;
        if (!reachable) {
            tm_log(TM_LOG_W, "no HSDir with a directory port in this consensus");
            return TM_HS_ERR;
        }
    }
    /* [CLIENTFETCH]/[OVERLAPPING-DESCS]: the current period; the neighbouring
     * periods only as a fallback, because services publish two overlapping
     * descriptors so a consensus or clock a period apart can still hit
     * (docs/torspec/spec/rend-spec/deriving-keys.md:108-123,236-246) */
    for (int phase = 0; phase < 4; phase++) {
        const uint8_t *sr = (phase == 1 && sralt) ? sralt : srp;
        uint64_t per =
            (phase == 0 || phase == 1) ? tp : (phase == 2 ? (tp ? tp - 1 : 0) : tp + 1);
        int br;
        if (phase == 2 && tp == 0) continue;
        br = tm_hs_blind_len(pub, per, TM_HS_PERIOD_MINUTES, blinded, subcred);
        if (br == TM_HS_ERR_NOBLIND) return TM_HS_ERR_NOBLIND; /* never guess */
        if (br != TM_HS_OK) return TM_HS_ERR;
        if (tm_hs_hsdirs_fetch(&boot->cons, per, blinded, sr, &cand) != TM_HS_OK)
            return TM_HS_ERR;
        for (int i = 0; i < cand.n && tries < TM_HS_TRIES_MAX; i++) {
            const tm_cons_relay *r = &boot->cons.r[cand.idx[i]];
            tm_buf body;
            char url[96];
            int status = 0, left;
            if (!r->dirport) continue; /* nothing to ask on: DirPort is 0 */
            if (tm_hs_url(blinded, url, sizeof url) != TM_HS_OK) return TM_HS_ERR;
            left = (int)(deadline - tm_mono_ms());
            if (left < HS_FETCH_MIN_LEFT_MS) return TM_HS_ERR;
            if (left > HS_FETCH_ATTEMPT_MS) left = HS_FETCH_ATTEMPT_MS;
            tries++;
            tm_buf_init(&body);
            /* plain HTTP on the directory port, exactly as the microdescriptor
             * fetch does (docs/torspec/spec/dir-spec/general-use-http-urls.md,
             * dir-spec/client-operation.md#download-ns; HTTP 1.0 minimum per
             * dir-spec/standards-compliance.md:5) */
            if (tm_http_get(r->address, r->dirport, url, &body, &status, left) == 0 &&
                status == 200 && hs_desc_served_ok(&body, blinded) == TM_HS_OK) {
                tm_buf_put(out_desc, body.b, body.len);
                tm_buf_free(&body);
                return TM_HS_OK;
            }
            tm_buf_free(&body);
            /* 404 means "not here; ask another directory"
             * (dir-spec/client-operation.md, dir-spec/standards-compliance.md:169) */
            if (tm_mono_ms() + HS_FETCH_MIN_LEFT_MS > deadline) return TM_HS_ERR;
        }
    }
    return TM_HS_ERR;
}

int tm_hs_fetch_phase(tm_bootstrap *boot, const char *onion_address, int phase,
                      uint64_t *period_out, uint8_t blinded[32], uint8_t subcred[32],
                      tm_hs_hsdirs *out) {
    return tm_hs_fetch_phase_ed(boot, onion_address, phase, period_out, blinded, subcred, NULL,
                                out);
}

int tm_hs_fetch_phase_ed(tm_bootstrap *boot, const char *onion_address, int phase,
                         uint64_t *period_out, uint8_t blinded[32], uint8_t subcred[32],
                         const uint8_t (*eds)[32], tm_hs_hsdirs *out) {
    /* One [CLIENTFETCH]/[OVERLAPPING-DESCS] phase of the fetch plan, in the
     * same order tm_hs_fetch uses for the HTTP path
     * (docs/torspec/spec/rend-spec/deriving-keys.md:108-123,236-246):
     * phase 0 = current period + current SRV, phase 1 = current period +
     * neighbour SRV (when one exists), phase 2 = previous period, phase 3 =
     * next period. Time values come from the consensus, never the clock
     * (deriving-keys.md:132-134). Candidates keep the [WHERE-HSDESC] ring
     * ranking but with the DirPort filter lifted: every fetch here goes over
     * a BEGIN_DIR circuit (deriving-keys.md:434-435, PHASE B). */
    uint8_t pub[32];
    const uint8_t *srp = NULL, *sralt = NULL;
    const uint8_t *sr;
    uint64_t tp, per;
    int br;
    if (!boot || !onion_address || !blinded || !subcred || !out) return TM_HS_ERR;
    if (phase < 0 || phase > 3) return TM_HS_ERR;
    if (tm_hs32_decode(onion_address, pub) != TM_HS_OK) return TM_HS_ERR;
    if (!boot->loaded || boot->cons.n == 0) return TM_HS_ERR;
    tp = tm_hs_period_of_time(boot->cons.valid_after, TM_HS_PERIOD_MINUTES);
    if (tm_hs_hsdir_srv(&boot->cons, &srp, &sralt) != TM_HS_OK) return TM_HS_ERR;
    sr = (phase == 1 && sralt) ? sralt : srp;
    per = (phase == 0 || phase == 1) ? tp : (phase == 2 ? (tp ? tp - 1 : 0) : tp + 1);
    if (phase == 2 && tp == 0) return TM_HS_ERR; /* nothing before the first period */
    br = tm_hs_blind_len(pub, per, TM_HS_PERIOD_MINUTES, blinded, subcred);
    if (br != TM_HS_OK) return br;
    if (tm_hs_hsdirs_fetch_anon_ed(&boot->cons, per, blinded, sr, eds, out) != TM_HS_OK)
        return TM_HS_ERR;
    if (period_out) *period_out = per;
    return TM_HS_OK;
}

/* --- outer descriptor ([DESC-OUTER]) -------------------------------------- */

static int pem_object(const uint8_t *doc, size_t len, const uint8_t *from, const char *label,
                      const uint8_t **out_raw, size_t *out_len) {
    char head[64];
    const uint8_t *p, *end = doc + len, *s, *e;
    if (from > end) return TM_HS_ERR;
    snprintf(head, sizeof head, "-----BEGIN %s-----", label);
    p = (const uint8_t *)tm_memmem(from, (size_t)(end - from), head, strlen(head));
    if (!p) return TM_HS_ERR;
    s = p + strlen(head);
    while (s < end && (*s == '\r' || *s == '\n'))
        s++;
    snprintf(head, sizeof head, "-----END %s-----", label);
    e = (const uint8_t *)tm_memmem(s, (size_t)(end - s), head, strlen(head));
    if (!e)
        return TM_HS_ERR; /* begin and end lines name the same keyword
                            (docs/torspec/spec/dir-spec/netdoc.md:118) */
    *out_raw = s;
    *out_len = (size_t)(e - s);
    return TM_HS_OK;
}

static const uint8_t *line_arg(const uint8_t *line, size_t llen, size_t skip, size_t *alen) {
    size_t i = skip, j;
    while (i < llen && (line[i] == ' ' || line[i] == '\t'))
        i++;
    j = i;
    while (j < llen && line[j] != ' ' && line[j] != '\t' && line[j] != '\r' && line[j] != '\n')
        j++;
    *alen = j - i;
    return j > i ? line + i : NULL;
}

/* the line after the Object that begins at *from */
static const uint8_t *skip_object(const uint8_t *doc, size_t len, const uint8_t *raw,
                                  size_t rawlen, const char *label) {
    /* step over the closing "-----END <label>-----" line (netdoc.md:69-71) */
    const uint8_t *q = raw + rawlen, *end = doc + len;
    (void)label;
    while (q < end && *q != '\n')
        q++;
    return q < end ? q + 1 : end;
}

int tm_hs_desc_parse_outer(const uint8_t *doc, size_t len, tm_hs_desc *out) {
    const uint8_t *p, *end;
    size_t llen = 0;
    int saw_cert = 0, saw_rev = 0, saw_super = 0, saw_sig = 0;
    if (!doc || !out) return TM_HS_ERR;
    memset(out, 0, sizeof *out);
    out->doc = doc;
    out->doc_len = len;
    p = doc;
    end = doc + len;
    while (p < end && (*p == '\r' || *p == '\n'))
        p++;
    /* "hs-descriptor" SP version-number NL, at start exactly once; "Current
     * version is 3" (docs/torspec/spec/rend-spec/hsdesc-outer.md:8-14) */
    {
        size_t al = 0;
        const uint8_t *a;
        char tmp[24];
        if ((size_t)(end - p) < sizeof TOR_HS_KEYWORD ||
            memcmp(p, TOR_HS_KEYWORD, sizeof TOR_HS_KEYWORD - 1))
            return TM_HS_ERR;
        a = line_arg(p, (size_t)(end - p), sizeof TOR_HS_KEYWORD - 1, &al);
        if (!a || al >= sizeof tmp) return TM_HS_ERR;
        memcpy(tmp, a, al);
        tmp[al] = 0;
        out->version = strtoull(tmp, NULL, 10);
        if (out->version != TM_HS_VERSION) return TM_HS_ERR;
    }
    while (p < end) {
        const char *nl = (const char *)memchr(p, '\n', (size_t)(end - p));
        size_t ll = nl ? (size_t)(nl - p) : (size_t)(end - p);
        llen = ll + (size_t)((p + ll) < end ? 1 : 0);
        if (ll >= sizeof TOR_HS_LIFETIME - 1 &&
            !memcmp(p, TOR_HS_LIFETIME, sizeof TOR_HS_LIFETIME - 1)) {
            /* "descriptor-lifetime" SP LifetimeMinutes NL, exactly once, and
             * LifetimeMinutes is between 30 and 720
             * (docs/torspec/spec/rend-spec/hsdesc-outer.md:16-25) */
            size_t al = 0;
            const uint8_t *a = line_arg(p, llen, sizeof TOR_HS_LIFETIME - 1, &al);
            char tmp[24];
            if (!a || al >= sizeof tmp) return TM_HS_ERR;
            memcpy(tmp, a, al);
            tmp[al] = 0;
            out->lifetime_minutes = strtoull(tmp, NULL, 10);
            if (out->lifetime_minutes < TM_HS_LIFETIME_MIN ||
                out->lifetime_minutes > TM_HS_LIFETIME_MAX)
                return TM_HS_ERR;
            p += llen;
            continue;
        }
        if (ll >= sizeof TOR_HS_CERT - 1 && !memcmp(p, TOR_HS_CERT, sizeof TOR_HS_CERT - 1)) {
            /* "descriptor-signing-key-cert" NL certificate NL, exactly once
             * (docs/torspec/spec/rend-spec/hsdesc-outer.md:30-38) */
            tm_buf der;
            tm_torcert tc;
            const uint8_t *after = p + llen;
            const uint8_t *raw = NULL;
            size_t rawlen = 0;
            if (saw_cert) return TM_HS_ERR;
            if (after > end || pem_object(doc, len, after, "ED25519 CERT", &raw, &rawlen))
                return TM_HS_ERR;
            tm_buf_init(&der);
            if (tm_b64_dec((const char *)raw, rawlen, &der) || der.len < TOR_CERT_MIN_DER ||
                tm_torcert_parse(der.b, der.len, &tc)) {
                tm_buf_free(&der);
                return TM_HS_ERR;
            }
            memcpy(out->signing_pub, tc.certified, 32); /* KP_hs_desc_sign */
            out->has_signing_pub = 1;
            if (tc.has_ext_ed_key) {
                memcpy(out->cert_blinded, tc.ext_ed_key, 32);
                out->has_cert_blinded = 1;
            }
            free((void *)out->cert_der);
            out->cert_der = der.b; /* owned by the tm_hs_desc; tm_hs_desc_free() */
            out->cert_der_len = der.len;
            saw_cert = 1;
            p = skip_object(doc, len, raw, rawlen, "ED25519 CERT");
            continue;
        }
        if (ll >= sizeof TOR_HS_REV - 1 && !memcmp(p, TOR_HS_REV, sizeof TOR_HS_REV - 1)) {
            size_t al = 0;
            const uint8_t *a = line_arg(p, llen, sizeof TOR_HS_REV - 1, &al);
            char tmp[24];
            if (!a || al >= sizeof tmp) return TM_HS_ERR;
            memcpy(tmp, a, al);
            tmp[al] = 0;
            /* "Implementations MUST be able to parse 64-bit values for these
             * counters" (docs/torspec/spec/rend-spec/hsdesc-outer.md:42-56) */
            out->revision_counter = strtoull(tmp, NULL, 10);
            saw_rev = 1;
            p += llen;
            continue;
        }
        if (ll >= sizeof TOR_HS_SUPER - 1 &&
            !memcmp(p, TOR_HS_SUPER, sizeof TOR_HS_SUPER - 1)) {
            /* "superencrypted" NL encrypted-string, exactly once; the blob is
             * base64 inside BEGIN/END MESSAGE armor (hsdesc-outer.md:60-68).
             * PHASE B decrypts; we keep the served bytes only. */
            const uint8_t *raw = NULL;
            size_t rawlen = 0;
            if (saw_super) return TM_HS_ERR;
            if (p + llen > end || pem_object(doc, len, p + llen, "MESSAGE", &raw, &rawlen))
                return TM_HS_ERR;
            out->superenc = raw;
            out->superenc_len = rawlen;
            saw_super = 1;
            p = skip_object(doc, len, raw, rawlen, "MESSAGE");
            continue;
        }
        if (ll >= sizeof TOR_HS_SIG - 1 && !memcmp(p, TOR_HS_SIG, sizeof TOR_HS_SIG - 1) &&
            (ll == sizeof TOR_HS_SIG - 1 || p[sizeof TOR_HS_SIG - 1] == ' ')) {
            /* "signature" SP signature NL, exactly once, at end
             * (docs/torspec/spec/rend-spec/hsdesc-outer.md:71-73). The payload
             * is base64 either on the line or in a SIGNATURE Object; an
             * "ed25519" key-type argument is accepted but not required, since
             * the page spells neither. */
            size_t al = 0;
            const uint8_t *a = line_arg(p, llen, sizeof TOR_HS_SIG - 1, &al);
            if (saw_sig) return TM_HS_ERR;
            /* "A signature of all previous fields": the covered bytes stop at
             * the start of this line (docs/torspec/spec/rend-spec/hsdesc-outer.md:75) */
            out->signed_prefix_len = (size_t)(p - doc);
            if (a && al >= 7 && !memcmp(a, "ed25519", 7)) {
                out->sig_type_ed25519 = 1;
                a = line_arg(p, llen, sizeof TOR_HS_SIG - 1 + 8, &al);
            }
            if (a && al) {
                out->sig = a;
                out->sig_len = al;
            } else {
                const uint8_t *raw = NULL;
                size_t rawlen = 0;
                if (p + llen > end ||
                    pem_object(doc, len, p + llen, "SIGNATURE", &raw, &rawlen))
                    return TM_HS_ERR;
                out->sig = raw;
                out->sig_len = rawlen;
                p = skip_object(doc, len, raw, rawlen, "SIGNATURE");
                saw_sig = 1;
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
    if (out->lifetime_minutes == 0 || !saw_cert || !saw_rev || !saw_super || !saw_sig)
        return TM_HS_ERR;
    if (!out->has_signing_pub) return TM_HS_ERR;
    return TM_HS_OK;
}

void tm_hs_desc_free(tm_hs_desc *d) {
    if (!d) return;
    free((void *)d->cert_der);
    memset(d, 0, sizeof *d);
}

int tm_hs_desc_check_cert(const tm_hs_desc *d, const uint8_t blinded32[32]) {
    tm_torcert tc;
    if (!d || !blinded32 || !d->cert_der) return TM_HS_ERR;
    /* The certificate cross-certifies the short-term descriptor signing key
     * with the blinded public key; the type must be [08] and the blinded
     * public key must be present as the signing-key extension
     * (docs/torspec/spec/rend-spec/hsdesc-outer.md:34-38,
     * docs/torspec/spec/cert-spec.md:186) */
    if (d->cert_der_len < TOR_CERT_MIN_DER ||
        tm_torcert_parse(d->cert_der, d->cert_der_len, &tc))
        return TM_HS_ERR;
    if (tc.cert_type != TM_CERTTYPE_BLINDED_ID_V_SIGNING) return TM_HS_ERR;
    if (tm_torcert_verify(d->cert_der, d->cert_der_len, blinded32)) return TM_HS_ERR;
    if (tc.has_ext_ed_key && memcmp(tc.ext_ed_key, blinded32, 32)) return TM_HS_ERR;
    return TM_HS_OK;
}

int tm_hs_desc_verify_sig(const tm_hs_desc *d) {
    int rc = TM_HS_ERR;
    tm_buf msg, sig;
    if (!d || !d->has_signing_pub || !d->sig) return TM_HS_ERR;
    tm_buf_init(&msg);
    tm_buf_init(&sig);
    /* "A signature of all previous fields, using the signing key in the
     * descriptor-signing-key-cert line, prefixed by the string 'Tor onion
     * service descriptor sig v3'". The page gives a prefix string and no other
     * framing, so the signed message is the prefix followed by every document
     * byte up to and including the signature keyword line
     * (docs/torspec/spec/rend-spec/hsdesc-outer.md:71-79). */
    if (tm_buf_put(&msg, TM_HS_DESC_SIG_PREFIX, sizeof TM_HS_DESC_SIG_PREFIX - 1)) goto done;
    if (tm_buf_put(&msg, d->doc, d->signed_prefix_len)) goto done;
    if (tm_b64_dec((const char *)d->sig, d->sig_len, &sig) || sig.len != TM_ED_SIG_LEN)
        goto done;
    if (tm_ed25519_verify(d->signing_pub, msg.b, msg.len, sig.b) == 0) rc = TM_HS_OK;
done:
    tm_buf_free(&msg);
    tm_buf_free(&sig);
    return rc;
}

static int hs_desc_served_ok(const tm_buf *body, const uint8_t blinded[32]) {
    tm_hs_desc d;
    int rc;
    if (body->len > TM_HS_DESC_MAX)
        return TM_HS_ERR; /* 50k accept cap,
                            hsdesc-outer.md:82-83 */
    if (tm_hs_desc_parse_outer(body->b, body->len, &d) != TM_HS_OK) return TM_HS_ERR;
    rc = tm_hs_desc_check_cert(&d, blinded);
    if (rc == TM_HS_OK) {
        rc = tm_hs_desc_verify_sig(&d);
        if (rc != TM_HS_OK)
            /* the certificate bound this document to the service, but the
             * trailing signature did not verify under the reading of
             * hsdesc-outer.md:75-79 implemented here: reported, never ignored */
            tm_log(TM_LOG_W, "descriptor signature did not verify");
    }
    tm_hs_desc_free(&d);
    return rc;
}
