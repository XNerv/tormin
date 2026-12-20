/* tormin - ntor and ntor-v3 handshakes: the HTYPE/HDATA envelope of
 * CREATE2/CREATED2/EXTEND2, key expansion, and CM/VER handling.
 * Normative home (read-only torspec clone; module map: docs/spec-map.md):
 *   docs/torspec/spec/tor-spec/create-created-cells.md (#ntor, #ntor-v3)
 * Decision: docs/decisions/ADR-003-ntor-v3-mandatory.md - tm_ntor_pack_hdata
 * is the single home of the use3 (v3 when ed-only) selection rule.
 */
#include <string.h>
#include "ntor.h"
#include "crypto.h"
#include "../common/proto.h"

/* HDATA envelope for CREATE2/EXTEND2: HTYPE(2) + HDATA_LEN(2) + HDATA
 * (docs/torspec/spec/tor-spec/create-created-cells.md). The single home of
 * ADR-003's selection rule: use3 (ntor-v3) when only the ed25519 identity
 * is known - the microdescriptor-only case of consensus method 37+ - and
 * ntor v2 for legacy relays that still carry the RSA id. */
void
tm_ntor_pack_hdata (tm_buf * dst, int use3, const tm_buf * hdata)
{
    tm_buf_put_be(dst, use3 ? TOR_HTYPE_NTOR_V3 : TOR_HTYPE_NTOR, 2);
    tm_buf_put_be(dst, hdata->len, 2);
    tm_buf_put(dst, hdata->bytes, hdata->len);
}

#define PROTOID "ntor-curve25519-sha256-1"
#define T_MAC PROTOID ":mac"
#define T_KEY PROTOID ":key_extract"
#define T_VERIFY PROTOID ":verify"
#define M_EXPAND PROTOID ":key_expand"
#define SERVER "Server"

/* H(x,t) = HMAC-SHA256(key=t, msg=x): buf (in: xl msg bytes), tag (in:
 * NUL key string), out (out: 32 bytes). 0, -1.
   docs/torspec/spec/tor-spec/create-created-cells.md#ntor */
static int
Hx (const uint8_t * msg, size_t x_len, const char * tag, uint8_t out[32])
{
    return tm_hmac_sha256((const uint8_t *) tag, strlen(tag), msg, x_len, out);
}

int
tm_ntor_keygen (tm_ntor_keys * keypair)
{
    return tm_x25519_keygen(keypair->priv, keypair->pub);
}

int
tm_ntor_client_create (tm_ntor_cstate * state, const uint8_t id_digest[20],
                       const uint8_t B[32], tm_buf * hdata_out)
{
    if (tm_x25519_keygen(state->x, state->X))
        return -1;
    memcpy(state->id_digest, id_digest, TM_SHA1_LEN);
    memcpy(state->B, B, 32);
    tm_buf_put(hdata_out, id_digest, TM_SHA1_LEN);
    tm_buf_put(hdata_out, B, 32);
    tm_buf_put(hdata_out, state->X, 32);
    return 0;
}

/* ntor key expansion: secret_input (in: sl bytes) -> keys (out: 92B
 * blob) and verify_out (out: 32B, may be NULL). 0, -1. */
static int
derive_keys (const uint8_t secret_input[], size_t secret_input_len,
             uint8_t keys[TM_NTOR_KEYS_LEN], uint8_t verify_out[32])
{
    uint8_t key_seed[32], verify[32];
    if (Hx(secret_input, secret_input_len, T_KEY, key_seed))
        return -1;
    if (Hx(secret_input, secret_input_len, T_VERIFY, verify))
        return -1;
    if (verify_out)
        memcpy(verify_out, verify, 32);
    if (tm_kdf_rfc5869(key_seed, 32, (const uint8_t *) M_EXPAND,
                       strlen(M_EXPAND), keys, TM_NTOR_KEYS_LEN))
        return -1;
    /* check all-zero DH guard is done by caller on EXP outputs */
    return 0;
}

/* 1 if src (in: n bytes) is all zero (all-zero DH guard). */
static int
is_all_zero (const uint8_t * src, size_t n)
{
    for (size_t i = 0; i < n; i++)
        if (src[i])
            return 0;
    return 1;
}

int
tm_ntor_client_finish (tm_ntor_cstate * state, const uint8_t * hdata,
                       size_t hlen, uint8_t keys[TM_NTOR_KEYS_LEN])
{
    if (hlen != TM_NTOR_HDATA_SERVER_LEN)
        return -1;
    const uint8_t *Y = hdata, *AUTH = hdata + 32;
    if (is_all_zero(Y, 32))
        return -1;
    uint8_t Yx[32], Bx[32];
    if (tm_x25519_scalarmult(Yx, state->x, Y) || is_all_zero(Yx, 32))
        return -1;
    if (tm_x25519_scalarmult(Bx, state->x, state->B) || is_all_zero(Bx, 32))
        return -1;
    /* secret_input = EXP(Y,x)|EXP(B,x)|ID|B|X|Y|PROTOID
       docs/torspec/spec/tor-spec/create-created-cells.md#ntor */
    tm_buf si;
    tm_buf_init(&si);
    tm_buf_put(&si, Yx, 32);
    tm_buf_put(&si, Bx, 32);
    tm_buf_put(&si, state->id_digest, TM_SHA1_LEN);
    tm_buf_put(&si, state->B, 32);
    tm_buf_put(&si, state->X, 32);
    tm_buf_put(&si, Y, 32);
    tm_buf_put(&si, PROTOID, strlen(PROTOID));
    uint8_t verify[32];
    if (derive_keys(si.bytes + si.off, si.len - si.off, keys, verify))
    {
        tm_buf_free(&si);
        return -1;
    }
    tm_buf_free(&si);
    /* auth_input = verify|ID|B|Y|X|PROTOID|"Server"
       docs/torspec/spec/tor-spec/create-created-cells.md#ntor */
    tm_buf auth_input;
    tm_buf_init(&auth_input);
    tm_buf_put(&auth_input, verify, 32);
    tm_buf_put(&auth_input, state->id_digest, TM_SHA1_LEN);
    tm_buf_put(&auth_input, state->B, 32);
    tm_buf_put(&auth_input, Y, 32);
    tm_buf_put(&auth_input, state->X, 32);
    tm_buf_put(&auth_input, PROTOID, strlen(PROTOID));
    tm_buf_put(&auth_input, SERVER, sizeof SERVER - 1);
    uint8_t expected_auth[32];
    if (Hx(auth_input.bytes + auth_input.off, auth_input.len - auth_input.off,
           T_MAC, expected_auth))
    {
        tm_buf_free(&auth_input);
        return -1;
    }
    tm_buf_free(&auth_input);
    if (memcmp(expected_auth, AUTH, 32))
        return -1;
    return 0;
}

int
tm_ntor_server_handle (const tm_ntor_keys * onion,
                       const uint8_t        id_digest_expected[20],
                       const uint8_t * hdata, size_t hlen, tm_buf * reply_hdata,
                       uint8_t keys[TM_NTOR_KEYS_LEN])
{
    if (hlen != TM_NTOR_HDATA_CLIENT_LEN)
        return -1;
    const uint8_t *ID = hdata, *B = hdata + 20, *X = hdata + 52;
    if (memcmp(B, onion->pub, 32))
        return -1; /* KEYID lookup */
    if (memcmp(ID, id_digest_expected, TM_SHA1_LEN))
        return -1; /* NODEID */
    uint8_t y[32], Y[32];
    if (tm_x25519_keygen(y, Y))
        return -1;
    uint8_t Xy[32], Xb[32];
    if (tm_x25519_scalarmult(Xy, y, X) || is_all_zero(Xy, 32))
        return -1;
    if (tm_x25519_scalarmult(Xb, onion->priv, X) || is_all_zero(Xb, 32))
        return -1;
    tm_buf si;
    tm_buf_init(&si);
    tm_buf_put(&si, Xy, 32);
    tm_buf_put(&si, Xb, 32);
    tm_buf_put(&si, ID, TM_SHA1_LEN);
    tm_buf_put(&si, B, 32);
    tm_buf_put(&si, X, 32);
    tm_buf_put(&si, Y, 32);
    tm_buf_put(&si, PROTOID, strlen(PROTOID));
    uint8_t verify[32];
    if (derive_keys(si.bytes + si.off, si.len - si.off, keys, verify))
    {
        tm_buf_free(&si);
        return -1;
    }
    tm_buf_free(&si);
    tm_buf auth_input;
    tm_buf_init(&auth_input);
    tm_buf_put(&auth_input, verify, 32);
    tm_buf_put(&auth_input, ID, TM_SHA1_LEN);
    tm_buf_put(&auth_input, B, 32);
    tm_buf_put(&auth_input, Y, 32);
    tm_buf_put(&auth_input, X, 32);
    tm_buf_put(&auth_input, PROTOID, strlen(PROTOID));
    tm_buf_put(&auth_input, SERVER, sizeof SERVER - 1);
    uint8_t auth[32];
    if (Hx(auth_input.bytes + auth_input.off, auth_input.len - auth_input.off,
           T_MAC, auth))
    {
        tm_buf_free(&auth_input);
        return -1;
    }
    tm_buf_free(&auth_input);
    tm_buf_put(reply_hdata, Y, 32);
    tm_buf_put(reply_hdata, auth, 32);
    return 0;
}

/* ntor-v3 (HTYPE 0x0003) —
 * docs/torspec/spec/tor-spec/create-created-cells.md#ntor-v3
   H(s,t)=SHA3_256(ENCAP(t)|s)  MAC(k,msg,t)=SHA3_256(ENCAP(t)|ENCAP(k)|msg)
   KDF(s,t)=SHAKE256(ENCAP(t)|s)  ENC=AES256_CTR(iv=0)
 * VER fixed; CM = [00] (an extension list with zero entries). */
#define PROTOID3 "ntor3-curve25519-sha3_256-1"
#define T3_MSGKDF PROTOID3 ":kdf_phase1"
#define T3_MSGMAC PROTOID3 ":msg_mac"
#define T3_KEYSEED PROTOID3 ":key_seed"
#define T3_VERIFY PROTOID3 ":verify"
#define T3_FINAL PROTOID3 ":kdf_final"
#define T3_AUTH PROTOID3 ":auth_final"
/* VER is an optional shared verification string (docs/torspec/spec/tor-
spec/create-created-cells.md#ntor-v3). We send the 14 visible bytes of
"circuit extend" (no NUL), the value used by C Tor: ADR-003. */
static const uint8_t T3_VER[] = "circuit extend";
#define T3_VER_LEN 14

static void
encap_put (tm_buf * buf, const uint8_t * s, size_t s_len)
{
    uint8_t hdr[8];
    for (int i = 0; i < 8; i++)
        hdr[i] = (uint8_t) ((uint64_t) s_len >> (8 * (7 - i)));
    tm_buf_put(buf, hdr, 8);
    if (s_len)
        tm_buf_put(buf, s, s_len);
}
/* h3 = H(s,t) = SHA3_256(ENCAP(t->bytes) | s): tag (in: ENCAP body),
 * src (in: sl bytes), out (out: 32 bytes). 0, -1. */
static int
h3 (const tm_buf * tag, const uint8_t * s, size_t s_len, uint8_t out[32])
{
    tm_buf scratch;
    tm_buf_init(&scratch);
    encap_put(&scratch, tag->bytes, tag->len);
    tm_buf_put(&scratch, s, s_len);
    int rc = tm_sha3_256(scratch.bytes, scratch.len, out);
    tm_buf_free(&scratch);
    return rc;
}
/* MAC(k, msg, t): SHA3_256(ENCAP(tag)|ENCAP(key 32B)|msg): key (in:
 * 32 bytes), tag (in), src (in: sl bytes), out (out: 32). 0, -1. */
static int
mac3 (const uint8_t key[32], const tm_buf * tag, const uint8_t * msg,
      size_t msg_len, uint8_t out[32])
{
    tm_buf scratch;
    tm_buf_init(&scratch);
    encap_put(&scratch, tag->bytes, tag->len);
    encap_put(&scratch, key, 32);
    tm_buf_put(&scratch, msg, msg_len);
    int rc = tm_sha3_256(scratch.bytes, scratch.len, out);
    tm_buf_free(&scratch);
    return rc;
}
/* build a plain C string buffer for h3/mac3: tag (out: aliases str,
 * nothing owned), str (in: NUL string; tag only, no ENCAP body). */
static void
tagbuf (tm_buf * tag, const char * str)
{
    tm_buf_init(tag);
    tag->bytes = (uint8_t *) str;
    tag->len   = strlen(str);
}

/* key_seed = h3(ENCAP(T3_KEYSEED) | si (in: sl bytes)); out (out: 32B). */
static int
v3_keyseed (const uint8_t secret_input_v3[], size_t secret_input_len,
            uint8_t out[32])
{
    tm_buf tag;
    tagbuf(&tag, T3_KEYSEED);
    return h3(&tag, secret_input_v3, secret_input_len, out);
}
/* SHAKE256(ENCAP(T3_FINAL)|seed (in: 32B)) partition: enc_key (out:
 * 32B) and keys (out: 92B). 0, -1. */
static int
v3_final_keys (const uint8_t seed[32], uint8_t keys[TM_NTOR_KEYS_LEN],
               uint8_t enc_key[32])
{
    tm_buf tag;
    tagbuf(&tag, T3_FINAL);
    tm_buf scratch;
    tm_buf_init(&scratch);
    encap_put(&scratch, tag.bytes, tag.len);
    tm_buf_put(&scratch, seed, 32);
    uint8_t raw[TM_SHA256_LEN + TM_NTOR_KEYS_LEN];
    int     rc = tm_shake256(scratch.bytes, scratch.len, raw, sizeof raw);
    tm_buf_free(&scratch);
    if (rc)
        return rc;
    /* SHAKE output: enc_key(32) | keys(92)
       (PARTITION: docs/torspec/spec/tor-spec/create-created-cells.md#ntor-v3)
     */
    memcpy(enc_key, raw, 32);
    memcpy(keys, raw + 32, TM_NTOR_KEYS_LEN);
    return 0;
}

int
tm_ntor3_client_create (tm_ntor3_cstate * state, const uint8_t B[32],
                        const uint8_t ID[32], tm_buf * hdata_out)
{
    uint8_t x[32], X[32];
    if (tm_x25519_keygen(x, X))
        return -1;
    return tm_ntor3_client_create_x(state, x, X, B, ID, T3_VER, T3_VER_LEN,
                                    (const uint8_t *) "\x00", 1, hdata_out);
}

int
tm_ntor3_client_create_x (tm_ntor3_cstate * state, const uint8_t x[32],
                          const uint8_t X[32], const uint8_t B[32],
                          const uint8_t ID[32], const uint8_t * ver,
                          size_t verlen, const uint8_t * cm, size_t cmlen,
                          tm_buf * hdata_out)
{
    memset(state, 0, sizeof *state);
    memcpy(state->x, x, 32);
    memcpy(state->X, X, 32);
    if (tm_x25519_scalarmult(state->Bx, state->x, B) ||
        is_all_zero(state->Bx, 32))
        return -1;
    memcpy(state->B, B, 32);
    memcpy(state->ID, ID, 32);

    tm_buf tag;
    tagbuf(&tag, T3_MSGKDF);
    tm_buf si;
    tm_buf_init(&si);
    tm_buf_put(&si, state->Bx, 32);
    tm_buf_put(&si, ID, 32);
    tm_buf_put(&si, state->X, 32);
    tm_buf_put(&si, B, 32);
    tm_buf_put(&si, PROTOID3, strlen(PROTOID3));
    encap_put(&si, ver, verlen);
    uint8_t phase1_keys[64];
    {
        tm_buf scratch;
        tm_buf_init(&scratch);
        encap_put(&scratch, tag.bytes, tag.len);
        tm_buf_put(&scratch, si.bytes, si.len);
        int rc = tm_shake256(scratch.bytes, scratch.len, phase1_keys,
                             sizeof phase1_keys);
        tm_buf_free(&scratch);
        if (rc)
        {
            tm_buf_free(&si);
            return -1;
        }
    }
    tm_buf_free(&si);
    uint8_t * encrypted_cm = tm_malloc(cmlen ? cmlen : 1);
    if (!encrypted_cm)
        return -1;
    if (tm_aes_ctr_oneshot(phase1_keys, encrypted_cm, cm, cmlen))
    {
        free(encrypted_cm);
        return -1;
    }

    tm_buf mac_msg;
    tm_buf_init(&mac_msg);
    tm_buf_put(&mac_msg, ID, 32);
    tm_buf_put(&mac_msg, B, 32);
    tm_buf_put(&mac_msg, state->X, 32);
    tm_buf_put(&mac_msg, encrypted_cm, cmlen);
    uint8_t mac_k1[32];
    memcpy(mac_k1, phase1_keys + 32, 32); /* MAC_K1 */
    {
        tm_buf mac_tag;
        tagbuf(&mac_tag, T3_MSGMAC);
        if (mac3(mac_k1, &mac_tag, mac_msg.bytes, mac_msg.len, state->msg_mac))
        {
            tm_buf_free(&mac_msg);
            free(encrypted_cm);
            return -1;
        }
    }
    tm_buf_free(&mac_msg);

    tm_buf_put(hdata_out, ID, 32);
    tm_buf_put(hdata_out, B, 32);
    tm_buf_put(hdata_out, state->X, 32);
    tm_buf_put(hdata_out, encrypted_cm, cmlen);
    tm_buf_put(hdata_out, state->msg_mac, 32);
    free(encrypted_cm);
    return 0;
}

/* variant used with vector VER/CM (smsg_l belongs to the reply) */
int
tm_ntor3_client_finish_x (tm_ntor3_cstate * state, const uint8_t * hdata,
                          size_t hlen, const uint8_t * ver, size_t verlen,
                          uint8_t keys[TM_NTOR_KEYS_LEN])
{
    if (hlen < TM_NTOR_HDATA_SERVER_LEN)
        return -1;
    const uint8_t * Y = hdata, *AUTH = hdata + 32;
    const uint8_t * encrypted_msg1     = hdata + TM_NTOR_HDATA_SERVER_LEN;
    size_t          encrypted_msg1_len = hlen - TM_NTOR_HDATA_SERVER_LEN;
    if (is_all_zero(Y, 32))
        return -1;
    uint8_t Yx[32];
    if (tm_x25519_scalarmult(Yx, state->x, Y) || is_all_zero(Yx, 32))
        return -1;

    tm_buf secret_input_v3;
    tm_buf_init(&secret_input_v3);
    tm_buf_put(&secret_input_v3, Yx, 32);
    tm_buf_put(&secret_input_v3, state->Bx, 32);
    tm_buf_put(&secret_input_v3, state->ID, 32);
    tm_buf_put(&secret_input_v3, state->B, 32);
    tm_buf_put(&secret_input_v3, state->X, 32);
    tm_buf_put(&secret_input_v3, Y, 32);
    tm_buf_put(&secret_input_v3, PROTOID3, strlen(PROTOID3));
    encap_put(&secret_input_v3, ver, verlen);
    uint8_t seed[32], verify[32];
    if (v3_keyseed(secret_input_v3.bytes, secret_input_v3.len, seed))
    {
        tm_buf_free(&secret_input_v3);
        return -1;
    }
    {
        tm_buf tag;
        tagbuf(&tag, T3_VERIFY);
        if (h3(&tag, secret_input_v3.bytes, secret_input_v3.len, verify))
        {
            tm_buf_free(&secret_input_v3);
            return -1;
        }
    }
    tm_buf_free(&secret_input_v3);

    tm_buf auth_input;
    tm_buf_init(&auth_input);
    tm_buf_put(&auth_input, verify, 32);
    tm_buf_put(&auth_input, state->ID, 32);
    tm_buf_put(&auth_input, state->B, 32);
    tm_buf_put(&auth_input, Y, 32);
    tm_buf_put(&auth_input, state->X, 32);
    tm_buf_put(&auth_input, state->msg_mac, 32);
    encap_put(&auth_input, encrypted_msg1, encrypted_msg1_len);
    tm_buf_put(&auth_input, PROTOID3, strlen(PROTOID3));
    tm_buf_put(&auth_input, SERVER, sizeof SERVER - 1);
    {
        tm_buf tag;
        tagbuf(&tag, T3_AUTH);
        uint8_t auth[32];
        if (h3(&tag, auth_input.bytes, auth_input.len, auth))
        {
            tm_buf_free(&auth_input);
            return -1;
        }
        if (memcmp(auth, AUTH, 32))
        {
            tm_buf_free(&auth_input);
            return -1;
        }
    }
    tm_buf_free(&auth_input);

    uint8_t enc_key[32];
    return v3_final_keys(seed, keys, enc_key);
}

int
tm_ntor3_client_finish (tm_ntor3_cstate * state, const uint8_t * hdata,
                        size_t hlen, uint8_t keys[TM_NTOR_KEYS_LEN])
{
    return tm_ntor3_client_finish_x(state, hdata, hlen, T3_VER, T3_VER_LEN,
                                    keys);
}

int
tm_ntor3_server_handle (const tm_ntor_keys * onion,
                        const uint8_t ID_expected[32], const uint8_t * hdata,
                        size_t hlen, tm_buf * reply_hdata,
                        uint8_t keys[TM_NTOR_KEYS_LEN])
{
    if (hlen < TM_NTOR3_HDATA_CLIENT_LEN)
        return -1;
    const uint8_t * ID = hdata, *B = hdata + 32, *X = hdata + 64;
    const uint8_t * encrypted_cm = hdata + 96; /* CM ciphertext */
    size_t          cmlen        = hlen - 128; /* ID|B|X|MAC = 4*32 fixed */
    if (cmlen > 256)
        return -1; /* generous CM bound */
    if (memcmp(B, onion->pub, 32))
        return -1; /* KEYID must be our onion key */
    if (memcmp(ID, ID_expected, 32))
        return -1;
    tm_buf tag;
    tagbuf(&tag, T3_MSGKDF);
    uint8_t Xb[32];
    if (tm_x25519_scalarmult(Xb, onion->priv, X) || is_all_zero(Xb, 32))
        return -1;
    tm_buf secret_input_phase1;
    tm_buf_init(&secret_input_phase1);
    tm_buf_put(&secret_input_phase1, Xb, 32);
    tm_buf_put(&secret_input_phase1, ID, 32);
    tm_buf_put(&secret_input_phase1, X, 32);
    tm_buf_put(&secret_input_phase1, B, 32);
    tm_buf_put(&secret_input_phase1, PROTOID3, strlen(PROTOID3));
    encap_put(&secret_input_phase1, T3_VER, T3_VER_LEN);
    uint8_t phase1_keys[64];
    {
        tm_buf scratch;
        tm_buf_init(&scratch);
        encap_put(&scratch, tag.bytes, tag.len);
        tm_buf_put(&scratch, secret_input_phase1.bytes,
                   secret_input_phase1.len);
        int rc = tm_shake256(scratch.bytes, scratch.len, phase1_keys,
                             sizeof phase1_keys);
        tm_buf_free(&scratch);
        if (rc)
        {
            tm_buf_free(&secret_input_phase1);
            return -1;
        }
    }
    tm_buf_free(&secret_input_phase1);
    tm_buf mac_msg;
    tm_buf_init(&mac_msg);
    tm_buf_put(&mac_msg, ID, 32);
    tm_buf_put(&mac_msg, B, 32);
    tm_buf_put(&mac_msg, X, 32);
    tm_buf_put(&mac_msg, encrypted_cm, cmlen);
    uint8_t expected_mac[32];
    {
        tm_buf mac_tag;
        tagbuf(&mac_tag, T3_MSGMAC);
        if (mac3(phase1_keys + 32, &mac_tag, mac_msg.bytes, mac_msg.len,
                 expected_mac))
        {
            tm_buf_free(&mac_msg);
            return -1;
        }
    }
    /* MAC sits after MSG: hdata + (96 + cmlen) */
    if (memcmp(expected_mac, hdata + 96 + cmlen, 32))
    {
        tm_buf_free(&mac_msg);
        return -1;
    }
    /* docs/torspec/spec/tor-spec/create-created-cells.md#additional-data:
     * the relay MUST check CM well-formedness: an N_EXTENSIONS byte
     * followed by exactly N length-delimited entries consuming the CM */
    {
        uint8_t cm_plain[260];
        if (tm_aes_ctr_oneshot(phase1_keys, cm_plain, encrypted_cm, cmlen))
        {
            tm_buf_free(&mac_msg);
            return -1;
        }
        if (cmlen < 1)
        {
            tm_buf_free(&mac_msg);
            return -1;
        }
        size_t n_extensions = cm_plain[0], pos = 1;
        for (size_t idx = 0; idx < n_extensions && pos <= cmlen; idx++)
        {
            if (pos + 2 > cmlen)
            {
                tm_buf_free(&mac_msg);
                return -1;
            }
            size_t ext_len = cm_plain[pos + 1];
            pos += 2;
            if (pos + ext_len > cmlen)
            {
                tm_buf_free(&mac_msg);
                return -1;
            }
            pos += ext_len;
        }
        if (pos != cmlen)
        {
            tm_buf_free(&mac_msg);
            return -1;
        }
    }
    tm_buf_free(&mac_msg);

    uint8_t y[32], Y[32];
    if (tm_x25519_keygen(y, Y))
        return -1;
    uint8_t Xy[32];
    if (tm_x25519_scalarmult(Xy, y, X) || is_all_zero(Xy, 32))
        return -1;
    tm_buf secret_input_v3;
    tm_buf_init(&secret_input_v3);
    tm_buf_put(&secret_input_v3, Xy, 32);
    tm_buf_put(&secret_input_v3, Xb, 32);
    tm_buf_put(&secret_input_v3, ID, 32);
    tm_buf_put(&secret_input_v3, B, 32);
    tm_buf_put(&secret_input_v3, X, 32);
    tm_buf_put(&secret_input_v3, Y, 32);
    tm_buf_put(&secret_input_v3, PROTOID3, strlen(PROTOID3));
    encap_put(&secret_input_v3, T3_VER, T3_VER_LEN);
    uint8_t seed[32], verify[32];
    if (v3_keyseed(secret_input_v3.bytes, secret_input_v3.len, seed))
    {
        tm_buf_free(&secret_input_v3);
        return -1;
    }
    {
        tm_buf verify_tag;
        tagbuf(&verify_tag, T3_VERIFY);
        if (h3(&verify_tag, secret_input_v3.bytes, secret_input_v3.len, verify))
        {
            tm_buf_free(&secret_input_v3);
            return -1;
        }
    }
    tm_buf_free(&secret_input_v3);

    uint8_t enc_key[32];
    if (v3_final_keys(seed, keys, enc_key))
        return -1;
    uint8_t msg1[1] = {0x00}, encrypted_msg1[1]; /* MSG1 of an empty CM */
    if (tm_aes_ctr_oneshot(enc_key, encrypted_msg1, msg1, 1))
        return -1;

    tm_buf auth_input;
    tm_buf_init(&auth_input);
    tm_buf_put(&auth_input, verify, 32);
    tm_buf_put(&auth_input, ID, 32);
    tm_buf_put(&auth_input, B, 32);
    tm_buf_put(&auth_input, Y, 32);
    tm_buf_put(&auth_input, X, 32);
    tm_buf_put(&auth_input, expected_mac, 32);
    encap_put(&auth_input, encrypted_msg1, 1);
    tm_buf_put(&auth_input, PROTOID3, strlen(PROTOID3));
    tm_buf_put(&auth_input, SERVER, sizeof SERVER - 1);
    {
        tm_buf auth_tag;
        tagbuf(&auth_tag, T3_AUTH);
        uint8_t auth[32];
        if (h3(&auth_tag, auth_input.bytes, auth_input.len, auth))
        {
            tm_buf_free(&auth_input);
            return -1;
        }
        tm_buf_free(&auth_input);
        tm_buf_put(reply_hdata, Y, 32);
        tm_buf_put(reply_hdata, auth, 32);
        tm_buf_put(reply_hdata, encrypted_msg1, 1);
    }
    return 0;
}
