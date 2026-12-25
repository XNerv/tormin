/**
 * @file
 * @brief The ntor and ntor-v3 circuit handshakes: the HTYPE (handshake type)
 * and handshake data (HDATA) envelope of CREATE2, CREATED2 and EXTEND2, both
 * key schedules, and the client message (CM) and verification string (VER)
 * fields.
 * Normative home (a read-only torspec clone; module map: docs/spec-map.md):
 * docs/torspec/spec/tor-spec/create-created-cells.md, sections #ntor and
 * #ntor-v3. Decision: docs/decisions/ADR-003-ntor-v3-mandatory.md records the
 * caller's v3-versus-v2 selection policy: v3 when only the Ed25519 identity is
 * known, v2 for legacy relays that still carry an RSA id. tm_ntor_pack_hdata
 * serializes the caller's use3 choice; it does not make that choice itself.
 * Notation: KDF means key-derivation function; HKDF means HMAC-based
 * key-derivation function; DH means Diffie-Hellman; EXP is the curve25519
 * shared-secret operation; HMAC means hash-based message authentication code;
 * SM is the server handshake message; ENCAP is the 8-byte big-endian length
 * encapsulation; ENC is AES-256-CTR (Advanced Encryption Standard, 256-bit
 * counter mode); AUTH is an authentication tag; MAC is a message authentication
 * code.
 * What a caller must know first: every hash input here is assembled from the
 * tag strings defined below, persistent per-handshake values live in
 * caller-owned state objects, temporary buffers are local, and every
 * cryptographic step is a dispatcher call from
 * sources/tormin/protocol/tor-spec/crypto.h - so a -1 can mean a
 * rejected handshake, a missing backend, or a local allocation/framing failure;
 * the return codes do not tell these cases apart.
 * @par Invariants
 * The only file-scope object is the const array T3_VER; T3_VER_LEN is a macro
 * giving the 14 protocol bytes, excluding its terminating NUL. T3_VER is never
 * written or reset at run time, is readable from the first call by any thread,
 * and has its first T3_VER_LEN bytes hashed by every v3 path. Persistent values
 * live in the
 * caller's tm_ntor_cstate and tm_ntor3_cstate objects.
 * tm_ntor3_client_create_x clears its v3 state before filling it, while the
 * other create and finish calls do not refill the whole state; no thread writes
 * module state here.
 */
#include <string.h>
#include "ntor.h"
#include "crypto.h"
#include "../common/proto.h"

/*
 * HDATA envelope for CREATE2/EXTEND2: HTYPE(2) + HLEN(2) + HDATA
 * (docs/torspec/spec/tor-spec/create-created-cells.md). The caller supplies
 * use3 according to docs/decisions/ADR-003-ntor-v3-mandatory.md; this function
 * only encodes it. The payload is bytes[0..len), with off not consulted.
 */
void
tm_ntor_pack_hdata (tm_buf * dst, int use3, const tm_buf * hdata)
{
    tm_buf_put_be(dst, use3 ? TOR_HTYPE_NTOR_V3 : TOR_HTYPE_NTOR, 2);
    tm_buf_put_be(dst, hdata->len, 2);
    tm_buf_put(dst, hdata->bytes, hdata->len);
}

/**
 * @brief ntor-v2 PROTOID, tag root.
 */
#define PROTOID "ntor-curve25519-sha256-1"

/**
 * @brief t_mac: HMAC key of the AUTH in a v2 reply.
 */
#define T_MAC PROTOID ":mac"

/**
 * @brief t_key: HMAC key that makes KEY_SEED.
 */
#define T_KEY PROTOID ":key_extract"

/**
 * @brief t_verify: HMAC key for verify.
 */
#define T_VERIFY PROTOID ":verify"

/**
 * @brief m_expand: HKDF-Expand info for deriving the keys blob.
 */
#define M_EXPAND PROTOID ":key_expand"

/**
 * @brief The literal "Server" tail of auth_input (v2 and v3), without ENCAP.
 */
#define SERVER "Server"

/**
 * @brief H(x,t) for ntor-v2: HMAC-SHA256 of msg keyed by the NUL-terminated
 * tag.
 * @param msg The message to authenticate (in: x_len bytes; the tag is used as
 *            the HMAC key, not appended to msg).
 * @param x_len Message length (in: bytes).
 * @param tag The domain-separation tag, used as the HMAC key (in:
 *            NUL-terminated C string, its strlen is the key length).
 * @param out Where the MAC goes (out: 32 bytes; undefined on failure).
 * @return 0 on success; -1 when no backend is installed or the backend fails
 * to produce a full tag.
 */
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

/**
 * @brief The v2 key schedule: KEY_SEED = H(secret_input, t_key), verify =
 * H(secret_input, t_verify), then HKDF-Expand with m_expand.
 * @param secret_input The concatenation both sides agreed on (in:
 *                     secret_input_len bytes).
 * @param secret_input_len Its length (in: bytes).
 * @param keys Where the keys blob goes (out: TM_NTOR_KEYS_LEN bytes, Kf and Kb
 *             included; undefined on failure).
 * @param verify_out Where the verify string goes (out: 32 bytes; may be NULL,
 *                   in which case verify is computed but not copied).
 * @return 0 on success; -1 when either HMAC operation or HKDF-Expand fails. On
 * failure, keys and verify_out may be partially written and must not be used.
 * @note Rejecting an all-zero DH result is the caller's job, done on the EXP
 * outputs before this runs.
 */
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

/**
 * @brief Decides whether a Diffie-Hellman result is the degenerate all-zero
 * value the spec says to reject.
 * @param src The bytes to inspect (in: n bytes).
 * @param n Byte count (in: bytes; zero returns 1 without reading src).
 * @return 1 when every byte is zero, 0 otherwise.
 */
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

/**
 * @brief The ntor-v3 PROTOID: the domain-separation root of every v3 tag and
 * hash.
 * The v3 notation the tags and the helpers below implement: H(s,t) is SHA3_256
 * over ENCAP(t) then s, MAC(k,msg,t) is SHA3_256 over ENCAP(t), ENCAP(k) then
 * msg, KDF(s,t) is SHAKE256 over ENCAP(t) then s, and ENC is AES-256-CTR from a
 * zero counter. ENCAP(s) is the 8-byte big-endian length of s followed by s.
 * The normal CM is an extension list: an N_EXTENSIONS byte then that many
 * EXT_FIELD_TYPE, EXT_FIELD_LEN and EXT_FIELD entries, so an empty extension
 * list is the single byte 0x00. The encrypted client field is MSG; the
 * plaintext server field is SM, and its encrypted wire field is also MSG.
 */
#define PROTOID3 "ntor3-curve25519-sha3_256-1"

/**
 * @brief kdf_phase1 tag: the v3 phase-1 KDF.
 */
#define T3_MSGKDF PROTOID3 ":kdf_phase1"

/**
 * @brief msg_mac tag of the v3 MAC.
 */
#define T3_MSGMAC PROTOID3 ":msg_mac"

/**
 * @brief key_seed tag of v3_keyseed.
 */
#define T3_KEYSEED PROTOID3 ":key_seed"

/**
 * @brief verify tag: the domain-separation tag for the verify hash.
 */
#define T3_VERIFY PROTOID3 ":verify"

/**
 * @brief kdf_final tag: seeds the key split.
 */
#define T3_FINAL PROTOID3 ":kdf_final"

/**
 * @brief auth_final tag of the reply AUTH.
 */
#define T3_AUTH PROTOID3 ":auth_final"

/**
 * @brief The default fixed VER for the plain v3 client and server paths: the 14
 * protocol bytes of "circuit extend".
 * VER is an optional shared verification string, and the spec leaves its value
 * open (docs/torspec/spec/tor-spec/create-created-cells.md#ntor-v3).
 * docs/decisions/ADR-003-ntor-v3-mandatory.md records this repository's fixed
 * local choice; it is not a Tor-spec requirement. The client
 * tm_ntor3_client_create_x and tm_ntor3_client_finish_x variants allow fixed
 * vectors with another VER. The C array also contains a terminating NUL;
 * T3_VER_LEN excludes it from the protocol value.
 */
static const uint8_t T3_VER[] = "circuit extend";

/**
 * @brief Bytes in the fixed v3 VER, excluding the C string's terminating NUL.
 */
#define T3_VER_LEN 14

/**
 * @brief Appends ENCAP(s) to a buffer: the 8-byte big-endian length of s, then
 * s itself.
 * @param buf Buffer to append to (in/out).
 * @param s The bytes to encapsulate (in: s_len bytes; may be NULL when s_len is
 *          zero; an empty s still gets its 8-byte header).
 * @param s_len Length of s (in: bytes).
 * @note The tm_buf append results are ignored, so growth failure is not
 * reported and buf can be partial.
 */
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

/**
 * @brief H(s,t) for ntor-v3: SHA3-256 over ENCAP(tag) then s.
 * @param tag The unencapsulated tag bytes (in: tag->bytes and tag->len,
 *            normally from tagbuf; this call encapsulates a copy in its scratch
 *            buffer).
 * @param s The message (in: s_len bytes, appended after the encapsulated tag).
 * @param s_len Message length (in: bytes).
 * @param out Where the digest goes (out: 32 bytes; undefined on failure).
 * @return 0 on success; -1 when no backend is installed or SHA3-256 fails. The
 * scratch buffer is released before return; buffer growth failures are not
 * separately reported.
 */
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

/**
 * @brief MAC(k,msg,t) for ntor-v3: SHA3-256 over ENCAP(tag), ENCAP(key), then
 * msg.
 * @param key The MAC key (in: 32 bytes, encapsulated by this call).
 * @param tag The unencapsulated domain-separation tag (in: plain bytes buffer
 *            from tagbuf).
 * @param msg The message (in: msg_len bytes, appended unchanged).
 * @param msg_len Message length (in: bytes).
 * @param out Where the MAC goes (out: 32 bytes; undefined on failure).
 * @return 0 on success; -1 when no backend is installed or SHA3-256 fails. The
 * scratch buffer is released before return; buffer growth failures are not
 * separately reported.
 */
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

/**
 * @brief Points a throwaway buffer at a literal tag so h3 and mac3 can take it
 * as an input.
 * @param tag Buffer to fill (out: bytes alias the literal and len is its length
 *            without the NUL; nothing is allocated).
 * @param str The tag literal (in: NUL-terminated C string; the bytes are taken
 *            from it, without an ENCAP header).
 * @note tag does not own str and must never be passed to tm_buf_free.
 */
static void
tagbuf (tm_buf * tag, const char * str)
{
    tm_buf_init(tag);
    tag->bytes = (uint8_t *) str;
    tag->len   = strlen(str);
}

/**
 * @brief Derives ntor_key_seed: SHA3-256 over ENCAP(T3_KEYSEED) then the v3
 * secret input.
 * @param secret_input_v3 The v3 secret input (in: secret_input_len bytes).
 * @param secret_input_len Its length (in: bytes).
 * @param out Where the seed goes (out: 32 bytes; undefined on failure).
 * @return 0 on success; -1 when no backend is installed or SHA3-256 fails.
 */
static int
v3_keyseed (const uint8_t secret_input_v3[], size_t secret_input_len,
            uint8_t out[32])
{
    tm_buf tag;
    tagbuf(&tag, T3_KEYSEED);
    return h3(&tag, secret_input_v3, secret_input_len, out);
}

/**
 * @brief The final partition: SHAKE256 over ENCAP(T3_FINAL) then the seed, cut
 * into ENC_KEY and the keys blob.
 * @param seed The ntor_key_seed (in: 32 bytes).
 * @param keys Where the keys blob goes (out: TM_NTOR_KEYS_LEN bytes; undefined
 *             on failure).
 * @param enc_key Where ENC_KEY goes, the key that encrypts the server MSG (out:
 *                32 bytes; undefined on failure).
 * @return 0 on success; nonzero when no backend is installed or the XOF fails
 * (the reference backend uses -1), in which case neither buffer is usable.
 * @note The XOF is squeezed once as ENC_KEY(32) | keys(92), so ENC_KEY and the
 * keys blob never come from two different streams. Buffer growth failures are
 * not separately reported.
 */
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

/* Low-level finish variant for caller-supplied VER and reply MSG. */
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
    const uint8_t * encrypted_cm = hdata + 96; /* MSG: encrypted CM */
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
    uint8_t msg1[1] = {0x00}, encrypted_msg1[1]; /* SM = 0x00; wire MSG */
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
