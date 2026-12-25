/**
 * @file
 * @brief The ntor (HTYPE 2) and ntor-v3 (HTYPE 3) circuit handshakes from the
 * caller side: the HDATA shapes, the handshake state, and the entry points per
 * version.
 * Implements docs/torspec/spec/tor-spec/create-created-cells.md (#ntor,
 * #ntor-v3). ntor.c writes the envelope; the caller chooses use3 according to
 * docs/decisions/ADR-003-ntor-v3-mandatory.md.
 * Read before the prototypes: the state objects are plain caller-owned memory,
 * allocated by whoever starts the handshake and handed back to the matching
 * finish call; the keys blob (TM_NTOR_KEYS_LEN) is the shared result both sides
 * derive; and every cryptographic step is a crypto.h dispatcher call, so a -1
 * can mean a rejected peer, a host that never installed the crypto backend, or
 * a local allocation/framing failure. The v3 create_x entry point clears its
 * state before filling it; finish calls replay state rather than refilling it.
 */
#ifndef TORMIN_NTOR_H
#define TORMIN_NTOR_H
#include <stdint.h>
#include <stddef.h>
#include "../common/util.h"

/**
 * @brief Bytes of the ntor-v2 client HDATA: NODEID(20) | KEYID(32) |
 * CLIENT_KP(32).
 * The relay identity digest, the relay onion public key and the client
 * ephemeral public key, in the order the client sends them.
 */
#define TM_NTOR_HDATA_CLIENT_LEN 84

/**
 * @brief Bytes of the ntor-v2 reply HDATA: SERVER_KP(32) | AUTH(32).
 * Y then AUTH, in the order the relay sends them; tm_ntor_client_finish
 * refuses any other length.
 */
#define TM_NTOR_HDATA_SERVER_LEN 64

/**
 * @brief Bytes of the keys blob both sides derive: Df(20) | Db(20) | Kf(16) |
 * Kb(16) | nonce(20).
 * The circuit layer consumes it at exactly those offsets: Df seeds the
 * forward digests, Db the reverse ones, and Kf and Kb are the two rolling
 * cipher streams.
 */
#define TM_NTOR_KEYS_LEN 92

/**
 * @brief The relay-side ntor onion keypair (b, B).
 * Made by tm_ntor_keygen: B is what the relay publishes as KEYID and b is
 * what it multiplies with. Both are curve25519 values, not Ed25519 identity
 * keys.
 */
typedef struct
{
    /**
     * @brief The 32-byte curve25519 secret b.
     */
    uint8_t priv[32],
    /**
     * @brief The 32-byte public key B, sent as KEYID.
     */
    pub[32];
} tm_ntor_keys;

/**
 * @brief Generates the relay-side ntor onion keypair.
 * @param keypair Where both halves go (out: priv and pub; must be non-NULL).
 * @return 0 on success; -1 when the backend cannot generate a keypair or none
 * is installed. After -1, do not use keypair; neither output half is guaranteed.
 */
int tm_ntor_keygen (tm_ntor_keys * keypair);

/**
 * @brief Wraps a finished HDATA in its envelope: HTYPE as 2 big-endian bytes,
 * HDATA_LEN as 2, then HDATA.
 * @param dst Buffer to append the envelope to (in/out: left holding the whole
 *            handshake body when all appends succeed).
 * @param use3 Which handshake to name (in: nonzero for ntor-v3, HTYPE 0x0003;
 *             zero for ntor-v2, HTYPE 0x0002).
 * @param hdata The handshake payload to wrap (in: bytes[0..len) and len are
 *              taken from this buffer).
 * @note The caller selects use3; this function only serializes that choice.
 * ADR-003-ntor-v3-mandatory.md records the selection policy, not an automatic
 * decision made here.
 * @note Nothing is reported: buffer growth failures inside tm_buf_put and
 * tm_buf_put_be are ignored, so the output can be partial and the void return
 * cannot be used to detect them.
 */
void tm_ntor_pack_hdata (tm_buf * dst, int use3, const tm_buf * hdata);

/**
 * @brief The client-side ntor-v2 state carried between create and finish.
 * The caller allocates it, hands it to tm_ntor_client_create and passes the
 * same object to tm_ntor_client_finish; the fields are the values the AUTH
 * check has to replay. Treat them as private, and treat a finished or rejected
 * state as dead.
 */
typedef struct
{
    /**
     * @brief Ephemeral secret x.
     */
    uint8_t x[32],
    /**
     * @brief Ephemeral public X, sent as CLIENT_KP.
     */
    X[32],
    /**
     * @brief Relay onion public key B, kept to replay.
     */
    B[32],
    /**
     * @brief The 20-byte NODEID, SHA1(DER(K_rsa)), replayed into HDATA and into
     * both hash inputs.
     */
    id_digest[20];
} tm_ntor_cstate;

/**
 * @brief Starts an ntor-v2 handshake: makes the ephemeral keypair and builds
 * the CREATE2 HDATA payload.
 * @param state State to fill in and hand back to tm_ntor_client_finish (out: x,
 *              X, B and id_digest; filled field by field, not cleared first).
 * @param id_digest The relay identity digest (in: 20 bytes, the
 *                  SHA1(DER(K_rsa)) this relay is known by).
 * @param B The relay onion public key (in: 32 bytes, the KEYID it published).
 * @param hdata_out Buffer to append the HDATA payload to (in/out: id_digest then
 *                  B then X).
 * @return 0 on success; -1 when the backend cannot generate the ephemeral
 * keypair or none is installed.
 * @note The tm_buf append results are ignored, so buffer growth failure is not
 * reported and hdata_out can be partial.
 */
int tm_ntor_client_create (tm_ntor_cstate * state, const uint8_t id_digest[20],
                           const uint8_t B[32], tm_buf * hdata_out);

/**
 * @brief Verifies the CREATED2 reply, proves the relay knows the onion key,
 * and fills in the keys blob.
 * @param state The state create returned (in: x, X, B and id_digest are
 *              replayed; nothing is written).
 * @param hdata The reply HDATA (in: exactly TM_NTOR_HDATA_SERVER_LEN bytes, Y
 *              then AUTH).
 * @param hlen Its length (in: any other value is refused).
 * @param keys Where the keys blob goes (out: TM_NTOR_KEYS_LEN bytes).
 * @return 0 when the reply authenticates; -1 for a wrong length, an all-zero Y,
 * a degenerate shared secret, a backend failure, or an AUTH that does not match
 * the one computed here.
 * @note keys is written before AUTH is checked, so on -1 the blob is not usable
 * and must be discarded. The state is not modified. Local tm_buf append
 * results are ignored; growth failure is not reported and can make hash inputs
 * partial.
 * @see tm_ntor_server_handle
 */
int tm_ntor_client_finish (tm_ntor_cstate * state, const uint8_t * hdata,
                           size_t hlen, uint8_t keys[TM_NTOR_KEYS_LEN]);

/**
 * @brief Relay side of ntor-v2: checks the CREATE2 HDATA, makes the reply, and
 * fills in the same keys blob.
 * @param onion The relay ntor onion keypair (in: pub is matched against KEYID,
 *              priv does the DH).
 * @param id_digest_expected The digest this relay is known by (in: 20 bytes,
 *                           matched against NODEID).
 * @param hdata The client HDATA (in: exactly TM_NTOR_HDATA_CLIENT_LEN bytes,
 *              NODEID then B then X).
 * @param hlen Its length (in: any other value is refused).
 * @param reply_hdata Buffer to append the reply to (in/out: Y then AUTH,
 *                    unwrapped).
 * @param keys Where the keys blob goes (out: TM_NTOR_KEYS_LEN bytes).
 * @return 0 when the request is accepted; -1 for a wrong length, a KEYID or
 * NODEID that is not this relay, a degenerate shared secret, or a backend
 * failure.
 * @note keys may be written before a later failure, so on -1 the blob is not
 * usable. The tm_buf append results, including local hash-input buffers, are
 * ignored, so growth failure is not reported and reply_hdata can be partial.
 * Nothing here writes the envelope: pass reply_hdata to tm_ntor_pack_hdata.
 */
int tm_ntor_server_handle (const tm_ntor_keys * onion,
                           const uint8_t        id_digest_expected[20],
                           const uint8_t * hdata, size_t hlen,
                           tm_buf * reply_hdata,
                           uint8_t  keys[TM_NTOR_KEYS_LEN]);

/**
 * @brief Minimum bytes of an ntor-v3 client HDATA: ID(32) | B(32) | X(32) |
 * encrypted CM (at least 1 byte) | msg_mac(32).
 * The total length is 128 + cmlen. The relay side derives cmlen as hlen minus
 * 128, rejects lengths below this minimum and CMs above 256 bytes, so this macro
 * is the floor of a valid request, not its total.
 */
#define TM_NTOR3_HDATA_CLIENT_LEN 129

/**
 * @brief The client-side ntor-v3 state carried between create and finish.
 * The caller allocates it; create_x clears and fills it from scratch, and finish
 * replays it to rebuild the verify string and reply AUTH. The saved msg_mac is
 * replayed in the AUTH input rather than recomputed. Treat the fields as private,
 * and treat a finished or rejected state as dead.
 */
typedef struct
{
    /**
     * @brief Ephemeral secret x.
     */
    uint8_t x[32],
    /**
     * @brief Ephemeral public X, sent as CLIENT_PK.
     */
    X[32],
    /**
     * @brief Relay onion public key B.
     */
    B[32],
    /**
     * @brief The 32-byte Ed25519 relay identity ID.
     */
    ID[32],
    /**
     * @brief DH result Bx = EXP(B,x).
     */
    Bx[32],
    /**
     * @brief MAC over ID|B|X|encrypted CM, sent as MAC and replayed into the
     * AUTH input.
     */
    msg_mac[32];
} tm_ntor3_cstate;

/**
 * @brief Starts an ntor-v3 handshake: fresh ephemeral keypair, then the CREATE2
 * HDATA payload with the fixed VER and an empty CM.
 * @param state State to fill in from scratch and hand back to
 *              tm_ntor3_client_finish (out on success).
 * @param B The relay onion public key (in: 32 bytes).
 * @param ID The relay Ed25519 identity (in: 32 bytes).
 * @param hdata_out Buffer to append the HDATA payload to (in/out: ID then B then
 *                  X then the encrypted CM then msg_mac).
 * @return 0 on success; -1 when the backend cannot generate the ephemeral
 * keypair or a later create_x step fails.
 * @note It delegates to tm_ntor3_client_create_x with T3_VER and a CM of the
 * single 0x00 byte, the empty extension list. Buffer append failures are not
 * reported; see tm_ntor3_client_create_x.
 */
int tm_ntor3_client_create (tm_ntor3_cstate * state, const uint8_t B[32],
                            const uint8_t ID[32], tm_buf * hdata_out);

/**
 * @brief ntor-v3 create with every input fixed, the shape the official test
 * vectors drive: builds the CREATE2 HDATA payload.
 * @param state State cleared at entry and filled on success (out on success:
 *              x, X, B, ID, Bx and msg_mac). On failure it may be partial and
 *              must be discarded.
 * @param x The ephemeral secret to use (in: 32 bytes; copied into state->x and
 *          replayed by finish).
 * @param X The matching public value (in: 32 bytes; sent as CLIENT_PK).
 * @param B The relay onion public key (in: 32 bytes).
 * @param ID The relay Ed25519 identity (in: 32 bytes).
 * @param ver The VER bytes to hash (in: verlen bytes; the plain path passes
 *            T3_VER).
 * @param verlen VER length (in: bytes; it is encapsulated, so an empty VER still
 *               contributes its 8-byte header).
 * @param cm The client CM, an extension list (in: cmlen bytes; the plain path
 *           passes the single 0x00 byte).
 * @param cmlen CM length (in: bytes).
 * @param hdata_out Buffer to append the unwrapped HDATA payload to (in/out: ID
 *                  then B then X then the encrypted CM then msg_mac).
 * @return 0 on success; -1 when X25519 fails or Bx is all-zero, a hash, KDF or
 * encryption operation fails, or encrypted_cm cannot be allocated. Buffer append
 * failures, including local hash-input buffers, are not reported.
 * @note The CM is encrypted with AES-256-CTR from a zero counter under the
 * phase-1 key, and msg_mac covers ID|B|X|the encrypted CM. The appended bytes
 * are unwrapped HDATA; use tm_ntor_pack_hdata for the CREATE2/EXTEND2 envelope.
 * Ignored tm_buf growth failures can leave hdata_out partial even when this
 * function returns 0.
 */
int tm_ntor3_client_create_x (tm_ntor3_cstate * state, const uint8_t x[32],
                              const uint8_t X[32], const uint8_t B[32],
                              const uint8_t ID[32], const uint8_t * ver,
                              size_t verlen, const uint8_t * cm, size_t cmlen,
                              tm_buf * hdata_out);

/**
 * @brief ntor-v3 finish with VER fixed by the caller: checks the CREATED2 reply
 * and fills in the keys blob.
 * @param state The state create filled in (in: x, X, B, ID, Bx and msg_mac are
 *              replayed; nothing is written).
 * @param hdata The reply HDATA (in: at least 64 bytes, Y then AUTH; any
 *              remaining bytes are the encrypted MSG1, possibly empty).
 * @param hlen Its length (in: below 64 is refused; the MSG1 is what is left after
 *             the first 64 bytes).
 * @param ver The VER bytes both sides hash (in: verlen bytes; the plain path
 *            passes T3_VER).
 * @param verlen VER length (in: bytes).
 * @param keys Where the keys blob goes (out: TM_NTOR_KEYS_LEN bytes).
 * @return 0 when the reply authenticates and final key derivation succeeds; -1
 * for a short HDATA, an all-zero Y, a degenerate shared secret, a backend, hash
 * or KDF failure, or an AUTH that does not match the one computed here.
 * @note Pass exactly the VER the peer used, or every MAC misses: this is the
 * entry point for test vectors that pin a VER other than T3_VER. keys is derived
 * only after AUTH succeeds; discard it on every nonzero return.
 * @note Local tm_buf append results are ignored; growth failure is not reported
 * and can make authentication inputs partial. The encrypted MSG1 is
 * authenticated but is not decrypted or otherwise validated here; only the keys
 * blob is returned.
 */
int tm_ntor3_client_finish_x (tm_ntor3_cstate * state, const uint8_t * hdata,
                              size_t hlen, const uint8_t * ver, size_t verlen,
                              uint8_t keys[TM_NTOR_KEYS_LEN]);

/**
 * @brief Verifies the ntor-v3 CREATED2 reply with the fixed T3_VER and fills in
 * the keys blob.
 * @param state The state create filled in (in: x, X, B, ID, Bx and msg_mac are
 *              replayed; nothing is written).
 * @param hdata The reply HDATA (in: at least 64 bytes, Y then AUTH; any
 *              remaining bytes are the encrypted MSG1, possibly empty).
 * @param hlen Its length (in: below 64 is refused).
 * @param keys Where the keys blob goes (out: TM_NTOR_KEYS_LEN bytes).
 * @return 0 when the reply authenticates and final key derivation succeeds; -1
 * for a short HDATA, an all-zero Y, a degenerate shared secret, a backend, hash
 * or KDF failure, or an AUTH mismatch.
 * @note The normal client call: it delegates to tm_ntor3_client_finish_x with
 * T3_VER. Call the _x form only to drive test vectors with another VER. Discard
 * keys on every nonzero return.
 * @note Local tm_buf append results are ignored; growth failure is not reported
 * and can make authentication inputs partial. As in tm_ntor3_client_finish_x,
 * the encrypted MSG1 is authenticated but not decrypted or otherwise validated
 * here.
 */
int tm_ntor3_client_finish (tm_ntor3_cstate * state, const uint8_t * hdata,
                            size_t hlen, uint8_t keys[TM_NTOR_KEYS_LEN]);

/**
 * @brief Relay side of ntor-v3: checks the CREATE2 HDATA and its CM, then builds
 * the reply HDATA payload and the keys blob.
 * @param onion The relay ntor onion keypair (in: pub is matched against B, priv
 *              does the DH).
 * @param ID_expected The Ed25519 identity this relay answers for (in: 32 bytes,
 *                    matched against ID).
 * @param hdata The client HDATA (in: at least TM_NTOR3_HDATA_CLIENT_LEN bytes,
 *              ID then B then X then the encrypted CM then msg_mac).
 * @param hlen Its length (in: below 129 is refused, and the CM is taken as hlen
 *             minus 128; a CM above 256 bytes is refused).
 * @param reply_hdata Buffer to append the reply to (in/out: Y then AUTH then the
 *                    encrypted MSG1, unwrapped).
 * @param keys Where the keys blob goes (out: TM_NTOR_KEYS_LEN bytes).
 * @return 0 when the request is accepted; -1 for a wrong length, a B or ID that
 * is not this relay, a msg_mac mismatch, a malformed or oversized CM, a
 * degenerate shared secret, or a key-generation or other backend failure.
 * @note The CM is decrypted and parsed as an extension list and must consume
 * exactly cmlen bytes. This server uses the fixed T3_VER; its MSG1 is the single
 * 0x00 extension encrypted under ENC_KEY. The server receives no client AUTH to
 * compare.
 * @note keys and reply_hdata may have been written before a later failure; on
 * -1, discard both. The tm_buf append failures, including local hash-input
 * buffers, are ignored. Nothing here writes the envelope: pass reply_hdata to
 * tm_ntor_pack_hdata.
 */
int tm_ntor3_server_handle (const tm_ntor_keys * onion,
                            const uint8_t        ID_expected[32],
                            const uint8_t * hdata, size_t hlen,
                            tm_buf * reply_hdata,
                            uint8_t  keys[TM_NTOR_KEYS_LEN]);

#endif
