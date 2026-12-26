/**
 * @file
 * @brief The ntor and ntor-v3 circuit handshakes (HTYPE 2 and HTYPE 3, where
 * HTYPE is the handshake type) from the caller side: handshake data (HDATA)
 * shapes, handshake state, and entry points per version.
 *
 * State objects are caller-owned and passed from create to the matching
 * finish; the keys blob (TM_NTOR_KEYS_LEN) is the shared result. Every
 * cryptographic step dispatches through the crypto API, so -1 can mean a
 * rejected peer, a missing backend, or a local allocation or framing failure.
 * Callers select ntor-v3 or legacy ntor according to ADR-003.
 *
 * @par Spec
 * - docs/torspec/spec/tor-spec/create-created-cells.md#ntor
 * - docs/torspec/spec/tor-spec/create-created-cells.md#ntor-v3
 * - docs/torspec/spec/tor-spec/create-created-cells.md#additional-data
 */
#ifndef TORMIN_NTOR_H
#define TORMIN_NTOR_H
#include <stddef.h>
#include <stdint.h>
#include "../common/util.h"

/**
 * @brief Bytes of the ntor-v2 client handshake data (HDATA): NODEID(20) |
 * KEYID(32) | CLIENT_KP(32).
 *
 * NODEID is SHA1(DER(KP_relayid_id)), the relay RSA identity digest; KEYID is
 * the relay onion public key B; CLIENT_KP is the client ephemeral public key
 * X. Their offsets are 0, 20, and 52.
 */
#define TM_NTOR_HDATA_CLIENT_LEN 84

/**
 * @brief Bytes of the ntor-v2 reply handshake data (HDATA): SERVER_KP(32) |
 * AUTH(32).
 *
 * SERVER_KP is Y at offset 0; AUTH is at offset 32. tm_ntor_client_finish()
 * refuses any other length.
 */
#define TM_NTOR_HDATA_SERVER_LEN 64

/**
 * @brief Bytes of the keys blob both sides derive: Df(20) | Db(20) | Kf(16) |
 * Kb(16) | nonce(20).
 *
 * Df occupies offsets 0-19, Db 20-39, Kf 40-55, Kb 56-71, and nonce 72-91. Df
 * seeds the forward digests, Db the reverse ones, and Kf and Kb are the two
 * rolling cipher streams. The final 20 bytes are the nonce for the
 * hidden-service protocol.
 */
#define TM_NTOR_KEYS_LEN 92

/**
 * @brief The relay-side ntor onion keypair (b, B).
 *
 * tm_ntor_keygen() fills priv with the secret b and pub with the public B. B
 * is the curve25519 public key published as KEYID; b is the corresponding
 * private key used for DH. These are not Ed25519 identity keys.
 */
typedef struct
{
    /**
     * @brief The 32-byte curve25519 secret b.
     */
    uint8_t priv[32],
        /**
         * @brief The 32-byte curve25519 public key B, sent as KEYID.
         */
        pub[32];
} tm_ntor_keys;

/**
 * @brief Generate the relay-side ntor onion keypair.
 * @param keypair Where both halves go (out: priv and pub; must be non-NULL).
 * @return 0 on success; -1 when the backend cannot generate a keypair or no
 *         backend is installed. After -1, neither half may be used.
 */
int tm_ntor_keygen (tm_ntor_keys * keypair);

/**
 * @brief Wrap handshake data (HDATA) in its CREATE2/EXTEND2 envelope: HTYPE,
 * HLEN, then HDATA, with each length field big-endian.
 * @param dst Buffer to append the envelope to (in/out; holds the whole
 *            handshake body when all appends succeed).
 * @param use3 Nonzero selects ntor-v3 (HTYPE 0x0003); zero selects ntor-v2
 *             (HTYPE 0x0002).
 * @param hdata Handshake payload to wrap (in: bytes[0..len); off is not
 *              consulted).
 * @note The caller selects use3; this function only serializes that choice.
 * @note No append failure is reported, so dst can be partial. hdata->len is
 * written to HLEN truncated to its low 16 bits; callers must supply a
 * representable length.
 */
void tm_ntor_pack_hdata (tm_buf * dst, int use3, const tm_buf * hdata);

/**
 * @brief The client-side ntor-v2 state carried between create and finish.
 *
 * The caller allocates it, passes it to tm_ntor_client_create() and then the
 * same object to tm_ntor_client_finish(). The fields hold the values the AUTH
 * check must replay. Treat them as private and a finished or rejected state as
 * dead.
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
         * @brief The 20-byte NODEID, SHA1(DER(KP_relayid_id)), replayed into
         * HDATA and both hash inputs.
         */
        id_digest[20];
} tm_ntor_cstate;

/**
 * @brief Start an ntor-v2 handshake: create the ephemeral keypair and build the
 * CREATE2 HDATA payload.
 * @param state State to fill in and hand to tm_ntor_client_finish() (out: x, X,
 *              B, id_digest; filled field by field, not cleared first). On
 *              failure, discard state.
 * @param id_digest Relay identity digest (in: 20 bytes,
 *                  SHA1(DER(KP_relayid_id))).
 * @param B Relay onion public key (in: 32 bytes, the KEYID it published).
 * @param hdata_out Buffer to append the HDATA payload to (in/out: id_digest,
 *                  then B, then X).
 * @return 0 on success; -1 when the backend cannot generate the ephemeral
 *         keypair or no backend is installed.
 * @note Buffer append results are ignored, so a failure can leave hdata_out
 * partial and is not reported.
 */
int tm_ntor_client_create (tm_ntor_cstate * state, const uint8_t id_digest[20],
                           const uint8_t B[32], tm_buf * hdata_out);

/**
 * @brief Verify the CREATED2 reply, prove the relay knows the onion key, and
 * fill in the keys blob.
 * @param state State filled by tm_ntor_client_create() (in: x, X, B, and
 *              id_digest are replayed; not modified).
 * @param hdata Reply HDATA (in: exactly TM_NTOR_HDATA_SERVER_LEN bytes, Y then
 *              AUTH).
 * @param hlen Byte count (in: any other value is refused).
 * @param keys Keys blob destination (out: TM_NTOR_KEYS_LEN bytes).
 * @return 0 when the reply authenticates; -1 for a wrong length, an all-zero
 *         Y, a degenerate shared secret, a backend failure, or an AUTH
 *         mismatch.
 * @note keys may be written before AUTH is checked; discard it on -1. Buffer
 * append results are ignored, so growth failure can make hash inputs partial.
 * @see tm_ntor_server_handle()
 */
int tm_ntor_client_finish (tm_ntor_cstate * state, const uint8_t * hdata,
                           size_t hlen, uint8_t keys[TM_NTOR_KEYS_LEN]);

/**
 * @brief Relay side of ntor-v2: check the CREATE2 HDATA, build the reply, and
 * fill in the same keys blob.
 * @param onion Relay ntor onion keypair (in: pub is matched against KEYID; priv
 *              does the DH).
 * @param id_digest_expected Digest this relay is known by (in: 20 bytes,
 *                           matched against NODEID).
 * @param hdata Client HDATA (in: exactly TM_NTOR_HDATA_CLIENT_LEN bytes, NODEID
 *              then KEYID (B) then CLIENT_KP (X)).
 * @param hlen Byte count (in: any other value is refused).
 * @param reply_hdata Buffer to append the reply to (in/out: SERVER_KP (Y) then
 *                    AUTH, unwrapped).
 * @param keys Keys blob destination (out: TM_NTOR_KEYS_LEN bytes).
 * @return 0 when the request is accepted; -1 for a wrong length, a KEYID or
 *         NODEID that is not this relay, a degenerate shared secret, or a
 *         backend failure.
 * @note keys may be written before a later failure; discard it on -1. The -1
 * paths return before reply_hdata is appended. Buffer append results,
 * including local hash inputs and the reply, are ignored, so 0 can leave
 * reply_hdata partial. reply_hdata is unwrapped; pass it to
 * tm_ntor_pack_hdata().
 */
int tm_ntor_server_handle (const tm_ntor_keys * onion,
                           const uint8_t        id_digest_expected[20],
                           const uint8_t * hdata, size_t hlen,
                           tm_buf * reply_hdata,
                           uint8_t  keys[TM_NTOR_KEYS_LEN]);

/**
 * @brief Minimum bytes of ntor-v3 client handshake data (HDATA): NODEID(32) |
 * KEYID(32) | CLIENT_PK(32) | MSG (at least 1 byte) | MAC(32).
 *
 * The total is 128 + cmlen, where cmlen is the CM length.
 * tm_ntor3_server_handle() rejects lengths below this minimum and CMs above 256
 * bytes; that ceiling is a local bound.
 */
#define TM_NTOR3_HDATA_CLIENT_LEN 129

/**
 * @brief The client-side ntor-v3 state carried between create and finish.
 *
 * The caller allocates it; tm_ntor3_client_create_x() clears and fills it from
 * scratch, and the finish calls replay it to rebuild the verify string and
 * reply AUTH. The saved msg_mac is replayed in the AUTH input rather than
 * recomputed. Treat the fields as private and a finished or rejected state as
 * dead.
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
         * @brief Relay onion public key B, sent as KEYID.
         */
        B[32],
        /**
         * @brief The 32-byte Ed25519 relay identity ID, sent as NODEID.
         */
        ID[32],
        /**
         * @brief DH result Bx = EXP(B,x).
         */
        Bx[32],
        /**
         * @brief MAC over ID | B | X | MSG (the encrypted CM), sent as MAC and
         * replayed into the AUTH input.
         */
        msg_mac[32];
} tm_ntor3_cstate;

/**
 * @brief Start an ntor-v3 handshake: create a fresh ephemeral keypair, then the
 * CREATE2 HDATA payload with the fixed VER and a CM holding an empty extension
 * list (the single byte 0x00).
 * @param state State to fill from scratch and hand to tm_ntor3_client_finish()
 *              (out on success).
 * @param B Relay onion public key (in: 32 bytes).
 * @param ID Relay Ed25519 identity (in: 32 bytes).
 * @param hdata_out Buffer to append unwrapped HDATA to (in/out: ID, B, X, MSG,
 *                  msg_mac).
 * @return 0 on success; -1 when ephemeral key generation fails or a later
 *         tm_ntor3_client_create_x() step fails.
 * @note It generates x and X, then calls tm_ntor3_client_create_x() with
 * T3_VER and the one-byte CM. If key generation fails, state is not cleared.
 * @note Buffer append failures are not reported; see
 * tm_ntor3_client_create_x().
 */
int tm_ntor3_client_create (tm_ntor3_cstate * state, const uint8_t B[32],
                            const uint8_t ID[32], tm_buf * hdata_out);

/**
 * @brief ntor-v3 create with every input supplied: build the CREATE2 HDATA
 * payload.
 *
 * The shape the official test vectors drive: the caller pins x, X, VER, and CM.
 * The relationship between x and X is not checked.
 * @param state State cleared at entry and filled on success (out: x, X, B, ID,
 *              Bx, msg_mac). On failure it may be partial and must be
 *              discarded.
 * @param x Ephemeral secret to use (in: 32 bytes; copied and replayed by
 *          finish).
 * @param X Public value matching x (in: 32 bytes; sent as CLIENT_PK).
 * @param B Relay onion public key (in: 32 bytes).
 * @param ID Relay Ed25519 identity (in: 32 bytes).
 * @param ver VER bytes to encapsulate and hash (in: verlen bytes; may be NULL
 *            when verlen is zero; the plain path passes T3_VER).
 * @param verlen VER length (in: bytes; an empty VER still contributes its
 *               8-byte header).
 * @param cm Plaintext client CM to encrypt (in: cmlen bytes). The normal path
 *           supplies an extension list; this function also accepts arbitrary
 *           bytes for test vectors and does not validate the CM.
 * @param cmlen Plaintext CM length (in: bytes). A zero length is not rejected;
 *              a well-formed wire CM needs at least the N_EXTENSIONS byte.
 * @param hdata_out Buffer to append unwrapped HDATA to (in/out: ID, B, X, MSG,
 *                  msg_mac).
 * @return 0 on success; -1 when X25519 fails or Bx is all-zero, a hash, KDF, or
 *         encryption operation fails, or the temporary encrypted-CM allocation
 *         fails. Buffer append failures, including local hash inputs, are not
 *         reported.
 * @note The first 32 phase-1 bytes are ENC_K1 and the next 32 are MAC_K1. CM is
 * encrypted with AES-256-CTR from a zero counter under ENC_K1. msg_mac covers
 * ID | B | X | MSG, where MSG is the encrypted CM. The appended bytes are
 * unwrapped HDATA; call tm_ntor_pack_hdata() for the envelope.
 * @note Ignored tm_buf growth failures can leave hdata_out partial even when
 * this returns 0.
 */
int tm_ntor3_client_create_x (tm_ntor3_cstate * state, const uint8_t x[32],
                              const uint8_t X[32], const uint8_t B[32],
                              const uint8_t ID[32], const uint8_t * ver,
                              size_t verlen, const uint8_t * cm, size_t cmlen,
                              tm_buf * hdata_out);

/**
 * @brief ntor-v3 finish with a caller-supplied VER: check the CREATED2 reply
 * and fill in the keys blob.
 * @param state State filled by tm_ntor3_client_create_x() (in: x, X, B, ID, Bx,
 *              and msg_mac are replayed; not modified).
 * @param hdata Reply HDATA (in: at least 64 bytes, Y(32) then AUTH(32); any
 *              remaining bytes are the wire MSG (encrypted SM), possibly empty
 *              at this boundary).
 * @param hlen Byte count (in; below 64 is refused).
 * @param ver VER bytes to encapsulate and hash (in: verlen bytes; may be NULL
 *            when verlen is zero; the plain path passes T3_VER).
 * @param verlen VER length (in: bytes; an empty VER still contributes its
 *               8-byte encapsulation header).
 * @param keys Keys blob destination (out: TM_NTOR_KEYS_LEN bytes).
 * @return 0 when the reply authenticates and final key derivation succeeds;
 *         nonzero on failure (explicit rejection paths use -1): a short HDATA,
 *         an all-zero Y, a degenerate shared secret, a backend, hash or KDF
 *         failure, or an AUTH mismatch.
 * @note Pass exactly the VER the peer used, or every MAC misses. This entry
 * point is for test vectors that pin a VER other than T3_VER. keys is derived
 * only after AUTH succeeds; discard it on every nonzero return.
 * @note Buffer append results are ignored, so growth failure can make
 * authentication inputs partial. The wire MSG is authenticated but is not
 * decrypted, validated, or returned.
 */
int tm_ntor3_client_finish_x (tm_ntor3_cstate * state, const uint8_t * hdata,
                              size_t hlen, const uint8_t * ver, size_t verlen,
                              uint8_t keys[TM_NTOR_KEYS_LEN]);

/**
 * @brief Verify an ntor-v3 CREATED2 reply with the fixed T3_VER and fill in the
 * keys blob.
 * @param state State filled by tm_ntor3_client_create_x() (in: x, X, B, ID, Bx,
 *              and msg_mac are replayed; not modified).
 * @param hdata Reply HDATA (in: at least 64 bytes, Y(32) then AUTH(32); any
 *              remaining bytes are the wire MSG (encrypted SM), possibly empty
 *              at this boundary).
 * @param hlen Byte count (in; below 64 is refused).
 * @param keys Keys blob destination (out: TM_NTOR_KEYS_LEN bytes).
 * @return 0 when the reply authenticates and final key derivation succeeds;
 *         nonzero on failure (explicit rejection paths use -1): a short HDATA,
 *         an all-zero Y, a degenerate shared secret, a backend, hash or KDF
 *         failure, or an AUTH mismatch.
 * @note Delegates to tm_ntor3_client_finish_x() with T3_VER. Discard keys on
 * every nonzero return.
 * @note The wire MSG is authenticated but not decrypted, validated, or
 * returned; local buffer append failures are not reported.
 */
int tm_ntor3_client_finish (tm_ntor3_cstate * state, const uint8_t * hdata,
                            size_t hlen, uint8_t keys[TM_NTOR_KEYS_LEN]);

/**
 * @brief Relay side of ntor-v3: check the CREATE2 HDATA and its CM, then build
 * the reply HDATA payload and the keys blob.
 * @param onion Relay onion keypair (in: pub is matched against KEYID (B); priv
 *              does the DH).
 * @param ID_expected Ed25519 identity this relay answers for (in: 32 bytes,
 *                    matched against NODEID (ID)).
 * @param hdata Client HDATA (in: at least TM_NTOR3_HDATA_CLIENT_LEN bytes,
 *              NODEID (ID), KEYID (B), CLIENT_PK (X), MSG (encrypted CM), MAC
 *              (msg_mac)).
 * @param hlen Byte count (in: below 129 is refused, and the CM is hlen minus
 *             128; a CM above 256 bytes is refused by the local bound).
 * @param reply_hdata Buffer to append the reply to (in/out: Y, then AUTH, then
 *                    MSG (encrypted SM), unwrapped).
 * @param keys Keys blob destination (out: TM_NTOR_KEYS_LEN bytes).
 * @return 0 when the request is accepted; -1 for a wrong length, a B or ID that
 *         is not this relay, a msg_mac mismatch, a malformed or oversized CM,
 *         a degenerate shared secret, or a key-generation or other backend
 *         failure.
 * @note The CM is decrypted and parsed as an extension list that must consume
 * exactly cmlen bytes. The server uses the fixed T3_VER. Its plaintext SM is
 * the single byte 0x00; the wire MSG is that SM encrypted under ENC_KEY. The
 * server receives no client AUTH to compare.
 * @note keys may be written before a later failure; discard it on -1. The -1
 * paths return before reply_hdata is appended. Buffer append failures,
 * including local hash inputs and the final appends, are ignored, so 0 can
 * leave reply_hdata partial. reply_hdata is unwrapped; pass it to
 * tm_ntor_pack_hdata().
 */
int tm_ntor3_server_handle (const tm_ntor_keys * onion,
                            const uint8_t        ID_expected[32],
                            const uint8_t * hdata, size_t hlen,
                            tm_buf * reply_hdata,
                            uint8_t  keys[TM_NTOR_KEYS_LEN]);

#endif
