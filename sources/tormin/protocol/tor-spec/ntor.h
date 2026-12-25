/**
 * @file
 * @brief The ntor and ntor-v3 circuit handshakes (HTYPE 2 and HTYPE 3,
 * respectively; HTYPE is handshake type) from the caller side: handshake data
 * (HDATA) shapes, handshake state, and entry points per version.
 * Implements docs/torspec/spec/tor-spec/create-created-cells.md (#ntor and
 * #ntor-v3). sources/tormin/protocol/tor-spec/ntor.c writes the envelope; the
 * caller chooses use3 according to
 * docs/decisions/ADR-003-ntor-v3-mandatory.md.
 * Notation: HLEN is the two-byte HDATA length field; CM is the client
 * handshake message; VER is the shared verification string; SM is the server
 * handshake message; KDF means key-derivation function; HKDF means HMAC-based
 * key-derivation function; DH means Diffie-Hellman; EXP is the curve25519
 * shared-secret operation; DER means Distinguished Encoding Rules; AUTH is an
 * authentication tag; MAC is a message authentication code. ENCAP is the 8-byte
 * length-prefix encapsulation used by ntor-v3.
 * Read before the prototypes: the state objects are plain caller-owned memory,
 * allocated by whoever starts the handshake and handed back to the matching
 * finish call; the keys blob (TM_NTOR_KEYS_LEN) is the shared result both sides
 * derive; and every cryptographic step is a
 * sources/tormin/protocol/tor-spec/crypto.h dispatcher call, so a -1
 * can mean a rejected peer, a host that never installed the crypto backend, or
 * a local allocation/framing failure. The v3 tm_ntor3_client_create_x entry
 * point clears its state before filling it; the finish calls replay state
 * rather than refilling it.
 */
#ifndef TORMIN_NTOR_H
#define TORMIN_NTOR_H
#include <stdint.h>
#include <stddef.h>
#include "../common/util.h"

/**
 * @brief Bytes of the ntor-v2 client handshake data (HDATA): NODEID(20) |
 * KEYID(32) | CLIENT_KP(32).
 * NODEID is SHA1(DER(KP_relayid_id)), the relay RSA identity digest; KEYID is
 * the relay onion public key B; CLIENT_KP is the client ephemeral public key X.
 * They occupy bytes[0..20), bytes[20..52), and bytes[52..84), respectively.
 */
#define TM_NTOR_HDATA_CLIENT_LEN 84

/**
 * @brief Bytes of the ntor-v2 reply handshake data (HDATA): SERVER_KP(32) |
 * AUTH(32).
 * SERVER_KP is Y and occupies bytes[0..32); AUTH occupies bytes[32..64).
 * tm_ntor_client_finish refuses any other length.
 */
#define TM_NTOR_HDATA_SERVER_LEN 64

/**
 * @brief Bytes of the keys blob both sides derive: Df(20) | Db(20) | Kf(16) |
 * Kb(16) | nonce(20).
 * The offsets are Df bytes[0..20), Db bytes[20..40), Kf bytes[40..56), Kb
 * bytes[56..72), and nonce bytes[72..92). Df seeds the forward digests, Db the
 * reverse ones, and Kf and Kb are the two rolling cipher streams. The final 20
 * bytes are the nonce for the hidden-service protocol.
 */
#define TM_NTOR_KEYS_LEN 92

/**
 * @brief The relay-side ntor onion keypair (b, B).
 * tm_ntor_keygen fills priv with the secret b and pub with the public B. B is
 * the curve25519 public key published as KEYID; b is the corresponding private
 * key used for DH. These are not Ed25519 identity keys.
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
 * @brief Generates the relay-side ntor onion keypair.
 * @param keypair Where both halves go (out: priv and pub; must be non-NULL).
 * @return 0 on success; -1 when the backend cannot generate a keypair or none
 * is installed. After -1, do not use keypair; neither output half is
 * guaranteed.
 */
int tm_ntor_keygen (tm_ntor_keys * keypair);

/**
 * @brief Wraps handshake data (HDATA) in its CREATE2/EXTEND2 envelope: HTYPE
 * as 2 big-endian bytes, HLEN as 2 big-endian bytes, then HDATA.
 * @param dst Buffer to append the envelope to (in/out: left holding the whole
 *            handshake body when all appends succeed).
 * @param use3 Which handshake to name (in: nonzero for ntor-v3, HTYPE 0x0003;
 *             zero for ntor-v2, HTYPE 0x0002).
 * @param hdata The handshake payload to wrap (in: bytes[0..len) and len are
 *              taken from this buffer; off is not consulted).
 * @note The caller selects use3; this function only serializes that choice.
 * docs/decisions/ADR-003-ntor-v3-mandatory.md records the selection policy, not
 * an automatic decision made here.
 * @note Nothing is reported: buffer growth failures inside tm_buf_put and
 * tm_buf_put_be are ignored, so the output can be partial and the void return
 * cannot be used to detect them.
 * @note When all appends succeed, the complete bytes[0..len) are appended.
 * The implementation does not reject len greater than 65535: HLEN receives
 * only the low 16 bits of hdata->len, so such an input produces an inconsistent
 * envelope. Callers must provide a representable payload.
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
         * @brief The 20-byte NODEID, SHA1(DER(KP_relayid_id)), replayed into
         * HDATA and into both hash inputs.
         */
        id_digest[20];
} tm_ntor_cstate;

/**
 * @brief Starts an ntor-v2 handshake: makes the ephemeral keypair and builds
 * the CREATE2 HDATA payload.
 * @param state State to fill in and hand back to tm_ntor_client_finish (out: x,
 *              X, B and id_digest; filled field by field, not cleared first).
 *              On failure, discard state.
 * @param id_digest The relay identity digest (in: 20 bytes, the
 *                  SHA1(DER(KP_relayid_id)) this relay is known by).
 * @param B The relay onion public key (in: 32 bytes, the KEYID it published).
 * @param hdata_out Buffer to append the HDATA payload to (in/out: id_digest
 *                  then B then X).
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
 * @param state The state filled by tm_ntor_client_create (in: x, X, B and
 *              id_digest are replayed; this implementation does not write it).
 * @param hdata The reply HDATA (in: exactly TM_NTOR_HDATA_SERVER_LEN bytes, Y
 *              then AUTH).
 * @param hlen Its length (in: any other value is refused).
 * @param keys Where the keys blob goes (out: TM_NTOR_KEYS_LEN bytes).
 * @return 0 when the reply authenticates; -1 for a wrong length, an all-zero Y,
 * a degenerate shared secret, a backend failure, or an AUTH that does not match
 * the one computed here.
 * @note keys may be written before AUTH is checked, so on -1 the blob is not
 * usable and must be discarded. The state is not modified. Local tm_buf append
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
 *              NODEID then KEYID (B) then CLIENT_KP (X)).
 * @param hlen Its length (in: any other value is refused).
 * @param reply_hdata Buffer to append the reply to (in/out: SERVER_KP (Y) then
 *                    AUTH, unwrapped).
 * @param keys Where the keys blob goes (out: TM_NTOR_KEYS_LEN bytes).
 * @return 0 when the request is accepted; -1 for a wrong length, a KEYID or
 * NODEID that is not this relay, a degenerate shared secret, or a backend
 * failure.
 * @note keys may be written before a later failure, so on -1 the blob is not
 * usable. The -1 paths return before reply_hdata is appended. The tm_buf append
 * results, including local hash-input buffers, are ignored; a successful return
 * can therefore leave reply_hdata partial. Nothing here writes the envelope:
 * pass reply_hdata to tm_ntor_pack_hdata.
 */
int tm_ntor_server_handle (const tm_ntor_keys * onion,
                           const uint8_t        id_digest_expected[20],
                           const uint8_t * hdata, size_t hlen,
                           tm_buf * reply_hdata,
                           uint8_t  keys[TM_NTOR_KEYS_LEN]);

/**
 * @brief Minimum bytes of an ntor-v3 client handshake data (HDATA): NODEID(32)
 * | KEYID(32) | CLIENT_PK(32) | MSG (at least 1 byte) | MAC(32).
 * NODEID is ID, KEYID is B, CLIENT_PK is X, MSG is the encrypted CM, and MAC is
 * msg_mac. The total length is 128 + cmlen. The relay side derives cmlen as
 * hlen minus 128, rejects lengths below this minimum and CMs above 256 bytes,
 * so this macro is the floor of a valid request, not its total. The 256-byte
 * ceiling is a local implementation bound.
 */
#define TM_NTOR3_HDATA_CLIENT_LEN 129

/**
 * @brief The client-side ntor-v3 state carried between create and finish.
 * The caller allocates it; tm_ntor3_client_create_x clears and fills it from
 * scratch, and the finish calls replay it to rebuild the verify string and
 * reply AUTH. The saved msg_mac is replayed in the AUTH input rather than
 * recomputed. Treat the fields as private, and treat a finished or rejected
 * state as dead.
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
 * @brief Starts an ntor-v3 handshake: fresh ephemeral keypair, then the CREATE2
 * HDATA payload with the fixed VER and a CM containing an empty extension list
 * (the single byte 0x00).
 * @param state State to fill in from scratch and hand back to
 *              tm_ntor3_client_finish (out on success).
 * @param B The relay onion public key (in: 32 bytes).
 * @param ID The relay Ed25519 identity (in: 32 bytes).
 * @param hdata_out Buffer to append unwrapped HDATA to (in/out: NODEID (ID),
 *                  KEYID (B), CLIENT_PK (X), MSG (encrypted CM), MAC
 *                  (msg_mac)).
 * @return 0 on success; -1 when the backend cannot generate the ephemeral
 * keypair or a later tm_ntor3_client_create_x step fails.
 * @note It delegates to tm_ntor3_client_create_x with T3_VER and a CM of the
 * single 0x00 byte, the empty extension list. Buffer append failures are not
 * reported; see tm_ntor3_client_create_x.
 * @note The wrapper generates x and X before calling
 * tm_ntor3_client_create_x. If that key generation fails, state is not cleared;
 * once that function is entered, its state clearing and partial-failure rules
 * apply.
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
 * @param X The public value matching x (in: 32 bytes; sent as CLIENT_PK). The
 *          relationship between x and X is not checked.
 * @param B The relay onion public key (in: 32 bytes).
 * @param ID The relay Ed25519 identity (in: 32 bytes).
 * @param ver The VER bytes to encapsulate and hash (in: verlen bytes; may be
 *            NULL when verlen is zero; the plain path passes T3_VER).
 * @param verlen VER length (in: bytes; it is encapsulated, so an empty VER
 *               still contributes its 8-byte header).
 * @param cm Plaintext client CM to encrypt (in: cmlen bytes). The normal path
 *           supplies an extension list, but this function also accepts
 *           arbitrary bytes for fixed-input test vectors; it does not validate
 *           the CM.
 * @param cmlen Plaintext CM length (in: bytes). This function has no cmlen == 0
 *              validation; a well-formed wire CM needs at least the
 *              N_EXTENSIONS byte.
 * @param hdata_out Buffer to append unwrapped HDATA to (in/out: NODEID (ID),
 *                  KEYID (B), CLIENT_PK (X), MSG (encrypted CM), MAC
 *                  (msg_mac)).
 * @return 0 on success; -1 when X25519 fails or Bx is all-zero, a hash, KDF or
 * encryption operation fails, or the temporary encrypted-CM allocation fails.
 * Buffer append failures, including local hash-input buffers, are not reported.
 * @note The first 32 phase-1 bytes are ENC_K1 and the next 32 are MAC_K1. CM is
 * encrypted with AES-256-CTR (Advanced Encryption Standard, 256-bit counter
 * mode) from a zero counter under ENC_K1. msg_mac covers ID | B | X | MSG,
 * where MSG is the encrypted CM. The appended bytes are unwrapped HDATA; use
 * tm_ntor_pack_hdata for the CREATE2/EXTEND2 envelope.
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
 * @param state The state filled by tm_ntor3_client_create_x (in: x, X, B, ID,
 *              Bx and msg_mac are replayed; nothing is written).
 * @param hdata The reply HDATA (in: at least 64 bytes, Y(32) then AUTH(32); any
 *              remaining bytes are the wire MSG (encrypted SM), possibly empty
 *              at this API boundary).
 * @param hlen Its length (in: below 64 is refused; MSG is what remains after
 *             the first 64 bytes).
 * @param ver The VER bytes to encapsulate and hash (in: verlen bytes; may be
 *            NULL when verlen is zero; the plain path passes T3_VER).
 * @param verlen VER length (in: bytes; an empty VER still contributes its
 *               8-byte encapsulation header).
 * @param keys Where the keys blob goes (out: TM_NTOR_KEYS_LEN bytes).
 * @return 0 when the reply authenticates and final key derivation succeeds;
 * nonzero on failure (explicit rejection paths use -1): a short HDATA, an
 * all-zero Y, a degenerate shared secret, a backend, hash or KDF failure, or an
 * AUTH that does not match the one computed here.
 * @note Pass exactly the VER the peer used, or every MAC misses: this is the
 * entry point for test vectors that pin a VER other than T3_VER. keys is
 * derived only after AUTH succeeds; discard it on every nonzero return.
 * @note Local tm_buf append results are ignored; growth failure is not reported
 * and can make authentication inputs partial. The wire MSG is authenticated but
 * is not decrypted, validated, or returned. The specification requires
 * additional data to be well-formed; success here does not prove that SM is a
 * valid extension list.
 */
int tm_ntor3_client_finish_x (tm_ntor3_cstate * state, const uint8_t * hdata,
                              size_t hlen, const uint8_t * ver, size_t verlen,
                              uint8_t keys[TM_NTOR_KEYS_LEN]);

/**
 * @brief Verifies the ntor-v3 CREATED2 reply with the fixed T3_VER and fills in
 * the keys blob.
 * @param state The state filled by tm_ntor3_client_create_x (in: x, X, B, ID,
 *              Bx and msg_mac are replayed; nothing is written).
 * @param hdata The reply HDATA (in: at least 64 bytes, Y(32) then AUTH(32); any
 *              remaining bytes are the wire MSG (encrypted SM), possibly empty
 *              at this API boundary).
 * @param hlen Its length (in: below 64 is refused).
 * @param keys Where the keys blob goes (out: TM_NTOR_KEYS_LEN bytes).
 * @return 0 when the reply authenticates and final key derivation succeeds;
 * nonzero on failure (explicit rejection paths use -1): a short HDATA, an
 * all-zero Y, a degenerate shared secret, a backend, hash or KDF failure, or an
 * AUTH mismatch.
 * @note The normal client call delegates to tm_ntor3_client_finish_x with
 * T3_VER. Call tm_ntor3_client_finish_x only to drive test vectors with another
 * VER. Discard keys on every nonzero return.
 * @note Local tm_buf append results are ignored; growth failure is not reported
 * and can make authentication inputs partial. As in tm_ntor3_client_finish_x,
 * the wire MSG is authenticated but is not decrypted, validated, or returned.
 */
int tm_ntor3_client_finish (tm_ntor3_cstate * state, const uint8_t * hdata,
                            size_t hlen, uint8_t keys[TM_NTOR_KEYS_LEN]);

/**
 * @brief Relay side of ntor-v3: checks the CREATE2 HDATA and its CM, then
 * builds the reply HDATA payload and the keys blob.
 * @param onion The relay ntor onion keypair (in: pub is matched against KEYID
 *              (B), priv does the DH).
 * @param ID_expected The Ed25519 identity this relay answers for (in: 32 bytes,
 *                    matched against NODEID (ID)).
 * @param hdata The client HDATA (in: at least TM_NTOR3_HDATA_CLIENT_LEN bytes,
 *              NODEID (ID), KEYID (B), CLIENT_PK (X), MSG (encrypted CM), MAC
 *              (msg_mac)).
 * @param hlen Its length (in: below 129 is refused, and the CM is taken as hlen
 *             minus 128; a CM above 256 bytes is refused by the local bound).
 * @param reply_hdata Buffer to append the reply to (in/out: Y then AUTH then
 *                    MSG (encrypted SM), unwrapped).
 * @param keys Where the keys blob goes (out: TM_NTOR_KEYS_LEN bytes).
 * @return 0 when the request is accepted; -1 for a wrong length, a B or ID that
 * is not this relay, a msg_mac mismatch, a malformed or oversized CM, a
 * degenerate shared secret, or a key-generation or other backend failure.
 * @note The CM is decrypted and parsed as an extension list and must consume
 * exactly cmlen bytes. See
 * docs/torspec/spec/tor-spec/create-created-cells.md#additional-data. This
 * server uses the fixed T3_VER. Its plaintext SM is the single byte 0x00
 * (N_EXTENSIONS = 0); the wire MSG is that SM encrypted under ENC_KEY. The
 * server receives no client AUTH to compare.
 * @note keys may be written before a later failure; on -1, discard it. The -1
 * paths return before reply_hdata is appended. The tm_buf append failures,
 * including local hash-input buffers and the final appends, are ignored; a
 * successful return can therefore leave reply_hdata partial. Nothing here
 * writes the envelope: pass reply_hdata to tm_ntor_pack_hdata.
 */
int tm_ntor3_server_handle (const tm_ntor_keys * onion,
                            const uint8_t        ID_expected[32],
                            const uint8_t * hdata, size_t hlen,
                            tm_buf * reply_hdata,
                            uint8_t  keys[TM_NTOR_KEYS_LEN]);

#endif
