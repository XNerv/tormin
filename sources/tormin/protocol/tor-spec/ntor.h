/**
 * @file
 * @brief The ntor (HTYPE 2) and ntor-v3 (HTYPE 3) circuit handshakes from the
 * caller side: the HDATA shapes, the handshake state, and the entry points per
 * version.
 * Implements docs/torspec/spec/tor-spec/create-created-cells.md (#ntor,
 * #ntor-v3). The envelope and the v3-versus-v2 choice are made once, in ntor.c,
 * per docs/decisions/ADR-003-ntor-v3-mandatory.md.
 * Read before the prototypes: the state objects are plain caller-owned
 * memory, allocated by whoever starts the handshake and handed back
 * unchanged to the matching finish call; the keys blob (TM_NTOR_KEYS_LEN) is
 * the shared result both sides derive; and every byte-level step is a
 * crypto.h dispatcher call, so a -1 can mean either a rejected peer or a
 * host that never installed the crypto backend. */
#ifndef TORMIN_NTOR_H
#define TORMIN_NTOR_H
#include <stdint.h>
#include <stddef.h>
#include "../common/util.h"

/** @brief Bytes of the ntor-v2 client HDATA: NODEID(20) | KEYID(32) |
 * CLIENT_KP(32).
 * The relay identity digest, the relay onion public key and the client
 * ephemeral public key, in the order the client sends them. */
#define TM_NTOR_HDATA_CLIENT_LEN 84 /* id20|B32|X32 */
/** @brief Bytes of the ntor-v2 reply HDATA: SERVER_KP(32) | AUTH(32).
 * Y then AUTH, in the order the relay sends them; tm_ntor_client_finish
 * refuses any other length. */
#define TM_NTOR_HDATA_SERVER_LEN 64 /* Y32|AUTH32 */
/** @brief Bytes of the keys blob both sides derive: Df(20) | Db(20) | Kf(16) |
 * Kb(16) | nonce(20).
 * The circuit layer consumes it at exactly those offsets: Df seeds the
 * forward digests, Db the reverse ones, and Kf and Kb are the two rolling
 * cipher streams. */
#define TM_NTOR_KEYS_LEN 92 /* Df20|Db20|Kf16|Kb16|nonce20 */

/** @brief The relay-side ntor onion keypair (b, B).
 * Made by tm_ntor_keygen: B is what the relay publishes as KEYID and b is
 * what it multiplies with. Both are curve25519 values, not Ed25519 identity
 * keys. */
typedef struct
{
    uint8_t priv[32] /**< The 32-byte curve25519 secret b. */,
        pub[32] /**< The 32-byte public key B, sent as KEYID. */;
} tm_ntor_keys; /* b,B */

/** @brief Generates the relay-side ntor onion keypair.
 * @param keypair Where both halves go (out: priv and pub).
 * @return 0 on success; -1 when the backend cannot generate a keypair or
 * none is installed, in which case keypair must not be read. */
int tm_ntor_keygen (tm_ntor_keys * keypair);
/** @brief Wraps a finished HDATA in its envelope: HTYPE as 2 big-endian bytes,
 * HDATA_LEN as 2, then HDATA.
 * @param dst Buffer to append the envelope to (in/out: left holding the whole
 *            handshake body).
 * @param use3 Which handshake to name (in: nonzero for ntor-v3, HTYPE 0x0003;
 *             zero for ntor-v2, HTYPE 0x0002).
 * @param hdata The handshake payload to wrap (in: bytes and length taken from
 *              the buffer).
 * @note Single home of the ADR-003 selection rule: v3 whenever only the ed25519
 * identity is known, v2 for legacy relays that still carry an RSA id.
 * @note Nothing is reported: a growth failure inside the buffer is not
 * surfaced, so a caller that must know re-checks dst afterwards. */
void tm_ntor_pack_hdata (tm_buf * dst, int use3, const tm_buf * hdata);

/** @brief The client-side ntor-v2 state carried between create and finish.
 * The caller allocates it, hands it to tm_ntor_client_create and passes the
 * same object to tm_ntor_client_finish; the fields are the values the AUTH
 * check has to replay. Treat them as private, and treat a finished or
 * rejected state as dead. */
typedef struct
{
    /** @brief The 20-byte NODEID, SHA1(DER(K_rsa)), replayed into HDATA and
     * into both hash inputs. */
    /** @brief Relay onion public key B, kept to replay. */
    uint8_t x[32] /**< Ephemeral secret x. */,
        X[32] /**< Ephemeral public X, sent as CLIENT_KP. */, B[32],
        id_digest[20];
} tm_ntor_cstate;

/** @brief Starts an ntor-v2 handshake: makes the ephemeral keypair and builds
 * the CREATE2 HDATA.
 * @param state State to fill in and hand back to tm_ntor_client_finish (out: x,
 *              X, B and id_digest).
 * @param id_digest The relay identity digest (in: 20 bytes, the
 *                  SHA1(DER(K_rsa)) this relay is known by).
 * @param B The relay onion public key (in: 32 bytes, the KEYID it published).
 * @param hdata_out Buffer to append the HDATA to (in/out: id_digest then B then
 *                  X).
 * @return 0 on success; -1 when the backend cannot generate the ephemeral
 * keypair or none is installed. */
int tm_ntor_client_create (tm_ntor_cstate * state, const uint8_t id_digest[20],
                           const uint8_t B[32], tm_buf * hdata_out);
/** @brief Verifies the CREATED2 reply, proves the relay knows the onion key,
 * and fills in the keys blob.
 * @param state The state create returned (in: x, B and id_digest are replayed;
 *              nothing is written).
 * @param hdata The reply HDATA (in: exactly TM_NTOR_HDATA_SERVER_LEN bytes, Y
 *              then AUTH).
 * @param hlen Its length (in: any other value is refused).
 * @param keys Where the keys blob goes (out: TM_NTOR_KEYS_LEN bytes).
 * @return 0 when the reply authenticates; -1 for a wrong length, an all-zero Y,
 * a degenerate shared secret, a backend failure, or an AUTH that does not match
 * the one computed here.
 * @note keys is written before AUTH is checked, so on -1 the blob is not
 * usable and must be discarded. */
int tm_ntor_client_finish (tm_ntor_cstate * state, const uint8_t * hdata,
                           size_t hlen, uint8_t keys[TM_NTOR_KEYS_LEN]);

/** @brief Relay side of ntor-v2: checks the CREATE2 HDATA, makes the reply, and
 * fills in the same keys blob.
 * @param onion The relay ntor onion keypair (in: pub is matched against KEYID,
 *              priv does the DH).
 * @param id_digest_expected The digest this relay is known by (in: 20 bytes,
 *                           matched against NODEID).
 * @param hdata The client HDATA (in: exactly TM_NTOR_HDATA_CLIENT_LEN bytes, id
 *              then B then X).
 * @param hlen Its length (in: any other value is refused).
 * @param reply_hdata Buffer to append the reply to (in/out: Y then AUTH,
 *                    unwrapped).
 * @param keys Where the keys blob goes (out: TM_NTOR_KEYS_LEN bytes).
 * @return 0 when the request is accepted; -1 for a wrong length, a KEYID or
 * NODEID that is not this relay, a degenerate shared secret, or a backend
 * failure.
 * @note keys is written before the caller sees the result, so on -1 the blob
 * is not usable. Nothing here writes the envelope: pass reply_hdata to
 * tm_ntor_pack_hdata. */
int tm_ntor_server_handle (const tm_ntor_keys * onion,
                           const uint8_t        id_digest_expected[20],
                           const uint8_t * hdata, size_t hlen,
                           tm_buf * reply_hdata,
                           uint8_t  keys[TM_NTOR_KEYS_LEN]);

/** @brief Bytes of the ntor-v3 client HDATA before the CM: ID(32) | B(32) |
 * X(32) | MSG1(1) | msg_mac(32).
 * The relay side takes the client length as given and derives cmlen as hlen
 * minus 128, so this macro is the floor of a valid request, not its total. */
#define TM_NTOR3_HDATA_CLIENT_LEN 129 /* ID32|B32|X32|MSG1|MAC32 */

/** @brief The client-side ntor-v3 state carried between create and finish.
 * The caller allocates it; create fills it from scratch, and finish replays
 * it to rebuild the verify string and the two MACs. Treat the fields as
 * private, and treat a finished or rejected state as dead. */
typedef struct
{
    /** @brief The MAC over ID|B|X|CM, sent as HDATA and replayed into the
     * AUTH input. */
    uint8_t x[32] /**< Ephemeral secret x. */,
        X[32] /**< Ephemeral public X, sent as CLIENT_KP. */,
        B[32] /**< Relay onion public key B. */,
        ID[32] /**< The 32-byte ed25519 relay ID. */,
        Bx[32] /**< DH result EXP(B,x). */, msg_mac[32];
} tm_ntor3_cstate;

/** @brief Starts an ntor-v3 handshake: fresh ephemeral keypair, then the
 * CREATE2 HDATA with the fixed VER and an empty CM.
 * @param state State to fill in from scratch and hand back to
 *              tm_ntor3_client_finish (out).
 * @param B The relay onion public key (in: 32 bytes).
 * @param ID The relay ed25519 identity (in: 32 bytes).
 * @param hdata_out Buffer to append the HDATA to (in/out: ID then B then X then
 *                  the encrypted CM then msg_mac).
 * @return 0 on success; -1 when the backend cannot generate the ephemeral
 * keypair or fails on the way.
 * @note It delegates to tm_ntor3_client_create_x with T3_VER and a CM of the
 * single 0x00 byte, the empty extension list. */
int tm_ntor3_client_create (tm_ntor3_cstate * state, const uint8_t B[32],
                            const uint8_t ID[32], tm_buf * hdata_out);
/** @brief ntor-v3 create with every input fixed, the shape the official test
 * vectors drive: builds the CREATE2 HDATA.
 * @param state State refilled from scratch by this call (out: x, X, B, ID, Bx
 *              and msg_mac).
 * @param x The ephemeral secret to use (in: 32 bytes; not stored beyond this
 *          call).
 * @param X The matching public value (in: 32 bytes; sent as CLIENT_KP).
 * @param B The relay onion public key (in: 32 bytes).
 * @param ID The relay ed25519 identity (in: 32 bytes).
 * @param ver The VER bytes to hash (in: verlen bytes; the plain path passes
 *            T3_VER).
 * @param verlen VER length (in: bytes; it is encapsulated, so an empty VER
 *               still contributes its 8-byte header).
 * @param cm The client CM, an extension list (in: cmlen bytes; the plain path
 *           passes the single 0x00 byte).
 * @param cmlen CM length (in: bytes).
 * @param hdata_out Buffer to append the HDATA to (in/out: ID then B then X then
 *                  the encrypted CM then msg_mac).
 * @return 0 on success; -1 when the shared secret is the degenerate all-zero
 * value or any hash, KDF, encryption or allocation step fails.
 * @note The CM is encrypted with AES-256-CTR from a zero counter under the
 * phase-1 key, and msg_mac covers ID|B|X|the encrypted CM, so a caller may
 * splice hdata_out straight into an EXTEND2 body. */
int tm_ntor3_client_create_x (tm_ntor3_cstate * state, const uint8_t x[32],
                              const uint8_t X[32], const uint8_t B[32],
                              const uint8_t ID[32], const uint8_t * ver,
                              size_t verlen, const uint8_t * cm, size_t cmlen,
                              tm_buf * hdata_out);
/** @brief ntor-v3 finish with VER fixed by the caller: checks the CREATED2
 * reply and fills in the keys blob.
 * @param state The state create filled in (in: x, X, B, ID and msg_mac are
 *              replayed).
 * @param hdata The reply HDATA (in: at least 64 bytes, Y then AUTH then the
 *              encrypted MSG1).
 * @param hlen Its length (in: below 64 is refused; the MSG1 is what is left
 *             after the first 64 bytes).
 * @param ver The VER bytes both sides hash (in: verlen bytes; the plain path
 *            passes T3_VER).
 * @param verlen VER length (in: bytes).
 * @param keys Where the keys blob goes (out: TM_NTOR_KEYS_LEN bytes).
 * @return 0 when the reply authenticates; -1 for a short HDATA, an all-zero Y,
 * a degenerate shared secret, a backend failure, or an AUTH that does not match
 * the one computed here.
 * @note Pass exactly the VER the peer used, or every MAC misses: this is the
 * entry point for test vectors that pin a VER other than T3_VER. */
int tm_ntor3_client_finish_x (tm_ntor3_cstate * state, const uint8_t * hdata,
                              size_t hlen, const uint8_t * ver, size_t verlen,
                              uint8_t keys[TM_NTOR_KEYS_LEN]);
/** @brief Verifies the ntor-v3 CREATED2 reply with the fixed T3_VER and fills
 * in the keys blob.
 * @param state The state create filled in (in: x, X, B, ID and msg_mac are
 *              replayed).
 * @param hdata The reply HDATA (in: at least 64 bytes, Y then AUTH then the
 *              encrypted MSG1).
 * @param hlen Its length (in: below 64 is refused).
 * @param keys Where the keys blob goes (out: TM_NTOR_KEYS_LEN bytes).
 * @return 0 when the reply authenticates; -1 for a short HDATA, a degenerate
 * shared secret, a backend failure, or an AUTH that does not match.
 * @note The normal client call: it delegates to tm_ntor3_client_finish_x
 * with T3_VER. Call the _x form only to drive test vectors with another VER. */
int tm_ntor3_client_finish (tm_ntor3_cstate * state, const uint8_t * hdata,
                            size_t hlen, uint8_t keys[TM_NTOR_KEYS_LEN]);
/** @brief Relay side of ntor-v3: checks the CREATE2 HDATA and its CM, then
 * builds the reply HDATA and the keys blob.
 * @param onion The relay ntor onion keypair (in: pub is matched against B, priv
 *              does the DH).
 * @param ID_expected The ed25519 identity this relay answers for (in: 32 bytes,
 *                    matched against ID).
 * @param hdata The client HDATA (in: at least TM_NTOR3_HDATA_CLIENT_LEN bytes,
 *              ID then B then X then the encrypted CM then msg_mac).
 * @param hlen Its length (in: below 129 is refused, and the CM is taken as hlen
 *             minus 128; a CM above 256 bytes is refused).
 * @param reply_hdata Buffer to append the reply to (in/out: Y then AUTH then
 *                    the encrypted MSG1, unwrapped).
 * @param keys Where the keys blob goes (out: TM_NTOR_KEYS_LEN bytes).
 * @return 0 when the request is accepted; -1 when B or ID is not this relay,
 * the msg_mac or AUTH does not match, the CM is not a well-formed extension
 * list, or a backend step fails.
 * @note The CM is decrypted and parsed byte by byte and must consume exactly
 * cmlen bytes, and the MSG1 this sends is the single 0x00 extension
 * encrypted under ENC_KEY. Nothing here writes the envelope: pass
 * reply_hdata to tm_ntor_pack_hdata. */
int tm_ntor3_server_handle (const tm_ntor_keys * onion,
                            const uint8_t        ID_expected[32],
                            const uint8_t * hdata, size_t hlen,
                            tm_buf * reply_hdata,
                            uint8_t  keys[TM_NTOR_KEYS_LEN]);

#endif
