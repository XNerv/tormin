/**
 * @file
 * @brief Library-internal header of the v3 onion service PHASE B crypto:
 * descriptor envelope crypto, the two-layer plaintext parse, the hs-ntor
 * introduction handshake, the INTRODUCE1 plaintext and the rendezvous
 * end-to-end cipher.
 * Implements [HS-DESC-ENCRYPTION-KEYS]
 * (docs/torspec/spec/rend-spec/hsdesc-encrypt.md#HS-DESC-ENCRYPTION-KEYS),
 * the two-layer plaintext parse
 * (docs/torspec/spec/rend-spec/hsdesc-encrypt.md#HS-DESC-SECOND-LAYER), the
 * hs-ntor introduction handshake and INTRODUCE1 plaintext
 * ([NTOR-WITH-EXTRA-DATA] and [PROCESS_INTRO2])
 * (docs/torspec/spec/rend-spec/introduction-protocol.md#NTOR-WITH-EXTRA-DATA
 * and #PROCESS_INTRO2), and the rendezvous key expansion
 * (docs/torspec/spec/rend-spec/rendezvous-protocol.md).
 * Nothing here is public API: internal headers sit beside their modules under
 * sources/tormin/protocol/ and are visible to the tormin library and the tests
 * only (docs/CODING_STYLE.md rule 11).
 * HS means hidden service; e2e means end-to-end; RP means rendezvous point;
 * KDF means key-derivation function; MAC means message authentication code;
 * PROTOID means protocol identifier; INT_8 is an eight-byte big-endian
 * integer. SALT is the hashed-random envelope salt; D_MAC is the envelope
 * authentication tag.
 * Unless noted otherwise, integer-returning crypto helpers use TM_HS_OK or
 * TM_HS_ERR from rend.h; tm_hs_e2e_open() has its own 1/0/-1 result and the
 * free functions return void. A tm_buf output argument is appended to and
 * remains owned by the caller. Wire field widths and local parser limits are
 * identified separately below.
 */
#ifndef TORMIN_REND_E2E_H
#define TORMIN_REND_E2E_H
#include <stddef.h>
#include <stdint.h>
#include "../common/util.h"
#include "../tor-spec/crypto.h" /* tm_md, tm_aes */
#include "rend.h"               /* tm_hs_desc, TM_HS_OK / TM_HS_ERR */

/**
 * @brief S_KEY_LEN (the STREAM key width): 32 octets of the AES-256-CTR key,
 * taken as the first slice of the derived key block
 * (docs/torspec/spec/rend-spec/hsdesc-encrypt.md#HS-DESC-ENCRYPTION-KEYS).
 */
#define TM_HS_ENV_KEY_LEN 32

/**
 * @brief S_IV_LEN (the STREAM initial-counter-block width): 16 octets of
 * SECRET_IV, used as the initial counter block for envelope STREAM
 * (docs/torspec/spec/rend-spec/hsdesc-encrypt.md#HS-DESC-ENCRYPTION-KEYS).
 */
#define TM_HS_ENV_IV_LEN 16

/**
 * @brief MAC_KEY_LEN (message-authentication-code key width): 32 octets of
 * the SHA3-256 key used for D_MAC, which authenticates SALT and ENCRYPTED;
 * the D_MAC tag is also 32 octets
 * (docs/torspec/spec/rend-spec/hsdesc-encrypt.md#HS-DESC-ENCRYPTION-KEYS).
 */
#define TM_HS_ENV_MAC_LEN 32

/**
 * @brief SALT_LEN: 16 octets of SALT, the first 16 bytes of
 * SHA3_256(random), used in the KDF and D_MAC
 * (docs/torspec/spec/rend-spec/hsdesc-encrypt.md#HS-DESC-ENCRYPTION-KEYS).
 */
#define TM_HS_ENV_SALT_LEN 16

/**
 * @brief Width of the one KDF call that yields a layer key block: SECRET_KEY,
 * then SECRET_IV, then MAC_KEY, laid out end to end
 * (docs/torspec/spec/rend-spec/hsdesc-encrypt.md#HS-DESC-ENCRYPTION-KEYS).
 */
#define TM_HS_ENV_KEYS_LEN                                                     \
    (TM_HS_ENV_KEY_LEN + TM_HS_ENV_IV_LEN + TM_HS_ENV_MAC_LEN)

/**
 * @brief Bytes an envelope adds around its plaintext: the SALT before the
 * ciphertext and the MAC after it, so a caller can size a buffer without
 * knowing the split (docs/torspec/spec/rend-spec/hsdesc-encrypt.md).
 */
#define TM_HS_ENV_OVERHEAD (TM_HS_ENV_SALT_LEN + TM_HS_ENV_MAC_LEN)

/**
 * @brief STRING_CONSTANT of the outer layer, mixed into the envelope KDF so
 * the two layers of one descriptor can never derive the same keys
 * (docs/torspec/spec/rend-spec/hsdesc-encrypt.md#HS-DESC-FIRST-LAYER).
 */
#define TM_HS_L1_STRCONST "hsdir-superencrypted-data"

/**
 * @brief STRING_CONSTANT of the inner layer, the domain separator that
 * keeps its keys apart from the outer layer ones
 * (docs/torspec/spec/rend-spec/hsdesc-encrypt.md#HS-DESC-SECOND-LAYER).
 */
#define TM_HS_L2_STRCONST "hsdir-encrypted-data"

/**
 * @brief Layer-1 padding multiple. The specification pads to the nearest
 * multiple of 10000 octets; tm_hs_desc_decrypt() requires a nonzero decrypted
 * length that is a multiple of this value and strips trailing NUL padding
 * before locating the "encrypted" object
 * (docs/torspec/spec/rend-spec/hsdesc-encrypt.md#HS-DESC-FIRST-LAYER).
 */
#define TM_HS_L1_PAD_MULTIPLE 10000

/**
 * @brief RENDEZVOUS_COOKIE width: 20 arbitrary random bytes. The
 * specification recommends a fresh value for each new connection attempt
 * (docs/torspec/spec/rend-spec/rendezvous-protocol.md#EST_REND_POINT).
 */
#define TM_HS_REND_COOKIE_LEN 20

/**
 * @brief Implementation storage capacity for one link-specifier block:
 * NSPEC (number of specifiers), LSTYPE (type), LSLEN (length), and LSPEC
 * (value) fields. The decoded block is forwarded verbatim into EXTEND2;
 * tm_hs_desc_parse_inner() accepts only 1..TM_HS_LINK_MAX octets. This is a
 * local bound, not a Tor wire maximum
 * (docs/torspec/spec/rend-spec/overview.md#BUILDING-BLOCKS,
 * docs/torspec/spec/rend-spec/hsdesc-encrypt.md#HS-DESC-SECOND-LAYER).
 */
#define TM_HS_LINK_MAX 128

/**
 * @brief One introduction point as the layer-2 plaintext describes it: the
 * link-specifier block a client extends to, plus the keys the introduction
 * needs.
 * @note The block is kept verbatim and every key carries its own has_ flag.
 * The parser permits omitted keys and the client later skips points lacking
 * keys it requires; this is not a relaxation of the descriptor's "exactly
 * once" rules
 * (docs/torspec/spec/rend-spec/hsdesc-encrypt.md#HS-DESC-SECOND-LAYER).
 */
typedef struct
{
    /**
     * @brief Decoded NSPEC|LSTYPE|LSLEN|LSPEC block, kept verbatim for the
     * EXTEND2 request
     * (docs/torspec/spec/rend-spec/hsdesc-encrypt.md#HS-DESC-SECOND-LAYER).
     */
    uint8_t link[TM_HS_LINK_MAX];

    /**
     * @brief Octets of link actually filled; the rest of the array is unused.
     */
    size_t link_len;

    /**
     * @brief Raw four-octet [00] link-specifier IPv4 copied by link_scan into
     * this uint32_t object; no host-order conversion is performed. The object
     * representation preserves wire octets; do not interpret it as a host-order
     * integer
     * (docs/torspec/spec/tor-spec/create-created-cells.md#EXTEND).
     */
    uint32_t ipv4_be;

    /**
     * @brief Port of that same [00] link specifier, decoded from big-endian
     * octets into host order by link_scan.
     */
    uint16_t ipv4_port;

    /**
     * @brief 1 when link_scan found a [00] IPv4 plus port specifier; the IPv4
     * and port members are meaningful only when this flag is 1.
     */
    int has_ipv4;

    /**
     * @brief [03] ed25519 identity of the introduction point, copied by
     * link_scan (docs/torspec/spec/rend-spec/overview.md).
     */
    uint8_t ed[32];

    /**
     * @brief 1 when link_scan found a [03] ed25519 specifier; ed is meaningful
     * only when this flag is 1.
     */
    int has_ed;

    /**
     * @brief KP_ntor of the introduction point from its "onion-key ntor" line,
     * used for the final-hop circuit handshake
     * (docs/torspec/spec/rend-spec/hsdesc-encrypt.md).
     */
    uint8_t onion_key[32];

    /**
     * @brief 1 when the descriptor carried an "onion-key ntor" line; onion_key
     * is meaningful only when this flag is 1.
     */
    int has_onion_key;

    /**
     * @brief KP_hs_ipt_sid: the CERTIFIED_KEY copied from the parsed
     * introduction-point "auth-key" certificate
     * (docs/torspec/spec/rend-spec/hsdesc-encrypt.md,
     * docs/torspec/spec/cert-spec.md).
     */
    uint8_t auth_key[32];

    /**
     * @brief 1 when the "auth-key" certificate parsed; auth_key is meaningful
     * only when this flag is 1.
     */
    int has_auth_key;

    /**
     * @brief KP_hss_ntor from the "enc-key ntor" line: the B value for the
     * INTRODUCE1 hs-ntor handshake
     * (docs/torspec/spec/rend-spec/hsdesc-encrypt.md).
     */
    uint8_t enc_key[32];

    /**
     * @brief 1 when "enc-key ntor" was present; enc_key is meaningful only
     * when this flag is 1.
     */
    int has_enc_key;

    /**
     * @brief The service demanded "intro-auth-required ed25519"; the client
     * skips such a point because this build implements no introduction-layer
     * authentication
     * (docs/torspec/spec/rend-spec/hsdesc-encrypt.md).
     */
    int intro_auth_ed25519;
} tm_hs_intro;

/**
 * @brief [NUM_INTRO_POINT] array capacity and parser ceiling for the
 * introduction points of one descriptor. The format permits 0 (default 3) and
 * rejects more than 20; this parser does not synthesize a default
 * (docs/torspec/spec/rend-spec/hsdesc-encrypt.md#NUM_INTRO_POINT).
 */
#define TM_HS_MAX_INTROS 20

/**
 * @brief A service as its client sees it after descriptor parsing: the
 * introduction points to reach, the optional ports it publishes, and plaintext
 * storage when tm_hs_desc_decrypt() owns it.
 * @note ports and, when set by tm_hs_desc_decrypt(), plain are the owned
 * storage released by tm_hs_service_free(). Direct tm_hs_desc_parse_inner()
 * calls leave plain and plain_len unchanged.
 */
typedef struct
{
    /**
     * @brief The introduction points, valid for the first n_intro slots.
     */
    tm_hs_intro intro[TM_HS_MAX_INTROS];

    /**
     * @brief How many intro slots hold a parsed point; 0 is legal, and more
     * than TM_HS_MAX_INTROS is rejected.
     */
    int n_intro;

    /**
     * @brief Ranges parsed from an additional "ports" SP PortList line, owned
     * here and released by tm_hs_service_free(). The vendored second-layer
     * section does not list this item; the parser accepts it leniently and
     * leaves has_ports 0 when parsing or allocation fails
     * (docs/torspec/spec/rend-spec/hsdesc-encrypt.md#HS-DESC-SECOND-LAYER).
     */
    tm_port_range * ports;

    /**
     * @brief Number of entries in ports; zero when no ranges were parsed.
     */
    size_t n_ports;

    /**
     * @brief 1 when a "ports" line was present and its port list parsed
     * successfully; 0 otherwise. When set, the caller must honour the ranges.
     */
    int has_ports;

    /**
     * @brief Owned copy of the layer-2 plaintext set by tm_hs_desc_decrypt()
     * and released by tm_hs_service_free(). Introduction-point members hold
     * copies, not aliases into plain.
     */
    uint8_t * plain;

    /**
     * @brief Number of octets at plain; set with plain by
     * tm_hs_desc_decrypt().
     */
    size_t plain_len;
} tm_hs_service;

/**
 * @brief Release everything a parsed service owns: the layer-2 plaintext and
 * the port ranges, then zero the whole structure.
 * @param service The service (in/out; emptied; NULL is ignored, and an
 *                already-freed zeroed service is safe to pass again).
 */
void tm_hs_service_free (tm_hs_service * service);

/**
 * @brief Build one descriptor envelope over a plaintext: a hashed-random SALT,
 * the AES-256-CTR ciphertext and the D_MAC tag, all keyed from the layer
 * SECRET_DATA.
 * @param plain Bytes to encrypt (in; non-NULL, with plen bytes).
 * @param plen Their size in bytes (in).
 * @param secret_data SECRET_DATA of the layer (in; non-NULL, with sd_len
 *                    bytes; the blinded key for either layer while restricted
 *                    discovery is off).
 * @param sd_len Its size in bytes (in).
 * @param subcred N_hs_subcred, the service credential (in; non-NULL, 32 bytes).
 * @param revision revision_counter of the descriptor, hashed as INT_8 (in).
 * @param strconst STRING_CONSTANT selecting the layer (in; non-NULL,
 *                 NUL-terminated; its NUL is not hashed).
 * @param out Initialized envelope buffer (in/out; SALT|ENCRYPTED|MAC appended;
 *            caller frees it with tm_buf_free()).
 * @return TM_HS_OK when the preceding operations succeed; TM_HS_ERR for a
 *         missing required argument or a detected SALT hash, KDF, cipher, MAC,
 *         or plaintext-allocation failure. The final three tm_buf_put() calls
 *         do not check allocation failure, so TM_HS_OK does not prove that all
 *         envelope bytes were appended and out may be partial.
 * @note The scratch-buffer appends used for KDF and MAC preimages are
 *       unchecked; a successful KDF or MAC result does not prove those
 *       preimages were complete.
 */
int tm_hs_envelope_seal (const uint8_t * plain, size_t plen,
                         const uint8_t * secret_data, size_t sd_len,
                         const uint8_t subcred[32], uint64_t revision,
                         const char * strconst, tm_buf * out);

/**
 * @brief Open one descriptor envelope: re-derive the keys from its SALT, check
 * D_MAC and only then STREAM-decrypt the remainder.
 * @param blob The envelope SALT|ENCRYPTED|MAC (in; non-NULL, with blen bytes,
 *             at least TM_HS_ENV_OVERHEAD).
 * @param blen Its size in bytes (in).
 * @param secret_data SECRET_DATA of the layer, the same value sealing used
 *                    (in; non-NULL, with sd_len bytes).
 * @param sd_len Its size in bytes (in).
 * @param subcred N_hs_subcred, the service credential (in; non-NULL, 32 bytes).
 * @param revision revision_counter, hashed as INT_8 (in).
 * @param strconst STRING_CONSTANT selecting the layer (in; non-NULL,
 *                 NUL-terminated; its NUL is not hashed).
 * @param out_plain Initialized recovered-plaintext buffer (in/out; appended;
 *                  caller frees it with tm_buf_free()).
 * @return TM_HS_OK on success; TM_HS_ERR on a missing argument, a blob shorter
 *         than SALT plus MAC, a failed KDF or MAC, a D_MAC mismatch, or a
 *         failed stream. On failure the existing payload and out_plain->len are
 *         preserved and no plaintext is appended, although storage may have
 *         been reserved.
 * @note The scratch-buffer appends used for KDF and MAC preimages are
 *       unchecked; a successful KDF or MAC result does not prove those
 *       preimages were complete.
 */
int tm_hs_envelope_open (const uint8_t * blob, size_t blen,
                         const uint8_t * secret_data, size_t sd_len,
                         const uint8_t subcred[32], uint64_t revision,
                         const char * strconst, tm_buf * out_plain);

/**
 * @brief Peel both envelope layers of a validated descriptor and parse what is
 * left: superencrypted with the layer-1 keys, then the "encrypted" MESSAGE
 * object with the layer-2 keys.
 * @param desc The validated outer layer (in; only superenc, superenc_len and
 *             revision_counter are read).
 * @param blinded KP_hs_blind_id (in; non-NULL, 32 bytes; SECRET_DATA of both
 *                layers while restricted discovery is off).
 * @param subcred N_hs_subcred of the descriptor period (in; non-NULL, 32
 *                bytes).
 * @param out The service (out; non-NULL; zeroed after the required arguments
 *            pass validation and filled on success; released by
 *            tm_hs_service_free()).
 * @return TM_HS_OK when both layers open and the plaintext lists at least one
 *         introduction point; TM_HS_ERR on a missing argument, absent or
 *         invalid superencrypted bytes, undecodable base64, a failed KDF or
 *         MAC in either layer, a layer-1 plaintext that is not a nonzero
 *         multiple of TM_HS_L1_PAD_MULTIPLE, a missing or unclosed "encrypted"
 *         object, an inner parse failure, or no introduction point. After out
 *         is initialized, failure empties it; an early argument-error return
 *         does not initialize it.
 * @note This function does not implement restricted discovery: both layers
 *       use blinded alone as SECRET_DATA, and desc-auth/auth-client fields
 *       are ignored.
 */
int tm_hs_desc_decrypt (const tm_hs_desc * desc, const uint8_t blinded[32],
                        const uint8_t subcred[32], tm_hs_service * out);

/**
 * @brief Parse a layer-2 plaintext into a service: its introduction points
 * with their keys, and the optional ports line.
 * The caller must zero out before the call, as the function does not clear it
 * on entry or on failure. It does not set plain or plain_len.
 * @param plain The already-decrypted layer-2 text (in; non-NULL, with len
 *              bytes).
 * @param len Its size in bytes (in).
 * @param out The service (in/out; zero-initialized before the call; any port
 *            ranges it allocates are released by tm_hs_service_free()).
 * @return TM_HS_OK when parsing completes, including a plaintext with no
 *         introduction point. TM_HS_ERR on NULL plain or out, detected
 *         malformed introduction-point, onion-key, enc-key, or auth-key data,
 *         undecodable required base64, or more than TM_HS_MAX_INTROS
 *         introduction points. Unknown lines are ignored. Failure to parse or
 *         allocate the optional ports list leaves has_ports 0 and is not a
 *         parse error. On failure out may contain partial parsed state.
 * @note The auth-key certificate is parsed only to copy CERTIFIED_KEY; its
 *       [09] type, signing-key extension, and signature are not validated.
 *       enc-key-cert objects are skipped without validation.
 */
int tm_hs_desc_parse_inner (const uint8_t * plain, size_t len,
                            tm_hs_service * out);

/**
 * @brief PROTOID of the hs-ntor handshake: a domain separator used in tweaks
 * and handshake preimages so a message from another handshake cannot verify
 * (docs/torspec/spec/rend-spec/introduction-protocol.md#NTOR-WITH-EXTRA-DATA).
 */
#define TM_HS_NTOR_PROTOID "tor-hs-ntor-curve25519-sha3-256-1"

/**
 * @brief One client side of the hs-ntor introduction handshake, from KEYGEN to
 * the verified AUTH.
 * @note tm_hs_ntor_client_create() fills the ephemeral pair and both hs_keys,
 * tm_hs_ntor_client_finish() fills seed, and tm_hs_ntor_client_expand() turns
 * seed into the four cell keys.
 */
typedef struct
{
    /**
     * @brief Single-use private scalar x and its matching public CLIENT_PK X.
     * x is generated by KEYGEN or taken from xpriv on the vector path; X is
     * sent in the clear inside the INTRODUCE1 body
     * (docs/torspec/spec/rend-spec/introduction-protocol.md).
     */
    uint8_t x[32], X[32];

    /**
     * @brief KP_hss_ntor: the service ntor key B for this introduction
     * circuit, as the descriptor "enc-key ntor" line gave it
     * (docs/torspec/spec/rend-spec/introduction-protocol.md).
     */
    uint8_t B[32];

    /**
     * @brief AUTH_KEY = KP_hs_ipt_sid, the introduction-point authentication
     * key that stands in for a relay identity here
     * (docs/torspec/spec/rend-spec/introduction-protocol.md).
     */
    uint8_t auth_key[32];

    /**
     * @brief N_hs_subcred, the service credential appended to the info of key
     * extraction (docs/torspec/spec/rend-spec/introduction-protocol.md).
     */
    uint8_t subcred[32];

    /**
     * @brief hs_keys[0:32]: the AES-256-CTR key of ENCRYPTED_DATA.
     * See docs/torspec/spec/rend-spec/introduction-protocol.md.
     */
    uint8_t enc_key[32];

    /**
     * @brief hs_keys[32:64]: the MAC key for the INTRODUCE1 body MAC. The
     * implementation covers the entire accumulated body_out buffer before the
     * tag; a standalone empty buffer therefore covers LEGACY_KEY_ID through
     * ENCRYPTED_DATA (G.1's H | X | C)
     * (docs/torspec/spec/rend-spec/test-vectors.md).
     */
    uint8_t mac_key[32];

    /**
     * @brief NTOR_KEY_SEED, stored by tm_hs_ntor_client_finish() and the only
     * handshake-state input of the expansion
     * (docs/torspec/spec/rend-spec/rendezvous-protocol.md).
     */
    uint8_t seed[32];
} tm_hs_ntor_client;

/**
 * @brief Run the client half of [NTOR-WITH-EXTRA-DATA] with a freshly generated
 * keypair: derive ENC_KEY and MAC_KEY and emit the INTRODUCE1 body.
 * @param ncstate Handshake state (out; zeroed, then x and X generated, B,
 *                auth_key and subcred copied, and the two hs_keys derived).
 * @param B KP_hss_ntor of the introduction point (in; non-NULL, 32 bytes).
 * @param auth_key AUTH_KEY, the KP_hs_ipt_sid of the introduction point
 *                 auth-key certificate (in; non-NULL, 32 bytes).
 * @param subcred N_hs_subcred of the descriptor period (in; non-NULL, 32
 *                bytes).
 * @param plain_text The INTRODUCE1 plaintext (in; plain_text_len bytes; NULL
 *                   is accepted only when that length is 0).
 * @param plain_text_len Its size in bytes (in).
 * @param body_out Initialized body buffer (in/out; LEGACY_KEY_ID (20 zero
 *                octets), AUTH_KEY_TYPE ([02]), AUTH_KEY_LEN (big-endian
 *                0x0020), AUTH_KEY, N_EXTENSIONS (0), CLIENT_PK,
 *                ENCRYPTED_DATA and MAC are appended; caller frees it with
 *                tm_buf_free()).
 * @return TM_HS_OK when the handshake and detected buffer operations succeed;
 *         TM_HS_ERR for a nonzero-length plaintext with a NULL plain_text, a
 *         failed keypair, EXP(B,x) at the point at infinity, or a failed
 *         stream, MAC, or detected append. The MAC covers all accumulated
 *         body_out contents, so a standalone body requires an empty buffer.
 *         A failure can leave body_out partially appended.
 * @note The scratch-buffer appends used for intro_secret_hs_input and the KDF
 *       preimage are unchecked, so TM_HS_OK does not prove those preimages
 *       were complete. ncstate is zeroed on entry and may contain partial
 *       state on failure. ncstate, B, auth_key, subcred, and body_out are
 *       dereferenced without NULL checks.
 */
int tm_hs_ntor_client_create (tm_hs_ntor_client * ncstate, const uint8_t B[32],
                              const uint8_t   auth_key[32],
                              const uint8_t   subcred[32],
                              const uint8_t * plain_text, size_t plain_text_len,
                              tm_buf * body_out);

/**
 * @brief Same handshake with a caller-supplied private scalar, so the G.1
 * vectors reproduce octet for octet.
 * @param ncstate Handshake state (out; as in tm_hs_ntor_client_create()).
 * @param xpriv The secret scalar x (in; 32 bytes when non-NULL; X is derived
 *              from it, while NULL generates a fresh pair).
 * @param B KP_hss_ntor of the introduction point (in; non-NULL, 32 bytes).
 * @param auth_key AUTH_KEY, the KP_hs_ipt_sid of the introduction point
 *                 auth-key certificate (in; non-NULL, 32 bytes).
 * @param subcred N_hs_subcred of the descriptor period (in; non-NULL, 32
 *                bytes).
 * @param plain_text The INTRODUCE1 plaintext (in; plain_text_len bytes; NULL
 *                   is accepted only when that length is 0).
 * @param plain_text_len Its size in bytes (in).
 * @param body_out Initialized body buffer (in/out; same field layout and MAC
 *                rule as tm_hs_ntor_client_create(); caller frees it with
 *                tm_buf_free()).
 * @return TM_HS_OK when the handshake and detected buffer operations succeed;
 *         TM_HS_ERR for a nonzero-length plaintext with a NULL plain_text, a
 *         failed keypair generation or scalar multiplication, EXP(B,x) at the
 *         point at infinity, or a failed stream, MAC, or detected append. The
 *         MAC covers all accumulated body_out contents, so a standalone body
 *         requires an empty buffer. A failure can leave body_out partially
 *         appended.
 * @note The scratch-buffer appends used for intro_secret_hs_input and the KDF
 *       preimage are unchecked, so TM_HS_OK does not prove those preimages
 *       were complete. ncstate is zeroed on entry and may contain partial
 *       state on failure. ncstate, B, auth_key, subcred, and body_out are
 *       dereferenced without NULL checks.
 */
int tm_hs_ntor_client_create_x (tm_hs_ntor_client * ncstate,
                                const uint8_t xpriv[32], const uint8_t B[32],
                                const uint8_t   auth_key[32],
                                const uint8_t   subcred[32],
                                const uint8_t * plain_text,
                                size_t plain_text_len, tm_buf * body_out);

/**
 * @brief Check the service handshake message of a joined rendezvous: recompute
 * NTOR_KEY_SEED, the verify MAC and the AUTH, and accept only a matching AUTH.
 * @param ncstate Handshake state (in/out; x, B, auth_key and subcred as create
 *                left them. seed is written as soon as it is computed, before
 *                the AUTH check, so a failed finish can leave the computed seed
 *                in ncstate).
 * @param hs_info HANDSHAKE_INFO = SERVER_PK (32 octets) | AUTH (32 octets)
 *                (in; non-NULL, with hs_len bytes, at least 64; bytes after
 *                the first 64 are ignored).
 * @param hs_len Its size in bytes (in).
 * @return TM_HS_OK when the AUTH matches. TM_HS_ERR on a missing argument, a
 *         message shorter than SERVER_PK and AUTH, a failed scalar
 *         multiplication, an EXP() at the point at infinity, a failed MAC, or
 *         an AUTH mismatch.
 */
int tm_hs_ntor_client_finish (tm_hs_ntor_client * ncstate,
                              const uint8_t * hs_info, size_t hs_len);

/**
 * @brief Expand the verified seed into the four end-to-end cell keys using
 * SHAKE256 over NTOR_KEY_SEED | m_hsexpand (where m_hsexpand includes
 * TM_HS_NTOR_PROTOID and ":hs_key_expand"), producing 128 octets.
 * @param ncstate Handshake state (in; non-NULL; its seed must have been stored
 *                by a successful tm_hs_ntor_client_finish()).
 * @param out128 The key block (out; non-NULL, 128 bytes: Df, Db, Kf, then Kb;
 *               hand it to tm_hs_e2e_new()).
 * @return TM_HS_OK on success; TM_HS_ERR when the KDF failed; out128 is
 *         undefined after an error. Both arguments are dereferenced without
 *         NULL checks.
 * @note All scratch-buffer appends, including the seed and tweak appends, are
 *       unchecked, so TM_HS_OK does not prove that the complete KDF preimage
 *       was built.
 */
int tm_hs_ntor_client_expand (const tm_hs_ntor_client * ncstate,
                              uint8_t                   out128[128]);

/**
 * @brief Assemble the INTRODUCE1 plaintext: RENDEZVOUS_COOKIE, N_EXTENSIONS
 * (0), ONION_KEY_TYPE ([01]), ONION_KEY_LEN (two-byte big-endian 0x0020),
 * ONION_KEY and the rendezvous-point link-specifier block, followed by optional
 * zero PAD.
 * @param cookie RENDEZVOUS_COOKIE of this attempt (in; non-NULL, 20 bytes).
 * @param rp_onion Rendezvous-point ntor onion key KP_ntor (in; non-NULL, 32
 *                bytes; the ONION_KEY the service must be reachable under).
 * @param rp_link Rendezvous-point link-specifier block (in; non-NULL, with
 *                rp_link_len bytes, forwarded verbatim; at least one and at
 *                most TM_HS_LINK_MAX octets).
 * @param rp_link_len Its size in bytes (in).
 * @param body_total Requested whole INTRODUCE1 body size in bytes (in;
 *                   nonpositive values emit the fixed part only). For positive
 *                   values, zero PAD is added to a plaintext target of
 *                   body_total - 120 octets; the caller must still enforce the
 *                   490-octet INTRODUCE1 body limit.
 * @param out Initialized plaintext buffer (in/out; must arrive empty; appended;
 *            caller frees it with tm_buf_free()).
 * @return TM_HS_OK on success; TM_HS_ERR on a missing argument, an empty or
 *         oversized link block, a nonempty buffer, or a positive body_total
 *         whose target is too small for the fixed part or exceeds the
 *         implementation's 498-octet plaintext cap. Failure does not roll back
 *         bytes already appended to out.
 * @note The fixed tm_buf_put/tm_buf_putc/tm_buf_put_be calls are unchecked, so
 *       TM_HS_OK does not prove that all fixed bytes were appended.
 */
int tm_hs_introduce_plaintext (const uint8_t   cookie[20],
                               const uint8_t   rp_onion[32],
                               const uint8_t * rp_link, size_t rp_link_len,
                               int body_total, tm_buf * out);

/**
 * @brief The end-to-end layer of one joined rendezvous circuit: four
 * independent keys, two per direction, each carrying its own rolling state.
 * @note The forward pair (df, kf) is used on send and the backward pair (db,
 * kb) on receive; Db advances only over cells that authenticate.
 * The handles are owned by this structure and released by tm_hs_e2e_free().
 */
typedef struct
{
    /**
     * @brief Df and Db: rolling SHA3-256 states for outbound and inbound Digest
     * fields, respectively.
     */
    tm_md *df, *db;

    /**
     * @brief Kf and Kb: continuous AES-256-CTR streams for outbound encryption
     * and inbound decryption, respectively.
     */
    tm_aes *kf, *kb;
} tm_hs_e2e;

/**
 * @brief Arm the end-to-end layer of a joined circuit from an expanded key
 * block: create the Df/Db digest contexts and Kf/Kb cipher streams, and seed
 * Df with k128[0:32] and Db with k128[32:64].
 * @param e2e The layer (out; non-NULL; zeroed then armed; release with
 *            tm_hs_e2e_free()).
 * @param k128 Expanded keys (in; non-NULL, 128 bytes from
 *             tm_hs_ntor_client_expand(), ordered Df, Db, Kf, Kb).
 * @return TM_HS_OK on success; TM_HS_ERR if any digest or cipher could not be
 *         created, in which case e2e is left all-NULL and safe to free. Both
 *         arguments are dereferenced without NULL checks.
 * @note The two initial tm_md_update() calls are unchecked, so TM_HS_OK does
 *       not prove that Df and Db were seeded successfully.
 */
int tm_hs_e2e_new (tm_hs_e2e * e2e, const uint8_t k128[128]);

/**
 * @brief Release the two digest contexts and two cipher streams of a
 * rendezvous layer.
 * @param e2e The layer (in/out; released and zeroed; NULL is ignored, and an
 *            already-freed zeroed layer is safe to pass again).
 */
void tm_hs_e2e_free (tm_hs_e2e * e2e);

/**
 * @brief Put one outbound relay cell on the wire: zero the Digest field,
 * update Df over all 509 octets, write the first four digest octets at
 * TOR_RELAY_DIG_OFF, then apply the Kf stream to the whole body
 * (docs/torspec/spec/tor-spec/relay-cells.md#digest-field).
 * @param e2e The layer (in/out; non-NULL; on success df absorbs the body and kf
 *            consumes it).
 * @param body509 The 509-octet relay body (in/out; non-NULL). Its Digest field
 *                is at TOR_RELAY_DIG_OFF (5), defined in
 *                sources/tormin/protocol/common/proto.h; the whole body is
 *                encrypted in place.
 * @return 0 on success; -1 if a digest or stream operation fails. The body may
 *         be partially written and rolling state may already have advanced, so
 *         it must not be sent after failure.
 * @note e2e and body509 are dereferenced without NULL checks.
 */
int tm_hs_e2e_seal (tm_hs_e2e * e2e, uint8_t * body509);

/**
 * @brief Take one inbound relay cell off the wire: decrypt with Kb, hash a
 * copy of all 509 octets with the Digest field zeroed, and compare the first
 * four digest octets with the decrypted Digest field; commit Db only on a
 * match (docs/torspec/spec/tor-spec/relay-cells.md#digest-field).
 * @param e2e The layer (in/out; non-NULL; kb advances after a successful
 *            decryption, while db advances only when the cell authenticates).
 * @param body509 The 509-octet relay body (in/out; non-NULL; decrypted in place
 *                after a successful stream operation, including on a digest
 *                mismatch; after a stream failure it may be partially changed).
 * @return 1 when the cell authenticates; 0 on a digest mismatch or a detected
 *         digest update/snapshot failure (the plaintext remains decrypted and
 *         db is unchanged, but kb has advanced); -1 if the digest could not be
 *         cloned or the stream failed. After a stream failure, do not use the
 *         body as plaintext. Both arguments are dereferenced without NULL
 *         checks.
 */
int tm_hs_e2e_open (tm_hs_e2e * e2e, uint8_t * body509);

/**
 * @brief Return the full Db value the next received cell has to carry, taken
 * without consuming anything.
 * @param e2e The layer (in; non-NULL; db is snapshotted, never advanced).
 * @param out32 The current rolling digest (out; non-NULL, 32 bytes; any wire
 *              truncation is the caller's responsibility).
 * @return 0 on success; -1 if the digest could not be taken. Both arguments are
 *         dereferenced without NULL checks.
 * @note For SENDME v1, the wire DIGEST is the first 20 octets of this snapshot
 * (docs/torspec/spec/tor-spec/flow-control.md#sendme-message-format).
 */
int tm_hs_e2e_digrecv (const tm_hs_e2e * e2e, uint8_t out32[32]);

/**
 * @brief RELAY_COMMAND_ESTABLISH_INTRO (32): hidden service to introduction
 * point, establishing that introduction point
 * (docs/torspec/spec/rend-spec/overview.md).
 */
#define TM_HSRELAY_ESTABLISH_INTRO 32

/**
 * @brief RELAY_COMMAND_ESTABLISH_RENDEZVOUS (33): client to rendezvous
 * point, creating the rendezvous
 * (docs/torspec/spec/rend-spec/overview.md).
 */
#define TM_HSRELAY_ESTABLISH_REND 33

/**
 * @brief RELAY_COMMAND_INTRODUCE1 (34): client to introduction point,
 * requesting the introduction
 * (docs/torspec/spec/rend-spec/overview.md).
 */
#define TM_HSRELAY_INTRODUCE1 34

/**
 * @brief RELAY_COMMAND_INTRODUCE2 (35): introduction point to hidden
 * service, the INTRODUCE1 payload forwarded onward
 * (docs/torspec/spec/rend-spec/overview.md).
 */
#define TM_HSRELAY_INTRODUCE2 35

/**
 * @brief RELAY_COMMAND_RENDEZVOUS1 (36): hidden service to rendezvous
 * point, joining its circuit to the client one
 * (docs/torspec/spec/rend-spec/overview.md).
 */
#define TM_HSRELAY_RENDEZVOUS1 36

/**
 * @brief RELAY_COMMAND_RENDEZVOUS2 (37): rendezvous point to client,
 * reporting that join (docs/torspec/spec/rend-spec/overview.md).
 */
#define TM_HSRELAY_RENDEZVOUS2 37

/**
 * @brief RELAY_COMMAND_INTRO_ESTABLISHED (38): introduction point to hidden
 * service, reporting the establishment attempt
 * (docs/torspec/spec/rend-spec/overview.md).
 */
#define TM_HSRELAY_INTRO_ESTABLISHED 38

/**
 * @brief RELAY_COMMAND_RENDEZVOUS_ESTABLISHED (39): rendezvous point to
 * client, acknowledging ESTABLISH_RENDEZVOUS
 * (docs/torspec/spec/rend-spec/overview.md).
 */
#define TM_HSRELAY_RENDEZVOUS_ESTABLISHED 39

/**
 * @brief RELAY_COMMAND_INTRODUCE_ACK (40): introduction point to client,
 * acknowledging INTRODUCE1 and reporting success or failure
 * (docs/torspec/spec/rend-spec/overview.md).
 */
#define TM_HSRELAY_INTRODUCE_ACK 40

/**
 * @brief Inclusive floor of the relay-command range reserved for the
 * hidden-service protocol, the range this module accepts
 * (docs/torspec/spec/rend-spec/overview.md).
 */
#define TM_HSRELAY_MIN TM_HSRELAY_ESTABLISH_INTRO

/**
 * @brief Inclusive ceiling of the relay-command range reserved for the
 * hidden-service protocol, the range this module accepts
 * (docs/torspec/spec/rend-spec/overview.md).
 */
#define TM_HSRELAY_MAX TM_HSRELAY_INTRODUCE_ACK

#endif /* TORMIN_REND_E2E_H */
