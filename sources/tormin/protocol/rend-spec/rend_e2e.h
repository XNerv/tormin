/**
 * @file
 * @brief Library-internal header of the v3 onion service PHASE B crypto:
 * descriptor envelope crypto, the two-layer plaintext parse, the hs-ntor
 * introduction handshake, the INTRODUCE1 plaintext and the rendezvous
 * end-to-end cipher.
 * Implements [HS-DESC-ENCRYPTION-KEYS]
 * (docs/torspec/spec/rend-spec/hsdesc-encrypt.md:528-567), the two-layer
 * plaintext parse
 * (docs/torspec/spec/rend-spec/hsdesc-encrypt.md:39-137,216-524), the hs-ntor
 * introduction handshake ([NTOR-WITH-EXTRA-DATA],
 * docs/torspec/spec/rend-spec/introduction-protocol.md:651-781), the INTRODUCE1
 * plaintext ([PROCESS_INTRO2],
 * docs/torspec/spec/rend-spec/introduction-protocol.md:388-472) and the
 * rendezvous key expansion
 * (docs/torspec/spec/rend-spec/rendezvous-protocol.md:94-117).
 * Nothing here is public API: internal headers sit beside their modules under
 * sources/tormin/protocol/ and are visible to the tormin library and the tests
 * only (docs/CODING_STYLE.md rule 10).
 * What a caller must know before reading the prototypes: every function
 * reports TM_HS_OK or TM_HS_ERR from rend.h; a tm_buf argument is appended
 * to and stays owned by the caller; every wire length below is fixed by a
 * cited page rather than chosen here. */
#ifndef TORMIN_REND_E2E_H
#define TORMIN_REND_E2E_H
#include <stddef.h>
#include <stdint.h>
#include "../common/util.h"
#include "../tor-spec/crypto.h" /* tm_md, tm_aes */
#include "rend.h"               /* tm_hs_desc, TM_HS_OK / TM_HS_ERR */

/** @brief S_KEY_LEN of the descriptor envelope: octets of AES-256-CTR key
 * the STREAM step takes, the first slice of the derived key block
 * (docs/torspec/spec/rend-spec/overview.md:86-87,117). */
#define TM_HS_ENV_KEY_LEN 32
/** @brief S_IV_LEN of the descriptor envelope: octets of the initial counter
 * block the envelope STREAM is started from, always zero here
 * (docs/torspec/spec/rend-spec/hsdesc-encrypt.md:560). */
#define TM_HS_ENV_IV_LEN 16
/** @brief MAC_KEY_LEN: octets of the SHA3-256 key that authenticates SALT
 * together with ENCRYPTED (docs/torspec/spec/rend-spec/overview.md:138-139). */
#define TM_HS_ENV_MAC_LEN 32
/** @brief SALT_LEN: octets of the random SALT that opens an envelope, hashed
 * into the key block and into D_MAC
 * (docs/torspec/spec/rend-spec/hsdesc-encrypt.md:542-544). */
#define TM_HS_ENV_SALT_LEN 16
/** @brief Width of the one KDF call that yields a layer keys: SECRET_KEY,
 * then SECRET_IV, then MAC_KEY, laid out end to end
 * (docs/torspec/spec/rend-spec/hsdesc-encrypt.md:546-552). */
#define TM_HS_ENV_KEYS_LEN                                                     \
    (TM_HS_ENV_KEY_LEN + TM_HS_ENV_IV_LEN + TM_HS_ENV_MAC_LEN)
/** @brief Bytes an envelope adds around its plaintext - the SALT before the
 * ciphertext and the MAC after it - so a caller can size a buffer without
 * knowing the split (docs/torspec/spec/rend-spec/hsdesc-encrypt.md:554-566). */
#define TM_HS_ENV_OVERHEAD (TM_HS_ENV_SALT_LEN + TM_HS_ENV_MAC_LEN)

/** @brief STRING_CONSTANT of the outer layer, mixed into the envelope KDF so
 * the two layers of one descriptor can never derive the same keys
 * (docs/torspec/spec/rend-spec/hsdesc-encrypt.md:29-32). */
#define TM_HS_L1_STRCONST "hsdir-superencrypted-data"
/** @brief STRING_CONSTANT of the inner layer, the domain separator that
 * keeps its keys apart from the outer layer ones
 * (docs/torspec/spec/rend-spec/hsdesc-encrypt.md:205-207). */
#define TM_HS_L2_STRCONST "hsdir-encrypted-data"
/** @brief Layer-1 plaintexts are NUL-padded up to a multiple of this many
 * octets before encryption: 10000 BYTES, not the 20480 a kibibyte reading
 * gives - live descriptors confirm 20000
 * (docs/torspec/spec/rend-spec/hsdesc-encrypt.md:41-42). */
#define TM_HS_L1_PAD_MULTIPLE 10000

/** @brief RENDEZVOUS_COOKIE in octets: 20 arbitrary random bytes, chosen
 * afresh for every connection attempt; the 16 of the retired v2 protocol
 * does not apply here
 * (docs/torspec/spec/rend-spec/rendezvous-protocol.md:26-38). */
#define TM_HS_REND_COOKIE_LEN 20

/** @brief Largest NSPEC|LSTYPE|LSLEN|LSPEC block a client carries for an
 * introduction point: the descriptor block is forwarded verbatim into
 * EXTEND2, so it is stored whole
 * (docs/torspec/spec/rend-spec/overview.md:152-176,
 * docs/torspec/spec/rend-spec/hsdesc-encrypt.md:381-384). */
#define TM_HS_LINK_MAX 128

/** @brief One introduction point as the layer-2 plaintext describes it: the
 * link-specifier block a client extends to, plus the three keys the
 * introduction needs.
 * @par The block is kept verbatim and every key carries its own has_ flag,
 * because a descriptor may omit any of them. */
typedef struct
{
    /** @brief Decoded NSPEC|LSTYPE|LSLEN|LSPEC block, kept verbatim for the
     * EXTEND2 request
     * (docs/torspec/spec/rend-spec/hsdesc-encrypt.md:357-364,
     * docs/torspec/spec/rend-spec/hsdesc-encrypt.md:381-384). */
    uint8_t link[TM_HS_LINK_MAX]; /* NSPEC|LSTYPE|LSLEN|LSPEC... (:357-364) */
    /** @brief Octets of link actually filled; the rest of the array is
     * unused. */
    size_t link_len;
    /** @brief [00] link-specifier IPv4 of this introduction point, first
     * octet in the low byte, as link_scan decoded it
     * (docs/torspec/spec/rend-spec/overview.md:158-170). */
    uint32_t ipv4_be; /* [00] IPv4 + port (:365-369, if present) */
    /** @brief Port of that same [00] link specifier, in host order after the
     * big-endian decode in link_scan. */
    uint16_t ipv4_port;
    /** @brief 1 once link_scan has found a [00] IPv4 plus port specifier; 0
     * leaves ipv4_be and ipv4_port unset. */
    int has_ipv4;
    /** @brief [03] ed25519 identity of the introduction point, as link_scan
     * copied it (docs/torspec/spec/rend-spec/overview.md:158-170). */
    uint8_t ed[32]; /* [03] ed25519 identity, if present (:365-369) */
    /** @brief 1 once link_scan has found a [03] ed25519 specifier; 0 leaves
     * ed unset. */
    int has_ed;
    /** @brief KP_ntor of the introduction point, from its "onion-key ntor"
     * line: the B of the hs-ntor handshake
     * (docs/torspec/spec/rend-spec/hsdesc-encrypt.md:391-397). */
    uint8_t onion_key[32]; /* "onion-key ntor": KP_ntor of the intro point
                            * (hsdesc-encrypt.md:391-397) */
    /** @brief 1 when the descriptor carried an "onion-key ntor" line; 0
     * leaves onion_key unset. */
    int has_onion_key;
    /** @brief KP_hs_ipt_sid: the CERTIFIED_KEY of the introduction point
     * "auth-key" certificate, certificate type [09]
     * (docs/torspec/spec/rend-spec/hsdesc-encrypt.md:410-431,
     * docs/torspec/spec/cert-spec.md:187). */
    uint8_t auth_key[32]; /* KP_hs_ipt_sid, the CERTIFIED_KEY of the "auth-key"
                           * certificate, type [09]
                           * (hsdesc-encrypt.md:410-431, cert-spec.md:187) */
    /** @brief 1 when the "auth-key" certificate parsed; 0 leaves auth_key
     * unset. */
    int has_auth_key;
    /** @brief KP_hss_ntor from the "enc-key ntor" line: the key the
     * INTRODUCE1 ENCRYPTED_DATA is made for
     * (docs/torspec/spec/rend-spec/hsdesc-encrypt.md:434-440). */
    uint8_t enc_key[32]; /* KP_hss_ntor from "enc-key ntor"
                          * (hsdesc-encrypt.md:434-440) */
    /** @brief 1 when "enc-key ntor" was present; 0 leaves enc_key unset. */
    int has_enc_key;
    /** @brief The service demanded "intro-auth-required ed25519"; this build
     * implements no introduction-layer authentication, so such a service
     * cannot be contacted
     * (docs/torspec/spec/rend-spec/hsdesc-encrypt.md:289-297). */
    int intro_auth_ed25519; /* intro-auth-required ed25519 (restricted
                             * discovery; unsupported: :289-297) */
} tm_hs_intro;

/** @brief [NUM_INTRO_POINT] ceiling for the introduction points of one
 * descriptor: the minimum is 0, the default 3, and a plaintext listing more
 * than 20 is rejected
 * (docs/torspec/spec/rend-spec/hsdesc-encrypt.md:571-576). */
#define TM_HS_MAX_INTROS                                                       \
    20 /* [NUM_INTRO_POINT] maximum                                            \
        * (docs/torspec/spec/rend-spec/hsdesc-encrypt.md:571-576) */

/** @brief A service as its client sees it once both descriptor layers are open:
 * the introduction points to reach, the ports it publishes and the plaintext
 * those members alias.
 * @par plain and ports are the only owned storage; both are released by
 * tm_hs_service_free(). */
typedef struct
{
    /** @brief The introduction points, valid for the first n_intro slots. */
    tm_hs_intro intro[TM_HS_MAX_INTROS];
    /** @brief How many intro slots hold a parsed point; 0 is legal, more
     * than TM_HS_MAX_INTROS is rejected. */
    int n_intro;
    /** @brief Ranges parsed from a "ports" line, owned here and released by
     * tm_hs_service_free(); the vendored second-layer section lists no such
     * item, live descriptors carry "ports" SP PortList and it is parsed
     * leniently (recorded in the round report). */
    tm_port_range * ports; /* the vendored second-layer section omits a "ports"
                            * item; live descriptors carry "ports" SP PortList,
                            * parsed leniently (see report) */
    size_t n_ports /**< Entries in ports; 0 unless has_ports is 1. */;
    /** @brief 1 when the plaintext carried a "ports" line, so the caller
     * must honour the ranges. */
    int has_ports;
    /** @brief Owned copy of the layer-2 plaintext; the key members above
     * alias bytes inside it, so it must outlive them. */
    uint8_t * plain; /* owned: the layer-2 plaintext the pointers alias */
    size_t    plain_len /**< Octets at plain. */;
} tm_hs_service;
/** @brief Release everything a parsed service owns: the layer-2 plaintext and
 * the port ranges.
 * @param service The service (in/out: emptied; a NULL or already-freed
 *                service is ignored). */
void tm_hs_service_free (tm_hs_service * service);

/** @brief Build one descriptor envelope over a plaintext: a hashed-random SALT,
 * the AES-256-CTR ciphertext and the D_MAC tag, all keyed from the layer
 * SECRET_DATA.
 * @param plain Bytes to encrypt (in: plen of them).
 * @param plen Their size (in).
 * @param secret_data SECRET_DATA of the layer (in: sd_len bytes; the blinded
 *                    key for either layer while restricted discovery is off).
 * @param sd_len Its size (in).
 * @param subcred N_hs_subcred, the service credential (in: 32 bytes).
 * @param revision revision_counter of the descriptor, hashed as INT_8 (in).
 * @param strconst STRING_CONSTANT selecting the layer (in; NUL-terminated, its
 *                 NUL is not hashed).
 * @param out Envelope SALT|ENCRYPTED|MAC (out: appended; caller frees with
 *            tm_buf_free()).
 * @return TM_HS_OK on success; TM_HS_ERR on a missing argument, a failed
 * SALT hash or KDF, a failed stream or MAC or an allocation failure, in
 * which case out keeps the bytes it had. */
int tm_hs_envelope_seal (const uint8_t * plain, size_t plen,
                         const uint8_t * secret_data, size_t sd_len,
                         const uint8_t subcred[32], uint64_t revision,
                         const char * strconst, tm_buf * out);
/** @brief Open one descriptor envelope: re-derive the keys from its SALT, check
 * D_MAC and only then STREAM-decrypt the remainder.
 * @param blob The envelope SALT|ENCRYPTED|MAC (in: blen bytes, at least
 *             TM_HS_ENV_OVERHEAD).
 * @param blen Its size (in).
 * @param secret_data SECRET_DATA of the layer, the same value sealing used (in:
 *                    sd_len bytes).
 * @param sd_len Its size (in).
 * @param subcred N_hs_subcred, the service credential (in: 32 bytes).
 * @param revision revision_counter, hashed as INT_8 (in).
 * @param strconst STRING_CONSTANT selecting the layer (in; NUL-terminated, its
 *                 NUL is not hashed).
 * @param out_plain The recovered plaintext (out: appended; caller frees with
 *                  tm_buf_free()).
 * @return TM_HS_OK on success; TM_HS_ERR on a missing argument, a blob
 * shorter than SALT plus MAC, a failed KDF or MAC, a D_MAC that does not
 * match or a failed stream - out_plain is then left exactly as it was found. */
int tm_hs_envelope_open (const uint8_t * blob, size_t blen,
                         const uint8_t * secret_data, size_t sd_len,
                         const uint8_t subcred[32], uint64_t revision,
                         const char * strconst, tm_buf * out_plain);

/** @brief Peel both envelope layers of a validated descriptor and parse what is
 * left: superencrypted with the layer-1 keys, then the "encrypted" MESSAGE
 * object with the layer-2 keys.
 * @param desc The validated outer layer (in: only superenc, superenc_len and
 *             revision_counter are read).
 * @param blinded KP_hs_blind_id (in: 32 bytes; SECRET_DATA of both layers while
 *                restricted discovery is off).
 * @param subcred N_hs_subcred of the descriptor period (in: 32 bytes).
 * @param out The service (out: zeroed and filled; it owns the plaintext its
 *            members alias and is released by tm_hs_service_free()).
 * @return TM_HS_OK when both layers open and the plaintext lists at least
 * one introduction point; TM_HS_ERR on a missing argument, absent
 * superencrypted bytes, undecodable base64, a failed KDF or MAC in either
 * layer, a layer-1 plaintext that is not a nonzero multiple of
 * TM_HS_L1_PAD_MULTIPLE, a missing or unclosed "encrypted" object, an inner
 * parse failure or no introduction point at all - out is then emptied. */
int tm_hs_desc_decrypt (const tm_hs_desc * desc, const uint8_t blinded[32],
                        const uint8_t subcred[32], tm_hs_service * out);

/** @brief Parse a layer-2 plaintext into a service: its introduction points
 * with their keys, and the optional ports line.
 * @param plain The already-decrypted layer-2 text (in: len bytes).
 * @param len Its size (in).
 * @param out The service (out: zeroed then filled; released by
 *            tm_hs_service_free()).
 * @return TM_HS_OK on a well-formed plaintext, which may legally carry no
 * introduction point; TM_HS_ERR on undecodable base64, a certificate that
 * will not parse, a key of the wrong length, more than TM_HS_MAX_INTROS
 * introduction points or an allocation failure. */
int tm_hs_desc_parse_inner (const uint8_t * plain, size_t len,
                            tm_hs_service * out);

/** @brief PROTOID of the hs-ntor handshake: a component of every tweak and of
 * every MAC preimage, so a message from another handshake can never verify.
 * (docs/torspec/spec/rend-spec/introduction-protocol.md:673,
 * docs/torspec/spec/rend-spec/introduction-protocol.md:676-680) */
#define TM_HS_NTOR_PROTOID "tor-hs-ntor-curve25519-sha3-256-1"

/** @brief One client side of the hs-ntor introduction handshake, from KEYGEN to
 * the verified AUTH.
 * @par tm_hs_ntor_client_create() fills the ephemeral pair and both hs_keys,
 * tm_hs_ntor_client_finish() fills seed and tm_hs_ntor_client_expand() turns
 * seed into the four cell keys. */
typedef struct
{
    /** @brief Single-use private scalar: generated by KEYGEN, or taken from
     * xpriv on the vector path.
     * Spec: docs/torspec/spec/rend-spec/introduction-protocol.md:685-688. */
    uint8_t x[32],
        /** @brief CLIENT_PK: the public half matching x, sent in the clear
         * inside the INTRODUCE1 body
         * (docs/torspec/spec/rend-spec/introduction-protocol.md:685-688,
         * docs/torspec/spec/rend-spec/introduction-protocol.md:698-722). */
        X[32]; /* client ephemeral (introduction-protocol.md:685-688) */
    /** @brief KP_hss_ntor: the service ntor key for this introduction
     * circuit, as the descriptor "enc-key ntor" line gave it
     * (docs/torspec/spec/rend-spec/introduction-protocol.md:692). */
    uint8_t B[32]; /* KP_hss_ntor (:692) */
                   /** @brief AUTH_KEY = KP_hs_ipt_sid, the introduction-point
                    * authentication key that stands in for a relay identity here
                    * (docs/torspec/spec/rend-spec/introduction-protocol.md:692,
                    * docs/torspec/spec/rend-spec/introduction-protocol.md:731-732). */
    uint8_t auth_key[32]; /* AUTH_KEY = KP_hs_ipt_sid (:692, :731-732) */
    /** @brief N_hs_subcred, the service credential appended to the info of
     * the key extraction
     * (docs/torspec/spec/rend-spec/introduction-protocol.md:693). */
    uint8_t subcred[32]; /* N_hs_subcred in info (:693) */
    /** @brief hs_keys[0:32]: the AES-256-CTR key of ENCRYPTED_DATA.
     * Spec: docs/torspec/spec/rend-spec/introduction-protocol.md:694-696. */
    uint8_t enc_key[32]; /* hs_keys[0:32] (:694-696) */
    /** @brief hs_keys[32:64]: the MAC key over AUTH_KEY through the end of
     * ENCRYPTED_DATA.
     * Spec: docs/torspec/spec/rend-spec/introduction-protocol.md:694-696. */
    uint8_t mac_key[32]; /* hs_keys[32:64] (:696) */
    /** @brief NTOR_KEY_SEED, stored by tm_hs_ntor_client_finish() and the
     * only input of the expansion
     * (docs/torspec/spec/rend-spec/rendezvous-protocol.md:79-84,
     * docs/torspec/spec/rend-spec/rendezvous-protocol.md:94-108). */
    uint8_t seed[32]; /* NTOR_KEY_SEED, filled by client_finish
                       * (rendezvous-protocol.md:79-84) */
} tm_hs_ntor_client;

/** @brief Run the client half of [NTOR-WITH-EXTRA-DATA] with a freshly
 * generated keypair: derive ENC_KEY and MAC_KEY and emit the whole INTRODUCE1
 * body.
 * @param ncstate Handshake state (out: zeroed, then x and X generated, B,
 *                auth_key and subcred copied and the two hs_keys derived).
 * @param B KP_hss_ntor of the introduction point (in: 32 bytes).
 * @param auth_key AUTH_KEY, the KP_hs_ipt_sid of the introduction point
 *                 auth-key certificate (in: 32 bytes).
 * @param subcred N_hs_subcred of the descriptor period (in: 32 bytes).
 * @param plain_text The INTRODUCE1 plaintext (in: plain_text_len bytes; NULL
 *                   only when that length is 0).
 * @param plain_text_len Its size (in).
 * @param body_out Assembled body: LEGACY_KEY_ID, then [02], then AUTH_KEY_LEN,
 *                 AUTH_KEY, N_EXTENSIONS, CLIENT_PK, ENCRYPTED_DATA and MAC
 *                 (out: appended; caller frees with tm_buf_free()).
 * @return TM_HS_OK on success; TM_HS_ERR on a missing argument, a failed
 * keypair, EXP(B,x) at the point at infinity, or a failed stream, MAC or
 * allocation. */
int tm_hs_ntor_client_create (tm_hs_ntor_client * ncstate, const uint8_t B[32],
                              const uint8_t   auth_key[32],
                              const uint8_t   subcred[32],
                              const uint8_t * plain_text, size_t plain_text_len,
                              tm_buf * body_out);
/** @brief Same handshake with a caller-supplied private scalar, so the G.1
 * vectors reproduce octet for octet.
 * @param ncstate Handshake state (out: as in tm_hs_ntor_client_create()).
 * @param xpriv The secret scalar x (in: 32 bytes, X is derived from it; NULL
 *              generates a fresh pair instead).
 * @param B KP_hss_ntor of the introduction point (in: 32 bytes).
 * @param auth_key AUTH_KEY, the KP_hs_ipt_sid of the introduction point
 *                 auth-key certificate (in: 32 bytes).
 * @param subcred N_hs_subcred of the descriptor period (in: 32 bytes).
 * @param plain_text The INTRODUCE1 plaintext (in: plain_text_len bytes; NULL
 *                   only when that length is 0).
 * @param plain_text_len Its size (in).
 * @param body_out Assembled INTRODUCE1 body (out: appended; caller frees with
 *                 tm_buf_free()).
 * @return TM_HS_OK on success; TM_HS_ERR on a missing argument, a failed
 * scalar multiplication, EXP(B,x) at the point at infinity, or a failed
 * stream, MAC or allocation. */
int tm_hs_ntor_client_create_x (tm_hs_ntor_client * ncstate,
                                const uint8_t xpriv[32], const uint8_t B[32],
                                const uint8_t   auth_key[32],
                                const uint8_t   subcred[32],
                                const uint8_t * plain_text,
                                size_t plain_text_len, tm_buf * body_out);
/** @brief Check the service handshake message of a joined rendezvous: recompute
 * NTOR_KEY_SEED, the verify MAC and the AUTH, and accept only a matching AUTH.
 * @param ncstate Handshake state (in/out: x, B, auth_key and subcred as create
 *                left them; seed is stored only on success).
 * @param hs_info HANDSHAKE_INFO SERVER_PK|AUTH (in: hs_len bytes, at least 64).
 * @param hs_len Its size (in).
 * @return TM_HS_OK when the AUTH matches and NTOR_KEY_SEED is stored;
 * TM_HS_ERR on a missing argument, a message shorter than SERVER_PK and
 * AUTH, a failed scalar multiplication, an EXP() at the point at infinity, a
 * failed MAC or an AUTH that does not match. */
int tm_hs_ntor_client_finish (tm_hs_ntor_client * ncstate,
                              const uint8_t * hs_info, size_t hs_len);
/** @brief Expand the verified seed into the four end-to-end cell keys: K =
 * SHAKE256(NTOR_KEY_SEED | m_hsexpand, 128 octets).
 * @param ncstate Handshake state (in: its seed, as tm_hs_ntor_client_finish()
 *                stored it).
 * @param out128 The key block (out: 128 bytes, Df then Db then Kf then Kb, the
 *               order the page gives; hand it to tm_hs_e2e_new()).
 * @return TM_HS_OK on success; TM_HS_ERR when the KDF failed. */
int tm_hs_ntor_client_expand (const tm_hs_ntor_client * ncstate,
                              uint8_t                   out128[128]);

/** @brief Assemble the plaintext that goes into the ENCRYPTED_DATA of an
 * INTRODUCE1: the cookie, no encrypted extensions, the ntor onion key type and
 * the rendezvous point link block.
 * @param cookie RENDEZVOUS_COOKIE of this attempt (in: 20 bytes).
 * @param rp_onion RD ntor onion key (in: 32 bytes; the ONION_KEY the service
 *                 must be reachable under).
 * @param rp_link RD link-specifier block (in: rp_link_len bytes, forwarded
 *                verbatim; at least one and at most TM_HS_LINK_MAX octets).
 * @param rp_link_len Its size (in).
 * @param body_total Size the whole INTRODUCE1 body should measure (in: 0 emits
 *                   the fixed part only; otherwise the zero PAD is stretched so
 *                   the body measures body_total octets - the page prefers 490
 *                   and forbids exceeding it).
 * @param out The plaintext (out: must arrive empty; appended; caller frees with
 *            tm_buf_free()).
 * @return TM_HS_OK on success; TM_HS_ERR on a missing argument, an empty or
 * oversized link block, a buffer that is not empty, or a body_total too
 * small for the fixed part or too large for one cell body. */
int tm_hs_introduce_plaintext (const uint8_t   cookie[20],
                               const uint8_t   rp_onion[32],
                               const uint8_t * rp_link, size_t rp_link_len,
                               int body_total, tm_buf * out);

/** @brief The end-to-end layer of one joined rendezvous circuit: four
 * independent keys, two per direction, each carrying its own rolling state.
 * @par The forward pair (df, kf) is used on send and the backward pair (db,
 * kb) on receive; Db advances only over cells that authenticate. */
typedef struct
{
    /** @brief Df: the rolling SHA3-256 that stamps the Digest field of every
     * cell we send. */
    /** @brief Db: the rolling SHA3-256 that must match the Digest field of
     * every cell we receive. */
    tm_md *df, *db;
    /** @brief Kf: the continuous AES-256-CTR stream that encrypts cells we
     * send. */
    /** @brief Kb: the continuous AES-256-CTR stream that decrypts cells we
     * receive. */
    tm_aes *kf, *kb;
} tm_hs_e2e;
/** @brief Arm the end-to-end layer of a joined circuit: build the four rolling
 * streams from an expanded key block and start Df and Db over their halves.
 * @param e2e The layer (out: zeroed then armed; release with tm_hs_e2e_free()).
 * @param k128 Expanded keys (in: 128 bytes from tm_hs_ntor_client_expand(), Df
 *             then Db then Kf then Kb).
 * @return TM_HS_OK on success; TM_HS_ERR if any digest or cipher could not
 * be created, in which case e2e is left all-NULL and safe to free. */
int tm_hs_e2e_new (tm_hs_e2e * e2e, const uint8_t k128[128]);
/** @brief Release the four rolling streams of a rendezvous layer.
 * @param e2e The layer (in/out: released and zeroed; a NULL or already-freed
 *            layer is ignored). */
void tm_hs_e2e_free (tm_hs_e2e * e2e);
/** @brief Put one outbound relay cell on the wire: stamp the running Df into
 * the Digest field, then apply the Kf stream to the body.
 * @param e2e The layer (in/out: df absorbs the body and kf consumes it; both
 *            advance over this cell).
 * @param body509 The 509-octet relay body (in/out: its Digest field is written
 *                at TOR_RELAY_DIG_OFF and the whole body is encrypted in
 *                place).
 * @return 0 on success; -1 if the digest could not be taken, in which case
 * the body is only half-written and must not be sent. */
int tm_hs_e2e_seal (tm_hs_e2e * e2e, uint8_t * body509);
/** @brief Take one inbound relay cell off the wire: decrypt the body with Kb,
 * then check its Digest field against the running Db.
 * @param e2e The layer (in/out: kb always advances over the body; db advances
 *            only when the cell authenticates).
 * @param body509 The 509-octet relay body (in/out: decrypted in place, even
 *                when the check fails).
 * @return 1 when the cell authenticates; 0 on a digest mismatch, where the
 * plaintext is delivered but the state is untouched; -1 if the digest could
 * not be cloned or the stream failed. */
int tm_hs_e2e_open (tm_hs_e2e * e2e, uint8_t * body509);
/** @brief The Db value the next received cell has to carry, taken without
 * consuming anything.
 * @param e2e The layer (in: db is cloned, never advanced).
 * @param out32 The current rolling digest (out: 32 bytes; a wire user truncates
 *              it to 20).
 * @return 0 on success; -1 if the digest could not be taken.
 * @note Seam for the prop289 SENDME trigger on cells forwarded over a joined
 * circuit, truncated to 20 octets on the wire
 * (docs/torspec/spec/tor-spec/flow-control.md:114-124); the DATA-accounting
 * asymmetry it documents is a recorded follow-up in docs/COMPLIANCE.md, so
 * do not delete it before that is decided. */
int tm_hs_e2e_digrecv (const tm_hs_e2e * e2e, uint8_t out32[32]);

/** @brief RELAY_COMMAND_ESTABLISH_INTRO (32): hidden service to introduction
 * point, establishing that introduction point
 * (docs/torspec/spec/rend-spec/overview.md:193-198). */
#define TM_HSRELAY_ESTABLISH_INTRO 32
/** @brief RELAY_COMMAND_ESTABLISH_RENDEZVOUS (33): client to rendezvous
 * point, creating the rendezvous
 * (docs/torspec/spec/rend-spec/overview.md:200-203). */
#define TM_HSRELAY_ESTABLISH_REND 33
/** @brief RELAY_COMMAND_INTRODUCE1 (34): client to introduction point,
 * requesting the introduction
 * (docs/torspec/spec/rend-spec/overview.md:205-208). */
#define TM_HSRELAY_INTRODUCE1 34
/** @brief RELAY_COMMAND_INTRODUCE2 (35): introduction point to hidden
 * service, the INTRODUCE1 payload forwarded onward
 * (docs/torspec/spec/rend-spec/overview.md:210-214). */
#define TM_HSRELAY_INTRODUCE2 35
/** @brief RELAY_COMMAND_RENDEZVOUS1 (36): hidden service to rendezvous
 * point, joining its circuit to the client one
 * (docs/torspec/spec/rend-spec/overview.md:216-220). */
#define TM_HSRELAY_RENDEZVOUS1 36
/** @brief RELAY_COMMAND_RENDEZVOUS2 (37): rendezvous point to client,
 * reporting that join (docs/torspec/spec/rend-spec/overview.md:222-226). */
#define TM_HSRELAY_RENDEZVOUS2 37
/** @brief RELAY_COMMAND_INTRO_ESTABLISHED (38): introduction point to hidden
 * service, reporting the establishment attempt
 * (docs/torspec/spec/rend-spec/overview.md:228-232). */
#define TM_HSRELAY_INTRO_ESTABLISHED 38
/** @brief RELAY_COMMAND_RENDEZVOUS_ESTABLISHED (39): rendezvous point to
 * client, acknowledging ESTABLISH_RENDEZVOUS
 * (docs/torspec/spec/rend-spec/overview.md:234-238). */
#define TM_HSRELAY_RENDEZVOUS_ESTABLISHED 39
/** @brief RELAY_COMMAND_INTRODUCE_ACK (40): introduction point to client,
 * acknowledging INTRODUCE1 and reporting success or failure
 * (docs/torspec/spec/rend-spec/overview.md:240-244). */
#define TM_HSRELAY_INTRODUCE_ACK 40
/** @brief Inclusive floor of the relay-command range reserved for the
 * hidden-service protocol, the range this module accepts
 * (docs/torspec/spec/rend-spec/overview.md:188-245). */
#define TM_HSRELAY_MIN TM_HSRELAY_ESTABLISH_INTRO
/** @brief Inclusive ceiling of the relay-command range reserved for the
 * hidden-service protocol, the range this module accepts
 * (docs/torspec/spec/rend-spec/overview.md:188-245). */
#define TM_HSRELAY_MAX TM_HSRELAY_INTRODUCE_ACK

#endif /* TORMIN_REND_E2E_H */
