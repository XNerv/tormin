/* tormin - v3 onion services PHASE B internals: descriptor envelope
 * decryption ([HS-DESC-ENCRYPTION-KEYS],
 * docs/torspec/spec/rend-spec/hsdesc-encrypt.md:528-567), the two-layer
 * plaintext parse (hsdesc-encrypt.md:39-137,216-524), the hs-ntor
 * introduction handshake ([NTOR-WITH-EXTRA-DATA],
 * docs/torspec/spec/rend-spec/introduction-protocol.md:651-781), the
 * INTRODUCE1 plaintext ([PROCESS_INTRO2], introduction-protocol.md:388-472)
 * and the rendezvous key expansion (rend-spec/rendezvous-protocol.md:94-117).
 * Everything here is library-internal: internal headers sit beside their
 * modules under sources/tormin/protocol/ and are visible to
 * the tormin library and the tests only (docs/CODING_STYLE.md rule 10).
 */
#ifndef TORMIN_REND_E2E_H
#define TORMIN_REND_E2E_H
#include <stddef.h>
#include <stdint.h>
#include "../common/util.h"
#include "../tor-spec/crypto.h" /* tm_md, tm_aes */
#include "rend.h"               /* tm_hs_desc, TM_HS_OK / TM_HS_ERR */

/* [HS-DESC-ENCRYPTION-KEYS] geometry (hsdesc-encrypt.md:541-566):
 * STREAM is AES-256-CTR (rend-spec/overview.md:86-87,117), KDF is SHAKE256
 * (overview.md:113-129), MAC_KEY_LEN=32 (overview.md:138-139). */
#define TM_HS_ENV_KEY_LEN 32
#define TM_HS_ENV_IV_LEN 16
#define TM_HS_ENV_MAC_LEN 32
#define TM_HS_ENV_SALT_LEN 16
#define TM_HS_ENV_KEYS_LEN                                                     \
    (TM_HS_ENV_KEY_LEN + TM_HS_ENV_IV_LEN + TM_HS_ENV_MAC_LEN)
#define TM_HS_ENV_OVERHEAD (TM_HS_ENV_SALT_LEN + TM_HS_ENV_MAC_LEN)

/* STRING_CONSTANT per layer (hsdesc-encrypt.md:29-32 and :205-207) */
#define TM_HS_L1_STRCONST "hsdir-superencrypted-data"
#define TM_HS_L2_STRCONST "hsdir-encrypted-data"
/* Layer-1 plaintext padding: NUL to the nearest multiple of 10k bytes
 * (docs/torspec/spec/rend-spec/hsdesc-encrypt.md:41-42). The padding is NUL
 * to the nearest multiple of 10k BYTES (live descriptors confirm 20000, not
 * 20480). */
#define TM_HS_L1_PAD_MULTIPLE 10000

/* RENDEZVOUS_COOKIE: 20 arbitrary random bytes per connection attempt
 * (docs/torspec/spec/rend-spec/rendezvous-protocol.md:26-38; the task brief
 * said 16 - that is the v2 size, the page wins) */
#define TM_HS_REND_COOKIE_LEN 20

/* [BUILDING-BLOCKS] link-specifier block (rend-spec/overview.md:152-176);
 * the descriptor's block is passed VERBATIM into EXTEND2
 * (docs/torspec/spec/rend-spec/hsdesc-encrypt.md:381-384). */
#define TM_HS_LINK_MAX 128

/* One introduction point from the layer-2 plaintext
 * (docs/torspec/spec/rend-spec/hsdesc-encrypt.md:353-480) */
typedef struct
{
    uint8_t  link[TM_HS_LINK_MAX]; /* NSPEC|LSTYPE|LSLEN|LSPEC... (:357-364) */
    size_t   link_len;
    uint32_t ipv4_be; /* [00] IPv4 + port (:365-369, if present) */
    uint16_t ipv4_port;
    int      has_ipv4;
    uint8_t  ed[32]; /* [03] ed25519 identity, if present (:365-369) */
    int      has_ed;
    uint8_t  onion_key[32]; /* "onion-key ntor": KP_ntor of the intro point
                             * (hsdesc-encrypt.md:391-397) */
    int     has_onion_key;
    uint8_t auth_key[32]; /* KP_hs_ipt_sid, the CERTIFIED_KEY of the "auth-key"
                           * certificate, type [09]
                           * (hsdesc-encrypt.md:410-431, cert-spec.md:187) */
    int     has_auth_key;
    uint8_t enc_key[32]; /* KP_hss_ntor from "enc-key ntor"
                          * (hsdesc-encrypt.md:434-440) */
    int has_enc_key;
    int intro_auth_ed25519; /* intro-auth-required ed25519 (restricted
                             * discovery; unsupported: :289-297) */
} tm_hs_intro;

#define TM_HS_MAX_INTROS                                                       \
    20 /* [NUM_INTRO_POINT] maximum                                            \
        * (docs/torspec/spec/rend-spec/hsdesc-encrypt.md:571-576) */

/* A decrypted, parsed layer-2 plaintext. */
typedef struct
{
    tm_hs_intro     intro[TM_HS_MAX_INTROS];
    int             n_intro;
    tm_port_range * ports; /* the vendored second-layer section omits a "ports"
                            * item; live descriptors carry "ports" SP PortList,
                            * parsed leniently (see report) */
    size_t    n_ports;
    int       has_ports;
    uint8_t * plain; /* owned: the layer-2 plaintext the pointers alias */
    size_t    plain_len;
} tm_hs_service;
void tm_hs_service_free (tm_hs_service * service);

/* Envelope cipher pair for one layer, [HS-DESC-ENCRYPTION-KEYS]:
 *   keys = SHAKE256(SECRET_DATA|N_hs_subcred|INT_8(revision)|SALT|
 *          STRING_CONSTANT, 80)                  (hsdesc-encrypt.md:546-552)
 *   blob = SALT | STREAM(SECRET_IV,SECRET_KEY) XOR plain | D_MAC (:554-566)
 * secret_data = blinded for either layer when restricted discovery is off
 * (hsdesc-encrypt.md:29-32,205-209: descriptor_cookie empty). */
int tm_hs_envelope_seal (const uint8_t * plain, size_t plen,
                         const uint8_t * secret_data, size_t sd_len,
                         const uint8_t subcred[32], uint64_t revision,
                         const char * strconst, tm_buf * out);
int tm_hs_envelope_open (const uint8_t * blob, size_t blen,
                         const uint8_t * secret_data, size_t sd_len,
                         const uint8_t subcred[32], uint64_t revision,
                         const char * strconst, tm_buf * out_plain);

/* Decrypt BOTH descriptor layers of a validated outer document and parse the
 * inner plaintext. desc comes from tm_hs_desc_parse_outer(); blinded =
 * KP_hs_blind_id and subcred = N_hs_subcred of the descriptor's period
 * (deriving-keys.md:22-26); out: filled service. TM_HS_OK / TM_HS_ERR. */
int tm_hs_desc_decrypt (const tm_hs_desc * desc, const uint8_t blinded[32],
                        const uint8_t subcred[32], tm_hs_service * out);

/* Parse a layer-2 plaintext (also used by the KAT tests). */
int tm_hs_desc_parse_inner (const uint8_t * plain, size_t len,
                            tm_hs_service * out);

/* --- hs-ntor (docs/torspec/spec/rend-spec/introduction-protocol.md:651-781) --
 * PROTOID = "tor-hs-ntor-curve25519-sha3-256-1" (:673); tweaks :676-680.
 * KAT: docs/torspec/spec/rend-spec/test-vectors.md:5-98 (G.1). */
#define TM_HS_NTOR_PROTOID "tor-hs-ntor-curve25519-sha3-256-1"

typedef struct
{
    uint8_t x[32],
        X[32];     /* client ephemeral (introduction-protocol.md:685-688) */
    uint8_t B[32]; /* KP_hss_ntor (:692) */
    uint8_t auth_key[32]; /* AUTH_KEY = KP_hs_ipt_sid (:692, :731-732) */
    uint8_t subcred[32];  /* N_hs_subcred in info (:693) */
    uint8_t enc_key[32];  /* hs_keys[0:32] (:694-696) */
    uint8_t mac_key[32];  /* hs_keys[32:64] (:696) */
    uint8_t seed[32];     /* NTOR_KEY_SEED, filled by client_finish
                           * (rendezvous-protocol.md:79-84) */
} tm_hs_ntor_client;

/* Client half of [NTOR-WITH-EXTRA-DATA]: x,X = KEYGEN() and the INTRODUCE1
 * body LEGACY_KEY_ID(20x0)|[02]|0020|AUTH_KEY|00|CLIENT_PK|ENCRYPTED_DATA|MAC
 * (introduction-protocol.md:319-330, 698-722; N_EXTENSIONS here 0 — the only
 * defined encrypted extensions are optional, :545-618). TM_HS_OK / TM_HS_ERR.
 */
int tm_hs_ntor_client_create (tm_hs_ntor_client * ncstate, const uint8_t B[32],
                              const uint8_t   auth_key[32],
                              const uint8_t   subcred[32],
                              const uint8_t * plain_text, size_t plain_text_len,
                              tm_buf * body_out);
/* Same with a fixed private key (G.1 KAT only): xpriv in: the secret scalar
 * x (X is derived from it); NULL falls back to a fresh KEYGEN. */
int tm_hs_ntor_client_create_x (tm_hs_ntor_client * ncstate,
                                const uint8_t xpriv[32], const uint8_t B[32],
                                const uint8_t   auth_key[32],
                                const uint8_t   subcred[32],
                                const uint8_t * plain_text,
                                size_t plain_text_len, tm_buf * body_out);
/* RENDEZVOUS2/RENDEZVOUS1 HANDSHAKE_INFO = SERVER_PK(32)|AUTH(32)
 * (introduction-protocol.md:765-772, rendezvous-protocol.md:58-88):
 * verify AUTH, store NTOR_KEY_SEED. TM_HS_OK / TM_HS_ERR. */
int tm_hs_ntor_client_finish (tm_hs_ntor_client * ncstate,
                              const uint8_t * hs_info, size_t hs_len);
/* K = SHAKE256(NTOR_KEY_SEED | m_hsexpand, 128) = Df(32)|Db(32)|Kf(32)|Kb(32)
 * (docs/torspec/spec/rend-spec/rendezvous-protocol.md:94-108). */
int tm_hs_ntor_client_expand (const tm_hs_ntor_client * ncstate,
                              uint8_t                   out128[128]);

/* The INTRODUCE1 encrypted plaintext ([PROCESS_INTRO2],
 * introduction-protocol.md:410-427): cookie(20)|N_EXT=0|01|0020|
 * rp_onion_key(32)|link-spec block|zero PAD; when body_total > 0 the
 * plaintext is zero-extended so the whole INTRODUCE1 body is body_total
 * bytes (SHOULD pad to 490, MUST NOT exceed: introduction-protocol.md:462-472).
 */
int tm_hs_introduce_plaintext (const uint8_t   cookie[20],
                               const uint8_t   rp_onion[32],
                               const uint8_t * rp_link, size_t rp_link_len,
                               int body_total, tm_buf * out);

/* --- per-cell end-to-end crypto for a joined rendezvous circuit ----------
 * Df/Db are SHA3-256 rolling digests, Kf/Kb AES-256-CTR continuous streams
 * (docs/torspec/spec/rend-spec/rendezvous-protocol.md:100-117). */
typedef struct
{
    tm_md * df, *db;
    tm_aes *kf, *kb;
} tm_hs_e2e;
int  tm_hs_e2e_new (tm_hs_e2e * e2e, const uint8_t k128[128]);
void tm_hs_e2e_free (tm_hs_e2e * e2e);
/* Stamp the Df digest into body[5..8] and apply the Kf layer
 * (rendezvous-protocol.md:111-113). body509: 509-byte relay body, modified
 * in place. 0 / -1. */
int tm_hs_e2e_seal (tm_hs_e2e * e2e, uint8_t * body509);
/* Apply the Kb decryption and verify+advance Db: 1 cell recognized,
 * 0 integrity failure, -1 error (rendezvous-protocol.md:114-117). */
int tm_hs_e2e_open (tm_hs_e2e * e2e, uint8_t * body509);
/* Current Db rolling value (32 bytes): the prop289 SENDME trigger for cells
 * forwarded over a joined circuit, truncated to 20 on the wire
 * (docs/torspec/spec/tor-spec/flow-control.md:114-124). Reserved seam: the
 * e2e DATA accounting asymmetry it documents is a recorded follow-up
 * (docs/COMPLIANCE.md - do not delete before that is decided). */
int tm_hs_e2e_digrecv (const tm_hs_e2e * e2e, uint8_t out32[32]);

/* HS relay commands, reserved numbers 32..40
 * (docs/torspec/spec/rend-spec/overview.md:188-245) */
#define TM_HSRELAY_ESTABLISH_INTRO 32
#define TM_HSRELAY_ESTABLISH_REND 33
#define TM_HSRELAY_INTRODUCE1 34
#define TM_HSRELAY_INTRODUCE2 35
#define TM_HSRELAY_RENDEZVOUS1 36
#define TM_HSRELAY_RENDEZVOUS2 37
#define TM_HSRELAY_INTRO_ESTABLISHED 38
#define TM_HSRELAY_RENDEZVOUS_ESTABLISHED 39
#define TM_HSRELAY_INTRODUCE_ACK 40
/* the hidden-service relay-command range (rend-spec/overview.md:188-245) */
#define TM_HSRELAY_MIN TM_HSRELAY_ESTABLISH_INTRO
#define TM_HSRELAY_MAX TM_HSRELAY_INTRODUCE_ACK

#endif /* TORMIN_REND_E2E_H */
