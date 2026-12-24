/** @file
 * @brief Types and constants for the synthetic document generator. */
#ifndef MOCKNET_BACKEND_H
#define MOCKNET_BACKEND_H
#include <stdint.h>
#include <stddef.h>
#include <openssl/rsa.h>

/* the one p-line every mock md carries */
#define MOCK_MD_ACCEPT                                                         \
    "53,80,443,1024-65535" /* 53 joins so the ADR-011                          \
                            * learn-path scenario can pass the client-side     \
                            * summary guess and still meet the mesh's explicit \
                            * reject rule (see mocknet_run relay_init) */
#define MOCK_MAX_RELAYS 8
#define MOCK_HS_ADDR_CAP 64 /* 56 base32 characters + NUL */

typedef struct
{
    uint8_t  id_seed[32], id_pub[32];
    uint8_t  signing_seed[32], signing_pub[32];
    uint8_t  onion_priv[32], onion_pub[32];
    uint8_t  rsa_digest[20];
    uint16_t orport;
} mock_relay_keys;

/* The fixed onion service the mesh's HSDir role stands in for. Only its
 * identity key matters here: the blinded key that indexes the descriptor, the
 * descriptor bytes themselves and the periods are the test's business (the
 * fabricator must stay an independent implementation, see
 * tests/unit/test_onion.c). */
typedef struct
{
    uint8_t id_seed[32], id_pub[32]; /* KP_hs_id */
    char    addr
        [MOCK_HS_ADDR_CAP]; /* base32(PUBKEY|CHECKSUM|VERSION), no label
                             * (docs/torspec/spec/rend-spec/encoding-onion-addresses.md)
                             */
} mock_hs_service;

typedef struct
{
    mock_relay_keys relays[MOCK_MAX_RELAYS];
    int             n;
    RSA *           auth_id, *auth_sign;
    uint8_t         auth_id_fp[20], auth_sign_fp[20];
    /* onion-service role: hsdir is the 1-based index of the relay that carries
     * the HSDir flag, dirports[i] the DirPort published for relay i (0 = none)
     */
    int             hsdir;
    uint16_t        dirports[MOCK_MAX_RELAYS];
    mock_hs_service hs;
} mocknet_material;

/* generate relay + fake-authority key material for n_relays relays */
int mocknet_build_material (mocknet_material * material, int n_relays);
/* key material + address of the fixed test onion service (the mock HSDir's
 * reason for existing); returns 0 on success */
int mocknet_hs_material (mocknet_material * material);
/* build one microdescriptor document, its SHA256 digest included
 * (docs/torspec/spec/dir-spec/computing-microdescriptors.md) */
size_t mocknet_microdesc (const mock_relay_keys * relay, char * out, size_t cap,
                          uint8_t digest[32]);
/* build a signed consensus netdoc over the mock relays
 * (docs/torspec/spec/dir-spec/consensus-formats.md). When mm->hsdir is set the
 * document also publishes the HSDir role: an "id ed25519" line per relay, and
 * the HSDir flag, its "pr HSDir=2" capability and a DirPort for that one relay
 * (docs/torspec/spec/rend-spec/hsdesc.md,
 * dir-spec/general-use-http-urls.md) */
char * mocknet_consensus (const mocknet_material * material,
                          const size_t * md_len, const uint8_t (*md_digest)[32],
                          const uint16_t * ports, size_t * out_len);
/* build a /tor/keys/all document
 * (docs/torspec/spec/dir-spec/creating-key-certificates.md) */
char * mocknet_keys_all (const mocknet_material * material, size_t * out_len);
#endif
