/* mocknet_backend — types/constants of the synthetic document generator */
#ifndef MOCKNET_BACKEND_H
#define MOCKNET_BACKEND_H
#include <stdint.h>
#include <stddef.h>
#include <openssl/rsa.h>

#define MOCK_MD_ACCEPT "80,443,1024-65535" /* the one p-line every mock md carries */
#define MOCK_MAX_RELAYS 8

typedef struct {
    uint8_t id_seed[32], id_pub[32];
    uint8_t sg_seed[32], sg_pub[32];
    uint8_t onion_priv[32], onion_pub[32];
    uint8_t rsa_digest[20];
    uint16_t orport;
} mock_relay_keys;

typedef struct {
    mock_relay_keys r[MOCK_MAX_RELAYS];
    int n;
    RSA *auth_id, *auth_sign;
    uint8_t auth_id_fp[20], auth_sign_fp[20];
} mocknet_material;

/* generate relay + fake-authority key material for n_relays relays */
int mocknet_build_material(mocknet_material *mm, int n_relays);
/* build one microdescriptor document, its SHA256 digest included
 * (docs/torspec/spec/dir-spec/computing-microdescriptors.md) */
size_t mocknet_microdesc(const mock_relay_keys *r, char *out, size_t cap, uint8_t digest[32]);
/* build a signed consensus netdoc over the mock relays
 * (docs/torspec/spec/dir-spec/consensus-formats.md) */
char *mocknet_consensus(const mocknet_material *mm, const size_t *md_len,
                        const uint8_t (*md_digest)[32], const uint16_t *ports, size_t *out_len);
/* build a /tor/keys/all document (docs/torspec/spec/dir-spec/creating-key-certificates.md) */
char *mocknet_keys_all(const mocknet_material *mm, size_t *out_len);
#endif
