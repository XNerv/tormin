/* mocknet_backend — types/constants of the synthetic document generator */
#ifndef MOCKNET_BACKEND_H
#define MOCKNET_BACKEND_H
#include <stdint.h>
#include <stddef.h>
#include <openssl/rsa.h>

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

int  mocknet_build_material(mocknet_material *mm, int n_relays);
size_t mocknet_microdesc(const mock_relay_keys *r, char *out, size_t cap, uint8_t digest[32]);
char *mocknet_consensus(const mocknet_material *mm, const size_t *md_len,
                        const uint8_t (*md_digest)[32], const uint16_t *ports,
                        size_t *out_len);
char *mocknet_keys_all(const mocknet_material *mm, size_t *out_len);
#endif
