/**
 * @file
 * @brief Types, constants, and document generators for the synthetic mock network.
 */
#ifndef MOCKNET_BACKEND_H
#define MOCKNET_BACKEND_H
#include <stdint.h>
#include <stddef.h>
#include <openssl/rsa.h>

/**
 * @brief Port policy string used in every mock microdescriptor.
 *
 * Port 53 is included so the ADR-011 learn-path scenario can pass the
 * client-side summary guess while the mesh's explicit reject rule still applies.
 * See mocknet_run relay_init.
 */
#define MOCK_MD_ACCEPT                                                         \
    "53,80,443,1024-65535" /* 53 joins so the ADR-011                          \
                            * learn-path scenario can pass the client-side     \
                            * summary guess and still meet the mesh's explicit \
                            * reject rule (see mocknet_run relay_init) */

/**
 * @brief Maximum number of relay entries in mocknet_material.
 */
#define MOCK_MAX_RELAYS 8

/**
 * @brief Capacity of mock_hs_service.addr, including the terminating NUL.
 *
 * The address contains 56 base32 characters plus NUL.
 */
#define MOCK_HS_ADDR_CAP 64

/**
 * @brief Key and port material for one synthetic relay.
 */
typedef struct
{
    /**
     * @brief Ed25519 identity secret seed and public key, each 32 bytes.
     */
    uint8_t  id_seed[32], id_pub[32];
    /**
     * @brief Relay signing secret seed and public key, each 32 bytes.
     */
    uint8_t  signing_seed[32], signing_pub[32];
    /**
     * @brief ntor onion private key material and public key, each 32 bytes.
     */
    uint8_t  onion_priv[32], onion_pub[32];
    /**
     * @brief Synthetic 20-byte RSA identity digest.
     */
    uint8_t  rsa_digest[20];
    /**
     * @brief ORPort TCP port in host byte order; 0 until mocknet_run fills it.
     */
    uint16_t orport;
} mock_relay_keys;

/**
 * @brief Fixed onion service represented by the mesh's HSDir role.
 *
 * Only its identity key matters here: the blinded key that indexes the
 * descriptor, the descriptor bytes themselves and the periods are the test's
 * business (the fabricator must stay an independent implementation, see
 * tests/unit/test_onion.c).
 */
typedef struct
{
    /**
     * @brief KP_hs_id Ed25519 secret seed and public key, each 32 bytes.
     */
    uint8_t id_seed[32], id_pub[32];
    /**
     * @brief Base32(PUBKEY|CHECKSUM|VERSION), without the onion label
     * (docs/torspec/spec/rend-spec/encoding-onion-addresses.md).
     */
    char    addr
        [MOCK_HS_ADDR_CAP];
} mock_hs_service;

/**
 * @brief Key material and published documents for the synthetic mesh.
 */
typedef struct
{
    /**
     * @brief Relay key records; only the first n entries are in use.
     */
    mock_relay_keys relays[MOCK_MAX_RELAYS];
    /**
     * @brief Number of initialized relay entries.
     */
    int             n;
    /**
     * @brief OpenSSL RSA objects for the fake authority's identity and signing
     * keys.
     */
    RSA *           auth_id, *auth_sign;
    /**
     * @brief SHA-1 fingerprints of the DER identity and signing public keys,
     * each 20 bytes.
     */
    uint8_t         auth_id_fp[20], auth_sign_fp[20];
    /**
     * @brief 1-based index of the relay carrying the HSDir role, or 0 for no
     * HSDir role.
     */
    int             hsdir;
    /**
     * @brief Published DirPort for each relay in host byte order; 0 means no
     * directory port.
     */
    uint16_t        dirports[MOCK_MAX_RELAYS];
    /**
     * @brief Fixed onion-service identity and address material.
     */
    mock_hs_service hs;
} mocknet_material;

/**
 * @brief Generate relay keys and fake-authority key material.
 * @param[out] material Material to zero and populate; must not be NULL.
 * @param[in] n_relays Number of relays to initialize; valid values are 1
 *                     through MOCK_MAX_RELAYS.
 * @return 0 when the function completes; allocation and key-generation failures
 *         are not checked by the current implementation.
 * @note The current implementation does not validate n_relays against
 *       MOCK_MAX_RELAYS.
 */
int mocknet_build_material (mocknet_material * material, int n_relays);

/**
 * @brief Generate the fixed onion service's identity and address.
 * @param[in,out] material Material whose hs member is to be populated; must not
 *                         be NULL.
 * @return 0 on success; -1 when the onion address cannot be encoded. Ed25519
 *         key-generation failures are not checked.
 */
int mocknet_hs_material (mocknet_material * material);

/**
 * @brief Build one microdescriptor document and its SHA-256 digest.
 *
 * The digest is written to digest; it is not appended to the document.
 * @param[in] relay Relay key material to encode; must not be NULL.
 * @param[out] out Destination for the NUL-terminated document; must have room
 *                 for the document and its terminating NUL.
 * @param[in] cap Capacity of out in bytes, including the terminating NUL.
 * @param[out] digest Destination for the 32-byte SHA-256 digest of the document
 *                    bytes; must not be NULL on a successful call.
 * @return Document length in bytes excluding the terminating NUL, or 0 when cap
 *         is too small. On that failure, out and digest are not written.
 * @see docs/torspec/spec/dir-spec/computing-microdescriptors.md
 */
size_t mocknet_microdesc (const mock_relay_keys * relay, char * out, size_t cap,
                          uint8_t digest[32]);

/**
 * @brief Build a signed consensus netdoc over the mock relays.
 *
 * When material->hsdir is set, the document also publishes the HSDir role: an
 * "id ed25519" line per relay, and the HSDir flag, its "pr HSDir=2" capability and
 * a DirPort for that one relay (docs/torspec/spec/rend-spec/hsdesc.md,
 * dir-spec/general-use-http-urls.md).
 * @param[in] material Initialized mock key material and relay count.
 * @param[in] md_len Array of microdescriptor lengths in bytes, one per relay.
 *                   The current implementation accepts but does not read this
 *                   array.
 * @param[in] md_digest Array of 32-byte SHA-256 microdescriptor digests, one per
 *                      relay; must contain material->n entries.
 * @param[in] ports Array of ORPorts in host byte order, one per relay; must
 *                  contain material->n entries.
 * @param[out] out_len Receives the document length in bytes excluding the
 *                     terminating NUL; must not be NULL.
 * @return Newly allocated, NUL-terminated consensus document; the caller frees
 *         it. NULL is returned when RSA signing fails. The current
 *         implementation does not check every allocation failure.
 * @see docs/torspec/spec/dir-spec/consensus-formats.md
 */
char * mocknet_consensus (const mocknet_material * material,
                          const size_t * md_len, const uint8_t (*md_digest)[32],
                          const uint16_t * ports, size_t * out_len);

/**
 * @brief Build a /tor/keys/all document.
 * @param[in] material Initialized fake-authority key material; must not be NULL.
 * @param[out] out_len Receives the document length in bytes excluding the
 *                     terminating NUL; must not be NULL.
 * @return Newly allocated, NUL-terminated key document; the caller frees it.
 *         Allocation and RSA signing failures are not checked.
 * @see docs/torspec/spec/dir-spec/creating-key-certificates.md
 */
char * mocknet_keys_all (const mocknet_material * material, size_t * out_len);
#endif
