/**
 * @file
 * @brief In-process relay and directory mocks for integration tests.
 *
 * Specification paths beginning spec/ are relative to docs/torspec/.
 */
#ifndef TORMIN_MOCKNET_H
#define TORMIN_MOCKNET_H
#include <stdint.h>
#include <stddef.h>

/**
 * @brief Opaque state for an in-process mock network.
 *
 * Create a handle with tm_mocknet_start() and release it with
 * tm_mocknet_stop().
 */
typedef struct tm_mocknet tm_mocknet;

/**
 * @brief Configuration for a mock network.
 */
typedef struct
{
    /**
     * @brief Directory IP text.
     *
     * The current implementation always binds to 127.0.0.1 and does not use
     * this field to select another address. NULL therefore selects the same
     * loopback address.
     */
    const char * dir_ip;
    /**
     * @brief Requested number of mesh relays.
     *
     * Valid values are 1 through 8. A nonpositive value selects the default of
     * 3; the mock's relay arrays have capacity for 8 entries. The current
     * tm_mocknet_start() implementation does not reject values above 8.
     */
    int n_relays;
    /**
     * @brief Optional hidden-service directory (HSDir) role assignment.
     *
     * This is the 1-based index of the mesh relay that also plays the HSDir
     * role: it gets the HSDir flag, a published
     * DirPort (directory port) and a directory listener that answers
     * GET /tor/hs/3/<z>
     * (spec/rend-spec/deriving-keys.md#urls and
     * spec/dir-spec/general-use-http-urls.md) and RELAY_BEGIN_DIR
     * streams
     * (spec/tor-spec/opening-streams.md#opening-a-directory-stream).
     * 0 = no HSDir in the mesh, which is what every pre-onion test asks for.
     * Nonpositive or out-of-range values also disable the role.
     */
    int hsdir;
} tm_mockcfg;

/**
 * @brief Start a full localhost mesh with directory, relay, and echo services.
 *
 * The mesh includes mock HTTP directory service, N relays, and a fake RSA
 * authority signing a synthetic consensus over the relays. If cfg is NULL,
 * three relays and no HSDir role are used.
 * @param[in] cfg Configuration pointer; may be NULL for the default mesh.
 * @return A newly allocated mock handle, or NULL when an explicitly checked
 *         setup step fails. The caller owns a returned handle and must release
 *         it with tm_mocknet_stop().
 * @note The implementation does not validate n_relays above 8 and does not
 *       check every listener, TLS, thread, or allocation failure.
 */
tm_mocknet * tm_mocknet_start (const tm_mockcfg * cfg);

/**
 * @brief Request mock worker-thread shutdown and release its handle.
 * @param[in,out] mock Handle returned by tm_mocknet_start(); may be NULL, in
 *                     which case this function does nothing.
 * @note The implementation waits up to 2000 ms per worker and releases the
 *       handle even if a wait times out.
 */
void tm_mocknet_stop (tm_mocknet * mock);

/**
 * @brief Get the TCP port of the mock echo service.
 * @param[in] mock Valid active mock handle; must not be NULL.
 * @return Echo TCP port in host byte order.
 */
uint16_t tm_mocknet_echo_port (tm_mocknet * mock);

/**
 * @brief Get the listening port of the mock directory.
 * @param[in] mock Valid active mock handle; must not be NULL.
 * @return Directory TCP port in host byte order.
 */
uint16_t tm_mocknet_dir_port (tm_mocknet * mock);

/**
 * @brief Get the mock directory IP as text.
 *
 * The current implementation returns the static string "127.0.0.1" and does
 * not inspect the handle.
 * @param[in] mock Mock handle; currently ignored and may be NULL.
 * @return Pointer to static null-terminated loopback text; do not free it.
 */
const char * tm_mocknet_dir_ip (tm_mocknet * mock);

/* ---------- onion-service role (cfg.hsdir selects a valid relay) ---------- */

/**
 * @brief Install descriptor bytes for the mock HSDir.
 *
 * The bytes are not parsed or validated as a v3 descriptor by this function.
 * A bound descriptor is returned only when the requested URL path element
 * base64-decodes to exactly those 32 bytes, which is the rule the service
 * follows when it uploads a descriptor to its elected directories
 * (spec/rend-spec/deriving-keys.md#urls). A descriptor installed
 * with blinded == NULL is a wildcard and is served for every path with the
 * /tor/hs/3/ prefix. The descriptor bytes are copied into the mock; the caller
 * retains ownership of desc.
 * @param[in] mock Active mock with an HSDir role; must not be NULL.
 * @param[in] blinded Optional 32-byte blinded key; NULL installs a wildcard
 *                    descriptor.
 * @param[in] desc Descriptor bytes to copy; must not be NULL.
 * @param[in] len Descriptor length in bytes; must be greater than 0 and fit the
 *                mock's descriptor buffer.
 * @return 0 on success; -1 when the mock has no HSDir role, the arguments are
 *         invalid, no slot can be reused or allocated, or the document is too
 *         large to hold.
 * @note Replacing an already-ready slot does not clear its ready flag before
 *       the descriptor and metadata are rewritten.
 */
int tm_mocknet_hs_serve (tm_mocknet * mock, const uint8_t blinded[32],
                         const uint8_t * desc, size_t len);

/**
 * @brief Get the number of HTTP requests received by the mock HSDir listener.
 *
 * The counter includes requests for other paths and requests answered with
 * 404; it is not a count of successful descriptor fetches.
 * @param[in] mock Mock handle; may be NULL.
 * @return Request count, or 0 when mock is NULL or has no HSDir role.
 */
int tm_mocknet_hs_requests (tm_mocknet * mock);

/**
 * @brief Get the directory port published for the mock HSDir.
 * @param[in] mock Mock handle; may be NULL.
 * @return Published HSDir TCP port in host byte order, or 0 when mock is NULL
 *         or has no HSDir role.
 */
uint16_t tm_mocknet_hs_dirport (tm_mocknet * mock);

/**
 * @brief Get the fixed test onion service's address.
 *
 * The address has 56 base32-encoded characters plus a null terminator, without
 * the ".onion" label
 * (spec/rend-spec/encoding-onion-addresses.md).
 * @param[in] mock Mock handle; may be NULL.
 * @return Pointer to internal null-terminated address text, or NULL when mock
 *         is NULL or has no HSDir role. Do not free the returned pointer; its
 *         lifetime ends with tm_mocknet_stop().
 */
const char * tm_mocknet_hs_addr (tm_mocknet * mock);

/**
 * @brief Copy the fixed service's Ed25519 identity material.
 *
 * The outputs are the KP_hs_id secret seed and public key. Either output may be
 * NULL to skip that copy. If mock is NULL or has no HSDir role, the outputs are
 * left unchanged.
 * @param[in] mock Mock handle; may be NULL.
 * @param[out] seed32 Destination for the 32-byte secret seed; may be NULL.
 * @param[out] pub32 Destination for the 32-byte public key; may be NULL.
 */
void tm_mocknet_hs_identity (tm_mocknet * mock, uint8_t seed32[32],
                             uint8_t pub32[32]);

/* ---------- mesh members as introduction points -------------------------- */

/**
 * @brief Get the number of relays in the mesh.
 * @param[in] mock Mock handle; may be NULL.
 * @return Effective relay count after applying the default, or 0 when mock is
 *         NULL.
 */
int tm_mocknet_n_relays (tm_mocknet * mock);

/**
 * @brief Get the ORPort (onion router port) on which a relay actually listens.
 * @param[in] mock Mock handle; may be NULL.
 * @param[in] relay_idx Zero-based relay index; valid values are 0 through
 *                      tm_mocknet_n_relays(mock) - 1.
 * @return ORPort in host byte order, or 0 when mock is NULL or relay_idx is
 *         outside the mesh.
 */
uint16_t tm_mocknet_relay_port (tm_mocknet * mock, int relay_idx);

/**
 * @brief Copy a relay's Ed25519 identity public key.
 *
 * This is the KP_relayid_ed value (the [03] link specifier of an introduction
 * point). For a valid mock and index, out32 must point to 32 writable bytes. An
 * invalid mock or index leaves out32 unchanged.
 * @param[in] mock Mock handle; may be NULL.
 * @param[in] relay_idx Zero-based relay index.
 * @param[out] out32 Destination for the 32-byte public key; must be non-NULL
 *                   for a valid mock and index.
 */
void tm_mocknet_relay_ed (tm_mocknet * mock, int relay_idx, uint8_t out32[32]);

/**
 * @brief Copy a relay's ntor onion public key.
 *
 * This is the "onion-key ntor" value (KP_ntor, a Curve25519 public key) of an
 * introduction point. For a valid mock and index, out32 must point to 32
 * writable bytes. An invalid mock or index leaves out32 unchanged.
 * @param[in] mock Mock handle; may be NULL.
 * @param[in] relay_idx Zero-based relay index.
 * @param[out] out32 Destination for the 32-byte onion public key; must be
 *                   non-NULL for a valid mock and index.
 */
void tm_mocknet_relay_onion (tm_mocknet * mock, int relay_idx,
                             uint8_t out32[32]);

/**
 * @brief Copy a relay's signing public key.
 *
 * This key is used for an "auth-key" certificate (KP_hs_ipt_sid). For a valid
 * mock and index, out32 must point to 32 writable bytes. An invalid mock or
 * index leaves out32 unchanged.
 * @param[in] mock Mock handle; may be NULL.
 * @param[in] relay_idx Zero-based relay index.
 * @param[out] out32 Destination for the 32-byte signing public key; must be
 *                   non-NULL for a valid mock and index.
 */
void tm_mocknet_relay_signing (tm_mocknet * mock, int relay_idx,
                               uint8_t out32[32]);

/* ---------- wire captures for byte-exact asserts (ADR-009/ADR-011) ------- */

/**
 * @brief Copy a captured RELAY_BEGIN body from the mock mesh.
 *
 * The implementation returns the first nonzero per-relay capture. The returned
 * length is the original body length, not necessarily the number of bytes
 * copied.
 * @param[in] mock Mock handle; may be NULL.
 * @param[out] out Destination buffer; must be non-NULL and have room for the
 *                number of bytes copied when a capture exists.
 * @param[in] cap Capacity of out in bytes; at most cap bytes are copied.
 * @return Recorded incoming body length in bytes, or 0 when mock is NULL or no
 *         BEGIN body has been captured. If the returned length exceeds cap,
 *         the output is truncated to cap bytes. This is the ADR-009 per-field
 *         guard used by the integration tests.
 * @note The current per-relay capture array holds 300 bytes. The copy length is
 *       the smaller of the recorded length and cap; callers must keep that copy
 *       length at most 300 bytes. Larger incoming bodies are not safely
 *       representable by this capture implementation.
 */
size_t tm_mocknet_last_begin (tm_mocknet * mock, uint8_t * out, size_t cap);

/**
 * @brief Copy a captured RELAY_END body from the mock mesh.
 *
 * The implementation returns the first nonzero per-relay capture. An END body
 * begins with a single reason byte
 * (spec/tor-spec/closing-streams.md); the returned length is the
 * original body length, not necessarily the number of bytes copied.
 * @param[in] mock Mock handle; may be NULL.
 * @param[out] out Destination buffer; must be non-NULL and have room for the
 *                number of bytes copied when a capture exists.
 * @param[in] cap Capacity of out in bytes; at most cap bytes are copied.
 * @return Recorded incoming body length in bytes, or 0 when mock is NULL or no
 *         END body has been captured. If the returned length exceeds cap, the
 *         output is truncated to cap bytes.
 * @note The current per-relay capture array holds 16 bytes. The copy length is
 *       the smaller of the recorded length and cap; callers must keep that copy
 *       length at most 16 bytes. Larger incoming bodies are not safely
 *       representable by this capture implementation.
 */
size_t tm_mocknet_last_end (tm_mocknet * mock, uint8_t * out, size_t cap);

/**
 * @brief Count policy-rejection END responses generated by the mock exits.
 *
 * The counter is incremented when a REASON_EXITPOLICY response is generated;
 * it does not confirm that the client received or acknowledged the response.
 * @param[in] mock Mock handle; may be NULL.
 * @return Total REASON_EXITPOLICY count across all relays, or 0 when mock is
 *         NULL. This records the ADR-011 guess-then-learn path on the wire.
 */
int tm_mocknet_exit_denies (tm_mocknet * mock);

#endif
