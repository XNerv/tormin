/* tormin — mocknet: in-process relay/dir mocks for integration tests */
#ifndef TORMIN_MOCKNET_H
#define TORMIN_MOCKNET_H
#include <stdint.h>
#include <stddef.h>

typedef struct tm_mocknet tm_mocknet;

typedef struct
{
    const char * dir_ip;   /* NULL = 127.0.0.1 */
    int          n_relays; /* 1..8 (typical 3) */
    /* 1-based index of the mesh relay that also plays the HSDir role: it gets
     * the HSDir flag, a published DirPort and a directory listener that answers
     * GET /tor/hs/3/<z> (docs/torspec/spec/rend-spec/deriving-keys.md#urls,
     * dir-spec/general-use-http-urls.md) and RELAY_BEGIN_DIR streams
     * (tor-spec/opening-streams.md#opening-a-directory-stream). 0 = no HSDir in
     * the mesh, which is what every pre-onion test asks for. */
    int hsdir;
} tm_mockcfg;

/* Full localhost mesh: mock HTTP dir + N relays + a fake RSA authority
    signing a synthetic consensus over the relays. */
tm_mocknet * tm_mocknet_start (const tm_mockcfg * cfg);
/* stop all mock threads and free */
void     tm_mocknet_stop (tm_mocknet * m);
uint16_t tm_mocknet_echo_port (tm_mocknet * m); /* TCP target for streams */
/* listening port of the mock directory */
uint16_t tm_mocknet_dir_port (tm_mocknet * m);
/* mock directory IP as text */
const char * tm_mocknet_dir_ip (tm_mocknet * m);

/* ---------- onion-service role (cfg.hsdir != 0) -------------------------- */

/* Publish `desc` (a whole v3 descriptor document) on the mock HSDir. When
 * blinded is not NULL the directory answers 404 unless the requested URL path
 * element is exactly the base64 of those 32 bytes, which is the rule the
 * service follows when it uploads a descriptor to its elected directories
 * (docs/torspec/spec/rend-spec/deriving-keys.md:429-437); with blinded == NULL
 * the document is served for every <z>. Returns 0, or -1 when the mock has no
 * HSDir role, no room, or the document is too large to hold. */
int tm_mocknet_hs_serve (tm_mocknet * m, const uint8_t blinded[32],
                         const uint8_t * desc, size_t len);
/* how many /tor/hs/3/ requests the mock HSDir has answered (proof of a fetch)
 */
int tm_mocknet_hs_requests (tm_mocknet * m);
/* the directory port the mock HSDir publishes in the consensus (0 = none) */
uint16_t tm_mocknet_hs_dirport (tm_mocknet * m);
/* onion address of the fixed test service the mock HSDir is configured for:
 * 56 base32 characters plus NUL, without the ".onion" label
 * (docs/torspec/spec/rend-spec/encoding-onion-addresses.md). NULL with no role.
 */
const char * tm_mocknet_hs_addr (tm_mocknet * m);
/* the service's ed25519 identity material: KP_hs_id secret seed and public key
 */
void tm_mocknet_hs_identity (tm_mocknet * m, uint8_t seed32[32],
                             uint8_t pub32[32]);

/* ---------- mesh members as introduction points -------------------------- */

/* count of relays in the mesh (== cfg.n_relays) */
int tm_mocknet_n_relays (tm_mocknet * m);
/* ORPort relay i actually listens on */
uint16_t tm_mocknet_relay_port (tm_mocknet * m, int i);
/* KP_relayid_ed of relay i (the [03] link specifier of an introduction point)
 */
void tm_mocknet_relay_ed (tm_mocknet * m, int i, uint8_t out32[32]);
/* the relay's ntor onion key (the "onion-key ntor" of an introduction point) */
void tm_mocknet_relay_onion (tm_mocknet * m, int i, uint8_t out32[32]);
/* the relay's signing key, for an "auth-key" certificate (KP_hs_ipt_sid) */
void tm_mocknet_relay_signing (tm_mocknet * m, int i, uint8_t out32[32]);

#endif
