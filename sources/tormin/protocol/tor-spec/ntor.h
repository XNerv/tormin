/* tormin — handshake ntor v2
 * (docs/torspec/spec/tor-spec/create-created-cells.md#ntor) */
#ifndef TORMIN_NTOR_H
#define TORMIN_NTOR_H
#include <stdint.h>
#include <stddef.h>
#include "../common/util.h"

#define TM_NTOR_HDATA_CLIENT_LEN 84 /* id20|B32|X32 */
#define TM_NTOR_HDATA_SERVER_LEN 64 /* Y32|AUTH32 */
#define TM_NTOR_KEYS_LEN 92         /* Df20|Db20|Kf16|Kb16|nonce20 */

typedef struct
{
    uint8_t priv[32], pub[32];
} tm_ntor_keys; /* b,B */

/* generate an X25519 onion keypair (b, B): kp (out). 0, -1. */
int tm_ntor_keygen (tm_ntor_keys * keypair);
/* HTYPE(2) + HDATA_LEN(2) + HDATA into dst (inout: appended); use3 (in:
 * pick ntor-v3 HTYPE 3), hdata (in: payload). ADR-003's use3 rule, single
 * home; create-created-cells.md */
void tm_ntor_pack_hdata (tm_buf * dst, int use3, const tm_buf * hdata);

typedef struct
{
    uint8_t x[32], X[32], B[32], id_digest[20];
} tm_ntor_cstate;

/* Client: generates CREATE2 hdata (to be wrapped with HTYPE=2): st (out:
 * state for finish), id_digest (in: 20B relay id digest), B (in: 32B
 * onion pub), hdata_out (inout: id|B|X appended). 0, -1. */
int tm_ntor_client_create (tm_ntor_cstate * state, const uint8_t id_digest[20],
                           const uint8_t B[32], tm_buf * hdata_out);
/* client: validates the reply hdata (in: hlen bytes) against st (in) and
 * extracts keys (out: TM_NTOR_KEYS_LEN blob). 0, -1 AUTH mismatch. */
int tm_ntor_client_finish (tm_ntor_cstate * state, const uint8_t * hdata,
                           size_t hlen, uint8_t keys[TM_NTOR_KEYS_LEN]);

/* Server (mock relay): processes hdata (in: hlen bytes); produces the
 * reply + keys. id_digest_expected (in) = the relay SHA1(DER(K_rsa))
 * digest (20B); onion (in: our keypair); reply_hdata (inout: Y|AUTH
 * appended); keys (out: 92B blob). 0, -1 rejected. */
int tm_ntor_server_handle (const tm_ntor_keys * onion,
                           const uint8_t        id_digest_expected[20],
                           const uint8_t * hdata, size_t hlen,
                           tm_buf * reply_hdata,
                           uint8_t  keys[TM_NTOR_KEYS_LEN]);

/* ---------- ntor-v3 (HTYPE 0x0003): SHA3/SHAKE, ID = ed25519 32B
   ---------- (docs/torspec/spec/tor-spec/create-created-cells.md#ntor-v3)
   ---------- */
#define TM_NTOR3_HDATA_CLIENT_LEN 129 /* ID32|B32|X32|MSG1|MAC32 */

typedef struct
{
    uint8_t x[32], X[32], B[32], ID[32], Bx[32], msg_mac[32];
} tm_ntor3_cstate;

/* client: build CREATE2 hdata (HTYPE=3): st (out), B/ID (in: 32B),
 * hdata_out (inout: appended). 0, -1. */
int tm_ntor3_client_create (tm_ntor3_cstate * state, const uint8_t B[32],
                            const uint8_t ID[32], tm_buf * hdata_out);
/* variants with fixed keys/VER/CM (official test vectors): x/X (in:
 * ephemeral keypair), B/ID (in: 32B), ver/cm (in: verlen/cmlen bytes),
 * st (out), hdata_out (inout: appended). 0, -1. */
int tm_ntor3_client_create_x (tm_ntor3_cstate * state, const uint8_t x[32],
                              const uint8_t X[32], const uint8_t B[32],
                              const uint8_t ID[32], const uint8_t * ver,
                              size_t verlen, const uint8_t * cm, size_t cmlen,
                              tm_buf * hdata_out);
/* client: verify CREATED2 hdata (fixed VER for test vectors): st (in),
 * hdata (in: hlen), ver (in: verlen bytes), keys (out: 92B). 0, -1. */
int tm_ntor3_client_finish_x (tm_ntor3_cstate * state, const uint8_t * hdata,
                              size_t hlen, const uint8_t * ver, size_t verlen,
                              uint8_t keys[TM_NTOR_KEYS_LEN]);
/* client: verify reply (st in, hdata in: hlen bytes) and extract keys
 * (out: TM_NTOR_KEYS_LEN blob). 0, -1 AUTH mismatch. */
int tm_ntor3_client_finish (tm_ntor3_cstate * state, const uint8_t * hdata,
                            size_t hlen, uint8_t keys[TM_NTOR_KEYS_LEN]);
/* relay side: handle HTYPE=3 hdata (in: hlen); onion/ID_expected (in);
 * reply into reply_hdata (inout: Y|AUTH|MSG1); keys (out: 92B).
 * 0, -1 rejected. */
int tm_ntor3_server_handle (const tm_ntor_keys * onion,
                            const uint8_t        ID_expected[32],
                            const uint8_t * hdata, size_t hlen,
                            tm_buf * reply_hdata,
                            uint8_t  keys[TM_NTOR_KEYS_LEN]);

#endif
