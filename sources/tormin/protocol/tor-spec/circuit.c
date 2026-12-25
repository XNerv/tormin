/**
 * @file
 * @brief Circuit state and the onion layering of relay cells, client side and
 * relay side.
 * @par Spec
 * - docs/torspec/spec/tor-spec/setting-circuit-keys.md: the key material every
 *   hop is derived from.
 * - docs/torspec/spec/tor-spec/relay-cells.md#digest-field: the running digest
 *   stamped and checked in each layer.
 * - docs/torspec/spec/tor-spec/routing-relay-cells.md: how a relay forwards
 *   what it recognises.
 * The keystreams are ROLLING: each successful AES in counter mode (CTR) call
 * advances the counter by 509 bytes for a cell crossing a hop and is never
 * reset per cell (docs/decisions/ADR-007-rolling-keystream.md), which is what
 * makes a second hop work.
 */
#include <string.h>
#include <stdlib.h>
#include "circuit.h"
#include "crypto.h"
#include "ntor.h"

/**
 * @brief One hop's key material: Kf (forward cipher key) and Kb (backward
 * cipher key), their two cipher streams, four digest states derived from Df
 * (forward digest) and Db (backward digest), and the hop's identity digest.
 */
typedef struct
{
    uint8_t kf[16]; /* Kf: client->hop */
    uint8_t kb[16]; /* Kb: hop->client */
    /* AES-128 in counter mode (CTR) per (hop,direction) is a ROLLING
     * keystream: the IV starts at zero but the counter advances 509 bytes for
     * every cell CROSSING
     * this hop; it is NEVER reset per cell
     * (docs/torspec/spec/tor-spec/preliminaries.md#ciphers and
     * docs/decisions/ADR-007-rolling-keystream.md). A per-cell reset only
     * coincides on the first cell of each layer, so it self-tests green and
     * fails at dest>=2 on the real network. */
    tm_aes * fwd_stream; /* stream Kf (forward: client->exit) */
    tm_aes * bwd_stream; /* stream Kb (backward: exit->client) */
    tm_md *  d_send;     /* Df seed: client-side send state for this hop */
    tm_md *  d_recv;     /* Db seed: backward cells ending at this hop;
                          * relay forward cells are checked with d_recv_fwd
                          * (Df) instead; see
                          * docs/torspec/spec/tor-spec/relay-cells.md */
    tm_md * d_recv_fwd;  /* relay side: forward check (seeded Df) */
    tm_md * d_bwd_send;  /* relay side: stamps replies (seeded Db) */
    uint8_t id20[20];
} hopsec;

struct tm_circuit
{
    int                 is_client;
    hopsec              hops[TM_MAX_HOPS];
    int                 n;
    struct tm_circuit * down;
};

/**
 * @brief Derive one hop's state from an ntor keys blob.
 * @param keys The blob (in: Df(20)|Db(20)|Kf(16)|Kb(16)|nonce(20), exactly
 *             TM_NTOR_KEYS_LEN bytes).
 * @param hop Storage for the new hop (in/out: zeroed at entry, then used as the
 *            destination; a NULL return does not denote a valid hop).
 * @return hop, or NULL when a stream or digest could not be allocated.
 * @note Df (forward digest) seeds both d_send and d_recv_fwd; Db (backward
 * digest) seeds both d_recv and d_bwd_send: the four states are two chains
 * instantiated twice. The tm_md_update() results are ignored. If cipher
 * allocation fails, the digest handles remain allocated in hop even though
 * the function returns NULL; this is an implementation leak.
 */
static hopsec *
hop_from_keys (const uint8_t keys[TM_NTOR_KEYS_LEN], hopsec * hop)
{
    memset(hop, 0, sizeof *hop);
    memcpy(hop->kf, keys + 40, 16);
    memcpy(hop->kb, keys + 56, 16);
    hop->d_send     = tm_md_new_sha1();
    hop->d_recv     = tm_md_new_sha1();
    hop->d_recv_fwd = tm_md_new_sha1();
    hop->d_bwd_send = tm_md_new_sha1();
    if (!hop->d_send || !hop->d_recv || !hop->d_recv_fwd || !hop->d_bwd_send)
    {
        tm_md_free(hop->d_send);
        tm_md_free(hop->d_recv);
        tm_md_free(hop->d_recv_fwd);
        tm_md_free(hop->d_bwd_send);
        memset(hop, 0, sizeof *hop);
        return NULL;
    }
    tm_md_update(hop->d_send, keys, 20);     /* Df */
    tm_md_update(hop->d_recv_fwd, keys, 20); /* Df — relay-side forward check */
    tm_md_update(hop->d_recv, keys + 20, 20); /* Db */
    tm_md_update(hop->d_bwd_send, keys + 20,
                 20); /* Db — relay-side reply stamp */
    hop->fwd_stream = tm_aes_ctr_new(hop->kf);
    hop->bwd_stream = tm_aes_ctr_new(hop->kb);
    if (!hop->fwd_stream || !hop->bwd_stream)
    {
        tm_aes_ctr_free(hop->fwd_stream);
        tm_aes_ctr_free(hop->bwd_stream);
        hop->fwd_stream = hop->bwd_stream = NULL;
        return NULL;
    }
    return hop;
}

tm_circuit *
tm_circuit_new_client (void)
{
    tm_circuit * circ = tm_calloc(sizeof *circ);
    if (circ)
        circ->is_client = 1;
    return circ;
}

tm_circuit *
tm_circuit_new_relay_side (const uint8_t keys[TM_NTOR_KEYS_LEN])
{
    tm_circuit * circ = tm_calloc(sizeof *circ);
    if (!circ)
        return NULL;
    if (!hop_from_keys(keys, &circ->hops[0]))
    {
        free(circ);
        return NULL;
    }
    circ->n = 1;
    return circ;
}

void
tm_circuit_free (tm_circuit * circ)
{
    if (!circ)
        return;
    for (int i = 0; i < circ->n; i++)
    {
        tm_md_free(circ->hops[i].d_send);
        tm_md_free(circ->hops[i].d_recv);
        tm_md_free(circ->hops[i].d_recv_fwd);
        tm_md_free(circ->hops[i].d_bwd_send);
        tm_aes_ctr_free(circ->hops[i].fwd_stream);
        tm_aes_ctr_free(circ->hops[i].bwd_stream);
        circ->hops[i].fwd_stream = circ->hops[i].bwd_stream = NULL;
    }
    free(circ);
}

int
tm_circuit_append_hop (tm_circuit * circ, const uint8_t keys[TM_NTOR_KEYS_LEN],
                       const uint8_t id20[20])
{
    if (circ->n >= TM_MAX_HOPS)
        return -1;
    if (!hop_from_keys(keys, &circ->hops[circ->n]))
        return -1;
    if (id20)
        memcpy(circ->hops[circ->n].id20, id20, 20);
    circ->n++;
    return 0;
}

int
tm_circuit_nops (const tm_circuit * circ)
{
    return circ->n;
}

int
tm_circuit_digest_at (const tm_circuit * circ, int hop, int dir,
                      uint8_t out[20])
{
    if (hop < 1 || hop > circ->n)
        return -1;
    tm_md * md;
    switch (dir)
    {
        case 0:
            md = circ->hops[hop - 1].d_send;
            break; /* client -> hop chain */
        case 1:
            md = circ->hops[hop - 1].d_recv;
            break; /* hop -> client chain */
        case 2:
            md = circ->hops[hop - 1].d_recv_fwd;
            break; /* relay: fwd cells in */
        default:
            md = circ->hops[hop - 1].d_bwd_send;
            break; /* relay: cells out to client */
    }
    return tm_md_digest_now(md, out, 20);
}

/**
 * @brief Zero the Digest field of a body and stamp it with the running digest.
 * @param md The digest state (inout: advanced by the whole body when the update
 *           succeeds; a later snapshot failure does not rewind it).
 * @param body509 The 509-byte cell body (inout: its 4 Digest bytes are zeroed
 *                first and then replaced with the first four digest bytes on
 *                success).
 * @return 0 stamped; -1 the hash failed (the field stays zero). No rollback is
 * attempted on either failure path.
 */
static int
stamp_digest (tm_md * md, uint8_t * body509)
{
    memset(body509 + TM_RELAY_DIGEST_OFF, 0, 4);
    if (tm_md_update(md, body509, TM_RELAY_BODY_LEN))
        return -1;
    uint8_t digest_full[20];
    if (tm_md_digest_now(md, digest_full, sizeof digest_full))
        return -1;
    memcpy(body509 + TM_RELAY_DIGEST_OFF, digest_full, 4);
    return 0;
}

/**
 * @brief Test a body's Digest without disturbing the state unless it matches.
 * @param md The digest state (inout: replaced by the advanced clone only on a
 *           match).
 * @param body509 The 509-byte cell body (in: the 4 Digest bytes are read from
 *                the original, never written).
 * @return 1 matched (and advanced), 0 on mismatch or a digest update/snapshot
 * failure (state untouched, the clone discarded), -1 only when the clone itself
 * fails.
 * @warning This is a three-state result: callers must test for 1, not merely
 * nonzero. A return of -1 means clone failure and is not a digest match.
 */
static int
check_digest (tm_md ** md, const uint8_t * body509)
{
    tm_md * md_copy = tm_md_clone(*md);
    if (!md_copy)
        return -1;
    uint8_t work[TM_RELAY_BODY_LEN];
    memcpy(work, body509, TM_RELAY_BODY_LEN);
    memset(work + TM_RELAY_DIGEST_OFF, 0, 4);
    uint8_t digest_full[20];
    int     ok = tm_md_update(md_copy, work, TM_RELAY_BODY_LEN) == 0 &&
             tm_md_digest_now(md_copy, digest_full, sizeof digest_full) == 0 &&
             !memcmp(digest_full, body509 + TM_RELAY_DIGEST_OFF, 4);
    if (ok)
    {
        tm_md_free(*md);
        *md = md_copy;
    }
    else
    {
        tm_md_free(md_copy);
    }
    return ok ? 1 : 0;
}

int
tm_circuit_wrap (tm_circuit * circ, int dest_hop, uint8_t cmd,
                 uint16_t streamid, const void * data, size_t dl,
                 tm_buf * body_out)
{
    if (dest_hop < 1 || dest_hop > circ->n)
        return -1;
    size_t before = body_out->len;
    if (tm_relay_encode(body_out, cmd, streamid, data, dl))
        return -1;
    uint8_t * body = body_out->bytes + before; /* 509 bytes start here */
    if (stamp_digest(circ->hops[dest_hop - 1].d_send, body))
        return -1;
    /* layers: Kf_dest ... Kf_1 (apply in dest->1 order);
     * docs/torspec/spec/tor-spec/routing-relay-cells.md#routing-relay-cells */
    for (int i = dest_hop; i >= 1; i--)
        if (tm_aes_ctr_crypt(circ->hops[i - 1].fwd_stream, body,
                             TM_RELAY_BODY_LEN, body))
            return -1;
    return 0;
}

int
tm_circuit_unwrap_back (tm_circuit * circ, const uint8_t * body, size_t len,
                        int * from_hop, uint8_t * plain_out)
{
    if (len != TM_RELAY_BODY_LEN)
        return -1;
    uint8_t work[TM_RELAY_BODY_LEN];
    memcpy(work, body, len);
    for (int i = 1; i <= circ->n; i++)
    {
        if (tm_aes_ctr_crypt(circ->hops[i - 1].bwd_stream, work,
                             TM_RELAY_BODY_LEN, work))
            return -1;
        int             recognized;
        uint8_t         cmd;
        uint16_t        stream_id;
        const uint8_t * data;
        size_t          dl;
        if (tm_relay_decode(work, TM_RELAY_BODY_LEN, &cmd, &stream_id, &data,
                            &dl, &recognized) == 0 &&
            !recognized)
        {
            int ok = check_digest(&circ->hops[i - 1].d_recv, work);
            if (ok)
            {
                memcpy(plain_out, work, TM_RELAY_BODY_LEN);
                *from_hop = i;
                return 1;
            }
        }
    }
    return 0; /* unrecognized */
}

int
tm_circuit_unwrap_back_ex (tm_circuit * circ, const uint8_t * body, size_t len,
                           int * from_hop, uint8_t * plain_out)
{
    if (len != TM_RELAY_BODY_LEN)
        return -1;
    uint8_t work[TM_RELAY_BODY_LEN];
    memcpy(work, body, len);
    *from_hop = 0;
    for (int i = 1; i <= circ->n; i++)
    {
        if (tm_aes_ctr_crypt(circ->hops[i - 1].bwd_stream, work,
                             TM_RELAY_BODY_LEN, work))
            return -1;
        int             recognized;
        uint8_t         cmd;
        uint16_t        stream_id;
        const uint8_t * data;
        size_t          dl;
        if (tm_relay_decode(work, TM_RELAY_BODY_LEN, &cmd, &stream_id, &data,
                            &dl, &recognized) == 0 &&
            !recognized)
        {
            int ok = check_digest(&circ->hops[i - 1].d_recv, work);
            if (ok)
            {
                memcpy(plain_out, work, TM_RELAY_BODY_LEN);
                *from_hop = i;
                return 1;
            }
        }
    }
    memcpy(plain_out, work, TM_RELAY_BODY_LEN);
    return 0; /* stripped; the end-to-end layer, if any, is the caller's */
}

int
tm_circuit_layer_forward (tm_circuit * circ, uint8_t * body509)
{
    /* all circuit layers, no digest stamp: the destination is beyond the last
     * hop; see docs/torspec/spec/rend-spec/rendezvous-protocol.md#key-expansion
     * for the keys for Alice's side of the circuit */
    for (int i = circ->n; i >= 1; i--)
        if (tm_aes_ctr_crypt(circ->hops[i - 1].fwd_stream, body509,
                             TM_RELAY_BODY_LEN, body509))
            return -1;
    return 0;
}

/* ---------- relay side ---------- */

int
tm_circuit_relay_recv_fwd (tm_circuit * circ, uint8_t * body, size_t len,
                           uint8_t * plain_out, int * recognized)
{
    if (len != TM_RELAY_BODY_LEN)
        return -1;
    *recognized = 0;
    /* strip Kf_self (the outer layer the client put on for us);
       docs/torspec/spec/tor-spec/routing-relay-cells.md */
    if (tm_aes_ctr_crypt(circ->hops[0].fwd_stream, body, TM_RELAY_BODY_LEN,
                         body))
        return -1;
    uint8_t         cmd;
    uint16_t        stream_id;
    const uint8_t * data;
    size_t          dl;
    int             header_recognized;
    if (tm_relay_decode(body, TM_RELAY_BODY_LEN, &cmd, &stream_id, &data, &dl,
                        &header_recognized) == 0 &&
        !header_recognized)
    {
        if (check_digest(&circ->hops[0].d_recv_fwd, body))
        {
            memcpy(plain_out, body, TM_RELAY_BODY_LEN);
            *recognized = 1;
            return 1;
        }
    }
    /* pass-through: body already holds the cell without our layer */
    return 0;
}

/* send upward (toward the client): apply our Kb layer only (no digest:
 * the originator stamped it; only the final destination verifies; see
 * docs/torspec/spec/tor-spec/routing-relay-cells.md
 * (Relaying Backward at Onion Routers) */
int
tm_circuit_relay_send_back (tm_circuit * circ, uint8_t * body, size_t len,
                            int originated)
{
    if (len != TM_RELAY_BODY_LEN)
        return -1;
    if (originated)
    {
        if (stamp_digest(circ->hops[0].d_bwd_send, body))
            return -1;
    }
    if (tm_aes_ctr_crypt(circ->hops[0].bwd_stream, body, TM_RELAY_BODY_LEN,
                         body))
        return -1;
    return 0;
}
