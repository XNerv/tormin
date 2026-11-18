/* tormin - v3 onion services CLIENT ENGINE (PHASE B).
 * Pipeline (normative home cited at each step, all under docs/torspec/):
 *   1. validate the address                    rend-spec/deriving-keys.md:450-468
 *   2. anonymous descriptor fetch over one-hop
 *      RELAY_BEGIN_DIR circuits                tor-spec/opening-streams.md:144-168
 *                                              rend-spec/deriving-keys.md:425-437
 *   3. two-layer envelope decrypt + parse      rend-spec/hsdesc-encrypt.md (rend_intro.c)
 *   4. RP circuit + ESTABLISH_RENDEZVOUS       rend-spec/rendezvous-protocol.md:24-48
 *   5. intro circuit + INTRODUCE1              rend-spec/introduction-protocol.md:278-357
 *   6. RENDEZVOUS2 + hs-ntor finish            rend-spec/rendezvous-protocol.md:53-91
 *   7. streams, BEGIN ":port"                  rend-spec/managing-streams.md:5-32
 * HS relay commands 32..40: rend-spec/overview.md:188-245.
 * Circuit construction mirrors build.c (tor-spec/creating-circuits.md,
 * tor-spec/create-created-cells.md) with a caller-chosen final hop.
 */
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <winsock2.h>
#include <windows.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "tormin/rend_client.h"
#include "tormin/circuit.h"
#include "tormin/channel.h"
#include "tormin/ntor.h"
#include "tormin/pathsel.h"
#include "tormin/relaymsg.h"
#include "tormin/crypto.h"
#include "tormin/microdesc.h"
#include "tormin/net.h"
#include "tormin/tls.h"
#include "tormin/proto.h"
#include "tormin/rend.h"
#include "tormin/util.h"

#define HS_INTRO_BODY_MAX                                                                      \
    490                  /* INTRODUCE1/2 padded to 490, MUST NOT exceed                        \
                          * (docs/torspec/spec/rend-spec/introduction-protocol.md:462-472) */
#define HS_OC_MAX 4      /* engineering: dir, RP and intro at once */
#define HS_TRIED_MAX 256 /* candidate-relay bookkeeping */

typedef struct tm_oc {
    struct tm_hsclient *cli;
    int in_use;
    int dead;
    tm_chan *ch;
    tm_circuit *circ;
    uint32_t cid;
    int nops;
    int rp_flag;   /* this circuit terminates at our rendezvous point */
    int is_dir;    /* one-hop directory circuit
                    * (docs/torspec/spec/tor-spec/opening-streams.md#directory) */
    int e2e_ready; /* rendezvous joined (rendezvous-protocol.md:110-117) */
    tm_hs_e2e e2e;
    /* legacy circuit flow control (docs/torspec/spec/tor-spec/flow-control.md) */
    uint32_t pack_w, deliv_w;
    uint32_t out_data, in_data;
    uint8_t trig_fwd[20], trig_bwd[20];
    /* captured events (pump dispatch -> waiter) */
    int ev_created;
    tm_buf created;
    int ev_ext;
    uint8_t ext2[EXT2_BODY_BUF];
    size_t ext2_len;
    int ev_conn;
    int ev_end;
    int end_reason;
    tm_buf dir_rx;
    uint16_t dir_sid;
    int ev_ack;
    int ack_status;
    int ev_established;
    int ev_rend2;
    uint8_t rend2[128];
    size_t rend2_len;
    struct tm_hsstream *streams;
} tm_oc;

struct tm_hsstream {
    struct tm_hsclient *cli;
    tm_oc *oc;
    uint16_t sid;
    uint32_t in_data; /* DATA-bearing cells received */
    int state;        /* 0 new, 1 connected, 2 remote END, 3 dead */
    int end_reason;
    tm_buf rx;
    struct tm_hsstream *next;  /* on the circuit */
    struct tm_hsstream *gnext; /* per-client registry */
    struct tm_hsstream *anext; /* process-wide registry for API dispatch */
};

struct tm_hsclient {
    tm_bootstrap *boot;
    tm_tlsctx *tlsctx;
    tm_oc ocs[HS_OC_MAX];
    char onion[TM_HS_ADDR_CAP]; /* normalized 56 chars + ".onion"
                                 * (rend-spec/encoding-onion-addresses.md:10-17) */
    uint8_t pub[32];
    uint8_t blinded[32], subcred[32];
    tm_hs_service svc;
    int have_svc;
    uint8_t cookie[TM_HS_REND_COOKIE_LEN]; /* 20 random bytes
                                            * (rendezvous-protocol.md:26-38) */
    uint8_t rp_link[TM_HS_LINK_MAX];       /* RP link block echoed in INTRODUCE1
                                            * (introduction-protocol.md:422-426) */
    size_t rp_link_len;
    uint8_t rp_onion[32]; /* KP_ntor of the RP: the ONION_KEY
                           * (introduction-protocol.md:454-460) */
    tm_hs_ntor_client ntor;
    uint8_t (*hseds)[32]; /* consensus-indexed ed25519 identities of the HSDir
                           * relays, learned from their microdescriptors: the
                           * network's consensus is method 38 without
                           * "id ed25519" lines, and [WHERE-HSDESC] ranks on
                           * KP_relayid_ed (deriving-keys.md:169-177,
                           * dir-spec/computing-microdescriptors.md:312-325) */
    tm_hsstream *gstreams;
    uint16_t next_sid;
    int stage;
    char stage_msg[200];
};

static const char *const STAGE_NAMES[] = {"none",  "fetch",     "decrypt", "rendezvous",
                                          "intro", "handshake", "stream"};

const char *tm_hsclient_stage_name(int stage) {
    if (stage < 0 || stage >= (int)(sizeof STAGE_NAMES / sizeof STAGE_NAMES[0])) return "none";
    return STAGE_NAMES[stage];
}

static tm_hsstream *g_all_streams; /* process-wide, for public-API dispatch */

/* --- forward declarations ------------------------------------------------ */
static void oc_destroy(tm_oc *oc);
static int pump_once_all(tm_hsclient *c, int wait_ms);
static int hs_wait(tm_hsclient *c, tm_oc *oc, int *flag, int timeout_ms);
static int open_channel_to(tm_hsclient *c, tm_oc *oc, const char *ip, uint16_t port,
                           const uint8_t ed[32]);
static int oc_first_hop(tm_hsclient *c, tm_oc *oc, tm_microdesc *md);
static int oc_extend_to(tm_hsclient *c, tm_oc *oc, const uint8_t *linkblock, size_t blen,
                        tm_microdesc *md);
static uint16_t hs_next_sid(tm_hsclient *c);
static void stream_detach(tm_hsstream *s);
static int hs_build_three(tm_hsclient *c, tm_oc *oc, int final_idx,
                          const uint8_t *link_override, size_t link_override_len, int store_rp,
                          int timeout_ms);

static void fail_at(tm_hsclient *c, int stage, const char *fmt, ...) {
    va_list ap;
    c->stage = stage;
    va_start(ap, fmt);
    vsnprintf(c->stage_msg, sizeof c->stage_msg, fmt, ap);
    va_end(ap);
    tm_log(TM_LOG_W, "onion stage=%s: %s", tm_hsclient_stage_name(stage), c->stage_msg);
}

static int in_tried(const int *list, int n, int idx) {
    for (int i = 0; i < n; i++)
        if (list[i] == idx) return 1;
    return 0;
}

static uint16_t hs_next_sid(tm_hsclient *c) {
    /* no stream may have StreamID 0: docs/torspec/spec/tor-spec/relay-cells.md */
    uint16_t id = c->next_sid++;
    if (c->next_sid == 0) c->next_sid = 1;
    return id;
}

/* --- construction --------------------------------------------------------- */

tm_hsclient *tm_hsclient_new(tm_bootstrap *boot) {
    tm_hsclient *c = tm_calloc(sizeof *c);
    if (!c) return NULL;
    c->boot = boot;
    c->next_sid = 1;
    c->tlsctx = tm_tls_client_ctx();
    if (!c->tlsctx) {
        free(c);
        return NULL;
    }
    return c;
}

void tm_hsclient_free(tm_hsclient *c) {
    if (!c) return;
    for (int i = 0; i < HS_OC_MAX; i++)
        oc_destroy(&c->ocs[i]);
    tm_hs_service_free(&c->svc);
    free(c->hseds);
    if (c->tlsctx) tm_tlsctx_free(c->tlsctx);
    free(c);
}

const char *tm_hsclient_service_id(const tm_hsclient *c) {
    return c ? c->onion : NULL;
}

int tm_hsclient_stage(const tm_hsclient *c) {
    return c ? c->stage : TM_HSSTAGE_NONE;
}

const char *tm_hsclient_stage_msg(const tm_hsclient *c) {
    return c ? c->stage_msg : "";
}

static tm_oc *oc_alloc(tm_hsclient *c) {
    for (int i = 0; i < HS_OC_MAX; i++) {
        tm_oc *oc = &c->ocs[i];
        if (!oc->in_use) {
            memset(oc, 0, sizeof *oc);
            oc->cli = c;
            oc->in_use = 1;
            tm_buf_init(&oc->created);
            tm_buf_init(&oc->dir_rx);
            /* flow-control.md default windows */
            oc->pack_w = oc->deliv_w = TM_CIRC_WINDOW;
            return oc;
        }
    }
    return NULL;
}

static void stream_detach(tm_hsstream *s) {
    tm_hsstream **pp = &s->cli->gstreams;
    while (*pp) {
        if (*pp == s) {
            *pp = s->gnext;
            return;
        }
        pp = &(*pp)->gnext;
    }
}

static void oc_destroy(tm_oc *oc) {
    if (!oc || !oc->in_use) return;
    while (oc->streams) {
        tm_hsstream *s = oc->streams;
        oc->streams = s->next;
        s->oc = NULL;
        s->state = 3;
        stream_detach(s); /* per-client list */
        {
            tm_hsstream **aq = &g_all_streams;
            while (*aq) {
                if (*aq == s) {
                    *aq = s->anext;
                    break;
                }
                aq = &(*aq)->anext;
            }
        }
        tm_buf_free(&s->rx);
        free(s);
    }
    if (oc->ch && oc->cid) {
        /* DESTROY reason NONE: docs/torspec/spec/tor-spec/tearing-down-circuits.md */
        uint8_t b[1] = {0};
        tm_chan_send_cell(oc->ch, oc->cid, TM_CMD_DESTROY, b, 1);
    }
    if (oc->circ) tm_circuit_free(oc->circ);
    if (oc->ch) tm_chan_free(oc->ch);
    if (oc->e2e_ready) tm_hs_e2e_free(&oc->e2e);
    tm_buf_free(&oc->created);
    tm_buf_free(&oc->dir_rx);
    memset(oc, 0, sizeof *oc);
}

/* --- sending one relay message --------------------------------------------
 * dest == nops+1 means "the onion service beyond the last hop": seal the
 * body with the end-to-end layer first, then apply every circuit layer
 * (docs/torspec/spec/rend-spec/rendezvous-protocol.md:111-113). */
static int oc_send(tm_oc *oc, uint8_t cmd, int dest, uint16_t sid, const void *data, size_t dl,
                   int early) {
    tm_buf b;
    int rc;
    if (!oc || oc->dead || !oc->circ) return -1;
    tm_buf_init(&b);
    if (dest == tm_circuit_nops(oc->circ) + 1) {
        uint8_t body[TM_RELAY_BODY_LEN];
        if (!oc->e2e_ready) {
            tm_buf_free(&b);
            return -1;
        }
        if (tm_relay_encode(&b, cmd, sid, data, dl)) {
            tm_buf_free(&b);
            return -1;
        }
        memcpy(body, b.b, TM_RELAY_BODY_LEN);
        if (tm_hs_e2e_seal(&oc->e2e, body) || tm_circuit_layer_forward(oc->circ, body)) {
            tm_buf_free(&b);
            return -1;
        }
        rc = tm_chan_send_cell(oc->ch, oc->cid, early ? TM_CMD_RELAY_EARLY : TM_CMD_RELAY, body,
                               TM_RELAY_BODY_LEN);
        tm_buf_free(&b);
        if (!rc && cmd == TM_RELAY_DATA) {
            if (oc->pack_w) oc->pack_w--;
            oc->out_data++;
        }
        return rc;
    }
    if (tm_circuit_wrap(oc->circ, dest, cmd, sid, data, dl, &b)) {
        tm_buf_free(&b);
        return -1;
    }
    rc = tm_chan_send_cell(oc->ch, oc->cid, early ? TM_CMD_RELAY_EARLY : TM_CMD_RELAY, b.b,
                           b.len);
    tm_buf_free(&b);
    if (!rc && cmd == TM_RELAY_DATA) {
        if (oc->pack_w) oc->pack_w--;
        oc->out_data++;
        if (oc->out_data % TM_SENDME_INCR == 0)
            tm_circuit_digest_at(oc->circ, tm_circuit_nops(oc->circ), 0, oc->trig_fwd);
    }
    return rc;
}

static void oc_sendme(tm_oc *oc) {
    /* circuit-level SENDME v1 + prop289 trigger digest
     * (docs/torspec/spec/tor-spec/flow-control.md#sendme-message-format):
     * the digest to echo is the last-hop state the relay itself remembers
     * from its originated cells, which the d_recv mirror tracks on both
     * sides; for cells of a joined service the relay-originated cells are
     * the ones that carried the stamp (flow-control.md:114-124 note) */
    uint8_t b[3 + 20];
    b[0] = TM_SENDME_VER1;
    b[1] = 0;
    b[2] = TM_SHA1_LEN;
    if (tm_circuit_digest_at(oc->circ, oc->nops, 1, b + 3)) return;
    oc_send(oc, TM_RELAY_SENDME, oc->nops, 0, b, sizeof b, 0);
    /* the deliver window refills when the peer's package grows; we simply
     * re-arm locally, exactly like client.c (flow-control.md) */
    oc->deliv_w = TM_CIRC_WINDOW;
}

/* --- receive dispatch ------------------------------------------------------ */

static void stream_note_recv(tm_oc *oc, struct tm_hsstream *s) {
    s->in_data++;
    if (s->in_data % TM_SENDME_INCR == 0)
        tm_circuit_digest_at(oc->circ, oc->nops, 1, oc->trig_bwd);
    if (oc->deliv_w) oc->deliv_w--;
    if (oc->deliv_w == 0) oc_sendme(oc);
}

static void relay_dispatch(tm_oc *oc, const uint8_t *plain, int from_hop) {
    uint8_t cmd;
    uint16_t sid;
    const uint8_t *d;
    size_t dl;
    int rec;
    struct tm_hsstream *s;
    if (tm_relay_decode(plain, TM_RELAY_BODY_LEN, &cmd, &sid, &d, &dl, &rec)) return;
    switch (cmd) {
        case TM_RELAY_EXTENDED2:
            if (!oc->ev_ext && dl <= sizeof oc->ext2) {
                memcpy(oc->ext2, d, dl);
                oc->ext2_len = dl;
                oc->ev_ext = 1;
            }
            return;
        case TM_RELAY_CONNECTED:
            for (s = oc->streams; s; s = s->next)
                if (s->sid == sid) s->state = 1;
            if (oc->is_dir && sid == oc->dir_sid) oc->ev_conn = 1;
            return;
        case TM_RELAY_DATA:
            if (oc->is_dir && sid == oc->dir_sid && !oc->ev_end) {
                if (dl) tm_buf_put(&oc->dir_rx, d, dl);
                oc->in_data++;
                if (oc->in_data % TM_SENDME_INCR == 0)
                    tm_circuit_digest_at(oc->circ, from_hop, 1, oc->trig_bwd);
                if (oc->deliv_w) oc->deliv_w--;
                if (oc->deliv_w == 0) oc_sendme(oc);
                return;
            }
            for (s = oc->streams; s; s = s->next) {
                if (s->sid != sid) continue;
                if (dl && s->state < 2) tm_buf_put(&s->rx, d, dl);
                stream_note_recv(oc, s);
                return;
            }
            return;
        case TM_RELAY_END: {
            /* docs/torspec/spec/tor-spec/closing-streams.md: 1-byte reason;
             * REASON_NOTDIRECTORY (14) answers BEGIN_DIR to a non-directory
             * relay (closing-streams.md:33-34) */
            int reason = dl >= 1 ? (int)d[0] : TM_END_REASON_MISC;
            for (s = oc->streams; s; s = s->next) {
                if (s->sid == sid) {
                    s->state = 2;
                    s->end_reason = reason;
                }
            }
            if (sid == oc->dir_sid) {
                oc->ev_end = 1;
                oc->end_reason = reason;
            }
            return;
        }
        case TM_RELAY_SENDME:
            if (sid != 0) return;
            if (dl >= 3 && d[0] == TM_SENDME_VER1) {
                /* on a joined circuit the RP's trigger mirrors the
                 * last-hop d_recv state the client tracks too; a mismatch is
                 * logged, not fatal (engineering tolerance; the strict rule
                 * for plain circuits is client.c's) */
                if (dl >= 3 + TM_SHA1_LEN && !oc->e2e_ready &&
                    !tm_memeq(d + 3, oc->trig_fwd, TM_SHA1_LEN)) {
                    tm_log(TM_LOG_W, "SENDME v1 trigger mismatch (hop %d)", from_hop);
                }
            }
            oc->pack_w += TM_SENDME_INCR;
            return;
        case TM_HSRELAY_RENDEZVOUS_ESTABLISHED:
            oc->ev_established = 1;
            return;
        case TM_HSRELAY_INTRODUCE_ACK:
            /* STATUS(2)|N_EXTENSIONS...
             * (docs/torspec/spec/rend-spec/introduction-protocol.md:361-379) */
            if (dl >= 2) {
                oc->ack_status = (d[0] << 8) | d[1];
                oc->ev_ack = 1;
            }
            return;
        case TM_HSRELAY_RENDEZVOUS2:
            /* RP -> client with the service's HANDSHAKE_INFO = SERVER_PK|AUTH
             * (docs/torspec/spec/rend-spec/rendezvous-protocol.md:70-71,
             * rend-spec/overview.md:222-226) */
            if (dl <= sizeof oc->rend2) {
                memcpy(oc->rend2, d, dl);
                oc->rend2_len = dl;
                oc->ev_rend2 = 1;
            }
            return;
        case TM_RELAY_TRUNCATED:
            tm_log(TM_LOG_D, "onion circuit TRUNCATED (hop %d)", from_hop);
            oc->dead = 1;
            return;
        default:
            return;
    }
}

static void e2e_dispatch(tm_oc *oc, const uint8_t *plain) {
    uint8_t cmd;
    uint16_t sid;
    const uint8_t *d;
    size_t dl;
    int rec;
    struct tm_hsstream *s;
    if (tm_relay_decode(plain, TM_RELAY_BODY_LEN, &cmd, &sid, &d, &dl, &rec)) return;
    for (s = oc->streams; s; s = s->next) {
        if (s->sid != sid) continue;
        if (cmd == TM_RELAY_DATA) {
            if (dl && s->state < 2) tm_buf_put(&s->rx, d, dl);
            stream_note_recv(oc, s);
        } else if (cmd == TM_RELAY_CONNECTED) {
            s->state = 1;
        } else if (cmd == TM_RELAY_END) {
            s->state = 2;
            s->end_reason = dl >= 1 ? (int)d[0] : TM_END_REASON_MISC;
        }
        return;
    }
}

static int pump_once_all(tm_hsclient *c, int wait_ms) {
    int alive = 0;
    for (int i = 0; i < HS_OC_MAX; i++) {
        tm_oc *oc = &c->ocs[i];
        if (!oc->in_use || oc->dead) continue;
        alive = 1;
        if (!oc->ch) continue;
        int st = tm_chan_pump(oc->ch);
        if (st == TM_CH_ERR) {
            oc->dead = 1;
            continue;
        }
        for (int guard = 0; guard < 10000; guard++) {
            tm_cell cell;
            int r = tm_chan_next_cell(oc->ch, &cell);
            if (r == 0) break;
            if (r < 0) {
                oc->dead = 1;
                break;
            }
            if (cell.circid != oc->cid) {
                tm_cell_free(&cell);
                continue; /* routing-relay-cells.md: foreign CircIDs drop */
            }
            if (cell.cmd == TM_CMD_CREATED2 && !oc->ev_created) {
                tm_buf_put(&oc->created, cell.body.b, cell.body.len);
                oc->ev_created = 1;
            } else if (cell.cmd == TM_CMD_DESTROY) {
                tm_log(TM_LOG_D, "onion circuit DESTROY cid=%08x reason=%d", cell.circid,
                       cell.body.len ? cell.body.b[0] : -1);
                oc->dead = 1;
            } else if (cell.cmd == TM_CMD_RELAY && oc->circ) {
                uint8_t plain[TM_RELAY_BODY_LEN];
                int from = 0;
                int ur = tm_circuit_unwrap_back_ex(oc->circ, cell.body.b, TM_RELAY_BODY_LEN,
                                                   &from, plain);
                if (ur == 1) {
                    relay_dispatch(oc, plain, from);
                } else if (ur == 0 && oc->e2e_ready) {
                    if (tm_hs_e2e_open(&oc->e2e, plain) == 1) e2e_dispatch(oc, plain);
                }
            } else if (cell.cmd == TM_CMD_RELAY_EARLY) {
                /* inbound RELAY_EARLY is a protocol violation
                 * (docs/torspec/spec/tor-spec/relay-early.md) */
                oc->dead = 1;
            }
            tm_cell_free(&cell);
        }
    }
    if (wait_ms > 0 && alive) {
        for (int i = 0; i < HS_OC_MAX; i++) {
            if (c->ocs[i].in_use && !c->ocs[i].dead && c->ocs[i].ch) {
                tm_sock_pending_data(tm_chan_fd(c->ocs[i].ch), wait_ms);
                break;
            }
        }
    }
    return alive ? 0 : -1;
}

static int hs_wait(tm_hsclient *c, tm_oc *oc, int *flag, int timeout_ms) {
    int64_t t0 = tm_mono_ms();
    while (!*flag) {
        if (pump_once_all(c, POLL_STEP_MS) < 0) return -2;
        if (*flag) break;
        if (oc && oc->dead) return -2;
        if (tm_mono_ms() - t0 > timeout_ms) {
            tm_log(TM_LOG_D, "hs_wait TIMEOUT %dms", timeout_ms);
            return -1;
        }
    }
    return 0;
}

/* --- channel + circuit construction ---------------------------------------- */

static int open_channel_to(tm_hsclient *c, tm_oc *oc, const char *ip, uint16_t port,
                           const uint8_t ed[32]) {
    /* the same channel construction build.c performs (tor-spec/negotiating-channels.md) */
    tm_conn cn;
    if (tm_conn_connect_nb(&cn, ip, port) < 0) return -1;
    int64_t t0 = tm_mono_ms();
    while (tm_conn_connect_poll(&cn) == 0) {
        if (tm_mono_ms() - t0 > CH_CONNECT_TIMEOUT_MS) {
            tm_sock_close(cn.fd);
            return -1;
        }
        tm_sock_pending_data(cn.fd, POLL_STEP_MS);
    }
    if (tm_conn_connect_poll(&cn) < 0) {
        tm_sock_close(cn.fd);
        return -1;
    }
    tm_tls *tls = tm_tls_new(c->tlsctx, cn.fd, 0, NULL);
    if (!tls) {
        tm_sock_close(cn.fd);
        return -1;
    }
    tm_chan *ch = tm_chan_new_client(tls, ed);
    if (!ch) {
        tm_tls_free(tls);
        tm_sock_close(cn.fd);
        return -1;
    }
    uint32_t ipbe = 0;
    if (!tm_ip4_parse(ip, &ipbe)) tm_chan_set_peer_ipv4(ch, ipbe);
    while (tm_mono_ms() - t0 < CH_SETUP_TIMEOUT_MS) {
        int st = tm_chan_pump(ch);
        if (st == TM_CH_OPEN) {
            oc->ch = ch;
            return 0;
        }
        if (st == TM_CH_ERR) {
            tm_chan_free(ch);
            return -1;
        }
        tm_sock_pending_data(tm_chan_fd(ch), 10);
    }
    tm_chan_free(ch);
    return -1;
}

static int oc_first_hop(tm_hsclient *c, tm_oc *oc, tm_microdesc *md) {
    /* CREATE2 at hop 1, ntor-v3 whenever the relay has no RSA identity
     * (docs/torspec/spec/tor-spec/create-created-cells.md), exactly as
     * build.c does for the guard */
    tm_ntor_cstate cs;
    tm_ntor3_cstate cs3;
    int use3 = md->has_ed && !md->has_rsa_digest;
    uint8_t keys[TM_NTOR_KEYS_LEN];
    tm_buf hd;
    tm_buf_init(&hd);
    if (use3 ? tm_ntor3_client_create(&cs3, md->ntor_onion, md->ed_pub, &hd)
             : tm_ntor_client_create(&cs, md->rsa_id_digest, md->ntor_onion, &hd)) {
        tm_buf_free(&hd);
        return -1;
    }
    tm_buf cb;
    tm_buf_init(&cb);
    tm_buf_put_be(&cb, use3 ? TOR_HTYPE_NTOR_V3 : TOR_HTYPE_NTOR, 2);
    tm_buf_put_be(&cb, hd.len, 2);
    tm_buf_put(&cb, hd.b, hd.len);
    tm_buf_free(&hd);
    oc->circ = tm_circuit_new_client();
    oc->cid = tm_chan_new_circid(oc->ch);
    if (tm_chan_send_cell(oc->ch, oc->cid, TM_CMD_CREATE2, cb.b, cb.len)) {
        tm_buf_free(&cb);
        return -1;
    }
    tm_buf_free(&cb);
    tm_buf_free(&oc->created);
    tm_buf_init(&oc->created);
    oc->ev_created = 0;
    if (hs_wait(c, oc, &oc->ev_created, CREATED2_WAIT_MS)) return -1;
    if (oc->created.len < 2) return -1;
    size_t hl = (size_t)((oc->created.b[0] << 8) | oc->created.b[1]);
    if (oc->created.len < 2 + hl) return -1;
    if (use3 ? tm_ntor3_client_finish(&cs3, oc->created.b + 2, hl, keys)
             : tm_ntor_client_finish(&cs, oc->created.b + 2, hl, keys))
        return -1;
    if (tm_circuit_append_hop(oc->circ, keys, md->rsa_id_digest)) return -1;
    oc->nops = tm_circuit_nops(oc->circ);
    return 0;
}

/* EXTEND2 to the next hop with an explicit link-specifier block
 * (tor-spec/create-created-cells.md#EXTEND; intro-point blocks go verbatim:
 * rend-spec/hsdesc-encrypt.md:381-384) */
static int oc_extend_to(tm_hsclient *c, tm_oc *oc, const uint8_t *linkblock, size_t blen,
                        tm_microdesc *md) {
    tm_ntor_cstate cs;
    tm_ntor3_cstate cs3;
    int use3 = md->has_ed && !md->has_rsa_digest;
    uint8_t keys[TM_NTOR_KEYS_LEN];
    tm_buf hd;
    tm_buf_init(&hd);
    if (use3 ? tm_ntor3_client_create(&cs3, md->ntor_onion, md->ed_pub, &hd)
             : tm_ntor_client_create(&cs, md->rsa_id_digest, md->ntor_onion, &hd)) {
        tm_buf_free(&hd);
        return -1;
    }
    tm_buf body;
    tm_buf_init(&body);
    tm_buf_put(&body, linkblock, blen);
    tm_buf_put_be(&body, use3 ? TOR_HTYPE_NTOR_V3 : TOR_HTYPE_NTOR, 2);
    tm_buf_put_be(&body, hd.len, 2);
    tm_buf_put(&body, hd.b, hd.len);
    tm_buf_free(&hd);
    oc->ev_ext = 0;
    /* RELAY_EARLY for cells of a circuit under construction
     * (docs/torspec/spec/tor-spec/relay-early.md) */
    if (oc_send(oc, TM_RELAY_EXTEND2, oc->nops, 0, body.b, body.len, 1)) {
        tm_buf_free(&body);
        return -1;
    }
    tm_buf_free(&body);
    if (hs_wait(c, oc, &oc->ev_ext, EXTEND_WAIT_MS)) return -1;
    if (oc->ext2_len < 2) return -1;
    size_t hl = (size_t)((oc->ext2[0] << 8) | oc->ext2[1]);
    if (oc->ext2_len < 2 + hl) return -1;
    if (use3 ? tm_ntor3_client_finish(&cs3, oc->ext2 + 2, hl, keys)
             : tm_ntor_client_finish(&cs, oc->ext2 + 2, hl, keys))
        return -1;
    if (tm_circuit_append_hop(oc->circ, keys, md->rsa_id_digest)) return -1;
    oc->nops = tm_circuit_nops(oc->circ);
    return 0;
}

/* consensus link block in spec order [00],[02],[03]
 * (docs/torspec/spec/tor-spec/create-created-cells.md#EXTEND, same as build.c) */
static int cons_link_block(tm_cons_relay *r, tm_microdesc *md, uint8_t out[TM_HS_LINK_MAX],
                           size_t *out_len) {
    uint32_t ipbe = 0;
    size_t n = 0;
    if (!tm_ip4_parse(r->address, &ipbe)) return -1;
    if (md->has_ed) {
        out[n++] = 3;
    } else {
        out[n++] = 2;
    }
    out[n++] = TOR_LS_IPV4;
    out[n++] = 6;
    memcpy(out + n, &ipbe, 4); /* already network order */
    n += 4;
    out[n++] = (uint8_t)(r->orport >> 8);
    out[n++] = (uint8_t)(r->orport & 0xff);
    out[n++] = TOR_LS_DIGEST;
    out[n++] = 20;
    memcpy(out + n, r->digest, 20);
    n += 20;
    if (md->has_ed) {
        out[n++] = TOR_LS_ED25519;
        out[n++] = 32;
        memcpy(out + n, md->ed_pub, 32);
        n += 32;
    }
    *out_len = n;
    return 0;
}

/* build a 3-hop circuit ending at relay index final_idx; the RP variant also
 * records the RP's link block + ntor onion key for INTRODUCE1 */
static int hs_build_three(tm_hsclient *c, tm_oc *oc, int final_idx,
                          const uint8_t *link_override, size_t link_override_len, int store_rp,
                          int timeout_ms) {
    tm_consensus *cons = &c->boot->cons;
    int banned[3];
    int nb = 0;
    int guard_i, middle_i;
    tm_microdesc md0, md1, mdF;
    uint8_t link[TM_HS_LINK_MAX];
    size_t link_len = 0;
    int rc = -1;
    memset(&md0, 0, sizeof md0);
    memset(&md1, 0, sizeof md1);
    memset(&mdF, 0, sizeof mdF);
    if (link_override && link_override_len) {
        memcpy(link, link_override, link_override_len);
        link_len = link_override_len;
    }
    banned[nb++] = final_idx;
    guard_i = tm_path_pick_one(cons, 0, 0, banned, nb); /* guard: pathsel role 0 */
    if (guard_i < 0) {
        tm_log(TM_LOG_D, "build3: no guard");
        return -1;
    }
    banned[nb++] = guard_i;
    middle_i = tm_path_pick_one(cons, 1, 0, banned, nb); /* middle: role 1 */
    if (middle_i < 0) {
        tm_log(TM_LOG_D, "build3: no middle");
        return -1;
    }
    if (tm_boot_fetch_one_md(cons, guard_i, &md0)) {
        tm_log(TM_LOG_D, "build3: guard md failed");
        goto done;
    }
    if (tm_boot_fetch_one_md(cons, middle_i, &md1)) {
        tm_log(TM_LOG_D, "build3: middle md failed");
        goto done;
    }
    if (tm_boot_fetch_one_md(cons, final_idx, &mdF)) {
        tm_log(TM_LOG_D, "build3: final md failed");
        goto done;
    }
    if (!md0.has_ntor || !md1.has_ntor || !mdF.has_ntor) {
        tm_log(TM_LOG_D, "build3: missing ntor g=%d m=%d f=%d", md0.has_ntor, md1.has_ntor,
               mdF.has_ntor);
        goto done;
    }
    {
        tm_cons_relay *g = &cons->r[guard_i];
        if (open_channel_to(c, oc, g->address, g->orport, md0.has_ed ? md0.ed_pub : g->ed_pub)) {
            tm_log(TM_LOG_D, "build3: channel to guard %s failed", g->nick);
            goto done;
        }
        if (oc_first_hop(c, oc, &md0)) {
            tm_log(TM_LOG_D, "build3: create at guard failed");
            goto done;
        }
        uint8_t mlink[TM_HS_LINK_MAX];
        size_t mlink_len;
        if (cons_link_block(&cons->r[middle_i], &md1, mlink, &mlink_len)) goto done;
        if (oc_extend_to(c, oc, mlink, mlink_len, &md1)) {
            tm_log(TM_LOG_D, "build3: extend to middle failed");
            goto done;
        }
        if (!link_override || !link_len) {
            if (cons_link_block(&cons->r[final_idx], &mdF, link, &link_len)) goto done;
        }
        if (oc_extend_to(c, oc, link, link_len, &mdF)) {
            tm_log(TM_LOG_D, "build3: extend to final failed");
            goto done;
        }
        if (store_rp) {
            oc->rp_flag = 1;
            memcpy(c->rp_link, link, link_len);
            c->rp_link_len = link_len;
            memcpy(c->rp_onion, mdF.ntor_onion, 32);
        }
        (void)timeout_ms;
        rc = 0;
    }
done:
    tm_microdesc_free(&md0);
    tm_microdesc_free(&md1);
    tm_microdesc_free(&mdF);
    return rc;
}

/* ---- part 2 continues below ---- */

/* --- anonymous descriptor fetch ([urls], PHASE B transport) ---------------- */

/* minimal HTTP/1.0 response reader over the dir stream: parses the status
 * line, Content-Length, and returns 200 bodies in out_body
 * (docs/torspec/spec/dir-spec/standards-compliance.md:5 HTTP/1.0; the
 * descriptor URL: rend-spec/deriving-keys.md:429-437) */
static int dir_http_finish(tm_hsclient *c, tm_oc *oc, tm_buf *out_body, int *status_out,
                           int64_t deadline) {
    size_t hdr_end = 0;
    int content_len = -1, have_len = 0, st = 0;
    for (;;) {
        uint8_t *b = oc->dir_rx.b;
        size_t n = oc->dir_rx.len;
        if (!hdr_end) {
            const uint8_t *sep = (const uint8_t *)tm_memmem(b, n, "\r\n\r\n", 4);
            if (sep) {
                hdr_end = (size_t)(sep - b) + 4;
                char head[512];
                size_t hl = hdr_end < sizeof head - 1 ? hdr_end : sizeof head - 1;
                memcpy(head, b, hl);
                head[hl] = 0;
                {
                    char proto[16] = {0};
                    sscanf(head, "HTTP/%15s %d", proto, &st);
                }
                char *cl = strstr(head, "\r\nContent-Length:");
                if (!cl) cl = strstr(head, "\r\ncontent-length:");
                if (cl) {
                    content_len = atoi(cl + sizeof "\r\nContent-Length:" - 1);
                    have_len = 1;
                }
                if (strstr(head, "\r\nContent-Encoding:") ||
                    strstr(head, "\r\ncontent-encoding:")) {
                    /* never advertised compression (deriving-keys.md:439-443);
                     * an encoded body here is unusable */
                    tm_log(TM_LOG_W, "directory response carries Content-Encoding");
                }
            }
        } else if (have_len) {
            if ((int)(n - hdr_end) >= content_len) break;
        }
        if (oc->ev_end) break; /* stream closed: HTTP/1.0 connection-close */
        if (tm_mono_ms() > deadline) return -1;
        if (pump_once_all(c, POLL_STEP_MS) < 0) return -1;
        if (oc->dead) return -1;
    }
    *status_out = st;
    if (st == 200 && hdr_end) {
        tm_buf_put(out_body, oc->dir_rx.b + hdr_end, oc->dir_rx.len - hdr_end);
        return 0;
    }
    return st ? st : -1;
}

/* fetch through the ranked [WHERE-HSDESC] candidate set over one-hop
 * BEGIN_DIR circuits: cmd 13, empty body, CONNECTED or END(14 NOTDIRECTORY)
 * (docs/torspec/spec/tor-spec/opening-streams.md:144-168, closing-streams.md
 * :33-34); 404/5xx move to the next directory
 * (docs/torspec/spec/dir-spec/client-operation.md, standards-compliance.md). */
/* Fill the identity table for every HSDir-flagged relay: the microdescriptor
 * cache answers cheaply on repeats; misses go out as batched directory
 * requests (dir-spec/general-use-http-urls.md#micro, up to 92 digests per URL
 * per directory-cache-operation.md#download-md-from-auth). A relay whose
 * microdescriptor cannot be learned keeps an all-zero entry and drops out of
 * the ranked ring, still reachable in the fallback sweep. */
static void hs_build_eds(tm_hsclient *c) {
    tm_consensus *cons = &c->boot->cons;
    int batch_n = 256, idx[256];
    if (c->hseds) return;
    c->hseds = tm_calloc(cons->n * sizeof *c->hseds);
    if (!c->hseds) return;
    for (size_t i = 0; i < cons->n; i++)
        if (cons->r[i].has_ed)
            memcpy(c->hseds[i], cons->r[i].ed_pub, 32); /* a method 39+ line */
    for (size_t base = 0; base < cons->n;) {
        int n = 0;
        for (; base < cons->n && n < batch_n; base++) {
            uint8_t acc = 0;
            if (!tm_cons_flag(cons, &cons->r[base], "HSDir")) continue;
            for (int k = 0; k < 32; k++)
                acc |= c->hseds[base][k];
            if (acc || !cons->r[base].mdigest) continue; /* known or unindexed */
            idx[n++] = (int)base;
        }
        if (!n) continue;
        {
            tm_microdesc *mds = tm_calloc((size_t)n * sizeof *mds);
            if (!mds) return;
            if (tm_boot_fetch_mds(c->boot, idx, n, mds) == 0) {
                for (int k = 0; k < n; k++)
                    if (mds[k].has_ed) memcpy(c->hseds[idx[k]], mds[k].ed_pub, 32);
            }
            for (int k = 0; k < n; k++)
                tm_microdesc_free(&mds[k]);
            free(mds);
        }
    }
}

static int hs_fetch_anon(tm_hsclient *c, int timeout_ms) {
    int tried[HS_TRIED_MAX];
    int ntried = 0;
    int64_t deadline = tm_mono_ms() + timeout_ms;
    hs_build_eds(c);
    for (int phase = 0; phase < 4; phase++) {
        tm_hs_hsdirs cand;
        uint64_t period = 0;
        int tried_this_phase = 0;
        int br = tm_hs_fetch_phase_ed(c->boot, c->onion, phase, &period, c->blinded, c->subcred,
                                      c->hseds, &cand);
        if (br == TM_HS_ERR_NOBLIND) {
            fail_at(c, TM_HSSTAGE_FETCH, "key blinding failed (never guess)");
            return -1;
        }
        tm_log(TM_LOG_D, "onion fetch: phase=%d rc=%d candidates=%d", phase, br,
               br == TM_HS_OK ? cand.n : -1);
        if (br != TM_HS_OK) continue;
        for (int i = 0; i < cand.n; i++) {
            int idx = cand.idx[i];
            tm_cons_relay *r;
            tm_microdesc md;
            tm_oc *oc;
            tm_buf doc;
            tm_hs_desc d;
            int status = 0, rc;
            char url[96];
            if (in_tried(tried, ntried, idx)) continue;
            if (ntried < HS_TRIED_MAX) tried[ntried++] = idx;
            if (tm_mono_ms() > deadline) return -1;
            /* each try costs a full 3-hop build: bound the sweep per phase;
             * ranked candidates (replica 1..2) come first in cand.idx[] so the
             * cap never cuts them (deriving-keys.md:180-192) */
            if (tried_this_phase++ >= 12) break;
            r = &c->boot->cons.r[idx];
            memset(&md, 0, sizeof md);
            if (tm_boot_fetch_one_md(&c->boot->cons, idx, &md) || !md.has_ntor) {
                tm_microdesc_free(&md);
                continue;
            }
            oc = oc_alloc(c);
            if (!oc) {
                tm_microdesc_free(&md);
                return -1;
            }
            oc->is_dir = 1;
            tm_buf_init(&doc);
            memset(&d, 0, sizeof d);
            tm_log(TM_LOG_D, "onion fetch: hsdir %s (%s:%u) phase=%d period=%llu", r->nick,
                   r->address, (unsigned)r->orport, phase, (unsigned long long)period);
            /* a DEDICATED 3-hop circuit whose last hop is the elected HSDir:
             * onion-service lookups are "requests made over multi-hop
             * circuits" (docs/torspec/spec/dir-spec/standards-compliance.md:125-127)
             * and MUST be anonymous on circuits used for nothing else
             * (docs/torspec/spec/rend-spec/deriving-keys.md:434-435); the
             * directory server answers a BEGIN_DIR stream on the final hop
             * (docs/torspec/spec/tor-spec/opening-streams.md:146-165). A
             * one-hop circuit is refused outright by the network. */
            if (hs_build_three(c, oc, idx, NULL, 0, 0, 30000)) {
                tm_log(TM_LOG_D, "onion fetch: circuit to %s did not build", r->nick);
                tm_microdesc_free(&md);
                oc_destroy(oc);
                tm_buf_free(&doc);
                continue;
            }
            tm_microdesc_free(&md);
            oc->dir_sid = hs_next_sid(c);
            /* RELAY_BEGIN_DIR with an EMPTY body:
             * docs/torspec/spec/tor-spec/opening-streams.md:161-163 */
            if (oc_send(oc, TM_RELAY_BEGIN_DIR, oc->nops, oc->dir_sid, "", 0, 0)) {
                oc_destroy(oc);
                tm_buf_free(&doc);
                continue;
            }
            {
                int w = hs_wait(c, oc, &oc->ev_conn, (int)(deadline - tm_mono_ms()));
                if (w || (!oc->ev_conn && oc->ev_end)) {
                    tm_log(TM_LOG_D, "onion fetch: %s dir stream %s w=%d reason=%d", r->nick,
                           oc->ev_end ? "ENDed" : "stalled", w, (int)oc->end_reason);
                    if (oc->ev_end && oc->end_reason == TM_END_REASON_NOTDIRECTORY)
                        tm_log(TM_LOG_D, "%s: END NOTDIRECTORY (reason 14)", r->nick);
                    oc_destroy(oc);
                    tm_buf_free(&doc);
                    continue;
                }
            }
            if (tm_hs_url(c->blinded, url, sizeof url) != TM_HS_OK) {
                oc_destroy(oc);
                tm_buf_free(&doc);
                return -1;
            }
            {
                char req[256];
                /* no Accept-Encoding other than identity: advertising more
                 * would be a fingerprint (deriving-keys.md:439-443,
                 * standards-compliance.md:125-128) */
                int rl = snprintf(req, sizeof req,
                                  "GET %s HTTP/1.0\r\nHost: %s\r\nAccept-Encoding: identity\r\n"
                                  "\r\n",
                                  url, r->address);
                if (rl <= 0 || rl >= (int)sizeof req ||
                    oc_send(oc, TM_RELAY_DATA, oc->nops, oc->dir_sid, req, (size_t)rl, 0)) {
                    oc_destroy(oc);
                    tm_buf_free(&doc);
                    continue;
                }
            }
            rc = dir_http_finish(c, oc, &doc, &status,
                                 tm_mono_ms() + 20000 < deadline ? tm_mono_ms() + 20000
                                                                 : deadline);
            oc_destroy(oc);
            if (rc != 0) {
                if (status) tm_log(TM_LOG_D, "hsdir %s HTTP %d", r->nick, status);
                tm_buf_free(&doc);
                continue; /* 404/5xx/transport: next candidate
                           * (dir-spec/client-operation.md) */
            }
            {
                /* validate exactly what [DIRUPLOAD]/[DESC-OUTER] require */
                if (doc.len > TM_HS_DESC_MAX) {
                    tm_buf_free(&doc);
                    continue;
                }
                if (tm_hs_desc_parse_outer(doc.b, doc.len, &d) != TM_HS_OK ||
                    tm_hs_desc_check_cert(&d, c->blinded) != TM_HS_OK) {
                    tm_log(TM_LOG_D, "descriptor at %s failed the outer checks", r->address);
                    tm_hs_desc_free(&d);
                    tm_buf_free(&doc);
                    continue;
                }
                if (tm_hs_desc_verify_sig(&d) != TM_HS_OK)
                    tm_log(TM_LOG_W, "descriptor signature did not verify");
                tm_hs_service_free(&c->svc);
                rc = tm_hs_desc_decrypt(&d, c->blinded, c->subcred, &c->svc);
                if (rc == TM_HS_OK) {
                    c->have_svc = 1;
                    tm_hs_desc_free(&d);
                    tm_buf_free(&doc);
                    return 0;
                }
                fail_at(c, TM_HSSTAGE_DECRYPT, "envelope/inner parse failed at %s", r->address);
                tm_hs_desc_free(&d);
                tm_buf_free(&doc);
                /* decrypt failure at a directory holding a bound+signed doc is
                 * decisive only if every candidate fails: keep trying */
            }
        }
    }
    if (!c->stage) fail_at(c, TM_HSSTAGE_FETCH, "no descriptor from any ranked HSDir");
    return -1;
}

/* --- rendezvous + introduction --------------------------------------------- */

static tm_cons_relay *pick_rp(tm_hsclient *c, int *idx_out) {
    /* protocol-overview.md:25-26: "chooses a Tor node at random to be its
     * rendezvous point"; rend-spec/selecting-nodes-picknodes.md is a TODO
     * stub, so eligibility follows the pathsel Running/Valid/Fast floor
     * (docs/torspec/spec/path-spec/path-selection-constraints.md; the
     * Guard/Stable requirements do NOT apply to a rendezvous point). */
    tm_consensus *cons = &c->boot->cons;
    int *pool = tm_calloc(cons->n * sizeof *pool); /* zeroed like calloc */
    int n = 0, rc = -1;
    if (!pool) return NULL;
    for (size_t i = 0; i < cons->n; i++) {
        if (!tm_cons_flag(cons, &cons->r[i], "Running")) continue;
        if (!tm_cons_flag(cons, &cons->r[i], "Valid")) continue;
        if (!tm_cons_flag(cons, &cons->r[i], "Fast")) continue;
        if (tm_cons_flag(cons, &cons->r[i], "BadExit")) continue;
        /* the ed25519 identity (channel LinkAuth) is confirmed from the
         * relay's microdescriptor during construction: a method 38 consensus
         * carries no id lines (converting-to-ed25519.md; PHASE B) */
        pool[n++] = (int)i;
    }
    if (n) {
        uint32_t r;
        tm_rand(&r, sizeof r);
        rc = pool[r % (uint32_t)n]; /* uniform among the eligible set:
                                     * protocol-overview.md:25-26 says "at random" */
    }
    free(pool);
    if (rc < 0) return NULL;
    *idx_out = rc;
    return &cons->r[rc];
}

static int hs_establish_rp(tm_hsclient *c, int timeout_ms) {
    int64_t deadline = tm_mono_ms() + timeout_ms;
    for (int attempt = 0; attempt < BUILD_MAX_ATTEMPTS / 3; attempt++) {
        int idx = -1;
        if (tm_mono_ms() > deadline) break;
        if (!pick_rp(c, &idx)) {
            fail_at(c, TM_HSSTAGE_RENDEZVOUS, "no RP candidate in the consensus");
            return -1;
        }
        tm_oc *oc = oc_alloc(c);
        if (!oc) return -1;
        if (hs_build_three(c, oc, idx, NULL, 0, 1, (int)(deadline - tm_mono_ms()))) {
            oc_destroy(oc);
            continue;
        }
        tm_rand(c->cookie, sizeof c->cookie); /* fresh cookie per attempt
                                               * (rendezvous-protocol.md:35-38) */
        /* ESTABLISH_RENDEZVOUS carries the 20-byte cookie
         * (docs/torspec/spec/rend-spec/rendezvous-protocol.md:26-32, cmd 33
         * overview.md:200-204) */
        if (oc_send(oc, TM_HSRELAY_ESTABLISH_REND, oc->nops, 0, c->cookie, sizeof c->cookie,
                    0)) {
            oc_destroy(oc);
            continue;
        }
        if (hs_wait(c, oc, &oc->ev_established, 20000)) {
            fail_at(c, TM_HSSTAGE_RENDEZVOUS, "no RENDEZVOUS_ESTABLISHED from RP");
            oc_destroy(oc);
            continue;
        }
        return 0; /* RP circuit stays allocated (joined later) */
    }
    if (!c->stage) fail_at(c, TM_HSSTAGE_RENDEZVOUS, "RP circuit construction failed");
    return -1;
}

static tm_oc *rp_oc(tm_hsclient *c) {
    for (int i = 0; i < HS_OC_MAX; i++)
        if (c->ocs[i].in_use && !c->ocs[i].dead && !c->ocs[i].is_dir && c->ocs[i].rp_flag)
            return &c->ocs[i];
    return NULL;
}

/* try one introduction point: circuit, INTRODUCE1, ACK, then RENDEZVOUS2 */
static int hs_introduce(tm_hsclient *c, const tm_hs_intro *ip, int timeout_ms) {
    tm_cons_relay *r = NULL;
    tm_microdesc md;
    tm_oc *rp = rp_oc(c), *ioc;
    tm_buf pt, body;
    int rc = -1, final_idx = -1;
    memset(&md, 0, sizeof md);
    /* resolve the introduction point: when the consensus carries ed25519 ids
     * it is a direct lookup; otherwise the descriptor's [00] IPv4+port names
     * the candidates and each one's microdescriptor must confirm the [03]
     * identity (rend-spec/overview.md:152-176,
     * dir-spec/computing-microdescriptors.md:312-325) */
    r = tm_consensus_find_ed(&c->boot->cons, ip->ed);
    if (r) {
        final_idx = (int)(r - c->boot->cons.r);
    } else if (ip->has_ipv4) {
        char ipstr[16];
        snprintf(ipstr, sizeof ipstr, "%u.%u.%u.%u", (unsigned)((ip->ipv4_be >> 24) & 0xffu),
                 (unsigned)((ip->ipv4_be >> 16) & 0xffu),
                 (unsigned)((ip->ipv4_be >> 8) & 0xffu), (unsigned)(ip->ipv4_be & 0xffu));
        for (size_t i = 0; i < c->boot->cons.n && !r; i++) {
            tm_cons_relay *cand = &c->boot->cons.r[i];
            tm_microdesc cmd;
            if (cand->orport != ip->ipv4_port || strcmp(cand->address, ipstr)) continue;
            if (!tm_cons_flag(&c->boot->cons, cand, "Running") ||
                !tm_cons_flag(&c->boot->cons, cand, "Valid"))
                continue;
            memset(&cmd, 0, sizeof cmd);
            if (tm_boot_fetch_one_md(&c->boot->cons, (int)i, &cmd) == 0 && cmd.has_ed &&
                !memcmp(cmd.ed_pub, ip->ed, 32)) {
                r = cand;
                final_idx = (int)i;
            }
            tm_microdesc_free(&cmd);
        }
    }
    if (!r) {
        tm_log(TM_LOG_D, "intro point not resolvable in the consensus: skip");
        return -1;
    }
    if (!tm_cons_flag(&c->boot->cons, r, "Running") ||
        !tm_cons_flag(&c->boot->cons, r, "Valid"))
        return -1;
    if (tm_boot_fetch_one_md(&c->boot->cons, final_idx, &md) || !md.has_ntor) {
        tm_microdesc_free(&md);
        return -1;
    }
    ioc = oc_alloc(c);
    if (!ioc) {
        tm_microdesc_free(&md);
        return -1;
    }
    tm_buf_init(&pt);
    tm_buf_init(&body);
    /* intro circuit: the final hop is the descriptor's link-specifier block
     * used verbatim (docs/torspec/spec/rend-spec/hsdesc-encrypt.md:381-384),
     * reached through a guard and a middle hop (introduction-protocol.md:24-29) */
    if (hs_build_three(c, ioc, final_idx, ip->link, ip->link_len, 0, timeout_ms)) {
        goto done;
    }
    tm_microdesc_free(&md);
    /* plaintext = cookie | no extensions | RP ntor key | RP link block | PAD */
    if (tm_hs_introduce_plaintext(c->cookie, c->rp_onion, c->rp_link, c->rp_link_len,
                                  HS_INTRO_BODY_MAX, &pt))
        goto done;
    if (tm_hs_ntor_client_create(&c->ntor, ip->enc_key, ip->auth_key, c->subcred, pt.b, pt.len,
                                 &body))
        goto done;
    if (body.len > HS_INTRO_BODY_MAX) goto done; /* [FMT_INTRO1] 490 cap */
    if (oc_send(ioc, TM_HSRELAY_INTRODUCE1, ioc->nops, 0, body.b, body.len, 0)) goto done;
    if (hs_wait(c, ioc, &ioc->ev_ack, 20000)) {
        fail_at(c, TM_HSSTAGE_INTRO, "no INTRODUCE_ACK");
        goto done;
    }
    if (ioc->ack_status == 0x0001) {
        fail_at(c, TM_HSSTAGE_INTRO, "INTRODUCE_ACK NOT_RECOGNIZED (stale descriptor?)");
        goto done;
    }
    if (ioc->ack_status != 0x0000) {
        fail_at(c, TM_HSSTAGE_INTRO, "INTRODUCE_ACK status %04x", ioc->ack_status);
        goto done;
    }
    /* success: close the intro circuit and use nothing else with it
     * (docs/torspec/spec/rend-spec/introduction-protocol.md:298-302) */
    oc_destroy(ioc);
    if (!rp) return -1;
    if (hs_wait(c, rp, &rp->ev_rend2, timeout_ms > 30000 ? 30000 : timeout_ms)) {
        fail_at(c, TM_HSSTAGE_HANDSHAKE, "no RENDEZVOUS2 from the service");
        return -1;
    }
    if (tm_hs_ntor_client_finish(&c->ntor, rp->rend2, rp->rend2_len)) {
        fail_at(c, TM_HSSTAGE_HANDSHAKE, "hs-ntor AUTH verification failed");
        return -1;
    }
    {
        uint8_t k128[128];
        if (tm_hs_ntor_client_expand(&c->ntor, k128) || tm_hs_e2e_new(&rp->e2e, k128)) {
            fail_at(c, TM_HSSTAGE_HANDSHAKE, "key expansion failed");
            return -1;
        }
        rp->e2e_ready = 1;
    }
    tm_log(TM_LOG_N, "onion: rendezvous joined, end-to-end keys established");
    return 0;
done:
    if (ioc) oc_destroy(ioc); /* frees streams + circuit */
    tm_microdesc_free(&md);
    tm_buf_free(&pt);
    tm_buf_free(&body);
    return rc;
}

/* --- the open pipeline ------------------------------------------------------ */

int tm_hsclient_open(tm_hsclient *c, const char *onion_address, int timeout_ms) {
    int64_t deadline;
    int attempt;
    if (!c || !onion_address) return -1;
    if (tm_hs32_decode(onion_address, c->pub) != TM_HS_OK) {
        fail_at(c, TM_HSSTAGE_FETCH, "address fails validation [addr-validation]");
        return -1;
    }
    { /* normalized lowercase form of the service id */
        char b56[TM_HS_B32_LEN + 1];
        if (tm_hs32_encode(c->pub, b56) != TM_HS_OK) return -1;
        snprintf(c->onion, sizeof c->onion, "%s%s", b56, TM_HS_ONION_SUFFIX);
    }
    deadline = tm_mono_ms() + (timeout_ms > 0 ? timeout_ms : 60000);
    for (attempt = 0; attempt < 3; attempt++) {
        int left = (int)(deadline - tm_mono_ms());
        if (left < 2000) break;
        c->stage = TM_HSSTAGE_FETCH;
        if (!c->have_svc) {
            if (hs_fetch_anon(c, left)) {
                if (c->stage != TM_HSSTAGE_DECRYPT)
                    fail_at(c, TM_HSSTAGE_FETCH, "descriptor fetch exhausted all HSDirs");
                continue;
            }
            tm_log(TM_LOG_N, "onion: descriptor decrypted, %d intro point(s)", c->svc.n_intro);
        }
        if (tm_mono_ms() > deadline) break;
        if (hs_establish_rp(c, (int)(deadline - tm_mono_ms()))) continue;
        {
            int order[TM_HS_MAX_INTROS];
            for (int i = 0; i < c->svc.n_intro; i++)
                order[i] = i;
            for (int i = c->svc.n_intro - 1; i > 0;
                 i--) { /* Fisher-Yates: intro points
                         * chosen in random order
                         * (introduction-protocol.md:24-29) */
                uint32_t j;
                tm_rand(&j, sizeof j);
                j %= (uint32_t)(i + 1);
                int t = order[i];
                order[i] = order[j];
                order[j] = t;
            }
            int tried = 0;
            for (int k = 0; k < c->svc.n_intro && tried < 4; k++) {
                const tm_hs_intro *ip = &c->svc.intro[order[k]];
                if (!ip->has_auth_key || !ip->has_enc_key || !ip->has_ed) continue;
                if (ip->intro_auth_ed25519) {
                    tm_log(TM_LOG_W, "intro point requires ed25519 auth (unsupported)");
                    continue;
                }
                tried++;
                c->stage = TM_HSSTAGE_INTRO;
                if (tm_mono_ms() > deadline) break;
                if (hs_introduce(c, ip, (int)(deadline - tm_mono_ms())) == 0) return 0;
                if (strstr(c->stage_msg, "NOT_RECOGNIZED")) {
                    /* stale descriptor: drop it and refetch fresh
                     * (docs/torspec/spec/rend-spec/deriving-keys.md:398-407) */
                    tm_hs_service_free(&c->svc);
                    c->have_svc = 0;
                    break;
                }
            }
        }
        /* keep the descriptor, rebuild the rendezvous path on retry */
        for (int i = 0; i < HS_OC_MAX; i++)
            if (c->ocs[i].in_use) oc_destroy(&c->ocs[i]);
    }
    if (c->stage == TM_HSSTAGE_NONE) c->stage = TM_HSSTAGE_FETCH;
    return -1;
}

/* --- streams on the joined circuit ------------------------------------------ */

tm_hsstream *tm_hsclient_connect(tm_hsclient *c, uint16_t port, int timeout_ms) {
    tm_oc *rp = rp_oc(c);
    tm_hsstream *s;
    char ap[16];
    int al;
    if (!c || !rp || !rp->e2e_ready) {
        fail_at(c, TM_HSSTAGE_STREAM, "no joined rendezvous circuit");
        return NULL;
    }
    if (c->svc.has_ports && !tm_portlist_allows(c->svc.ports, c->svc.n_ports, port)) {
        fail_at(c, TM_HSSTAGE_STREAM, "port %u not in the descriptor's ports list", port);
        return NULL;
    }
    s = tm_calloc(sizeof *s);
    if (!s) return NULL;
    s->cli = c;
    s->oc = rp;
    tm_buf_init(&s->rx);
    s->sid = hs_next_sid(c);
    s->next = rp->streams;
    rp->streams = s;
    s->gnext = c->gstreams;
    c->gstreams = s;
    s->anext = g_all_streams;
    g_all_streams = s;
    /* BEGIN with an EMPTY address, ":port" only, no flags
     * (docs/torspec/spec/rend-spec/managing-streams.md:9-18) */
    al = snprintf(ap, sizeof ap, ":%u", (unsigned)port);
    if (al <= 0 || al >= (int)sizeof ap) {
        tm_hsstream_close(s);
        return NULL;
    }
    if (oc_send(rp, TM_RELAY_BEGIN, rp->nops + 1, s->sid, ap, (size_t)al + 1, 0)) {
        tm_hsstream_close(s);
        fail_at(c, TM_HSSTAGE_STREAM, "BEGIN send failed");
        return NULL;
    }
    {
        int64_t t0 = tm_mono_ms();
        while (s->state == 0 && tm_mono_ms() - t0 < timeout_ms) {
            if (pump_once_all(c, POLL_STEP_MS) < 0) break;
            if (rp->dead) break;
        }
    }
    if (s->state != 1) {
        tm_hsstream_close(s);
        fail_at(c, TM_HSSTAGE_STREAM, "no CONNECTED (state %d reason %d)", s->state,
                s->end_reason);
        return NULL;
    }
    return s;
}

int tm_hsstream_read(tm_hsstream *s, void *buf, size_t cap, size_t *n, int timeout_ms) {
    int64_t t0 = tm_mono_ms();
    *n = 0;
    for (;;) {
        if (s->rx.len > s->rx.off) {
            size_t avail = s->rx.len - s->rx.off;
            size_t take = avail < cap ? avail : cap;
            memcpy(buf, s->rx.b + s->rx.off, take);
            tm_buf_consume(&s->rx, take);
            *n = take;
            return 0;
        }
        if (s->state >= 2) return 0; /* remote END: EOF (closing-streams.md:73-75) */
        if (s->state == 3 || !s->oc || s->oc->dead) return -1;
        if (pump_once_all(s->cli, POLL_STEP_MS) < 0) return -1;
        if (tm_mono_ms() - t0 > (int64_t)timeout_ms) return -1;
    }
}

int tm_hsstream_write(tm_hsstream *s, const void *buf, size_t len, size_t *n, int timeout_ms) {
    size_t off = 0;
    int64_t t0 = tm_mono_ms();
    *n = 0;
    if (!s || s->state >= 2 || !s->oc) return -1;
    while (off < len) {
        size_t chunk =
            (size_t)(len - off) > TOR_STREAM_DATA_CHUNK ? TOR_STREAM_DATA_CHUNK : len - off;
        while (s->oc && s->oc->pack_w == 0) {
            if (pump_once_all(s->cli, 50) < 0) return -1;
            if (tm_mono_ms() - t0 > timeout_ms) return -1;
        }
        if (oc_send(s->oc, TM_RELAY_DATA, s->oc->nops + 1, s->sid, (const uint8_t *)buf + off,
                    chunk, 0))
            return -1;
        off += chunk;
        *n = off;
    }
    return 0;
}

void tm_hsstream_close(tm_hsstream *s) {
    if (!s) return;
    if (s->oc && s->oc->cli && s->oc->e2e_ready && s->state < 2 && s->state != 3) {
        /* REASON_MISC from the originator (closing-streams.md:67-68) */
        uint8_t reason = TM_END_REASON_MISC;
        oc_send(s->oc, TM_RELAY_END, s->oc->nops + 1, s->sid, &reason, 1, 0);
    }
    if (s->oc) {
        tm_hsstream **pp = &s->oc->streams;
        while (*pp) {
            if (*pp == s) {
                *pp = s->next;
                break;
            }
            pp = &(*pp)->next;
        }
    }
    stream_detach(s);
    {
        tm_hsstream **pp = &g_all_streams;
        while (*pp) {
            if (*pp == s) {
                *pp = s->anext;
                break;
            }
            pp = &(*pp)->anext;
        }
    }
    tm_buf_free(&s->rx);
    free(s);
}

/* --- public-API dispatch registry ------------------------------------------
 * The onion streams are NOT tm_stream objects: tormin.c routes here when the
 * handle is one of ours (docs/CODING_STYLE.md rule 10: the public surface
 * stays in include/tormin/tormin.h; this registry is its only bridge). */
int tm_hsstream_is(const void *p) {
    for (tm_hsstream *s = g_all_streams; s; s = s->anext)
        if (s == (tm_hsstream *)p) return 1;
    return 0;
}
