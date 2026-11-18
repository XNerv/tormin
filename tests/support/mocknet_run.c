/* mocknet_run — threads: dir HTTP mock + relays mock + echo TCP.
   Depends on the build backend: mocknet_backend.h (material + docs). */
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <stdlib.h>
#include <string.h>
#include <stdio.h>
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <openssl/rsa.h>
#include <openssl/evp.h>
#include "tormin/mocknet.h"
#include "tormin/channel.h"
#include "tormin/circuit.h"
#include "tormin/relaymsg.h"
#include "tormin/policy.h"
#include "tormin/ntor.h"
#include "tormin/cert.h"
#include "tormin/crypto.h"
#include "tormin/util.h"
#include "tormin/net.h"
#include "tormin/tls.h"
#include "tormin/proto.h"
#include "mocknet_backend.h"

#define MR_CHANS 32
#define MR_CIRCS 48
#define MR_STREAMS 96

typedef struct m_relay m_relay;

typedef struct {
    int used;
    tm_conn con;
    tm_tls *tls;
    tm_chan *ch;
    int open, is_server;
} mchan;

typedef struct {
    int used;
    m_relay *home;
    mchan *up;
    uint32_t up_cid;
    tm_circuit *self;
    mchan *down;
    uint32_t down_cid;
    int pending_ext;  /* waiting for CREATED2 */
    uint32_t in_data; /* flow-control: docs/torspec/spec/tor-spec/flow-control.md */
    tm_ntor_cstate ext_cs;
    int ext_cs_valid;
} mcirc;

typedef struct {
    int used;
    mcirc *circ;
    uint16_t sid;
    SOCKET sock;
} mstream;

struct m_relay {
    int idx;
    mocknet_material *mm;
    mock_relay_keys *keys;
    tm_tlsctx *srvctx;
    uint8_t *tls_der;
    size_t tls_len;
    uint8_t certs[8192];
    size_t certs_len;
    tm_sock listen;
    mchan chans[MR_CHANS];
    mcirc circs[MR_CIRCS];
    mstream streams[MR_STREAMS];
    tm_policy exit_pol; /* its own summary + an explicit accept for local test services */
    HANDLE thread;
    volatile int stop;
};

struct tm_mocknet {
    mocknet_material mm;
    m_relay relays[MOCK_MAX_RELAYS];
    int n_relays;
    char *cons, *keys_doc;
    size_t cons_len, keys_len;
    char *mds[MOCK_MAX_RELAYS];
    size_t mdl[MOCK_MAX_RELAYS];
    uint8_t mdd[MOCK_MAX_RELAYS][32];
    uint16_t ports[MOCK_MAX_RELAYS];
    tm_sock dir_listen;
    uint16_t dir_port;
    HANDLE dir_thread;
    volatile int stop;
    SOCKET echo_listen;
    uint16_t echo_port;
    HANDLE echo_thread;
    volatile int echo_stop;
};

static tm_mocknet *G;

/* ---------- channel/circuit helpers ---------- */

static mchan *chan_alloc(m_relay *R) {
    for (int i = 0; i < MR_CHANS; i++)
        if (!R->chans[i].used) {
            memset(&R->chans[i], 0, sizeof(mchan));
            R->chans[i].used = 1;
            return &R->chans[i];
        }
    return NULL;
}
static void chan_free(mchan *m) {
    if (!m || !m->used) return;
    if (m->ch) tm_chan_free(m->ch);
    m->ch = NULL;
    m->tls = NULL;
    if (m->con.fd != 0 && m->con.fd != TM_SOCK_BAD) tm_sock_close(m->con.fd);
    m->con.fd = TM_SOCK_BAD;
    m->used = 0;
}
static mcirc *circ_alloc(m_relay *R) {
    for (int i = 0; i < MR_CIRCS; i++)
        if (!R->circs[i].used) {
            memset(&R->circs[i], 0, sizeof(mcirc));
            R->circs[i].used = 1;
            R->circs[i].home = R;
            return &R->circs[i];
        }
    return NULL;
}
static void circ_free(mcirc *K) {
    if (!K || !K->used) return;
    if (K->self) tm_circuit_free(K->self);
    K->used = 0;
}

static mcirc *circ_find(m_relay *R, mchan *ch, uint32_t cid) {
    for (int i = 0; i < MR_CIRCS; i++)
        if (R->circs[i].used && R->circs[i].up == ch && R->circs[i].up_cid == cid)
            return &R->circs[i];
    return NULL;
}
static mcirc *circ_find_down(m_relay *R, mchan *ch, uint32_t cid) {
    for (int i = 0; i < MR_CIRCS; i++)
        if (R->circs[i].used && R->circs[i].down == ch && R->circs[i].down_cid == cid)
            return &R->circs[i];
    return NULL;
}

/* target relay port by ed (mesh topology comes from the key material) */
static m_relay *relay_by_ed(const uint8_t ed[32]) {
    for (int i = 0; i < G->n_relays; i++)
        if (!memcmp(G->relays[i].keys->id_pub, ed, 32)) return &G->relays[i];
    return NULL;
}

/* ---------- send up / send down ---------- */

static int send_back_up(mcirc *K, uint8_t cmd, uint16_t sid, const void *data, size_t dl,
                        int originated) {
    uint8_t body[TM_RELAY_BODY_LEN];
    tm_buf b;
    tm_buf_init(&b);
    if (tm_relay_encode(&b, cmd, sid, data, dl)) {
        tm_buf_free(&b);
        return -1;
    }
    memcpy(body, b.b, TM_RELAY_BODY_LEN);
    tm_buf_free(&b);
    if (tm_circuit_relay_send_back(K->self, body, sizeof body, originated)) return -1;
    return tm_chan_send_cell(K->up->ch, K->up_cid, TM_CMD_RELAY, body, sizeof body);
}

static int send_down(mcirc *K, int cmd_cell, const uint8_t *body, size_t len) {
    if (!K->down || !K->down->ch) return -1;
    return tm_chan_send_cell(K->down->ch, K->down_cid, cmd_cell, body, len);
}

/* ---------- EXTEND2 (relay acts as client of the next hop) ---------- */

static tm_tlsctx *mock_cli_ctx(void) {
    static tm_tlsctx *x;
    if (!x) x = tm_tls_client_ctx(); /* one ctx per process (test asset) */
    return x;
}

static mchan *chan_to(m_relay *R, const char *ip, uint16_t port, const uint8_t ed[32]) {
    mchan *m = chan_alloc(R);
    if (!m) return NULL;
    tm_conn cn;
    if (tm_conn_connect_nb(&cn, ip, port) < 0) {
        chan_free(m);
        return NULL;
    }
    int64_t t0 = tm_mono_ms();
    while (tm_conn_connect_poll(&cn) == 0) {
        if (tm_mono_ms() - t0 > 5000) {
            chan_free(m);
            return NULL;
        } /* connect */
        tm_sock_pending_data(cn.fd, 10);
    }
    if (tm_conn_connect_poll(&cn) < 0) {
        chan_free(m);
        return NULL;
    }
    m->con = cn;
    m->tls = tm_tls_new(mock_cli_ctx(), cn.fd, 0, NULL);
    m->ch = tm_chan_new_client(m->tls, ed);
    if (!m->ch) {
        chan_free(m);
        return NULL;
    }
    uint32_t ipbe = 0;
    if (!tm_ip4_parse(ip, &ipbe)) tm_chan_set_peer_ipv4(m->ch, ipbe);
    m->is_server = 0;
    return m;
}

/* EXTEND2 body -> parse LS + hdata; open channel to target; send CREATE2
   docs/torspec/spec/tor-spec/create-created-cells.md#EXTEND */
static int do_extend(mcirc *K, const uint8_t *d, size_t dl) {
    m_relay *R = K->home;
    if (dl < 1) return -1;
    int nspec = d[0];
    const uint8_t *p = d + 1;
    uint16_t port = 0;
    uint8_t ed[32] = {0};
    uint8_t rsa_dig[20] = {0};
    char ip[64] = "127.0.0.1";
    for (int i = 0; i < nspec; i++) {
        if (p + 2 > d + dl) return -1; /* LS header bound */
        uint8_t lt = p[0];
        size_t ll = p[1];
        p += 2;
        if (p + ll > d + dl) return -1; /* LS payload bound */
        if (lt == TOR_LS_IPV4 && ll == 6) {
            uint32_t a;
            memcpy(&a, p, 4);
            snprintf(ip, sizeof ip, "%u.%u.%u.%u", p[0], p[1], p[2], p[3]);
            (void)a;
            port = (uint16_t)((p[4] << 8) | p[5]);
        } else if (lt == TOR_LS_DIGEST && ll == 20)
            memcpy(rsa_dig, p, TM_SHA1_LEN);
        else if (lt == TOR_LS_ED25519 && ll == 32)
            memcpy(ed, p, TM_ED_PUB_LEN);
        p += ll;
    }
    if (p + 4 > d + dl) return -1;
    uint16_t htype = (uint16_t)((p[0] << 8) | p[1]);
    p += 2;
    size_t hlen = (size_t)((p[0] << 8) | p[1]);
    p += 2;
    if ((size_t)(p - d) + hlen > dl) return -1;
    const uint8_t *hdata = p;

    m_relay *T = relay_by_ed(ed);
    if (!T) return -1; /* we only know mesh members */
    K->down = chan_to(R, ip, port, ed);
    if (!K->down) return -1;
    /* wait for the downstream channel handshake (blocking: mock) */
    int64_t t0 = tm_mono_ms();
    while (tm_chan_state(K->down->ch) != TM_CH_OPEN && tm_mono_ms() - t0 < 15000) { /* budget */
        tm_chan_pump(K->down->ch);
        tm_sock_pending_data(tm_chan_fd(K->down->ch), 5); /* tight local poll */
    }
    if (tm_chan_state(K->down->ch) != TM_CH_OPEN) {
        chan_free(K->down);
        K->down = NULL;
        return -1;
    }
    K->down_cid = tm_chan_new_circid(K->down->ch);
    K->pending_ext = 1;
    /* ntor client state kept only for transport symmetry */
    (void)htype;
    (void)rsa_dig;
    /* CREATE2 with the ORIGINAL HTYPE|HLEN|HDATA (pure transport):
       docs/torspec/spec/tor-spec/creating-circuits.md */
    uint8_t cb[600]; /* HTYPE|HLEN + up to one full cell of hdata */
    size_t off = (size_t)(hdata - d) - 4;
    if (hlen + 4 > sizeof cb) return -1;
    memcpy(cb, d + off, hlen + 4);
    tm_chan_send_cell(K->down->ch, K->down_cid, TM_CMD_CREATE2, cb, hlen + 4);
    return 0;
}

/* ---------- recognized relay cell processing ---------- */

static mstream *stream_find(m_relay *R, mcirc *K, uint16_t sid) {
    for (int i = 0; i < MR_STREAMS; i++)
        if (R->streams[i].used && R->streams[i].circ == K && R->streams[i].sid == sid)
            return &R->streams[i];
    return NULL;
}
static mstream *stream_alloc(m_relay *R, mcirc *K, uint16_t sid) {
    for (int i = 0; i < MR_STREAMS; i++)
        if (!R->streams[i].used) {
            R->streams[i].used = 1;
            R->streams[i].circ = K;
            R->streams[i].sid = sid;
            R->streams[i].sock = INVALID_SOCKET;
            return &R->streams[i];
        }
    return NULL;
}

static int handle_relay_recognized(mcirc *K, const uint8_t *body) {
    m_relay *R = K->home;
    uint8_t cmd;
    uint16_t sid;
    const uint8_t *d;
    size_t dl;
    int rec;
    if (tm_relay_decode(body, TM_RELAY_BODY_LEN, &cmd, &sid, &d, &dl, &rec)) return -1;
    switch (cmd) {
        case TM_RELAY_EXTEND2:
            return do_extend(K, d, dl);
        case TM_RELAY_BEGIN: {
            /* body = "ADDR:PORT" NUL-terminated (+ optional FLAGS):
               docs/torspec/spec/tor-spec/opening-streams.md#opening */
            char host[256] = {0};
            size_t n = 0;
            while (n < dl && d[n] && n < 250) {
                host[n] = (char)d[n];
                n++;
            }
            if (!n || n >= dl) return -1; /* no NUL inside dl -> malformed */
            char *colon = strrchr(host, ':');
            if (!colon) return -1;
            *colon = 0;
            uint16_t port = (uint16_t)atoi(colon + 1);
            mstream *st = stream_alloc(R, K, sid);
            if (!st) return -1;
            struct sockaddr_in sa;
            memset(&sa, 0, sizeof sa);
            sa.sin_family = AF_INET;
            sa.sin_port = htons(port);
            sa.sin_addr.s_addr = inet_addr(host);
            if (sa.sin_addr.s_addr == INADDR_NONE) {
                struct hostent *he = gethostbyname(host);
                if (!he) {
                    uint8_t rsn = TM_END_REASON_RESOLVEFAILED;
                    send_back_up(K, TM_RELAY_END, sid, &rsn, 1, 1);
                    return 0;
                }
                memcpy(&sa.sin_addr, he->h_addr, 4);
            }
            /* exits enforce their own policy and answer REASON_EXITPOLICY
             * (docs/torspec/spec/tor-spec/opening-streams.md#opening-streams,
             * closing-streams reason table) */
            if (!tm_policy_allow4(&R->exit_pol, ntohl(sa.sin_addr.s_addr), port)) {
                uint8_t rsn = TM_END_REASON_EXITPOLICY;
                send_back_up(K, TM_RELAY_END, sid, &rsn, 1, 1);
                st->used = 0;
                return 0;
            }
            st->sock = socket(AF_INET, SOCK_STREAM, 0);
            u_long nb = 1;
            ioctlsocket(st->sock, FIONBIO, &nb);
            connect(st->sock, (struct sockaddr *)&sa, sizeof sa);
            st->circ = K;
            /* assume ok; errors surface on first read/write */
            uint8_t conn[8];
            memset(conn, 0, sizeof conn);
            /* CONNECTED IPv4 form ADDR(4)|TTL(4):
               docs/torspec/spec/tor-spec/opening-streams.md#opening */
            memcpy(conn, &sa.sin_addr, 4); /* spec IPv4: ADDR(4)|TTL(4) */
            conn[7] = 60;
            send_back_up(K, TM_RELAY_CONNECTED, sid, conn, 8, 1);
            return 0;
        }
        case TM_RELAY_DATA: {
            mstream *st = stream_find(R, K, sid);
            if (st && st->sock != INVALID_SOCKET) {
                size_t off = 0;
                while (off < dl) {
                    int w = send(st->sock, (const char *)d + off, (int)(dl - off), 0);
                    if (w <= 0) break;
                    off += (size_t)w;
                }
            }
            return 0;
        }
        case TM_RELAY_END: {
            mstream *st = stream_find(R, K, sid);
            if (st) {
                if (st->sock != INVALID_SOCKET) closesocket(st->sock);
                st->used = 0;
            }
            return 0;
        }
        case TM_RELAY_RESOLVE: {
            /* NUL-terminated hostname; answer = Type|Len|Value|TTL(4) list:
               docs/torspec/spec/tor-spec/remote-hostname-lookup.md */
            char host[256] = {0};
            size_t n = 0;
            while (n < dl && d[n] && n < 250) {
                host[n] = (char)d[n];
                n++;
            }
            if (!n || n >= dl) return -1;
            struct hostent *he = gethostbyname(host);
            uint8_t rep[16];
            if (he && he->h_addrtype == AF_INET) {
                rep[0] = TM_RES_TYPE_IPV4;
                rep[1] = 4; /* A record, len 4 */
                memcpy(rep + 2, he->h_addr, 4);
                rep[6] = 0;
                rep[7] = 0;
                rep[8] = 0;
                rep[9] = 5; /* TTL 5 */
                send_back_up(K, TM_RELAY_RESOLVED, sid, rep, 10, 1);
            } else {
                rep[0] = TM_RES_TYPE_ERROR;
                rep[1] = 0; /* transient error */
                send_back_up(K, TM_RELAY_RESOLVED, sid, rep, 2, 1);
            }
            return 0;
        }
        case TM_RELAY_SENDME:
            return 0;
        default:
            return 0;
    }
}

/* ---------- per-channel pump ---------- */

static void deliver_channel(m_relay *R, mchan *m) {
    tm_cell cell;
    int r;
    while (m->ch && tm_chan_state(m->ch) == TM_CH_OPEN &&
           (r = tm_chan_next_cell(m->ch, &cell)) == 1) {
        if (cell.cmd == TM_CMD_CREATE2) {
            /* new circuit (originator = client or upstream relay) */
            const uint8_t *h = cell.body.b;
            uint16_t ht = cell.body.len >= 2 ? (uint16_t)((h[0] << 8) | h[1]) : 0;
            if (cell.body.len >= 4 && (ht == TOR_HTYPE_NTOR || ht == TOR_HTYPE_NTOR_V3)) {
                size_t hl = (size_t)((h[2] << 8) | h[3]);
                if (cell.body.len >= 4 + hl) {
                    mcirc *K = circ_alloc(R);
                    uint8_t keys[TM_NTOR_KEYS_LEN];
                    tm_buf rep;
                    tm_buf_init(&rep);
                    mock_relay_keys *kk = R->keys;
                    tm_ntor_keys onion;
                    memcpy(onion.priv, kk->onion_priv, 32);
                    memcpy(onion.pub, kk->onion_pub, 32);
                    int hrc =
                        ht == TOR_HTYPE_NTOR_V3
                            ? tm_ntor3_server_handle(&onion, kk->id_pub, h + 4, hl, &rep, keys)
                            : tm_ntor_server_handle(&onion, kk->rsa_digest, h + 4, hl, &rep,
                                                    keys);
                    if (K && hrc == 0) {
                        K->up = m;
                        K->up_cid = cell.circid;
                        K->self = tm_circuit_new_relay_side(keys);
                        tm_buf out;
                        tm_buf_init(&out);
                        tm_buf_put_be(&out, rep.len, 2);
                        tm_buf_put(&out, rep.b, rep.len);
                        int xr = tm_chan_send_cell(m->ch, cell.circid, TM_CMD_CREATED2, out.b,
                                                   out.len);
                        tm_buf_free(&out);
                    } else {
                        /* docs/torspec/spec/tor-spec/create-created-cells.md:
                         * a relay that cannot complete the handshake
                         * replies DESTROY (not silence) */
                        if (K) circ_free(K);
                        /* reason NONE:
                           docs/torspec/spec/tor-spec/tearing-down-circuits.md */
                        uint8_t rz = 0; /* reason NONE */
                        tm_chan_send_cell(m->ch, cell.circid, TM_CMD_DESTROY, &rz, 1);
                    }
                    tm_buf_free(&rep);
                }
            }
        } else if (cell.cmd == TM_CMD_CREATED2) {
            /* answer to a pending EXTEND2 somewhere in the mesh */
            for (int i = 0; i < MR_CIRCS; i++) {
                mcirc *K = &R->circs[i];
                if (K->used && K->pending_ext && K->down == m && K->down_cid == cell.circid) {
                    K->pending_ext = 0;
                    size_t hl2 = cell.body.len >= 2
                                     ? (size_t)((cell.body.b[0] << 8) | cell.body.b[1])
                                     : 0;
                    int er = -1;
                    if (2 + hl2 <= cell.body.len)
                        er = send_back_up(K, TM_RELAY_EXTENDED2, 0, cell.body.b, 2 + hl2, 1);
                    break;
                }
            }
        } else if (cell.cmd == TM_CMD_RELAY || cell.cmd == TM_CMD_RELAY_EARLY) {
            mcirc *K = circ_find(R, m, cell.circid);
            if (!K) K = circ_find_down(R, m, cell.circid);
            /* unknown circuit: drop;
               docs/torspec/spec/tor-spec/routing-relay-cells.md */
            if (!K) { /* unknown circuit: drop */
            } else if (K->up == m) {
                /* cell coming from above (client side) */
                uint8_t buf[TM_RELAY_BODY_LEN], plain[TM_RELAY_BODY_LEN];
                memcpy(buf, cell.body.b, TM_RELAY_BODY_LEN);
                int rec = 0;
                int rr =
                    tm_circuit_relay_recv_fwd(K->self, buf, TM_RELAY_BODY_LEN, plain, &rec);
                if (rr == 1 && rec) {
                    handle_relay_recognized(K, plain);
                } else if (rr == 0) {
                    /* pass-through down (already without our layer) */
                    if (K->down && K->down->ch && tm_chan_state(K->down->ch) == TM_CH_OPEN)
                        send_down(K, TM_CMD_RELAY, buf, TM_RELAY_BODY_LEN);
                }
            } else {
                /* from below: cipher our Kb layer (digest untouched, the
                 * originator stamped it), then re-forward up
                 * docs/torspec/spec/tor-spec/routing-relay-cells.md */
                uint8_t buf[TM_RELAY_BODY_LEN];
                memcpy(buf, cell.body.b, TM_RELAY_BODY_LEN);
                if (tm_circuit_relay_send_back(K->self, buf, TM_RELAY_BODY_LEN, 0) == 0)
                    tm_chan_send_cell(K->up->ch, K->up_cid, TM_CMD_RELAY, buf,
                                      TM_RELAY_BODY_LEN);
            }
        } else if (cell.cmd == TM_CMD_DESTROY) {
            mcirc *K = circ_find(R, m, cell.circid);
            if (K) {
                if (K->down) chan_free(K->down);
                circ_free(K);
            }
        }
        tm_cell_free(&cell);
    }
}

static void pump_channel(m_relay *R, mchan *m) {
    if (!m->ch) return;
    int st = tm_chan_pump(m->ch);
    if (st == TM_CH_ERR) {
        chan_free(m);
        return;
    }
    if (tm_chan_state(m->ch) == TM_CH_OPEN) {
        m->open = 1;
        deliver_channel(R, m);
    }
}

/* ---------- stream sockets (exit) ---------- */

static void pump_streams(m_relay *R) {
    for (int i = 0; i < MR_STREAMS; i++) {
        mstream *st = &R->streams[i];
        if (!st->used || st->sock == INVALID_SOCKET) continue;
        fd_set r;
        FD_ZERO(&r);
        FD_SET(st->sock, &r);
        struct timeval tv = {0, 0};
        if (select(0, &r, NULL, NULL, &tv) > 0) {
            uint8_t buf[495]; /* fits one DATA cell */
            int n = recv(st->sock, (char *)buf, sizeof buf, 0);
            if (n > 0) {
                send_back_up(st->circ, TM_RELAY_DATA, st->sid, buf, (size_t)n, 1);
            } else {
                closesocket(st->sock);
                st->sock = INVALID_SOCKET;
                /* closing-streams END = 1 byte:
                   docs/torspec/spec/tor-spec/closing-streams.md */
                uint8_t rsn = TM_END_REASON_DONE; /* closing-streams: 1 byte */
                send_back_up(st->circ, TM_RELAY_END, st->sid, &rsn, 1, 1);
            }
        }
    }
}

/* ---------- thread relay ---------- */

static mchan *accept_chans(m_relay *R) {
    tm_conn cn;
    memset(&cn, 0, sizeof cn);
    cn.fd = TM_SOCK_BAD;
    int a = tm_accept_nb(R->listen, &cn);
    if (a != 1) return NULL;
    mchan *m = chan_alloc(R);
    if (!m) {
        tm_sock_close(cn.fd);
        return NULL;
    }
    m->con = cn;
    m->tls = tm_tls_new(R->srvctx, cn.fd, 1, NULL);
    m->ch = tm_chan_new_responder(m->tls, R->certs, R->certs_len);
    /* NETINFO other_addr: the peer address (mesh runs on loopback)
       docs/torspec/spec/tor-spec/negotiating-channels.md#NETINFO-cells */
    tm_chan_set_peer_ipv4(m->ch, 0x7f000001u);
    m->is_server = 1;
    return m;
}

static DWORD WINAPI relay_thread(void *arg) {
    m_relay *R = arg;
    while (!R->stop) {
        fd_set rf;
        FD_ZERO(&rf);
        int maxfd = 0;
        SOCKET ls = (SOCKET)R->listen;
        FD_SET(ls, &rf);
        if ((int)ls > maxfd) maxfd = (int)ls;
        for (int i = 0; i < MR_CHANS; i++)
            if (R->chans[i].used && R->chans[i].con.fd) {
                FD_SET((SOCKET)R->chans[i].con.fd, &rf);
                if ((int)R->chans[i].con.fd > maxfd) maxfd = (int)R->chans[i].con.fd;
            }
        struct timeval tv = {0, 5000}; /* 5 ms poll slice */
        select(maxfd + 1, &rf, NULL, NULL, &tv);
        accept_chans(R);
        for (int i = 0; i < MR_CHANS; i++)
            if (R->chans[i].used) pump_channel(R, &R->chans[i]);
        pump_streams(R);
    }
    return 0;
}

static m_relay *relay_init(m_relay *R, int idx, mocknet_material *mm, uint16_t port) {
    memset(R, 0, sizeof *R);
    R->idx = idx;
    R->mm = mm;
    R->keys = &mm->r[idx];
    tm_policy_init(&R->exit_pol);
    /* mirror the published summary, plus relay-"config" acceptance of the
     * loopback echo this mock hosts (a real operator sets such rules) */
    tm_policy_add(&R->exit_pol, 1, "127.0.0.1:1-65535");
    tm_policy_add(&R->exit_pol, 1, MOCK_MD_ACCEPT);
    uint16_t gotp = 0;
    R->listen = tm_listen("127.0.0.1", port, &gotp);
    R->keys->orport = gotp ? gotp : port;
    R->srvctx = tm_tls_server_ctx_selfsigned(&R->tls_der, &R->tls_len);
    /* certificate chain: identity->signing, signing->TLS-cert hash
       (cert types 4/5: docs/torspec/spec/tor-spec/negotiating-channels.md#CERTS-cells
       and docs/torspec/spec/cert-spec.md#list-cert-types) */
    uint8_t thash[32];
    tm_sha256(R->tls_der, R->tls_len, thash);
    tm_buf c4, c5, certs;
    tm_buf_init(&c4);
    tm_buf_init(&c5);
    tm_buf_init(&certs);
    tm_torcert_build(&c4, TM_CERTTYPE_IDENTITY_V_SIGNING, TM_KEYTYPE_ED25519, R->keys->sg_pub,
                     0xFFFFFF00u /* far-future expiry h */, 1, R->keys->id_pub,
                     R->keys->id_seed, R->keys->id_pub);
    tm_torcert_build(&c5, TM_CERTTYPE_SIGNING_V_TLS_CERT, TM_KEYTYPE_SHA256_X509, thash,
                     0xFFFFFF00u, 0, NULL, R->keys->sg_seed, R->keys->sg_pub);
    tm_cert_wire_item items[2] = {{TM_CERTTYPE_IDENTITY_V_SIGNING, c4.b, c4.len},
                                  {TM_CERTTYPE_SIGNING_V_TLS_CERT, c5.b, c5.len}};
    tm_certs_cell_build(&certs, items, 2);
    R->certs_len = certs.len < sizeof R->certs ? certs.len : sizeof R->certs;
    memcpy(R->certs, certs.b, R->certs_len);
    tm_buf_free(&c4);
    tm_buf_free(&c5);
    tm_buf_free(&certs);
    return R;
}

/* ---------- dir HTTP mock ---------- */

static DWORD WINAPI dir_thread(void *arg) {
    tm_mocknet *m = arg;
    while (!m->stop) {
        tm_conn cn;
        memset(&cn, 0, sizeof cn);
        cn.fd = TM_SOCK_BAD;
        if (tm_accept_nb(m->dir_listen, &cn) != 1) {
            Sleep(2);
            continue;
        }
        char req[HTTP_REQ_BUF];
        fd_set r;
        FD_ZERO(&r);
        FD_SET((SOCKET)cn.fd, &r);
        struct timeval tv = {2, 0};
        if (select(0, &r, NULL, NULL, &tv) <= 0) {
            tm_sock_close(cn.fd);
            continue;
        }
        int n = recv((SOCKET)cn.fd, req, sizeof req - 1, 0);
        if (n <= 0) {
            tm_sock_close(cn.fd);
            continue;
        }
        req[n] = 0;
        char *sp = strchr(req, ' ');
        char *path = sp ? sp + 1 : req;
        char *eop = strchr(path, ' ');
        if (eop) *eop = 0;
        const char *body = NULL;
        size_t blen = 0;
        int status = 404;
        if (!strcmp(path, TOR_DIR_CONSENSUS_MD)) {
            body = m->cons;
            blen = m->cons_len;
            status = 200;
        } else if (!strcmp(path, TOR_DIR_KEYS_ALL)) {
            body = m->keys_doc;
            blen = m->keys_len;
            status = 200;
        } else if (!strncmp(path, TOR_DIR_MICRO_PREFIX, sizeof TOR_DIR_MICRO_PREFIX - 1)) {
            /* unpadded BASE64 digests, "-"-separated:
               docs/torspec/spec/dir-spec/directory-cache-operation.md#download-md-from-auth */
            const char *q = path + sizeof TOR_DIR_MICRO_PREFIX - 1;
            tm_buf bb;
            tm_buf_init(&bb);
            while (*q) {
                const char *tok = q;
                while (*q && *q != '-')
                    q++;
                size_t tl = (size_t)(q - tok);
                if (*q == '-') q++;
                if (tl >= 43 && tl <= 44) { /* b64 of one SHA-256 digest */
                    tm_buf dg;
                    tm_buf_init(&dg);
                    if (tm_b64_dec(tok, tl, &dg) == 0 && dg.len == 32) {
                        for (int i = 0; i < MOCK_MAX_RELAYS; i++) {
                            if (m->mdl[i] && !memcmp(dg.b, m->mdd[i], 32)) {
                                if (bb.len) tm_buf_put(&bb, "\n", 1);
                                tm_buf_put(&bb, m->mds[i], m->mdl[i]);
                            }
                        }
                    }
                    tm_buf_free(&dg);
                }
            }
            if (bb.len) {
                /* single live body ptr for this thread: free the previous reply */
                static char *dyn;
                free(dyn);
                dyn = (char *)bb.b;
                tm_buf_init(&bb);
                body = dyn;
                blen = dyn ? strlen(dyn) : 0;
                status = blen ? 200 : 404;
            }
            tm_buf_free(&bb);
        }
        char hdr[256];
        int hl = snprintf(hdr, sizeof hdr,
                          "HTTP/1.0 %d %s\r\nContent-Length: %zu\r\nConnection: close\r\n\r\n",
                          status, status == 200 ? "OK" : "Not Found", blen);
        send((SOCKET)cn.fd, hdr, hl, 0);
        if (body && blen) send((SOCKET)cn.fd, body, (int)blen, 0);
        tm_sock_close(cn.fd);
    }
    return 0;
}

static DWORD WINAPI echo_thread(void *arg) {
    tm_mocknet *m = arg;
    while (!m->echo_stop) {
        fd_set r;
        FD_ZERO(&r);
        FD_SET((SOCKET)m->echo_listen, &r);
        struct timeval tv = {0, 10000};
        if (select(0, &r, NULL, NULL, &tv) <= 0) continue;
        struct sockaddr_in sa;
        int sl = sizeof sa;
        SOCKET s = accept((SOCKET)m->echo_listen, (struct sockaddr *)&sa, &sl);
        if (s == INVALID_SOCKET) continue;
        u_long nb = 0; /* blocking mode for the simple echo */
        ioctlsocket(s, FIONBIO, &nb);
        char buf[8192];
        for (;;) {
            fd_set rr;
            FD_ZERO(&rr);
            FD_SET(s, &rr);
            struct timeval tv2 = {2, 0};
            if (select(0, &rr, NULL, NULL, &tv2) <= 0) break;
            int n = recv(s, buf, sizeof buf, 0);
            if (n <= 0) break;
            int off = 0;
            while (off < n) {
                int w = send(s, buf + off, n - off, 0);
                if (w <= 0) {
                    n = -1;
                    break;
                }
                off += w;
            }
            if (n < 0) break;
        }
        closesocket(s);
    }
    return 0;
}

/* ---------- public API ---------- */

tm_mocknet *tm_mocknet_start(const tm_mockcfg *cfg) {
    tm_mocknet *m = tm_calloc(sizeof *m);
    if (!m) return NULL;
    G = m;
    m->n_relays = cfg && cfg->n_relays > 0 ? cfg->n_relays : 3;
    mocknet_build_material(&m->mm, m->n_relays);
    /* relay sockets on dynamic ports */
    for (int i = 0; i < m->n_relays; i++) {
        relay_init(&m->relays[i], i, &m->mm, 0);
    }
    /* md documents for the final ORPorts */
    for (int i = 0; i < m->n_relays; i++) {
        m->ports[i] = m->relays[i].keys->orport;
        char md[2048];
        uint8_t dg[32];
        size_t l = mocknet_microdesc(&m->mm.r[i], md, sizeof md, dg);
        m->mds[i] = tm_malloc(l + 1);
        if (!m->mds[i]) return NULL;
        memcpy(m->mds[i], md, l + 1);
        m->mdl[i] = l;
        memcpy(m->mdd[i], dg, 32);
    }
    m->cons = mocknet_consensus(&m->mm, m->mdl, m->mdd, m->ports, &m->cons_len);
    m->keys_doc = mocknet_keys_all(&m->mm, &m->keys_len);
    if (!m->cons || !m->keys_doc) {
        free(m);
        return NULL;
    }
    uint16_t dp = 0;
    m->dir_listen = tm_listen("127.0.0.1", 0, &dp);
    m->dir_port = dp;
    /* stream echo target */
    m->echo_listen = (SOCKET)tm_listen("127.0.0.1", 0, &m->echo_port);
    for (int i = 0; i < m->n_relays; i++)
        m->relays[i].thread = CreateThread(NULL, 0, relay_thread, &m->relays[i], 0, NULL);
    m->dir_thread = CreateThread(NULL, 0, dir_thread, m, 0, NULL);
    m->echo_thread = CreateThread(NULL, 0, echo_thread, m, 0, NULL);
    Sleep(50); /* grace for thread startup */
    return m;
}

void tm_mocknet_stop(tm_mocknet *m) {
    if (!m) return;
    m->stop = m->echo_stop = 1;
    for (int i = 0; i < m->n_relays; i++) {
        m->relays[i].stop = 1;
        WaitForSingleObject(m->relays[i].thread, MOCK_JOIN_MS);
        CloseHandle(m->relays[i].thread);
    }
    WaitForSingleObject(m->dir_thread, MOCK_JOIN_MS);
    CloseHandle(m->dir_thread);
    WaitForSingleObject(m->echo_thread, MOCK_JOIN_MS);
    CloseHandle(m->echo_thread);
    for (int i = 0; i < m->n_relays; i++) {
        tm_policy_free(&m->relays[i].exit_pol);
        for (int k = 0; k < MR_CHANS; k++)
            chan_free(&m->relays[i].chans[k]);
        for (int k = 0; k < MR_CIRCS; k++)
            circ_free(&m->relays[i].circs[k]);
        tm_sock_close(m->relays[i].listen);
        tm_tlsctx_free(m->relays[i].srvctx);
        if (m->relays[i].tls_der) OPENSSL_free(m->relays[i].tls_der);
    }
    for (int i = 0; i < m->n_relays; i++)
        free(m->mds[i]);
    free(m->cons);
    free(m->keys_doc);
    tm_sock_close((tm_sock)m->echo_listen);
    tm_sock_close(m->dir_listen);
    free(m);
    G = NULL;
}

uint16_t tm_mocknet_echo_port(tm_mocknet *m) {
    return m->echo_port;
}
uint16_t tm_mocknet_dir_port(tm_mocknet *m) {
    return m->dir_port;
}
const char *tm_mocknet_dir_ip(tm_mocknet *m) {
    (void)m;
    return "127.0.0.1";
}
