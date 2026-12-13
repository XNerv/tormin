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
#include "mocknet.h"
#include "../../sources/tormin/protocol/tor-spec/channel.h"
#include "../../sources/tormin/protocol/tor-spec/circuit.h"
#include "../../sources/tormin/protocol/tor-spec/relaymsg.h"
#include "../../sources/tormin/protocol/dir-spec/policy.h"
#include "../../sources/tormin/protocol/tor-spec/ntor.h"
#include "../../sources/tormin/protocol/tor-spec/cert.h"
#include "../../sources/tormin/protocol/tor-spec/crypto.h"
#include "../../sources/tormin/protocol/common/util.h"
#include "../../sources/tormin/protocol/common/net.h"
#include "../../sources/tormin/protocol/tor-spec/tls.h"
#include "../../sources/tormin/protocol/common/proto.h"
#include "../../sources/tormin/protocol/rend-spec/rend.h"
#include "mocknet_backend.h"

#define MR_CHANS 32
#define MR_CIRCS 48
#define MR_STREAMS 96
#define MOCK_HS_SLOTS 4
/* the accept ceiling for a served descriptor is the protocol's own 50k
 * (docs/torspec/spec/rend-spec/hsdesc-outer.md:82-83); the buffer is one block
 * bigger so a test can also prove the client refuses anything larger */
#define MOCK_HS_DESC_BUF (TM_HS_DESC_MAX + 1024)

typedef struct m_relay m_relay;

typedef struct
{
    int       used;
    tm_conn   con;
    tm_tls *  tls;
    tm_chan * ch;
    int       open, is_server;
} mchan;

typedef struct
{
    int          used;
    m_relay *    home;
    mchan *      up;
    uint32_t     up_cid;
    tm_circuit * self;
    mchan *      down;
    uint32_t     down_cid;
    int          pending_ext; /* waiting for CREATED2 */
    uint32_t
        in_data; /* flow-control: docs/torspec/spec/tor-spec/flow-control.md */
    tm_ntor_cstate ext_cs;
    int            ext_cs_valid;
} mcirc;

typedef struct
{
    int      used;
    mcirc *  circ;
    uint16_t sid;
    SOCKET   sock;
} mstream;

struct m_relay
{
    int idx;
    int is_hsdir; /* this relay plays the HSDir role (cfg.hsdir designates it)
                   */
    mocknet_material * mm;
    mock_relay_keys *  keys;
    tm_tlsctx *        srvctx;
    uint8_t *          tls_der;
    size_t             tls_len;
    uint8_t            certs[8192];
    size_t             certs_len;
    tm_sock            listen;
    mchan              chans[MR_CHANS];
    mcirc              circs[MR_CIRCS];
    mstream            streams[MR_STREAMS];
    tm_policy exit_pol; /* its own summary + an explicit accept for local test
                           services */
    /* raw wire captures for the byte-exact integration asserts (ADR-009
     * per-field tests; ADR-011 guess-then-learn): written by the relay
     * thread, read by the test only after a client call has returned */
    uint8_t      last_begin[300];
    size_t       last_begin_len;
    uint8_t      last_end[16];
    size_t       last_end_len;
    int          exit_denies; /* REASON_EXITPOLICY answers sent (ADR-011) */
    HANDLE       thread;
    volatile int stop;
};

struct tm_mocknet
{
    mocknet_material mm;
    m_relay          relays[MOCK_MAX_RELAYS];
    int              n_relays;
    int    hsdir; /* 1-based index of the relay with the HSDir role, 0 = none */
    char * cons, *keys_doc;
    size_t cons_len, keys_len;
    char * mds[MOCK_MAX_RELAYS];
    size_t mdl[MOCK_MAX_RELAYS];
    uint8_t      mdd[MOCK_MAX_RELAYS][32];
    uint16_t     ports[MOCK_MAX_RELAYS];
    tm_sock      dir_listen;
    uint16_t     dir_port;
    HANDLE       dir_thread;
    volatile int stop;
    /* the mock HSDir: its own directory listener, the descriptor it serves and
     * the counters a test asserts on to prove the bytes came off the wire */
    tm_sock      hs_listen;
    uint16_t     hs_port;
    HANDLE       hs_thread;
    volatile int hs_stop;
    /* descriptor table: fixed buffers written before `ready` is published, so a
     * request in flight never sees a half-installed document and the mock never
     * frees while its directory thread is reading */
    struct mock_hs_slot
    {
        uint8_t      blinded[32]; /* the z this slot answers for */
        int          bound;       /* 0 = wildcard: answer for every z */
        uint8_t *    buf;         /* MOCK_HS_DESC_BUF bytes */
        size_t       len;
        volatile int ready;
    } hs_slots[MOCK_HS_SLOTS];
    volatile long hs_requests;
    SOCKET        echo_listen;
    uint16_t      echo_port;
    HANDLE        echo_thread;
    volatile int  echo_stop;
};

static tm_mocknet * G;

/* ---------- channel/circuit helpers ---------- */

static mchan *
chan_alloc (m_relay * R)
{
    for (int i = 0; i < MR_CHANS; i++)
        if (!R->chans[i].used)
        {
            memset(&R->chans[i], 0, sizeof(mchan));
            R->chans[i].used = 1;
            return &R->chans[i];
        }
    return NULL;
}
static void
chan_free (mchan * m)
{
    if (!m || !m->used)
        return;
    if (m->ch)
        tm_chan_free(m->ch);
    m->ch  = NULL;
    m->tls = NULL;
    if (m->con.fd != 0 && m->con.fd != TM_SOCK_BAD)
        tm_sock_close(m->con.fd);
    m->con.fd = TM_SOCK_BAD;
    m->used   = 0;
}
static mcirc *
circ_alloc (m_relay * R)
{
    for (int i = 0; i < MR_CIRCS; i++)
        if (!R->circs[i].used)
        {
            memset(&R->circs[i], 0, sizeof(mcirc));
            R->circs[i].used = 1;
            R->circs[i].home = R;
            return &R->circs[i];
        }
    return NULL;
}
static void
circ_free (mcirc * K)
{
    if (!K || !K->used)
        return;
    if (K->self)
        tm_circuit_free(K->self);
    K->used = 0;
}

static mcirc *
circ_find (m_relay * R, mchan * ch, uint32_t cid)
{
    for (int i = 0; i < MR_CIRCS; i++)
        if (R->circs[i].used && R->circs[i].up == ch &&
            R->circs[i].up_cid == cid)
            return &R->circs[i];
    return NULL;
}
static mcirc *
circ_find_down (m_relay * R, mchan * ch, uint32_t cid)
{
    for (int i = 0; i < MR_CIRCS; i++)
        if (R->circs[i].used && R->circs[i].down == ch &&
            R->circs[i].down_cid == cid)
            return &R->circs[i];
    return NULL;
}

/* target relay port by ed (mesh topology comes from the key material) */
static m_relay *
relay_by_ed (const uint8_t ed[32])
{
    for (int i = 0; i < G->n_relays; i++)
        if (!memcmp(G->relays[i].keys->id_pub, ed, 32))
            return &G->relays[i];
    return NULL;
}

/* ---------- send up / send down ---------- */

static int
send_back_up (mcirc * K, uint8_t cmd, uint16_t sid, const void * data,
              size_t dl, int originated)
{
    uint8_t body[TM_RELAY_BODY_LEN];
    tm_buf  b;
    tm_buf_init(&b);
    if (tm_relay_encode(&b, cmd, sid, data, dl))
    {
        tm_buf_free(&b);
        return -1;
    }
    memcpy(body, b.bytes, TM_RELAY_BODY_LEN);
    tm_buf_free(&b);
    if (tm_circuit_relay_send_back(K->self, body, sizeof body, originated))
        return -1;
    return tm_chan_send_cell(K->up->ch, K->up_cid, TM_CMD_RELAY, body,
                             sizeof body);
}

static int
send_down (mcirc * K, int cmd_cell, const uint8_t * body, size_t len)
{
    if (!K->down || !K->down->ch)
        return -1;
    return tm_chan_send_cell(K->down->ch, K->down_cid, cmd_cell, body, len);
}

/* ---------- EXTEND2 (relay acts as client of the next hop) ---------- */

static tm_tlsctx *
mock_cli_ctx (void)
{
    static tm_tlsctx * x;
    if (!x)
        x = tm_tls_client_ctx(); /* one ctx per process (test asset) */
    return x;
}

static mchan *
chan_to (m_relay * R, const char * ip, uint16_t port, const uint8_t ed[32])
{
    mchan * m = chan_alloc(R);
    if (!m)
        return NULL;
    tm_conn cn;
    if (tm_conn_connect_nb(&cn, ip, port) < 0)
    {
        chan_free(m);
        return NULL;
    }
    int64_t t0 = tm_mono_ms();
    while (tm_conn_connect_poll(&cn) == 0)
    {
        if (tm_mono_ms() - t0 > 5000)
        {
            chan_free(m);
            return NULL;
        } /* connect */
        tm_sock_pending_data(cn.fd, 10);
    }
    if (tm_conn_connect_poll(&cn) < 0)
    {
        chan_free(m);
        return NULL;
    }
    m->con = cn;
    m->tls = tm_tls_new(mock_cli_ctx(), cn.fd, 0, NULL);
    m->ch  = tm_chan_new_client(m->tls, ed);
    if (!m->ch)
    {
        chan_free(m);
        return NULL;
    }
    uint32_t ipbe = 0;
    if (!tm_ip4_parse(ip, &ipbe))
        tm_chan_set_peer_ipv4(m->ch, ipbe);
    m->is_server = 0;
    return m;
}

/* EXTEND2 body -> parse LS + hdata; open channel to target; send CREATE2
   docs/torspec/spec/tor-spec/create-created-cells.md#EXTEND */
static int
do_extend (mcirc * K, const uint8_t * d, size_t dl)
{
    m_relay * R = K->home;
    if (dl < 1)
        return -1;
    int             nspec       = d[0];
    const uint8_t * p           = d + 1;
    uint16_t        port        = 0;
    uint8_t         ed[32]      = {0};
    uint8_t         rsa_dig[20] = {0};
    char            ip[64]      = "127.0.0.1";
    for (int i = 0; i < nspec; i++)
    {
        if (p + 2 > d + dl)
            return -1; /* LS header bound */
        uint8_t lt = p[0];
        size_t  ll = p[1];
        p += 2;
        if (p + ll > d + dl)
            return -1; /* LS payload bound */
        if (lt == TOR_LS_IPV4 && ll == 6)
        {
            uint32_t a;
            memcpy(&a, p, 4);
            snprintf(ip, sizeof ip, "%u.%u.%u.%u", p[0], p[1], p[2], p[3]);
            (void) a;
            port = (uint16_t) ((p[4] << 8) | p[5]);
        }
        else if (lt == TOR_LS_DIGEST && ll == 20)
            memcpy(rsa_dig, p, TM_SHA1_LEN);
        else if (lt == TOR_LS_ED25519 && ll == 32)
            memcpy(ed, p, TM_ED_PUB_LEN);
        p += ll;
    }
    if (p + 4 > d + dl)
        return -1;
    uint16_t htype = (uint16_t) ((p[0] << 8) | p[1]);
    p += 2;
    size_t hlen = (size_t) ((p[0] << 8) | p[1]);
    p += 2;
    if ((size_t) (p - d) + hlen > dl)
        return -1;
    const uint8_t * hdata = p;

    m_relay * T = relay_by_ed(ed);
    if (!T)
        return -1; /* we only know mesh members */
    K->down = chan_to(R, ip, port, ed);
    if (!K->down)
        return -1;
    /* wait for the downstream channel handshake (blocking: mock) */
    int64_t t0 = tm_mono_ms();
    while (tm_chan_state(K->down->ch) != TM_CH_OPEN &&
           tm_mono_ms() - t0 < 15000)
    { /* budget */
        tm_chan_pump(K->down->ch);
        tm_sock_pending_data(tm_chan_fd(K->down->ch), 5); /* tight local poll */
    }
    if (tm_chan_state(K->down->ch) != TM_CH_OPEN)
    {
        chan_free(K->down);
        K->down = NULL;
        return -1;
    }
    K->down_cid    = tm_chan_new_circid(K->down->ch);
    K->pending_ext = 1;
    /* ntor client state kept only for transport symmetry */
    (void) htype;
    (void) rsa_dig;
    /* CREATE2 with the ORIGINAL HTYPE|HLEN|HDATA (pure transport):
       docs/torspec/spec/tor-spec/creating-circuits.md */
    uint8_t cb[600]; /* HTYPE|HLEN + up to one full cell of hdata */
    size_t  off = (size_t) (hdata - d) - 4;
    if (hlen + 4 > sizeof cb)
        return -1;
    memcpy(cb, d + off, hlen + 4);
    tm_chan_send_cell(K->down->ch, K->down_cid, TM_CMD_CREATE2, cb, hlen + 4);
    return 0;
}

/* ---------- recognized relay cell processing ---------- */

static mstream *
stream_find (m_relay * R, mcirc * K, uint16_t sid)
{
    for (int i = 0; i < MR_STREAMS; i++)
        if (R->streams[i].used && R->streams[i].circ == K &&
            R->streams[i].sid == sid)
            return &R->streams[i];
    return NULL;
}
static mstream *
stream_alloc (m_relay * R, mcirc * K, uint16_t sid)
{
    for (int i = 0; i < MR_STREAMS; i++)
        if (!R->streams[i].used)
        {
            R->streams[i].used = 1;
            R->streams[i].circ = K;
            R->streams[i].sid  = sid;
            R->streams[i].sock = INVALID_SOCKET;
            return &R->streams[i];
        }
    return NULL;
}

static int
handle_relay_recognized (mcirc * K, const uint8_t * body)
{
    m_relay *       R = K->home;
    uint8_t         cmd;
    uint16_t        sid;
    const uint8_t * d;
    size_t          dl;
    int             rec;
    if (tm_relay_decode(body, TM_RELAY_BODY_LEN, &cmd, &sid, &d, &dl, &rec))
        return -1;
    switch (cmd)
    {
        case TM_RELAY_EXTEND2:
            return do_extend(K, d, dl);
        case TM_RELAY_BEGIN_DIR:
        {
            /* A directory stream is answered by the FINAL hop out of its own
             * directory cache, with no address in the body at all
             * (docs/torspec/spec/tor-spec/opening-streams.md#opening-a-directory-stream);
             * a relay without the role closes it with REASON_NOTDIRECTORY
             * (docs/torspec/spec/tor-spec/closing-streams.md#reason-codes). The
             * request/response itself is served by the mock's directory
             * listener, which the relay talks to exactly as a client would. */
            if (!R->is_hsdir || G->hs_port == 0)
            {
                uint8_t rsn = TM_END_REASON_NOTDIRECTORY;
                send_back_up(K, TM_RELAY_END, sid, &rsn, 1, 1);
                return 0;
            }
            mstream * st = stream_alloc(R, K, sid);
            if (!st)
                return -1;
            /* connected before CONNECTED is answered, so the GET that follows
             * in the very next DATA cell cannot race the socket */
            tm_conn cc;
            memset(&cc, 0, sizeof cc);
            cc.fd = TM_SOCK_BAD;
            if (tm_conn_connect_nb(&cc, "127.0.0.1", G->hs_port) < 0)
            {
                uint8_t rsn = TM_END_REASON_CONNECTREFUSED;
                send_back_up(K, TM_RELAY_END, sid, &rsn, 1, 1);
                st->used = 0;
                return 0;
            }
            while (tm_conn_connect_poll(&cc) == 0)
                tm_sock_pending_data(cc.fd, 5);
            if (tm_conn_connect_poll(&cc) < 0)
            {
                uint8_t rsn = TM_END_REASON_CONNECTREFUSED;
                send_back_up(K, TM_RELAY_END, sid, &rsn, 1, 1);
                if (cc.fd != TM_SOCK_BAD)
                    tm_sock_close(cc.fd);
                st->used = 0;
                return 0;
            }
            st->sock = cc.fd;
            /* a directory CONNECTED carries an EMPTY body and the client MUST
             * ignore whatever it gets
             * (docs/torspec/spec/tor-spec/opening-streams.md#opening-a-directory-stream:164-167)
             */
            {
                uint8_t none = 0;
                send_back_up(K, TM_RELAY_CONNECTED, sid, &none, 0, 1);
            }
            return 0;
        }
        case TM_RELAY_BEGIN:
        {
            /* body = "ADDR:PORT" NUL-terminated (+ optional FLAGS):
               docs/torspec/spec/tor-spec/opening-streams.md#opening */
            char   host[256] = {0};
            size_t n         = 0;
            memcpy(R->last_begin, d,
                   dl < sizeof R->last_begin ? dl : sizeof R->last_begin);
            R->last_begin_len = dl; /* byte-exact copy for the ADR-009 asserts
                                     */
            while (n < dl && d[n] && n < 250)
            {
                host[n] = (char) d[n];
                n++;
            }
            if (!n || n >= dl)
                return -1; /* no NUL inside dl -> malformed */
            char * colon = strrchr(host, ':');
            if (!colon)
                return -1;
            *colon         = 0;
            uint16_t  port = (uint16_t) atoi(colon + 1);
            mstream * st   = stream_alloc(R, K, sid);
            if (!st)
                return -1;
            struct sockaddr_in sa;
            memset(&sa, 0, sizeof sa);
            sa.sin_family      = AF_INET;
            sa.sin_port        = htons(port);
            sa.sin_addr.s_addr = inet_addr(host);
            if (sa.sin_addr.s_addr == INADDR_NONE)
            {
                struct hostent * he = gethostbyname(host);
                if (!he)
                {
                    uint8_t rsn = TM_END_REASON_RESOLVEFAILED;
                    send_back_up(K, TM_RELAY_END, sid, &rsn, 1, 1);
                    return 0;
                }
                memcpy(&sa.sin_addr, he->h_addr, 4);
            }
            /* exits enforce their own policy and answer REASON_EXITPOLICY
             * (docs/torspec/spec/tor-spec/opening-streams.md#opening-streams,
             * closing-streams reason table) */
            if (!tm_policy_allow4(&R->exit_pol, ntohl(sa.sin_addr.s_addr),
                                  port))
            {
                uint8_t rsn = TM_END_REASON_EXITPOLICY;
                R->exit_denies++; /* the ADR-011 learn-path counter */
                send_back_up(K, TM_RELAY_END, sid, &rsn, 1, 1);
                st->used = 0;
                return 0;
            }
            st->sock  = socket(AF_INET, SOCK_STREAM, 0);
            u_long nb = 1;
            ioctlsocket(st->sock, FIONBIO, &nb);
            connect(st->sock, (struct sockaddr *) &sa, sizeof sa);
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
        case TM_RELAY_DATA:
        {
            mstream * st = stream_find(R, K, sid);
            if (st && st->sock != INVALID_SOCKET)
            {
                size_t off = 0;
                while (off < dl)
                {
                    int w = send(st->sock, (const char *) d + off,
                                 (int) (dl - off), 0);
                    if (w <= 0)
                        break;
                    off += (size_t) w;
                }
            }
            return 0;
        }
        case TM_RELAY_END:
        {
            mstream * st = stream_find(R, K, sid);
            memcpy(R->last_end, d,
                   dl < sizeof R->last_end ? dl : sizeof R->last_end);
            R->last_end_len = dl; /* closing-streams.md: single reason byte
                                   * (ADR-009 assert) */
            if (st)
            {
                if (st->sock != INVALID_SOCKET)
                    closesocket(st->sock);
                st->used = 0;
            }
            return 0;
        }
        case TM_RELAY_RESOLVE:
        {
            /* NUL-terminated hostname; answer = Type|Len|Value|TTL(4) list:
               docs/torspec/spec/tor-spec/remote-hostname-lookup.md */
            char   host[256] = {0};
            size_t n         = 0;
            while (n < dl && d[n] && n < 250)
            {
                host[n] = (char) d[n];
                n++;
            }
            if (!n || n >= dl)
                return -1;
            struct hostent * he = gethostbyname(host);
            uint8_t          rep[32];
            /* the answer list carries a synthetic IPv6 record (type 0x06,
             * len 16, TTL 5) BEFORE the IPv4 one: the client's walk of
             * Type|Len|Value|TTL must skip it (remote-hostname-lookup.md;
             * ADR-009 per-field coverage) */
            if (he && he->h_addrtype == AF_INET)
            {
                rep[0] = TM_RES_TYPE_IPV6;
                rep[1] = 16;
                memset(rep + 2, 0, 16);
                rep[18] = 0;
                rep[19] = 0;
                rep[20] = 0;
                rep[21] = 5; /* TTL 5 */
                rep[22] = TM_RES_TYPE_IPV4;
                rep[23] = 4; /* A record, len 4 */
                memcpy(rep + 24, he->h_addr, 4);
                rep[28] = 0;
                rep[29] = 0;
                rep[30] = 0;
                rep[31] = 5; /* TTL 5 */
                send_back_up(K, TM_RELAY_RESOLVED, sid, rep, 32, 1);
            }
            else
            {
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

static void
deliver_channel (m_relay * R, mchan * m)
{
    tm_cell cell;
    int     r;
    while (m->ch && tm_chan_state(m->ch) == TM_CH_OPEN &&
           (r = tm_chan_next_cell(m->ch, &cell)) == 1)
    {
        if (cell.cmd == TM_CMD_CREATE2)
        {
            /* new circuit (originator = client or upstream relay) */
            const uint8_t * h = cell.body.bytes;
            uint16_t        ht =
                cell.body.len >= 2 ? (uint16_t) ((h[0] << 8) | h[1]) : 0;
            if (cell.body.len >= 4 &&
                (ht == TOR_HTYPE_NTOR || ht == TOR_HTYPE_NTOR_V3))
            {
                size_t hl = (size_t) ((h[2] << 8) | h[3]);
                if (cell.body.len >= 4 + hl)
                {
                    mcirc * K = circ_alloc(R);
                    uint8_t keys[TM_NTOR_KEYS_LEN];
                    tm_buf  rep;
                    tm_buf_init(&rep);
                    mock_relay_keys * kk = R->keys;
                    tm_ntor_keys      onion;
                    memcpy(onion.priv, kk->onion_priv, 32);
                    memcpy(onion.pub, kk->onion_pub, 32);
                    int hrc =
                        ht == TOR_HTYPE_NTOR_V3
                            ? tm_ntor3_server_handle(&onion, kk->id_pub, h + 4,
                                                     hl, &rep, keys)
                            : tm_ntor_server_handle(&onion, kk->rsa_digest,
                                                    h + 4, hl, &rep, keys);
                    if (K && hrc == 0)
                    {
                        K->up     = m;
                        K->up_cid = cell.circid;
                        K->self   = tm_circuit_new_relay_side(keys);
                        tm_buf out;
                        tm_buf_init(&out);
                        tm_buf_put_be(&out, rep.len, 2);
                        tm_buf_put(&out, rep.bytes, rep.len);
                        int xr = tm_chan_send_cell(m->ch, cell.circid,
                                                   TM_CMD_CREATED2, out.bytes,
                                                   out.len);
                        tm_buf_free(&out);
                    }
                    else
                    {
                        /* docs/torspec/spec/tor-spec/create-created-cells.md:
                         * a relay that cannot complete the handshake
                         * replies DESTROY (not silence) */
                        if (K)
                            circ_free(K);
                        /* reason NONE:
                           docs/torspec/spec/tor-spec/tearing-down-circuits.md
                         */
                        uint8_t rz = 0; /* reason NONE */
                        tm_chan_send_cell(m->ch, cell.circid, TM_CMD_DESTROY,
                                          &rz, 1);
                    }
                    tm_buf_free(&rep);
                }
            }
        }
        else if (cell.cmd == TM_CMD_CREATED2)
        {
            /* answer to a pending EXTEND2 somewhere in the mesh */
            for (int i = 0; i < MR_CIRCS; i++)
            {
                mcirc * K = &R->circs[i];
                if (K->used && K->pending_ext && K->down == m &&
                    K->down_cid == cell.circid)
                {
                    K->pending_ext = 0;
                    size_t hl2     = cell.body.len >= 2
                                         ? (size_t) ((cell.body.bytes[0] << 8) |
                                                 cell.body.bytes[1])
                                         : 0;
                    int    er      = -1;
                    if (2 + hl2 <= cell.body.len)
                        er = send_back_up(K, TM_RELAY_EXTENDED2, 0,
                                          cell.body.bytes, 2 + hl2, 1);
                    break;
                }
            }
        }
        else if (cell.cmd == TM_CMD_RELAY || cell.cmd == TM_CMD_RELAY_EARLY)
        {
            mcirc * K = circ_find(R, m, cell.circid);
            if (!K)
                K = circ_find_down(R, m, cell.circid);
            /* unknown circuit: drop;
               docs/torspec/spec/tor-spec/routing-relay-cells.md */
            if (!K)
            { /* unknown circuit: drop */
            }
            else if (K->up == m)
            {
                /* cell coming from above (client side) */
                uint8_t buf[TM_RELAY_BODY_LEN], plain[TM_RELAY_BODY_LEN];
                memcpy(buf, cell.body.bytes, TM_RELAY_BODY_LEN);
                int rec = 0;
                int rr  = tm_circuit_relay_recv_fwd(
                    K->self, buf, TM_RELAY_BODY_LEN, plain, &rec);
                if (rr == 1 && rec)
                {
                    handle_relay_recognized(K, plain);
                }
                else if (rr == 0)
                {
                    /* pass-through down (already without our layer) */
                    if (K->down && K->down->ch &&
                        tm_chan_state(K->down->ch) == TM_CH_OPEN)
                        send_down(K, TM_CMD_RELAY, buf, TM_RELAY_BODY_LEN);
                }
            }
            else
            {
                /* from below: cipher our Kb layer (digest untouched, the
                 * originator stamped it), then re-forward up
                 * docs/torspec/spec/tor-spec/routing-relay-cells.md */
                uint8_t buf[TM_RELAY_BODY_LEN];
                memcpy(buf, cell.body.bytes, TM_RELAY_BODY_LEN);
                if (tm_circuit_relay_send_back(K->self, buf, TM_RELAY_BODY_LEN,
                                               0) == 0)
                    tm_chan_send_cell(K->up->ch, K->up_cid, TM_CMD_RELAY, buf,
                                      TM_RELAY_BODY_LEN);
            }
        }
        else if (cell.cmd == TM_CMD_DESTROY)
        {
            mcirc * K = circ_find(R, m, cell.circid);
            if (K)
            {
                if (K->down)
                    chan_free(K->down);
                circ_free(K);
            }
        }
        tm_cell_free(&cell);
    }
}

static void
pump_channel (m_relay * R, mchan * m)
{
    if (!m->ch)
        return;
    int st = tm_chan_pump(m->ch);
    if (st == TM_CH_ERR)
    {
        chan_free(m);
        return;
    }
    if (tm_chan_state(m->ch) == TM_CH_OPEN)
    {
        m->open = 1;
        deliver_channel(R, m);
    }
}

/* ---------- stream sockets (exit) ---------- */

static void
pump_streams (m_relay * R)
{
    for (int i = 0; i < MR_STREAMS; i++)
    {
        mstream * st = &R->streams[i];
        if (!st->used || st->sock == INVALID_SOCKET)
            continue;
        fd_set r;
        FD_ZERO(&r);
        FD_SET(st->sock, &r);
        struct timeval tv = {0, 0};
        if (select(0, &r, NULL, NULL, &tv) > 0)
        {
            uint8_t buf[495]; /* fits one DATA cell */
            int     n = recv(st->sock, (char *) buf, sizeof buf, 0);
            if (n > 0)
            {
                send_back_up(st->circ, TM_RELAY_DATA, st->sid, buf, (size_t) n,
                             1);
            }
            else
            {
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

/* ---------- the HSDir directory answer -------------------------------
 * GET /tor/hs/3/<z> with z the base64 of the blinded public key the service
 * was elected to
 * (docs/torspec/spec/rend-spec/deriving-keys.md:429-437,
 * general-use-http-urls.md). Anything else, and any z the mock does not hold a
 * descriptor for, is a 404: exactly what moves a client on to the next
 * directory (dir-spec/client-operation.md#download-ns). */
static int
hs_lookup (tm_mocknet * m, const char * path, const uint8_t ** body,
           size_t * blen)
{
    if (strncmp(path, TOR_DIR_HS3_PREFIX, sizeof TOR_DIR_HS3_PREFIX - 1))
        return 404;
    const char * z = path + sizeof TOR_DIR_HS3_PREFIX - 1;
    uint8_t      key[32];
    int          have_key = 0;
    tm_buf       k;
    tm_buf_init(&k);
    if (tm_b64_dec(z, strlen(z), &k) == 0 && k.len == 32)
    {
        memcpy(key, k.bytes, 32);
        have_key = 1;
    }
    tm_buf_free(&k);
    /* a bound slot first: the mock then behaves like a directory that holds the
     * descriptor for exactly one blinded key, which is what makes a wrong
     * blinded computation a 404 rather than a silent success */
    for (int i = 0; i < MOCK_HS_SLOTS; i++)
    {
        struct mock_hs_slot * s = &m->hs_slots[i];
        if (!s->ready || !s->bound || !have_key || memcmp(s->blinded, key, 32))
            continue;
        *body = s->buf;
        *blen = s->len;
        return 200;
    }
    for (int i = 0; i < MOCK_HS_SLOTS; i++)
    {
        struct mock_hs_slot * s = &m->hs_slots[i];
        if (!s->ready || s->bound)
            continue;
        *body = s->buf;
        *blen = s->len;
        return 200;
    }
    return 404;
}

static DWORD WINAPI
hsdir_thread (void * arg)
{
    tm_mocknet * m = arg;
    while (!m->hs_stop)
    {
        tm_conn cn;
        memset(&cn, 0, sizeof cn);
        cn.fd = TM_SOCK_BAD;
        if (tm_accept_nb(m->hs_listen, &cn) != 1)
        {
            Sleep(2);
            continue;
        }
        fd_set r;
        FD_ZERO(&r);
        FD_SET((SOCKET) cn.fd, &r);
        struct timeval tv = {2, 0};
        if (select(0, &r, NULL, NULL, &tv) <= 0)
        {
            tm_sock_close(cn.fd);
            continue;
        }
        char req[HTTP_REQ_BUF];
        int  n = recv((SOCKET) cn.fd, req, sizeof req - 1, 0);
        if (n <= 0)
        {
            tm_sock_close(cn.fd);
            continue;
        }
        req[n]      = 0;
        char * sp   = strchr(req, ' ');
        char * path = sp ? sp + 1 : req;
        char * eop  = strchr(path, ' ');
        if (eop)
            *eop = 0;
        const uint8_t * body = NULL;
        size_t          blen = 0;
        InterlockedIncrement(&m->hs_requests);
        int  status = hs_lookup(m, path, &body, &blen);
        char hdr[256];
        int  hl = snprintf(hdr, sizeof hdr,
                           "HTTP/1.0 %d %s\r\nContent-Length: "
                            "%zu\r\nConnection: close\r\n\r\n",
                           status, status == 200 ? "OK" : "Not Found", blen);
        send((SOCKET) cn.fd, hdr, hl, 0);
        /* a descriptor is far bigger than the loopback send buffer: ship it all
         */
        size_t off = 0;
        while (body && off < blen)
        {
            int w = send((SOCKET) cn.fd, (const char *) body + off,
                         (int) (blen - off), 0);
            if (w <= 0)
                break;
            off += (size_t) w;
        }
        tm_sock_close(cn.fd);
    }
    return 0;
}

/* ---------- thread relay ---------- */

static mchan *
accept_chans (m_relay * R)
{
    tm_conn cn;
    memset(&cn, 0, sizeof cn);
    cn.fd = TM_SOCK_BAD;
    int a = tm_accept_nb(R->listen, &cn);
    if (a != 1)
        return NULL;
    mchan * m = chan_alloc(R);
    if (!m)
    {
        tm_sock_close(cn.fd);
        return NULL;
    }
    m->con = cn;
    m->tls = tm_tls_new(R->srvctx, cn.fd, 1, NULL);
    m->ch  = tm_chan_new_responder(m->tls, R->certs, R->certs_len);
    /* NETINFO other_addr: the peer address (mesh runs on loopback)
       docs/torspec/spec/tor-spec/negotiating-channels.md#NETINFO-cells;
       in_addr-style value, same convention as tm_ip4_parse (ADR-001) */
    {
        uint32_t self_ip4 = 0;
        tm_ip4_parse("127.0.0.1", &self_ip4);
        tm_chan_set_peer_ipv4(m->ch, self_ip4);
    }
    m->is_server = 1;
    return m;
}

static DWORD WINAPI
relay_thread (void * arg)
{
    m_relay * R = arg;
    while (!R->stop)
    {
        fd_set rf;
        FD_ZERO(&rf);
        int    maxfd = 0;
        SOCKET ls    = (SOCKET) R->listen;
        FD_SET(ls, &rf);
        if ((int) ls > maxfd)
            maxfd = (int) ls;
        for (int i = 0; i < MR_CHANS; i++)
            if (R->chans[i].used && R->chans[i].con.fd)
            {
                FD_SET((SOCKET) R->chans[i].con.fd, &rf);
                if ((int) R->chans[i].con.fd > maxfd)
                    maxfd = (int) R->chans[i].con.fd;
            }
        struct timeval tv = {0, 5000}; /* 5 ms poll slice */
        select(maxfd + 1, &rf, NULL, NULL, &tv);
        accept_chans(R);
        for (int i = 0; i < MR_CHANS; i++)
            if (R->chans[i].used)
                pump_channel(R, &R->chans[i]);
        pump_streams(R);
    }
    return 0;
}

static m_relay *
relay_init (m_relay * R, int idx, mocknet_material * mm, uint16_t port)
{
    memset(R, 0, sizeof *R);
    R->idx  = idx;
    R->mm   = mm;
    R->keys = &mm->r[idx];
    tm_policy_init(&R->exit_pol);
    /* mirror the published summary, plus relay-"config" acceptance of the
     * loopback echo this mock hosts (a real operator sets such rules).
     * The explicit reject of 8.8.8.8:53 exercises ADR-011's learn path:
     * the md summary lists 53 (the client's guess passes), the ordered
     * descriptor-form rules deny anyway (server-descriptor-format.md#item:
     * accept - first match wins) -> REASON_EXITPOLICY round trip. */
    tm_policy_add(&R->exit_pol, 0, "8.8.8.8:53");
    tm_policy_add(&R->exit_pol, 1, "127.0.0.1:1-65535");
    tm_policy_add(&R->exit_pol, 1, MOCK_MD_ACCEPT);
    uint16_t gotp   = 0;
    R->listen       = tm_listen("127.0.0.1", port, &gotp);
    R->keys->orport = gotp ? gotp : port;
    R->srvctx       = tm_tls_server_ctx_selfsigned(&R->tls_der, &R->tls_len);
    /* certificate chain: identity->signing, signing->TLS-cert hash
       (cert types 4/5:
       docs/torspec/spec/tor-spec/negotiating-channels.md#CERTS-cells and
       docs/torspec/spec/cert-spec.md#list-cert-types) */
    uint8_t thash[32];
    tm_sha256(R->tls_der, R->tls_len, thash);
    tm_buf c4, c5, certs;
    tm_buf_init(&c4);
    tm_buf_init(&c5);
    tm_buf_init(&certs);
    tm_torcert_build(&c4, TM_CERTTYPE_IDENTITY_V_SIGNING, TM_KEYTYPE_ED25519,
                     R->keys->sg_pub, 0xFFFFFF00u /* far-future expiry h */, 1,
                     R->keys->id_pub, R->keys->id_seed, R->keys->id_pub);
    tm_torcert_build(&c5, TM_CERTTYPE_SIGNING_V_TLS_CERT,
                     TM_KEYTYPE_SHA256_X509, thash, 0xFFFFFF00u, 0, NULL,
                     R->keys->sg_seed, R->keys->sg_pub);
    tm_cert_wire_item items[2] = {
        {TM_CERTTYPE_IDENTITY_V_SIGNING, c4.bytes, c4.len},
        {TM_CERTTYPE_SIGNING_V_TLS_CERT, c5.bytes, c5.len}};
    tm_certs_cell_build(&certs, items, 2);
    R->certs_len = certs.len < sizeof R->certs ? certs.len : sizeof R->certs;
    memcpy(R->certs, certs.bytes, R->certs_len);
    tm_buf_free(&c4);
    tm_buf_free(&c5);
    tm_buf_free(&certs);
    return R;
}

/* ---------- dir HTTP mock ---------- */

static DWORD WINAPI
dir_thread (void * arg)
{
    tm_mocknet * m = arg;
    while (!m->stop)
    {
        tm_conn cn;
        memset(&cn, 0, sizeof cn);
        cn.fd = TM_SOCK_BAD;
        if (tm_accept_nb(m->dir_listen, &cn) != 1)
        {
            Sleep(2);
            continue;
        }
        char   req[HTTP_REQ_BUF];
        fd_set r;
        FD_ZERO(&r);
        FD_SET((SOCKET) cn.fd, &r);
        struct timeval tv = {2, 0};
        if (select(0, &r, NULL, NULL, &tv) <= 0)
        {
            tm_sock_close(cn.fd);
            continue;
        }
        int n = recv((SOCKET) cn.fd, req, sizeof req - 1, 0);
        if (n <= 0)
        {
            tm_sock_close(cn.fd);
            continue;
        }
        req[n]      = 0;
        char * sp   = strchr(req, ' ');
        char * path = sp ? sp + 1 : req;
        char * eop  = strchr(path, ' ');
        if (eop)
            *eop = 0;
        const char * body   = NULL;
        size_t       blen   = 0;
        int          status = 404;
        if (!strcmp(path, TOR_DIR_CONSENSUS_MD))
        {
            body   = m->cons;
            blen   = m->cons_len;
            status = 200;
        }
        else if (!strcmp(path, TOR_DIR_KEYS_ALL))
        {
            body   = m->keys_doc;
            blen   = m->keys_len;
            status = 200;
        }
        else if (!strncmp(path, TOR_DIR_MICRO_PREFIX,
                          sizeof TOR_DIR_MICRO_PREFIX - 1))
        {
            /* unpadded BASE64 digests, "-"-separated:
               docs/torspec/spec/dir-spec/directory-cache-operation.md#download-md-from-auth
             */
            const char * q = path + sizeof TOR_DIR_MICRO_PREFIX - 1;
            tm_buf       bb;
            tm_buf_init(&bb);
            while (*q)
            {
                const char * tok = q;
                while (*q && *q != '-')
                    q++;
                size_t tl = (size_t) (q - tok);
                if (*q == '-')
                    q++;
                if (tl >= 43 && tl <= 44)
                { /* b64 of one SHA-256 digest */
                    tm_buf dg;
                    tm_buf_init(&dg);
                    if (tm_b64_dec(tok, tl, &dg) == 0 && dg.len == 32)
                    {
                        for (int i = 0; i < MOCK_MAX_RELAYS; i++)
                        {
                            if (m->mdl[i] && !memcmp(dg.bytes, m->mdd[i], 32))
                            {
                                if (bb.len)
                                    tm_buf_put(&bb, "\n", 1);
                                tm_buf_put(&bb, m->mds[i], m->mdl[i]);
                            }
                        }
                    }
                    tm_buf_free(&dg);
                }
            }
            if (bb.len)
            {
                /* single live body ptr for this thread: free the previous reply
                 */
                static char * dyn;
                free(dyn);
                dyn = (char *) bb.bytes;
                tm_buf_init(&bb);
                body   = dyn;
                blen   = dyn ? strlen(dyn) : 0;
                status = blen ? 200 : 404;
            }
            tm_buf_free(&bb);
        }
        char hdr[256];
        int  hl = snprintf(hdr, sizeof hdr,
                           "HTTP/1.0 %d %s\r\nContent-Length: "
                            "%zu\r\nConnection: close\r\n\r\n",
                           status, status == 200 ? "OK" : "Not Found", blen);
        send((SOCKET) cn.fd, hdr, hl, 0);
        if (body && blen)
            send((SOCKET) cn.fd, body, (int) blen, 0);
        tm_sock_close(cn.fd);
    }
    return 0;
}

static DWORD WINAPI
echo_thread (void * arg)
{
    tm_mocknet * m = arg;
    while (!m->echo_stop)
    {
        fd_set r;
        FD_ZERO(&r);
        FD_SET((SOCKET) m->echo_listen, &r);
        struct timeval tv = {0, 10000};
        if (select(0, &r, NULL, NULL, &tv) <= 0)
            continue;
        struct sockaddr_in sa;
        int                sl = sizeof sa;
        SOCKET             s =
            accept((SOCKET) m->echo_listen, (struct sockaddr *) &sa, &sl);
        if (s == INVALID_SOCKET)
            continue;
        u_long nb = 0; /* blocking mode for the simple echo */
        ioctlsocket(s, FIONBIO, &nb);
        char buf[8192];
        for (;;)
        {
            fd_set rr;
            FD_ZERO(&rr);
            FD_SET(s, &rr);
            struct timeval tv2 = {2, 0};
            if (select(0, &rr, NULL, NULL, &tv2) <= 0)
                break;
            int n = recv(s, buf, sizeof buf, 0);
            if (n <= 0)
                break;
            int off = 0;
            while (off < n)
            {
                int w = send(s, buf + off, n - off, 0);
                if (w <= 0)
                {
                    n = -1;
                    break;
                }
                off += w;
            }
            if (n < 0)
                break;
        }
        closesocket(s);
    }
    return 0;
}

/* ---------- public API ---------- */

tm_mocknet *
tm_mocknet_start (const tm_mockcfg * cfg)
{
    tm_mocknet * m = tm_calloc(sizeof *m);
    if (!m)
        return NULL;
    G           = m;
    m->n_relays = cfg && cfg->n_relays > 0 ? cfg->n_relays : 3;
    m->hsdir =
        cfg && cfg->hsdir > 0 && cfg->hsdir <= cfg->n_relays ? cfg->hsdir : 0;
    mocknet_build_material(&m->mm, m->n_relays);
    if (m->hsdir && mocknet_hs_material(&m->mm) != 0)
    {
        free(m);
        return NULL;
    }
    /* relay sockets on dynamic ports */
    for (int i = 0; i < m->n_relays; i++)
    {
        relay_init(&m->relays[i], i, &m->mm, 0);
        m->relays[i].is_hsdir = m->hsdir == i + 1;
    }
    if (m->hsdir)
    {
        /* the HSDir's own directory port, published in its r-line: created
         * before the consensus so the document can carry the real number
         * (docs/torspec/spec/dir-spec/consensus-formats.md#item:r) */
        uint16_t hp                  = 0;
        m->hs_listen                 = tm_listen("127.0.0.1", 0, &hp);
        m->hs_port                   = hp;
        m->mm.hsdir                  = m->hsdir;
        m->mm.dirports[m->hsdir - 1] = hp;
        for (int i = 0; i < MOCK_HS_SLOTS; i++)
            m->hs_slots[i].buf = tm_malloc(MOCK_HS_DESC_BUF);
        if (hp == 0 || !m->hs_slots[0].buf || !m->hs_slots[1].buf ||
            !m->hs_slots[2].buf || !m->hs_slots[3].buf)
        {
            for (int i = 0; i < MOCK_HS_SLOTS; i++)
                free(m->hs_slots[i].buf);
            free(m);
            G = NULL;
            return NULL;
        }
    }
    /* md documents for the final ORPorts */
    for (int i = 0; i < m->n_relays; i++)
    {
        m->ports[i] = m->relays[i].keys->orport;
        char    md[2048];
        uint8_t dg[32];
        size_t  l = mocknet_microdesc(&m->mm.r[i], md, sizeof md, dg);
        m->mds[i] = tm_malloc(l + 1);
        if (!m->mds[i])
            return NULL;
        memcpy(m->mds[i], md, l + 1);
        m->mdl[i] = l;
        memcpy(m->mdd[i], dg, 32);
    }
    m->cons = mocknet_consensus(&m->mm, m->mdl, m->mdd, m->ports, &m->cons_len);
    m->keys_doc = mocknet_keys_all(&m->mm, &m->keys_len);
    if (!m->cons || !m->keys_doc)
    {
        free(m);
        return NULL;
    }
    uint16_t dp   = 0;
    m->dir_listen = tm_listen("127.0.0.1", 0, &dp);
    m->dir_port   = dp;
    /* stream echo target */
    m->echo_listen = (SOCKET) tm_listen("127.0.0.1", 0, &m->echo_port);
    for (int i = 0; i < m->n_relays; i++)
        m->relays[i].thread =
            CreateThread(NULL, 0, relay_thread, &m->relays[i], 0, NULL);
    m->dir_thread = CreateThread(NULL, 0, dir_thread, m, 0, NULL);
    if (m->hsdir)
        m->hs_thread = CreateThread(NULL, 0, hsdir_thread, m, 0, NULL);
    m->echo_thread = CreateThread(NULL, 0, echo_thread, m, 0, NULL);
    Sleep(50); /* grace for thread startup */
    return m;
}

void
tm_mocknet_stop (tm_mocknet * m)
{
    if (!m)
        return;
    m->stop = m->echo_stop = m->hs_stop = 1;
    for (int i = 0; i < m->n_relays; i++)
    {
        m->relays[i].stop = 1;
        WaitForSingleObject(m->relays[i].thread, MOCK_JOIN_MS);
        CloseHandle(m->relays[i].thread);
    }
    WaitForSingleObject(m->dir_thread, MOCK_JOIN_MS);
    CloseHandle(m->dir_thread);
    if (m->hsdir)
    {
        WaitForSingleObject(m->hs_thread, MOCK_JOIN_MS);
        CloseHandle(m->hs_thread);
        tm_sock_close(m->hs_listen);
        for (int i = 0; i < MOCK_HS_SLOTS; i++)
        {
            m->hs_slots[i].ready = 0;
            free(m->hs_slots[i].buf);
            m->hs_slots[i].buf = NULL;
        }
    }
    WaitForSingleObject(m->echo_thread, MOCK_JOIN_MS);
    CloseHandle(m->echo_thread);
    for (int i = 0; i < m->n_relays; i++)
    {
        tm_policy_free(&m->relays[i].exit_pol);
        for (int k = 0; k < MR_CHANS; k++)
            chan_free(&m->relays[i].chans[k]);
        for (int k = 0; k < MR_CIRCS; k++)
            circ_free(&m->relays[i].circs[k]);
        tm_sock_close(m->relays[i].listen);
        tm_tlsctx_free(m->relays[i].srvctx);
        if (m->relays[i].tls_der)
            OPENSSL_free(m->relays[i].tls_der);
    }
    for (int i = 0; i < m->n_relays; i++)
        free(m->mds[i]);
    free(m->cons);
    free(m->keys_doc);
    tm_sock_close((tm_sock) m->echo_listen);
    tm_sock_close(m->dir_listen);
    free(m);
    G = NULL;
}

uint16_t
tm_mocknet_echo_port (tm_mocknet * m)
{
    return m->echo_port;
}
uint16_t
tm_mocknet_dir_port (tm_mocknet * m)
{
    return m->dir_port;
}
const char *
tm_mocknet_dir_ip (tm_mocknet * m)
{
    (void) m;
    return "127.0.0.1";
}
/* ---------- onion-service role ---------- */

int
tm_mocknet_hs_serve (tm_mocknet * m, const uint8_t blinded[32],
                     const uint8_t * desc, size_t len)
{
    if (!m || !m->hsdir || !desc || len == 0 || len > MOCK_HS_DESC_BUF)
        return -1;
    int slot = -1, wild = -1;
    for (int i = 0; i < MOCK_HS_SLOTS; i++)
    {
        struct mock_hs_slot * s = &m->hs_slots[i];
        if (!s->ready)
        {
            if (slot < 0)
                slot = i;
            continue;
        }
        if (!s->bound && wild < 0)
            wild = i;
        if (s->bound && blinded && !memcmp(s->blinded, blinded, 32))
        {
            slot = i; /* replace what is already indexed under this z */
            break;
        }
    }
    if (slot < 0)
        slot = wild;
    if (slot < 0)
        return -1;
    struct mock_hs_slot * s = &m->hs_slots[slot];
    memcpy(s->buf, desc, len);
    s->len   = len;
    s->bound = blinded != NULL;
    if (blinded)
        memcpy(s->blinded, blinded, 32);
    else
        memset(s->blinded, 0, 32);
    /* published last: the directory thread tests ready before it reads len */
    InterlockedExchange((volatile LONG *) &s->ready, 1);
    return 0;
}

int
tm_mocknet_hs_requests (tm_mocknet * m)
{
    return m && m->hsdir ? (int) m->hs_requests : 0;
}
uint16_t
tm_mocknet_hs_dirport (tm_mocknet * m)
{
    return m && m->hsdir ? m->hs_port : 0;
}
const char *
tm_mocknet_hs_addr (tm_mocknet * m)
{
    return m && m->hsdir ? m->mm.hs.addr : NULL;
}
void
tm_mocknet_hs_identity (tm_mocknet * m, uint8_t seed32[32], uint8_t pub32[32])
{
    if (!m || !m->hsdir)
        return;
    if (seed32)
        memcpy(seed32, m->mm.hs.id_seed, 32);
    if (pub32)
        memcpy(pub32, m->mm.hs.id_pub, 32);
}

size_t
tm_mocknet_last_begin (tm_mocknet * m, uint8_t * out, size_t cap)
{
    /* the BEGIN body as the mesh received it (ADR-009 byte-exact assert) */
    for (int i = 0; m && i < m->n_relays; i++)
    {
        if (m->relays[i].last_begin_len)
        {
            size_t n = m->relays[i].last_begin_len;
            if (n > cap)
                n = cap;
            memcpy(out, m->relays[i].last_begin, n);
            return m->relays[i].last_begin_len;
        }
    }
    return 0;
}
size_t
tm_mocknet_last_end (tm_mocknet * m, uint8_t * out, size_t cap)
{
    /* the END body as the mesh received it: closing-streams.md says the
     * body begins with a single reason byte (ADR-009) */
    for (int i = 0; m && i < m->n_relays; i++)
    {
        if (m->relays[i].last_end_len)
        {
            size_t n = m->relays[i].last_end_len;
            if (n > cap)
                n = cap;
            memcpy(out, m->relays[i].last_end, n);
            return m->relays[i].last_end_len;
        }
    }
    return 0;
}
int
tm_mocknet_exit_denies (tm_mocknet * m)
{
    int n = 0;
    for (int i = 0; m && i < m->n_relays; i++)
        n += m->relays[i].exit_denies;
    return n; /* ADR-011 guess-then-learn round trips */
}

int
tm_mocknet_n_relays (tm_mocknet * m)
{
    return m ? m->n_relays : 0;
}
uint16_t
tm_mocknet_relay_port (tm_mocknet * m, int i)
{
    if (!m || i < 0 || i >= m->n_relays)
        return 0;
    return m->relays[i].keys->orport;
}
void
tm_mocknet_relay_ed (tm_mocknet * m, int i, uint8_t out32[32])
{
    if (!m || i < 0 || i >= m->n_relays)
        return;
    memcpy(out32, m->relays[i].keys->id_pub, 32);
}
void
tm_mocknet_relay_onion (tm_mocknet * m, int i, uint8_t out32[32])
{
    if (!m || i < 0 || i >= m->n_relays)
        return;
    memcpy(out32, m->relays[i].keys->onion_pub, 32);
}
void
tm_mocknet_relay_signing (tm_mocknet * m, int i, uint8_t out32[32])
{
    if (!m || i < 0 || i >= m->n_relays)
        return;
    memcpy(out32, m->relays[i].keys->sg_pub, 32);
}
