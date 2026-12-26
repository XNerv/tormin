/**
 * @file
 * @brief Mock directory, relay, and echo TCP threads for integration tests.
 *
 * Depends on the mock network backend for material and document generation.
 * Specification paths beginning spec/ are relative to docs/torspec/.
 */
#include <stdlib.h>
#include <string.h>
#include <stdio.h>
#include "platform_compat.h"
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

/**
 * @brief Number of channel slots in each mock relay.
 */
#define MR_CHANS 32

/**
 * @brief Number of circuit slots in each mock relay.
 */
#define MR_CIRCS 48

/**
 * @brief Number of stream slots in each mock relay.
 */
#define MR_STREAMS 96

/**
 * @brief Number of descriptor slots in the mock hidden-service directory
 * (HSDir).
 */
#define MOCK_HS_SLOTS 4

/**
 * @brief Descriptor buffer capacity, including headroom above the protocol
 * accept ceiling.
 *
 * The protocol states that HSDirs accept descriptors up to 50k bytes
 * (spec/rend-spec/hsdesc-outer.md). This buffer adds 1024 bytes of
 * headroom so a test can serve an over-ceiling document and exercise
 * client-side rejection; tm_mocknet_hs_serve() permits lengths through this
 * buffer capacity.
 */
#define MOCK_HS_DESC_BUF (TM_HS_DESC_MAX + 1024)

/**
 * @brief Forward declaration of one mock relay.
 */
typedef struct m_relay m_relay;

/**
 * @brief Channel slot and its transport, TLS, and protocol state.
 */
typedef struct
{
    int       used;
    tm_conn   conn;
    tm_tls *  tls;
    tm_chan * ch;
    int       open, is_server;
} mchan;

/**
 * @brief Circuit slot and its upstream/downstream channel state.
 */
typedef struct
{
    int            used;
    m_relay *      home;
    mchan *        up;
    uint32_t       up_cid;
    tm_circuit *   self;
    mchan *        down;
    uint32_t       down_cid;
    int            pending_ext; /* waiting for CREATED2 */
    uint32_t       in_data; /* flow-control: spec/tor-spec/flow-control.md */
    tm_ntor_cstate ext_cs;
    int            ext_cs_valid;
} mcirc;

/**
 * @brief Stream slot associated with a circuit and a socket.
 */
typedef struct
{
    int      used;
    mcirc *  circ;
    uint16_t sid;
    SOCKET   sock;
} mstream;

/**
 * @brief Concrete state for one mock relay.
 */
struct m_relay
{
    int idx;
    int is_hsdir; /* this relay plays the HSDir role (cfg.hsdir designates it)
                   */
    mocknet_material * material;
    mock_relay_keys *  keys;
    tm_tlsctx *        srvctx;
    uint8_t *          tls_der;
    size_t             tls_len;
    uint8_t            certs[8192];
    size_t             certs_len;
    tm_sock            or_listen;
    mchan              chans[MR_CHANS];
    mcirc              circs[MR_CIRCS];
    mstream            streams[MR_STREAMS];
    /* Ordered local reject/accept rules and summary state. */
    tm_policy exit_pol;
    /* raw wire captures for the byte-exact integration asserts (ADR-009
     * per-field tests; ADR-011 guess-then-learn): written by the relay
     * thread, read by the test only after a client call has returned. The
     * arrays hold 300 bytes for BEGIN and 16 bytes for END; larger incoming
     * bodies are not safely representable by this capture implementation. */
    uint8_t last_begin[300];
    size_t  last_begin_len;
    uint8_t last_end[16];
    size_t  last_end_len;
    /* REASON_EXITPOLICY responses generated (ADR-011). */
    int          exit_denies;
    HANDLE       thread;
    volatile int stop;
};

/**
 * @brief Concrete state for the complete mock network.
 */
struct tm_mocknet
{
    mocknet_material material;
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
    /* descriptor table: fixed buffers with a ready flag. Initial installation
     * publishes ready after filling a slot; replacement does not clear ready
     * before rewriting the slot. */
    struct mock_hs_slot
    {
        uint8_t      blinded[32]; /* bound key; ignored for wildcard slots */
        int          bound;       /* 0 = wildcard for all HSDir paths */
        uint8_t *    desc_buf;    /* MOCK_HS_DESC_BUF bytes */
        size_t       len;
        volatile int ready;
    } hs_slots[MOCK_HS_SLOTS];
    volatile long hs_requests;
    SOCKET        echo_listen;
    uint16_t      echo_port;
    HANDLE        echo_thread;
    volatile int  echo_stop;
};

/**
 * @brief Process-wide active mock used by relay and directory helpers.
 *
 * tm_mocknet_start() sets this pointer before completing setup;
 * tm_mocknet_stop() clears it on normal shutdown. Some start failure paths
 * return without clearing it.
 */
static tm_mocknet * gp_mock;

/* ---------- channel/circuit helpers ---------- */

/**
 * @brief Reserve the first unused channel slot in a relay.
 * @param[in,out] relay Relay whose channel table is searched.
 * @return Reserved channel slot, or NULL when the table is full.
 */
static mchan *
chan_alloc (m_relay * relay)
{
    for (int i = 0; i < MR_CHANS; i++)
        if (!relay->chans[i].used)
        {
            memset(&relay->chans[i], 0, sizeof(mchan));
            relay->chans[i].used = 1;
            return &relay->chans[i];
        }
    return NULL;
}

/**
 * @brief Release a channel slot and its owned protocol resources.
 * @param[in,out] chan Channel slot to release; NULL and unused slots are
 *                     ignored.
 */
static void
chan_free (mchan * chan)
{
    if (!chan || !chan->used)
        return;
    if (chan->ch)
        tm_chan_free(chan->ch);
    chan->ch  = NULL;
    chan->tls = NULL;
    if (chan->conn.fd != 0 && chan->conn.fd != TM_SOCK_BAD)
        tm_sock_close(chan->conn.fd);
    chan->conn.fd = TM_SOCK_BAD;
    chan->used    = 0;
}

/**
 * @brief Reserve the first unused circuit slot in a relay.
 * @param[in,out] relay Relay whose circuit table is searched.
 * @return Reserved circuit slot, or NULL when the table is full.
 */
static mcirc *
circ_alloc (m_relay * relay)
{
    for (int i = 0; i < MR_CIRCS; i++)
        if (!relay->circs[i].used)
        {
            memset(&relay->circs[i], 0, sizeof(mcirc));
            relay->circs[i].used = 1;
            relay->circs[i].home = relay;
            return &relay->circs[i];
        }
    return NULL;
}

/**
 * @brief Release a circuit slot and its relay-side circuit object.
 * @param[in,out] circ Circuit slot to release; NULL and unused slots are
 *                     ignored.
 */
static void
circ_free (mcirc * circ)
{
    if (!circ || !circ->used)
        return;
    if (circ->self)
        tm_circuit_free(circ->self);
    circ->used = 0;
}

/**
 * @brief Find a circuit by its upstream channel and circuit ID.
 * @param[in] relay Relay whose circuit table is searched.
 * @param[in] ch Upstream channel to match.
 * @param[in] cid Circuit ID to match.
 * @return Matching circuit slot, or NULL when no entry matches.
 */
static mcirc *
circ_find (m_relay * relay, mchan * ch, uint32_t cid)
{
    for (int i = 0; i < MR_CIRCS; i++)
        if (relay->circs[i].used && relay->circs[i].up == ch &&
            relay->circs[i].up_cid == cid)
            return &relay->circs[i];
    return NULL;
}

/**
 * @brief Find a circuit by its downstream channel and circuit ID.
 * @param[in] relay Relay whose circuit table is searched.
 * @param[in] ch Downstream channel to match.
 * @param[in] cid Circuit ID to match.
 * @return Matching circuit slot, or NULL when no entry matches.
 */
static mcirc *
circ_find_down (m_relay * relay, mchan * ch, uint32_t cid)
{
    for (int i = 0; i < MR_CIRCS; i++)
        if (relay->circs[i].used && relay->circs[i].down == ch &&
            relay->circs[i].down_cid == cid)
            return &relay->circs[i];
    return NULL;
}

/**
 * @brief Find the mesh relay with a given Ed25519 identity public key.
 * @param[in] ed 32-byte Ed25519 identity public key.
 * @return Matching relay, or NULL when no key matches.
 * @note The global mock (gp_mock) must be active.
 */
static m_relay *
relay_by_ed (const uint8_t ed[32])
{
    for (int i = 0; i < gp_mock->n_relays; i++)
        if (!memcmp(gp_mock->relays[i].keys->id_pub, ed, 32))
            return &gp_mock->relays[i];
    return NULL;
}

/* ---------- send up / send down ---------- */

/**
 * @brief Encode and send a relay cell back toward the upstream channel.
 * @param[in,out] circ Circuit used for backward onion processing.
 * @param[in] cmd Relay command byte.
 * @param[in] sid Stream ID.
 * @param[in] payload Relay payload bytes; may be NULL only when dl is zero.
 * @param[in] dl Payload length in bytes.
 * @param[in] originated Nonzero when the cell originates at this relay.
 * @return 0 when the cell is queued; -1 on encoding, circuit, or channel
 *         failure.
 */
static int
send_back_up (mcirc * circ, uint8_t cmd, uint16_t sid, const void * payload,
              size_t dl, int originated)
{
    uint8_t body[TM_RELAY_BODY_LEN];
    tm_buf  buf;
    tm_buf_init(&buf);
    if (tm_relay_encode(&buf, cmd, sid, payload, dl))
    {
        tm_buf_free(&buf);
        return -1;
    }
    memcpy(body, buf.bytes, TM_RELAY_BODY_LEN);
    tm_buf_free(&buf);
    if (tm_circuit_relay_send_back(circ->self, body, sizeof body, originated))
        return -1;
    return tm_chan_send_cell(circ->up->ch, circ->up_cid, TM_CMD_RELAY, body,
                             sizeof body);
}

/**
 * @brief Send a cell on a circuit's downstream channel.
 * @param[in,out] circ Circuit containing the downstream channel.
 * @param[in] cmd_cell Channel cell command.
 * @param[in] body Cell body bytes.
 * @param[in] len Body length in bytes.
 * @return 0 when the cell is queued; -1 when no downstream channel exists or
 *         the channel refuses the cell.
 */
static int
send_down (mcirc * circ, int cmd_cell, const uint8_t * body, size_t len)
{
    if (!circ->down || !circ->down->ch)
        return -1;
    return tm_chan_send_cell(circ->down->ch, circ->down_cid, (uint8_t) cmd_cell,
                             body, len);
}

/* ---------- EXTEND2 (relay acts as client of the next hop) ---------- */

/**
 * @brief Get the process-wide client TLS context used by mock channels.
 * @return Static client TLS context, created on the first call, or NULL if
 *         creation fails.
 */
static tm_tlsctx *
mock_cli_ctx (void)
{
    static tm_tlsctx * ctx;
    if (!ctx)
        ctx = tm_tls_client_ctx(); /* one ctx per process (test asset) */
    return ctx;
}

/**
 * @brief Connect a new client channel to a mesh relay.
 * @param[in,out] relay Relay whose channel table supplies the slot.
 * @param[in] ip Dotted IPv4 address to connect to.
 * @param[in] port TCP port in host byte order.
 * @param[in] ed Expected 32-byte Ed25519 identity public key.
 * @return New client channel slot, or NULL on allocation, connection, or
 *         channel-creation failure.
 * @note The TLS session creation result is not checked before channel creation.
 */
static mchan *
chan_to (m_relay * relay, const char * ip, uint16_t port, const uint8_t ed[32])
{
    mchan * chan = chan_alloc(relay);
    if (!chan)
        return NULL;
    tm_conn cn;
    if (tm_conn_connect_nb(&cn, ip, port) < 0)
    {
        chan_free(chan);
        return NULL;
    }
    int64_t t0 = tm_mono_ms();
    while (tm_conn_connect_poll(&cn) == 0)
    {
        if (tm_mono_ms() - t0 > 5000)
        {
            chan_free(chan);
            return NULL;
        } /* connect */
        tm_sock_pending_data(cn.fd, 10);
    }
    if (tm_conn_connect_poll(&cn) < 0)
    {
        chan_free(chan);
        return NULL;
    }
    chan->conn = cn;
    chan->tls  = tm_tls_new(mock_cli_ctx(), cn.fd, 0, NULL);
    chan->ch   = tm_chan_new_client(chan->tls, ed);
    if (!chan->ch)
    {
        chan_free(chan);
        return NULL;
    }
    uint32_t ipbe = 0;
    if (!tm_ip4_parse(ip, &ipbe))
        tm_chan_set_peer_ipv4(chan->ch, ipbe);
    chan->is_server = 0;
    return chan;
}

/**
 * @brief Process an EXTEND2 body by opening the next hop and sending CREATE2.
 *
 * The link specifiers (LS) and handshake data (HDATA) are parsed from body; the
 * target must be a mesh member.
 * @param[in,out] circ Circuit on which the extension is requested.
 * @param[in] body EXTEND2 payload bytes; must not be NULL when dl is nonzero.
 * @param[in] dl Payload length in bytes.
 * @return 0 after the CREATE2 send attempt, regardless of that send's return
 *         value; -1 on malformed input, an unknown target, or
 *         connection/handshake setup failure.
 * @note The downstream handshake polling loop has a 15000 ms budget; blocking
 *       calls can overrun it; the CREATE2 send return value is not inspected.
 * @see spec/tor-spec/create-created-cells.md#EXTEND
 */
static int
do_extend (mcirc * circ, const uint8_t * body, size_t dl)
{
    m_relay * relay = circ->home;
    if (dl < 1)
        return -1;
    int             nspec       = body[0];
    const uint8_t * cur         = body + 1;
    uint16_t        port        = 0;
    uint8_t         ed[32]      = {0};
    uint8_t         rsa_dig[20] = {0};
    char            ip[64]      = "127.0.0.1";
    for (int i = 0; i < nspec; i++)
    {
        if (cur + 2 > body + dl)
            return -1; /* LS header bound */
        uint8_t lt = cur[0];
        size_t  ll = cur[1];
        cur += 2;
        if (cur + ll > body + dl)
            return -1; /* LS payload bound */
        if (lt == TOR_LS_IPV4 && ll == 6)
        {
            uint32_t addr;
            memcpy(&addr, cur, 4);
            snprintf(ip, sizeof ip, "%u.%u.%u.%u", cur[0], cur[1], cur[2],
                     cur[3]);
            (void) addr;
            port = (uint16_t) ((cur[4] << 8) | cur[5]);
        }
        else if (lt == TOR_LS_DIGEST && ll == 20)
            memcpy(rsa_dig, cur, TM_SHA1_LEN);
        else if (lt == TOR_LS_ED25519 && ll == 32)
            memcpy(ed, cur, TM_ED_PUB_LEN);
        cur += ll;
    }
    if (cur + 4 > body + dl)
        return -1;
    uint16_t htype = (uint16_t) ((cur[0] << 8) | cur[1]);
    cur += 2;
    size_t hlen = (size_t) ((cur[0] << 8) | cur[1]);
    cur += 2;
    if ((size_t) (cur - body) + hlen > dl)
        return -1;
    const uint8_t * hdata = cur;

    m_relay * target = relay_by_ed(ed);
    if (!target)
        return -1; /* we only know mesh members */
    circ->down = chan_to(relay, ip, port, ed);
    if (!circ->down)
        return -1;
    /* wait for the downstream channel handshake (blocking: mock) */
    int64_t t0 = tm_mono_ms();
    while (tm_chan_state(circ->down->ch) != TM_CH_OPEN &&
           tm_mono_ms() - t0 < 15000)
    { /* budget */
        tm_chan_pump(circ->down->ch);
        tm_sock_pending_data(tm_chan_fd(circ->down->ch),
                             5); /* tight local poll */
    }
    if (tm_chan_state(circ->down->ch) != TM_CH_OPEN)
    {
        chan_free(circ->down);
        circ->down = NULL;
        return -1;
    }
    circ->down_cid    = tm_chan_new_circid(circ->down->ch);
    circ->pending_ext = 1;
    /* ntor client state kept only for transport symmetry */
    (void) htype;
    (void) rsa_dig;
    /* CREATE2 with the ORIGINAL HTYPE|HLEN|HDATA (pure transport):
       spec/tor-spec/create-created-cells.md#CREATE */
    uint8_t cb[600]; /* HTYPE|HLEN + up to one full cell of hdata */
    size_t  offset = (size_t) (hdata - body) - 4;
    if (hlen + 4 > sizeof cb)
        return -1;
    memcpy(cb, body + offset, hlen + 4);
    tm_chan_send_cell(circ->down->ch, circ->down_cid, TM_CMD_CREATE2, cb,
                      hlen + 4);
    return 0;
}

/* ---------- recognized relay cell processing ---------- */

/**
 * @brief Find a stream by circuit and stream ID.
 * @param[in] relay Relay whose stream table is searched.
 * @param[in] circ Circuit to match.
 * @param[in] sid Stream ID to match.
 * @return Matching stream slot, or NULL when no entry matches.
 */
static mstream *
stream_find (m_relay * relay, mcirc * circ, uint16_t sid)
{
    for (int i = 0; i < MR_STREAMS; i++)
        if (relay->streams[i].used && relay->streams[i].circ == circ &&
            relay->streams[i].sid == sid)
            return &relay->streams[i];
    return NULL;
}

/**
 * @brief Reserve a stream slot for a circuit and stream ID.
 * @param[in,out] relay Relay whose stream table is searched.
 * @param[in] circ Circuit associated with the stream.
 * @param[in] sid Stream ID associated with the stream.
 * @return Reserved stream slot, or NULL when the table is full.
 */
static mstream *
stream_alloc (m_relay * relay, mcirc * circ, uint16_t sid)
{
    for (int i = 0; i < MR_STREAMS; i++)
        if (!relay->streams[i].used)
        {
            relay->streams[i].used = 1;
            relay->streams[i].circ = circ;
            relay->streams[i].sid  = sid;
            relay->streams[i].sock = INVALID_SOCKET;
            return &relay->streams[i];
        }
    return NULL;
}

/**
 * @brief Decode and dispatch one recognized relay cell.
 * @param[in,out] circ Circuit on which the cell arrived.
 * @param[in] body Fixed-size relay body to decode; TM_RELAY_BODY_LEN bytes and
 *                 must not be NULL.
 * @return 0 for handled or ignored cells; -1 when decoding fails or the
 *         dispatcher explicitly reports an error.
 */
static int
handle_relay_recognized (mcirc * circ, const uint8_t * body)
{
    m_relay *       relay = circ->home;
    uint8_t         cmd;
    uint16_t        sid;
    const uint8_t * payload;
    size_t          dl;
    int             rec;
    if (tm_relay_decode(body, TM_RELAY_BODY_LEN, &cmd, &sid, &payload, &dl,
                        &rec))
        return -1;
    switch (cmd)
    {
        case TM_RELAY_EXTEND2:
            return do_extend(circ, payload, dl);
        case TM_RELAY_BEGIN_DIR:
        {
            /* A directory stream has an empty body. The HSDir relay connects
             * to the mock directory listener and exchanges HTTP with it as a
             * client would
             * (spec/tor-spec/opening-streams.md#opening-a-directory-stream
             * and spec/dir-spec/general-use-http-urls.md).
             * A relay without the role closes it with REASON_NOTDIRECTORY
             * (spec/tor-spec/closing-streams.md#closing-streams).
             */
            if (!relay->is_hsdir || gp_mock->hs_port == 0)
            {
                uint8_t rsn = TM_END_REASON_NOTDIRECTORY;
                send_back_up(circ, TM_RELAY_END, sid, &rsn, 1, 1);
                return 0;
            }
            mstream * st = stream_alloc(relay, circ, sid);
            if (!st)
                return -1;
            /* connected before CONNECTED is answered, so the GET that follows
             * in the very next DATA cell cannot race the socket */
            tm_conn cc;
            memset(&cc, 0, sizeof cc);
            cc.fd = TM_SOCK_BAD;
            if (tm_conn_connect_nb(&cc, "127.0.0.1", gp_mock->hs_port) < 0)
            {
                uint8_t rsn = TM_END_REASON_CONNECTREFUSED;
                send_back_up(circ, TM_RELAY_END, sid, &rsn, 1, 1);
                st->used = 0;
                return 0;
            }
            while (tm_conn_connect_poll(&cc) == 0)
                tm_sock_pending_data(cc.fd, 5);
            if (tm_conn_connect_poll(&cc) < 0)
            {
                uint8_t rsn = TM_END_REASON_CONNECTREFUSED;
                send_back_up(circ, TM_RELAY_END, sid, &rsn, 1, 1);
                if (cc.fd != TM_SOCK_BAD)
                    tm_sock_close(cc.fd);
                st->used = 0;
                return 0;
            }
            st->sock = cc.fd;
            /* a directory CONNECTED carries an EMPTY body and the client MUST
             * ignore whatever it gets
             * (spec/tor-spec/opening-streams.md#opening-a-directory-stream)
             */
            {
                uint8_t none = 0;
                send_back_up(circ, TM_RELAY_CONNECTED, sid, &none, 0, 1);
            }
            return 0;
        }
        case TM_RELAY_BEGIN:
        {
            /* body = "ADDR:PORT" null-terminated (+ optional FLAGS):
               spec/tor-spec/opening-streams.md#opening */
            char   host[256] = {0};
            size_t n         = 0;
            memcpy(relay->last_begin, payload,
                   dl < sizeof relay->last_begin ? dl
                                                 : sizeof relay->last_begin);
            relay->last_begin_len =
                dl; /* incoming length for ADR-009; only 300 bytes are stored */
            while (n < dl && payload[n] && n < 250)
            {
                host[n] = (char) payload[n];
                n++;
            }
            if (!n || n >= dl)
                return -1; /* no NUL inside dl -> malformed */
            char * colon = strrchr(host, ':');
            if (!colon)
                return -1;
            *colon         = 0;
            uint16_t  port = (uint16_t) atoi(colon + 1);
            mstream * st   = stream_alloc(relay, circ, sid);
            if (!st)
                return -1;
            struct sockaddr_in sa;
            memset(&sa, 0, sizeof sa);
            sa.sin_family = AF_INET;
            sa.sin_port   = htons(port);
            if (inet_pton(AF_INET, host, &sa.sin_addr) != 1)
            {
                struct hostent * he = gethostbyname(host);
                if (!he)
                {
                    uint8_t rsn = TM_END_REASON_RESOLVEFAILED;
                    send_back_up(circ, TM_RELAY_END, sid, &rsn, 1, 1);
                    return 0;
                }
                memcpy(&sa.sin_addr, he->h_addr, 4);
            }

            /* exits enforce their own policy and answer REASON_EXITPOLICY
             * (spec/dir-spec/server-descriptor-format.md#item:accept
             * and spec/tor-spec/closing-streams.md) */
            if (!tm_policy_allow4(&relay->exit_pol, ntohl(sa.sin_addr.s_addr),
                                  port))
            {
                uint8_t rsn = TM_END_REASON_EXITPOLICY;
                relay->exit_denies++; /* the ADR-011 learn-path counter */
                send_back_up(circ, TM_RELAY_END, sid, &rsn, 1, 1);
                st->used = 0;
                return 0;
            }
            st->sock  = socket(AF_INET, SOCK_STREAM, 0);
            u_long nb = 1;
            ioctlsocket(st->sock, FIONBIO, &nb);
            connect(st->sock, (struct sockaddr *) &sa, sizeof sa);
            st->circ = circ;
            /* assume ok; errors surface on first read/write */
            uint8_t conn[8];
            memset(conn, 0, sizeof conn);
            /* CONNECTED IPv4 form ADDR(4)|TTL(4), where TTL means time to live:
               spec/tor-spec/opening-streams.md#opening */
            memcpy(conn, &sa.sin_addr, 4); /* spec IPv4: ADDR(4)|TTL(4) */
            conn[7] = 60;
            send_back_up(circ, TM_RELAY_CONNECTED, sid, conn, 8, 1);
            return 0;
        }
        case TM_RELAY_DATA:
        {
            mstream * st = stream_find(relay, circ, sid);
            if (st && st->sock != INVALID_SOCKET)
            {
                size_t offset = 0;
                while (offset < dl)
                {
                    int written =
                        send(st->sock, (const char *) payload + offset,
                             (int) (dl - offset), 0);
                    if (written <= 0)
                        break;
                    offset += (size_t) written;
                }
            }
            return 0;
        }
        case TM_RELAY_END:
        {
            mstream * st = stream_find(relay, circ, sid);
            memcpy(relay->last_end, payload,
                   dl < sizeof relay->last_end ? dl : sizeof relay->last_end);
            /* Incoming length; the END body starts with one reason byte:
             * spec/tor-spec/closing-streams.md
             * Only 16 bytes are stored. */
            relay->last_end_len = dl;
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
            /* Null-terminated hostname; answer = Type|Len|Value|TTL(4) list:
               spec/tor-spec/remote-hostname-lookup.md */
            char   host[256] = {0};
            size_t n         = 0;
            while (n < dl && payload[n] && n < 250)
            {
                host[n] = (char) payload[n];
                n++;
            }
            if (!n || n >= dl)
                return -1;
            struct hostent * he = gethostbyname(host);
            uint8_t          rep[32];
            /* the answer list carries a synthetic IPv6 record (type 0x06,
             * len 16, TTL 5) BEFORE the IPv4 one: the client's walk of
             * Type|Len|Value|TTL must skip it
             * (spec/tor-spec/remote-hostname-lookup.md;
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
                send_back_up(circ, TM_RELAY_RESOLVED, sid, rep, 32, 1);
            }
            else
            {
                rep[0] = TM_RES_TYPE_ERROR;
                rep[1] = 0; /* transient error */
                send_back_up(circ, TM_RELAY_RESOLVED, sid, rep, 2, 1);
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

/**
 * @brief Deliver queued cells from an open channel to the mock protocol state.
 * @param[in,out] relay Relay owning the channel and circuit tables.
 * @param[in,out] chan Channel whose received cells are delivered.
 */
static void
deliver_channel (m_relay * relay, mchan * chan)
{
    tm_cell cell;
    int     rc;
    while (chan->ch && tm_chan_state(chan->ch) == TM_CH_OPEN &&
           (rc = tm_chan_next_cell(chan->ch, &cell)) == 1)
    {
        if (cell.cmd == TM_CMD_CREATE2)
        {
            /* new circuit (originator = client or upstream relay) */
            const uint8_t * hd = cell.body.bytes;
            uint16_t        ht =
                cell.body.len >= 2 ? (uint16_t) ((hd[0] << 8) | hd[1]) : 0;
            if (cell.body.len >= 4 &&
                (ht == TOR_HTYPE_NTOR || ht == TOR_HTYPE_NTOR_V3))
            {
                size_t hl = (size_t) ((hd[2] << 8) | hd[3]);
                if (cell.body.len >= 4 + hl)
                {
                    mcirc * circ = circ_alloc(relay);
                    uint8_t keys[TM_NTOR_KEYS_LEN];
                    tm_buf  rep;
                    tm_buf_init(&rep);
                    mock_relay_keys * kk = relay->keys;
                    tm_ntor_keys      onion;
                    memcpy(onion.priv, kk->onion_priv, 32);
                    memcpy(onion.pub, kk->onion_pub, 32);
                    int hrc =
                        ht == TOR_HTYPE_NTOR_V3
                            ? tm_ntor3_server_handle(&onion, kk->id_pub, hd + 4,
                                                     hl, &rep, keys)
                            : tm_ntor_server_handle(&onion, kk->rsa_digest,
                                                    hd + 4, hl, &rep, keys);
                    if (circ && hrc == 0)
                    {
                        circ->up     = chan;
                        circ->up_cid = cell.circid;
                        circ->self   = tm_circuit_new_relay_side(keys);
                        tm_buf out;
                        tm_buf_init(&out);
                        tm_buf_put_be(&out, rep.len, 2);
                        tm_buf_put(&out, rep.bytes, rep.len);
                        (void) tm_chan_send_cell(chan->ch, cell.circid,
                                                 TM_CMD_CREATED2, out.bytes,
                                                 out.len);
                        tm_buf_free(&out);
                    }
                    else
                    {
                        /* spec/tor-spec/create-created-cells.md#CREATE:
                         * a relay that cannot complete the handshake
                         * replies DESTROY (not silence) */
                        if (circ)
                            circ_free(circ);
                        /* reason NONE:
                           spec/tor-spec/tearing-down-circuits.md
                         */
                        uint8_t rz = 0; /* reason NONE */
                        tm_chan_send_cell(chan->ch, cell.circid, TM_CMD_DESTROY,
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
                mcirc * circ = &relay->circs[i];
                if (circ->used && circ->pending_ext && circ->down == chan &&
                    circ->down_cid == cell.circid)
                {
                    circ->pending_ext = 0;
                    size_t hl2        = cell.body.len >= 2
                                            ? (size_t) ((cell.body.bytes[0] << 8) |
                                                 cell.body.bytes[1])
                                            : 0;
                    int    er         = -1;
                    if (2 + hl2 <= cell.body.len)
                        er = send_back_up(circ, TM_RELAY_EXTENDED2, 0,
                                          cell.body.bytes, 2 + hl2, 1);
                    break;
                }
            }
        }
        else if (cell.cmd == TM_CMD_RELAY || cell.cmd == TM_CMD_RELAY_EARLY)
        {
            mcirc * circ = circ_find(relay, chan, cell.circid);
            if (!circ)
                circ = circ_find_down(relay, chan, cell.circid);
            /* unknown circuit: drop;
               spec/tor-spec/routing-relay-cells.md */
            if (!circ)
            { /* unknown circuit: drop */
            }
            else if (circ->up == chan)
            {
                /* cell coming from above (client side) */
                uint8_t buf[TM_RELAY_BODY_LEN], plain[TM_RELAY_BODY_LEN];
                memcpy(buf, cell.body.bytes, TM_RELAY_BODY_LEN);
                int rec = 0;
                int rr  = tm_circuit_relay_recv_fwd(
                    circ->self, buf, TM_RELAY_BODY_LEN, plain, &rec);
                if (rr == 1 && rec)
                {
                    handle_relay_recognized(circ, plain);
                }
                else if (rr == 0)
                {
                    /* pass-through down (already without our layer) */
                    if (circ->down && circ->down->ch &&
                        tm_chan_state(circ->down->ch) == TM_CH_OPEN)
                        send_down(circ, TM_CMD_RELAY, buf, TM_RELAY_BODY_LEN);
                }
            }
            else
            {
                /* from below: cipher our Kb layer (digest untouched, the
                 * originator stamped it), then re-forward up
                 * spec/tor-spec/routing-relay-cells.md */
                uint8_t buf[TM_RELAY_BODY_LEN];
                memcpy(buf, cell.body.bytes, TM_RELAY_BODY_LEN);
                if (tm_circuit_relay_send_back(circ->self, buf,
                                               TM_RELAY_BODY_LEN, 0) == 0)
                    tm_chan_send_cell(circ->up->ch, circ->up_cid, TM_CMD_RELAY,
                                      buf, TM_RELAY_BODY_LEN);
            }
        }
        else if (cell.cmd == TM_CMD_DESTROY)
        {
            mcirc * circ = circ_find(relay, chan, cell.circid);
            if (circ)
            {
                if (circ->down)
                    chan_free(circ->down);
                circ_free(circ);
            }
        }
        tm_cell_free(&cell);
    }
}

/**
 * @brief Advance one channel and deliver cells when it is open.
 * @param[in,out] relay Relay owning the channel.
 * @param[in,out] chan Channel to pump; released on a channel error.
 */
static void
pump_channel (m_relay * relay, mchan * chan)
{
    if (!chan->ch)
        return;
    int st = tm_chan_pump(chan->ch);
    if (st == TM_CH_ERR)
    {
        chan_free(chan);
        return;
    }
    if (tm_chan_state(chan->ch) == TM_CH_OPEN)
    {
        chan->open = 1;
        deliver_channel(relay, chan);
    }
}

/* ---------- stream sockets (exit) ---------- */

/**
 * @brief Poll exit-stream sockets and forward received bytes as RELAY_DATA.
 *
 * A receive failure or end-of-file closes the socket and sends RELAY_END with
 * TM_END_REASON_DONE.
 * @param[in,out] relay Relay whose stream table is polled.
 */
static void
pump_streams (m_relay * relay)
{
    for (int i = 0; i < MR_STREAMS; i++)
    {
        mstream * st = &relay->streams[i];
        if (!st->used || st->sock == INVALID_SOCKET)
            continue;
        fd_set rfds;
        FD_ZERO(&rfds);
        FD_SET(st->sock, &rfds);
        struct timeval tv = {0, 0};
        if (select(0, &rfds, NULL, NULL, &tv) > 0)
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
                   spec/tor-spec/closing-streams.md */
                uint8_t rsn = TM_END_REASON_DONE; /* closing-streams: 1 byte */
                send_back_up(st->circ, TM_RELAY_END, st->sid, &rsn, 1, 1);
            }
        }
    }
}

/**
 * @brief Look up a descriptor for an HSDir HTTP request path.
 *
 * GET /tor/hs/3/<z> uses z as the base64 of the blinded public key
 * (spec/rend-spec/deriving-keys.md#urls and
 * spec/dir-spec/general-use-http-urls.md). A bound slot answers only its
 * matching z; a wildcard slot answers any path with the HSDir prefix. If
 * neither kind of slot matches, the lookup returns 404.
 * @param[in] mock Active mock containing the descriptor slots; must not be
 *                 NULL.
 * @param[in] path Null-terminated request path; must not be NULL.
 * @param[out] body Receives a pointer to internal descriptor storage on a 200
 *                  response; the caller does not own it. Must be non-NULL for a
 *                  successful lookup.
 * @param[out] blen Receives the descriptor length in bytes on a 200 response;
 *                  must be non-NULL for a successful lookup. On a 404 response,
 *                  body and blen are left unchanged.
 * @return 200 when a descriptor is found; 404 otherwise.
 */
static int
hs_lookup (tm_mocknet * mock, const char * path, const uint8_t ** body,
           size_t * blen)
{
    if (strncmp(path, TOR_DIR_HS3_PREFIX, sizeof TOR_DIR_HS3_PREFIX - 1))
        return 404;
    const char * addr = path + sizeof TOR_DIR_HS3_PREFIX - 1;
    uint8_t      key[32];
    int          have_key = 0;
    tm_buf       k;
    tm_buf_init(&k);
    if (tm_b64_dec(addr, strlen(addr), &k) == 0 && k.len == 32)
    {
        memcpy(key, k.bytes, 32);
        have_key = 1;
    }
    tm_buf_free(&k);
    /* a bound slot first: a wrong blinded computation misses bound slots, but
     * can still match a wildcard slot; otherwise the lookup returns 404 */
    for (int i = 0; i < MOCK_HS_SLOTS; i++)
    {
        struct mock_hs_slot * slot = &mock->hs_slots[i];
        if (!slot->ready || !slot->bound || !have_key ||
            memcmp(slot->blinded, key, 32))
            continue;
        *body = slot->desc_buf;
        *blen = slot->len;
        return 200;
    }
    for (int i = 0; i < MOCK_HS_SLOTS; i++)
    {
        struct mock_hs_slot * slot = &mock->hs_slots[i];
        if (!slot->ready || slot->bound)
            continue;
        *body = slot->desc_buf;
        *blen = slot->len;
        return 200;
    }
    return 404;
}

/**
 * @brief Serve HTTP requests on the mock HSDir listener.
 * @param[in,out] arg Mock handle passed as the thread argument; must not be
 *                   NULL.
 * @return 0 when the HSDir thread observes its stop flag.
 */
static DWORD WINAPI
hsdir_thread (void * arg)
{
    tm_mocknet * mock = arg;
    while (!mock->hs_stop)
    {
        tm_conn cn;
        memset(&cn, 0, sizeof cn);
        cn.fd = TM_SOCK_BAD;
        if (tm_accept_nb(mock->hs_listen, &cn) != 1)
        {
            Sleep(2);
            continue;
        }
        fd_set rfds;
        FD_ZERO(&rfds);
        FD_SET((SOCKET) cn.fd, &rfds);
        struct timeval tv = {2, 0};
        if (select(0, &rfds, NULL, NULL, &tv) <= 0)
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
        TEST_INTERLOCKED_INCREMENT(&mock->hs_requests);
        int  status = hs_lookup(mock, path, &body, &blen);
        char hdr[256];
        int  hl = snprintf(hdr, sizeof hdr,
                           "HTTP/1.0 %d %s\r\nContent-Length: "
                            "%zu\r\nConnection: close\r\n\r\n",
                           status, status == 200 ? "OK" : "Not Found", blen);
        send((SOCKET) cn.fd, hdr, hl, 0);
        /* a descriptor is far bigger than the loopback send buffer: ship it all
         */
        size_t offset = 0;
        while (body && offset < blen)
        {
            int written = send((SOCKET) cn.fd, (const char *) body + offset,
                               (int) (blen - offset), 0);
            if (written <= 0)
                break;
            offset += (size_t) written;
        }
        tm_sock_close(cn.fd);
    }
    return 0;
}

/* ---------- thread relay ---------- */

/**
 * @brief Accept one pending OR connection and initialize its channel slot.
 * @param[in,out] relay Relay owning the listener and channel table.
 * @return Accepted channel slot, or NULL when acceptance fails or no channel
 *         slot is available. TLS and responder-channel construction failures
 *         are not checked.
 */
static mchan *
accept_chans (m_relay * relay)
{
    tm_conn cn;
    memset(&cn, 0, sizeof cn);
    cn.fd  = TM_SOCK_BAD;
    int rc = tm_accept_nb(relay->or_listen, &cn);
    if (rc != 1)
        return NULL;
    mchan * chan = chan_alloc(relay);
    if (!chan)
    {
        tm_sock_close(cn.fd);
        return NULL;
    }
    chan->conn = cn;
    chan->tls  = tm_tls_new(relay->srvctx, cn.fd, 1, NULL);
    chan->ch = tm_chan_new_responder(chan->tls, relay->certs, relay->certs_len);
    /* NETINFO other_addr: the peer address (mesh runs on loopback)
       spec/tor-spec/negotiating-channels.md#NETINFO-cells;
       in_addr-style value, same convention as tm_ip4_parse (ADR-001) */
    {
        uint32_t self_ip4 = 0;
        tm_ip4_parse("127.0.0.1", &self_ip4);
        tm_chan_set_peer_ipv4(chan->ch, self_ip4);
    }
    chan->is_server = 1;
    return chan;
}

/**
 * @brief Run the relay thread's accept, channel, and stream poll loop.
 * @param[in,out] arg Relay handle passed as the thread argument; must not be
 *                    NULL.
 * @return 0 when the relay observes its stop flag.
 */
static DWORD WINAPI
relay_thread (void * arg)
{
    m_relay * relay = arg;
    while (!relay->stop)
    {
        fd_set rf;
        FD_ZERO(&rf);
        int    maxfd = 0;
        SOCKET ls    = (SOCKET) relay->or_listen;
        FD_SET(ls, &rf);
        if ((int) ls > maxfd)
            maxfd = (int) ls;
        for (int i = 0; i < MR_CHANS; i++)
            if (relay->chans[i].used && relay->chans[i].conn.fd)
            {
                FD_SET((SOCKET) relay->chans[i].conn.fd, &rf);
                if ((int) relay->chans[i].conn.fd > maxfd)
                    maxfd = (int) relay->chans[i].conn.fd;
            }
        struct timeval tv = {0, 5000}; /* 5 ms poll slice */
        select(maxfd + 1, &rf, NULL, NULL, &tv);
        accept_chans(relay);
        for (int i = 0; i < MR_CHANS; i++)
            if (relay->chans[i].used)
                pump_channel(relay, &relay->chans[i]);
        pump_streams(relay);
    }
    return 0;
}

/**
 * @brief Initialize one relay's keys, policy, listener, and certificates.
 * @param[out] relay Relay to initialize; must not be NULL.
 * @param[in] idx Zero-based relay index within material; must identify an
 *                initialized relay entry.
 * @param[in,out] material Material key material; must not be NULL. Relay ORPort
 *                         (onion router port) is filled in.
 * @param[in] port Requested ORPort in host byte order; 0 selects an ephemeral
 *                 port.
 * @return The initialized relay pointer; listener, TLS, and certificate setup
 *         failures are not reported.
 */
static m_relay *
relay_init (m_relay * relay, int idx, mocknet_material * material,
            uint16_t port)
{
    memset(relay, 0, sizeof *relay);
    relay->idx      = idx;
    relay->material = material;
    relay->keys     = &material->relays[idx];
    tm_policy_init(&relay->exit_pol);
    /* mirror the published summary, plus relay-"config" acceptance of the
     * loopback echo this mock hosts (a real operator sets such rules).
     * The explicit reject of 8.8.8.8:53 exercises ADR-011's learn path:
     * the md summary lists 53 (the client's guess passes), the ordered
     * descriptor-form rules deny anyway
     * (spec/dir-spec/server-descriptor-format.md#item:accept -
     * first match wins) -> REASON_EXITPOLICY round trip. */
    tm_policy_add(&relay->exit_pol, 0, "8.8.8.8:53");
    tm_policy_add(&relay->exit_pol, 1, "127.0.0.1:1-65535");
    tm_policy_add(&relay->exit_pol, 1, MOCK_MD_ACCEPT);
    uint16_t gotp       = 0;
    relay->or_listen    = tm_listen("127.0.0.1", port, &gotp);
    relay->keys->orport = gotp ? gotp : port;
    relay->srvctx =
        tm_tls_server_ctx_selfsigned(&relay->tls_der, &relay->tls_len);
    /* certificate chain: identity->signing, signing->TLS-cert hash
       (cert types 4/5:
       spec/tor-spec/negotiating-channels.md#CERTS-cells and
       spec/cert-spec.md#list-cert-types) */
    uint8_t thash[32];
    tm_sha256(relay->tls_der, relay->tls_len, thash);
    tm_buf cert4, cert5, certs;
    tm_buf_init(&cert4);
    tm_buf_init(&cert5);
    tm_buf_init(&certs);
    tm_torcert_build(
        &cert4, TM_CERTTYPE_IDENTITY_V_SIGNING, TM_KEYTYPE_ED25519,
        relay->keys->signing_pub, 0xFFFFFF00u /* far-future expiry h */, 1,
        relay->keys->id_pub, relay->keys->id_seed, relay->keys->id_pub);
    tm_torcert_build(&cert5, TM_CERTTYPE_SIGNING_V_TLS_CERT,
                     TM_KEYTYPE_SHA256_X509, thash, 0xFFFFFF00u, 0, NULL,
                     relay->keys->signing_seed, relay->keys->signing_pub);
    tm_cert_wire_item items[2] = {
        {TM_CERTTYPE_IDENTITY_V_SIGNING, cert4.bytes, cert4.len},
        {TM_CERTTYPE_SIGNING_V_TLS_CERT, cert5.bytes, cert5.len}};
    tm_certs_cell_build(&certs, items, 2);
    relay->certs_len =
        certs.len < sizeof relay->certs ? certs.len : sizeof relay->certs;
    memcpy(relay->certs, certs.bytes, relay->certs_len);
    tm_buf_free(&cert4);
    tm_buf_free(&cert5);
    tm_buf_free(&certs);
    return relay;
}

/* ---------- dir HTTP mock ---------- */

/**
 * @brief Serve consensus, key, and microdescriptor HTTP requests.
 * @param[in,out] arg Mock handle passed as the thread argument; must not be
 *                   NULL.
 * @return 0 when the directory thread observes its stop flag.
 */
static DWORD WINAPI
dir_thread (void * arg)
{
    tm_mocknet * mock = arg;
    while (!mock->stop)
    {
        tm_conn cn;
        memset(&cn, 0, sizeof cn);
        cn.fd = TM_SOCK_BAD;
        if (tm_accept_nb(mock->dir_listen, &cn) != 1)
        {
            Sleep(2);
            continue;
        }
        char   req[HTTP_REQ_BUF];
        fd_set rfds;
        FD_ZERO(&rfds);
        FD_SET((SOCKET) cn.fd, &rfds);
        struct timeval tv = {2, 0};
        if (select(0, &rfds, NULL, NULL, &tv) <= 0)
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
            body   = mock->cons;
            blen   = mock->cons_len;
            status = 200;
        }
        else if (!strcmp(path, TOR_DIR_KEYS_ALL))
        {
            body   = mock->keys_doc;
            blen   = mock->keys_len;
            status = 200;
        }
        else if (!strncmp(path, TOR_DIR_MICRO_PREFIX,
                          sizeof TOR_DIR_MICRO_PREFIX - 1))
        {
            /* unpadded BASE64 digests, "-"-separated:
               spec/dir-spec/directory-cache-operation.md#download-md-from-auth
             */
            const char * cur = path + sizeof TOR_DIR_MICRO_PREFIX - 1;
            tm_buf       buf;
            tm_buf_init(&buf);
            while (*cur)
            {
                const char * tok = cur;
                while (*cur && *cur != '-')
                    cur++;
                size_t tl = (size_t) (cur - tok);
                if (*cur == '-')
                    cur++;
                if (tl >= 43 && tl <= 44)
                { /* b64 of one SHA-256 digest */
                    tm_buf dg;
                    tm_buf_init(&dg);
                    if (tm_b64_dec(tok, tl, &dg) == 0 && dg.len == 32)
                    {
                        for (int i = 0; i < MOCK_MAX_RELAYS; i++)
                        {
                            if (mock->mdl[i] &&
                                !memcmp(dg.bytes, mock->mdd[i], 32))
                            {
                                if (buf.len)
                                    tm_buf_put(&buf, "\n", 1);
                                tm_buf_put(&buf, mock->mds[i], mock->mdl[i]);
                            }
                        }
                    }
                    tm_buf_free(&dg);
                }
            }
            if (buf.len)
            {
                /* single live body ptr for this thread: free the previous reply
                 */
                static char * dyn;
                free(dyn);
                dyn = (char *) buf.bytes;
                tm_buf_init(&buf);
                body   = dyn;
                blen   = dyn ? strlen(dyn) : 0;
                status = blen ? 200 : 404;
            }
            tm_buf_free(&buf);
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

/**
 * @brief Serve the local TCP echo service.
 * @param[in,out] arg Mock handle passed as the thread argument; must not be
 *                   NULL.
 * @return 0 when the echo thread observes its stop flag.
 */
static DWORD WINAPI
echo_thread (void * arg)
{
    tm_mocknet * mock = arg;
    while (!mock->echo_stop)
    {
        fd_set rfds;
        FD_ZERO(&rfds);
        FD_SET((SOCKET) mock->echo_listen, &rfds);
        struct timeval tv = {0, 10000};
        if (select(0, &rfds, NULL, NULL, &tv) <= 0)
            continue;
        struct sockaddr_in sa;
        int                sl = sizeof sa;
        SOCKET             sock =
            accept((SOCKET) mock->echo_listen, (struct sockaddr *) &sa, &sl);
        if (sock == INVALID_SOCKET)
            continue;
        u_long nb = 0; /* blocking mode for the simple echo */
        ioctlsocket(sock, FIONBIO, &nb);
        char buf[8192];
        for (;;)
        {
            fd_set rr;
            FD_ZERO(&rr);
            FD_SET(sock, &rr);
            struct timeval tv2 = {2, 0};
            if (select(0, &rr, NULL, NULL, &tv2) <= 0)
                break;
            int n = recv(sock, buf, sizeof buf, 0);
            if (n <= 0)
                break;
            int offset = 0;
            while (offset < n)
            {
                int written = send(sock, buf + offset, n - offset, 0);
                if (written <= 0)
                {
                    n = -1;
                    break;
                }
                offset += written;
            }
            if (n < 0)
                break;
        }
        closesocket(sock);
    }
    return 0;
}

/* ---------- public API ---------- */

tm_mocknet *
tm_mocknet_start (const tm_mockcfg * cfg)
{
    tm_mocknet * mock = tm_calloc(sizeof *mock);
    if (!mock)
        return NULL;
    gp_mock        = mock;
    mock->n_relays = cfg && cfg->n_relays > 0 ? cfg->n_relays : 3;
    mock->hsdir =
        cfg && cfg->hsdir > 0 && cfg->hsdir <= cfg->n_relays ? cfg->hsdir : 0;
    if (mocknet_build_material(&mock->material, mock->n_relays) != 0)
    {
        free(mock);
        return NULL;
    }
    if (mock->hsdir && mocknet_hs_material(&mock->material) != 0)
    {
        mocknet_material_free(&mock->material);
        free(mock);
        return NULL;
    }

    /* relay sockets on dynamic ports */
    for (int i = 0; i < mock->n_relays; i++)
    {
        relay_init(&mock->relays[i], i, &mock->material, 0);
        mock->relays[i].is_hsdir = mock->hsdir == i + 1;
    }
    if (mock->hsdir)
    {
        /* the HSDir's own directory port, published in its r-line: created
         * before the consensus so the document can carry the real number
         * (spec/dir-spec/consensus-formats.md#item:r) */
        uint16_t hp          = 0;
        mock->hs_listen      = tm_listen("127.0.0.1", 0, &hp);
        mock->hs_port        = hp;
        mock->material.hsdir = mock->hsdir;
        mock->material.dirports[mock->hsdir - 1] = hp;
        for (int i = 0; i < MOCK_HS_SLOTS; i++)
            mock->hs_slots[i].desc_buf = tm_malloc(MOCK_HS_DESC_BUF);
        if (hp == 0 || !mock->hs_slots[0].desc_buf ||
            !mock->hs_slots[1].desc_buf || !mock->hs_slots[2].desc_buf ||
            !mock->hs_slots[3].desc_buf)
        {
            for (int i = 0; i < MOCK_HS_SLOTS; i++)
                free(mock->hs_slots[i].desc_buf);
            mocknet_material_free(&mock->material);
            free(mock);
            gp_mock = NULL;
            return NULL;
        }
    }

    /* md documents for the final ORPorts */
    for (int i = 0; i < mock->n_relays; i++)
    {
        mock->ports[i] = mock->relays[i].keys->orport;
        char    md[2048];
        uint8_t dg[32];
        size_t  len =
            mocknet_microdesc(&mock->material.relays[i], md, sizeof md, dg);
        mock->mds[i] = tm_malloc(len + 1);
        if (!mock->mds[i])
        {
            for (int j = 0; j < i; j++)
                free(mock->mds[j]);
            if (mock->hsdir)
                for (int j = 0; j < MOCK_HS_SLOTS; j++)
                    free(mock->hs_slots[j].desc_buf);
            mocknet_material_free(&mock->material);
            free(mock);
            gp_mock = NULL;
            return NULL;
        }
        memcpy(mock->mds[i], md, len + 1);
        mock->mdl[i] = len;
        memcpy(mock->mdd[i], dg, 32);
    }
    mock->cons     = mocknet_consensus(&mock->material, mock->mdl, mock->mdd,
                                       mock->ports, &mock->cons_len);
    mock->keys_doc = mocknet_keys_all(&mock->material, &mock->keys_len);
    if (!mock->cons || !mock->keys_doc)
    {
        free(mock->cons);
        free(mock->keys_doc);
        for (int i = 0; i < mock->n_relays; i++)
            free(mock->mds[i]);
        if (mock->hsdir)
            for (int i = 0; i < MOCK_HS_SLOTS; i++)
                free(mock->hs_slots[i].desc_buf);
        mocknet_material_free(&mock->material);
        free(mock);
        gp_mock = NULL;
        return NULL;
    }
    uint16_t dp      = 0;
    mock->dir_listen = tm_listen("127.0.0.1", 0, &dp);
    mock->dir_port   = dp;
    /* stream echo target */
    mock->echo_listen = (SOCKET) tm_listen("127.0.0.1", 0, &mock->echo_port);
    for (int i = 0; i < mock->n_relays; i++)
        mock->relays[i].thread =
            CreateThread(NULL, 0, relay_thread, &mock->relays[i], 0, NULL);
    mock->dir_thread = CreateThread(NULL, 0, dir_thread, mock, 0, NULL);
    if (mock->hsdir)
        mock->hs_thread = CreateThread(NULL, 0, hsdir_thread, mock, 0, NULL);
    mock->echo_thread = CreateThread(NULL, 0, echo_thread, mock, 0, NULL);
    Sleep(50); /* grace for thread startup */
    return mock;
}

void
tm_mocknet_stop (tm_mocknet * mock)
{
    if (!mock)
        return;
    mock->stop = mock->echo_stop = mock->hs_stop = 1;
    for (int i = 0; i < mock->n_relays; i++)
    {
        mock->relays[i].stop = 1;
        WaitForSingleObject(mock->relays[i].thread, MOCK_JOIN_MS);
        CloseHandle(mock->relays[i].thread);
    }
    WaitForSingleObject(mock->dir_thread, MOCK_JOIN_MS);
    CloseHandle(mock->dir_thread);
    if (mock->hsdir)
    {
        WaitForSingleObject(mock->hs_thread, MOCK_JOIN_MS);
        CloseHandle(mock->hs_thread);
        tm_sock_close(mock->hs_listen);
        for (int i = 0; i < MOCK_HS_SLOTS; i++)
        {
            mock->hs_slots[i].ready = 0;
            free(mock->hs_slots[i].desc_buf);
            mock->hs_slots[i].desc_buf = NULL;
        }
    }
    WaitForSingleObject(mock->echo_thread, MOCK_JOIN_MS);
    CloseHandle(mock->echo_thread);
    for (int i = 0; i < mock->n_relays; i++)
    {
        tm_policy_free(&mock->relays[i].exit_pol);
        for (int k = 0; k < MR_CHANS; k++)
            chan_free(&mock->relays[i].chans[k]);
        for (int k = 0; k < MR_CIRCS; k++)
            circ_free(&mock->relays[i].circs[k]);
        tm_sock_close(mock->relays[i].or_listen);
        tm_tlsctx_free(mock->relays[i].srvctx);
        if (mock->relays[i].tls_der)
            OPENSSL_free(mock->relays[i].tls_der);
    }
    for (int i = 0; i < mock->n_relays; i++)
        free(mock->mds[i]);
    free(mock->cons);
    free(mock->keys_doc);
    tm_sock_close((tm_sock) mock->echo_listen);
    tm_sock_close(mock->dir_listen);
    mocknet_material_free(&mock->material);
    free(mock);
    gp_mock = NULL;
}

uint16_t
tm_mocknet_echo_port (tm_mocknet * mock)
{
    return mock->echo_port;
}
uint16_t
tm_mocknet_dir_port (tm_mocknet * mock)
{
    return mock->dir_port;
}
const char *
tm_mocknet_dir_ip (tm_mocknet * mock)
{
    (void) mock;
    return "127.0.0.1";
}

/* ---------- onion-service role ---------- */

int
tm_mocknet_hs_serve (tm_mocknet * mock, const uint8_t blinded[32],
                     const uint8_t * desc, size_t len)
{
    if (!mock || !mock->hsdir || !desc || len == 0 || len > MOCK_HS_DESC_BUF)
        return -1;
    int slot = -1, wild = -1;
    for (int i = 0; i < MOCK_HS_SLOTS; i++)
    {
        struct mock_hs_slot * hslot = &mock->hs_slots[i];
        if (!hslot->ready)
        {
            if (slot < 0)
                slot = i;
            continue;
        }
        if (!hslot->bound && wild < 0)
            wild = i;
        if (hslot->bound && blinded && !memcmp(hslot->blinded, blinded, 32))
        {
            slot = i; /* replace what is already indexed under this z */
            break;
        }
    }
    if (slot < 0)
        slot = wild;
    if (slot < 0)
        return -1;
    struct mock_hs_slot * hslot = &mock->hs_slots[slot];
    memcpy(hslot->desc_buf, desc, len);
    hslot->len   = len;
    hslot->bound = blinded != NULL;
    if (blinded)
        memcpy(hslot->blinded, blinded, 32);
    else
        memset(hslot->blinded, 0, 32);
    /* initial publication sets ready after the fields; replacement does not
     * clear ready before rewriting an already-published slot */
    TEST_INTERLOCKED_EXCHANGE(&hslot->ready, 1);
    return 0;
}

int
tm_mocknet_hs_requests (tm_mocknet * mock)
{
    return mock && mock->hsdir ? (int) mock->hs_requests : 0;
}
uint16_t
tm_mocknet_hs_dirport (tm_mocknet * mock)
{
    return mock && mock->hsdir ? mock->hs_port : 0;
}
const char *
tm_mocknet_hs_addr (tm_mocknet * mock)
{
    return mock && mock->hsdir ? mock->material.hs.addr : NULL;
}
void
tm_mocknet_hs_identity (tm_mocknet * mock, uint8_t seed32[32],
                        uint8_t pub32[32])
{
    if (!mock || !mock->hsdir)
        return;
    if (seed32)
        memcpy(seed32, mock->material.hs.id_seed, 32);
    if (pub32)
        memcpy(pub32, mock->material.hs.id_pub, 32);
}

size_t
tm_mocknet_last_begin (tm_mocknet * mock, uint8_t * out, size_t cap)
{
    /* Copy the first nonzero per-relay BEGIN capture (ADR-009 byte-exact
     * assert); return its recorded incoming length. */
    for (int i = 0; mock && i < mock->n_relays; i++)
    {
        if (mock->relays[i].last_begin_len)
        {
            size_t n = mock->relays[i].last_begin_len;
            if (n > cap)
                n = cap;
            memcpy(out, mock->relays[i].last_begin, n);
            return mock->relays[i].last_begin_len;
        }
    }
    return 0;
}
size_t
tm_mocknet_last_end (tm_mocknet * mock, uint8_t * out, size_t cap)
{
    /* Copy the first nonzero per-relay END capture:
     * spec/tor-spec/closing-streams.md says
     * the body begins with a single reason byte (ADR-009). Return its recorded
     * incoming length. */
    for (int i = 0; mock && i < mock->n_relays; i++)
    {
        if (mock->relays[i].last_end_len)
        {
            size_t n = mock->relays[i].last_end_len;
            if (n > cap)
                n = cap;
            memcpy(out, mock->relays[i].last_end, n);
            return mock->relays[i].last_end_len;
        }
    }
    return 0;
}
int
tm_mocknet_exit_denies (tm_mocknet * mock)
{
    int n = 0;
    for (int i = 0; mock && i < mock->n_relays; i++)
        n += mock->relays[i].exit_denies;
    return n; /* ADR-011 policy-rejection responses generated */
}

int
tm_mocknet_n_relays (tm_mocknet * mock)
{
    return mock ? mock->n_relays : 0;
}
uint16_t
tm_mocknet_relay_port (tm_mocknet * mock, int relay_idx)
{
    if (!mock || relay_idx < 0 || relay_idx >= mock->n_relays)
        return 0;
    return mock->relays[relay_idx].keys->orport;
}
void
tm_mocknet_relay_ed (tm_mocknet * mock, int relay_idx, uint8_t out32[32])
{
    if (!mock || relay_idx < 0 || relay_idx >= mock->n_relays)
        return;
    memcpy(out32, mock->relays[relay_idx].keys->id_pub, 32);
}
void
tm_mocknet_relay_onion (tm_mocknet * mock, int relay_idx, uint8_t out32[32])
{
    if (!mock || relay_idx < 0 || relay_idx >= mock->n_relays)
        return;
    memcpy(out32, mock->relays[relay_idx].keys->onion_pub, 32);
}
void
tm_mocknet_relay_signing (tm_mocknet * mock, int relay_idx, uint8_t out32[32])
{
    if (!mock || relay_idx < 0 || relay_idx >= mock->n_relays)
        return;
    memcpy(out32, mock->relays[relay_idx].keys->signing_pub, 32);
}
