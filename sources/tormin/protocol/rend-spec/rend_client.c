/* tormin - v3 onion services CLIENT ENGINE (PHASE B).
 * Pipeline (normative home cited at each step, all under docs/torspec/):
 *   1. validate the address rend-spec/deriving-keys.md:450-468
 *   2. anonymous descriptor fetch over dedicated three-hop
 *      RELAY_BEGIN_DIR circuits tor-spec/opening-streams.md:144-168
 *                                              rend-spec/deriving-keys.md:425-437
 *      (ADR-012 decision 1: the network refuses single-hop requests)
 *   3. two-layer envelope decrypt + parse      rend-spec/hsdesc-encrypt.md
 * (rend_intro.c)
 *   4. RP circuit + ESTABLISH_RENDEZVOUS rend-spec/rendezvous-protocol.md:24-48
 *   5. intro circuit + INTRODUCE1 rend-spec/introduction-protocol.md:278-357
 *   6. RENDEZVOUS2 + hs-ntor finish rend-spec/rendezvous-protocol.md:53-91
 *   7. streams, BEGIN ":port" rend-spec/managing-streams.md:5-32 HS relay
 * commands 32..40: rend-spec/overview.md:188-245. Circuit construction mirrors
 * build.c (tor-spec/creating-circuits.md, tor-spec/create-created-cells.md)
 * with a caller-chosen final hop.
 */

#ifndef _CRT_SECURE_NO_WARNINGS
#define _CRT_SECURE_NO_WARNINGS /* sscanf/getenv: MSVC deprecation is not a    \
                                 * behavior issue for this C99 code */
#endif
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "rend_client.h"
#include "../tor-spec/circuit.h"
#include "../tor-spec/channel.h"
#include "../tor-spec/ntor.h"
#include "../path-spec/pathsel.h"
#include "../tor-spec/relaymsg.h"
#include "../tor-spec/crypto.h"
#include "../dir-spec/microdesc.h"
#include "../dir-spec/cache.h"
#include "../common/net.h"
#include "../tor-spec/tls.h"
#include "../common/proto.h"
#include "rend.h"
#include "../common/util.h"

#define HS_INTRO_BODY_MAX                                                      \
    490                  /* INTRODUCE1/2 padded to 490, MUST NOT exceed        \
                          * (docs/torspec/spec/rend-spec/introduction-protocol.md:462-472) */
#define HS_OC_MAX 4      /* engineering: dir, RP and intro at once */
#define HS_TRIED_MAX 256 /* candidate-relay bookkeeping */

/* pathsel.h and rend.h do not declare these; prototype them so the calls
 * below are not implicit declarations (definitions: pathsel.c:109 and
 * rend.c). */
int tm_path_pick_one (tm_consensus * cons, int role, uint16_t want_port,
                      const int * already, int n_already);
int tm_hs_fetch_phase_ed (tm_bootstrap * boot, const char * onion_address,
                          int phase, uint64_t * period_out, uint8_t blinded[32],
                          uint8_t        subcred[32], const uint8_t (*eds)[32],
                          tm_hs_hsdirs * out);

/* --- self-explanatory, bounded descriptor-fetch attempts -------------------
 * One onion descriptor fetch against one HSDir is one ATTEMPT, and every
 * attempt narrates itself as it goes:
 *
 *      hsdir[N] stage=S elapsed=Ems <facts>
 *
 * N is the attempt's ordinal in the run (0 labels the steps taken before any
 * circuit exists), S is the protocol step just finished and E is the
 * milliseconds since the attempt began. A live cycle therefore always says
 * where it is standing instead of going quiet. Two budgets bound it: every
 * wait inside one attempt is clamped to HS_ATTEMPT_CAP_MS and the attempt's
 * circuit is destroyed when that cap fires (the sweep then moves to the next
 * ranked directory, tor-spec/tearing-down-circuits.md), while
 * tm_hs_fetch_set_budget() puts one deadline over the whole run so a test can
 * say "210 seconds, no more". Both are engineering budgets, not protocol
 * values (docs/CODING_STYLE.md); the protocol side is
 * docs/torspec/spec/rend-spec/deriving-keys.md#CLIENTFETCH.
 * tormin/rend_client.h belongs to another owner, so the four entry points at
 * the bottom of this file are declared where they are used
 * (tests/live/lt_onion.c). */
/* hard wall-clock cap for ONE fetch attempt */
#define HS_ATTEMPT_CAP_MS 25000
/* inbound cells logged per attempt/circuit */
#define HS_PROBE_CELL_LOG 24
/* bytes of the first DATA line echoed */
#define HS_HEAD_LOG 24

/* Rows of the summary table tm_hs_fetch_stats() hands back: the timed stages
 * first, then the outcome counters (count only, no duration). */
enum
{
    HS_ST_CHANNEL = 0, /* TCP connect + channel handshake with the guard */
    HS_ST_HOP1,        /* CREATE2 -> CREATED2 at the guard */
    HS_ST_HOP2,        /* EXTEND2 -> EXTENDED2, the middle hop */
    HS_ST_HOP3,        /* EXTEND2 -> EXTENDED2, the directory itself */
    HS_ST_MD,          /* a microdescriptor the attempt had to look up */
    HS_ST_BEGINDIR,    /* RELAY_BEGIN_DIR sent -> CONNECTED */
    HS_ST_FIRSTDATA,   /* RELAY_BEGIN_DIR sent -> the first DATA cell */
    HS_ST_HTTP,        /* the GET sent -> the body complete */
    HS_ST_ATTEMPT,     /* the whole attempt, candidate to decision */
    HS_CT_PROBE,       /* attempts started */
    HS_CT_DESC,        /* a document that passed the outer checks */
    HS_CT_CONNECT,     /* CONNECTED on the directory stream */
    HS_CT_END,         /* END received on the directory stream */
    HS_CT_HTTPFAIL,    /* no HTTP answer, or any status but 200 */
    HS_CT_MDFAIL,      /* the candidate's microdescriptor was unusable */
    HS_CT_NOBUILD,     /* the attempt's circuit never came up */
    HS_CT_TIMEOUT,     /* a wait that ran out on its own budget */
    HS_CT_CAP,         /* waits cut short by the per-attempt cap */
    HS_CT_BUDGET,      /* probing stopped by the cap or the run's budget */
    HS_N_ROWS
};

static const char * const HS_ROW_NAMES[HS_N_ROWS] = {
    "channel",       "hop1_create",    "hop2_extend", "hop3_extend",
    "md_fetch",      "begin_dir_conn", "first_data",  "http_body",
    "attempt_total", "probe",          "descriptor",  "connected",
    "end_received",  "http_fail",      "md_unusable", "build_fail",
    "timeout",       "attempt_cap",    "budget_stop"};

static long      hs_row_count[HS_N_ROWS];
static long long hs_row_total_ms[HS_N_ROWS], hs_row_max_ms[HS_N_ROWS];

static int64_t
           g_fetch_deadline;  /* monotonic end of the run's budget, 0 = none */
static int g_fetch_budget_ms; /* what tm_hs_fetch_set_budget was given */
static int g_probe_cap;       /* attempts per budget window, 0 = no cap */
static int g_ranked_only; /* with a cap: the ranked ring, not the fallback */
static int g_probes_done; /* attempts started inside the budget window */
static int g_probe_seq;   /* the ordinal printed as hsdir[%d] */

/* [WHERE-HSDESC] ranking needs the ed25519 identity of every HSDir in the
 * consensus, and that table describes the CONSENSUS, not a client: keep the
 * first one built for a consensus and let every later client share it, or a
 * live cycle pays thousands of microdescriptor downloads once per
 * tm_hsclient. A table for a different consensus stays client-owned.
 * (dir-spec/computing-microdescriptors.md:312-325) */
static uint8_t (*g_eds)[32];
static tm_consensus * g_eds_cons;
static int64_t        g_eds_valid_after;
static size_t         g_eds_n;
static int            g_eds_ready;

typedef struct tm_oc
{
    struct tm_hsclient * cli;
    int                  in_use;
    int                  dead;
    tm_chan *            ch;
    tm_circuit *         circ;
    uint32_t             cid;
    int g_i, m_i; /* consensus indexes of hop 1 and hop 2, -1 while unset */
    int nops;
    int rp_flag;   /* this circuit terminates at our rendezvous point */
    int is_dir;    /* dedicated three-hop directory circuit
                    * (docs/torspec/spec/tor-spec/opening-streams.md#directory;
                    * ADR-012 decision 1) */
    int e2e_ready; /* rendezvous joined (rendezvous-protocol.md:110-117) */
    tm_hs_e2e e2e;
    /* legacy circuit flow control (docs/torspec/spec/tor-spec/flow-control.md)
     */
    uint32_t pack_w, deliv_w;
    uint32_t out_data, in_data;
    uint8_t  trig_fwd[20], trig_bwd[20];
    /* captured events (pump dispatch -> waiter) */
    int      ev_created;
    tm_buf   created;
    int      ev_ext;
    uint8_t  ext2[EXT2_BODY_BUF];
    size_t   ext2_len;
    int      ev_conn;
    int      ev_end;
    int      end_reason;
    tm_buf   dir_rx;
    uint16_t dir_sid;
    int      ev_ack;
    int      ack_status;
    int      ev_established;
    int      ev_rend2;
    /* HANDSHAKE_INFO arrives padded toward the legacy 168-byte RENDEZVOUS
     * body rule: 64 real bytes + random pad
     * (docs/torspec/spec/rend-spec/rendezvous-protocol.md:134-137), so 148 is
     * the normal live length - an old 128-byte buffer dropped it in silence. */
    uint8_t              rend2[TM_RELAY_BODY_LEN];
    size_t               rend2_len;
    struct tm_hsstream * streams;
    /* fetch-attempt instrumentation: one probe explains and bounds itself */
    int     probing;        /* this circuit is one descriptor-fetch attempt */
    int     probe_id;       /* the hsdir[%d] ordinal of this attempt */
    int64_t probe_t0;       /* monotonic instant the attempt began */
    int64_t probe_deadline; /* attempt cap, already clamped to the run budget */
    int64_t probe_mark;     /* instant the stage being timed started */
    const char * probe_wait;  /* the wait in progress, named in timeout lines */
    int          probe_cells; /* inbound cells logged for this attempt so far */
    int          probe_cap_hit;    /* the per-attempt cap cut a wait short */
    int          probe_first_data; /* the first DATA line has been echoed */
    int          probe_end_logged; /* the attempt's closing line is written */
} tm_oc;

struct tm_hsstream
{
    struct tm_hsclient * cli;
    tm_oc *              oc;
    uint16_t             sid;
    uint32_t             in_data; /* DATA-bearing cells received */
    int                  state;   /* 0 new, 1 connected, 2 remote END, 3 dead */
    int                  end_reason;
    tm_buf               rx;
    struct tm_hsstream * next;  /* on the circuit */
    struct tm_hsstream * gnext; /* per-client registry */
    struct tm_hsstream * anext; /* process-wide registry for API dispatch */
};

struct tm_hsclient
{
    tm_bootstrap * boot;
    tm_tlsctx *    tlsctx;
    tm_oc          ocs[HS_OC_MAX];
    char           onion[TM_HS_ADDR_CAP]; /* normalized 56 chars + ".onion"
                                           * (rend-spec/encoding-onion-addresses.md:10-17)
                                           */
    uint8_t       pub[32];
    uint8_t       blinded[32], subcred[32];
    tm_hs_service svc;
    int           have_svc;
    uint8_t       cookie[TM_HS_REND_COOKIE_LEN]; /* 20 random bytes
                                                  * (rendezvous-protocol.md:26-38) */
    uint8_t rp_link[TM_HS_LINK_MAX]; /* RP link block echoed in INTRODUCE1
                                      * (introduction-protocol.md:422-426) */
    size_t  rp_link_len;
    uint8_t rp_onion[32]; /* KP_ntor of the RP: the ONION_KEY
                           * (introduction-protocol.md:454-460) */
    int rp_idx;  /* consensus index of the live RP, -1 until one stands */
    int rp_prev; /* the RP of the last open attempt: never picked twice
                  * in a row (rendezvous-protocol.md:34-38 asks a fresh
                  * rendezvous per connection attempt) */
    int ban[HS_TRIED_MAX]; /* relays this client already used as an HSDir or on
                            * an introduction path: never an RP (see pick_rp) */
    int               n_ban;
    tm_hs_ntor_client ntor;
    uint8_t (*hseds)[32]; /* consensus-indexed ed25519 identities of the HSDir
                           * relays, learned from their microdescriptors: the
                           * network's consensus is method 38 without
                           * "id ed25519" lines, and [WHERE-HSDESC] ranks on
                           * KP_relayid_ed (deriving-keys.md:169-177,
                           * dir-spec/computing-microdescriptors.md:312-325) */
    tm_hsstream * gstreams;
    int      hseds_owned; /* 1 when this client must free its identity table */
    uint16_t next_sid;
    int      stage;
    char     stage_msg[200];
};

static const char * const STAGE_NAMES[] = {
    "none", "fetch", "decrypt", "rendezvous", "intro", "handshake", "stream"};

const char *
tm_hsclient_stage_name (int stage)
{
    if (stage < 0 ||
        stage >= (int) (sizeof STAGE_NAMES / sizeof STAGE_NAMES[0]))
        return "none";
    return STAGE_NAMES[stage];
}

static tm_hsstream * g_all_streams; /* process-wide, for public-API dispatch */

/* --- forward declarations ------------------------------------------------ */
static void oc_destroy (tm_oc * oc);
static int  pump_once_all (tm_hsclient * c, int wait_ms);
static int  hs_wait (tm_hsclient * c, tm_oc * oc, int * flag, int timeout_ms);
static int  open_channel_to (tm_hsclient * c, tm_oc * oc, const char * ip,
                             uint16_t port, const uint8_t ed[32]);
static int  oc_first_hop (tm_hsclient * c, tm_oc * oc, tm_microdesc * md);
static int oc_extend_to (tm_hsclient * c, tm_oc * oc, const uint8_t * linkblock,
                         size_t blen, tm_microdesc * md);
static uint16_t hs_next_sid (tm_hsclient * c);
static void     stream_detach (tm_hsstream * s);
static int      hs_build_three (tm_hsclient * c, tm_oc * oc, int final_idx,
                                const tm_hs_intro * ip_link, int store_rp,
                                int timeout_ms);

/* the hop a relay message is addressed to, read from the circuit itself:
 * oc->nops mirrors the count and lags the truth after a failed EXTEND */
static int
oc_last_hop (const tm_oc * oc)
{
    return oc && oc->circ ? tm_circuit_nops(oc->circ) : 0;
}

static void
fail_at (tm_hsclient * c, int stage, const char * fmt, ...)
{
    va_list ap;
    c->stage = stage;
    va_start(ap, fmt);
    vsnprintf(c->stage_msg, sizeof c->stage_msg, fmt, ap);
    va_end(ap);
    tm_log(TM_LOG_W, "onion stage=%s: %s", tm_hsclient_stage_name(stage),
           c->stage_msg);
}

static int
in_tried (const int * list, int n, int idx)
{
    for (int i = 0; i < n; i++)
        if (list[i] == idx)
            return 1;
    return 0;
}

/* --- the attempt's own narration (see the block above) ------------------- */

static void
hs_row_add (int row, long long ms)
{
    if (row < 0 || row >= HS_N_ROWS)
        return;
    hs_row_count[row]++;
    if (ms > 0)
    {
        hs_row_total_ms[row] += ms;
        if (ms > hs_row_max_ms[row])
            hs_row_max_ms[row] = ms;
    }
}

/* one line of an attempt's story. Silent for a circuit that is not one of the
 * instrumented fetch attempts, so RP and introduction circuits keep their
 * existing, quieter logs. */
static void
hs_probe_log (const tm_oc * oc, const char * stage, const char * fmt, ...)
{
    char    tail[256];
    va_list ap;
    if (!oc || !oc->probing)
        return;
    va_start(ap, fmt);
    vsnprintf(tail, sizeof tail, fmt, ap);
    va_end(ap);
    tm_log(TM_LOG_D, "hsdir[%d] stage=%s elapsed=%lldms %s", oc->probe_id,
           stage, (long long) (tm_mono_ms() - oc->probe_t0), tail);
}

/* the same line for the steps taken before any candidate is chosen */
static void
hs_run_log (int64_t t0, const char * stage, const char * fmt, ...)
{
    char    tail[256];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(tail, sizeof tail, fmt, ap);
    va_end(ap);
    tm_log(TM_LOG_D, "hsdir[0] stage=%s elapsed=%lldms %s", stage,
           (long long) (tm_mono_ms() - t0), tail);
}

/* one of the ways an onion circuit ends quietly. Named by slot as well as by
 * attempt, so a death inside a probe and a death outside one are both visible
 * in the log (docs/torspec/spec/tor-spec/tearing-down-circuits.md). */
static void
hs_slot_death (tm_oc * oc, int slot, const char * what, const char * fmt, ...)
{
    char    tail[160];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(tail, sizeof tail, fmt, ap);
    va_end(ap);
    tm_log(TM_LOG_D, "onion slot=%d cid=%08x death=%s %s", slot,
           (unsigned) (oc ? oc->cid : 0), what, tail);
    if (oc && oc->probing)
    {
        hs_probe_log(oc, "death", "slot=%d what=%s %s", slot, what, tail);
    }
}

/* the label a wait is running under, so its timeout line names the stage */
static void
hs_probe_wait (tm_oc * oc, const char * what)
{
    if (oc)
        oc->probe_wait = what;
}

/* account for one stage of an attempt: the hop it addressed, whether it
 * answered and how long that took */
static void
hs_probe_hop (tm_oc * oc, const char * stage, int row, const tm_cons_relay * r,
              int ok, int64_t started)
{
    int64_t   now  = tm_mono_ms();
    long long dur  = (long long) (now - started);
    int       hops = oc && oc->circ ? tm_circuit_nops(oc->circ) : 0;
    if (!oc || !oc->probing)
        return;
    if (ok)
        hs_row_add(row, dur);
    if (r)
        hs_probe_log(oc, stage,
                     "nick=%s ip=%s:%u outcome=%s dur=%lldms hops=%d", r->nick,
                     r->address, (unsigned) r->orport, ok ? "ok" : "FAILED",
                     dur, hops);
    else
        hs_probe_log(oc, stage, "nick=- ip=- outcome=%s dur=%lldms hops=%d",
                     ok ? "ok" : "FAILED", dur, hops);
}

/* a wait inside an attempt ran out: say which stage, and whether the
 * per-attempt cap or the caller's own budget was the binding one */
static void
hs_probe_missed (tm_oc * oc, const char * what, int64_t hard)
{
    int capped;
    if (!oc || !oc->probing)
    {
        tm_log(TM_LOG_D, "tormin: %s ran out of its %lldms budget", what,
               (long long) (hard - tm_mono_ms()));
        return;
    }
    capped = oc->probe_deadline && tm_mono_ms() >= oc->probe_deadline;
    if (capped)
    {
        oc->probe_cap_hit = 1;
        hs_row_add(HS_CT_CAP, 0);
    }
    else
    {
        hs_row_add(HS_CT_TIMEOUT, 0);
    }
    hs_probe_log(oc, capped ? "cap" : "timeout",
                 "wait=%s due_in=%lldms attempt_cap=%dms", what,
                 (long long) (hard - tm_mono_ms()), HS_ATTEMPT_CAP_MS);
}

/* milliseconds an attempt may still spend: its own cap, the caller's
 * deadline and the run's budget, whichever bites first (never below 1) */
static int64_t
hs_probe_left_ms (const tm_oc * oc, int64_t deadline)
{
    int64_t left = deadline - tm_mono_ms();
    if (oc && oc->probing && oc->probe_deadline &&
        oc->probe_deadline < deadline)
    {
        left = oc->probe_deadline - tm_mono_ms();
    }
    if (left < 1)
        left = 1;
    return left;
}

/* 1 while this attempt may still echo the cells that arrive for it */
static int
hs_probe_want_cell (tm_oc * oc)
{
    if (!oc || !oc->probing)
        return 0;
    if (oc->probe_cells >= HS_PROBE_CELL_LOG)
        return 0;
    oc->probe_cells++;
    return 1;
}

/* the last cell of an attempt: how it ended, and the cap stops applying */
static void
hs_probe_end (tm_oc * oc, const char * outcome)
{
    int64_t now;
    if (!oc || !oc->probing || oc->probe_end_logged)
        return;
    now = tm_mono_ms();
    hs_row_add(HS_ST_ATTEMPT, (long long) (now - oc->probe_t0));
    hs_probe_log(oc, "end_attempt", "outcome=%s dur=%lldms", outcome,
                 (long long) (now - oc->probe_t0));
    oc->probe_end_logged = 1;
    oc->probing          = 0;
    oc->probe_deadline   = 0;
    oc->probe_wait       = NULL;
}

/* one microdescriptor lookup, named by the role it plays in the attempt */
static int
hs_probe_md (tm_oc * oc, const char * role, tm_consensus * cons, int idx,
             tm_microdesc * md)
{
    int64_t t0  = tm_mono_ms();
    int     rc  = tm_boot_fetch_one_md(cons, idx, md);
    int64_t dur = tm_mono_ms() - t0;
    if (oc && oc->probing)
    {
        hs_row_add(HS_ST_MD, (long long) dur);
        hs_probe_log(oc, "md_fetch",
                     "role=%s nick=%s outcome=%s dur=%lldms ntor=%d", role,
                     cons->r[idx].nick, rc ? "FAILED" : "ok", (long long) dur,
                     rc ? 0 : md->has_ntor);
    }
    return rc;
}

/* the first maxb bytes of a wire line, made printable for one log line */
static void
hs_head_text (const uint8_t * p, size_t n, size_t maxb, char * out, size_t cap)
{
    size_t i, j = 0;
    if (n > maxb)
        n = maxb;
    for (i = 0; i < n && j + 6 < cap; i++)
    {
        if (p[i] >= 0x20 && p[i] < 0x7f)
        {
            out[j++] = (char) p[i];
        }
        else if (p[i] == '\r')
        {
            out[j++] = '\\';
            out[j++] = 'r';
        }
        else if (p[i] == '\n')
        {
            out[j++] = '\\';
            out[j++] = 'n';
        }
        else
        {
            j +=
                (size_t) snprintf(out + j, cap - j, "\\x%02x", (unsigned) p[i]);
        }
    }
    out[j] = 0;
}

static const char *
hs_cell_name (uint8_t cmd)
{
    switch (cmd)
    {
        case TM_CMD_PADDING:
            return "PADDING";
        case TM_CMD_RELAY:
            return "RELAY";
        case TM_CMD_DESTROY:
            return "DESTROY";
        case TM_CMD_VERSIONS:
            return "VERSIONS";
        case TM_CMD_NETINFO:
            return "NETINFO";
        case TM_CMD_RELAY_EARLY:
            return "RELAY_EARLY";
        case TM_CMD_CREATE2:
            return "CREATE2";
        case TM_CMD_CREATED2:
            return "CREATED2";
        case TM_CMD_PADDING_NEGOTIATE:
            return "PADDING_NEGOTIATE";
        case TM_CMD_CERTS:
            return "CERTS";
        case TM_CMD_AUTH_CHALLENGE:
            return "AUTH_CHALLENGE";
        case TM_CMD_AUTHENTICATE:
            return "AUTHENTICATE";
        default:
            return "CELL?";
    }
}

static const char *
hs_relay_name (uint8_t cmd)
{
    switch (cmd)
    {
        case TM_RELAY_BEGIN:
            return "BEGIN";
        case TM_RELAY_DATA:
            return "DATA";
        case TM_RELAY_END:
            return "END";
        case TM_RELAY_CONNECTED:
            return "CONNECTED";
        case TM_RELAY_SENDME:
            return "SENDME";
        case TM_RELAY_TRUNCATED:
            return "TRUNCATED";
        case TM_RELAY_RESOLVED:
            return "RESOLVED";
        case TM_RELAY_BEGIN_DIR:
            return "BEGIN_DIR";
        case TM_RELAY_EXTEND2:
            return "EXTEND2";
        case TM_RELAY_EXTENDED2:
            return "EXTENDED2";
        case TM_HSRELAY_ESTABLISH_REND:
            return "ESTABLISH_RENDEZVOUS";
        case TM_HSRELAY_RENDEZVOUS_ESTABLISHED:
            return "RENDEZVOUS_ESTABLISHED";
        case TM_HSRELAY_INTRODUCE1:
            return "INTRODUCE1";
        case TM_HSRELAY_INTRODUCE2:
            return "INTRODUCE2";
        case TM_HSRELAY_RENDEZVOUS1:
            return "RENDEZVOUS1";
        case TM_HSRELAY_RENDEZVOUS2:
            return "RENDEZVOUS2";
        case TM_HSRELAY_INTRO_ESTABLISHED:
            return "INTRO_POINT_ESTABLISHED";
        case TM_HSRELAY_INTRODUCE_ACK:
            return "INTRODUCE_ACK";
        default:
            return "RELAY?";
    }
}

static uint16_t
hs_next_sid (tm_hsclient * c)
{
    /* no stream may have StreamID 0: docs/torspec/spec/tor-spec/relay-cells.md
     */
    uint16_t id = c->next_sid++;
    if (c->next_sid == 0)
        c->next_sid = 1;
    return id;
}

/* --- construction --------------------------------------------------------- */

tm_hsclient *
tm_hsclient_new (tm_bootstrap * boot)
{
    tm_hsclient * c = tm_calloc(sizeof *c);
    if (!c)
        return NULL;
    c->boot   = boot;
    c->rp_idx = c->rp_prev = -1;
    c->next_sid            = 1;
    c->tlsctx              = tm_tls_client_ctx();
    if (!c->tlsctx)
    {
        free(c);
        return NULL;
    }
    return c;
}

void
tm_hsclient_free (tm_hsclient * c)
{
    if (!c)
        return;
    for (int i = 0; i < HS_OC_MAX; i++)
        oc_destroy(&c->ocs[i]);
    tm_hs_service_free(&c->svc);
    if (c->hseds_owned)
        free(c->hseds); /* the shared table outlives the client */
    if (c->tlsctx)
        tm_tlsctx_free(c->tlsctx);
    free(c);
}

const char *
tm_hsclient_service_id (const tm_hsclient * c)
{
    return c ? c->onion : NULL;
}

int
tm_hsclient_stage (const tm_hsclient * c)
{
    return c ? c->stage : TM_HSSTAGE_NONE;
}

const char *
tm_hsclient_stage_msg (const tm_hsclient * c)
{
    return c ? c->stage_msg : "";
}

static tm_oc *
oc_alloc (tm_hsclient * c)
{
    for (int i = 0; i < HS_OC_MAX; i++)
    {
        tm_oc * oc = &c->ocs[i];
        if (!oc->in_use)
        {
            memset(oc, 0, sizeof *oc);
            oc->g_i = oc->m_i = -1;
            oc->cli           = c;
            oc->in_use        = 1;
            tm_buf_init(&oc->created);
            tm_buf_init(&oc->dir_rx);
            /* flow-control.md default windows */
            oc->pack_w = oc->deliv_w = TM_CIRC_WINDOW;
            return oc;
        }
    }
    return NULL;
}

static void
stream_detach (tm_hsstream * s)
{
    tm_hsstream ** pp = &s->cli->gstreams;
    while (*pp)
    {
        if (*pp == s)
        {
            *pp = s->gnext;
            return;
        }
        pp = &(*pp)->gnext;
    }
}

static void
oc_destroy (tm_oc * oc)
{
    if (!oc || !oc->in_use)
        return;
    while (oc->streams)
    {
        tm_hsstream * s = oc->streams;
        oc->streams     = s->next;
        s->oc           = NULL;
        s->state        = 3;
        stream_detach(s); /* per-client list */
        {
            tm_hsstream ** aq = &g_all_streams;
            while (*aq)
            {
                if (*aq == s)
                {
                    *aq = s->anext;
                    break;
                }
                aq = &(*aq)->anext;
            }
        }
        tm_buf_free(&s->rx);
        free(s);
    }
    if (oc->ch && oc->cid)
    {
        /* DESTROY reason NONE:
         * docs/torspec/spec/tor-spec/tearing-down-circuits.md */
        uint8_t b[1] = {0};
        tm_chan_send_cell(oc->ch, oc->cid, TM_CMD_DESTROY, b, 1);
    }
    if (oc->circ)
        tm_circuit_free(oc->circ);
    if (oc->ch)
        tm_chan_free(oc->ch);
    if (oc->e2e_ready)
        tm_hs_e2e_free(&oc->e2e);
    tm_buf_free(&oc->created);
    tm_buf_free(&oc->dir_rx);
    memset(oc, 0, sizeof *oc);
}

/* --- sending one relay message --------------------------------------------
 * dest == nops+1 means "the onion service beyond the last hop": seal the
 * body with the end-to-end layer first, then apply every circuit layer
 * (docs/torspec/spec/rend-spec/rendezvous-protocol.md:111-113). */
static int
oc_send (tm_oc * oc, uint8_t cmd, int dest, uint16_t sid, const void * data,
         size_t dl, int early)
{
    tm_buf b;
    int    nops = tm_circuit_nops(oc->circ);
    int    rc;
    if (!oc || oc->dead || !oc->circ)
        return -1;
    if (dest != nops && dest != nops + 1)
    {
        /* a caller working from the cached hop count cannot be trusted: say
         * so and address the circuit as it actually is */
        hs_probe_log(oc, "dest_fixed", "cmd=%s(%u) asked=%d circuit_hops=%d",
                     hs_relay_name(cmd), (unsigned) cmd, dest, nops);
        dest = dest < nops ? dest : nops;
    }
    tm_buf_init(&b);
    if (dest == nops + 1)
    {
        uint8_t body[TM_RELAY_BODY_LEN];
        if (!oc->e2e_ready)
        {
            tm_buf_free(&b);
            return -1;
        }
        if (tm_relay_encode(&b, cmd, sid, data, dl))
        {
            tm_buf_free(&b);
            return -1;
        }
        memcpy(body, b.b, TM_RELAY_BODY_LEN);
        if (tm_hs_e2e_seal(&oc->e2e, body) ||
            tm_circuit_layer_forward(oc->circ, body))
        {
            tm_buf_free(&b);
            return -1;
        }
        rc = tm_chan_send_cell(oc->ch, oc->cid,
                               early ? TM_CMD_RELAY_EARLY : TM_CMD_RELAY, body,
                               TM_RELAY_BODY_LEN);
        tm_buf_free(&b);
        if (!rc && cmd == TM_RELAY_DATA)
        {
            if (oc->pack_w)
                oc->pack_w--;
            oc->out_data++;
        }
        return rc;
    }
    if (tm_circuit_wrap(oc->circ, dest, cmd, sid, data, dl, &b))
    {
        tm_buf_free(&b);
        return -1;
    }
    rc = tm_chan_send_cell(
        oc->ch, oc->cid, early ? TM_CMD_RELAY_EARLY : TM_CMD_RELAY, b.b, b.len);
    tm_buf_free(&b);
    if (!rc && cmd == TM_RELAY_DATA)
    {
        if (oc->pack_w)
            oc->pack_w--;
        oc->out_data++;
        if (oc->out_data % TM_SENDME_INCR == 0)
            tm_circuit_digest_at(oc->circ, tm_circuit_nops(oc->circ), 0,
                                 oc->trig_fwd);
    }
    return rc;
}

static void
oc_sendme (tm_oc * oc)
{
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
    if (tm_circuit_digest_at(oc->circ, oc_last_hop(oc), 1, b + 3))
        return;
    oc_send(oc, TM_RELAY_SENDME, oc_last_hop(oc), 0, b, sizeof b, 0);
    /* the deliver window refills when the peer's package grows; we simply
     * re-arm locally, exactly like client.c (flow-control.md) */
    oc->deliv_w = TM_CIRC_WINDOW;
}

/* --- receive dispatch ------------------------------------------------------
 */

static void
stream_note_recv (tm_oc * oc, struct tm_hsstream * s)
{
    s->in_data++;
    if (s->in_data % TM_SENDME_INCR == 0)
        tm_circuit_digest_at(oc->circ, oc_last_hop(oc), 1, oc->trig_bwd);
    if (oc->deliv_w)
        oc->deliv_w--;
    if (oc->deliv_w == 0)
        oc_sendme(oc);
}

static void
relay_dispatch (tm_oc * oc, const uint8_t * plain, int from_hop)
{
    uint8_t              cmd;
    uint16_t             sid;
    const uint8_t *      d;
    size_t               dl;
    int                  rec;
    struct tm_hsstream * s;
    if (tm_relay_decode(plain, TM_RELAY_BODY_LEN, &cmd, &sid, &d, &dl, &rec))
    {
        if (hs_probe_want_cell(oc))
        {
            hs_probe_log(oc, "rx_undecoded", "hop=%d why=relay_header",
                         from_hop);
        }
        return;
    }
    if (hs_probe_want_cell(oc))
    {
        hs_probe_log(oc, "rx", "cmd=%s(%u) sid=%u hop=%d recognized=%d len=%zu",
                     hs_relay_name(cmd), (unsigned) cmd, (unsigned) sid,
                     from_hop, rec, dl);
    }
    switch (cmd)
    {
        case TM_RELAY_EXTENDED2:
            if (!oc->ev_ext && dl <= sizeof oc->ext2)
            {
                memcpy(oc->ext2, d, dl);
                oc->ext2_len = dl;
                oc->ev_ext   = 1;
            }
            return;
        case TM_RELAY_CONNECTED:
            for (s = oc->streams; s; s = s->next)
            {
                if (s->sid == sid)
                    s->state = 1;
            }
            if (oc->is_dir && sid == oc->dir_sid)
            {
                if (oc->probing)
                {
                    hs_row_add(HS_CT_CONNECT, 0);
                    if (oc->probe_mark)
                    {
                        hs_row_add(HS_ST_BEGINDIR,
                                   (long long) (tm_mono_ms() - oc->probe_mark));
                    }
                    hs_probe_log(oc, "connected", "sid=%u hop=%d",
                                 (unsigned) sid, from_hop);
                }
                oc->ev_conn = 1;
            }
            return;
        case TM_RELAY_DATA:
            if (oc->is_dir && sid == oc->dir_sid && !oc->ev_end)
            {
                if (dl)
                    tm_buf_put(&oc->dir_rx, d, dl);
                if (oc->probing && !oc->probe_first_data && dl)
                {
                    char head[HS_HEAD_LOG * 4 + 1];
                    oc->probe_first_data = 1;
                    hs_head_text(d, dl, HS_HEAD_LOG, head, sizeof head);
                    if (oc->probe_mark)
                    {
                        hs_row_add(HS_ST_FIRSTDATA,
                                   (long long) (tm_mono_ms() - oc->probe_mark));
                    }
                    hs_probe_log(oc, "data", "bytes=%zu total=%zu head=\"%s\"",
                                 dl, oc->dir_rx.len, head);
                }
                oc->in_data++;
                if (oc->in_data % TM_SENDME_INCR == 0)
                    tm_circuit_digest_at(oc->circ, from_hop, 1, oc->trig_bwd);
                if (oc->deliv_w)
                    oc->deliv_w--;
                if (oc->deliv_w == 0)
                    oc_sendme(oc);
                return;
            }
            for (s = oc->streams; s; s = s->next)
            {
                if (s->sid != sid)
                    continue;
                if (dl && s->state < 2)
                    tm_buf_put(&s->rx, d, dl);
                stream_note_recv(oc, s);
                return;
            }
            return;
        case TM_RELAY_END:
        {
            /* docs/torspec/spec/tor-spec/closing-streams.md: 1-byte reason;
             * REASON_NOTDIRECTORY (14) answers BEGIN_DIR to a non-directory
             * relay (closing-streams.md:33-34) */
            int reason = dl >= 1 ? (int) d[0] : TM_END_REASON_MISC;
            for (s = oc->streams; s; s = s->next)
            {
                if (s->sid == sid)
                {
                    s->state      = 2;
                    s->end_reason = reason;
                }
            }
            if (sid == oc->dir_sid)
            {
                if (oc->probing)
                {
                    hs_row_add(HS_CT_END, 0);
                    hs_probe_log(oc, "end", "reason=%d%s sid=%u hop=%d", reason,
                                 reason == TM_END_REASON_NOTDIRECTORY
                                     ? " NOTDIRECTORY"
                                     : "",
                                 (unsigned) sid, from_hop);
                }
                oc->ev_end     = 1;
                oc->end_reason = reason;
            }
            return;
        }
        case TM_RELAY_SENDME:
            if (sid != 0)
                return;
            if (dl >= 3 && d[0] == TM_SENDME_VER1)
            {
                /* on a joined circuit the RP's trigger mirrors the
                 * last-hop d_recv state the client tracks too; a mismatch is
                 * logged, not fatal (engineering tolerance; the strict rule
                 * for plain circuits is client.c's) */
                if (dl >= 3 + TM_SHA1_LEN && !oc->e2e_ready &&
                    !tm_memeq(d + 3, oc->trig_fwd, TM_SHA1_LEN))
                {
                    tm_log(TM_LOG_W, "SENDME v1 trigger mismatch (hop %d)",
                           from_hop);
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
            if (dl >= 2)
            {
                oc->ack_status = (d[0] << 8) | d[1];
                oc->ev_ack     = 1;
            }
            return;
        case TM_HSRELAY_RENDEZVOUS2:
            /* RP -> client with the service's HANDSHAKE_INFO = SERVER_PK|AUTH
             * (docs/torspec/spec/rend-spec/rendezvous-protocol.md:70-71,
             * rend-spec/overview.md:222-226). Live services pad the field
             * toward the old 168-byte RENDEZVOUS body (rendezvous-protocol.md:
             * 134-137), so dl = 148 is normal; tm_hs_ntor_client_finish reads
             * SERVER_PK and AUTH at their own offsets and ignores the tail. */
            if (dl >= 64 && dl <= sizeof oc->rend2)
            {
                char   hxa[3 * 32 + 1], hxb[3 * 32 + 1];
                size_t i;
                /* both named parts in full, for offline audit against
                 * test-vectors.md G.1 (rendezvous-protocol.md:73-88) */
                for (i = 0; i < 32; i++)
                {
                    snprintf(hxa + 3 * i, 4, "%02x ", d[i]);
                    snprintf(hxb + 3 * i, 4, "%02x ", d[32 + i]);
                }
                tm_log(TM_LOG_D,
                       "onion: RENDEZVOUS2 %zu B SERVER_PK=[%s] AUTH=[%s] "
                       "tail=%zu",
                       dl, hxa, hxb, dl - 64);
                memcpy(oc->rend2, d, dl);
                oc->rend2_len = dl;
                oc->ev_rend2  = 1;
            }
            else if (dl < 64)
            {
                tm_log(TM_LOG_W,
                       "RENDEZVOUS2 body %zu too short for SERVER_PK|AUTH", dl);
            }
            else
            {
                tm_log(TM_LOG_W, "RENDEZVOUS2 body %zu exceeds %u-byte cap", dl,
                       (unsigned) sizeof oc->rend2);
            }
            return;
        case TM_RELAY_TRUNCATED:
            tm_log(TM_LOG_D, "onion circuit TRUNCATED (hop %d)", from_hop);
            hs_probe_log(oc, "truncated", "hop=%d sid=%u", from_hop,
                         (unsigned) sid);
            oc->dead = 1;
            return;
        default:
            /* every HS relay command 32..40 (rend-spec/overview.md:188-245)
             * that no arm above handled must say so, decoded or not */
            if (cmd >= 32 && cmd <= 40)
            {
                tm_log(
                    TM_LOG_W,
                    "onion: unhandled HS relay command %u, %zu bytes, hop %d",
                    (unsigned) cmd, dl, from_hop);
            }
            return;
    }
}

static void
e2e_dispatch (tm_oc * oc, const uint8_t * plain)
{
    uint8_t              cmd;
    uint16_t             sid;
    const uint8_t *      d;
    size_t               dl;
    int                  rec;
    struct tm_hsstream * s;
    if (tm_relay_decode(plain, TM_RELAY_BODY_LEN, &cmd, &sid, &d, &dl, &rec))
        return;
    for (s = oc->streams; s; s = s->next)
    {
        if (s->sid != sid)
            continue;
        if (cmd == TM_RELAY_DATA)
        {
            if (dl && s->state < 2)
                tm_buf_put(&s->rx, d, dl);
            stream_note_recv(oc, s);
        }
        else if (cmd == TM_RELAY_CONNECTED)
        {
            s->state = 1;
        }
        else if (cmd == TM_RELAY_END)
        {
            s->state      = 2;
            s->end_reason = dl >= 1 ? (int) d[0] : TM_END_REASON_MISC;
        }
        return;
    }
}

static int
pump_once_all (tm_hsclient * c, int wait_ms)
{
    int alive = 0;
    for (int i = 0; i < HS_OC_MAX; i++)
    {
        tm_oc * oc = &c->ocs[i];
        if (!oc->in_use || oc->dead)
            continue;
        alive = 1;
        if (!oc->ch)
            continue;
        int st = tm_chan_pump(oc->ch);
        if (st == TM_CH_ERR)
        {
            /* death 1 of 4: the channel itself gave up (TLS or link level) */
            hs_slot_death(oc, i, "chan_error", "state=%d", st);
            oc->dead = 1;
            continue;
        }
        for (int guard = 0; guard < 10000; guard++)
        {
            tm_cell cell;
            int     r = tm_chan_next_cell(oc->ch, &cell);
            if (r == 0)
                break;
            if (r < 0)
            {
                /* death 2 of 4: the cell stream broke mid-read */
                hs_slot_death(oc, i, "cell_read_error", "rc=%d guard=%d", r,
                              guard);
                oc->dead = 1;
                break;
            }
            if (cell.circid != oc->cid)
            {
                tm_cell_free(&cell);
                continue; /* routing-relay-cells.md: foreign CircIDs drop */
            }
            if (cell.cmd != TM_CMD_RELAY && cell.cmd != TM_CMD_RELAY_EARLY &&
                hs_probe_want_cell(oc))
            {
                /* no probe_id test here: the RP circuit runs with probe_id 0
                 * and live16's "zero inbound cells" was partly this log hiding
                 * CREATED2/DESTROY/padding from it */
                /* the channel-level view: CREATED2, DESTROY and the padding
                 * that is all a stalled attempt ever shows */
                hs_probe_log(oc, "rx_cell",
                             "cmd=%s(%u) sid=- circid=%08x body=%zu",
                             hs_cell_name(cell.cmd), (unsigned) cell.cmd,
                             (unsigned) cell.circid, cell.body.len);
            }
            if (cell.cmd == TM_CMD_CREATED2 && !oc->ev_created)
            {
                tm_buf_put(&oc->created, cell.body.b, cell.body.len);
                oc->ev_created = 1;
            }
            else if (cell.cmd == TM_CMD_DESTROY)
            {
                hs_slot_death(oc, i, "destroy", "reason=%d",
                              cell.body.len ? (int) cell.body.b[0] : -1);
                oc->dead = 1;
            }
            else if (cell.cmd == TM_CMD_RELAY && oc->circ)
            {
                uint8_t plain[TM_RELAY_BODY_LEN];
                int     from = 0;
                int     ur   = tm_circuit_unwrap_back_ex(
                    oc->circ, cell.body.b, TM_RELAY_BODY_LEN, &from, plain);
                if (ur == 1)
                {
                    relay_dispatch(oc, plain, from);
                }
                else if (ur == 0 && oc->e2e_ready)
                {
                    if (tm_hs_e2e_open(&oc->e2e, plain) == 1)
                        e2e_dispatch(oc, plain);
                }
                else if (ur == 0)
                {
                    /* death 3 of 4: a relay cell no layer of this circuit
                     * recognizes, dropped without a trace until now */
                    if (hs_probe_want_cell(oc))
                    {
                        hs_probe_log(oc, "rx_dropped",
                                     "cmd=RELAY(3) unwrap=%d hops=%d", ur,
                                     tm_circuit_nops(oc->circ));
                    }
                    hs_slot_death(oc, i, "cell_unrecognized",
                                  "unwrap=0 e2e=%d hops=%d", oc->e2e_ready,
                                  tm_circuit_nops(oc->circ));
                }
                else if (ur < 0)
                {
                    if (hs_probe_want_cell(oc))
                    {
                        hs_probe_log(oc, "rx_dropped",
                                     "cmd=RELAY(3) unwrap=-1 hops=%d",
                                     tm_circuit_nops(oc->circ));
                    }
                }
            }
            else if (cell.cmd == TM_CMD_RELAY_EARLY)
            {
                /* inbound RELAY_EARLY is a protocol violation
                 * (docs/torspec/spec/tor-spec/relay-early.md): death 4 of 4 */
                if (hs_probe_want_cell(oc))
                {
                    hs_probe_log(oc, "rx_cell",
                                 "cmd=RELAY_EARLY(9) sid=- violation");
                }
                hs_slot_death(oc, i, "relay_early", "hops=%d",
                              oc->circ ? tm_circuit_nops(oc->circ) : 0);
                oc->dead = 1;
            }
            tm_cell_free(&cell);
        }
    }
    if (wait_ms > 0 && alive)
    {
        for (int i = 0; i < HS_OC_MAX; i++)
        {
            if (c->ocs[i].in_use && !c->ocs[i].dead && c->ocs[i].ch)
            {
                tm_sock_pending_data(tm_chan_fd(c->ocs[i].ch), wait_ms);
                break;
            }
        }
    }
    return alive ? 0 : -1;
}

/* Wait for one event of one circuit. Inside a descriptor-fetch attempt the
 * caller's budget is clamped to the attempt's own cap, so a directory that
 * stops answering cannot outlive the attempt talking to it: the wait returns,
 * the attempt destroys its circuit and the sweep moves on. -1 expired,
 * -2 the circuit died. */
static int
hs_wait (tm_hsclient * c, tm_oc * oc, int * flag, int timeout_ms)
{
    int64_t t0   = tm_mono_ms();
    int64_t hard = t0 + timeout_ms;
    if (oc && oc->probing && oc->probe_deadline && oc->probe_deadline < hard)
    {
        hard = oc->probe_deadline;
    }
    while (!*flag)
    {
        if (pump_once_all(c, POLL_STEP_MS) < 0)
            return -2;
        if (*flag)
            break;
        if (oc && oc->dead)
            return -2;
        if (tm_mono_ms() > hard)
        {
            if (oc && oc->probing)
            {
                hs_probe_missed(oc, oc->probe_wait ? oc->probe_wait : "wait",
                                hard);
            }
            else
            {
                tm_log(TM_LOG_D, "hs_wait TIMEOUT %dms", timeout_ms);
            }
            return -1;
        }
    }
    return 0;
}

/* --- channel + circuit construction ----------------------------------------
 */

static int
open_channel_to (tm_hsclient * c, tm_oc * oc, const char * ip, uint16_t port,
                 const uint8_t ed[32])
{
    /* the same channel construction build.c performs
     * (tor-spec/negotiating-channels.md) */
    tm_conn cn;
    if (tm_conn_connect_nb(&cn, ip, port) < 0)
        return -1;
    int64_t t0   = tm_mono_ms();
    int64_t hard = t0 + CH_SETUP_TIMEOUT_MS;
    if (oc && oc->probing && oc->probe_deadline && oc->probe_deadline < hard)
    {
        hard = oc->probe_deadline;
    }
    while (tm_conn_connect_poll(&cn) == 0)
    {
        if (tm_mono_ms() - t0 > CH_CONNECT_TIMEOUT_MS)
        {
            hs_probe_log(oc, "timeout", "wait=tcp_connect budget=%dms",
                         CH_CONNECT_TIMEOUT_MS);
            tm_sock_close(cn.fd);
            return -1;
        }
        if (tm_mono_ms() > hard)
        {
            hs_probe_missed(oc, "tcp_connect", hard);
            tm_sock_close(cn.fd);
            return -1;
        }
        tm_sock_pending_data(cn.fd, POLL_STEP_MS);
    }
    if (tm_conn_connect_poll(&cn) < 0)
    {
        tm_sock_close(cn.fd);
        return -1;
    }
    tm_tls * tls = tm_tls_new(c->tlsctx, cn.fd, 0, NULL);
    if (!tls)
    {
        tm_sock_close(cn.fd);
        return -1;
    }
    tm_chan * ch = tm_chan_new_client(tls, ed);
    if (!ch)
    {
        tm_tls_free(tls);
        tm_sock_close(cn.fd);
        return -1;
    }
    uint32_t ipbe = 0;
    if (!tm_ip4_parse(ip, &ipbe))
        tm_chan_set_peer_ipv4(ch, ipbe);
    while (tm_mono_ms() - t0 < CH_SETUP_TIMEOUT_MS && tm_mono_ms() < hard)
    {
        int st = tm_chan_pump(ch);
        if (st == TM_CH_OPEN)
        {
            oc->ch = ch;
            return 0;
        }
        if (st == TM_CH_ERR)
        {
            hs_probe_log(oc, "channel_error", "ip=%s:%u state=ERR", ip,
                         (unsigned) port);
            tm_chan_free(ch);
            return -1;
        }
        tm_sock_pending_data(tm_chan_fd(ch), 10);
    }
    hs_probe_missed(oc, "channel_setup", hard);
    tm_chan_free(ch);
    return -1;
}

static int
oc_first_hop (tm_hsclient * c, tm_oc * oc, tm_microdesc * md)
{
    /* CREATE2 at hop 1, ntor-v3 whenever the relay has no RSA identity
     * (docs/torspec/spec/tor-spec/create-created-cells.md), exactly as
     * build.c does for the guard */
    tm_ntor_cstate  cs;
    tm_ntor3_cstate cs3;
    int             use3 = md->has_ed && !md->has_rsa_digest;
    uint8_t         keys[TM_NTOR_KEYS_LEN];
    tm_buf          hd;
    tm_buf_init(&hd);
    if (use3 ? tm_ntor3_client_create(&cs3, md->ntor_onion, md->ed_pub, &hd)
             : tm_ntor_client_create(&cs, md->rsa_id_digest, md->ntor_onion,
                                     &hd))
    {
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
    oc->cid  = tm_chan_new_circid(oc->ch);
    if (tm_chan_send_cell(oc->ch, oc->cid, TM_CMD_CREATE2, cb.b, cb.len))
    {
        hs_probe_log(oc, "send_failed", "cmd=CREATE2(10) bytes=%zu", cb.len);
        tm_buf_free(&cb);
        return -1;
    }
    tm_buf_free(&cb);
    tm_buf_free(&oc->created);
    tm_buf_init(&oc->created);
    oc->ev_created = 0;
    if (hs_wait(c, oc, &oc->ev_created, CREATED2_WAIT_MS))
        return -1;
    hs_probe_log(oc, "created2", "hop=1 body=%zu hops=%d", oc->created.len,
                 oc->nops);
    if (oc->created.len < 2)
        return -1;
    size_t hl = (size_t) ((oc->created.b[0] << 8) | oc->created.b[1]);
    if (oc->created.len < 2 + hl)
        return -1;
    if (use3 ? tm_ntor3_client_finish(&cs3, oc->created.b + 2, hl, keys)
             : tm_ntor_client_finish(&cs, oc->created.b + 2, hl, keys))
        return -1;
    if (tm_circuit_append_hop(oc->circ, keys, md->rsa_id_digest))
        return -1;
    oc->nops = tm_circuit_nops(oc->circ);
    return 0;
}

/* EXTEND2 to the next hop with an explicit link-specifier block
 * (tor-spec/create-created-cells.md#EXTEND; intro-point blocks go verbatim:
 * rend-spec/hsdesc-encrypt.md:381-384) */
static int
oc_extend_to (tm_hsclient * c, tm_oc * oc, const uint8_t * linkblock,
              size_t blen, tm_microdesc * md)
{
    tm_ntor_cstate  cs;
    tm_ntor3_cstate cs3;
    int             use3 = md->has_ed && !md->has_rsa_digest;
    uint8_t         keys[TM_NTOR_KEYS_LEN];
    tm_buf          hd;
    tm_buf_init(&hd);
    if (use3 ? tm_ntor3_client_create(&cs3, md->ntor_onion, md->ed_pub, &hd)
             : tm_ntor_client_create(&cs, md->rsa_id_digest, md->ntor_onion,
                                     &hd))
    {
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
    if (oc_send(oc, TM_RELAY_EXTEND2, oc_last_hop(oc), 0, body.b, body.len, 1))
    {
        hs_probe_log(oc, "send_failed",
                     "cmd=EXTEND2(14) bytes=%zu dest=%d hops=%d", body.len,
                     oc_last_hop(oc), oc->circ ? tm_circuit_nops(oc->circ) : 0);
        tm_buf_free(&body);
        return -1;
    }
    tm_buf_free(&body);
    if (hs_wait(c, oc, &oc->ev_ext, EXTEND_WAIT_MS))
        return -1;
    hs_probe_log(oc, "extended2", "hdata=%zu", oc->ext2_len);
    if (oc->ext2_len < 2)
        return -1;
    size_t hl = (size_t) ((oc->ext2[0] << 8) | oc->ext2[1]);
    if (oc->ext2_len < 2 + hl)
        return -1;
    if (use3 ? tm_ntor3_client_finish(&cs3, oc->ext2 + 2, hl, keys)
             : tm_ntor_client_finish(&cs, oc->ext2 + 2, hl, keys))
        return -1;
    if (tm_circuit_append_hop(oc->circ, keys, md->rsa_id_digest))
        return -1;
    oc->nops = tm_circuit_nops(oc->circ);
    return 0;
}

/* consensus link block in spec order [00],[02],[03]
 * (docs/torspec/spec/tor-spec/create-created-cells.md#EXTEND, same as build.c)
 */
static int
cons_link_block (tm_cons_relay * r, tm_microdesc * md,
                 uint8_t out[TM_HS_LINK_MAX], size_t * out_len)
{
    uint32_t ipbe = 0;
    size_t   n    = 0;
    /* tm_ip4_parse answers 0 for "this is an IPv4 address" and -1 otherwise
     * (docs/CODING_STYLE.md: error codes, not booleans;
     * sources/tormin/protocol/common/net.c:42-52): the block used to be refused
     * exactly when the address parsed, which made every link block fail and
     * every 3-hop fetch attempt die before its first EXTEND2, silently. */
    if (tm_ip4_parse(r->address, &ipbe))
        return -1;
    if (md->has_ed)
    {
        out[n++] = 3;
    }
    else
    {
        out[n++] = 2;
    }
    out[n++] = TOR_LS_IPV4;
    out[n++] = 6;
    memcpy(out + n, &ipbe, 4); /* already network order */
    n += 4;
    out[n++] = (uint8_t) (r->orport >> 8);
    out[n++] = (uint8_t) (r->orport & 0xff);
    out[n++] = TOR_LS_DIGEST;
    out[n++] = 20;
    memcpy(out + n, r->digest, 20);
    n += 20;
    if (md->has_ed)
    {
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
static int
hs_build_three (tm_hsclient * c, tm_oc * oc, int final_idx,
                const tm_hs_intro * ip_link, int store_rp, int timeout_ms)
{
    tm_consensus * cons = &c->boot->cons;
    int            banned[4];
    int            nb = 0;
    int            guard_i, middle_i;
    tm_microdesc   md0, md1, mdF;
    uint8_t        link[TM_HS_LINK_MAX];
    size_t         link_len = 0;
    int64_t        tstep;
    int            rc = -1;
    memset(&md0, 0, sizeof md0);
    memset(&md1, 0, sizeof md1);
    memset(&mdF, 0, sizeof mdF);
    if (ip_link)
    {
        memcpy(link, ip_link->link, ip_link->link_len);
        link_len = ip_link->link_len;
    }
    banned[nb++] = final_idx;
    /* the rendezvous point must never reappear as a hop of an introduction
     * circuit (and vice versa): the two circuits meet at the RP by design
     * (rendezvous-protocol.md:24-48), a shared relay would collapse that
     * separation. store_rp==1 means THIS circuit is the RP one: no ban. */
    if (!store_rp && c->rp_idx >= 0 && c->rp_idx != final_idx && nb < 4)
        banned[nb++] = c->rp_idx;
    guard_i =
        tm_path_pick_one(cons, 0, 0, banned, nb); /* guard: pathsel role 0 */
    if (guard_i < 0)
    {
        tm_log(TM_LOG_D, "build3: no guard");
        return -1;
    }
    banned[nb++] = guard_i;
    oc->g_i      = guard_i;
    middle_i = tm_path_pick_one(cons, 1, 0, banned, nb); /* middle: role 1 */
    oc->m_i  = middle_i;
    if (middle_i < 0)
    {
        tm_log(TM_LOG_D, "build3: no middle");
        return -1;
    }
    do
    {
        if (hs_probe_md(oc, "guard", cons, guard_i, &md0))
        {
            tm_log(TM_LOG_D, "build3: guard md failed");
            break;
        }
        if (hs_probe_md(oc, "middle", cons, middle_i, &md1))
        {
            tm_log(TM_LOG_D, "build3: middle md failed");
            break;
        }
        if (final_idx >= 0)
        {
            if (hs_probe_md(oc, "final", cons, final_idx, &mdF))
            {
                tm_log(TM_LOG_D, "build3: final md failed");
                break;
            }
        }
        else if (ip_link)
        {
            /* link-specifier final hop: synthesize the handshake material from
             * the descriptor's link block + onion-key line (the ntor-v3 create
             * needs ID = [03] ed and the 32-byte KP_ntor;
             * create-created-cells.md#EXTEND, introduction-protocol.md) */
            mdF.has_ed = 1;
            memcpy(mdF.ed_pub, ip_link->ed, 32);
            mdF.has_ntor = 1;
            memcpy(mdF.ntor_onion, ip_link->onion_key, 32);
            mdF.has_rsa_digest =
                0; /* forces the ntor-v3 handshake in
                    * oc_extend_to (use3) - these relays are
                    * v3-only and the link block carries no RSA */
            {
                size_t p = 1;
                while (p + 2 <= ip_link->link_len)
                {
                    uint8_t lt = ip_link->link[p], ll = ip_link->link[p + 1];
                    if (p + 2 + ll > ip_link->link_len)
                        break;
                    if (lt == TOR_LS_DIGEST && ll == 20)
                        memcpy(mdF.rsa_id_digest, ip_link->link + p + 2, 20);
                    p += 2 + ll;
                }
            }
        }
        if (!md0.has_ntor || !md1.has_ntor || !mdF.has_ntor)
        {
            tm_log(TM_LOG_D, "build3: missing ntor g=%d m=%d f=%d",
                   md0.has_ntor, md1.has_ntor, mdF.has_ntor);
            break;
        }
        {
            tm_cons_relay * g = &cons->r[guard_i];
            tm_cons_relay * m = &cons->r[middle_i];
            tm_cons_relay * f = final_idx >= 0 ? &cons->r[final_idx] : NULL;
            uint8_t         mlink[TM_HS_LINK_MAX];
            size_t          mlink_len;
            int             hr;
            tstep = tm_mono_ms();
            hs_probe_wait(oc, "tcp_channel");
            if (open_channel_to(c, oc, g->address, g->orport,
                                md0.has_ed ? md0.ed_pub : g->ed_pub))
            {
                hs_probe_hop(oc, "channel", HS_ST_CHANNEL, g, 0, tstep);
                tm_log(TM_LOG_D, "build3: channel to guard %s failed", g->nick);
                break;
            }
            hs_probe_hop(oc, "channel", HS_ST_CHANNEL, g, 1, tstep);
            /* every hop of the attempt says who answered it and for how long
             * (docs/torspec/spec/tor-spec/creating-circuits.md) */
            tstep = tm_mono_ms();
            hs_probe_wait(oc, "hop1_create");
            hr = oc_first_hop(c, oc, &md0);
            hs_probe_hop(oc, "hop1_create", HS_ST_HOP1, g, hr == 0, tstep);
            if (hr)
            {
                tm_log(TM_LOG_D, "build3: create at guard failed");
                break;
            }
            tstep = tm_mono_ms();
            hr    = cons_link_block(m, &md1, mlink, &mlink_len);
            hs_probe_log(oc, "link_block",
                         "role=middle nick=%s ip=%s rc=%d bytes=%zu dur=%lldms",
                         m->nick, m->address, hr, hr ? (size_t) 0 : mlink_len,
                         (long long) (tm_mono_ms() - tstep));
            if (hr)
                break;
            tstep = tm_mono_ms();
            hs_probe_wait(oc, "hop2_extend");
            hr = oc_extend_to(c, oc, mlink, mlink_len, &md1);
            hs_probe_hop(oc, "hop2_extend", HS_ST_HOP2, m, hr == 0, tstep);
            if (hr)
            {
                tm_log(TM_LOG_D, "build3: extend to middle failed");
                break;
            }
            if (!ip_link)
            {
                tstep = tm_mono_ms();
                hr    = cons_link_block(f, &mdF, link, &link_len);
                hs_probe_log(oc, "link_block",
                             "role=final nick=%s rc=%d bytes=%zu dur=%lldms",
                             f->nick, hr, hr ? (size_t) 0 : link_len,
                             (long long) (tm_mono_ms() - tstep));
                if (hr)
                    break;
            }
            tstep = tm_mono_ms();
            hs_probe_wait(oc, "hop3_extend");
            hr = oc_extend_to(c, oc, link, link_len, &mdF);
            hs_probe_hop(oc, "hop3_extend", HS_ST_HOP3, f, hr == 0, tstep);
            if (hr)
            {
                tm_log(TM_LOG_D, "build3: extend to final failed");
                break;
            }
            if (store_rp)
            {
                /* captured AFTER the third extend succeeded: `link` is the
                 * FINAL hop's (the RP's) link-specifier block from
                 * cons_link_block(f,..) above and mdF is the RP's
                 * microdescriptor - never mlink/mid1 (task suspect (a);
                 * rendezvous fields: introduction-protocol.md:412-427 +
                 * :454-460) */
                oc->rp_flag = 1;
                memcpy(c->rp_link, link, link_len);
                c->rp_link_len = link_len;
                memcpy(c->rp_onion, mdF.ntor_onion, 32);
                c->rp_idx = c->rp_prev = final_idx;
            }
            (void) timeout_ms;
            rc = 0;
        }
    } while (0);
    tm_microdesc_free(&md0);
    tm_microdesc_free(&md1);
    tm_microdesc_free(&mdF);
    return rc;
}

/* ---- part 2 continues below ---- */

/* --- anonymous descriptor fetch ([urls], PHASE B transport) ----------------
 */

/* minimal HTTP/1.0 response reader over the dir stream: parses the status
 * line, Content-Length, and returns 200 bodies in out_body
 * (docs/torspec/spec/dir-spec/standards-compliance.md:5 HTTP/1.0; the
 * descriptor URL: rend-spec/deriving-keys.md:429-437) */
static int
dir_http_finish (tm_hsclient * c, tm_oc * oc, tm_buf * out_body,
                 int * status_out, int64_t deadline)
{
    size_t hdr_end     = 0;
    int    content_len = -1, have_len = 0, st = 0;
    for (;;)
    {
        uint8_t * b = oc->dir_rx.b;
        size_t    n = oc->dir_rx.len;
        if (!hdr_end)
        {
            const uint8_t * sep =
                (const uint8_t *) tm_memmem(b, n, "\r\n\r\n", 4);
            if (sep)
            {
                hdr_end = (size_t) (sep - b) + 4;
                char   head[512];
                size_t hl =
                    hdr_end < sizeof head - 1 ? hdr_end : sizeof head - 1;
                memcpy(head, b, hl);
                head[hl] = 0;
                {
                    char proto[16] = {0};
                    if (sscanf(head, "HTTP/%15s %d", proto, &st) != 2 ||
                        st < 100 || st > 999)
                        return -1; /* status line malformed: fail closed */
                }
                char * cl = strstr(head, "\r\nContent-Length:");
                if (!cl)
                    cl = strstr(head, "\r\ncontent-length:");
                if (cl)
                {
                    const char * vs = cl + sizeof "\r\nContent-Length:" - 1;
                    uint64_t     v;
                    if (tm_parse_num(vs, strcspn(vs, "\r\n"), 0, DIR_BODY_MAX,
                                     &v))
                        return -1;
                    content_len = (int) v;
                    have_len    = 1;
                }
                char hh[160 * 4 + 1];
                /* every header block the attempt is answered with, on one
                 * line: status, Content-Length and any Content-Encoding the
                 * directory used although only identity was offered
                 * (deriving-keys.md:439-443, standards-compliance.md:125-128)
                 */
                hs_head_text(b, hdr_end, 160, hh, sizeof hh);
                hs_probe_log(oc, "http_head", "head=%zu \"%s\"", hdr_end, hh);
                if (strstr(head, "\r\nContent-Encoding:") ||
                    strstr(head, "\r\ncontent-encoding:"))
                {
                    /* never advertised compression (deriving-keys.md:439-443);
                     * an encoded body here is unusable */
                    tm_log(TM_LOG_W,
                           "directory response carries Content-Encoding");
                }
            }
        }
        else if (have_len)
        {
            if ((int) (n - hdr_end) >= content_len)
                break;
        }
        if (oc->ev_end)
            break; /* stream closed: HTTP/1.0 connection-close */
        if (tm_mono_ms() > deadline)
        {
            hs_probe_missed(oc, "http_body", deadline);
            return -1;
        }
        if (pump_once_all(c, POLL_STEP_MS) < 0)
        {
            hs_probe_log(oc, "circuit_died",
                         "where=http_body all_circuits_gone=1");
            return -1;
        }
        if (oc->dead)
        {
            hs_probe_log(oc, "circuit_died", "where=http_body cid=%08x",
                         (unsigned) oc->cid);
            return -1;
        }
    }
    *status_out = st;
    if (st == 200 && hdr_end)
    {
        tm_buf_put(out_body, oc->dir_rx.b + hdr_end, oc->dir_rx.len - hdr_end);
        return 0;
    }
    return st ? st : -1;
}

/* Fill the identity table for every HSDir-flagged relay: the microdescriptor
 * cache answers cheaply on repeats; misses go out as batched directory
 * requests (dir-spec/general-use-http-urls.md#micro, up to 92 digests per URL
 * per directory-cache-operation.md#download-md-from-auth). A relay whose
 * microdescriptor cannot be learned keeps an all-zero entry and drops out of
 * the ranked ring, still reachable in the fallback sweep. */
static int
hs_eds_usable (tm_consensus * cons)
{
    return g_eds_ready && g_eds_cons == cons &&
           g_eds_valid_after == cons->valid_after && g_eds_n == cons->n;
}

static void
hs_build_eds (tm_hsclient * c)
{
    tm_consensus * cons    = &c->boot->cons;
    int            batch_n = 256, idx[256];
    int64_t        t0      = tm_mono_ms();
    int            asked   = 0;
    uint8_t(*tbl)[32];
    if (c->hseds)
        return;
    if (hs_eds_usable(cons))
    {
        c->hseds       = g_eds;
        c->hseds_owned = 0;
        hs_run_log(t0, "hsdir_ids", "reused=1 relays=%zu dur=%lldms", cons->n,
                   (long long) (tm_mono_ms() - t0));
        return;
    }
    tbl = tm_calloc(cons->n * sizeof *tbl);
    if (!tbl)
        return;
    c->hseds       = tbl;
    c->hseds_owned = 1; /* owned unless the pass below can publish it */
    for (size_t i = 0; i < cons->n; i++)
        if (cons->r[i].has_ed)
            memcpy(tbl[i], cons->r[i].ed_pub, 32); /* a method 39+ line */
    for (size_t base = 0; base < cons->n;)
    {
        int n = 0;
        for (; base < cons->n && n < batch_n; base++)
        {
            uint8_t acc = 0;
            if (!tm_cons_flag(cons, &cons->r[base], "HSDir"))
                continue;
            for (int k = 0; k < 32; k++)
                acc |= tbl[base][k];
            if (acc || !cons->r[base].mdigest)
                continue; /* known or unindexed */
            idx[n++] = (int) base;
        }
        if (!n)
            continue;
        asked += n;
        {
            tm_microdesc * mds = tm_calloc((size_t) n * sizeof *mds);
            if (!mds)
                return;
            if (tm_boot_fetch_mds(c->boot, idx, n, mds) == 0)
            {
                for (int k = 0; k < n; k++)
                    if (mds[k].has_ed)
                        memcpy(tbl[idx[k]], mds[k].ed_pub, 32);
            }
            for (int k = 0; k < n; k++)
                tm_microdesc_free(&mds[k]);
            free(mds);
        }
    }
    if (!g_eds_ready)
    {
        /* the process-wide table: this client and every later one on the same
         * consensus share it, and the cache (not the client) owns it */
        g_eds             = tbl;
        g_eds_cons        = cons;
        g_eds_valid_after = cons->valid_after;
        g_eds_n           = cons->n;
        g_eds_ready       = 1;
        c->hseds_owned    = 0;
    }
    else
    {
        c->hseds_owned = 1; /* a second consensus: owned by this client alone */
    }
    /* every HSDir's identity, learned before the first circuit: it belongs to
     * no attempt, so it is labelled hsdir[0] */
    hs_run_log(t0, "hsdir_ids", "relays=%zu asked=%d cached=%d dur=%lldms",
               cons->n, asked, c->hseds_owned ? 0 : 1,
               (long long) (tm_mono_ms() - t0));
}

/* the attempt starts here: its ordinal, its clock and its own hard wall-clock
 * cap, which the run's global budget may shorten but never lengthen */
static void
hs_probe_begin (tm_oc * oc, const tm_cons_relay * r, int phase, uint64_t period,
                int replica)
{
    int64_t now          = tm_mono_ms();
    oc->probing          = 1;
    oc->probe_id         = ++g_probe_seq;
    oc->probe_t0         = now;
    oc->probe_mark       = now;
    oc->probe_wait       = "probe_begin";
    oc->probe_cells      = 0;
    oc->probe_cap_hit    = 0;
    oc->probe_first_data = 0;
    oc->probe_end_logged = 0;
    oc->probe_deadline   = now + HS_ATTEMPT_CAP_MS;
    if (g_fetch_deadline && g_fetch_deadline < oc->probe_deadline)
    {
        oc->probe_deadline = g_fetch_deadline;
    }
    g_probes_done++;
    hs_row_add(HS_CT_PROBE, 0);
    hs_probe_log(
        oc, "begin",
        "nick=%s ip=%s:%u phase=%d replica=%d period=%llu cap_left=%lld",
        r->nick, r->address, (unsigned) r->orport, phase, replica,
        (unsigned long long) period, (long long) (oc->probe_deadline - now));
}

/* fetch through the ranked [WHERE-HSDESC] candidate set over dedicated
 * multi-hop circuits whose final hop is the directory: cmd 13, empty body,
 * CONNECTED or END(14 NOTDIRECTORY)
 * (docs/torspec/spec/tor-spec/opening-streams.md:144-168, closing-streams.md
 * :33-34); 404/5xx move to the next directory
 * (docs/torspec/spec/dir-spec/client-operation.md, standards-compliance.md).
 * One candidate is one ATTEMPT: it narrates every stage it passes through
 * (hsdir[N] stage=S elapsed=Ems) and it dies at HS_ATTEMPT_CAP_MS with its
 * circuit DESTROYed, so a directory that stops answering costs one attempt
 * instead of the whole cycle. The sweep itself stops at the run's global
 * budget and at the probe cap that tests/live/lt_onion.c installs. */
static int
hs_fetch_anon (tm_hsclient * c, int timeout_ms)
{
    int     tried[HS_TRIED_MAX];
    int     ntried   = 0;
    int64_t t0       = tm_mono_ms();
    int64_t deadline = t0 + timeout_ms;
    int64_t tstep;
    if (g_fetch_deadline && g_fetch_deadline < deadline)
    {
        deadline = g_fetch_deadline;
    }
    hs_build_eds(c);
    for (int phase = 0; phase < 4; phase++)
    {
        tm_hs_hsdirs cand;
        uint64_t     period           = 0;
        int          tried_this_phase = 0;
        int br = tm_hs_fetch_phase_ed(c->boot, c->onion, phase, &period,
                                      c->blinded, c->subcred, c->hseds, &cand);
        if (br == TM_HS_ERR_NOBLIND)
        {
            fail_at(c, TM_HSSTAGE_FETCH, "key blinding failed (never guess)");
            return -1;
        }
        hs_run_log(t0, "phase",
                   "phase=%d rc=%d candidates=%d budget_left=%lldms", phase, br,
                   br == TM_HS_OK ? cand.n : -1,
                   (long long) (deadline - tm_mono_ms()));
        if (br != TM_HS_OK)
            continue;
        for (int i = 0; i < cand.n; i++)
        {
            int             idx = cand.idx[i];
            tm_cons_relay * r;
            tm_microdesc    md;
            tm_oc *         oc;
            tm_buf          doc;
            tm_hs_desc      d;
            int             status = 0, rc;
            int             ev_end = 0, end_reason = 0;
            size_t          rx = 0;
            char            url[96];
            if (in_tried(tried, ntried, idx))
                continue;
            if (ntried < HS_TRIED_MAX)
                tried[ntried++] = idx;
            /* every directory in the fetch sweep is linked to this service
             * ([WHERE-HSDESC] election, deriving-keys.md:151-192): never let
             * one of them become our rendezvous point */
            if (!in_tried(c->ban, c->n_ban, idx) && c->n_ban < HS_TRIED_MAX)
                c->ban[c->n_ban++] = idx;
            if (tm_mono_ms() > deadline)
            {
                hs_row_add(HS_CT_BUDGET, 0);
                hs_run_log(t0, "budget_stop",
                           "reason=deadline candidates_left=%d", cand.n - i);
                return -1;
            }
            /* a bounded run asks the ranked ring only: the [WHERE-HSDESC]
             * replicas are where a service publishes at all, and everything
             * after them is the lookup-robustness sweep, each entry of which
             * costs a whole 3-hop circuit
             * (docs/torspec/spec/rend-spec/deriving-keys.md:151-192,196-246) */
            if (g_ranked_only && cand.replica[i] < 1)
                continue;
            if (g_probe_cap && g_probes_done >= g_probe_cap)
            {
                hs_row_add(HS_CT_BUDGET, 0);
                hs_run_log(t0, "budget_stop",
                           "reason=probe_cap cap=%d candidates_left=%d",
                           g_probe_cap, cand.n - i);
                return -1;
            }
            /* each try costs a full 3-hop build: bound the sweep per phase;
             * ranked candidates (replica 1..2) come first in cand.idx[] so the
             * cap never cuts them (deriving-keys.md:180-192) */
            if (tried_this_phase++ >= 12)
                break;
            r = &c->boot->cons.r[idx];
            memset(&md, 0, sizeof md);
            memset(&d, 0, sizeof d);
            tm_buf_init(&doc);
            oc = oc_alloc(c);
            if (!oc)
            {
                tm_microdesc_free(&md);
                tm_buf_free(&doc);
                return -1;
            }
            oc->is_dir = 1;
            hs_probe_begin(oc, r, phase, period, cand.replica[i]);
            if (hs_probe_md(oc, "hsdir", &c->boot->cons, idx, &md) ||
                !md.has_ntor)
            {
                hs_row_add(HS_CT_MDFAIL, 0);
                hs_probe_end(oc, "md_unusable");
                tm_microdesc_free(&md);
                oc_destroy(oc);
                tm_buf_free(&doc);
                continue;
            }
            tm_microdesc_free(&md);
            /* a DEDICATED 3-hop circuit whose last hop is the elected HSDir:
             * onion-service lookups are "requests made over multi-hop
             * circuits"
             * (docs/torspec/spec/dir-spec/standards-compliance.md:125-127) and
             * MUST be anonymous on circuits used for nothing else
             * (docs/torspec/spec/rend-spec/deriving-keys.md:434-435); the
             * directory server answers a BEGIN_DIR stream on the final hop
             * (docs/torspec/spec/tor-spec/opening-streams.md:146-165). A
             * one-hop circuit is refused outright by the network. */
            if (hs_build_three(c, oc, idx, NULL, 0, HS_ATTEMPT_CAP_MS))
            {
                if (oc->probe_cap_hit)
                {
                    hs_probe_log(oc, "abort",
                                 "nick=%s cap=%dms circuit=DESTROYed", r->nick,
                                 HS_ATTEMPT_CAP_MS);
                }
                else
                {
                    hs_row_add(HS_CT_NOBUILD, 0);
                }
                hs_probe_end(oc, oc->probe_cap_hit ? "build_cap_abort"
                                                   : "build_failed");
                tm_log(TM_LOG_D, "onion fetch: circuit to %s did not build",
                       r->nick);
                oc_destroy(oc);
                tm_buf_free(&doc);
                continue;
            }
            oc->dir_sid = hs_next_sid(c);
            /* RELAY_BEGIN_DIR with an EMPTY body:
             * docs/torspec/spec/tor-spec/opening-streams.md:161-163 */
            tstep = tm_mono_ms();
            if (oc_send(oc, TM_RELAY_BEGIN_DIR, oc_last_hop(oc), oc->dir_sid,
                        "", 0, 0))
            {
                hs_probe_log(oc, "send_failed",
                             "cmd=BEGIN_DIR(13) dest=%d hops=%d dur=%lldms",
                             oc_last_hop(oc), tm_circuit_nops(oc->circ),
                             (long long) (tm_mono_ms() - tstep));
                hs_probe_end(oc, "begin_dir_send_failed");
                oc_destroy(oc);
                tm_buf_free(&doc);
                continue;
            }
            hs_probe_log(oc, "begin_dir", "sent sid=%u dest_hop=%d hops=%d",
                         (unsigned) oc->dir_sid, oc_last_hop(oc),
                         oc->circ ? tm_circuit_nops(oc->circ) : 0);
            oc->probe_mark = tm_mono_ms();
            hs_probe_wait(oc, "begin_dir_answer");
            rc = hs_wait(c, oc, &oc->ev_conn,
                         (int) hs_probe_left_ms(oc, deadline));
            if (rc || (!oc->ev_conn && oc->ev_end))
            {
                tm_log(TM_LOG_D, "onion fetch: %s dir stream %s w=%d reason=%d",
                       r->nick, oc->ev_end ? "ENDed" : "stalled", rc,
                       (int) oc->end_reason);
                if (oc->ev_end && oc->end_reason == TM_END_REASON_NOTDIRECTORY)
                {
                    tm_log(TM_LOG_D, "%s: END NOTDIRECTORY (reason 14)",
                           r->nick);
                }
                hs_probe_end(oc, rc == -2 ? "circuit_died"
                                          : (oc->ev_end ? "end_before_connected"
                                                        : "stalled"));
                oc_destroy(oc);
                tm_buf_free(&doc);
                continue;
            }
            if (oc->ev_end)
            {
                /* the directory hung up in the same breath as it answered: a
                 * GET written now goes into a closed stream and the relay drops
                 * it without a word (docs/torspec/spec/tor-spec/
                 * opening-streams.md:133-134), so the attempt ends here with
                 * the reason on the record */
                hs_probe_log(oc, "end_after_connected", "reason=%d rx=%zu",
                             (int) oc->end_reason, oc->dir_rx.len);
                hs_probe_end(oc, "end_after_connected");
                oc_destroy(oc);
                tm_buf_free(&doc);
                continue;
            }
            if (tm_hs_url(c->blinded, url, sizeof url) != TM_HS_OK)
            {
                hs_probe_end(oc, "url_failed");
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
                                  "GET %s HTTP/1.0\r\nHost: "
                                  "%s\r\nAccept-Encoding: identity\r\n"
                                  "\r\n",
                                  url, r->address);
                if (rl <= 0 || rl >= (int) sizeof req ||
                    oc_send(oc, TM_RELAY_DATA, oc_last_hop(oc), oc->dir_sid,
                            req, (size_t) rl, 0))
                {
                    hs_probe_end(oc, "get_send_failed");
                    oc_destroy(oc);
                    tm_buf_free(&doc);
                    continue;
                }
                hs_probe_log(oc, "get", "url=%s req_bytes=%d sid=%u", url, rl,
                             (unsigned) oc->dir_sid);
            }
            {
                int64_t hd = tm_mono_ms() + 20000;
                tstep      = tm_mono_ms();
                if (deadline < hd)
                {
                    hd = deadline;
                }
                if (oc->probe_deadline && oc->probe_deadline < hd)
                {
                    hd = oc->probe_deadline;
                }
                rc = dir_http_finish(c, oc, &doc, &status, hd);
            }
            /* the stream's own state, read before the circuit goes away: until
             * here a body that never arrived was reported exactly like a
             * directory that never spoke, and sometimes not at all */
            ev_end     = oc->ev_end;
            end_reason = oc->end_reason;
            rx         = oc->dir_rx.len;
            hs_row_add(HS_ST_HTTP, (long long) (tm_mono_ms() - tstep));
            hs_probe_log(oc, "http",
                         "rc=%d http=%d ev_end=%d reason=%d rx=%zu dur=%lldms",
                         rc, status, ev_end, end_reason, rx,
                         (long long) (tm_mono_ms() - tstep));
            if (rc != 0)
            {
                hs_row_add(HS_CT_HTTPFAIL, 0);
                hs_probe_end(
                    oc, status ? "http_error"
                               : (ev_end ? "http_closed" : "http_no_answer"));
                oc_destroy(oc);
                tm_buf_free(&doc);
                continue; /* 404/5xx/transport: next candidate
                           * (dir-spec/client-operation.md) */
            }
            {
                /* validate exactly what [DIRUPLOAD]/[DESC-OUTER] require */
                if (doc.len > TM_HS_DESC_MAX)
                {
                    hs_probe_log(oc, "oversize", "bytes=%zu", doc.len);
                    hs_probe_end(oc, "oversize");
                    oc_destroy(oc);
                    tm_buf_free(&doc);
                    continue;
                }
                /* diagnostic dump through the store interface: setting
                 * TM_HS_DUMP enables it; files land under the store root as
                 * hs_probe_<idx>.bin (ADR-013). */
                if (getenv("TM_HS_DUMP"))
                {
                    char nm[64];
                    snprintf(nm, sizeof nm, "hs_probe_%d.bin", idx);
                    (void) tm_cache_put(nm, doc.b, doc.len);
                }
                if (tm_hs_desc_parse_outer(doc.b, doc.len, &d) != TM_HS_OK ||
                    tm_hs_desc_check_cert(&d, c->blinded) != TM_HS_OK)
                {
                    tm_log(TM_LOG_D, "descriptor at %s failed the outer checks",
                           r->address);
                    hs_probe_log(oc, "outer_fail", "bytes=%zu", doc.len);
                    hs_probe_end(oc, "outer_checks_failed");
                    tm_hs_desc_free(&d);
                    oc_destroy(oc);
                    tm_buf_free(&doc);
                    continue;
                }
                if (tm_hs_desc_verify_sig(&d) != TM_HS_OK)
                {
                    tm_log(TM_LOG_W, "descriptor signature did not verify");
                    hs_probe_log(oc, "sig_fail", "bytes=%zu", doc.len);
                }
                tm_hs_service_free(&c->svc);
                rc = tm_hs_desc_decrypt(&d, c->blinded, c->subcred, &c->svc);
                if (rc == TM_HS_OK)
                {
                    c->have_svc = 1;
                    hs_row_add(HS_CT_DESC, 0);
                    hs_probe_log(oc, "found", "bytes=%zu intro_points=%d",
                                 doc.len, c->svc.n_intro);
                    hs_probe_end(oc, "descriptor_found");
                    tm_hs_desc_free(&d);
                    oc_destroy(oc);
                    tm_buf_free(&doc);
                    return 0;
                }
                fail_at(c, TM_HSSTAGE_DECRYPT,
                        "envelope/inner parse failed at %s", r->address);
                hs_probe_log(oc, "decrypt_fail", "bytes=%zu", doc.len);
                hs_probe_end(oc, "envelope_parse_failed");
                tm_hs_desc_free(&d);
                oc_destroy(oc);
                tm_buf_free(&doc);
                /* decrypt failure at a directory holding a bound+signed doc is
                 * decisive only if every candidate fails: keep trying */
            }
        }
    }
    if (!c->stage)
        fail_at(c, TM_HSSTAGE_FETCH, "no descriptor from any ranked HSDir");
    return -1;
}

/* --- rendezvous + introduction ---------------------------------------------
 */

static tm_cons_relay *
pick_rp (tm_hsclient * c, int * idx_out)
{
    /* protocol-overview.md:25-26: "chooses a Tor node at random to be its
     * rendezvous point"; rend-spec/selecting-nodes-picknodes.md is a TODO
     * stub, so eligibility keeps the pathsel Running/Valid floor
     * (docs/torspec/spec/path-spec/path-selection-constraints.md) and adds
     * Stable: the rendezvous lives long enough for the service to build its
     * side, which is exactly what the Stable flag means there.
     *
     * Reuse is the sharper constraint. The RP must never be:
     *   - a relay this client already used for the descriptor fetch — the
     *     [WHERE-HSDESC] directories are ranked on the blinded id and are
     *     linked to the service by construction (deriving-keys.md:151-192);
     *   - a hop of an earlier introduction circuit or one of the descriptor's
     *     introduction points (introduction-protocol.md:24-29) — those relays
     *     already see this client's cells;
     *   - the previous attempt's RP (rendezvous-protocol.md:34-38 asks a
     *     fresh cookie AND rendezvous per connection attempt: rotation).
     * A coincidental overlap is unlikely, but every ban below is free at
     * 9607 relays, so we simply never take the risk. */
    tm_consensus * cons = &c->boot->cons;
    int * pool = tm_calloc(cons->n * sizeof *pool); /* zeroed like calloc */
    int   n = 0, rc = -1;
    if (!pool)
        return NULL;
    for (size_t i = 0; i < cons->n; i++)
    {
        int k, is_intro = 0;
        if (!tm_cons_flag(cons, &cons->r[i], "Running"))
            continue;
        if (!tm_cons_flag(cons, &cons->r[i], "Valid"))
            continue;
        if (!tm_cons_flag(cons, &cons->r[i], "Stable"))
            continue;
        if (tm_cons_flag(cons, &cons->r[i], "BadExit"))
            continue;
        if ((int) i == c->rp_prev || (int) i == c->rp_idx)
            continue;
        if (in_tried(c->ban, c->n_ban, (int) i))
            continue;
        /* the ed25519 identity (channel LinkAuth) is confirmed from the
         * relay's microdescriptor during construction: a method 38 consensus
         * carries no id lines (converting-to-ed25519.md; PHASE B) */
        if (c->have_svc)
        {
            /* an introduction point of THIS service: matched by the [02]
             * legacy digest (every consensus relay has one) or by the [00]
             * IPv4:port the link block itself advertises
             * (rend-spec/overview.md:152-176) */
            for (k = 0; k < c->svc.n_intro && !is_intro; k++)
            {
                const tm_hs_intro * ip = &c->svc.intro[k];
                size_t              p  = 1;
                while (p + 2 <= ip->link_len)
                {
                    uint8_t lt = ip->link[p], ll = ip->link[p + 1];
                    if (p + 2 + ll > ip->link_len)
                        break;
                    if (lt == TOR_LS_DIGEST && ll == 20 &&
                        !memcmp(ip->link + p + 2, cons->r[i].digest, 20))
                    {
                        is_intro = 1;
                        break;
                    }
                    p += 2 + ll;
                }
                if (!is_intro && ip->has_ipv4)
                {
                    uint32_t a = 0;
                    if (!tm_ip4_parse(cons->r[i].address, &a) &&
                        a == ip->ipv4_be && cons->r[i].orport == ip->ipv4_port)
                        is_intro = 1;
                }
            }
            if (is_intro)
                continue;
        }
        pool[n++] = (int) i;
    }
    if (n)
    {
        uint32_t r;
        tm_rand(&r, sizeof r);
        rc = pool[r % (uint32_t) n]; /* uniform among the eligible set:
                                      * protocol-overview.md:25-26 says "at
                                      * random" */
    }
    free(pool);
    if (rc < 0)
        return NULL;
    *idx_out = rc;
    return &cons->r[rc];
}

static int
hs_establish_rp (tm_hsclient * c, int timeout_ms)
{
    int64_t deadline = tm_mono_ms() + timeout_ms;
    for (int attempt = 0; attempt < BUILD_MAX_ATTEMPTS / 3; attempt++)
    {
        int idx = -1;
        if (tm_mono_ms() > deadline)
            break;
        if (!pick_rp(c, &idx))
        {
            fail_at(c, TM_HSSTAGE_RENDEZVOUS,
                    "no RP candidate in the consensus");
            return -1;
        }
        tm_oc * oc = oc_alloc(c);
        if (!oc)
            return -1;
        if (hs_build_three(c, oc, idx, NULL, 1,
                           (int) (deadline - tm_mono_ms())))
        {
            oc_destroy(oc);
            continue;
        }
        oc->probing  = 1; /* narrate the RP circuit while RENDEZVOUS2 is due */
        oc->probe_t0 = tm_mono_ms(); /* without this the elapsed= column prints
                                      * the raw monotonic clock (~131400000ms
                                      * in live17); probe_deadline stays 0, so
                                      * the RP waits on the caller's budget
                                      * only, never on the 25 s fetch cap */
        oc->probe_cells      = 0;
        oc->probe_end_logged = 0;
        hs_probe_wait(oc, "rendezvous_established");
        /* cookie: generated AFTER the RP circuit stands and BEFORE both the
         * ESTABLISH_RENDEZVOUS below and every INTRODUCE1 (hs_introduce reads
         * the same c->cookie bytes) - exactly the order [EST_REND_POINT]
         * wants (rendezvous-protocol.md:26-38; no second tm_rand touches it:
         * task suspect (c) verified clean) */
        tm_rand(c->cookie,
                sizeof c->cookie); /* fresh cookie per attempt
                                    * (rendezvous-protocol.md:35-38) */
        /* ESTABLISH_RENDEZVOUS carries the 20-byte cookie
         * (docs/torspec/spec/rend-spec/rendezvous-protocol.md:26-32, cmd 33
         * overview.md:200-204) */
        if (oc_send(oc, TM_HSRELAY_ESTABLISH_REND, oc_last_hop(oc), 0,
                    c->cookie, sizeof c->cookie, 0))
        {
            oc_destroy(oc);
            continue;
        }
        hs_probe_wait(oc, "rendezvous_established");
        if (hs_wait(c, oc, &oc->ev_established, 20000))
        {
            fail_at(c, TM_HSSTAGE_RENDEZVOUS,
                    "no RENDEZVOUS_ESTABLISHED from RP");
            oc_destroy(oc);
            continue;
        }
        return 0; /* RP circuit stays allocated (joined later) */
    }
    if (!c->stage)
        fail_at(c, TM_HSSTAGE_RENDEZVOUS, "RP circuit construction failed");
    return -1;
}

static tm_oc *
rp_oc (tm_hsclient * c)
{
    for (int i = 0; i < HS_OC_MAX; i++)
        if (c->ocs[i].in_use && !c->ocs[i].dead && !c->ocs[i].is_dir &&
            c->ocs[i].rp_flag)
            return &c->ocs[i];
    return NULL;
}

/* try one introduction point: circuit, INTRODUCE1, ACK, then RENDEZVOUS2 */
static int
hs_introduce (tm_hsclient * c, const tm_hs_intro * ip, int timeout_ms)
{
    tm_cons_relay * r = NULL;
    tm_microdesc    md;
    tm_oc *         rp = rp_oc(c), *ioc;
    tm_buf          pt, body;
    int             rc = -1, final_idx = -1;
    memset(&md, 0, sizeof md);
    /* resolve the introduction point: when the consensus carries ed25519 ids
     * it is a direct lookup; otherwise the descriptor's [00] IPv4+port names
     * the candidates and each one's microdescriptor must confirm the [03]
     * identity (rend-spec/overview.md:152-176,
     * dir-spec/computing-microdescriptors.md:312-325) */
    r = tm_consensus_find_ed(&c->boot->cons, ip->ed);
    if (r)
    {
        final_idx = (int) (r - c->boot->cons.r);
    }
    else if (ip->has_ipv4)
    {
        char ipstr[16];
        snprintf(ipstr, sizeof ipstr, "%u.%u.%u.%u",
                 (unsigned) ((ip->ipv4_be >> 24) & 0xffu),
                 (unsigned) ((ip->ipv4_be >> 16) & 0xffu),
                 (unsigned) ((ip->ipv4_be >> 8) & 0xffu),
                 (unsigned) (ip->ipv4_be & 0xffu));
        for (size_t i = 0; i < c->boot->cons.n && !r; i++)
        {
            tm_cons_relay * cand = &c->boot->cons.r[i];
            tm_microdesc    cmd;
            if (cand->orport != ip->ipv4_port || strcmp(cand->address, ipstr))
                continue;
            if (!tm_cons_flag(&c->boot->cons, cand, "Running") ||
                !tm_cons_flag(&c->boot->cons, cand, "Valid"))
                continue;
            memset(&cmd, 0, sizeof cmd);
            if (tm_boot_fetch_one_md(&c->boot->cons, (int) i, &cmd) == 0 &&
                cmd.has_ed && !memcmp(cmd.ed_pub, ip->ed, 32))
            {
                r         = cand;
                final_idx = (int) i;
            }
            tm_microdesc_free(&cmd);
        }
    }
    if (!r && !ip->has_ed)
        return -1;
    if (!r && final_idx < 0)
    {
        /* Intro points need not be consensus members: EXTEND2 with the
         * descriptor's VERBATIM link specifier (passed by the previous hop)
         * connects to any link-type-advertised relay
         * (docs/torspec/spec/rend-spec/overview.md:152-176); build_three in
         * link mode below needs no consensus row for the final hop. */
    }
    else if (!r)
    {
        return -1;
    }
    if (r && (!tm_cons_flag(&c->boot->cons, r, "Running") ||
              !tm_cons_flag(&c->boot->cons, r, "Valid")))
        return -1;
    if (r &&
        (tm_boot_fetch_one_md(&c->boot->cons, final_idx, &md) || !md.has_ntor))
    {
        tm_microdesc_free(&md);
        return -1;
    }
    ioc = oc_alloc(c);
    if (!ioc)
    {
        tm_microdesc_free(&md);
        return -1;
    }
    tm_buf_init(&pt);
    tm_buf_init(&body);
    /* intro circuit: the final hop is the descriptor's link-specifier block
     * used verbatim (docs/torspec/spec/rend-spec/hsdesc-encrypt.md:381-384),
     * reached through a guard and a middle hop (introduction-protocol.md:24-29)
     */
    do
    {
        if (hs_build_three(c, ioc, final_idx, r ? NULL : ip, 0, timeout_ms))
        {
            fail_at(c, TM_HSSTAGE_INTRO,
                    "intro circuit build failed (point %d)",
                    (int) (ip - c->svc.intro));
            break;
        }
        /* book the whole introduction path: no later RP pick may reuse one of
         * these relays (introduction-protocol.md:24-29; see pick_rp) */
        {
            int b3[3];
            b3[0] = ioc->g_i;
            b3[1] = ioc->m_i;
            b3[2] = final_idx;
            for (int bi = 0; bi < 3; bi++)
                if (b3[bi] >= 0 && !in_tried(c->ban, c->n_ban, b3[bi]) &&
                    c->n_ban < HS_TRIED_MAX)
                    c->ban[c->n_ban++] = b3[bi];
        }
        tm_microdesc_free(&md);
        /* plaintext = cookie | no extensions | RP ntor key | RP link block |
         * PAD */
        if (tm_hs_introduce_plaintext(c->cookie, c->rp_onion, c->rp_link,
                                      c->rp_link_len, HS_INTRO_BODY_MAX, &pt))
            break;
        if (tm_hs_ntor_client_create(&c->ntor, ip->enc_key, ip->auth_key,
                                     c->subcred, pt.b, pt.len, &body))
            break;
        if (body.len > HS_INTRO_BODY_MAX)
            break; /* [FMT_INTRO1] 490 cap */
        if (oc_send(ioc, TM_HSRELAY_INTRODUCE1, oc_last_hop(ioc), 0, body.b,
                    body.len, 0))
        {
            break;
        }
        if (hs_wait(c, ioc, &ioc->ev_ack, 20000))
        {
            fail_at(c, TM_HSSTAGE_INTRO, "no INTRODUCE_ACK");
            break;
        }
        if (ioc->ack_status == 0x0001)
        {
            fail_at(c, TM_HSSTAGE_INTRO,
                    "INTRODUCE_ACK NOT_RECOGNIZED (stale descriptor?)");
            break;
        }
        if (ioc->ack_status != 0x0000)
        {
            fail_at(c, TM_HSSTAGE_INTRO, "INTRODUCE_ACK status %04x",
                    ioc->ack_status);
            break;
        }
        /* success: close the intro circuit and use nothing else with it
         * (docs/torspec/spec/rend-spec/introduction-protocol.md:298-302) */
        oc_destroy(ioc);
        if (!rp)
            return -1;
        /* the intro point has ACKed and the intro circuit is gone: everything
         * now rides on the service building its side to our RP and the RP
         * forwarding HANDSHAKE_INFO (rendezvous-protocol.md:53-71) */
        hs_probe_wait(rp, "rendezvous2_wait");
        /* the wait keeps at least 30 s when the caller's budget still holds it:
         * live17 ran this with due_in=-18ms, i.e. the open() deadline had
         * already passed while the intro phase was burning 60 s on builds and
         * ACKs */
        {
            int rw = timeout_ms > 30000 ? 30000 : timeout_ms;
            if (rw < 1000)
                rw = 1000;
            if (hs_wait(c, rp, &rp->ev_rend2, rw))
            {
                fail_at(c, TM_HSSTAGE_HANDSHAKE,
                        "no RENDEZVOUS2 from the service");
                return -1;
            }
        }
        if (tm_hs_ntor_client_finish(&c->ntor, rp->rend2, rp->rend2_len))
        {
            fail_at(c, TM_HSSTAGE_HANDSHAKE,
                    "hs-ntor AUTH verification failed");
            return -1;
        }
        {
            uint8_t k128[128];
            if (tm_hs_ntor_client_expand(&c->ntor, k128) ||
                tm_hs_e2e_new(&rp->e2e, k128))
            {
                fail_at(c, TM_HSSTAGE_HANDSHAKE, "key expansion failed");
                return -1;
            }
            rp->e2e_ready = 1;
        }
        tm_log(TM_LOG_N,
               "onion: rendezvous joined, end-to-end keys established");
        return 0;
    } while (0);
    if (ioc)
        oc_destroy(ioc); /* frees streams + circuit */
    tm_microdesc_free(&md);
    tm_buf_free(&pt);
    tm_buf_free(&body);
    return rc;
}

/* --- the open pipeline ------------------------------------------------------
 */

int
tm_hsclient_open (tm_hsclient * c, const char * onion_address, int timeout_ms)
{
    int64_t deadline;
    int64_t tstart;
    int     attempt;
    if (!c || !onion_address)
        return -1;
    if (tm_hs32_decode(onion_address, c->pub) != TM_HS_OK)
    {
        fail_at(c, TM_HSSTAGE_FETCH,
                "address fails validation [addr-validation]");
        return -1;
    }
    { /* normalized lowercase form of the service id */
        char b56[TM_HS_B32_LEN + 1];
        if (tm_hs32_encode(c->pub, b56) != TM_HS_OK)
            return -1;
        snprintf(c->onion, sizeof c->onion, "%s%s", b56, TM_HS_ONION_SUFFIX);
    }
    tstart   = tm_mono_ms();
    deadline = tstart + (timeout_ms > 0 ? timeout_ms : 60000);
    /* the run's global budget outranks the caller's: past it no pipeline
     * stage starts, which is what keeps a live cycle inside its watchdog */
    if (g_fetch_deadline && g_fetch_deadline < deadline)
    {
        deadline = g_fetch_deadline;
    }
    for (attempt = 0; attempt < 3; attempt++)
    {
        int left = (int) (deadline - tm_mono_ms());
        hs_run_log(tstart, "open_attempt", "attempt=%d left=%lldms have_svc=%d",
                   attempt + 1, (long long) left, c->have_svc);
        if (left < 2000)
            break;
        c->stage = TM_HSSTAGE_FETCH;
        if (!c->have_svc)
        {
            if (hs_fetch_anon(c, left))
            {
                if (c->stage != TM_HSSTAGE_DECRYPT)
                    fail_at(c, TM_HSSTAGE_FETCH,
                            "descriptor fetch exhausted all HSDirs");
                continue;
            }
            tm_log(TM_LOG_N, "onion: descriptor decrypted, %d intro point(s)",
                   c->svc.n_intro);
        }
        if (tm_mono_ms() > deadline)
            break;
        if (hs_establish_rp(c, (int) (deadline - tm_mono_ms())))
            continue;
        {
            int order[TM_HS_MAX_INTROS];
            for (int i = 0; i < c->svc.n_intro; i++)
                order[i] = i;
            for (int i = c->svc.n_intro - 1; i > 0; i--)
            { /* Fisher-Yates: intro points
               * chosen in random order
               * (introduction-protocol.md:24-29) */
                uint32_t j;
                tm_rand(&j, sizeof j);
                j %= (uint32_t) (i + 1);
                int t    = order[i];
                order[i] = order[j];
                order[j] = t;
            }
            int tried = 0;
            for (int k = 0; k < c->svc.n_intro && tried < 4; k++)
            {
                const tm_hs_intro * ip = &c->svc.intro[order[k]];
                if (!ip->has_auth_key || !ip->has_enc_key || !ip->has_ed)
                    continue;
                if (ip->intro_auth_ed25519)
                {
                    tm_log(TM_LOG_W,
                           "intro point requires ed25519 auth (unsupported)");
                    continue;
                }
                tried++;
                c->stage = TM_HSSTAGE_INTRO;
                if (tm_mono_ms() > deadline)
                    break;
                if (hs_introduce(c, ip, (int) (deadline - tm_mono_ms())) == 0)
                    return 0;
                if (strstr(c->stage_msg, "NOT_RECOGNIZED"))
                {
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
            if (c->ocs[i].in_use)
                oc_destroy(&c->ocs[i]);
    }
    if (c->stage == TM_HSSTAGE_NONE)
        c->stage = TM_HSSTAGE_FETCH;
    hs_run_log(tstart, "open_failed", "stage=%s attempts=3 left=%lldms",
               tm_hsclient_stage_name(c->stage),
               (long long) (deadline - tm_mono_ms()));
    return -1;
}

/* --- streams on the joined circuit ------------------------------------------
 */

tm_hsstream *
tm_hsclient_connect (tm_hsclient * c, uint16_t port, int timeout_ms)
{
    tm_oc *       rp = rp_oc(c);
    tm_hsstream * s;
    char          ap[16];
    int           al;
    if (!c || !rp || !rp->e2e_ready)
    {
        fail_at(c, TM_HSSTAGE_STREAM, "no joined rendezvous circuit");
        return NULL;
    }
    if (c->svc.has_ports &&
        !tm_portlist_allows(c->svc.ports, c->svc.n_ports, port))
    {
        fail_at(c, TM_HSSTAGE_STREAM,
                "port %u not in the descriptor's ports list", port);
        return NULL;
    }
    s = tm_calloc(sizeof *s);
    if (!s)
        return NULL;
    s->cli = c;
    s->oc  = rp;
    tm_buf_init(&s->rx);
    s->sid        = hs_next_sid(c);
    s->next       = rp->streams;
    rp->streams   = s;
    s->gnext      = c->gstreams;
    c->gstreams   = s;
    s->anext      = g_all_streams;
    g_all_streams = s;
    /* BEGIN with an EMPTY address, ":port" only, no flags
     * (docs/torspec/spec/rend-spec/managing-streams.md:9-18) */
    al = snprintf(ap, sizeof ap, ":%u", (unsigned) port);
    if (al <= 0 || al >= (int) sizeof ap)
    {
        tm_hsstream_close(s);
        return NULL;
    }
    if (oc_send(rp, TM_RELAY_BEGIN, oc_last_hop(rp) + 1, s->sid, ap,
                (size_t) al + 1, 0))
    {
        tm_hsstream_close(s);
        fail_at(c, TM_HSSTAGE_STREAM, "BEGIN send failed");
        return NULL;
    }
    {
        int64_t t0 = tm_mono_ms();
        while (s->state == 0 && tm_mono_ms() - t0 < timeout_ms)
        {
            if (pump_once_all(c, POLL_STEP_MS) < 0)
                break;
            if (rp->dead)
                break;
        }
    }
    if (s->state != 1)
    {
        tm_hsstream_close(s);
        fail_at(c, TM_HSSTAGE_STREAM, "no CONNECTED (state %d reason %d)",
                s->state, s->end_reason);
        return NULL;
    }
    return s;
}

int
tm_hsstream_read (tm_hsstream * s, void * buf, size_t cap, size_t * n,
                  int timeout_ms)
{
    int64_t t0 = tm_mono_ms();
    *n         = 0;
    for (;;)
    {
        if (s->rx.len > s->rx.off)
        {
            size_t avail = s->rx.len - s->rx.off;
            size_t take  = avail < cap ? avail : cap;
            memcpy(buf, s->rx.b + s->rx.off, take);
            tm_buf_consume(&s->rx, take);
            *n = take;
            return 0;
        }
        if (s->state >= 2)
            return 0; /* remote END: EOF (closing-streams.md:73-75) */
        if (s->state == 3 || !s->oc || s->oc->dead)
            return -1;
        if (pump_once_all(s->cli, POLL_STEP_MS) < 0)
            return -1;
        if (tm_mono_ms() - t0 > (int64_t) timeout_ms)
            return -1;
    }
}

int
tm_hsstream_write (tm_hsstream * s, const void * buf, size_t len, size_t * n,
                   int timeout_ms)
{
    size_t  off = 0;
    int64_t t0  = tm_mono_ms();
    *n          = 0;
    if (!s || s->state >= 2 || !s->oc)
        return -1;
    while (off < len)
    {
        size_t chunk = (size_t) (len - off) > TOR_STREAM_DATA_CHUNK
                           ? TOR_STREAM_DATA_CHUNK
                           : len - off;
        while (s->oc && s->oc->pack_w == 0)
        {
            if (pump_once_all(s->cli, 50) < 0)
                return -1;
            if (tm_mono_ms() - t0 > timeout_ms)
                return -1;
        }
        if (oc_send(s->oc, TM_RELAY_DATA, oc_last_hop(s->oc) + 1, s->sid,
                    (const uint8_t *) buf + off, chunk, 0))
            return -1;
        off += chunk;
        *n = off;
    }
    return 0;
}

void
tm_hsstream_close (tm_hsstream * s)
{
    if (!s)
        return;
    if (s->oc && s->oc->cli && s->oc->e2e_ready && s->state < 2 &&
        s->state != 3)
    {
        /* REASON_MISC from the originator (closing-streams.md:67-68) */
        uint8_t reason = TM_END_REASON_MISC;
        oc_send(s->oc, TM_RELAY_END, oc_last_hop(s->oc) + 1, s->sid, &reason, 1,
                0);
    }
    if (s->oc)
    {
        tm_hsstream ** pp = &s->oc->streams;
        while (*pp)
        {
            if (*pp == s)
            {
                *pp = s->next;
                break;
            }
            pp = &(*pp)->next;
        }
    }
    stream_detach(s);
    {
        tm_hsstream ** pp = &g_all_streams;
        while (*pp)
        {
            if (*pp == s)
            {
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
int
tm_hsstream_is (const void * p)
{
    for (tm_hsstream * s = g_all_streams; s; s = s->anext)
        if (s == (tm_hsstream *) p)
            return 1;
    return 0;
}

/* --- the live tests' knobs and their scoreboard ----------------------------
 * Internal by CODING_STYLE rule 10: these are not part of
 * include/tormin/tormin.h, and scripts/api_proof.ps1 must keep failing on any
 * attempt to publish them. sources/tormin/protocol/rend-spec/rend_client.h
 * belongs to another owner, so tests/live/lt_onion.c declares these prototypes
 * itself. */

/* One deadline for every descriptor-fetch attempt left in this process,
 * counted from now: 0 success, -1 on a nonsensical budget. ms is an
 * engineering budget, not a protocol value; the protocol's own answer to a
 * directory that will not reply is the per-attempt cap in hs_fetch_anon. */
int
tm_hs_fetch_set_budget (int ms)
{
    if (ms <= 0)
        return -1;
    g_fetch_budget_ms = ms;
    g_fetch_deadline  = tm_mono_ms() + ms;
    g_probes_done     = 0;
    tm_log(TM_LOG_D, "hsdir[0] stage=budget_set elapsed=0ms budget=%dms", ms);
    return 0;
}

/* Stop the [WHERE-HSDESC] sweep after n attempts, ranked candidates only:
 * what the live tests ask for so one run spends a handful of circuits and not
 * the four-phase sweep of every HSDir in the consensus. n <= 0 restores the
 * library's own sweep. Returns the cap now in force. */
int
tm_hs_fetch_set_probe_cap (int n)
{
    g_probe_cap   = n > 0 ? n : 0;
    g_ranked_only = g_probe_cap != 0;
    tm_log(TM_LOG_D,
           "hsdir[0] stage=probe_cap_set elapsed=0ms cap=%d ranked_only=%d",
           g_probe_cap, g_ranked_only);
    return g_probe_cap;
}

void
tm_hs_fetch_stats_reset (void)
{
    for (int i = 0; i < HS_N_ROWS; i++)
    {
        hs_row_count[i]    = 0;
        hs_row_total_ms[i] = 0;
        hs_row_max_ms[i]   = 0;
    }
    g_probe_seq   = 0;
    g_probes_done = 0;
    tm_log(TM_LOG_D, "hsdir[0] stage=stats_reset elapsed=0ms rows=%d",
           HS_N_ROWS);
}

/* Row i of the per-stage table: name, times it happened, the milliseconds it
 * took in total and at its worst. 0 on success, -1 past the last row. */
int
tm_hs_fetch_stats (int i, const char ** name, long * count,
                   long long * total_ms, long long * max_ms)
{
    if (i < 0 || i >= HS_N_ROWS)
        return -1;
    if (name)
        *name = HS_ROW_NAMES[i];
    if (count)
        *count = hs_row_count[i];
    if (total_ms)
        *total_ms = hs_row_total_ms[i];
    if (max_ms)
        *max_ms = hs_row_max_ms[i];
    return 0;
}
