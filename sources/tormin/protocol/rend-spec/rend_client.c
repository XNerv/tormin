/* tormin - v3 onion services CLIENT ENGINE (PHASE B).
 * Pipeline (normative home cited at each step, all under docs/torspec/):
 *   1. validate the address rend-spec/deriving-keys.md:450-468
 *   2. anonymous descriptor fetch over dedicated three-hop
 *      RELAY_BEGIN_DIR circuits tor-spec/opening-streams.md:144-168,
 *      rend-spec/deriving-keys.md:425-437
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
                          * (docs/torspec/spec/rend-spec/                      \
                          * introduction-protocol.md:462-472) */
#define HS_OC_MAX 4      /* engineering: dir, RP and intro at once */
#define HS_TRIED_MAX 256 /* candidate-relay bookkeeping */

/* pathsel role picks are declared in ../path-spec/pathsel.h (included);
 * tm_hs_fetch_phase_ed still lacks a header home (rend.c region). */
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
    int                  guard_index,
        middle_index; /* consensus indexes of hop 1 and hop 2, -1 while unset */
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
    tm_buf               rx_bytes;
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
                                           * (rend-spec/encoding-onion-
                                           * addresses.md:10-17) */
    uint8_t       pub[32];
    uint8_t       blinded[32], subcred[32];
    tm_hs_service service;
    int           have_svc;
    uint8_t       cookie[TM_HS_REND_COOKIE_LEN]; /* 20 random bytes
                                                  * (rendezvous-protocol.md:
                                                  * 26-38) */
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
static int  pump_once_all (tm_hsclient * cli, int wait_ms);
static int  hs_wait (tm_hsclient * cli, tm_oc * oc, int * pred, int timeout_ms);
static int  open_channel_to (tm_hsclient * cli, tm_oc * oc, const char * ip,
                             uint16_t port, const uint8_t ed[32]);
static int  oc_first_hop (tm_hsclient * cli, tm_oc * oc, tm_microdesc * md);
static int  oc_extend_to (tm_hsclient * cli, tm_oc * oc,
                          const uint8_t * link_block, size_t blen,
                          tm_microdesc * md);
static uint16_t hs_next_sid (tm_hsclient * cli);
static void     stream_detach (tm_hsstream * st);
static int      hs_build_three (tm_hsclient * cli, tm_oc * oc, int final_idx,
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
fail_at (tm_hsclient * cli, int stage, const char * fmt, ...)
{
    va_list ap;
    cli->stage = stage;
    va_start(ap, fmt);
    vsnprintf(cli->stage_msg, sizeof cli->stage_msg, fmt, ap);
    va_end(ap);
    tm_log(TM_LOG_W, "onion stage=%s: %s", tm_hsclient_stage_name(stage),
           cli->stage_msg);
}

static int
was_tried (const int * list, int n, int idx)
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
hs_probe_hop (tm_oc * oc, const char * stage, int row,
              const tm_cons_relay * relay, int ok, int64_t started)
{
    int64_t   now  = tm_mono_ms();
    long long dur  = (long long) (now - started);
    int       hops = oc && oc->circ ? tm_circuit_nops(oc->circ) : 0;
    if (!oc || !oc->probing)
        return;
    if (ok)
        hs_row_add(row, dur);
    if (relay)
        hs_probe_log(oc, stage,
                     "nick=%s ip=%s:%u outcome=%s dur=%lldms hops=%d",
                     relay->nick, relay->address, (unsigned) relay->orport,
                     ok ? "ok" : "FAILED", dur, hops);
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
                     cons->relays[idx].nick, rc ? "FAILED" : "ok",
                     (long long) dur, rc ? 0 : md->has_ntor);
    }
    return rc;
}

/* the first maxb bytes of a wire line, made printable for one log line */
static void
hs_head_text (const uint8_t * buf, size_t n, size_t max_bytes, char * out,
              size_t cap)
{
    size_t i, pos = 0;
    if (n > max_bytes)
        n = max_bytes;
    for (i = 0; i < n && pos + 6 < cap; i++)
    {
        if (buf[i] >= 0x20 && buf[i] < 0x7f)
        {
            out[pos++] = (char) buf[i];
        }
        else if (buf[i] == '\r')
        {
            out[pos++] = '\\';
            out[pos++] = 'r';
        }
        else if (buf[i] == '\n')
        {
            out[pos++] = '\\';
            out[pos++] = 'n';
        }
        else
        {
            pos += (size_t) snprintf(out + pos, cap - pos, "\\x%02x",
                                     (unsigned) buf[i]);
        }
    }
    out[pos] = 0;
}

typedef struct
{
    uint8_t      value;
    const char * name;
} tm_name_val;

static const tm_name_val HS_CELL_NAMES[] = {
    {TM_CMD_PADDING, "PADDING"},
    {TM_CMD_RELAY, "RELAY"},
    {TM_CMD_DESTROY, "DESTROY"},
    {TM_CMD_VERSIONS, "VERSIONS"},
    {TM_CMD_NETINFO, "NETINFO"},
    {TM_CMD_RELAY_EARLY, "RELAY_EARLY"},
    {TM_CMD_CREATE2, "CREATE2"},
    {TM_CMD_CREATED2, "CREATED2"},
    {TM_CMD_PADDING_NEGOTIATE, "PADDING_NEGOTIATE"},
    {TM_CMD_CERTS, "CERTS"},
    {TM_CMD_AUTH_CHALLENGE, "AUTH_CHALLENGE"},
    {TM_CMD_AUTHENTICATE, "AUTHENTICATE"}}; /* cell cmds:
                                             * tor-spec/cell-packet-format.md */

static const tm_name_val HS_RELAY_NAMES[] = {
    {TM_RELAY_BEGIN, "BEGIN"},
    {TM_RELAY_DATA, "DATA"},
    {TM_RELAY_END, "END"},
    {TM_RELAY_CONNECTED, "CONNECTED"},
    {TM_RELAY_SENDME, "SENDME"},
    {TM_RELAY_TRUNCATED, "TRUNCATED"},
    {TM_RELAY_RESOLVED, "RESOLVED"},
    {TM_RELAY_BEGIN_DIR, "BEGIN_DIR"},
    {TM_RELAY_EXTEND2, "EXTEND2"},
    {TM_RELAY_EXTENDED2, "EXTENDED2"},
    {TM_HSRELAY_ESTABLISH_REND, "ESTABLISH_RENDEZVOUS"},
    {TM_HSRELAY_RENDEZVOUS_ESTABLISHED, "RENDEZVOUS_ESTABLISHED"},
    {TM_HSRELAY_INTRODUCE1, "INTRODUCE1"},
    {TM_HSRELAY_INTRODUCE2, "INTRODUCE2"},
    {TM_HSRELAY_RENDEZVOUS1, "RENDEZVOUS1"},
    {TM_HSRELAY_RENDEZVOUS2, "RENDEZVOUS2"},
    {TM_HSRELAY_INTRO_ESTABLISHED, "INTRO_POINT_ESTABLISHED"},
    {TM_HSRELAY_INTRODUCE_ACK, "INTRODUCE_ACK"}}; /* relay cmds:
                                                   * tor-spec/relay-cells.md +
                                                   * rend-spec/overview.md */

static const char *
name_of (const tm_name_val * tbl, size_t n, uint8_t cmd, const char * fallback)
{
    for (size_t i = 0; i < n; i++)
        if (tbl[i].value == cmd)
            return tbl[i].name;
    return fallback;
}

static const char *
hs_cell_name (uint8_t cmd)
{
    return name_of(HS_CELL_NAMES, sizeof HS_CELL_NAMES / sizeof *HS_CELL_NAMES,
                   cmd, "CELL?");
}

static const char *
hs_relay_name (uint8_t cmd)
{
    return name_of(HS_RELAY_NAMES,
                   sizeof HS_RELAY_NAMES / sizeof *HS_RELAY_NAMES, cmd,
                   "RELAY?");
}

static uint16_t
hs_next_sid (tm_hsclient * cli)
{
    /* no stream may have StreamID 0: docs/torspec/spec/tor-spec/relay-cells.md
     */
    uint16_t id = cli->next_sid++;
    if (cli->next_sid == 0)
        cli->next_sid = 1;
    return id;
}

/* --- construction --------------------------------------------------------- */

tm_hsclient *
tm_hsclient_new (tm_bootstrap * boot)
{
    tm_hsclient * cli = tm_calloc(sizeof *cli);
    if (!cli)
        return NULL;
    cli->boot   = boot;
    cli->rp_idx = cli->rp_prev = -1;
    cli->next_sid              = 1;
    cli->tlsctx                = tm_tls_client_ctx();
    if (!cli->tlsctx)
    {
        free(cli);
        return NULL;
    }
    return cli;
}

void
tm_hsclient_free (tm_hsclient * cli)
{
    if (!cli)
        return;
    for (int i = 0; i < HS_OC_MAX; i++)
        oc_destroy(&cli->ocs[i]);
    tm_hs_service_free(&cli->service);
    if (cli->hseds_owned)
        free(cli->hseds); /* the shared table outlives the client */
    if (cli->tlsctx)
        tm_tlsctx_free(cli->tlsctx);
    free(cli);
}

const char *
tm_hsclient_service_id (const tm_hsclient * cli)
{
    return cli ? cli->onion : NULL;
}

int
tm_hsclient_stage (const tm_hsclient * cli)
{
    return cli ? cli->stage : TM_HSSTAGE_NONE;
}

const char *
tm_hsclient_stage_msg (const tm_hsclient * cli)
{
    return cli ? cli->stage_msg : "";
}

static tm_oc *
oc_alloc (tm_hsclient * cli)
{
    for (int i = 0; i < HS_OC_MAX; i++)
    {
        tm_oc * oc = &cli->ocs[i];
        if (!oc->in_use)
        {
            memset(oc, 0, sizeof *oc);
            oc->guard_index = oc->middle_index = -1;
            oc->cli                            = cli;
            oc->in_use                         = 1;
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
stream_detach (tm_hsstream * st)
{
    tm_hsstream ** pprev = &st->cli->gstreams;
    while (*pprev)
    {
        if (*pprev == st)
        {
            *pprev = st->gnext;
            return;
        }
        pprev = &(*pprev)->gnext;
    }
}

static void
oc_destroy (tm_oc * oc)
{
    if (!oc || !oc->in_use)
        return;
    while (oc->streams)
    {
        tm_hsstream * stream = oc->streams;
        oc->streams          = stream->next;
        stream->oc           = NULL;
        stream->state        = 3;
        stream_detach(stream); /* per-client list */
        {
            tm_hsstream ** aprev = &g_all_streams;
            while (*aprev)
            {
                if (*aprev == stream)
                {
                    *aprev = stream->anext;
                    break;
                }
                aprev = &(*aprev)->anext;
            }
        }
        tm_buf_free(&stream->rx_bytes);
        free(stream);
    }
    if (oc->ch && oc->cid)
    {
        /* DESTROY reason NONE:
         * docs/torspec/spec/tor-spec/tearing-down-circuits.md */
        uint8_t buf[1] = {0};
        tm_chan_send_cell(oc->ch, oc->cid, TM_CMD_DESTROY, buf, 1);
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
oc_send (tm_oc * oc, uint8_t cmd, int dest_hop, uint16_t sid,
         const void * payload, size_t payload_len, int early)
{
    tm_buf buf;
    int    nops;
    int    rc;
    if (!oc || oc->dead || !oc->circ)
        return -1; /* guard BEFORE dereferencing (2026-12-11 pass) */
    nops = tm_circuit_nops(oc->circ);
    if (dest_hop != nops && dest_hop != nops + 1)
    {
        /* a caller working from the cached hop count cannot be trusted: say
         * so and address the circuit as it actually is */
        hs_probe_log(oc, "dest_fixed", "cmd=%s(%u) asked=%d circuit_hops=%d",
                     hs_relay_name(cmd), (unsigned) cmd, dest_hop, nops);
        dest_hop = dest_hop < nops ? dest_hop : nops;
    }
    tm_buf_init(&buf);
    if (dest_hop == nops + 1)
    {
        uint8_t body[TM_RELAY_BODY_LEN];
        if (!oc->e2e_ready)
        {
            tm_buf_free(&buf);
            return -1;
        }
        if (tm_relay_encode(&buf, cmd, sid, payload, payload_len))
        {
            tm_buf_free(&buf);
            return -1;
        }
        memcpy(body, buf.bytes, TM_RELAY_BODY_LEN);
        if (tm_hs_e2e_seal(&oc->e2e, body) ||
            tm_circuit_layer_forward(oc->circ, body))
        {
            tm_buf_free(&buf);
            return -1;
        }
        rc = tm_chan_send_cell(oc->ch, oc->cid,
                               early ? TM_CMD_RELAY_EARLY : TM_CMD_RELAY, body,
                               TM_RELAY_BODY_LEN);
        tm_buf_free(&buf);
        if (!rc && cmd == TM_RELAY_DATA)
        {
            if (oc->pack_w)
                oc->pack_w--;
            oc->out_data++;
        }
        return rc;
    }
    if (tm_circuit_wrap(oc->circ, dest_hop, cmd, sid, payload, payload_len,
                        &buf))
    {
        tm_buf_free(&buf);
        return -1;
    }
    rc = tm_chan_send_cell(oc->ch, oc->cid,
                           early ? TM_CMD_RELAY_EARLY : TM_CMD_RELAY, buf.bytes,
                           buf.len);
    tm_buf_free(&buf);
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
    uint8_t buf[3 + 20];
    buf[0] = TM_SENDME_VER1;
    buf[1] = 0;
    buf[2] = TM_SHA1_LEN;
    if (tm_circuit_digest_at(oc->circ, oc_last_hop(oc), 1, buf + 3))
        return;
    oc_send(oc, TM_RELAY_SENDME, oc_last_hop(oc), 0, buf, sizeof buf, 0);
    /* the deliver window refills when the peer's package grows; we simply
     * re-arm locally, exactly like client.c (flow-control.md) */
    oc->deliv_w = TM_CIRC_WINDOW;
}

/* --- receive dispatch ------------------------------------------------------
 */

static void
stream_note_recv (tm_oc * oc, struct tm_hsstream * st)
{
    st->in_data++;
    if (st->in_data % TM_SENDME_INCR == 0)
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
    const uint8_t *      payload;
    size_t               payload_len;
    int                  recognized;
    struct tm_hsstream * stream;
    if (tm_relay_decode(plain, TM_RELAY_BODY_LEN, &cmd, &sid, &payload,
                        &payload_len, &recognized))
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
                     from_hop, recognized, payload_len);
    }
    switch (cmd)
    {
        case TM_RELAY_EXTENDED2:
            if (!oc->ev_ext && payload_len <= sizeof oc->ext2)
            {
                memcpy(oc->ext2, payload, payload_len);
                oc->ext2_len = payload_len;
                oc->ev_ext   = 1;
            }
            return;
        case TM_RELAY_CONNECTED:
            for (stream = oc->streams; stream; stream = stream->next)
            {
                if (stream->sid == sid)
                    stream->state = 1;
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
                if (payload_len)
                    tm_buf_put(&oc->dir_rx, payload, payload_len);
                if (oc->probing && !oc->probe_first_data && payload_len)
                {
                    char head[HS_HEAD_LOG * 4 + 1];
                    oc->probe_first_data = 1;
                    hs_head_text(payload, payload_len, HS_HEAD_LOG, head,
                                 sizeof head);
                    if (oc->probe_mark)
                    {
                        hs_row_add(HS_ST_FIRSTDATA,
                                   (long long) (tm_mono_ms() - oc->probe_mark));
                    }
                    hs_probe_log(oc, "data", "bytes=%zu total=%zu head=\"%s\"",
                                 payload_len, oc->dir_rx.len, head);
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
            for (stream = oc->streams; stream; stream = stream->next)
            {
                if (stream->sid != sid)
                    continue;
                if (payload_len && stream->state < 2)
                    tm_buf_put(&stream->rx_bytes, payload, payload_len);
                stream_note_recv(oc, stream);
                return;
            }
            return;
        case TM_RELAY_END:
        {
            /* docs/torspec/spec/tor-spec/closing-streams.md: 1-byte reason;
             * REASON_NOTDIRECTORY (14) answers BEGIN_DIR to a non-directory
             * relay (closing-streams.md:33-34) */
            int reason =
                payload_len >= 1 ? (int) payload[0] : TM_END_REASON_MISC;
            for (stream = oc->streams; stream; stream = stream->next)
            {
                if (stream->sid == sid)
                {
                    stream->state      = 2;
                    stream->end_reason = reason;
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
            if (payload_len >= 3 && payload[0] == TM_SENDME_VER1)
            {
                /* on a joined circuit the RP's trigger mirrors the
                 * last-hop d_recv state the client tracks too; a mismatch is
                 * logged, not fatal (engineering tolerance; the strict rule
                 * for plain circuits is client.c's) */
                if (payload_len >= 3 + TM_SHA1_LEN && !oc->e2e_ready &&
                    !tm_memeq(payload + 3, oc->trig_fwd, TM_SHA1_LEN))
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
            if (payload_len >= 2)
            {
                oc->ack_status = (payload[0] << 8) | payload[1];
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
            if (payload_len >= 64 && payload_len <= sizeof oc->rend2)
            {
                char   hex_server_pk[3 * 32 + 1], hex_auth[3 * 32 + 1];
                size_t i;
                /* both named parts in full, for offline audit against
                 * test-vectors.md G.1 (rendezvous-protocol.md:73-88) */
                for (i = 0; i < 32; i++)
                {
                    snprintf(hex_server_pk + 3 * i, 4, "%02x ", payload[i]);
                    snprintf(hex_auth + 3 * i, 4, "%02x ", payload[32 + i]);
                }
                tm_log(TM_LOG_D,
                       "onion: RENDEZVOUS2 %zu B SERVER_PK=[%s] AUTH=[%s] "
                       "tail=%zu",
                       payload_len, hex_server_pk, hex_auth, payload_len - 64);
                memcpy(oc->rend2, payload, payload_len);
                oc->rend2_len = payload_len;
                oc->ev_rend2  = 1;
            }
            else if (payload_len < 64)
            {
                tm_log(TM_LOG_W,
                       "RENDEZVOUS2 body %zu too short for SERVER_PK|AUTH",
                       payload_len);
            }
            else
            {
                tm_log(TM_LOG_W, "RENDEZVOUS2 body %zu exceeds %u-byte cap",
                       payload_len, (unsigned) sizeof oc->rend2);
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
            if (cmd >= TM_HSRELAY_MIN && cmd <= TM_HSRELAY_MAX)
            {
                tm_log(
                    TM_LOG_W,
                    "onion: unhandled HS relay command %u, %zu bytes, hop %d",
                    (unsigned) cmd, payload_len, from_hop);
            }
            return;
    }
}

static void
e2e_dispatch (tm_oc * oc, const uint8_t * plain)
{
    uint8_t              cmd;
    uint16_t             sid;
    const uint8_t *      payload;
    size_t               payload_len;
    int                  recognized;
    struct tm_hsstream * stream;
    if (tm_relay_decode(plain, TM_RELAY_BODY_LEN, &cmd, &sid, &payload,
                        &payload_len, &recognized))
        return;
    for (stream = oc->streams; stream; stream = stream->next)
    {
        if (stream->sid != sid)
            continue;
        if (cmd == TM_RELAY_DATA)
        {
            if (payload_len && stream->state < 2)
                tm_buf_put(&stream->rx_bytes, payload, payload_len);
            stream_note_recv(oc, stream);
        }
        else if (cmd == TM_RELAY_CONNECTED)
        {
            stream->state = 1;
        }
        else if (cmd == TM_RELAY_END)
        {
            stream->state = 2;
            stream->end_reason =
                payload_len >= 1 ? (int) payload[0] : TM_END_REASON_MISC;
        }
        return;
    }
}

static int
pump_once_all (tm_hsclient * cli, int wait_ms)
{
    int alive = 0;
    for (int i = 0; i < HS_OC_MAX; i++)
    {
        tm_oc * oc = &cli->ocs[i];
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
            int     rc = tm_chan_next_cell(oc->ch, &cell);
            if (rc == 0)
                break;
            if (rc < 0)
            {
                /* death 2 of 4: the cell stream broke mid-read */
                hs_slot_death(oc, i, "cell_read_error", "rc=%d guard=%d", rc,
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
                tm_buf_put(&oc->created, cell.body.bytes, cell.body.len);
                oc->ev_created = 1;
            }
            else if (cell.cmd == TM_CMD_DESTROY)
            {
                hs_slot_death(oc, i, "destroy", "reason=%d",
                              cell.body.len ? (int) cell.body.bytes[0] : -1);
                oc->dead = 1;
            }
            else if (cell.cmd == TM_CMD_RELAY && oc->circ)
            {
                uint8_t plain[TM_RELAY_BODY_LEN];
                int     from      = 0;
                int     unwrap_rc = tm_circuit_unwrap_back_ex(
                    oc->circ, cell.body.bytes, TM_RELAY_BODY_LEN, &from, plain);
                if (unwrap_rc == 1)
                {
                    relay_dispatch(oc, plain, from);
                }
                else if (unwrap_rc == 0 && oc->e2e_ready)
                {
                    if (tm_hs_e2e_open(&oc->e2e, plain) == 1)
                        e2e_dispatch(oc, plain);
                }
                else if (unwrap_rc == 0)
                {
                    /* death 3 of 4: a relay cell no layer of this circuit
                     * recognizes, dropped without a trace until now */
                    if (hs_probe_want_cell(oc))
                    {
                        hs_probe_log(oc, "rx_dropped",
                                     "cmd=RELAY(3) unwrap=%d hops=%d",
                                     unwrap_rc, tm_circuit_nops(oc->circ));
                    }
                    hs_slot_death(oc, i, "cell_unrecognized",
                                  "unwrap=0 e2e=%d hops=%d", oc->e2e_ready,
                                  tm_circuit_nops(oc->circ));
                }
                else if (unwrap_rc < 0)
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
            if (cli->ocs[i].in_use && !cli->ocs[i].dead && cli->ocs[i].ch)
            {
                tm_sock_pending_data(tm_chan_fd(cli->ocs[i].ch), wait_ms);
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
hs_wait (tm_hsclient * cli, tm_oc * oc, int * pred, int timeout_ms)
{
    int64_t t0   = tm_mono_ms();
    int64_t hard = t0 + timeout_ms;
    if (oc && oc->probing && oc->probe_deadline && oc->probe_deadline < hard)
    {
        hard = oc->probe_deadline;
    }
    while (!*pred)
    {
        if (pump_once_all(cli, POLL_STEP_MS) < 0)
            return -2;
        if (*pred)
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
open_channel_to (tm_hsclient * cli, tm_oc * oc, const char * ip, uint16_t port,
                 const uint8_t ed[32])
{
    /* the same channel construction build.c performs
     * (tor-spec/negotiating-channels.md) */
    tm_conn conn;
    if (tm_conn_connect_nb(&conn, ip, port) < 0)
        return -1;
    int64_t t0   = tm_mono_ms();
    int64_t hard = t0 + CH_SETUP_TIMEOUT_MS;
    if (oc && oc->probing && oc->probe_deadline && oc->probe_deadline < hard)
    {
        hard = oc->probe_deadline;
    }
    while (tm_conn_connect_poll(&conn) == 0)
    {
        if (tm_mono_ms() - t0 > CH_CONNECT_TIMEOUT_MS)
        {
            hs_probe_log(oc, "timeout", "wait=tcp_connect budget=%dms",
                         CH_CONNECT_TIMEOUT_MS);
            tm_sock_close(conn.fd);
            return -1;
        }
        if (tm_mono_ms() > hard)
        {
            hs_probe_missed(oc, "tcp_connect", hard);
            tm_sock_close(conn.fd);
            return -1;
        }
        tm_sock_pending_data(conn.fd, POLL_STEP_MS);
    }
    if (tm_conn_connect_poll(&conn) < 0)
    {
        tm_sock_close(conn.fd);
        return -1;
    }
    tm_tls * tls = tm_tls_new(cli->tlsctx, conn.fd, 0, NULL);
    if (!tls)
    {
        tm_sock_close(conn.fd);
        return -1;
    }
    tm_chan * ch = tm_chan_new_client(tls, ed);
    if (!ch)
    {
        tm_tls_free(tls);
        tm_sock_close(conn.fd);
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
oc_first_hop (tm_hsclient * cli, tm_oc * oc, tm_microdesc * md)
{
    /* CREATE2 at hop 1, ntor-v3 whenever the relay has no RSA identity
     * (docs/torspec/spec/tor-spec/create-created-cells.md), exactly as
     * build.c does for the guard */
    tm_ntor_cstate  cstate;
    tm_ntor3_cstate cstate_v3;
    int             use3 = md->has_ed && !md->has_rsa_digest;
    uint8_t         keys[TM_NTOR_KEYS_LEN];
    tm_buf          hd;
    tm_buf_init(&hd);
    if (use3 ? tm_ntor3_client_create(&cstate_v3, md->ntor_onion, md->ed_pub,
                                      &hd)
             : tm_ntor_client_create(&cstate, md->rsa_id_digest, md->ntor_onion,
                                     &hd))
    {
        tm_buf_free(&hd);
        return -1;
    }
    tm_buf packed_hd;
    tm_buf_init(&packed_hd);
    tm_ntor_pack_hdata(&packed_hd, use3, &hd);
    tm_buf_free(&hd);
    oc->circ = tm_circuit_new_client();
    oc->cid  = tm_chan_new_circid(oc->ch);
    if (tm_chan_send_cell(oc->ch, oc->cid, TM_CMD_CREATE2, packed_hd.bytes,
                          packed_hd.len))
    {
        hs_probe_log(oc, "send_failed", "cmd=CREATE2(10) bytes=%zu",
                     packed_hd.len);
        tm_buf_free(&packed_hd);
        return -1;
    }
    tm_buf_free(&packed_hd);
    tm_buf_free(&oc->created);
    tm_buf_init(&oc->created);
    oc->ev_created = 0;
    if (hs_wait(cli, oc, &oc->ev_created, CREATED2_WAIT_MS))
        return -1;
    hs_probe_log(oc, "created2", "hop=1 body=%zu hops=%d", oc->created.len,
                 oc->nops);
    if (oc->created.len < 2)
        return -1;
    size_t hd_len =
        (size_t) ((oc->created.bytes[0] << 8) | oc->created.bytes[1]);
    if (oc->created.len < 2 + hd_len)
        return -1;
    if (use3 ? tm_ntor3_client_finish(&cstate_v3, oc->created.bytes + 2, hd_len,
                                      keys)
             : tm_ntor_client_finish(&cstate, oc->created.bytes + 2, hd_len,
                                     keys))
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
oc_extend_to (tm_hsclient * cli, tm_oc * oc, const uint8_t * link_block,
              size_t blen, tm_microdesc * md)
{
    tm_ntor_cstate  cstate;
    tm_ntor3_cstate cstate_v3;
    int             use3 = md->has_ed && !md->has_rsa_digest;
    uint8_t         keys[TM_NTOR_KEYS_LEN];
    tm_buf          hd;
    tm_buf_init(&hd);
    if (use3 ? tm_ntor3_client_create(&cstate_v3, md->ntor_onion, md->ed_pub,
                                      &hd)
             : tm_ntor_client_create(&cstate, md->rsa_id_digest, md->ntor_onion,
                                     &hd))
    {
        tm_buf_free(&hd);
        return -1;
    }
    tm_buf body;
    tm_buf_init(&body);
    tm_buf_put(&body, link_block, blen);
    tm_ntor_pack_hdata(&body, use3, &hd);
    tm_buf_free(&hd);
    oc->ev_ext = 0;
    /* RELAY_EARLY for cells of a circuit under construction
     * (docs/torspec/spec/tor-spec/relay-early.md) */
    if (oc_send(oc, TM_RELAY_EXTEND2, oc_last_hop(oc), 0, body.bytes, body.len,
                1))
    {
        hs_probe_log(oc, "send_failed",
                     "cmd=EXTEND2(14) bytes=%zu dest=%d hops=%d", body.len,
                     oc_last_hop(oc), oc->circ ? tm_circuit_nops(oc->circ) : 0);
        tm_buf_free(&body);
        return -1;
    }
    tm_buf_free(&body);
    if (hs_wait(cli, oc, &oc->ev_ext, EXTEND_WAIT_MS))
        return -1;
    hs_probe_log(oc, "extended2", "hdata=%zu", oc->ext2_len);
    if (oc->ext2_len < 2)
        return -1;
    size_t hd_len = (size_t) ((oc->ext2[0] << 8) | oc->ext2[1]);
    if (oc->ext2_len < 2 + hd_len)
        return -1;
    if (use3 ? tm_ntor3_client_finish(&cstate_v3, oc->ext2 + 2, hd_len, keys)
             : tm_ntor_client_finish(&cstate, oc->ext2 + 2, hd_len, keys))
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
cons_link_block (tm_cons_relay * relay, tm_microdesc * md,
                 uint8_t out[TM_HS_LINK_MAX], size_t * out_len)
{
    uint32_t ipbe = 0;
    size_t   n    = 0;
    /* tm_ip4_parse answers 0 for "this is an IPv4 address" and -1 otherwise
     * (docs/CODING_STYLE.md: error codes, not booleans;
     * sources/tormin/protocol/common/net.c:42-52): the block used to be refused
     * exactly when the address parsed, which made every link block fail and
     * every 3-hop fetch attempt die before its first EXTEND2, silently. */
    if (tm_ip4_parse(relay->address, &ipbe))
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
    out[n++] = (uint8_t) (relay->orport >> 8);
    out[n++] = (uint8_t) (relay->orport & 0xff);
    out[n++] = TOR_LS_DIGEST;
    out[n++] = 20;
    memcpy(out + n, relay->digest, 20);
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
hs_build_three (tm_hsclient * cli, tm_oc * oc, int final_idx,
                const tm_hs_intro * ip_link, int store_rp, int timeout_ms)
{
    tm_consensus * cons = &cli->boot->cons;
    int            banned[4];
    int            n_ban = 0;
    int            guard_i, middle_i;
    tm_microdesc   md_guard, md_middle, md_final;
    uint8_t        link[TM_HS_LINK_MAX];
    size_t         link_len = 0;
    int64_t        tstep;
    int            rc = -1;
    memset(&md_guard, 0, sizeof md_guard);
    memset(&md_middle, 0, sizeof md_middle);
    memset(&md_final, 0, sizeof md_final);
    if (ip_link)
    {
        memcpy(link, ip_link->link, ip_link->link_len);
        link_len = ip_link->link_len;
    }
    banned[n_ban++] = final_idx;
    /* the rendezvous point must never reappear as a hop of an introduction
     * circuit (and vice versa): the two circuits meet at the RP by design
     * (rendezvous-protocol.md:24-48), a shared relay would collapse that
     * separation. store_rp==1 means THIS circuit is the RP one: no ban. */
    if (!store_rp && cli->rp_idx >= 0 && cli->rp_idx != final_idx && n_ban < 4)
        banned[n_ban++] = cli->rp_idx;
    guard_i =
        tm_path_pick_one(cons, 0, 0, banned, n_ban); /* guard: pathsel role 0 */
    if (guard_i < 0)
    {
        tm_log(TM_LOG_D, "build3: no guard");
        return -1;
    }
    banned[n_ban++] = guard_i;
    oc->guard_index = guard_i;
    middle_i = tm_path_pick_one(cons, 1, 0, banned, n_ban); /* middle: role 1 */
    oc->middle_index = middle_i;
    if (middle_i < 0)
    {
        tm_log(TM_LOG_D, "build3: no middle");
        return -1;
    }
    do
    {
        if (hs_probe_md(oc, "guard", cons, guard_i, &md_guard))
        {
            tm_log(TM_LOG_D, "build3: guard md failed");
            break;
        }
        if (hs_probe_md(oc, "middle", cons, middle_i, &md_middle))
        {
            tm_log(TM_LOG_D, "build3: middle md failed");
            break;
        }
        if (final_idx >= 0)
        {
            if (hs_probe_md(oc, "final", cons, final_idx, &md_final))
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
            md_final.has_ed = 1;
            memcpy(md_final.ed_pub, ip_link->ed, 32);
            md_final.has_ntor = 1;
            memcpy(md_final.ntor_onion, ip_link->onion_key, 32);
            md_final.has_rsa_digest =
                0; /* forces the ntor-v3 handshake in
                    * oc_extend_to (use3) - these relays are
                    * v3-only and the link block carries no RSA */
            {
                const uint8_t * dig = tm_ls_find(
                    ip_link->link, ip_link->link_len, TOR_LS_DIGEST, 20);
                if (dig)
                    memcpy(md_final.rsa_id_digest, dig, 20);
            }
        }
        if (!md_guard.has_ntor || !md_middle.has_ntor || !md_final.has_ntor)
        {
            tm_log(TM_LOG_D, "build3: missing ntor g=%d m=%d f=%d",
                   md_guard.has_ntor, md_middle.has_ntor, md_final.has_ntor);
            break;
        }
        {
            tm_cons_relay * guard  = &cons->relays[guard_i];
            tm_cons_relay * middle = &cons->relays[middle_i];
            tm_cons_relay * final =
                final_idx >= 0 ? &cons->relays[final_idx] : NULL;
            uint8_t mlink[TM_HS_LINK_MAX];
            size_t  mlink_len;
            int     hop_rc;
            tstep = tm_mono_ms();
            hs_probe_wait(oc, "tcp_channel");
            if (open_channel_to(cli, oc, guard->address, guard->orport,
                                md_guard.has_ed ? md_guard.ed_pub
                                                : guard->ed_pub))
            {
                hs_probe_hop(oc, "channel", HS_ST_CHANNEL, guard, 0, tstep);
                tm_log(TM_LOG_D, "build3: channel to guard %s failed",
                       guard->nick);
                break;
            }
            hs_probe_hop(oc, "channel", HS_ST_CHANNEL, guard, 1, tstep);
            /* every hop of the attempt says who answered it and for how long
             * (docs/torspec/spec/tor-spec/creating-circuits.md) */
            tstep = tm_mono_ms();
            hs_probe_wait(oc, "hop1_create");
            hop_rc = oc_first_hop(cli, oc, &md_guard);
            hs_probe_hop(oc, "hop1_create", HS_ST_HOP1, guard, hop_rc == 0,
                         tstep);
            if (hop_rc)
            {
                tm_log(TM_LOG_D, "build3: create at guard failed");
                break;
            }
            tstep  = tm_mono_ms();
            hop_rc = cons_link_block(middle, &md_middle, mlink, &mlink_len);
            hs_probe_log(oc, "link_block",
                         "role=middle nick=%s ip=%s rc=%d bytes=%zu dur=%lldms",
                         middle->nick, middle->address, hop_rc,
                         hop_rc ? (size_t) 0 : mlink_len,
                         (long long) (tm_mono_ms() - tstep));
            if (hop_rc)
                break;
            tstep = tm_mono_ms();
            hs_probe_wait(oc, "hop2_extend");
            hop_rc = oc_extend_to(cli, oc, mlink, mlink_len, &md_middle);
            hs_probe_hop(oc, "hop2_extend", HS_ST_HOP2, middle, hop_rc == 0,
                         tstep);
            if (hop_rc)
            {
                tm_log(TM_LOG_D, "build3: extend to middle failed");
                break;
            }
            if (!ip_link)
            {
                tstep  = tm_mono_ms();
                hop_rc = cons_link_block(final, &md_final, link, &link_len);
                hs_probe_log(oc, "link_block",
                             "role=final nick=%s rc=%d bytes=%zu dur=%lldms",
                             final->nick, hop_rc,
                             hop_rc ? (size_t) 0 : link_len,
                             (long long) (tm_mono_ms() - tstep));
                if (hop_rc)
                    break;
            }
            tstep = tm_mono_ms();
            hs_probe_wait(oc, "hop3_extend");
            hop_rc = oc_extend_to(cli, oc, link, link_len, &md_final);
            hs_probe_hop(oc, "hop3_extend", HS_ST_HOP3, final, hop_rc == 0,
                         tstep);
            if (hop_rc)
            {
                tm_log(TM_LOG_D, "build3: extend to final failed");
                break;
            }
            if (store_rp)
            {
                /* captured AFTER the third extend succeeded: `link` is the
                 * FINAL hop's (the RP's) link-specifier block from
                 * cons_link_block(final,..) above and mdF is the RP's
                 * microdescriptor - never mlink/mid1 (task suspect (a);
                 * rendezvous fields: introduction-protocol.md:412-427 +
                 * :454-460) */
                oc->rp_flag = 1;
                memcpy(cli->rp_link, link, link_len);
                cli->rp_link_len = link_len;
                memcpy(cli->rp_onion, md_final.ntor_onion, 32);
                cli->rp_idx = cli->rp_prev = final_idx;
            }
            (void) timeout_ms;
            rc = 0;
        }
    } while (0);
    tm_microdesc_free(&md_guard);
    tm_microdesc_free(&md_middle);
    tm_microdesc_free(&md_final);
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
dir_http_finish (tm_hsclient * cli, tm_oc * oc, tm_buf * out_body,
                 int * status_out, int64_t deadline)
{
    size_t hdr_end     = 0;
    int    content_len = -1, have_len = 0, st = 0;
    for (;;)
    {
        uint8_t * buf = oc->dir_rx.bytes;
        size_t    n   = oc->dir_rx.len;
        if (!hdr_end)
        {
            const uint8_t * sep =
                (const uint8_t *) tm_memmem(buf, n, "\r\n\r\n", 4);
            if (sep)
            {
                hdr_end = (size_t) (sep - buf) + 4;
                char   head[512];
                size_t head_len =
                    hdr_end < sizeof head - 1 ? hdr_end : sizeof head - 1;
                memcpy(head, buf, head_len);
                head[head_len] = 0;
                {
                    char proto[16] = {0};
                    if (sscanf(head, "HTTP/%15s %d", proto, &st) != 2 ||
                        st < 100 || st > 999)
                        return -1; /* status line malformed: fail closed */
                }
                char * content_hdr = strstr(head, "\r\nContent-Length:");
                if (!content_hdr)
                    content_hdr = strstr(head, "\r\ncontent-length:");
                if (content_hdr)
                {
                    const char * val_text =
                        content_hdr + sizeof "\r\nContent-Length:" - 1;
                    uint64_t value;
                    if (tm_parse_num(val_text, strcspn(val_text, "\r\n"), 0,
                                     DIR_BODY_MAX, &value))
                        return -1;
                    content_len = (int) value;
                    have_len    = 1;
                }
                char headers_flat[160 * 4 + 1];
                /* every header block the attempt is answered with, on one
                 * line: status, Content-Length and any Content-Encoding the
                 * directory used although only identity was offered
                 * (deriving-keys.md:439-443, standards-compliance.md:125-128)
                 */
                hs_head_text(buf, hdr_end, 160, headers_flat,
                             sizeof headers_flat);
                hs_probe_log(oc, "http_head", "head=%zu \"%s\"", hdr_end,
                             headers_flat);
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
        if (pump_once_all(cli, POLL_STEP_MS) < 0)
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
        tm_buf_put(out_body, oc->dir_rx.bytes + hdr_end,
                   oc->dir_rx.len - hdr_end);
        return 0;
    }
    return st ? st : -1;
}

/* Fill the identity table for every HSDir-flagged relay: the microdescriptor
 * cache answers cheaply on repeats; misses go out as batched directory
 * requests (dir-spec/general-use-http-urls.md:158-165, up to 92 digests
 * per URL per directory-cache-operation.md#download-md-from-auth). A relay
 * whose microdescriptor cannot be learned keeps an all-zero entry and
 * drops out of the ranked ring, still reachable in the fallback sweep. */
static int
hs_eds_usable (tm_consensus * cons)
{
    return g_eds_ready && g_eds_cons == cons &&
           g_eds_valid_after == cons->valid_after && g_eds_n == cons->n;
}

static void
hs_build_eds (tm_hsclient * cli)
{
    tm_consensus * cons    = &cli->boot->cons;
    int            batch_n = 256, idx[256];
    int64_t        t0      = tm_mono_ms();
    int            asked   = 0;
    uint8_t(*tbl)[32];
    if (cli->hseds)
        return;
    if (hs_eds_usable(cons))
    {
        cli->hseds       = g_eds;
        cli->hseds_owned = 0;
        hs_run_log(t0, "hsdir_ids", "reused=1 relays=%zu dur=%lldms", cons->n,
                   (long long) (tm_mono_ms() - t0));
        return;
    }
    tbl = tm_calloc(cons->n * sizeof *tbl);
    if (!tbl)
        return;
    cli->hseds       = tbl;
    cli->hseds_owned = 1; /* owned unless the pass below can publish it */
    for (size_t i = 0; i < cons->n; i++)
        if (cons->relays[i].has_ed)
            memcpy(tbl[i], cons->relays[i].ed_pub, 32); /* a method 39+ line */
    for (size_t base = 0; base < cons->n;)
    {
        int n = 0;
        for (; base < cons->n && n < batch_n; base++)
        {
            uint8_t acc = 0;
            if (!tm_cons_flag(cons, &cons->relays[base], "HSDir"))
                continue;
            for (int k = 0; k < 32; k++)
                acc |= tbl[base][k];
            if (acc || !cons->relays[base].mdigest)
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
            if (tm_boot_fetch_mds(cli->boot, idx, n, mds) == 0)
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
        cli->hseds_owned  = 0;
    }
    else
    {
        /* a second consensus: owned by this client alone */
        cli->hseds_owned = 1;
    }
    /* every HSDir's identity, learned before the first circuit: it belongs to
     * no attempt, so it is labelled hsdir[0] */
    hs_run_log(t0, "hsdir_ids", "relays=%zu asked=%d cached=%d dur=%lldms",
               cons->n, asked, cli->hseds_owned ? 0 : 1,
               (long long) (tm_mono_ms() - t0));
}

/* the attempt starts here: its ordinal, its clock and its own hard wall-clock
 * cap, which the run's global budget may shorten but never lengthen */
static void
hs_probe_begin (tm_oc * oc, const tm_cons_relay * relay, int phase,
                uint64_t period, int replica)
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
        relay->nick, relay->address, (unsigned) relay->orport, phase, replica,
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
hs_fetch_anon (tm_hsclient * cli, int timeout_ms)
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
    hs_build_eds(cli);
    for (int phase = 0; phase < 4; phase++)
    {
        tm_hs_hsdirs cand;
        uint64_t     period           = 0;
        int          tried_this_phase = 0;
        int          phase_rc =
            tm_hs_fetch_phase_ed(cli->boot, cli->onion, phase, &period,
                                 cli->blinded, cli->subcred, cli->hseds, &cand);
        if (phase_rc == TM_HS_ERR_NOBLIND)
        {
            fail_at(cli, TM_HSSTAGE_FETCH, "key blinding failed (never guess)");
            return -1;
        }
        hs_run_log(t0, "phase",
                   "phase=%d rc=%d candidates=%d budget_left=%lldms", phase,
                   phase_rc, phase_rc == TM_HS_OK ? cand.n : -1,
                   (long long) (deadline - tm_mono_ms()));
        if (phase_rc != TM_HS_OK)
            continue;
        for (int i = 0; i < cand.n; i++)
        {
            int             idx = cand.idx[i];
            tm_cons_relay * relay;
            tm_microdesc    md;
            tm_oc *         oc;
            tm_buf          doc;
            tm_hs_desc      desc;
            int             status = 0, rc;
            int             ev_end = 0, end_reason = 0;
            size_t          rx_bytes = 0;
            char            url[96];
            if (was_tried(tried, ntried, idx))
                continue;
            if (ntried < HS_TRIED_MAX)
                tried[ntried++] = idx;
            /* every directory in the fetch sweep is linked to this service
             * ([WHERE-HSDESC] election, deriving-keys.md:151-192): never let
             * one of them become our rendezvous point */
            if (!was_tried(cli->ban, cli->n_ban, idx) &&
                cli->n_ban < HS_TRIED_MAX)
                cli->ban[cli->n_ban++] = idx;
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
            relay = &cli->boot->cons.relays[idx];
            memset(&md, 0, sizeof md);
            memset(&desc, 0, sizeof desc);
            tm_buf_init(&doc);
            oc = oc_alloc(cli);
            if (!oc)
            {
                tm_microdesc_free(&md);
                tm_buf_free(&doc);
                return -1;
            }
            oc->is_dir = 1;
            hs_probe_begin(oc, relay, phase, period, cand.replica[i]);
            if (hs_probe_md(oc, "hsdir", &cli->boot->cons, idx, &md) ||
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
            if (hs_build_three(cli, oc, idx, NULL, 0, HS_ATTEMPT_CAP_MS))
            {
                if (oc->probe_cap_hit)
                {
                    hs_probe_log(oc, "abort",
                                 "nick=%s cap=%dms circuit=DESTROYed",
                                 relay->nick, HS_ATTEMPT_CAP_MS);
                }
                else
                {
                    hs_row_add(HS_CT_NOBUILD, 0);
                }
                hs_probe_end(oc, oc->probe_cap_hit ? "build_cap_abort"
                                                   : "build_failed");
                tm_log(TM_LOG_D, "onion fetch: circuit to %s did not build",
                       relay->nick);
                oc_destroy(oc);
                tm_buf_free(&doc);
                continue;
            }
            oc->dir_sid = hs_next_sid(cli);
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
            rc = hs_wait(cli, oc, &oc->ev_conn,
                         (int) hs_probe_left_ms(oc, deadline));
            if (rc || (!oc->ev_conn && oc->ev_end))
            {
                tm_log(TM_LOG_D, "onion fetch: %s dir stream %s w=%d reason=%d",
                       relay->nick, oc->ev_end ? "ENDed" : "stalled", rc,
                       (int) oc->end_reason);
                if (oc->ev_end && oc->end_reason == TM_END_REASON_NOTDIRECTORY)
                {
                    tm_log(TM_LOG_D, "%s: END NOTDIRECTORY (reason 14)",
                           relay->nick);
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
            if (tm_hs_url(cli->blinded, url, sizeof url) != TM_HS_OK)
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
                int req_len = snprintf(req, sizeof req,
                                       "GET %s HTTP/1.0\r\nHost: "
                                       "%s\r\nAccept-Encoding: identity\r\n"
                                       "\r\n",
                                       url, relay->address);
                if (req_len <= 0 || req_len >= (int) sizeof req ||
                    oc_send(oc, TM_RELAY_DATA, oc_last_hop(oc), oc->dir_sid,
                            req, (size_t) req_len, 0))
                {
                    hs_probe_end(oc, "get_send_failed");
                    oc_destroy(oc);
                    tm_buf_free(&doc);
                    continue;
                }
                hs_probe_log(oc, "get", "url=%s req_bytes=%d sid=%u", url,
                             req_len, (unsigned) oc->dir_sid);
            }
            {
                int64_t hard_deadline = tm_mono_ms() + 20000;
                tstep                 = tm_mono_ms();
                if (deadline < hard_deadline)
                {
                    hard_deadline = deadline;
                }
                if (oc->probe_deadline && oc->probe_deadline < hard_deadline)
                {
                    hard_deadline = oc->probe_deadline;
                }
                rc = dir_http_finish(cli, oc, &doc, &status, hard_deadline);
            }
            /* the stream's own state, read before the circuit goes away: until
             * here a body that never arrived was reported exactly like a
             * directory that never spoke, and sometimes not at all */
            ev_end     = oc->ev_end;
            end_reason = oc->end_reason;
            rx_bytes   = oc->dir_rx.len;
            hs_row_add(HS_ST_HTTP, (long long) (tm_mono_ms() - tstep));
            hs_probe_log(oc, "http",
                         "rc=%d http=%d ev_end=%d reason=%d rx=%zu dur=%lldms",
                         rc, status, ev_end, end_reason, rx_bytes,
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
                /* (diagnostic env dump TM_HS_DUMP removed 2026-12-11: the
                 * library takes behavior only from parameters, per
                 * tools/diag/README.md; probe the served bytes offline
                 * with tests/unit/test_onion.c's mock HSDir instead) */
                if (tm_hs_desc_parse_outer(doc.bytes, doc.len, &desc) !=
                        TM_HS_OK ||
                    tm_hs_desc_check_cert(&desc, cli->blinded) != TM_HS_OK)
                {
                    tm_log(TM_LOG_D, "descriptor at %s failed the outer checks",
                           relay->address);
                    hs_probe_log(oc, "outer_fail", "bytes=%zu", doc.len);
                    hs_probe_end(oc, "outer_checks_failed");
                    tm_hs_desc_free(&desc);
                    oc_destroy(oc);
                    tm_buf_free(&doc);
                    continue;
                }
                if (tm_hs_desc_verify_sig(&desc) != TM_HS_OK)
                {
                    tm_log(TM_LOG_W, "descriptor signature did not verify");
                    hs_probe_log(oc, "sig_fail", "bytes=%zu", doc.len);
                }
                tm_hs_service_free(&cli->service);
                rc = tm_hs_desc_decrypt(&desc, cli->blinded, cli->subcred,
                                        &cli->service);
                if (rc == TM_HS_OK)
                {
                    cli->have_svc = 1;
                    hs_row_add(HS_CT_DESC, 0);
                    hs_probe_log(oc, "found", "bytes=%zu intro_points=%d",
                                 doc.len, cli->service.n_intro);
                    hs_probe_end(oc, "descriptor_found");
                    tm_hs_desc_free(&desc);
                    oc_destroy(oc);
                    tm_buf_free(&doc);
                    return 0;
                }
                fail_at(cli, TM_HSSTAGE_DECRYPT,
                        "envelope/inner parse failed at %s", relay->address);
                hs_probe_log(oc, "decrypt_fail", "bytes=%zu", doc.len);
                hs_probe_end(oc, "envelope_parse_failed");
                tm_hs_desc_free(&desc);
                oc_destroy(oc);
                tm_buf_free(&doc);
                /* decrypt failure at a directory holding a bound+signed doc is
                 * decisive only if every candidate fails: keep trying */
            }
        }
    }
    if (!cli->stage)
        fail_at(cli, TM_HSSTAGE_FETCH, "no descriptor from any ranked HSDir");
    return -1;
}

/* --- rendezvous + introduction ---------------------------------------------
 */

static tm_cons_relay *
pick_rp (tm_hsclient * cli, int * idx_out)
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
    tm_consensus * cons = &cli->boot->cons;
    int * pool = tm_calloc(cons->n * sizeof *pool); /* zeroed like calloc */
    int   n = 0, rc = -1;
    if (!pool)
        return NULL;
    for (size_t i = 0; i < cons->n; i++)
    {
        int k, is_intro = 0;
        if (!tm_cons_flag(cons, &cons->relays[i], "Running"))
            continue;
        if (!tm_cons_flag(cons, &cons->relays[i], "Valid"))
            continue;
        if (!tm_cons_flag(cons, &cons->relays[i], "Stable"))
            continue;
        if (tm_cons_flag(cons, &cons->relays[i], "BadExit"))
            continue;
        if ((int) i == cli->rp_prev || (int) i == cli->rp_idx)
            continue;
        if (was_tried(cli->ban, cli->n_ban, (int) i))
            continue;
        /* the ed25519 identity (channel LinkAuth) is confirmed from the
         * relay's microdescriptor during construction: a method 38 consensus
         * carries no id lines (converting-to-ed25519.md; PHASE B) */
        if (cli->have_svc)
        {
            /* an introduction point of THIS service: matched by the [02]
             * legacy digest (every consensus relay has one) or by the [00]
             * IPv4:port the link block itself advertises
             * (rend-spec/overview.md:152-176) */
            for (k = 0; k < cli->service.n_intro && !is_intro; k++)
            {
                const tm_hs_intro * ip = &cli->service.intro[k];
                const uint8_t *     dig =
                    tm_ls_find(ip->link, ip->link_len, TOR_LS_DIGEST, 20);
                if (dig && !memcmp(dig, cons->relays[i].digest, 20))
                    is_intro = 1;
                if (!is_intro && ip->has_ipv4)
                {
                    uint32_t value = 0;
                    if (!tm_ip4_parse(cons->relays[i].address, &value) &&
                        value == ip->ipv4_be &&
                        cons->relays[i].orport == ip->ipv4_port)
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
        uint32_t value;
        tm_rand(&value, sizeof value);
        rc = pool[value % (uint32_t) n]; /* uniform among the eligible set:
                                          * protocol-overview.md:25-26 says
                                          * "at random" */
    }
    free(pool);
    if (rc < 0)
        return NULL;
    *idx_out = rc;
    return &cons->relays[rc];
}

static int
hs_establish_rp (tm_hsclient * cli, int timeout_ms)
{
    int64_t deadline = tm_mono_ms() + timeout_ms;
    for (int attempt = 0; attempt < BUILD_MAX_ATTEMPTS / 3; attempt++)
    {
        int idx = -1;
        if (tm_mono_ms() > deadline)
            break;
        if (!pick_rp(cli, &idx))
        {
            fail_at(cli, TM_HSSTAGE_RENDEZVOUS,
                    "no RP candidate in the consensus");
            return -1;
        }
        tm_oc * oc = oc_alloc(cli);
        if (!oc)
            return -1;
        if (hs_build_three(cli, oc, idx, NULL, 1,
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
         * the same cli->cookie bytes) - exactly the order [EST_REND_POINT]
         * wants (rendezvous-protocol.md:26-38; no second tm_rand touches it:
         * task suspect (c) verified clean) */
        tm_rand(cli->cookie,
                sizeof cli->cookie); /* fresh cookie per attempt
                                      * (rendezvous-protocol.md:35-38) */
        /* ESTABLISH_RENDEZVOUS carries the 20-byte cookie
         * (docs/torspec/spec/rend-spec/rendezvous-protocol.md:26-32, cmd 33
         * overview.md:200-204) */
        if (oc_send(oc, TM_HSRELAY_ESTABLISH_REND, oc_last_hop(oc), 0,
                    cli->cookie, sizeof cli->cookie, 0))
        {
            oc_destroy(oc);
            continue;
        }
        hs_probe_wait(oc, "rendezvous_established");
        if (hs_wait(cli, oc, &oc->ev_established, 20000))
        {
            fail_at(cli, TM_HSSTAGE_RENDEZVOUS,
                    "no RENDEZVOUS_ESTABLISHED from RP");
            oc_destroy(oc);
            continue;
        }
        return 0; /* RP circuit stays allocated (joined later) */
    }
    if (!cli->stage)
        fail_at(cli, TM_HSSTAGE_RENDEZVOUS, "RP circuit construction failed");
    return -1;
}

static tm_oc *
rp_oc (tm_hsclient * cli)
{
    for (int i = 0; i < HS_OC_MAX; i++)
        if (cli->ocs[i].in_use && !cli->ocs[i].dead && !cli->ocs[i].is_dir &&
            cli->ocs[i].rp_flag)
            return &cli->ocs[i];
    return NULL;
}

/* try one introduction point: circuit, INTRODUCE1, ACK, then RENDEZVOUS2 */
static int
hs_introduce (tm_hsclient * cli, const tm_hs_intro * intro, int timeout_ms)
{
    tm_cons_relay * relay = NULL;
    tm_microdesc    md;
    tm_oc *         rp = rp_oc(cli), *ioc;
    tm_buf          plain_text, body;
    int             rc = -1, final_idx = -1;
    memset(&md, 0, sizeof md);
    /* resolve the introduction point: when the consensus carries ed25519 ids
     * it is a direct lookup; otherwise the descriptor's [00] IPv4+port names
     * the candidates and each one's microdescriptor must confirm the [03]
     * identity (rend-spec/overview.md:152-176,
     * dir-spec/computing-microdescriptors.md:312-325) */
    relay = tm_consensus_find_ed(&cli->boot->cons, intro->ed);
    if (relay)
    {
        final_idx = (int) (relay - cli->boot->cons.relays);
    }
    else if (intro->has_ipv4)
    {
        char ipstr[16];
        snprintf(ipstr, sizeof ipstr, "%u.%u.%u.%u",
                 (unsigned) ((intro->ipv4_be >> 24) & 0xffu),
                 (unsigned) ((intro->ipv4_be >> 16) & 0xffu),
                 (unsigned) ((intro->ipv4_be >> 8) & 0xffu),
                 (unsigned) (intro->ipv4_be & 0xffu));
        for (size_t i = 0; i < cli->boot->cons.n && !relay; i++)
        {
            tm_cons_relay * cand = &cli->boot->cons.relays[i];
            tm_microdesc    cmd;
            if (cand->orport != intro->ipv4_port ||
                strcmp(cand->address, ipstr))
                continue;
            if (!tm_cons_flag(&cli->boot->cons, cand, "Running") ||
                !tm_cons_flag(&cli->boot->cons, cand, "Valid"))
                continue;
            memset(&cmd, 0, sizeof cmd);
            if (tm_boot_fetch_one_md(&cli->boot->cons, (int) i, &cmd) == 0 &&
                cmd.has_ed && !memcmp(cmd.ed_pub, intro->ed, 32))
            {
                relay     = cand;
                final_idx = (int) i;
            }
            tm_microdesc_free(&cmd);
        }
    }
    if (!relay && !intro->has_ed)
        return -1;
    if (!relay && final_idx < 0)
    {
        /* Intro points need not be consensus members: EXTEND2 with the
         * descriptor's VERBATIM link specifier (passed by the previous hop)
         * connects to any link-type-advertised relay
         * (docs/torspec/spec/rend-spec/overview.md:152-176); build_three in
         * link mode below needs no consensus row for the final hop. */
    }
    else if (!relay)
    {
        return -1;
    }
    if (relay && (!tm_cons_flag(&cli->boot->cons, relay, "Running") ||
                  !tm_cons_flag(&cli->boot->cons, relay, "Valid")))
        return -1;
    if (relay && (tm_boot_fetch_one_md(&cli->boot->cons, final_idx, &md) ||
                  !md.has_ntor))
    {
        tm_microdesc_free(&md);
        return -1;
    }
    ioc = oc_alloc(cli);
    if (!ioc)
    {
        tm_microdesc_free(&md);
        return -1;
    }
    tm_buf_init(&plain_text);
    tm_buf_init(&body);
    /* intro circuit: the final hop is the descriptor's link-specifier block
     * used verbatim (docs/torspec/spec/rend-spec/hsdesc-encrypt.md:381-384),
     * reached through a guard and a middle hop (introduction-protocol.md:24-29)
     */
    do
    {
        if (hs_build_three(cli, ioc, final_idx, relay ? NULL : intro, 0,
                           timeout_ms))
        {
            fail_at(cli, TM_HSSTAGE_INTRO,
                    "intro circuit build failed (point %d)",
                    (int) (intro - cli->service.intro));
            break;
        }
        /* book the whole introduction path: no later RP pick may reuse one of
         * these relays (introduction-protocol.md:24-29; see pick_rp) */
        {
            int hop_bans[3];
            hop_bans[0] = ioc->guard_index;
            hop_bans[1] = ioc->middle_index;
            hop_bans[2] = final_idx;
            for (int hop_i = 0; hop_i < 3; hop_i++)
                if (hop_bans[hop_i] >= 0 &&
                    !was_tried(cli->ban, cli->n_ban, hop_bans[hop_i]) &&
                    cli->n_ban < HS_TRIED_MAX)
                    cli->ban[cli->n_ban++] = hop_bans[hop_i];
        }
        tm_microdesc_free(&md);
        /* plaintext = cookie | no extensions | RP ntor key | RP link block |
         * PAD */
        if (tm_hs_introduce_plaintext(cli->cookie, cli->rp_onion, cli->rp_link,
                                      cli->rp_link_len, HS_INTRO_BODY_MAX,
                                      &plain_text))
            break;
        if (tm_hs_ntor_client_create(&cli->ntor, intro->enc_key,
                                     intro->auth_key, cli->subcred,
                                     plain_text.bytes, plain_text.len, &body))
            break;
        if (body.len > HS_INTRO_BODY_MAX)
            break; /* [FMT_INTRO1] 490 cap */
        if (oc_send(ioc, TM_HSRELAY_INTRODUCE1, oc_last_hop(ioc), 0, body.bytes,
                    body.len, 0))
        {
            break;
        }
        if (hs_wait(cli, ioc, &ioc->ev_ack, 20000))
        {
            fail_at(cli, TM_HSSTAGE_INTRO, "no INTRODUCE_ACK");
            break;
        }
        if (ioc->ack_status == 0x0001)
        {
            fail_at(cli, TM_HSSTAGE_INTRO,
                    "INTRODUCE_ACK NOT_RECOGNIZED (stale descriptor?)");
            break;
        }
        if (ioc->ack_status != 0x0000)
        {
            fail_at(cli, TM_HSSTAGE_INTRO, "INTRODUCE_ACK status %04x",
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
            int wait_ms = timeout_ms > 30000 ? 30000 : timeout_ms;
            if (wait_ms < 1000)
                wait_ms = 1000;
            if (hs_wait(cli, rp, &rp->ev_rend2, wait_ms))
            {
                fail_at(cli, TM_HSSTAGE_HANDSHAKE,
                        "no RENDEZVOUS2 from the service");
                return -1;
            }
        }
        if (tm_hs_ntor_client_finish(&cli->ntor, rp->rend2, rp->rend2_len))
        {
            fail_at(cli, TM_HSSTAGE_HANDSHAKE,
                    "hs-ntor AUTH verification failed");
            return -1;
        }
        {
            uint8_t k128[128];
            if (tm_hs_ntor_client_expand(&cli->ntor, k128) ||
                tm_hs_e2e_new(&rp->e2e, k128))
            {
                fail_at(cli, TM_HSSTAGE_HANDSHAKE, "key expansion failed");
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
    tm_buf_free(&plain_text);
    tm_buf_free(&body);
    return rc;
}

/* --- the open pipeline ------------------------------------------------------
 */

int
tm_hsclient_open (tm_hsclient * cli, const char * onion_address, int timeout_ms)
{
    int64_t deadline;
    int64_t tstart;
    int     attempt;
    if (!cli || !onion_address)
        return -1;
    if (tm_hs32_decode(onion_address, cli->pub) != TM_HS_OK)
    {
        fail_at(cli, TM_HSSTAGE_FETCH,
                "address fails validation [addr-validation]");
        return -1;
    }
    { /* normalized lowercase form of the service id */
        char b56[TM_HS_B32_LEN + 1];
        if (tm_hs32_encode(cli->pub, b56) != TM_HS_OK)
            return -1;
        snprintf(cli->onion, sizeof cli->onion, "%s%s", b56,
                 TM_HS_ONION_SUFFIX);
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
                   attempt + 1, (long long) left, cli->have_svc);
        if (left < 2000)
            break;
        cli->stage = TM_HSSTAGE_FETCH;
        if (!cli->have_svc)
        {
            if (hs_fetch_anon(cli, left))
            {
                if (cli->stage != TM_HSSTAGE_DECRYPT)
                    fail_at(cli, TM_HSSTAGE_FETCH,
                            "descriptor fetch exhausted all HSDirs");
                continue;
            }
            tm_log(TM_LOG_N, "onion: descriptor decrypted, %d intro point(s)",
                   cli->service.n_intro);
        }
        if (tm_mono_ms() > deadline)
            break;
        if (hs_establish_rp(cli, (int) (deadline - tm_mono_ms())))
            continue;
        {
            int order[TM_HS_MAX_INTROS];
            for (int i = 0; i < cli->service.n_intro; i++)
                order[i] = i;
            for (int i = cli->service.n_intro - 1; i > 0; i--)
            { /* Fisher-Yates: intro points
               * chosen in random order
               * (introduction-protocol.md:24-29) */
                uint32_t j;
                tm_rand(&j, sizeof j);
                j %= (uint32_t) (i + 1);
                int tmp  = order[i];
                order[i] = order[j];
                order[j] = tmp;
            }
            int tried = 0;
            for (int k = 0; k < cli->service.n_intro && tried < 4; k++)
            {
                const tm_hs_intro * ip = &cli->service.intro[order[k]];
                if (!ip->has_auth_key || !ip->has_enc_key || !ip->has_ed)
                    continue;
                if (ip->intro_auth_ed25519)
                {
                    tm_log(TM_LOG_W,
                           "intro point requires ed25519 auth (unsupported)");
                    continue;
                }
                tried++;
                cli->stage = TM_HSSTAGE_INTRO;
                if (tm_mono_ms() > deadline)
                    break;
                if (hs_introduce(cli, ip, (int) (deadline - tm_mono_ms())) == 0)
                    return 0;
                if (strstr(cli->stage_msg, "NOT_RECOGNIZED"))
                {
                    /* stale descriptor: drop it and refetch fresh
                     * (docs/torspec/spec/rend-spec/deriving-keys.md:398-407) */
                    tm_hs_service_free(&cli->service);
                    cli->have_svc = 0;
                    break;
                }
            }
        }
        /* keep the descriptor, rebuild the rendezvous path on retry */
        for (int i = 0; i < HS_OC_MAX; i++)
            if (cli->ocs[i].in_use)
                oc_destroy(&cli->ocs[i]);
    }
    if (cli->stage == TM_HSSTAGE_NONE)
        cli->stage = TM_HSSTAGE_FETCH;
    hs_run_log(tstart, "open_failed", "stage=%s attempts=3 left=%lldms",
               tm_hsclient_stage_name(cli->stage),
               (long long) (deadline - tm_mono_ms()));
    return -1;
}

/* --- streams on the joined circuit ------------------------------------------
 */

tm_hsstream *
tm_hsclient_connect (tm_hsclient * cli, uint16_t port, int timeout_ms)
{
    tm_oc *       rp = rp_oc(cli);
    tm_hsstream * stream;
    char          ap[16];
    int           port_str_len;
    if (!cli || !rp || !rp->e2e_ready)
    {
        fail_at(cli, TM_HSSTAGE_STREAM, "no joined rendezvous circuit");
        return NULL;
    }
    if (cli->service.has_ports &&
        !tm_portlist_allows(cli->service.ports, cli->service.n_ports, port))
    {
        fail_at(cli, TM_HSSTAGE_STREAM,
                "port %u not in the descriptor's ports list", port);
        return NULL;
    }
    stream = tm_calloc(sizeof *stream);
    if (!stream)
        return NULL;
    stream->cli = cli;
    stream->oc  = rp;
    tm_buf_init(&stream->rx_bytes);
    stream->sid   = hs_next_sid(cli);
    stream->next  = rp->streams;
    rp->streams   = stream;
    stream->gnext = cli->gstreams;
    cli->gstreams = stream;
    stream->anext = g_all_streams;
    g_all_streams = stream;
    /* BEGIN with an EMPTY address, ":port" only, no flags
     * (docs/torspec/spec/rend-spec/managing-streams.md:9-18) */
    port_str_len = snprintf(ap, sizeof ap, ":%u", (unsigned) port);
    if (port_str_len <= 0 || port_str_len >= (int) sizeof ap)
    {
        tm_hsstream_close(stream);
        return NULL;
    }
    if (oc_send(rp, TM_RELAY_BEGIN, oc_last_hop(rp) + 1, stream->sid, ap,
                (size_t) port_str_len + 1, 0))
    {
        tm_hsstream_close(stream);
        fail_at(cli, TM_HSSTAGE_STREAM, "BEGIN send failed");
        return NULL;
    }
    {
        int64_t t0 = tm_mono_ms();
        while (stream->state == 0 && tm_mono_ms() - t0 < timeout_ms)
        {
            if (pump_once_all(cli, POLL_STEP_MS) < 0)
                break;
            if (rp->dead)
                break;
        }
    }
    if (stream->state != 1)
    {
        tm_hsstream_close(stream);
        fail_at(cli, TM_HSSTAGE_STREAM, "no CONNECTED (state %d reason %d)",
                stream->state, stream->end_reason);
        return NULL;
    }
    return stream;
}

int
tm_hsstream_read (tm_hsstream * st, void * buf, size_t cap, size_t * n,
                  int timeout_ms)
{
    int64_t t0 = tm_mono_ms();
    *n         = 0;
    for (;;)
    {
        if (st->rx_bytes.len > st->rx_bytes.off)
        {
            size_t avail = st->rx_bytes.len - st->rx_bytes.off;
            size_t take  = avail < cap ? avail : cap;
            memcpy(buf, st->rx_bytes.bytes + st->rx_bytes.off, take);
            tm_buf_consume(&st->rx_bytes, take);
            *n = take;
            return 0;
        }
        if (st->state >= 2)
            return 0; /* remote END: EOF (closing-streams.md:73-75) */
        if (st->state == 3 || !st->oc || st->oc->dead)
            return -1;
        if (pump_once_all(st->cli, POLL_STEP_MS) < 0)
            return -1;
        if (tm_mono_ms() - t0 > (int64_t) timeout_ms)
            return -1;
    }
}

int
tm_hsstream_write (tm_hsstream * st, const void * buf, size_t len, size_t * n,
                   int timeout_ms)
{
    size_t  offset = 0;
    int64_t t0     = tm_mono_ms();
    *n             = 0;
    if (!st || st->state >= 2 || !st->oc)
        return -1;
    while (offset < len)
    {
        size_t chunk = (size_t) (len - offset) > TOR_STREAM_DATA_CHUNK
                           ? TOR_STREAM_DATA_CHUNK
                           : len - offset;
        while (st->oc && st->oc->pack_w == 0)
        {
            if (pump_once_all(st->cli, 50) < 0)
                return -1;
            if (tm_mono_ms() - t0 > timeout_ms)
                return -1;
        }
        if (oc_send(st->oc, TM_RELAY_DATA, oc_last_hop(st->oc) + 1, st->sid,
                    (const uint8_t *) buf + offset, chunk, 0))
            return -1;
        offset += chunk;
        *n = offset;
    }
    return 0;
}

void
tm_hsstream_close (tm_hsstream * st)
{
    if (!st)
        return;
    if (st->oc && st->oc->cli && st->oc->e2e_ready && st->state < 2 &&
        st->state != 3)
    {
        /* REASON_MISC from the originator (closing-streams.md:67-68) */
        uint8_t reason = TM_END_REASON_MISC;
        oc_send(st->oc, TM_RELAY_END, oc_last_hop(st->oc) + 1, st->sid, &reason,
                1, 0);
    }
    if (st->oc)
    {
        tm_hsstream ** pprev = &st->oc->streams;
        while (*pprev)
        {
            if (*pprev == st)
            {
                *pprev = st->next;
                break;
            }
            pprev = &(*pprev)->next;
        }
    }
    stream_detach(st);
    {
        tm_hsstream ** pprev = &g_all_streams;
        while (*pprev)
        {
            if (*pprev == st)
            {
                *pprev = st->anext;
                break;
            }
            pprev = &(*pprev)->anext;
        }
    }
    tm_buf_free(&st->rx_bytes);
    free(st);
}

/* --- public-API dispatch registry ------------------------------------------
 * The onion streams are NOT tm_stream objects: tormin.c routes here when the
 * handle is one of ours (docs/CODING_STYLE.md rule 10: the public surface
 * stays in include/tormin/tormin.h; this registry is its only bridge). */
int
tm_hsstream_is (const void * handle)
{
    for (tm_hsstream * stream = g_all_streams; stream; stream = stream->anext)
        if (stream == (tm_hsstream *) handle)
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

/* Row idx of the per-stage table: name, times it happened, the milliseconds it
 * took in total and at its worst. 0 on success, -1 past the last row. */
int
tm_hs_fetch_stats (int idx, const char ** name, long * count,
                   long long * total_ms, long long * max_ms)
{
    if (idx < 0 || idx >= HS_N_ROWS)
        return -1;
    if (name)
        *name = HS_ROW_NAMES[idx];
    if (count)
        *count = hs_row_count[idx];
    if (total_ms)
        *total_ms = hs_row_total_ms[idx];
    if (max_ms)
        *max_ms = hs_row_max_ms[idx];
    return 0;
}
