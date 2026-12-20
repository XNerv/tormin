/* tormin - v3 onion services CLIENT ENGINE (PHASE B): anonymous descriptor
 * fetch over dedicated three-hop RELAY_BEGIN_DIR circuits
 * (docs/torspec/spec/tor-spec/opening-streams.md#opening-a-directory-stream,
 * cmd 13 from tor-spec/relay-cells.md:50; "these requests must be made
 * anonymously, on circuits not used for anything else",
 * rend-spec/deriving-keys.md:434-435; single-hop requests are refused on the
 * live network - ADR-012 decision 1), the RP and introduction circuits
 * (rend-spec/rendezvous-protocol.md:24-48, introduction-protocol.md:278-310),
 * the rendezvous completion and the end-to-end stream layer
 * (rend-spec/managing-streams.md:5-32). Library-internal (CODING_STYLE 10). */
#ifndef TORMIN_REND_CLIENT_H
#define TORMIN_REND_CLIENT_H
#include "../dir-spec/bootstrap.h"
#include "rend.h"
#include "rend_e2e.h"

typedef struct tm_hsclient tm_hsclient;
typedef struct tm_hsstream tm_hsstream;

/* Failure stages, reported by tm_hsclient_stage(); every stage names the
 * protocol step that failed (task deliverable). */
enum
{
    TM_HSSTAGE_NONE = 0,
    TM_HSSTAGE_FETCH,      /* no descriptor from any HSDir ([CLIENTFETCH]) */
    TM_HSSTAGE_DECRYPT,    /* parsed/validated but envelope or parse failed */
    TM_HSSTAGE_RENDEZVOUS, /* RP circuit or ESTABLISH_RENDEZVOUS
                               [EST_REND_POINT] */
    TM_HSSTAGE_INTRO,      /* intro circuit / INTRODUCE1 / ACK [SEND_INTRO1] */
    TM_HSSTAGE_HANDSHAKE,  /* RENDEZVOUS2 verification [JOIN_REND] */
    TM_HSSTAGE_STREAM      /* BEGIN/CONNECTED or stream IO */
};
/* Fixed label for one TM_HSSTAGE_* value; "none" for anything else. */
const char * tm_hsclient_stage_name (int stage);

/* one engine instance over the bootstrap state (consensus); owns its circuits
 * boot in: loaded bootstrap. NULL when allocation fails. */
tm_hsclient * tm_hsclient_new (tm_bootstrap * boot);
/* destroy every circuit and stream of the engine and release it (NULL-safe) */
void tm_hsclient_free (tm_hsclient * cli);

/* Resolve the address, fetch + decrypt the descriptor anonymously, establish
 * a rendezvous circuit, introduce, finish the hs-ntor handshake.
 * cli in: engine; onion_address_with_dot_onion in: service address (any
 * case, ".onion" optional); timeout_ms: wall-clock budget for the pipeline.
 * 0 success / -1 failure (tm_hsclient_stage + stage_msg say where). */
int tm_hsclient_open (tm_hsclient * cli,
                      const char *  onion_address_with_dot_onion,
                      int           timeout_ms);

/* Open one stream to the service: BEGIN with the ADDRPORT ":port" and no
 * flags (docs/torspec/spec/rend-spec/managing-streams.md:5-18). cli must be
 * open; port in: service port, checked against the descriptor's ports list.
 * Returns the connected stream, or NULL (stage STREAM, stage_msg says why). */
tm_hsstream * tm_hsclient_connect (tm_hsclient * cli, uint16_t port,
                                   int timeout_ms);

/* Read up to cap bytes into buf, pumping the circuit until data, EOF or the
 * timeout; *n out: bytes delivered. 0 with *n == 0 on remote END (EOF),
 * -1 on timeout, dead stream or circuit loss. */
int tm_hsstream_read (tm_hsstream * st, void * buf, size_t cap, size_t * n,
                      int timeout_ms);
/* Write len bytes of buf as DATA cells (window-paced), waiting up to
 * timeout_ms for capacity; *n out: bytes actually sent. 0 complete,
 * -1 failure (partial progress visible in *n). */
int tm_hsstream_write (tm_hsstream * st, const void * buf, size_t len,
                       size_t * n, int timeout_ms);
/* Send END (REASON_MISC) if still live, unlink and free the handle
 * (NULL-safe). */
void tm_hsstream_close (tm_hsstream * st);
/* 1 if this handle is an onion stream (public API dispatch), 0 otherwise: */
int tm_hsstream_is (const void * handle);

/* canonical lowercase 56-char + ".onion" service name; NULL if cli is NULL */
const char * tm_hsclient_service_id (const tm_hsclient * cli);
/* last TM_HSSTAGE_* value reached by this engine (0 when none) */
int tm_hsclient_stage (const tm_hsclient * cli);
/* human-readable reason of the last failure; "" when none or cli is NULL */
const char * tm_hsclient_stage_msg (const tm_hsclient * cli);
#endif /* TORMIN_REND_CLIENT_H */
