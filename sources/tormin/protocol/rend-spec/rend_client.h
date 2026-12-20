/**
 * @file
 * @brief CLIENT ENGINE (PHASE B) for v3 onion services: the anonymous
 * descriptor fetch, the RP and introduction circuits, the rendezvous completion
 * and the end-to-end stream layer.
 * Descriptor fetch runs over dedicated three-hop RELAY_BEGIN_DIR circuits
 * (docs/torspec/spec/tor-spec/opening-streams.md#opening-a-directory-stream,
 * command 13 of docs/torspec/spec/tor-spec/relay-cells.md:50): these requests
 * must be made anonymously, on circuits not used for anything else
 * (docs/torspec/spec/rend-spec/deriving-keys.md:434-435), and single-hop
 * requests are refused on the live network (ADR-012 decision 1). The engine
 * also owns the RP and introduction circuits
 * (docs/torspec/spec/rend-spec/rendezvous-protocol.md:24-48,
 * docs/torspec/spec/rend-spec/introduction-protocol.md:278-310), the rendezvous
 * completion and the end-to-end stream layer
 * (docs/torspec/spec/rend-spec/managing-streams.md:5-32).
 * Library-internal (docs/CODING_STYLE.md rule 10): the public surface is
 * include/tormin/tormin.h. Drive one engine from one thread;
 * tm_hsclient_open runs the whole pipeline and tm_hsclient_stage plus
 * tm_hsclient_stage_msg say where a failure happened. */
#ifndef TORMIN_REND_CLIENT_H
#define TORMIN_REND_CLIENT_H
#include "../dir-spec/bootstrap.h"
#include "rend.h"
#include "rend_e2e.h"

/** @brief one engine instance over the bootstrap state (consensus): the
 * fetch, RP, intro and joined circuits, the service descriptor and the
 * streams on them. */
typedef struct tm_hsclient tm_hsclient;
/** @brief one stream to the service over the joined rendezvous circuit. */
typedef struct tm_hsstream tm_hsstream;

/* Failure stages, reported by tm_hsclient_stage(); every stage names the
 * protocol step that failed (task deliverable). */
enum
{
    TM_HSSTAGE_NONE = 0 /**< no pipeline failure recorded yet. */,
    TM_HSSTAGE_FETCH, /**< no descriptor from any HSDir ([CLIENTFETCH]). */
    /** @brief parsed and validated but the envelope or the inner parse
     * failed. */
    TM_HSSTAGE_DECRYPT, /* parsed/validated but envelope or parse failed */
                        /** @brief the RP circuit or ESTABLISH_RENDEZVOUS failed
                         * ([EST_REND_POINT]). */
    TM_HSSTAGE_RENDEZVOUS, /* RP circuit or ESTABLISH_RENDEZVOUS
                           [EST_REND_POINT] */
    /** @brief the intro circuit, INTRODUCE1 or the ACK failed
     * ([SEND_INTRO1]). */
    TM_HSSTAGE_INTRO, /* intro circuit / INTRODUCE1 / ACK [SEND_INTRO1] */
    /** @brief the RENDEZVOUS2 verification failed ([JOIN_REND]). */
    TM_HSSTAGE_HANDSHAKE, /* RENDEZVOUS2 verification [JOIN_REND] */
    TM_HSSTAGE_STREAM     /**< BEGIN/CONNECTED or stream IO failed. */
};
/** @brief fixed label for one TM_HSSTAGE_* value.
 * @param stage A TM_HSSTAGE_* value (in).
 * @return A static string naming the stage, the none label for anything
 * else; never NULL. */
const char * tm_hsclient_stage_name (int stage);

/** @brief create one engine over the bootstrap state.
 * @param boot Loaded bootstrap (in; the consensus the engine fetches over).
 * @return A new engine ready to open; NULL when allocation or the TLS client
 * context fails. */
tm_hsclient * tm_hsclient_new (tm_bootstrap * boot);
/** @brief destroy every circuit and stream of the engine and release it.
 * @param cli The engine (in; NULL is ignored). */
void tm_hsclient_free (tm_hsclient * cli);

/** @brief run the whole open pipeline: validate the address, fetch and decrypt
 * the descriptor anonymously, establish the RP circuit, introduce, finish the
 * hs-ntor handshake.
 * @param cli The engine (in/out; onion, descriptor, stage and stage_msg are
 *            written).
 * @param onion_address_with_dot_onion Service address (in; any case, the .onion
 *                                     suffix optional; validated before
 *                                     anything is sent).
 * @param timeout_ms Wall-clock budget of the pipeline in ms (in; 0 or less
 *                   means the 60 s default; the global fetch budget and probe
 *                   cap outrank it).
 * @return 0 when the joined circuit is ready for streams; -1 with
 * tm_hsclient_stage and tm_hsclient_stage_msg naming the failing step. */
int tm_hsclient_open (tm_hsclient * cli,
                      const char *  onion_address_with_dot_onion,
                      int           timeout_ms);

/** @brief open one stream to the service on the joined circuit.
 * @param cli The engine (in/out; must be open; the stream registry advances).
 * @param port Service port (in; checked against the descriptor ports list when
 *             present).
 * @param timeout_ms Milliseconds to wait for CONNECTED (in).
 * @return The connected stream; NULL with stage STREAM and stage_msg saying
 * why (no joined circuit, port refused, BEGIN send failure or no CONNECTED). */
tm_hsstream * tm_hsclient_connect (tm_hsclient * cli, uint16_t port,
                                   int timeout_ms);

/** @brief read up to cap bytes into buf, pumping the circuit until data, EOF or
 * the timeout.
 * @param st The stream (in/out; the receive buffer drains).
 * @param buf Destination (out; at most cap bytes).
 * @param cap Size of buf in bytes (in).
 * @param n Bytes delivered (out; 0 at EOF).
 * @param timeout_ms Milliseconds before giving up (in).
 * @return 0 with *n above 0 when data arrived; 0 with *n 0 on the remote END
 * (EOF, docs/torspec/spec/tor-spec/closing-streams.md); -1 on timeout, dead
 * stream or circuit loss. */
int tm_hsstream_read (tm_hsstream * st, void * buf, size_t cap, size_t * n,
                      int timeout_ms);
/** @brief write len bytes of buf as DATA cells, window-paced.
 * @param st The stream (in/out; DATA cells consume buf).
 * @param buf Bytes to send (in).
 * @param len Size of buf in bytes (in).
 * @param n Bytes actually sent (out; shows partial progress on failure).
 * @param timeout_ms Milliseconds to wait for packing capacity (in).
 * @return 0 when everything is sent; -1 on a dead stream, lost circuit or
 * window timeout, with *n showing the progress made. */
int tm_hsstream_write (tm_hsstream * st, const void * buf, size_t len,
                       size_t * n, int timeout_ms);
/** @brief send END with reason MISC when the stream still lives on a joined
 * circuit, unlink it from every registry and free the handle.
 * @param st The stream (in; NULL is ignored). */
void tm_hsstream_close (tm_hsstream * st);
/** @brief dispatch test for the public API: is this handle one of the module
 * onion streams?
 * @param handle Candidate stream pointer (in; never dereferenced).
 * @return 1 when the handle is a live tm_hsstream of this module; 0
 * otherwise. */
int tm_hsstream_is (const void * handle);

/** @brief the canonical service name of the engine.
 * @param cli The engine (in).
 * @return The lowercase 56-character base32 name plus the .onion suffix set
 * by tm_hsclient_open
 * (docs/torspec/spec/rend-spec/encoding-onion-addresses.md:10-17); NULL when
 * cli is NULL. */
const char * tm_hsclient_service_id (const tm_hsclient * cli);
/** @brief the last failure stage reached by this engine.
 * @param cli The engine (in).
 * @return A TM_HSSTAGE_* value; NONE (0) when cli is NULL or nothing failed. */
int tm_hsclient_stage (const tm_hsclient * cli);
/** @brief human-readable reason of the engine last failure.
 * @param cli The engine (in).
 * @return A static string; the empty string when cli is NULL or nothing
 * failed. */
const char * tm_hsclient_stage_msg (const tm_hsclient * cli);
#endif /* TORMIN_REND_CLIENT_H */
