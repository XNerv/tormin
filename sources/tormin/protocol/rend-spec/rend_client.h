/**
 * @file
 * @brief CLIENT ENGINE (PHASE B) for v3 onion services: the anonymous
 * descriptor fetch, the RP and introduction circuits, the rendezvous completion
 * and the end-to-end stream layer.
 * Descriptor fetch runs over dedicated three-hop RELAY_BEGIN_DIR circuits
 * (docs/torspec/spec/tor-spec/opening-streams.md#opening-a-directory-stream,
 * command 13 of docs/torspec/spec/tor-spec/relay-cells.md): these requests
 * must be made anonymously, on circuits not used for anything else
 * (docs/torspec/spec/rend-spec/deriving-keys.md), and single-hop
 * requests are refused on the live network
 * (docs/decisions/ADR-012-onion-v3-client.md decision 1). The engine
 * also owns the RP and introduction circuits
 * (docs/torspec/spec/rend-spec/rendezvous-protocol.md,
 * docs/torspec/spec/rend-spec/introduction-protocol.md), the rendezvous
 * completion and the end-to-end stream layer
 * (docs/torspec/spec/rend-spec/managing-streams.md).
 * Library-internal (docs/CODING_STYLE.md rule 11): the public surface is the
 * tormin API. Drive one engine from one thread;
 * tm_hsclient_open runs the whole pipeline; tm_hsclient_stage and
 * tm_hsclient_stage_msg report the recorded stage and failure message.
 */
#ifndef TORMIN_REND_CLIENT_H
#define TORMIN_REND_CLIENT_H
#include "../dir-spec/bootstrap.h"
#include "rend.h"
#include "rend_e2e.h"

/**
 * @brief one engine instance over the bootstrap state (consensus): the
 * fetch, RP, intro and joined circuits, the service descriptor and the
 * streams on them.
 */
typedef struct tm_hsclient tm_hsclient;

/**
 * @brief one stream to the service over the joined rendezvous circuit.
 */
typedef struct tm_hsstream tm_hsstream;

/**
 * @brief Pipeline stages recorded by the engine.
 *
 * A stage can describe the step being attempted as well as a failure; it is
 * not cleared merely because a later step succeeds.
 */
enum
{
    /**
     * @brief No pipeline stage has been recorded.
     */
    TM_HSSTAGE_NONE = 0,
    /**
     * @brief Descriptor-fetch or address-validation stage ([CLIENTFETCH],
     * [addr-validation]).
     */
    TM_HSSTAGE_FETCH,
    /**
     * @brief Descriptor envelope or inner plaintext parsing failed.
     */
    TM_HSSTAGE_DECRYPT,
    /**
     * @brief Rendezvous-point selection, establishment, or acknowledgment
     * failed.
     */
    TM_HSSTAGE_RENDEZVOUS,
    /**
     * @brief Introduction-circuit or INTRODUCE1/INTRODUCE_ACK stage.
     */
    TM_HSSTAGE_INTRO,
    /**
     * @brief RENDEZVOUS2 verification or end-to-end key setup failed.
     */
    TM_HSSTAGE_HANDSHAKE,
    /**
     * @brief Stream connection setup failed; stream read/write errors do not
     * update the stage.
     */
    TM_HSSTAGE_STREAM
};

/**
 * @brief Return the fixed label for one TM_HSSTAGE_* value.
 * @param stage A TM_HSSTAGE_* value (in).
 * @return A static string naming the stage; negative and out-of-range values
 *         produce "none". The result is never NULL.
 */
const char * tm_hsclient_stage_name (int stage);

/**
 * @brief Create one engine over a bootstrap state.
 * @param boot Bootstrap state (in; borrowed and retained by the engine). It
 *             is not freed by tm_hsclient_free() and must remain alive with a
 *             loaded consensus for tm_hsclient_open(). The constructor does
 *             not validate it.
 * @return A new engine ready to open; NULL only when engine allocation or TLS
 *         client context creation fails.
 */
tm_hsclient * tm_hsclient_new (tm_bootstrap * boot);

/**
 * @brief Destroy every circuit and stream owned by the engine and release it.
 * @param cli The engine (in/out; NULL is ignored). All circuits and streams
 *            are destroyed. Service data, any client-owned HSDir identity
 *            table, and the TLS context are released; the borrowed bootstrap
 *            state and shared identity tables are not freed.
 */
void tm_hsclient_free (tm_hsclient * cli);

/**
 * @brief Run the whole open pipeline: validate the address, fetch and decrypt
 * the descriptor anonymously, establish the RP circuit, introduce, and finish
 * the hs-ntor handshake.
 * @param cli The engine (in/out; must be non-NULL; onion, descriptor, stage,
 *            and stage_msg may be updated).
 * @param onion_address_with_dot_onion Service address (in; non-NULL; base32
 *                                     letters may be any case, with an optional
 *                                     exact lowercase .onion suffix; validated
 *                                     before anything is sent).
 * @param timeout_ms Wall-clock budget of the pipeline in ms (in; 0 or less
 *                   selects the 60000 ms default). The global fetch deadline
 *                   and per-attempt/probe limits can shorten it.
 * @return 0 when the joined circuit is ready for streams; -1 on failure.
 *         Invalid address text sets stage FETCH and a validation message.
 *         NULL cli or address returns -1 directly without updating either
 *         field. An encoding failure after address validation can return -1
 *         without a new stage message, retaining earlier contents. Slot
 *         allocation failures can likewise return -1 after the stage changed,
 *         without setting a new stage message.
 */
int tm_hsclient_open (tm_hsclient * cli,
                      const char *  onion_address_with_dot_onion,
                      int           timeout_ms);

/**
 * @brief Open one stream to the service on the joined circuit.
 * @param cli The engine (in/out; must be non-NULL and already joined; the
 *            stream registry advances).
 * @param port Service port (in; host order; checked against the descriptor
 *             port ranges when has_ports is set).
 * @param timeout_ms Maximum time to wait for CONNECTED in ms (in; zero or a
 *                   negative value performs no wait).
 * @return The connected stream, registered with the engine; release it with
 *         tm_hsstream_close(). The engine also releases remaining streams when
 *         freed. NULL on failure. No joined circuit, a refused port, a BEGIN
 *         send failure, or no CONNECTED sets stage STREAM and a stage message.
 *         Allocation or address-formatting failure can return NULL without
 *         changing the stage.
 * @note cli is dereferenced before the joined-circuit check and must be
 *       non-NULL.
 */
tm_hsstream * tm_hsclient_connect (tm_hsclient * cli, uint16_t port,
                                   int timeout_ms);

/**
 * @brief Read up to cap bytes into buf, pumping the circuit until data, EOF,
 * or the timeout.
 * @param st The stream (in/out; must be non-NULL; the receive buffer drains).
 * @param buf Destination (out; non-NULL and at least cap bytes).
 * @param cap Size of buf in bytes (in).
 * @param n Bytes delivered (out; non-NULL; set to 0 on entry).
 * @param timeout_ms Maximum time to pump and wait in ms (in); a timeout with no
 *                   data available returns -1.
 * @return 0 with *n set to the number of bytes copied. When no bytes are
 *         available, *n remains 0 on remote END (state 2, EOF,
 *         docs/torspec/spec/tor-spec/closing-streams.md) or a stream marked
 *         dead (state 3); a zero-capacity read with buffered data also returns
 *         0 with *n == 0. Returns -1 on timeout with no data available, or a
 *         missing/dead circuit while the stream is still active.
 * @note st and n are dereferenced without NULL checks.
 */
int tm_hsstream_read (tm_hsstream * st, void * buf, size_t cap, size_t * n,
                      int timeout_ms);

/**
 * @brief Write len bytes of buf as DATA cells, paced by the circuit window.
 * @param st The stream (in/out; must be non-NULL and have a circuit;
 *           remote-END and dead streams are rejected). A nonzero write also
 *           requires a live joined circuit.
 * @param buf Bytes to send (in; non-NULL when len is nonzero; not modified).
 * @param len Size of buf in bytes (in).
 * @param n Bytes actually sent (out; non-NULL; set to 0 on entry and shows
 *          partial progress on failure).
 * @param timeout_ms Maximum time to wait for packing capacity in ms (in);
 *                   expiration returns -1.
 * @return 0 after all len bytes are sent. A zero-length write returns 0 after
 *         the initial stream/circuit-pointer checks, even if the circuit is
 *         dead. -1 on an invalid stream, send or pump failure, or window
 *         timeout, with *n showing the progress made.
 * @note n is dereferenced before st is checked. Both n and st must be
 *       non-NULL; buf must be non-NULL when len is nonzero.
 */
int tm_hsstream_write (tm_hsstream * st, const void * buf, size_t len,
                       size_t * n, int timeout_ms);

/**
 * @brief Send END with reason MISC when the stream still lives on a joined
 * circuit, unlink it from every registry, and free the handle.
 * @param st The stream (in/out; NULL is ignored). The handle must not be used
 *           after this call.
 */
void tm_hsstream_close (tm_hsstream * st);

/**
 * @brief Dispatch test for the public API: is this handle one of the module's
 * onion streams?
 * @param handle Candidate stream pointer (in; never dereferenced).
 * @return 1 when the handle is currently registered as a tm_hsstream of this
 *         module; 0 otherwise. Registration does not imply that the stream is
 *         connected or its circuit is live.
 */
int tm_hsstream_is (const void * handle);

/**
 * @brief Return the canonical service name of the engine.
 * @param cli The engine (in).
 * @return The engine-owned lowercase 56-character base32 name plus the .onion
 *         suffix after successful normalization by tm_hsclient_open()
 *         (docs/torspec/spec/rend-spec/encoding-onion-addresses.md); NULL when
 *         cli is NULL. Before normalization the string is empty; a failed reuse
 *         can retain the previous value. The pointer remains valid until the
 *         engine is freed; a later successful normalization can change the
 *         contents.
 */
const char * tm_hsclient_service_id (const tm_hsclient * cli);

/**
 * @brief Return the most recently recorded pipeline stage.
 * @param cli The engine (in).
 * @return A TM_HSSTAGE_* value; NONE (0) when cli is NULL or no stage has been
 *         recorded. The value can describe the step currently being attempted
 *         and can remain set after a later successful open.
 */
int tm_hsclient_stage (const tm_hsclient * cli);

/**
 * @brief Return the most recently formatted pipeline failure message.
 * @param cli The engine (in).
 * @return The engine-owned message buffer; the empty string when cli is NULL
 *         or no message has been recorded. The pointer remains valid until the
 *         next failure update or engine destruction; starting another attempt
 *         or succeeding does not clear the message.
 */
const char * tm_hsclient_stage_msg (const tm_hsclient * cli);

/* --- descriptor-fetch diagnostics ---------------------------------------- */

/**
 * @brief Put one deadline over every descriptor-fetch attempt left in this
 * process, counted from now: an engineering budget, not a protocol value.
 * @param ms The milliseconds from now (in; 0 or less rejected).
 * @return 0 when the budget is armed and the probe counter reset; -1 for a
 *         nonsensical budget.
 */
int tm_hs_fetch_set_budget (int ms);

/**
 * @brief Stop the sweep after n attempts and restrict it to ranked candidates
 * while the cap is set.
 * @param n The attempts allowed per budget window (in; 0 or less restores the
 *          uncapped sweep).
 * @return The cap now in force (0 = uncapped); the ranked-only flag follows
 *         it.
 */
int tm_hs_fetch_set_probe_cap (int n);

/**
 * @brief Zero the fetch scoreboard: every row counter, total and maximum, the
 * probe sequence, and the in-window probe count. The budget and cap are
 * unchanged.
 */
void tm_hs_fetch_stats_reset (void);

/**
 * @brief Read one row of the per-stage fetch scoreboard.
 * @param idx The zero-based row index (in).
 * @param name The row label (out; may be NULL).
 * @param count The number of events of the row (out; may be NULL).
 * @param total_ms The summed milliseconds of the row (out; may be NULL).
 * @param max_ms The worst single event milliseconds (out; may be NULL).
 * @return 0 when the row is filled; -1 when idx is negative or past the last
 *         row.
 */
int tm_hs_fetch_stats (int idx, const char ** name, long * count,
                       long long * total_ms, long long * max_ms);
#endif /* TORMIN_REND_CLIENT_H */
