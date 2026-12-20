/**
 * @file
 * @brief SOCKS5 server with the RESOLVE/RESOLVE-PTR extensions.
 * One handle multiplexes accepted connections onto the circuits of a single
 * tm_client; the handle owns no socket, so the caller binds the listener and
 * closes each accepted connection. No authentication and no BIND: only CONNECT
 * plus the two Tor name-lookup extensions, and the greeting must offer NOAUTH.
 * Commands are the macros below; the lifecycle is new, serve_once/handle, free.
 * @par Spec
 * docs/torspec/spec/socks-extensions.md
 * docs/torspec/spec/socks-extensions.md#name-lookup */
#ifndef TORMIN_SOCKS_H
#define TORMIN_SOCKS_H
#include <stdint.h>
#include "../tor-spec/client.h"
#include "../common/net.h"

/** @brief SOCKS5 CONNECT (1): open a Tor stream to the target and relay both
 * ways. */
#define TM_SOCKS_CMD_CONNECT 1
/** @brief Tor RESOLVE extension (0xF0): look a name up through the circuit,
 * answer BND.ADDR with the IPv4. */
#define TM_SOCKS_CMD_RESOLVE 0xF0
/** @brief Tor RESOLVE_PTR extension (0xF1): reverse an IPv4 through the
 * circuit, answer the domain name with BND.PORT 0. */
#define TM_SOCKS_CMD_RESOLVE_PTR 0xF1

/** @brief Opaque SOCKS5 server handle: one borrowed client, no sockets of
 * its own. */
typedef struct tm_socks tm_socks;

/** @brief Allocate the server handle that shares one client's circuits with
 * every served connection.
 * The client is remembered, not owned: it must outlive the handle and is never
 * freed by this module.
 * @param client Tor client whose circuits all served connections reuse (in;
 *               borrowed).
 * @return The handle, or NULL on allocation failure. */
tm_socks * tm_socks_new (tm_client * client); /* shared circuit */
/** @brief Release the server handle.
 * No accepting is stopped and the shared client is untouched: the listener is
 * the caller's (serve_once takes it per call and closes the accepted socket
 * itself), and the client belongs to the embedder. Only the handle itself is
 * freed.
 * @param socks_ctx Handle (in/out; freed, may be NULL). */
void tm_socks_free (tm_socks * socks_ctx);
/** @brief Wait once for an incoming connection on the listener, serve exactly
 * one SOCKS request, close the connection.
 * The protocol outcome is not propagated: after handling, the connection is
 * closed and 1 is returned. The request itself runs on the fixed 30 s protocol
 * budget, not timeout_ms.
 * @param socks_ctx Server handle (in).
 * @param listener Listening socket (in; caller-owned, not closed here).
 * @param timeout_ms How long to wait for a connection, in ms (in).
 * @return 1 a connection was accepted and served; 0 nothing arrived or the
 * poll failed; the accept status passed through on accept error. */
int tm_socks_serve_once (tm_socks * socks_ctx, tm_sock listener,
                         int timeout_ms);
/** @brief Serve one already-accepted connection to completion on a private
 * staging buffer.
 * The sole tree caller is tm_socks_serve_once; integration tests reach the
 * engine through that wrapper. The connection is not closed here - the caller
 * keeps the fd.
 * @param socks_ctx Server handle (in).
 * @param client Accepted connection (in; fd stays the caller's).
 * @param timeout_ms Per-read budget in ms (in).
 * @return 0 served, answered errors included; -1 protocol or transport
 * break. */
int tm_socks_handle (tm_socks * socks_ctx, tm_conn * client, int timeout_ms);
/** @brief Build the circuit on first need; an already-live circuit is reused
 * without a rebuild.
 * @param socks_ctx Server handle (in; its client carries the circuit).
 * @param want_port Exit-policy port to guess (in; 0 = build only).
 * @param timeout_ms Whole-build budget in ms (in).
 * @return 0 circuit up (pre-existing or freshly built); -1 the build failed. */
int tm_socks_ensure_circuit (tm_socks * socks_ctx, uint16_t want_port,
                             int timeout_ms);

#endif /* TORMIN_SOCKS_H */
