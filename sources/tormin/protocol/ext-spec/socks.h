/**
 * @file
 * @brief SOCKS5 server with the RESOLVE/RESOLVE_PTR extensions.
 * One handle serves accepted connections through the circuits of a single
 * tm_client; the handle owns no socket, so the caller binds the listener.
 * tm_socks_serve_once accepts and closes each connection it handles, while
 * tm_socks_handle leaves an accepted connection open. No authentication and no
 * BIND: only CONNECT plus the two Tor name-lookup extensions, and the greeting
 * must offer NOAUTH (no authentication) within the first 64 methods. The public
 * operations are tm_socks_new(), tm_socks_free(), tm_socks_serve_once(),
 * tm_socks_handle() and tm_socks_ensure_circuit().
 * @par Spec
 * docs/torspec/spec/socks-extensions.md
 * docs/torspec/spec/socks-extensions.md#name-lookup
 */
#ifndef TORMIN_SOCKS_H
#define TORMIN_SOCKS_H
#include <stdint.h>
#include "../tor-spec/client.h"
#include "../common/net.h"

/**
 * @brief SOCKS5 CONNECT command value (1).
 * Open a Tor stream to the target and relay payload in both directions.
 */
#define TM_SOCKS_CMD_CONNECT 1

/**
 * @brief Tor RESOLVE command value (0xF0).
 * Look up a domain through the circuit and answer with an IPv4 address.
 */
#define TM_SOCKS_CMD_RESOLVE 0xF0

/**
 * @brief Tor RESOLVE_PTR command value (0xF1).
 * Reverse an IPv4 through the circuit and answer with a domain name;
 * BND.PORT (bound port) is 0.
 */
#define TM_SOCKS_CMD_RESOLVE_PTR 0xF1

/**
 * @brief Opaque SOCKS5 server handle borrowing one client.
 * The handle owns no socket and does not own the client.
 */
typedef struct tm_socks tm_socks;

/**
 * @brief Allocate a server handle sharing one client's circuits.
 * The client is remembered, not owned: it must remain valid while the handle
 * is used and is never freed by this module.
 * @param client Tor client whose circuits and lookups are used (in; borrowed;
 *               must be non-NULL and remain valid while the handle is used).
 * @return The new handle, or NULL on allocation failure.
 */
tm_socks * tm_socks_new (tm_client * client);

/**
 * @brief Release only the server handle.
 * The shared client, listener and accepted connections are not closed or
 * freed; the caller's pointer is not reset.
 * @param socks_ctx Handle to free (in/out; freed, may be NULL).
 */
void tm_socks_free (tm_socks * socks_ctx);

/**
 * @brief Wait for one listener connection, handle one request, and close it.
 * The listener remains caller-owned. The accepted socket is closed after
 * tm_socks_handle returns, regardless of that function's result. The protocol
 * result is discarded; tm_socks_handle is called with a fixed 30000 ms budget,
 * not timeout_ms.
 * @param socks_ctx Server handle (in/out; its borrowed client may be used).
 * @param listener Listening socket (in; caller-owned, not closed here).
 * @param timeout_ms Listener readability wait in ms (in; 0 polls, < 0 waits
 *                   indefinitely).
 * @return 1 after an accepted connection was handled and closed; 0 when the
 *         listener poll times out or fails, or accept reports no peer; -1 on
 *         accept error.
 */
int tm_socks_serve_once (tm_socks * socks_ctx, tm_sock listener,
                         int timeout_ms);

/**
 * @brief Serve one request on an already-accepted connection.
 * A private staging buffer is initialized and released for each call. The
 * connection is not closed here; the caller keeps its fd.
 * @param socks_ctx Server handle (in/out; its borrowed client may be used).
 * @param conn Accepted connection (in; its fd is read/written, not closed).
 * @param timeout_ms Per-read budget in ms (in); also passed as the CONNECT
 *                   build retry deadline, not a hard per-attempt bound.
 * @return 0 for a served result, including answered errors; -1 when request
 *         handling propagates a greeting, header, protocol, read or reply-write
 *         failure.
 */
int tm_socks_handle (tm_socks * socks_ctx, tm_conn * conn, int timeout_ms);

/**
 * @brief Build the client's circuit if it is not already live.
 * An already-live circuit is reused without a rebuild. The liveness query is
 * tm_client_up(); it pumps an already-up circuit once and treats a pump
 * failure as not live.
 * @note tm_client_build() requires no existing circuit or channel. A pump
 * failure while the up flag is set makes tm_client_up() return 0, so this
 * function calls tm_client_build() with that existing state.
 * @param socks_ctx Server handle (in/out; its borrowed client may be pumped or
 *                  built).
 * @param want_port Exit-policy port to guess (in; 0 = build only, no port
 *                  filter).
 * @param timeout_ms Retry deadline passed to tm_client_build() in ms (in);
 *                   it is not a hard bound on each attempt.
 * @return 0 when tm_client_up() reports the circuit live; -1 when
 *         tm_client_build() fails.
 */
int tm_socks_ensure_circuit (tm_socks * socks_ctx, uint16_t want_port,
                             int timeout_ms);

#endif /* TORMIN_SOCKS_H */
