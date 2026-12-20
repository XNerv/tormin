/**
 * @file
 * @brief Declares directory-port HTTP/HTTPS GET and the test-directory override
 * seam.
 *
 * Both GETs block the calling thread, append the raw payload to a caller
 * tm_buf, and hand back the HTTP
 * code itself on a non-2xx answer
 * (docs/torspec/spec/dir-spec/standards-compliance.md). tm_https_get
 * exists for fallback mirrors whose ORPorts serve TLS+HTTP
 * (docs/torspec/spec/dir-list-spec.md lists
 * them); it verifies no certificate chain - signed documents carry integrity.
 * tm_dir_set_overrides/tm_dir_get_overrides redirect every dir-spec fetch to a
 * mock directory for
 * integration tests. */
#ifndef TORMIN_DIRHTTP_H
#define TORMIN_DIRHTTP_H
#include "../common/util.h"

/** @brief One directory endpoint: dotted-quad IPv4 literal plus TCP port. */
typedef struct
{
    /** @brief Dotted-quad IPv4 literal, NUL-terminated, borrowed from the
     * installer. */
    const char * ip;

    /** @brief TCP port to dial - dir port for overrides, ORPort for
     * fallbacks. */
    uint16_t port;
} tm_dir;

/** @brief Install the test-directory set consulted by every directory fetch.
 * @param dirs Borrowed ip/port pairs (in; caller-owned; referenced while
 *             installed and even after n == 0 clears the count).
 * @param n Element count (in; 0 restores the production directory set for
 *          fetch paths). */
void tm_dir_set_overrides (const tm_dir * dirs, int n);

/** @brief Read the installed override set without copying it.
 * @param n Element count (out; 0 means production authorities).
 * @return The installed array, which the caller must not free; NULL while
 * unset. */
const tm_dir * tm_dir_get_overrides (int * n);

/** @brief Blocking one-shot HTTP/1.0 GET against a directory port.
 * @param ip Directory address (in; dotted quad, also the Host header value).
 * @param port TCP dir port (in).
 * @param path Request URL (in; a general-use-http-urls form).
 * @param body Raw payload (in/out; bytes appended after the headers; NULL
 *             discards it; retries may append more).
 * @param status HTTP code (out; may be NULL; set once the status line parsed).
 * @param timeout_ms Time budget (in; milliseconds; bounds the connect phase,
 *                   then a fresh deadline bounds send and read).
 * @return 0 on 2xx with the body appended; the status code itself on a
 * non-2xx server answer; -1 on connect, deadline, send or header failure. */
int tm_http_get (const char * ip, uint16_t port, const char * path,
                 tm_buf * body, int * status, int timeout_ms);

/** @brief Blocking HTTPS GET to a fallback mirror ORPort (TLS plus HTTP/1.0, no
 * chain verification).
 * @param ip Mirror address (in; dotted quad, also the Host header value).
 * @param port ORPort (in; serves TLS+HTTP).
 * @param path Request URL (in; a general-use-http-urls form).
 * @param body Raw payload (in/out; bytes appended after the headers; NULL
 *             discards it).
 * @param status HTTP code (out; may be NULL).
 * @param timeout_ms Time budget (in; milliseconds; bounds connect, then
 *                   handshake, send and read share a deadline).
 * @return Same contract as tm_http_get: 0 on 2xx, the status code on a
 * non-2xx answer, -1 on connect, handshake, deadline or header failure. */
int tm_https_get (const char * ip, uint16_t port, const char * path,
                  tm_buf * body, int * status, int timeout_ms);

#endif
