/**
 * @file
 * @brief Declares directory-port HTTP/HTTPS GET and the test-directory override
 * seam.
 *
 * Both GETs block the calling thread, append the raw payload to a caller tm_buf
 * when body is non-NULL, and hand back the HTTP code itself on a non-2xx answer
 * (docs/torspec/spec/dir-spec/standards-compliance.md). tm_https_get exists for
 * fallback mirrors whose ORPorts serve TLS+HTTP
 * (docs/torspec/spec/dir-list-spec.md lists them); it verifies no certificate
 * chain - signed documents carry integrity.
 * tm_dir_set_overrides/tm_dir_get_overrides provide the test-directory set used
 * by directory-fetch callers for integration tests.
 */
#ifndef TORMIN_DIRHTTP_H
#define TORMIN_DIRHTTP_H
#include "../common/util.h"

/**
 * @brief One directory endpoint: dotted-quad IPv4 literal plus TCP port.
 */
typedef struct
{
    /**
     * @brief Dotted-quad IPv4 literal, NUL-terminated; borrowed by the override
     * installer.
     */
    const char * ip;

    /**
     * @brief TCP port to dial for this directory endpoint, in host byte order.
     */
    uint16_t port;
} tm_dir;

/**
 * @brief Install the test-directory set used by directory-fetch callers.
 * @param dirs Borrowed ip/port pairs (in; caller-owned; referenced while
 *             installed and even after n == 0 clears the count; may be NULL
 *             when n is 0).
 * @param n Element count (in; stored unchanged; 0 selects production
 *          authorities for fetch paths).
 * @see tm_dir_get_overrides
 */
void tm_dir_set_overrides (const tm_dir * dirs, int n);

/**
 * @brief Read the installed override set without copying it.
 * @param n Element count (out; must be non-NULL; 0 means production authorities
 *          for fetch paths).
 * @return The installed array, borrowed and not to be freed; NULL when no array
 *         is installed. The pointer can be non-NULL even when *n is 0.
 */
const tm_dir * tm_dir_get_overrides (int * n);

/**
 * @brief Blocking one-shot HTTP/1.0 GET against a directory port.
 * @param ip Directory address (in; dotted quad, also the Host header value).
 * @param port TCP dir port (in; host byte order).
 * @param path Request URL (in; a general-use-http-urls form).
 * @param body Response body buffer (in/out; must be initialized; response-body
 *             bytes are appended; NULL discards the body).
 * @param status HTTP code (out; may be NULL; written after a valid status line
 *               and the complete header block are parsed successfully,
 *               otherwise left unchanged).
 * @param timeout_ms Time budget (in; milliseconds; bounds the connect phase,
 *                   then a fresh deadline bounds send and read).
 * @return 0 for a parsed 2xx response; the parsed status code for a parsed
 *         non-2xx response. Connect, send, header-parse, or read-deadline
 *         failures return -1, as do EOF and socket read failures before a
 *         header block is parsed. After a parsed header block, EOF or a socket
 *         read failure returns the parsed status and any body bytes received
 *         so far.
 * @see tm_https_get
 */
int tm_http_get (const char * ip, uint16_t port, const char * path,
                 tm_buf * body, int * status, int timeout_ms);

/**
 * @brief Blocking HTTPS GET to a fallback mirror ORPort (TLS plus HTTP/1.0, no
 * chain verification).
 * @param ip Mirror address (in; dotted quad, also the Host header value).
 * @param port ORPort (in; serves TLS+HTTP; host byte order).
 * @param path Request URL (in; a general-use-http-urls form).
 * @param body Response body buffer (in/out; must be initialized; response-body
 *             bytes are appended; NULL discards the body).
 * @param status HTTP code (out; may be NULL; written after a valid status line
 *               and the complete header block are parsed successfully,
 *               otherwise left unchanged).
 * @param timeout_ms Time budget (in; milliseconds; bounds connect, then a fresh
 *                   deadline bounds handshake, send and read).
 * @return 0 for a parsed 2xx response; the parsed status code for a parsed
 *         non-2xx response. Connect, handshake, send, read, timeout, or header
 *         failures return -1 when no header block was parsed. Once a header
 *         block has been parsed, EOF, a read error, or read-deadline expiry
 *         returns the parsed status and any body bytes received so far.
 * @see tm_http_get
 */
int tm_https_get (const char * ip, uint16_t port, const char * path,
                  tm_buf * body, int * status, int timeout_ms);

#endif
