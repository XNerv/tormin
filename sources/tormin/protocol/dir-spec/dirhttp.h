/**
 * @file
 * @brief Declares directory-port HTTP/1.0 (Hypertext Transfer Protocol version
 * 1.0) and HTTPS (HTTP over Transport Layer Security) GET plus the
 * test-directory override seam.
 *
 * Both GETs block the calling thread and append response-body bytes (excluding
 * the HTTP header block) to a caller tm_buf when body is non-NULL. A completed
 * parsed non-2xx response returns its HTTP status code. tm_https_get serves
 * fallback mirrors whose ORPort (onion router port) values this implementation
 * configures for Transport Layer Security (TLS) plus HTTP; the fallback list
 * format does not require that transport. The TLS path performs no
 * certificate-chain verification; document authenticity is expected from
 * signed directory documents, not from this transport.
 * tm_dir_set_overrides()/tm_dir_get_overrides() provide the test-directory set
 * used by directory-fetch callers for integration tests.
 * @par Spec
 * - docs/torspec/spec/dir-spec/standards-compliance.md: HTTP/1.0 directory
 *   protocol.
 * - docs/torspec/spec/dir-list-spec.md: fallback directory entry format.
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
     * @brief Dotted-quad IPv4 literal with a NUL (null) terminator; borrowed by
     * the override installer and not copied.
     */
    const char * ip;

    /**
     * @brief TCP port to dial for this directory endpoint, in host byte order.
     */
    uint16_t port;
} tm_dir;

/**
 * @brief Install the test-directory set used by directory-fetch callers.
 * @param dirs Borrowed ip/port pairs (in; caller-owned and not copied. For
 *             n > 0, dirs must reference n valid entries; may be NULL when
 *             n is 0. The pointer remains stored after n == 0 and its strings
 *             must stay alive while tm_dir_get_overrides can return it).
 * @param n Element count (in; expected nonnegative and stored unchanged without
 *          validation; 0 selects production authorities for fetch paths).
 * @see tm_dir_get_overrides
 */
void tm_dir_set_overrides (const tm_dir * dirs, int n);

/**
 * @brief Read the installed override set without copying it.
 * @param n Element count (out; must be non-NULL; receives the stored count;
 *          0 means production authorities for fetch paths).
 * @return The installed array, borrowed and not to be freed; NULL when the
 *         stored pointer is NULL. The pointer can be non-NULL even when *n is
 *         0; the caller must keep it alive while it can be returned.
 */
const tm_dir * tm_dir_get_overrides (int * n);

/**
 * @brief Blocking one-shot HTTP/1.0 GET against a directory port.
 * @param ip Directory address (in; NUL-terminated dotted quad, used as the
 *           host part of the Host header).
 * @param port TCP dir port (in; host byte order).
 * @param path Request URL (in; NUL-terminated expected general-use-http-urls
 *             form; no URL validation is performed).
 * @param body Response body buffer (in/out; must be initialized; response-body
 *             bytes are appended; NULL discards the body).
 * @param status HTTP code (out; may be NULL; written after a status line
 *               accepted by the parser and the complete header block are
 *               parsed successfully, otherwise left unchanged).
 * @param timeout_ms Time budget (in; milliseconds; bounds the connect phase,
 *                   then a fresh deadline bounds send and read).
 * @return 0 for a parsed 2xx response; the parsed status code for a parsed
 *         non-2xx response. Connect, send, header-parse, or read-deadline
 *         failures return -1. EOF and socket read failures before a header
 *         block is parsed return -1; after a header block is parsed, they
 *         return the parsed status and any body bytes received so far.
 * @note A body append failure is not reported; the status-based result still
 *       applies.
 * @see tm_https_get
 */
int tm_http_get (const char * ip, uint16_t port, const char * path,
                 tm_buf * body, int * status, int timeout_ms);

/**
 * @brief Blocking HTTPS GET to a fallback mirror ORPort (TLS plus HTTP/1.0, no
 * chain verification).
 * @param ip Mirror address (in; NUL-terminated dotted quad, used as the host
 *           part of the Host header).
 * @param port ORPort (in; serves TLS+HTTP; host byte order).
 * @param path Request URL (in; NUL-terminated expected general-use-http-urls
 *             form; no URL validation is performed).
 * @param body Response body buffer (in/out; must be initialized; response-body
 *             bytes are appended; NULL discards the body).
 * @param status HTTP code (out; may be NULL; written after a status line
 *               accepted by the parser and the complete header block are
 *               parsed successfully, otherwise left unchanged).
 * @param timeout_ms Time budget (in; milliseconds; bounds connect, then a fresh
 *                   deadline bounds handshake, send and read).
 * @return 0 for a parsed 2xx response; the parsed status code for a parsed
 *         non-2xx response. Connect, handshake, and header-parse failures
 *         return -1. A read failure or timeout before a header block is parsed
 *         also returns -1. After a header block is parsed, EOF, a read error,
 *         or read-deadline expiry returns the parsed status and any body bytes
 *         received so far. A TLS write error stops the send loop but does not
 *         itself force -1.
 * @note A body append failure is not reported; the status-based result still
 *       applies.
 * @see tm_http_get
 */
int tm_https_get (const char * ip, uint16_t port, const char * path,
                  tm_buf * body, int * status, int timeout_ms);

#endif
