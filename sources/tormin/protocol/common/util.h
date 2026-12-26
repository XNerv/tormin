/**
 * @file
 * @brief Shared utility surface declared for every module book.
 * Declares the growable byte buffer (tm_buf), the hex and base64 codecs,
 * constant-time compare and substring search, the clock seams, logging, the
 * netdoc line and object helpers, strict number parsers, and a bounded
 * port-list parser; everything is implemented by this module. House rules:
 * allocation follows the raw-grow discipline (for nonzero sizes, tm_realloc
 * leaves the old allocation intact on failure, ADR-014), strict numeric slices
 * use the fail-closed tm_parse_num() conversion (ADR-015), and clock access
 * uses the registered interface when available (ADR-013). The
 * tm_parse_portlist() parser validates full tokens, 0..65535 bounds and
 * lo <= hi with a named range-count ceiling. The documented C99
 * clock fallback is confined to the implementation. The netdoc helpers
 * implement the line and Object framing of the netdoc grammar.
 * Unless a parameter is explicitly documented as nullable, pointer arguments
 * must be valid for the accessed range; the functions do not provide general
 * NULL checks.
 * @par Spec
 * - docs/torspec/spec/dir-spec/netdoc.md#netdoc-syntax: line and Object
 *   framing.
 * - docs/torspec/spec/dir-spec/server-descriptor-format.md#item:accept: the
 *   legacy exit-policy port-list grammar.
 */
#ifndef TORMIN_UTIL_H
#define TORMIN_UTIL_H
#include <stddef.h>
#include <stdint.h>
#include <time.h>

/**
 * @brief Trace bit for cell-level I/O: relay and cell events logged to
 * stderr at debug level.
 */
#define TM_TRACE_CELLS 1

/**
 * @brief Trace bit for raw TLS record outcomes: bytes written and read
 * logged to stderr at debug level.
 */
#define TM_TRACE_WIRE 2

/**
 * @brief Trace-stream bitmask (TM_TRACE_*): starts at 0 and only gains bits
 * through tormin_set_trace().
 */
extern int tm_trace;

/**
 * @brief A growable byte buffer: bytes[off..len) is the readable payload and
 * bytes[len] is kept as a NUL sentinel. cap is the allocation size and off is
 * the prefix already consumed.
 */
typedef struct
{
    /**
     * @brief The storage block; readable payload is bytes[off..len), with a
     * NUL at bytes[len]. NULL when no storage is owned.
     */
    uint8_t * bytes;

    /**
     * @brief Buffer counters: len is the payload end (including any consumed
     * prefix), cap is the allocation size in bytes, and off is the consumed
     * prefix offset. Growth starts at 256 bytes and doubles.
     */
    size_t len, cap, off;
} tm_buf;

/**
 * @brief Initialize a buffer to empty without allocating or releasing storage.
 * @param buf The buffer (out; zeroed; an existing allocation is not freed, so
 *            use tm_buf_free() to release one).
 */
void tm_buf_init (tm_buf * buf);

/**
 * @brief Release the buffer storage and leave it in the tm_buf_init() state.
 * @param buf The buffer (in/out; its block is freed, then reset to empty).
 * @see tm_buf_init.
 */
void tm_buf_free (tm_buf * buf);

/**
 * @brief Ensure at least extra free bytes exist past len, growing the storage
 * geometrically.
 * @param buf The buffer (in/out; storage and cap change only on success).
 * @param extra Headroom wanted past len in bytes (in); include space for a NUL
 *              sentinel when the caller needs one.
 * @return 0 when the room is there; -1 when growth failed - the buffer stays
 * untouched.
 */
int tm_buf_reserve (tm_buf * buf, size_t extra);

/**
 * @brief Append n bytes from src, growing as needed; the NUL sentinel follows
 * the payload.
 * @param buf The buffer (in/out).
 * @param src The bytes to copy (in).
 * @param n Count of bytes (in).
 * @return 0 ok; -1 when growth failed and nothing was appended.
 */
int tm_buf_put (tm_buf * buf, const void * src, size_t n);

/**
 * @brief Append one octet.
 * @param buf The buffer (in/out).
 * @param byte The octet (in).
 * @return 0 ok; -1 when growth failed.
 */
int tm_buf_putc (tm_buf * buf, uint8_t byte);

/**
 * @brief Append value as nbytes big-endian octets, most significant byte
 * first.
 * @param buf The buffer (in/out).
 * @param value The integer to encode (in; only the low nbytes bytes reach the
 *              payload).
 * @param nbytes The wire width (in; must be 1..8). Other values are not
 *               validated and can cause out-of-bounds access or other invalid
 *               memory operations.
 * @return 0 ok; -1 when growth failed.
 */
int tm_buf_put_be (tm_buf * buf, uint64_t value, int nbytes);

/**
 * @brief Drop the first n payload bytes, clamping n to the readable payload.
 * The counters reset when the payload drains; otherwise storage compacts when
 * off is greater than BUF_COMPACT_MIN (currently 4096) and off * 2 is greater
 * than len. The allocation is retained.
 * @param buf The buffer (in/out).
 * @param n Bytes to discard (in; clamped to the remaining payload).
 */
void tm_buf_consume (tm_buf * buf, size_t n);

/**
 * @brief Copy n payload bytes from the front into dst and consume them.
 * @param buf The buffer (in/out; consumed only on success).
 * @param dst The destination (out; NULL discards the bytes).
 * @param n Count of bytes (in).
 * @return 0 ok; -1 with fewer than n bytes buffered and nothing consumed.
 */
int tm_buf_get (tm_buf * buf, void * dst, size_t n);

/**
 * @brief Decode nbytes big-endian octets from the front into *value and
 * consume them.
 * @param buf The buffer (in/out; consumed only on success).
 * @param value The decoded integer (out; untouched on failure).
 * @param nbytes The wire width (in; must be 1..8). Other values are not
 *               validated and can cause out-of-bounds access or other invalid
 *               memory operations.
 * @return 0 ok; -1 with fewer than nbytes bytes buffered.
 */
int tm_buf_get_be (tm_buf * buf, uint64_t * value, int nbytes);

/* codec */

/**
 * @brief Decode hex text, upper or lower case, into out.
 * @param hex The digits (in; both cases accepted).
 * @param hexlen Bytes of text (in; must be even).
 * @param out The destination (out; no NUL terminator is added. If a bad digit
 *            follows earlier pairs, those earlier bytes remain written).
 * @param outcap Its capacity in bytes (in).
 * @return Bytes decoded; -1 on an odd length, a bad digit, or insufficient
 * output capacity. The capacity check fails before any output is written.
 */
int tm_hex_dec (const char * hex, size_t hexlen, uint8_t * out, size_t outcap);

/**
 * @brief Render n bytes as lowercase hex in a fresh allocation; the caller
 * frees it.
 * @param src The bytes (in).
 * @param n Count of bytes (in).
 * @return The NUL-terminated text of 2n digits, or NULL when the allocation
 * fails; the caller releases a non-NULL result with free().
 */
char * tm_hex_enc (const uint8_t * src, size_t n);

/**
 * @brief Decode base64, ignoring embedded whitespace and accepting unpadded
 * input, appending the payload to out.
 * @param text The base64 text (in; spaces, tabs, CR and LF are skipped, and the
 *             first equals sign ends the payload and ignores the remaining
 *             text. Padding placement and unused bits are not validated).
 * @param textlen Bytes of text (in).
 * @param out The buffer to append to (in/out; caller owns init/free).
 * @return 0 ok; -1 on a bad character, a lone 6-bit remnant, or a growth
 * failure mid-decode; bytes appended before an error are not rolled back.
 */
int tm_b64_dec (const char * text, size_t textlen, tm_buf * out);

/**
 * @brief Render n bytes as base64 in a fresh allocation, with equals padding
 * on the short tail and no trailing newline; the caller frees it.
 * @param src The bytes (in).
 * @param n Count of bytes (in).
 * @return The NUL-terminated text from the standard alphabet, or NULL when
 * the allocation fails; the caller releases a non-NULL result with free().
 */
char * tm_b64_enc (const uint8_t * src, size_t n);

/**
 * @brief Decode wrapped base64 text by forwarding it to tm_b64_dec(); the
 * codec skips CR/LF and other supported whitespace but does not enforce a
 * 64-column width.
 * @param text The wrapped base64 text (in).
 * @param textlen Bytes of text (in).
 * @param out The buffer to append to (in/out; caller owns init/free).
 * @return As tm_b64_dec: 0 ok, -1 on a bad character, a lone 6-bit remnant, or
 * a growth failure.
 */
int tm_b64_dec_wrapped (const char * text, size_t textlen, tm_buf * out);

/* misc */

/**
 * @brief Compare n bytes of two blocks without early exit, for keyed
 * comparisons such as SENDME digests and AUTH.
 * @param left The first block (in; n bytes, never written).
 * @param right The second block (in; n bytes, never written).
 * @param n Count of bytes (in).
 * @return 1 when all n bytes match, 0 otherwise; the loop never
 * short-circuits on a mismatch.
 */
int tm_memeq (const void * left, const void * right, size_t n);

/**
 * @brief Wipe n bytes with a volatile store before releasing key material.
 * @param ptr Buffer to clear (in/out).
 * @param n Byte count (in).
 */
void tm_secure_zero (void * ptr, size_t n);

/**
 * @brief Find the first occurrence of needle inside the haylen bytes of hay;
 * the result points into hay, or is NULL when needle is absent or longer than
 * hay.
 * @param hay The block searched (in).
 * @param haylen Its size (in).
 * @param needle The pattern (in).
 * @param needlelen Its size (in; must be greater than 0).
 * @return A borrowed pointer into hay at the first full match, valid while hay
 * remains alive, or NULL when needle is absent or needlelen exceeds haylen.
 */
const void * tm_memmem (const void * hay, size_t haylen, const char * needle,
                        size_t needlelen);

/**
 * @brief Wall clock in milliseconds since the epoch, read through the clock
 * interface (ADR-013).
 * @return Milliseconds from the registered clock; with no clock bound, epoch
 * time at seconds resolution from time().
 */
int64_t tm_now_ms (void);

/**
 * @brief Wall clock seconds since the epoch: tm_now_ms() divided by 1000
 * through the same seam. The registered clock is used when available; the
 * documented C99 fallback is used when no clock is bound (ADR-013).
 * @return Seconds since 1970-01-01.
 */
int64_t tm_now_sec (void);

/**
 * @brief Monotonic milliseconds for interval measurement when a clock is
 * registered; otherwise a C clock() fallback is returned.
 * @return Milliseconds from an unspecified origin; with no clock bound, the C
 * clock() result scaled to milliseconds, with implementation-defined origin
 * and resolution, and no monotonicity guarantee from the fallback.
 */
int64_t tm_mono_ms (void);

/**
 * @brief Convert broken-down UTC civil time to epoch seconds: the portable C99
 * stand-in for timegm/_mkgmtime, kept out of OS headers (ADR-013).
 * @param parts The broken-down UTC time (in; tm_year is years since 1900,
 *              tm_mon is 0..11, and tm_mday/tm_hour/tm_min/tm_sec use their
 *              struct tm meanings; fields are not range-validated).
 * @return Epoch seconds for those fields.
 */
int64_t tm_timegm (const struct tm * parts);

/**
 * @brief Sleep through the registered clock interface.
 * @param millis How long to sleep in milliseconds (in; <= 0 does nothing, and
 *           with no clock bound the call is a no-op).
 */
void tm_sleep_ms (int millis);

/**
 * @brief Print a tagged printf-style line to stderr, silent above the
 * tm_log_level floor.
 * @param level One of TM_LOG_E/W/N/D (in; selects the ERROR, WARN, info or
 *              debug tag).
 * @param fmt The format string (in; followed by its varargs).
 */
void tm_log (int level, const char * fmt, ...);

/**
 * @brief Log level for errors: tm_log() lines tagged ERROR.
 */
#define TM_LOG_E 0

/**
 * @brief Log level for warnings: tm_log() lines tagged WARN.
 */
#define TM_LOG_W 1

/**
 * @brief Log level for notices: tm_log() lines tagged info; the default
 * floor.
 */
#define TM_LOG_N 2

/**
 * @brief Log level for the debug protocol trace: tm_log() lines tagged
 * debug.
 */
#define TM_LOG_D 3

/**
 * @brief The verbosity floor tm_log() filters on: a line prints when its
 * TM_LOG_* level is at or below it; default TM_LOG_N.
 */
extern int tm_log_level;

/* netdoc line helpers (docs/torspec/spec/dir-spec/netdoc.md) */

/**
 * @brief Bytes of the line starting at line, up to but excluding its LF - or
 * up to end when the line has none.
 * @param line The line start (in; line <= end).
 * @param end The end of the document (in).
 * @return The line body length without its LF; a preceding CR is retained, and
 * the result is 0 for an empty line at end.
 */
size_t tm_line_len (const char * line, const char * end);

/**
 * @brief Step past the line starting at line: *llen receives its length
 * without the LF, and the result is the next line start - equal to end past the
 * last line.
 * @param line The line start (in; line <= end).
 * @param end The end of the document (in).
 * @param llen Length of this line without its LF (out; must be non-NULL; a
 *             preceding CR is retained).
 * @return The next line start, or end when line was the last.
 */
const char * tm_line_next (const char * line, const char * end, size_t * llen);

/**
 * @brief Find the first line whose keyword starts at line start and is
 * followed by a space, CR, LF, or the end of the document.
 * @param doc The document (in).
 * @param doclen Its size (in).
 * @param keyword The NUL-terminated keyword to match at line start (in;
 *                accepted when followed by a space, CR, LF, or the document
 *                end).
 * @param linelen The matched line length, including its LF when present (out;
 *                may be NULL).
 * @return The line start, or NULL when no line matches.
 * @note The general netdoc grammar also permits TAB whitespace; this helper
 *       does not accept a TAB delimiter.
 */
const char * tm_find_line (const char * doc, size_t doclen,
                           const char * keyword, size_t * linelen);

/**
 * @brief Decode base64 straight into a fixed-size wire field: the decoded
 * length is the only gate, so a stream that still yields exactly want bytes
 * passes even with a decode error.
 * @param text The base64 text (in).
 * @param n Bytes of text (in).
 * @param dst The field (out; written only when the length matches).
 * @param want The exact decoded size in bytes (in).
 * @return 0 when the decoded length equals want, even if the decoder reported
 * an error; -1 otherwise.
 */
int tm_b64_exact (const char * text, size_t n, void * dst, size_t want);

/**
 * @brief Consume one BEGIN/END-armed base64 Object of a netdoc starting at
 * from, appending the decoded lines to out. The scanner recognizes BEGIN/END
 * prefixes but does not compare their labels, so it does not enforce the
 * netdoc requirement that the two labels match.
 * @param doc The document (in).
 * @param dlen Its size (in).
 * @param from The offset to start at (in; must be <= dlen; this precondition
 *             is not validated before pointer arithmetic).
 * @param out The buffer the decoded bytes append to (in/out; caller owns
 *            init/free; decode errors inside the Object are not gated, and
 *            already appended bytes remain).
 * @param obj_end Offset just past the END line (out; may be NULL; untouched on
 *                failure).
 * @return 0 when the BEGIN/END prefix pair was consumed, -1 when no END line
 * was reached (truncated). The from <= dlen precondition is required.
 */
int tm_netdoc_object (const char * doc, size_t dlen, size_t from, tm_buf * out,
                      size_t * obj_end);

/**
 * @brief Locate labeled PEM armor markers and expose the raw, undecoded payload
 * between them; the markers are searched as byte strings, not required at line
 * starts.
 * @param doc The document (in).
 * @param dlen Its size (in).
 * @param from Pointer to the first byte to search (in; must be within doc[0]
 *             through doc + dlen; from > doc + dlen is rejected).
 * @param label The armor keyword both markers must name (in; NUL-terminated;
 *              at most 47 bytes so the 64-byte BEGIN marker buffer is not
 *              truncated).
 * @param raw The payload start (out; required; borrowed from doc just after the
 *            BEGIN marker and any following CR/LF bytes; doc must outlive raw;
 *            untouched on failure).
 * @param rawlen Its length up to the END marker (out; required; untouched on
 *               failure).
 * @return 0 when both armor markers were found, -1 when from runs past the end
 * or either marker is missing.
 */
int tm_pem_block (const uint8_t * doc, size_t dlen, const uint8_t * from,
                  const char * label, const uint8_t ** raw, size_t * rawlen);

/**
 * @brief One item of a parsed port list: the inclusive lo..hi bounds it
 * matches.
 */
typedef struct
{
    /**
     * @brief Inclusive port bounds in host byte order.
     * lo is the first port matched; hi is the last port matched.
     */
    uint16_t lo, hi;
} tm_port_range;

/**
 * @brief Split a port list such as 80,443,600-700 into a freshly allocated
 * range array the caller frees with free(): commas, spaces, CR and LF are
 * skipped between items, and a CR/LF immediately after an item ends the list.
 * This parser rejects malformed tokens, overflow, values outside 0..65535 and
 * lo > hi. An asterisk is skipped rather than adding an all-ports range.
 * @param text The list (in; NUL-terminated, or a slice whose last item stops at
 *             CR/LF).
 * @param ranges The range array (out; must be non-NULL; on success the caller
 *               frees it with free(); untouched on failure).
 * @param nout The number of ranges (out; must be non-NULL; set to 0 for an
 *             empty list; untouched on failure).
 * @return 0 ok; -1 when the parser detects malformed input or allocation fails.
 * On failure, any allocated array is freed and the outputs remain untouched.
 */
int tm_parse_portlist (const char * text, tm_port_range ** ranges,
                       size_t * nout);

/**
 * @brief Test a port against the parsed ranges; an empty list fails closed and
 * allows nothing.
 * @param ranges The range array (in).
 * @param n Its count (in).
 * @param port The port to test, host order (in).
 * @return 1 when some range covers port inclusively, 0 otherwise (including
 * n == 0). Ranges are used as stored; a reversed lo > hi range matches nothing.
 */
int tm_portlist_allows (const tm_port_range * ranges, size_t n, uint16_t port);

/**
 * @brief Strict unsigned-decimal parse of a slice: optional surrounding spaces,
 * tabs, CR and LF, digits only, and value within [lo, hi]. Signs, trailing
 * garbage, non-digits, overflow, and values rejected by the conservative
 * overflow guard fail closed (CERT INT32-C, CWE-475; ADR-015). That guard can
 * reject some valid values close to UINT64_MAX.
 * @param text The slice (in; not required to be NUL-terminated, len bounds it).
 * @param len Bytes of text (in).
 * @param lo Smallest accepted value (in).
 * @param hi Largest accepted value (in).
 * @param out The value (out; untouched on failure).
 * @return 0 ok, -1 rejected.
 */
int tm_parse_num (const char * text, size_t len, uint64_t lo, uint64_t hi,
                  uint64_t * out);

/**
 * @brief Parse a decimal unsigned prefix and return the first unparsed byte.
 * @param text NUL-terminated decimal text (in).
 * @param out Parsed value (out; untouched on failure).
 * @param end First byte after the decimal prefix (out).
 * @return 0 on success; -1 for no digits or overflow.
 */
int tm_parse_u64_prefix (const char * text, uint64_t * out, const char ** end);

/**
 * @brief Parse an HTTP status line into a protocol token and numeric status.
 * @param text NUL-terminated status line (in).
 * @param proto Destination for the protocol token (out).
 * @param proto_cap Capacity of proto, including the NUL terminator (in).
 * @param status Numeric HTTP status (out).
 * @return 0 on success; -1 for a malformed or out-of-range status line.
 */
int tm_http_status_parse (const char * text, char * proto, size_t proto_cap,
                          int * status);

/**
 * @brief Allocate n bytes through the house wrapper: n == 0 still allocates
 * one byte, and NULL means out of memory. The caller owns a non-NULL result.
 * @param n Bytes wanted (in).
 * @return The allocated block, or NULL when the allocation fails; release a
 * non-NULL result with free().
 */
void * tm_malloc (size_t n);

/**
 * @brief Allocate n zeroed bytes through the house wrapper: n == 0 still
 * allocates one byte, and NULL means out of memory. The caller owns a
 * non-NULL result.
 * @param n Bytes wanted (in).
 * @return The allocated zeroed block, or NULL when the allocation fails;
 * release a non-NULL result with free().
 */
void * tm_calloc (size_t n);

/**
 * @brief Resize a block with realloc() under the raw-grow discipline (ADR-014).
 * For n > 0, a NULL return leaves the old block intact and owned, so callers
 * keep the temp-pointer pattern. For n == 0, standard realloc() semantics
 * apply and the old block may be released even when NULL is returned.
 * @param ptr The block to resize, or NULL for a fresh one (in/out; ownership
 *            follows realloc() semantics).
 * @param n The new size in bytes (in; zero follows realloc() semantics).
 * @return The resized block, or NULL on failure; for n > 0 the old block
 * remains intact, while n == 0 follows realloc() semantics.
 */
void * tm_realloc (void * ptr, size_t n);

#endif
