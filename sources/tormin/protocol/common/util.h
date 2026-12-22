/**
 * @file
 * @brief Shared utility surface declared for every module book.
 * Declares the growable byte buffer (tm_buf), the hex and base64 codecs,
 * constant-time compare and substring search, the clock seams, logging, the
 * netdoc line and object helpers and the fail-closed number and port-list
 * parsers; everything is implemented in util.c. Three house rules apply to
 * every prototype here: allocation follows the raw-grow discipline
 * (tm_realloc leaves ptr intact on failure, ADR-014), every text-to-number
 * conversion is a fail-closed parse (ADR-015), and protocol code never reads
 * a raw OS clock - time comes through the clock interface (ADR-013). The
 * netdoc helpers implement the line and Object framing of
 * docs/torspec/spec/dir-spec/netdoc.md (module map: docs/spec-map.md). */
#ifndef TORMIN_UTIL_H
#define TORMIN_UTIL_H

/** @brief Trace bit for cell-level I/O: relay and cell events logged to
 * stderr at debug level. */
#define TM_TRACE_CELLS 1

/** @brief Trace bit for raw TLS record outcomes: bytes written and read
 * logged to stderr at debug level. */
#define TM_TRACE_WIRE 2

/** @brief Trace-stream bitmask (TM_TRACE_*): starts at 0 and only gains bits
 * through tormin_set_trace(). */
extern int tm_trace;

#include <stddef.h>
#include <stdint.h>
#include <time.h>

/** @brief A growable byte buffer: bytes[0..len) is content with bytes[len]
 * kept as a NUL sentinel, cap the allocation size, off the prefix already
 * consumed. */
typedef struct
{
    /** @brief The storage block: payload at bytes[off..len) with a NUL kept
     * at bytes[len]; NULL while nothing is owned. */
    uint8_t * bytes;

    /** @brief Total bytes written, counting the consumed prefix at or before
     * off; bytes[len] stays the NUL sentinel. */

    /** @brief Allocation size of bytes in bytes; growth is geometric,
     * doubling from 256. */

    /** @brief Prefix already consumed by tm_buf_consume(); the readable
     * payload starts here. */
    size_t len, cap, off;
} tm_buf;

/** @brief Reset the buffer to empty: no bytes, and no allocation owned yet.
 * @param buf The buffer (out; zeroed, owns no memory). */
void tm_buf_init (tm_buf * buf);

/** @brief Release the buffer storage and leave it in the tm_buf_init() state.
 * @param buf The buffer (in/out; its block freed, then reset to empty).
 * @see tm_buf_init. */
void tm_buf_free (tm_buf * buf);

/** @brief Ensure at least extra free bytes exist past len, growing the storage
 * geometrically.
 * @param buf The buffer (in/out; storage and cap change only on success).
 * @param extra Headroom wanted in bytes (in).
 * @return 0 when the room is there; -1 when growth failed - the buffer stays
 * untouched. */
int tm_buf_reserve (tm_buf * buf, size_t extra);

/** @brief Append n bytes from src, growing as needed; the NUL sentinel follows
 * the payload.
 * @param buf The buffer (in/out).
 * @param src The bytes to copy (in).
 * @param n Count of bytes (in).
 * @return 0 ok; -1 when growth failed and nothing was appended. */
int tm_buf_put (tm_buf * buf, const void * src, size_t n);

/** @brief Append one octet.
 * @param buf The buffer (in/out).
 * @param byte The octet (in).
 * @return 0 ok; -1 when growth failed. */
int tm_buf_putc (tm_buf * buf, uint8_t byte);

/** @brief Append value as nbytes big-endian octets, most significant byte
 * first.
 * @param buf The buffer (in/out).
 * @param value The integer to encode (in; only the low nbytes bytes reach the
 *              payload).
 * @param nbytes The wire width (in; 1..8 - larger overruns the staging array,
 *               so only protocol widths are valid).
 * @return 0 ok; -1 when growth failed. */
int tm_buf_put_be (tm_buf * buf, uint64_t value, int nbytes);

/** @brief Drop the first n payload bytes: the counters reset when the payload
 * drains, and storage compacts once more than 4 KiB sit behind the read head
 * and pass half the buffer.
 * @param buf The buffer (in/out).
 * @param n Bytes to discard (in; clamped to the remaining payload). */
void tm_buf_consume (tm_buf * buf, size_t n);

/** @brief Copy n payload bytes from the front into dst and consume them.
 * @param buf The buffer (in/out; consumed only on success).
 * @param dst The destination (out; NULL discards the bytes).
 * @param n Count of bytes (in).
 * @return 0 ok; -1 with fewer than n bytes buffered and nothing consumed. */
int tm_buf_get (tm_buf * buf, void * dst, size_t n);

/** @brief Decode nbytes big-endian octets from the front into *value and
 * consume them.
 * @param buf The buffer (in/out; consumed only on success).
 * @param value The decoded integer (out; untouched on failure).
 * @param nbytes The wire width (in; 1..8).
 * @return 0 ok; -1 with fewer than nbytes bytes buffered. */
int tm_buf_get_be (tm_buf * buf, uint64_t * value, int nbytes);

/* codec */

/** @brief Decode hex text, upper or lower case, into out.
 * @param hex The digits (in; both cases accepted).
 * @param hexlen Bytes of text (in; must be even).
 * @param out The destination (out).
 * @param outcap Its capacity in bytes (in).
 * @return Bytes decoded; -1 on an odd length, a bad digit, or an out too
 * small for the result. */
int tm_hex_dec (const char * hex, size_t hexlen, uint8_t * out, size_t outcap);

/** @brief Render n bytes as lowercase hex in a fresh allocation; the caller
 * frees it.
 * @param src The bytes (in).
 * @param n Count of bytes (in).
 * @return The NUL-terminated text of 2n digits, or NULL when the allocation
 * fails. */
char * tm_hex_enc (const uint8_t * src, size_t n);

/** @brief Decode base64, ignoring embedded whitespace and accepting unpadded
 * input, appending the payload to out.
 * @param text The base64 text (in; spaces, tabs and newlines are skipped and an
 *             equals sign ends the payload).
 * @param textlen Bytes of text (in).
 * @param out The buffer to append to (in/out; caller owns init/free).
 * @return 0 ok; -1 on a bad character, a lone 6-bit remnant, or a growth
 * failure mid-decode. */
int tm_b64_dec (const char * text, size_t textlen, tm_buf * out);

/** @brief Render n bytes as base64 in a fresh allocation, with equals padding
 * on the short tail and no trailing newline; the caller frees it.
 * @param src The bytes (in).
 * @param n Count of bytes (in).
 * @return The NUL-terminated text from the standard alphabet, or NULL when
 * the allocation fails. */
char * tm_b64_enc (const uint8_t * src, size_t n);

/** @brief Decode a 64-column wrapped base64 object by handing the whole text to
 * tm_b64_dec(): the codec skips the newlines, so wrapping needs no extra work.
 * @param text The wrapped base64 text (in).
 * @param textlen Bytes of text (in).
 * @param out The buffer to append to (in/out; caller owns init/free).
 * @return As tm_b64_dec: 0 ok, -1 on a bad character or a truncated tail. */
int tm_b64_dec_wrapped (const char * text, size_t textlen, tm_buf * out);

/* misc */

/** @brief Compare n bytes of two blocks without early exit, for keyed
 * comparisons such as SENDME digests and AUTH.
 * @param left The first block (in; n bytes, never written).
 * @param right The second block (in; n bytes, never written).
 * @param n Count of bytes (in).
 * @return 1 when all n bytes match, 0 otherwise; the loop never
 * short-circuits on a mismatch. */
int tm_memeq (const void * left, const void * right, size_t n);

/** @brief Find the first occurrence of needle inside the haylen bytes of hay;
 * the result points into hay, or is NULL when needle is absent or longer than
 * hay.
 * @param hay The block searched (in).
 * @param haylen Its size (in).
 * @param needle The pattern (in).
 * @param needlelen Its size (in).
 * @return A pointer into hay at the first full match, or NULL when needle is
 * absent or needlelen exceeds haylen. */
const void * tm_memmem (const void * hay, size_t haylen, const char * needle,
                        size_t needlelen);

/** @brief Wall clock in milliseconds since the epoch, read through the clock
 * interface (ADR-013).
 * @return Milliseconds from the registered clock; with no clock bound yet,
 * epoch time at seconds resolution from the C clock. */
int64_t tm_now_ms (void);

/** @brief Wall clock seconds since the epoch: tm_now_ms() over 1000 through the
 * same seam, so protocol code never reads a raw OS clock (ADR-013).
 * @return Seconds since 1970-01-01. */
int64_t tm_now_sec (void);

/** @brief Monotonic milliseconds, for measuring intervals only, through the
 * clock interface (ADR-013).
 * @return Milliseconds from an unspecified origin; with no clock bound, C
 * clock ticks scaled to milliseconds - coarse but never running backwards. */
int64_t tm_mono_ms (void);

/** @brief Convert broken-down UTC civil time to epoch seconds: the portable C99
 * stand-in for timegm/_mkgmtime, kept out of OS headers (ADR-013).
 * @param parts The broken-down UTC time (in; the tm_year, tm_mon, tm_mday,
 *              tm_hour, tm_min and tm_sec fields are read).
 * @return Epoch seconds for those fields. */
int64_t tm_timegm (const struct tm * parts);

/** @brief Yield wall time to the clock interface.
 * @param ms How long to sleep in milliseconds (in; <= 0 does nothing, and
 *           with no clock bound the call is a no-op). */
void tm_sleep_ms (int ms);

/** @brief Print a tagged printf-style line to stderr, silent above the
 * tm_log_level floor.
 * @param level One of TM_LOG_E/W/N/D (in; selects the ERROR, WARN, info or
 *              debug tag).
 * @param fmt The format string (in; followed by its varargs). */
void tm_log (int level, const char * fmt, ...);

/** @brief Log level for errors: tm_log() lines tagged ERROR. */
#define TM_LOG_E 0

/** @brief Log level for warnings: tm_log() lines tagged WARN. */
#define TM_LOG_W 1

/** @brief Log level for notices: tm_log() lines tagged info; the default
 * floor. */
#define TM_LOG_N 2

/** @brief Log level for the debug protocol trace: tm_log() lines tagged
 * debug. */
#define TM_LOG_D 3

/** @brief The verbosity floor tm_log() filters on: a line prints when its
 * TM_LOG_* level is at or below it; default TM_LOG_N. */
extern int tm_log_level;

/* netdoc line helpers (docs/torspec/spec/dir-spec/netdoc.md) */

/** @brief Bytes of the line starting at line, up to but excluding its LF - or
 * up to end when the line has none.
 * @param line The line start (in).
 * @param end The end of the document (in).
 * @return The line body length without its LF; 0 for an empty line at end. */
size_t tm_line_len (const char * line, const char * end);

/** @brief Step past the line starting at line: *llen receives its length
 * without the LF, and the result is the next line start - equal to end past the
 * last line.
 * @param line The line start (in).
 * @param end The end of the document (in).
 * @param llen Length of this line without its LF (out).
 * @return The next line start, or end when line was the last. */
const char * tm_line_next (const char * line, const char * end, size_t * llen);

/** @brief Find the first line of doc whose keyword matches at line start,
 * space-terminated as the netdoc format requires.
 * @param doc The document (in).
 * @param doclen Its size (in).
 * @param keyword The keyword to match at line start (in; accepted when followed
 *                by a space, CR, LF or the document end).
 * @param linelen The matched line length including its LF (out; may be NULL).
 * @return The line start, or NULL when no line matches. */
const char * tm_find_line (const char * doc, size_t doclen,
                           const char * keyword, size_t * linelen);

/** @brief Decode base64 straight into a fixed-size wire field: the decoded
 * length is the only gate, so a stream that still yields exactly want bytes
 * passes even with a decode error.
 * @param text The base64 text (in).
 * @param n Bytes of text (in).
 * @param dst The field (out; written only when the length matches).
 * @param want The exact decoded size in bytes (in).
 * @return 0 when want bytes decoded, -1 otherwise. */
int tm_b64_exact (const char * text, size_t n, void * dst, size_t want);

/** @brief Consume one BEGIN/END-armed base64 Object of a netdoc starting at
 * from, appending the decoded lines to out.
 * @param doc The document (in).
 * @param dlen Its size (in).
 * @param from The offset to start at (in).
 * @param out The buffer the decoded bytes append to (in/out; caller owns
 *            init/free; decode errors inside the Object are not gated).
 * @param obj_end Offset just past the END line (out; may be NULL).
 * @return 0 when the full armor pair was consumed, -1 when no END line was
 * reached (truncated). */
int tm_netdoc_object (const char * doc, size_t dlen, size_t from, tm_buf * out,
                      size_t * obj_end);

/** @brief Locate the labeled PEM armor pair and expose the raw, undecoded
 * payload held between the two lines.
 * @param doc The document (in).
 * @param dlen Its size (in).
 * @param from The first byte to search (in; past doc plus dlen is rejected).
 * @param label The armor keyword both lines must name (in).
 * @param raw The payload start (out; points into doc just past the BEGIN line
 *            and its newlines; untouched on failure).
 * @param rawlen Its length up to the END line (out; untouched on failure).
 * @return 0 when both armor lines were found, -1 when from runs past the end
 * or either line is missing. */
int tm_pem_block (const uint8_t * doc, size_t dlen, const uint8_t * from,
                  const char * label, const uint8_t ** raw, size_t * rawlen);

/** @brief One item of a parsed port list: the inclusive lo..hi bounds it
 * matches. */
typedef struct
{
    uint16_t lo, /**< The first port the item matches, inclusive (host order). */
        hi; /**< The last port the item matches, inclusive (host order). */
} tm_port_range;

/** @brief Split a port list such as 80,443,600-700 into a freshly allocated
 * range array the caller frees: commas and spaces delimit items, CR/LF
 * terminates the list, a lone star is accepted and ignored (all ports), and
 * bounds are stored as uint16_t without a range gate.
 * @param text The list (in; NUL-terminated, or a slice whose last item stops at
 *             CR/LF).
 * @param ranges The range array (out; freed by the caller, untouched on
 *               failure).
 * @param nout The number of ranges (out, may be 0; untouched on failure).
 * @return 0 ok; -1 malformed or out of memory - the array is then freed and
 * nothing is returned. */
int tm_parse_portlist (const char * text, tm_port_range ** ranges,
                       size_t * nout);

/** @brief Test a port against the parsed ranges; an empty list fails closed and
 * allows nothing.
 * @param ranges The range array (in).
 * @param n Its count (in).
 * @param port The port to test, host order (in).
 * @return 1 when some range covers port inclusively, 0 otherwise (including
 * n == 0). */
int tm_portlist_allows (const tm_port_range * ranges, size_t n, uint16_t port);

/** @brief Strict unsigned-decimal parse of a slice: optional surrounding
 * blanks, digits only, value within [lo, hi]; signs, trailing garbage,
 * non-digits and overflow all fail closed - every text-to-number conversion in
 * the core goes through this (CERT INT32-C, CWE-475; ADR-015).
 * @param text The slice (in; not required to be NUL-terminated, len bounds it).
 * @param len Bytes of text (in).
 * @param lo Smallest accepted value (in).
 * @param hi Largest accepted value (in).
 * @param out The value (out; untouched on failure).
 * @return 0 ok, -1 rejected. */
int tm_parse_num (const char * text, size_t len, uint64_t lo, uint64_t hi,
                  uint64_t * out);

/** @brief Allocate n bytes through the house wrapper: n == 0 still allocates
 * one byte, and NULL means out of memory.
 * @param n Bytes wanted (in).
 * @return The allocated block, or NULL when the allocation fails. */
void * tm_malloc (size_t n);

/** @brief Allocate n zeroed bytes through the house wrapper: n == 0 still
 * allocates one byte, and NULL means out of memory.
 * @param n Bytes wanted (in).
 * @return The allocated zeroed block, or NULL when the allocation fails. */
void * tm_calloc (size_t n);

/** @brief Grow a block under the raw-grow discipline (ADR-014): on NULL the old
 * block is intact and MUST stay owned, so callers keep the temp-pointer
 * pattern.
 * @param ptr The block to resize, or NULL for a fresh one (in).
 * @param n The new size in bytes (in).
 * @return The resized block, or NULL on failure, with the old block intact. */
void * tm_realloc (void * ptr, size_t n);

#endif
