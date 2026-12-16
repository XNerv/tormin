/* tormin — utilities */
#ifndef TORMIN_UTIL_H
#define TORMIN_UTIL_H
#define TM_TRACE_CELLS 1 /* log relay/cell I/O (stderr, debug level) */
#define TM_TRACE_WIRE 2  /* log raw TLS record outcomes */
extern int tm_trace;     /* default 0; set via --trace flags in the CLI */

#include <stddef.h>
#include <stdint.h>
#include <time.h>

/* growable byte buffer: bytes[0..len) is content (bytes[len] stays a
 * NUL sentinel), cap the allocation size, off the prefix consumed */
typedef struct
{
    uint8_t * bytes;
    size_t    len, cap, off;
} tm_buf;

/* empty buffer; no allocation owned yet. buf: buffer to reset (out). */
void tm_buf_init (tm_buf * buf);
/* release storage. buf: buffer (in/out; left empty). */
void tm_buf_free (tm_buf * buf);
/* ensure room for extra more bytes past len.
 * buf: buffer (in/out). extra: headroom wanted (in).
 * returns: 0 ok, -1 allocation failed (buffer untouched). */
int tm_buf_reserve (tm_buf * buf, size_t extra);
/* append n bytes from src, growing as needed.
 * buf: buffer (in/out). src: bytes to copy (in). n: count (in).
 * returns: 0 ok, -1 allocation failed. */
int tm_buf_put (tm_buf * buf, const void * src, size_t n);
/* append one byte. buf: buffer (in/out). byte: the octet (in).
 * returns: 0 ok, -1 allocation failed. */
int tm_buf_putc (tm_buf * buf, uint8_t byte);
/* append value as nbytes big-endian octets.
 * buf: buffer (in/out). value: the integer (in). nbytes: wire width, 1..8.
 * returns: 0 ok, -1 allocation failed. */
int tm_buf_put_be (tm_buf * buf, uint64_t value, int nbytes);
/* drop n prefix bytes (compacts past BUF_COMPACT_MIN when over half read).
 * buf: buffer (in/out). n: bytes to discard (in; clamped to what is left). */
void tm_buf_consume (tm_buf * buf, size_t n);
/* take n bytes off the front into dst; consumes.
 * buf: buffer (in/out). dst: destination (out; NULL discards). n: count (in).
 * returns: 0 ok, -1 with fewer than n bytes buffered (nothing consumed). */
int tm_buf_get (tm_buf * buf, void * dst, size_t n);
/* read nbytes big-endian octets into *value; consumes.
 * buf: buffer (in/out). value: decoded integer (out). nbytes: wire width.
 * returns: 0 ok, -1 with fewer than nbytes bytes buffered. */
int tm_buf_get_be (tm_buf * buf, uint64_t * value, int nbytes);

/* codec */
/* decode hex text into out.
 * hex: the digits, upper or lower (in). hexlen: bytes of text (in).
 * out: destination (out). outcap: its capacity (in).
 * returns: bytes decoded, -1 on odd length, a bad digit or short out. */
int tm_hex_dec (const char * hex, size_t hexlen, uint8_t * out, size_t outcap);
/* malloc a lowercase hex rendering of n bytes; caller frees.
 * src: bytes (in). n: count (in). returns: the text, NULL if out of memory. */
char * tm_hex_enc (const uint8_t * src, size_t n);
/* decode base64 into out, ignoring embedded whitespace; input without
 * padding is accepted. text: the base64 (in). textlen: bytes of text (in).
 * out: buffer to append to (in/out; caller owns init/free).
 * returns: 0 ok, -1 on a bad character or a truncated tail. */
int tm_b64_dec (const char * text, size_t textlen, tm_buf * out);
/* malloc a base64 rendering; caller frees. No padding, no trailing newline:
 * clean. src: bytes (in). n: count (in). returns: text, NULL if no memory. */
char * tm_b64_enc (const uint8_t * src, size_t n);
/* tm_b64_dec over a 64-col wrapped object (the codec ignores newlines, so
 * the wrapping needs no extra work). text: the base64 (in). textlen: bytes
 * of text (in). out: buffer to append to (in/out). returns: as tm_b64_dec. */
int tm_b64_dec_wrapped (const char * text, size_t textlen, tm_buf * out);

/* misc */
/* constant-time equality: for keyed comparisons (SENDME digests, AUTH).
 * Both operands are compared byte for byte over n; neither is written.
 * left/right: blocks of n bytes (in). n: count (in).
 * returns: 1 equal, 0 different (never early-exits on a mismatch). */
int tm_memeq (const void * left, const void * right, size_t n);
/* first occurrence of needle in hay; NULL if absent.
 * hay/haylen: the block searched (in). needle/needlelen: the pattern (in).
 * returns: a pointer into hay, or NULL. */
const void * tm_memmem (const void * hay, size_t haylen, const char * needle,
                        size_t needlelen);
/* wall clock ms (epoch) through the clock seam (ADR-013).
 * returns: milliseconds, or seconds resolution with no backend. */
int64_t tm_now_ms (void);
/* wall clock seconds (epoch): tm_now_ms/1000, same clock interface
 * (ADR-013). returns: seconds. */
int64_t tm_now_sec (void);
/* monotonic clock (ADR-013): only for intervals. returns: milliseconds. */
int64_t tm_mono_ms (void);
/* struct tm (UTC fields) -> epoch seconds: the portable C99 stand-in for
 * timegm/_mkgmtime, kept out of OS headers (ADR-013).
 * parts: broken-down UTC time (in). returns: epoch seconds. */
int64_t tm_timegm (const struct tm * parts);
/* yield wall time to the clock interface.
 * ms: how long to sleep (in); <= 0 does nothing. */
void tm_sleep_ms (int ms);
/* printf-style log at a TM_LOG_* level; silent above tm_log_level.
 * level: one of TM_LOG_E/W/N/D (in). fmt: format string (in), then args. */
void tm_log (int level, const char * fmt, ...);
#define TM_LOG_E 0
#define TM_LOG_W 1
#define TM_LOG_N 2
#define TM_LOG_D 3
extern int tm_log_level;

/* netdoc line helpers (docs/torspec/spec/dir-spec/netdoc.md) */
/* bytes of the line starting at line, up to and excluding its LF (or to
 * end). line: line start (in). end: end of the document (in).
 * returns: length of the line body, without the LF. */
size_t tm_line_len (const char * line, const char * end);
/* advance one line: *llen as above; returns the next line start (== end
 * past the last line). line: current line start (in). end: document end
 * (in). llen: length of this line without LF (out). */
const char * tm_line_next (const char * line, const char * end, size_t * llen);
/* first line of doc starting with kw; *linelen = line length, LF included.
 * doc/doclen: the document (in). kw: keyword, matched at line start (in).
 * linelen: out (may be NULL). returns: the line start, NULL if absent. */
const char * tm_find_line (const char * doc, size_t doclen,
                           const char * keyword, size_t * linelen);
/* decode base64 into a fixed-size wire field: succeeds only when the
 * decoded length equals want (the length is the only gate).
 * text: the base64 (in). n: bytes of text (in). dst: field (out).
 * want: exact decoded size (in). returns: 0 ok, -1 mismatch. */
int tm_b64_exact (const char * text, size_t n, void * dst, size_t want);
/* consume one BEGIN/END-armed base64 object of a netdoc starting at offset
 * from: decoded bytes append to out; *obj_end = offset past the END line;
 * 0 ok, -1 truncated (docs/torspec/spec/dir-spec/netdoc.md).
 * doc/dlen: the document (in). from: offset to start at (in).
 * out: buffer (in/out; caller owns init/free). obj_end: out (may be NULL). */
int tm_netdoc_object (const char * doc, size_t dlen, size_t from, tm_buf * out,
                      size_t * obj_end);
/* labeled PEM pair: raw (undecoded) payload between the two armor lines
 * (same netdoc Object rule; 0 ok, -1 missing armor).
 * doc/dlen: the document (in). from: first byte to search (in).
 * label: the armor keyword (in). raw/rawlen: payload (out). */
int tm_pem_block (const uint8_t * doc, size_t dlen, const uint8_t * from,
                  const char * label, const uint8_t ** raw, size_t * rawlen);

/* port list parsing, e.g. "80,443,600-700" */
typedef struct
{
    uint16_t lo, hi; /* inclusive bounds of one item */
} tm_port_range;
/* split a port list into a freshly allocated range array (caller frees
 * *ranges). text: the list (in, NUL-terminated). ranges: array (out).
 * nout: number of ranges (out). returns: 0 ok, -1 malformed or no memory. */
int tm_parse_portlist (const char * text, tm_port_range ** ranges,
                       size_t * nout);
/* 1 if any of the n ranges covers port, else 0 (fail closed on n == 0).
 * ranges: array (in). n: count (in). port: the port tested (in). */
int tm_portlist_allows (const tm_port_range * ranges, size_t n, uint16_t port);

/* strict unsigned decimal parse of a slice: optional surrounding blanks, then
 * digits only, value within [lo, hi]; sign, trailing garbage, non-digits and
 * overflow all fail closed (0=ok). Every text-to-number conversion in the core
 * goes through this (CERT INT32-C, CWE-475; ADR-015).
 * text: the slice (in). len: bytes of it (in). lo/hi: accepted range (in).
 * out: the value (out, untouched on failure). returns: 0 ok, -1 rejected. */
int tm_parse_num (const char * text, size_t len, uint64_t lo, uint64_t hi,
                  uint64_t * out);

/* allocation wrappers (tm_calloc: n zeroed bytes; n == 0 still allocates 1).
 * n: bytes (in). returns: the block, NULL on failure. */
void * tm_malloc (size_t n);
void * tm_calloc (size_t n);
/* raw-grow discipline: on NULL the old block is intact and MUST stay owned
 * (callers keep the temp-pointer pattern; ADR-014/015).
 * ptr: block to resize or NULL (in). n: new size (in).
 * returns: the block, NULL on failure (ptr then unchanged). */
void * tm_realloc (void * ptr, size_t n);

#endif
