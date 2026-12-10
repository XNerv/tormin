#define TM_TRACE_CELLS 1 /* log relay/cell I/O (stderr, debug level) */
#define TM_TRACE_WIRE 2  /* log raw TLS record outcomes */
extern int tm_trace;     /* default 0; set via --trace flags in the CLI */

/* tormin — utilities */
#ifndef TORMIN_UTIL_H
#define TORMIN_UTIL_H
#include <stddef.h>
#include <stdint.h>
#include <time.h>

typedef struct
{
    uint8_t * b;
    size_t    len, cap, off;
} tm_buf;

/* empty buffer; no allocation owned yet */
void tm_buf_init (tm_buf * x);
/* release storage */
void tm_buf_free (tm_buf * x);
/* ensure room for extra more bytes */
int tm_buf_reserve (tm_buf * x, size_t extra);
/* append n bytes (grows) */
int tm_buf_put (tm_buf * x, const void * p, size_t n);
/* append one byte */
int tm_buf_putc (tm_buf * x, uint8_t c);
/* append v as nbytes big-endian bytes */
int  tm_buf_put_be (tm_buf * x, uint64_t v, int nbytes);
void tm_buf_consume (tm_buf * x, size_t n); /* drop n prefix bytes */
int  tm_buf_get (tm_buf * x, void * p,
                 size_t n); /* consumes; 0 if insufficient */
/* read nbytes big-endian into *v; consumes */
int tm_buf_get_be (tm_buf * x, uint64_t * v, int nbytes);

/* codec */
/* decode hex text into out */
int tm_hex_dec (const char * hex, size_t hexlen, uint8_t * out, size_t outcap);
char * tm_hex_enc (const uint8_t * p, size_t n); /* malloc, lowercase */
int    tm_b64_dec (const char * s, size_t slen,
                   tm_buf * out); /* accepts input without padding */
char * tm_b64_enc (const uint8_t * p,
                   size_t n); /* no padding, no trailing newline: clean */
int    tm_b64_dec_wrapped (const char * s, size_t slen,
                           tm_buf * out); /* 64-col lines */

/* misc */
/* constant-time equality: for keyed comparisons (SENDME digests, AUTH) */
int tm_memeq (const void * a, const void * b, size_t n);
/* first occurrence of needle in hay; NULL if absent */
const void * tm_memmem (const void * hay, size_t hl, const char * needle,
                        size_t nl);
int64_t      tm_now_ms (void);  /* wall clock ms (epoch) */
int64_t      tm_now_sec (void); /* wall clock seconds (epoch): tm_now_ms/1000,
                                 * same clock interface (ADR-013) */
int64_t tm_mono_ms (void);      /* monotonic clock */
/* struct tm (UTC fields) -> epoch seconds: the portable C99 stand-in for
 * timegm/_mkgmtime, kept out of OS headers (ADR-013) */
int64_t tm_timegm (const struct tm * t);
void    tm_sleep_ms (int ms); /* yield wall time to the clock interface */
/* printf-style log at a TM_LOG_* level */
void tm_log (int level, const char * fmt, ...);
#define TM_LOG_E 0
#define TM_LOG_W 1
#define TM_LOG_N 2
#define TM_LOG_D 3
extern int tm_log_level;

/* netdoc line helpers */
/* first line of doc starting with kw; *linelen = line length */
const char * tm_find_line (const char * doc, size_t doclen, const char * kw,
                           size_t * linelen);

/* port list parsing, e.g. "80,443,600-700" */
typedef struct
{
    uint16_t lo, hi;
} tm_port_range;
int tm_parse_portlist (const char * s, tm_port_range ** out, size_t * nout);
int tm_portlist_allows (const tm_port_range * r, size_t n, uint16_t port);

/* strict unsigned decimal parse of a slice: optional surrounding blanks, then
 * digits only, value within [lo, hi]; sign, trailing garbage, non-digits and
 * overflow all fail closed (0=ok). Every text-to-number conversion in the core
 * goes through this (CERT INT32-C, CWE-475; ADR-015). */
int tm_parse_num (const char * s, size_t len, uint64_t lo, uint64_t hi,
                  uint64_t * out);

/* allocation wrappers (tm_calloc: n zeroed bytes) */
void * tm_malloc (size_t n);
void * tm_calloc (size_t n);
/* raw-grow discipline: on NULL the old block is intact and MUST stay owned
 * (callers keep the temp-pointer pattern; ADR-014/015) */
void * tm_realloc (void * p, size_t n);
/* copy of s */
char * tm_strdup (const char * s);

#endif
