/**
 * @file
 * @brief Shared plumbing for every book: buffers, codecs, parsers, clocks,
 * logging.
 * Implements the growable byte buffer, the hex and base64 codecs, the
 * fail-closed decimal parser (ADR-015), the allocation wrappers (ADR-014), the
 * clock seams (ADR-013) and the netdoc line and object helpers of the shared
 * utility surface.
 * @par Spec
 * - docs/torspec/spec/dir-spec/netdoc.md#netdoc-syntax: line and Object
 *   framing.
 * - docs/torspec/spec/dir-spec/server-descriptor-format.md#item:accept: the
 *   legacy exit-policy port-list grammar.
 * @par Invariants
 * - tm_log_level and tm_trace are the file-scope state: defined here with their
 *   defaults TM_LOG_N and 0, and no teardown ever resets them.
 * - Library code writes them only through the public setters
 *   tormin_set_log_level() and tormin_set_trace(), on the calling thread; the
 *   library spawns no threads.
 * - Reads may happen before any setter ran: tm_log() filters on tm_log_level
 *   and the cell and wire trace sites test tm_trace from the calling thread,
 *   plain int reads taking the defaults above.
 */
#include <stdlib.h>
#include <string.h>
#include <stdio.h>
#include <stdarg.h>
#include <time.h>
#include "util.h"
#include "proto.h"
#include "ifaces.h"

#define TM_PORT_RANGE_MAX 4096

/**
 * @brief Verbosity floor in force: tm_log() prints at or below it; default
 * TM_LOG_N.
 */
int tm_log_level = TM_LOG_N;

/**
 * @brief Trace-stream bitmask in force (TM_TRACE_*); default 0 keeps every
 * trace silent.
 */
int tm_trace = 0;

void *
tm_malloc (size_t n)
{
    return malloc(n ? n : 1);
}
void *
tm_calloc (size_t n)
{
    return calloc(n ? n : 1, 1);
}
void *
tm_realloc (void * ptr, size_t n)
{
    return realloc(ptr, n);
}

void
tm_secure_zero (void * ptr, size_t n)
{
    volatile uint8_t * p = ptr;
    while (n--)
        *p++ = 0;
}

void
tm_buf_init (tm_buf * buf)
{
    buf->bytes = NULL;
    buf->len = buf->cap = buf->off = 0;
}
void
tm_buf_free (tm_buf * buf)
{
    if (buf->bytes)
        tm_secure_zero(buf->bytes, buf->cap);
    free(buf->bytes);
    tm_buf_init(buf);
}

int
tm_buf_reserve (tm_buf * buf, size_t extra)
{
    if (extra > DIR_BODY_MAX || buf->len > DIR_BODY_MAX - extra ||
        buf->cap > DIR_BODY_MAX)
        return -1;
    if (buf->len + extra <= buf->cap)
        return 0;
    size_t cap = buf->cap ? buf->cap * 2 : 256; /* grow geometrically */
    while (cap < buf->len + extra)
    {
        if (cap > DIR_BODY_MAX / 2)
        {
            cap = DIR_BODY_MAX;
            break;
        }
        cap *= 2;
    }
    if (cap < buf->len + extra || cap > DIR_BODY_MAX)
        return -1;
    uint8_t * new_bytes = realloc(buf->bytes, cap);
    if (!new_bytes)
        return -1;
    buf->bytes = new_bytes;
    buf->cap   = cap;
    return 0;
}
int
tm_buf_put (tm_buf * buf, const void * src, size_t n)
{
    if (tm_buf_reserve(buf, n + 1))
        return -1; /* +1: NUL sentinel */
    memcpy(buf->bytes + buf->len, src, n);
    buf->len += n;
    buf->bytes[buf->len] = 0;
    return 0;
}
int
tm_buf_putc (tm_buf * buf, uint8_t byte)
{
    return tm_buf_put(buf, &byte, 1);
}
int
tm_buf_put_be (tm_buf * buf, uint64_t value, int nbytes)
{
    uint8_t octets[8];
    for (int i = 0; i < nbytes; i++)
        octets[i] = (uint8_t) (value >> (8 * (nbytes - 1 - i)));
    return tm_buf_put(buf, octets, nbytes);
}
void
tm_buf_consume (tm_buf * buf, size_t n)
{
    if (n > buf->len - buf->off)
        n = buf->len - buf->off;
    buf->off += n;
    if (buf->off == buf->len)
    {
        buf->off = buf->len = 0;
        if (buf->bytes)
            buf->bytes[0] = 0;
    }
    /* compact when >4 KiB are consumed and they are over half the buffer */
    else if (buf->off > BUF_COMPACT_MIN && buf->off * 2 > buf->len)
    {
        memmove(buf->bytes, buf->bytes + buf->off, buf->len - buf->off);
        buf->len -= buf->off;
        buf->off             = 0;
        buf->bytes[buf->len] = 0;
    }
}
int
tm_buf_get (tm_buf * buf, void * dst, size_t n)
{
    if (buf->len - buf->off < n)
        return -1;
    if (dst)
        memcpy(dst, buf->bytes + buf->off, n);
    tm_buf_consume(buf, n);
    return 0;
}
int
tm_buf_get_be (tm_buf * buf, uint64_t * value, int nbytes)
{
    uint8_t octets[8];
    if (tm_buf_get(buf, octets, nbytes))
        return -1;
    uint64_t acc = 0;
    for (int i = 0; i < nbytes; i++)
        acc = (acc << 8) | octets[i];
    *value = acc;
    return 0;
}

/**
 * @brief Decode one hexadecimal digit to its value.
 * @param ch The character to decode (in).
 * @return 0..15 for 0-9, a-f and A-F; -1 for anything else.
 */
static int
hexval (int ch)
{
    if (ch >= '0' && ch <= '9')
        return ch - '0';
    if (ch >= 'a' && ch <= 'f')
        return ch - 'a' + 10;
    if (ch >= 'A' && ch <= 'F')
        return ch - 'A' + 10;
    return -1;
}
int
tm_hex_dec (const char * hex, size_t hexlen, uint8_t * out, size_t outcap)
{
    if (hexlen % 2)
        return -1;
    size_t n = hexlen / 2;
    if (n > outcap)
        return -1;
    for (size_t i = 0; i < n; i++)
    {
        int hi = hexval(hex[2 * i]), lo = hexval(hex[2 * i + 1]);
        if (hi < 0 || lo < 0)
            return -1;
        out[i] = (uint8_t) ((hi << 4) | lo);
    }
    return (int) n;
}
char *
tm_hex_enc (const uint8_t * src, size_t n)
{
    static const char * digits = "0123456789abcdef";
    char *              text   = tm_malloc(2 * n + 1);
    if (!text)
        return NULL;
    for (size_t i = 0; i < n; i++)
    {
        text[2 * i]     = digits[src[i] >> 4];
        text[2 * i + 1] = digits[src[i] & 15];
    }
    text[2 * n] = 0;
    return text;
}

/**
 * @brief The standard base64 encode alphabet: A-Z a-z 0-9 then + and / (no
 * URL-safe variant).
 */
static const char b64c[] =
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

/**
 * @brief Decode one base64 digit of the standard alphabet to its 6-bit value.
 * @param ch The character to decode (in).
 * @return 0..63 for A-Z, a-z, 0-9, + and /; -1 for anything else -
 * whitespace and padding belong to the callers.
 */
static int
b64v (int ch)
{
    if (ch >= 'A' && ch <= 'Z')
        return ch - 'A';
    if (ch >= 'a' && ch <= 'z')
        return ch - 'a' + 26;
    if (ch >= '0' && ch <= '9')
        return ch - '0' + 52;
    if (ch == '+')
        return 62;
    if (ch == '/')
        return 63;
    return -1;
}
char *
tm_b64_enc (const uint8_t * src, size_t n)
{
    size_t olen = 4 * ((n + 2) / 3); /* padded b64 length */
    char * text = tm_malloc(olen + 1);
    if (!text)
        return NULL;
    size_t offset = 0;
    for (size_t i = 0; i < n; i += 3)
    {
        uint32_t bits = (uint32_t) src[i] << 16;
        size_t   rem  = n - i;
        if (rem > 1)
            bits |= (uint32_t) src[i + 1] << 8;
        if (rem > 2)
            bits |= src[i + 2];
        text[offset++] = b64c[(bits >> 18) & 63];
        text[offset++] = b64c[(bits >> 12) & 63];
        text[offset++] = rem > 1 ? b64c[(bits >> 6) & 63] : '=';
        text[offset++] = rem > 2 ? b64c[bits & 63] : '=';
    }
    text[offset] = 0;
    return text;
}
int
tm_b64_dec (const char * text, size_t textlen, tm_buf * out)
{
    int quad[4], n_quad = 0;
    for (size_t i = 0; i < textlen; i++)
    {
        char ch = text[i];
        if (ch == '\n' || ch == '\r' || ch == ' ' || ch == '\t')
            continue;
        if (ch == '=')
            break; /* equals sign ends the payload */
        int value = b64v(ch);
        if (value < 0)
            return -1;
        quad[n_quad++] = value;
        if (n_quad == 4)
        {
            if (tm_buf_putc(out, (uint8_t) ((quad[0] << 2) | (quad[1] >> 4))))
                return -1;
            if (tm_buf_putc(out,
                            (uint8_t) (((quad[1] & 15) << 4) | (quad[2] >> 2))))
                return -1;
            if (tm_buf_putc(out, (uint8_t) (((quad[2] & 3) << 6) | quad[3])))
                return -1;
            n_quad = 0;
        }
    }
    if (n_quad == 3)
    {
        if (tm_buf_putc(out, (uint8_t) ((quad[0] << 2) | (quad[1] >> 4))))
            return -1;
        if (tm_buf_putc(out,
                        (uint8_t) (((quad[1] & 15) << 4) | (quad[2] >> 2))))
            return -1;
    }
    else if (n_quad == 2)
    {
        if (tm_buf_putc(out, (uint8_t) ((quad[0] << 2) | (quad[1] >> 4))))
            return -1;
    }
    else if (n_quad == 1)
    {
        return -1; /* a lone 6-bit remnant: truncated */
    }
    return 0;
}
int
tm_b64_dec_wrapped (const char * text, size_t textlen, tm_buf * out)
{
    return tm_b64_dec(text, textlen, out);
}

int
tm_memeq (const void * left, const void * right, size_t n)
{
    const volatile uint8_t *left_p = left, *right_p = right;
    uint8_t                 diff = 0;
    for (size_t i = 0; i < n; i++)
        diff |= (uint8_t) (left_p[i] ^ right_p[i]);
    return diff == 0;
}

const void *
tm_memmem (const void * hay, size_t haylen, const char * needle,
           size_t needlelen)
{
    if (needlelen > haylen)
        return NULL;
    const uint8_t * hay_p = hay;
    for (size_t i = 0; i + needlelen <= haylen; i++)
        if (hay_p[i] == (uint8_t) needle[0] &&
            !memcmp(hay_p + i, needle, needlelen))
            return hay_p + i;
    return NULL;
}

int64_t
tm_now_ms (void)
{
    if (tm_if && tm_if->clock)
        return tm_if->clock->wall_ms();
    return (int64_t) time(NULL) * 1000;
}
int64_t
tm_now_sec (void)
{
    return tm_now_ms() / 1000;
}
int64_t
tm_mono_ms (void)
{
    if (tm_if && tm_if->clock)
        return tm_if->clock->now_ms();
    /* coarse C-clock fallback */
    return (int64_t) clock() * 1000 / CLOCKS_PER_SEC;
}
void
tm_sleep_ms (int millis)
{
    if (millis <= 0)
        return;
    if (tm_if && tm_if->clock)
        tm_if->clock->sleep_ms(millis);
}

void
tm_log (int level, const char * fmt, ...)
{
    if (level > tm_log_level)
        return;
    static const char * tag[] = {"ERROR", "WARN", "info", "debug"};
    fprintf(stderr, "[%s] ", tag[level & 3]);
    va_list ap;
    va_start(ap, fmt);
    vfprintf(stderr, fmt, ap);
    va_end(ap);
    fprintf(stderr, "\n");
}

size_t
tm_line_len (const char * line, const char * end)
{
    /*
     * Bytes to the LF (excluding), or to end: netdoc line walker
     * (docs/torspec/spec/dir-spec/netdoc.md).
     */
    const char * newline =
        (const char *) memchr(line, '\n', (size_t) (end - line));
    return newline ? (size_t) (newline - line) : (size_t) (end - line);
}

const char *
tm_line_next (const char * line, const char * end, size_t * llen)
{
    *llen = tm_line_len(line, end);
    return (line + *llen < end) ? line + *llen + 1 : end;
}

int
tm_b64_exact (const char * text, size_t n, void * dst, size_t want)
{
    /* The decoder status is ignored: the decoded length is the gate. */
    tm_buf scratch;
    tm_buf_init(&scratch);
    (void) tm_b64_dec(text, n, &scratch);
    int ok = (scratch.len == want);
    if (ok)
        memcpy(dst, scratch.bytes, want);
    tm_buf_free(&scratch);
    return ok ? 0 : -1;
}

int
tm_netdoc_object (const char * doc, size_t dlen, size_t from, tm_buf * out,
                  size_t * obj_end)
{
    const char *cur = doc + from, *end = doc + dlen;
    int         seen = 0;
    while (cur < end)
    {
        size_t       llen = tm_line_len(cur, end);
        const char * next = (cur + llen < end) ? cur + llen + 1 : end;
        if (llen >= 11 && !strncmp(cur, TOR_PEM_BEGIN " ", 11))
        {
            seen = 1;
            cur  = next;
            continue;
        }
        if (seen && llen >= 9 && !strncmp(cur, TOR_PEM_END " ", 9))
        {
            if (obj_end)
                *obj_end = (size_t) (next - doc);
            return 0;
        }
        if (seen)
            tm_b64_dec(cur, llen, out); /* decode errors are not gated */
        cur = next;
    }
    return -1;
}

int
tm_pem_block (const uint8_t * doc, size_t dlen, const uint8_t * from,
              const char * label, const uint8_t ** raw, size_t * rawlen)
{
    char           head[64];
    const uint8_t *end = doc + dlen, *cur, *payload, *armor_end;
    if (from > end)
        return -1;
    snprintf(head, sizeof head, "-----BEGIN %s-----", label);
    cur = (const uint8_t *) tm_memmem(from, (size_t) (end - from), head,
                                      strlen(head));
    if (!cur)
        return -1;
    payload = cur + strlen(head);
    while (payload < end && (*payload == '\r' || *payload == '\n'))
        payload++;
    snprintf(head, sizeof head, "-----END %s-----", label);
    armor_end = (const uint8_t *) tm_memmem(payload, (size_t) (end - payload),
                                            head, strlen(head));
    if (!armor_end)
        return -1;
    *raw    = payload;
    *rawlen = (size_t) (armor_end - payload);
    return 0;
}

const char *
tm_find_line (const char * doc, size_t doclen, const char * keyword,
              size_t * linelen)
{
    size_t      klen = strlen(keyword);
    const char *cur = doc, *end = doc + doclen;
    while (cur < end)
    {
        size_t       line_len;
        const char * next = tm_line_next(cur, end, &line_len);
        /*
         * The next-line length includes LF when present; final unterminated
         * lines have no LF to include.
         */
        line_len = (size_t) (next - cur);
        if (line_len >= klen && !memcmp(cur, keyword, klen) &&
            (line_len == klen || cur[klen] == ' ' || cur[klen] == '\r' ||
             cur[klen] == '\n'))
        {
            if (linelen)
                *linelen = line_len;
            return cur;
        }
        cur = next;
    }
    return NULL;
}

static int
parse_port_value (const char ** cursor, uint16_t * out)
{
    const char * end;
    uint64_t     value;
    if (!cursor || !*cursor || !out ||
        tm_parse_u64_prefix(*cursor, &value, &end) || value > 65535)
        return -1;
    *out    = (uint16_t) value;
    *cursor = end;
    return 0;
}

int
tm_parse_portlist (const char * text, tm_port_range ** ranges, size_t * nout)
{
    size_t          cap = 8, n = 0;
    tm_port_range * arr;
    const char *    cur = text;
    if (!text || !ranges || !nout)
        return -1;
    arr = tm_malloc(cap * sizeof *arr);
    if (!arr)
        return -1;
    /* CR/LF can terminate a slice after the final item */
    for (;;)
    {
        uint16_t lo, hi;
        while (*cur &&
               (*cur == ',' || *cur == ' ' || *cur == '\r' || *cur == '\n'))
            cur++;
        if (!*cur)
            break;
        if (*cur == '*')
        {
            cur++;
            continue;
        }
        if (parse_port_value(&cur, &lo))
        {
            free(arr);
            return -1;
        }
        hi = lo;
        if (*cur == '-')
        {
            cur++;
            if (parse_port_value(&cur, &hi))
            {
                free(arr);
                return -1;
            }
        }
        if (lo > hi || (*cur && *cur != ',' && *cur != ' ' && *cur != '\r' &&
                        *cur != '\n'))
        {
            free(arr);
            return -1;
        }
        if (n == cap)
        {
            if (n >= TM_PORT_RANGE_MAX)
            {
                free(arr);
                return -1;
            }
            if (cap > TM_PORT_RANGE_MAX / 2)
                cap = TM_PORT_RANGE_MAX;
            else
                cap *= 2;
            if (cap <= n || cap > TM_PORT_RANGE_MAX)
            {
                free(arr);
                return -1;
            }
            tm_port_range * new_ranges = realloc(arr, cap * sizeof *new_ranges);
            if (!new_ranges)
            {
                free(arr);
                return -1;
            }
            arr = new_ranges;
        }
        arr[n].lo = lo;
        arr[n].hi = hi;
        n++;
        if (*cur == 0)
            break;
        if (*cur == '\n' || *cur == '\r')
            break; /* end of line/slice */
    }
    *ranges = arr;
    *nout   = n;
    return 0;
}
int
tm_portlist_allows (const tm_port_range * ranges, size_t n, uint16_t port)
{
    for (size_t i = 0; i < n; i++)
        if (port >= ranges[i].lo && port <= ranges[i].hi)
            return 1;
    return 0;
}

int
tm_parse_num (const char * text, size_t len, uint64_t lo, uint64_t hi,
              uint64_t * out)
{
    size_t   i = 0;
    size_t   start;
    uint64_t value = 0;
    while (i < len && (text[i] == ' ' || text[i] == '\t' || text[i] == '\r' ||
                       text[i] == '\n'))
        i++;
    start = i;
    while (i < len && text[i] >= '0' && text[i] <= '9')
    {
        if (value > (UINT64_MAX - 9) / 10)
            return -1; /* conservative decimal overflow guard: fail closed */
        value = value * 10u + (uint64_t) (text[i] - '0');
        i++;
    }
    if (i == start)
        return -1; /* no digits at all */
    while (i < len && (text[i] == ' ' || text[i] == '\t' || text[i] == '\r' ||
                       text[i] == '\n'))
        i++;
    if (i != len)
        return -1; /* trailing garbage */
    if (value < lo || value > hi)
        return -1;
    *out = value;
    return 0;
}

int
tm_parse_u64_prefix (const char * text, uint64_t * out, const char ** end)
{
    const char * p      = text;
    uint64_t     value  = 0;
    int          digits = 0;
    if (!text || !out || !end)
        return -1;
    while (*p >= '0' && *p <= '9')
    {
        unsigned digit = (unsigned) (*p - '0');
        if (value > (UINT64_MAX - digit) / 10)
            return -1;
        value = value * 10 + digit;
        digits++;
        p++;
    }
    if (!digits)
        return -1;
    *out = value;
    *end = p;
    return 0;
}

/**
 * @brief Convert a civil UTC date to days since 1970-01-01: Howard Hinnant's
 * public-domain algorithm, the pure-C99 half of the timegm/_mkgmtime stand-in
 * that keeps protocol code off OS clocks (ADR-013); the y/m/d parameters are
 * that algorithm's canonical form and stay as written.
 * @param y The full year (in; fields are not range-validated).
 * @param m The month, canonically 1..12 (in; not range-validated).
 * @param d The day of month, canonically 1..31 (in; not range-validated).
 * @return Days since 1970-01-01, negative before the epoch.
 */
static int64_t
days_from_civil (int64_t y, int m, int d)
{
    int64_t era;
    int     yoe, doy, doe;
    y -= (m <= 2);
    era = (y >= 0 ? y : y - 399) / 400;
    yoe = (int) (y - era * 400);                          /* [0, 399]     */
    doy = (153 * (m + (m > 2 ? -3 : 9)) + 2) / 5 + d - 1; /* [0, 365]     */
    doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;          /* [0, 146096]  */
    return era * 146097 + doe - 719468;
}

int64_t
tm_timegm (const struct tm * parts)
{
    return days_from_civil((int64_t) parts->tm_year + 1900, parts->tm_mon + 1,
                           parts->tm_mday) *
               86400 +
           (int64_t) parts->tm_hour * 3600 + (int64_t) parts->tm_min * 60 +
           (int64_t) parts->tm_sec;
}

int
tm_http_status_parse (const char * text, char * proto, size_t proto_cap,
                      int * status)
{
    const char * p;
    const char * end;
    size_t       n;
    uint64_t     value;
    if (!text || !proto || !status || proto_cap == 0 ||
        strncmp(text, "HTTP/", 5) != 0)
        return -1;
    p   = text + 5;
    end = strpbrk(p, " \t");
    if (!end || end == p)
        return -1;
    n = (size_t) (end - p);
    if (n >= proto_cap)
        return -1;
    memcpy(proto, p, n);
    proto[n] = 0;
    p        = end + 1;
    while (*p == ' ' || *p == '\t')
        p++;
    end = p;
    while (*end && *end != ' ' && *end != '\t' && *end != '\r' && *end != '\n')
        end++;
    if (tm_parse_num(p, (size_t) (end - p), 100, 999, &value))
        return -1;
    *status = (int) value;
    return 0;
}
