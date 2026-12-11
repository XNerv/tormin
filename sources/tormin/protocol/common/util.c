/* tormin - shared plumbing for every book: growable buffers, hex and
 * base64 codecs, fail-closed parsers (ADR-015), allocation discipline
 * (ADR-014), clock seams (ADR-013) and netdoc line/object helpers.
 * Normative home (read-only torspec clone; module map: docs/spec-map.md):
 *   docs/torspec/spec/dir-spec/netdoc.md
 * Decisions: docs/decisions/ADR-013..ADR-015 as cited above.
 */
#include <stdlib.h>
#include <string.h>
#include <stdio.h>
#include <stdarg.h>
#include <ctype.h>
#include <time.h>
#include "util.h"
#include "proto.h"
#include "ifaces.h"

int tm_log_level = TM_LOG_N;
int tm_trace     = 0;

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
tm_realloc (void * p, size_t n)
{
    return realloc(p, n);
}

void
tm_buf_init (tm_buf * x)
{
    x->b   = NULL;
    x->len = x->cap = x->off = 0;
}
void
tm_buf_free (tm_buf * x)
{
    free(x->b);
    tm_buf_init(x);
}

int
tm_buf_reserve (tm_buf * x, size_t extra)
{
    if (x->len + extra <= x->cap)
        return 0;
    size_t cap = x->cap ? x->cap * 2 : 256; /* grow geometrically */
    while (cap < x->len + extra)
        cap *= 2;
    uint8_t * nb = realloc(x->b, cap);
    if (!nb)
        return -1;
    x->b   = nb;
    x->cap = cap;
    return 0;
}
int
tm_buf_put (tm_buf * x, const void * p, size_t n)
{
    if (tm_buf_reserve(x, n + 1))
        return -1; /* +1: NUL sentinel */
    memcpy(x->b + x->len, p, n);
    x->len += n;
    x->b[x->len] = 0;
    return 0;
}
int
tm_buf_putc (tm_buf * x, uint8_t c)
{
    return tm_buf_put(x, &c, 1);
}
int
tm_buf_put_be (tm_buf * x, uint64_t v, int n)
{
    uint8_t t[8];
    for (int i = 0; i < n; i++)
        t[i] = (uint8_t) (v >> (8 * (n - 1 - i)));
    return tm_buf_put(x, t, n);
}
void
tm_buf_consume (tm_buf * x, size_t n)
{
    if (n > x->len - x->off)
        n = x->len - x->off;
    x->off += n;
    if (x->off == x->len)
    {
        x->off = x->len = 0;
        if (x->b)
            x->b[0] = 0;
    }
    /* compact when >4 KiB are consumed and they are over half the buffer */
    else if (x->off > BUF_COMPACT_MIN && x->off * 2 > x->len)
    {
        memmove(x->b, x->b + x->off, x->len - x->off);
        x->len -= x->off;
        x->off       = 0;
        x->b[x->len] = 0;
    }
}
int
tm_buf_get (tm_buf * x, void * p, size_t n)
{
    if (x->len - x->off < n)
        return -1;
    if (p)
        memcpy(p, x->b + x->off, n);
    tm_buf_consume(x, n);
    return 0;
}
int
tm_buf_get_be (tm_buf * x, uint64_t * v, int n)
{
    uint8_t t[8];
    if (tm_buf_get(x, t, n))
        return -1;
    uint64_t r = 0;
    for (int i = 0; i < n; i++)
        r = (r << 8) | t[i];
    *v = r;
    return 0;
}

static int
hexval (int c)
{
    if (c >= '0' && c <= '9')
        return c - '0';
    if (c >= 'a' && c <= 'f')
        return c - 'a' + 10;
    if (c >= 'A' && c <= 'F')
        return c - 'A' + 10;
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
        int a = hexval(hex[2 * i]), b = hexval(hex[2 * i + 1]);
        if (a < 0 || b < 0)
            return -1;
        out[i] = (uint8_t) ((a << 4) | b);
    }
    return (int) n;
}
char *
tm_hex_enc (const uint8_t * p, size_t n)
{
    static const char * d = "0123456789abcdef";
    char *              s = tm_malloc(2 * n + 1);
    if (!s)
        return NULL;
    for (size_t i = 0; i < n; i++)
    {
        s[2 * i]     = d[p[i] >> 4];
        s[2 * i + 1] = d[p[i] & 15];
    }
    s[2 * n] = 0;
    return s;
}

static const char b64c[] =
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
static int
b64v (int c)
{
    if (c >= 'A' && c <= 'Z')
        return c - 'A';
    if (c >= 'a' && c <= 'z')
        return c - 'a' + 26;
    if (c >= '0' && c <= '9')
        return c - '0' + 52;
    if (c == '+')
        return 62;
    if (c == '/')
        return 63;
    return -1;
}
char *
tm_b64_enc (const uint8_t * p, size_t n)
{
    size_t olen = 4 * ((n + 2) / 3); /* padded b64 length */
    char * s    = tm_malloc(olen + 1);
    if (!s)
        return NULL;
    size_t j = 0;
    for (size_t i = 0; i < n; i += 3)
    {
        uint32_t v   = (uint32_t) p[i] << 16;
        size_t   rem = n - i;
        if (rem > 1)
            v |= (uint32_t) p[i + 1] << 8;
        if (rem > 2)
            v |= p[i + 2];
        s[j++] = b64c[(v >> 18) & 63];
        s[j++] = b64c[(v >> 12) & 63];
        s[j++] = rem > 1 ? b64c[(v >> 6) & 63] : '=';
        s[j++] = rem > 2 ? b64c[v & 63] : '=';
    }
    s[j] = 0;
    return s;
}
int
tm_b64_dec (const char * s, size_t slen, tm_buf * out)
{
    int quad[4], nq = 0;
    for (size_t i = 0; i < slen; i++)
    {
        char c = s[i];
        if (c == '\n' || c == '\r' || c == ' ' || c == '\t')
            continue;
        if (c == '=')
            break; /* equals sign ends the payload */
        int v = b64v(c);
        if (v < 0)
            return -1;
        quad[nq++] = v;
        if (nq == 4)
        {
            if (tm_buf_putc(out, (uint8_t) ((quad[0] << 2) | (quad[1] >> 4))))
                return -1;
            if (tm_buf_putc(out,
                            (uint8_t) (((quad[1] & 15) << 4) | (quad[2] >> 2))))
                return -1;
            if (tm_buf_putc(out, (uint8_t) (((quad[2] & 3) << 6) | quad[3])))
                return -1;
            nq = 0;
        }
    }
    if (nq == 3)
    {
        if (tm_buf_putc(out, (uint8_t) ((quad[0] << 2) | (quad[1] >> 4))))
            return -1;
        if (tm_buf_putc(out,
                        (uint8_t) (((quad[1] & 15) << 4) | (quad[2] >> 2))))
            return -1;
    }
    else if (nq == 2)
    {
        if (tm_buf_putc(out, (uint8_t) ((quad[0] << 2) | (quad[1] >> 4))))
            return -1;
    }
    else if (nq == 1)
    {
        return -1; /* a lone 6-bit remnant: truncated */
    }
    return 0;
}
int
tm_b64_dec_wrapped (const char * s, size_t slen, tm_buf * out)
{
    return tm_b64_dec(s, slen, out);
}

int
tm_memeq (const void * a, const void * b, size_t n)
{
    const volatile uint8_t *x = a, *y = b;
    uint8_t                 diff = 0;
    for (size_t i = 0; i < n; i++)
        diff |= (uint8_t) (x[i] ^ y[i]);
    return diff == 0;
}

const void *
tm_memmem (const void * hay, size_t hl, const char * needle, size_t nl)
{
    if (nl > hl)
        return NULL;
    const uint8_t * h = hay;
    for (size_t i = 0; i + nl <= hl; i++)
        if (h[i] == (uint8_t) needle[0] && !memcmp(h + i, needle, nl))
            return h + i;
    return NULL;
}

int64_t
tm_now_ms (void)
{
    /* wall clock through the clock interface (ADR-013); C clock fallback
     * keeps seconds resolution when no backend is registered yet */
    if (tm_if && tm_if->clock)
        return tm_if->clock->wall_ms();
    return (int64_t) time(NULL) * 1000;
}
int64_t
tm_now_sec (void)
{
    return tm_now_ms() / 1000; /* same seam as tm_now_ms (ADR-013):
                                * protocol code never reads a raw OS clock */
}
int64_t
tm_mono_ms (void)
{
    if (tm_if && tm_if->clock)
        return tm_if->clock->now_ms();
    return (int64_t) clock() * 1000 / CLOCKS_PER_SEC; /* coarse, no backend */
}
void
tm_sleep_ms (int ms)
{
    if (ms <= 0)
        return;
    if (tm_if && tm_if->clock)
        tm_if->clock->sleep_ms(ms);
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
tm_line_len (const char * p, const char * end)
{
    /* bytes to the LF (excluding), or to end: netdoc line walker
     * (docs/torspec/spec/dir-spec/netdoc.md) */
    const char * nl = (const char *) memchr(p, '\n', (size_t) (end - p));
    return nl ? (size_t) (nl - p) : (size_t) (end - p);
}

const char *
tm_line_next (const char * p, const char * end, size_t * llen)
{
    *llen = tm_line_len(p, end);
    return (p + *llen < end) ? p + *llen + 1 : end;
}

int
tm_b64_exact (const char * s, size_t n, void * dst, size_t want)
{
    /* base64 into a fixed-size wire field: the decoded LENGTH is the gate,
     * matching the hand-rolled sites this helper replaced (a decode error
     * that still yielded exactly `want` bytes is accepted, as before). */
    tm_buf d;
    tm_buf_init(&d);
    (void) tm_b64_dec(s, n, &d);
    int ok = (d.len == want);
    if (ok)
        memcpy(dst, d.b, want);
    tm_buf_free(&d);
    return ok ? 0 : -1;
}

int
tm_netdoc_object (const char * doc, size_t dlen, size_t from, tm_buf * out,
                  size_t * obj_end)
{
    /* One PEM-style base64 OBJECT of a netdoc (or descriptor) block: the
     * lines between the -----BEGIN ...----- and -----END ...----- labels
     * carry it (docs/torspec/spec/dir-spec/netdoc.md; rend-spec uses the
     * same framing for key certificates). from = start offset; decoded
     * bytes append to out (caller owns init/free); *obj_end = offset just
     * past the END line. 0 = full pair consumed, -1 = no END (truncated). */
    const char *p = doc + from, *end = doc + dlen;
    int         seen = 0;
    while (p < end)
    {
        size_t       llen = tm_line_len(p, end);
        const char * next = (p + llen < end) ? p + llen + 1 : end;
        if (llen >= 11 && !strncmp(p, TOR_PEM_BEGIN " ", 11))
        {
            seen = 1;
            p    = next;
            continue;
        }
        if (seen && llen >= 9 && !strncmp(p, TOR_PEM_END " ", 9))
        {
            if (obj_end)
                *obj_end = (size_t) (next - doc);
            return 0;
        }
        if (seen)
            tm_b64_dec(p, llen, out);
        p = next;
    }
    return -1;
}

int
tm_pem_block (const uint8_t * doc, size_t dlen, const uint8_t * from,
              const char * label, const uint8_t ** raw, size_t * rawlen)
{
    /* The labeled armor pair of descriptor key-certificates: raw bytes of
     * the base64 payload between -----BEGIN label----- and
     * -----END label----- (begin and end name the same keyword:
     * docs/torspec/spec/dir-spec/netdoc.md:105-124). Unifies the
     * previously duplicated pem_object/pem_block of rend.c/rend_intro.c. */
    char           head[64];
    const uint8_t *end = doc + dlen, *s, *e, *p;
    if (from > end)
        return -1;
    snprintf(head, sizeof head, "-----BEGIN %s-----", label);
    p = (const uint8_t *) tm_memmem(from, (size_t) (end - from), head,
                                    strlen(head));
    if (!p)
        return -1;
    s = p + strlen(head);
    while (s < end && (*s == '\r' || *s == '\n'))
        s++;
    snprintf(head, sizeof head, "-----END %s-----", label);
    e = (const uint8_t *) tm_memmem(s, (size_t) (end - s), head, strlen(head));
    if (!e)
        return -1;
    *raw    = s;
    *rawlen = (size_t) (e - s);
    return 0;
}

const char *
tm_find_line (const char * doc, size_t doclen, const char * kw,
              size_t * linelen)
{
    size_t      klen = strlen(kw);
    const char *p = doc, *end = doc + doclen;
    while (p < end)
    {
        size_t       tl;
        const char * next = tm_line_next(p, end, &tl);
        tl                = (size_t) (next - p); /* INCLUDING the LF: the
                                                  * contract tm_find_line has
                                                  * always returned */
        /* keyword matches at line start, space-terminated:
           docs/torspec/spec/dir-spec/netdoc.md */
        if (tl >= klen && !memcmp(p, kw, klen) &&
            (tl == klen || p[klen] == ' ' || p[klen] == '\r' ||
             p[klen] == '\n'))
        {
            if (linelen)
                *linelen = tl;
            return p;
        }
        p = next;
    }
    return NULL;
}

int
tm_parse_portlist (const char * s, tm_port_range ** out, size_t * nout)
{
    size_t          cap = 8, n = 0;
    tm_port_range * r = tm_malloc(cap * sizeof *r);
    if (!r)
        return -1;
    const char * p = s;
    /* accepts non-NUL slices: CR/LF also delimit items */
    for (;;)
    {
        while (*p && (*p == ',' || *p == ' ' || *p == '\r' || *p == '\n'))
            p++;
        if (!*p)
            break;
        if (*p < '0' || *p > '9')
        {
            if (*p == '*')
            {
                p++;
                continue;
            } /* "*" = all ports, ignored */
            free(r);
            return -1;
        }
        char * endp;
        long   lo = strtol(p, &endp, 10);
        if (endp == p)
        {
            free(r);
            return -1;
        }
        long hi = lo;
        p       = endp;
        if (*p == '-')
        {
            p++;
            hi = strtol(p, &endp, 10);
            if (endp == p)
            {
                free(r);
                return -1;
            }
            p = endp;
        }
        if (n == cap)
        {
            cap *= 2;
            tm_port_range * nr = realloc(r, cap * sizeof *nr);
            if (!nr)
            {
                free(r);
                return -1;
            }
            r = nr;
        }
        r[n].lo = (uint16_t) lo;
        r[n].hi = (uint16_t) hi;
        n++;
        if (*p == 0)
            break;
        if (*p == '\n' || *p == '\r')
            break; /* end of line/slice */
    }
    *out  = r;
    *nout = n;
    return 0;
}
int
tm_portlist_allows (const tm_port_range * r, size_t n, uint16_t port)
{
    for (size_t i = 0; i < n; i++)
        if (port >= r[i].lo && port <= r[i].hi)
            return 1;
    return 0;
}

int
tm_parse_num (const char * s, size_t len, uint64_t lo, uint64_t hi,
              uint64_t * out)
{
    size_t   i = 0;
    size_t   d;
    uint64_t v = 0;
    while (i < len &&
           (s[i] == ' ' || s[i] == '\t' || s[i] == '\r' || s[i] == '\n'))
        i++;
    d = i;
    while (i < len && s[i] >= '0' && s[i] <= '9')
    {
        if (v > (UINT64_MAX - 9) / 10)
            return -1; /* decimal overflow: fail closed */
        v = v * 10u + (uint64_t) (s[i] - '0');
        i++;
    }
    if (i == d)
        return -1; /* no digits at all */
    while (i < len &&
           (s[i] == ' ' || s[i] == '\t' || s[i] == '\r' || s[i] == '\n'))
        i++;
    if (i != len)
        return -1; /* trailing garbage */
    if (v < lo || v > hi)
        return -1;
    *out = v;
    return 0;
}

/* civil -> epoch (UTC fields): pure C99 replacement for the nonstandard
 * timegm/_mkgmtime, so protocol code keeps the no-OS-clock discipline of
 * ADR-013 (days-from-civil algorithm, public domain) */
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
tm_timegm (const struct tm * t)
{
    return days_from_civil((int64_t) t->tm_year + 1900, t->tm_mon + 1,
                           t->tm_mday) *
               86400 +
           (int64_t) t->tm_hour * 3600 + (int64_t) t->tm_min * 60 +
           (int64_t) t->tm_sec;
}
