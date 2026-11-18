#include <stdlib.h>
#include <string.h>
#include <stdio.h>
#include <stdarg.h>
#include <ctype.h>
#include "tormin/util.h"
#include "tormin/proto.h"
#ifdef _WIN32
#include <winsock2.h>
#include <windows.h>
#else
#include <sys/time.h>
#endif

int tm_log_level = TM_LOG_N;
int tm_trace = 0;

void *tm_malloc(size_t n) {
    return malloc(n ? n : 1);
}
void *tm_calloc(size_t n) {
    return calloc(n ? n : 1, 1);
}
char *tm_strdup(const char *s) {
    size_t l = strlen(s);
    char *p = tm_malloc(l + 1);
    if (p) memcpy(p, s, l + 1);
    return p;
}

void tm_buf_init(tm_buf *x) {
    x->b = NULL;
    x->len = x->cap = x->off = 0;
}
void tm_buf_free(tm_buf *x) {
    free(x->b);
    tm_buf_init(x);
}

int tm_buf_reserve(tm_buf *x, size_t extra) {
    if (x->len + extra <= x->cap) return 0;
    size_t cap = x->cap ? x->cap * 2 : 256; /* grow geometrically */
    while (cap < x->len + extra)
        cap *= 2;
    uint8_t *nb = realloc(x->b, cap);
    if (!nb) return -1;
    x->b = nb;
    x->cap = cap;
    return 0;
}
int tm_buf_put(tm_buf *x, const void *p, size_t n) {
    if (tm_buf_reserve(x, n + 1)) return -1; /* +1: NUL sentinel */
    memcpy(x->b + x->len, p, n);
    x->len += n;
    x->b[x->len] = 0;
    return 0;
}
int tm_buf_putc(tm_buf *x, uint8_t c) {
    return tm_buf_put(x, &c, 1);
}
int tm_buf_put_be(tm_buf *x, uint64_t v, int n) {
    uint8_t t[8];
    for (int i = 0; i < n; i++)
        t[i] = (uint8_t)(v >> (8 * (n - 1 - i)));
    return tm_buf_put(x, t, n);
}
void tm_buf_consume(tm_buf *x, size_t n) {
    if (n > x->len - x->off) n = x->len - x->off;
    x->off += n;
    if (x->off == x->len) {
        x->off = x->len = 0;
        if (x->b) x->b[0] = 0;
    }
    /* compact when >4 KiB are consumed and they are over half the buffer */
    else if (x->off > BUF_COMPACT_MIN && x->off * 2 > x->len) {
        memmove(x->b, x->b + x->off, x->len - x->off);
        x->len -= x->off;
        x->off = 0;
        x->b[x->len] = 0;
    }
}
int tm_buf_get(tm_buf *x, void *p, size_t n) {
    if (x->len - x->off < n) return -1;
    if (p) memcpy(p, x->b + x->off, n);
    tm_buf_consume(x, n);
    return 0;
}
int tm_buf_get_be(tm_buf *x, uint64_t *v, int n) {
    uint8_t t[8];
    if (tm_buf_get(x, t, n)) return -1;
    uint64_t r = 0;
    for (int i = 0; i < n; i++)
        r = (r << 8) | t[i];
    *v = r;
    return 0;
}

static int hexval(int c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}
int tm_hex_dec(const char *hex, size_t hexlen, uint8_t *out, size_t outcap) {
    if (hexlen % 2) return -1;
    size_t n = hexlen / 2;
    if (n > outcap) return -1;
    for (size_t i = 0; i < n; i++) {
        int a = hexval(hex[2 * i]), b = hexval(hex[2 * i + 1]);
        if (a < 0 || b < 0) return -1;
        out[i] = (uint8_t)((a << 4) | b);
    }
    return (int)n;
}
char *tm_hex_enc(const uint8_t *p, size_t n) {
    static const char *d = "0123456789abcdef";
    char *s = tm_malloc(2 * n + 1);
    if (!s) return NULL;
    for (size_t i = 0; i < n; i++) {
        s[2 * i] = d[p[i] >> 4];
        s[2 * i + 1] = d[p[i] & 15];
    }
    s[2 * n] = 0;
    return s;
}

static const char b64c[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
static int b64v(int c) {
    if (c >= 'A' && c <= 'Z') return c - 'A';
    if (c >= 'a' && c <= 'z') return c - 'a' + 26;
    if (c >= '0' && c <= '9') return c - '0' + 52;
    if (c == '+') return 62;
    if (c == '/') return 63;
    return -1;
}
char *tm_b64_enc(const uint8_t *p, size_t n) {
    size_t olen = 4 * ((n + 2) / 3); /* padded b64 length */
    char *s = tm_malloc(olen + 1);
    if (!s) return NULL;
    size_t j = 0;
    for (size_t i = 0; i < n; i += 3) {
        uint32_t v = (uint32_t)p[i] << 16;
        size_t rem = n - i;
        if (rem > 1) v |= (uint32_t)p[i + 1] << 8;
        if (rem > 2) v |= p[i + 2];
        s[j++] = b64c[(v >> 18) & 63];
        s[j++] = b64c[(v >> 12) & 63];
        s[j++] = rem > 1 ? b64c[(v >> 6) & 63] : '=';
        s[j++] = rem > 2 ? b64c[v & 63] : '=';
    }
    s[j] = 0;
    return s;
}
int tm_b64_dec(const char *s, size_t slen, tm_buf *out) {
    int quad[4], nq = 0;
    for (size_t i = 0; i < slen; i++) {
        char c = s[i];
        if (c == '\n' || c == '\r' || c == ' ' || c == '\t') continue;
        if (c == '=') break; /* equals sign ends the payload */
        int v = b64v(c);
        if (v < 0) return -1;
        quad[nq++] = v;
        if (nq == 4) {
            if (tm_buf_putc(out, (uint8_t)((quad[0] << 2) | (quad[1] >> 4)))) return -1;
            if (tm_buf_putc(out, (uint8_t)(((quad[1] & 15) << 4) | (quad[2] >> 2)))) return -1;
            if (tm_buf_putc(out, (uint8_t)(((quad[2] & 3) << 6) | quad[3]))) return -1;
            nq = 0;
        }
    }
    if (nq == 3) {
        if (tm_buf_putc(out, (uint8_t)((quad[0] << 2) | (quad[1] >> 4)))) return -1;
        if (tm_buf_putc(out, (uint8_t)(((quad[1] & 15) << 4) | (quad[2] >> 2)))) return -1;
    } else if (nq == 2) {
        if (tm_buf_putc(out, (uint8_t)((quad[0] << 2) | (quad[1] >> 4)))) return -1;
    } else if (nq == 1) {
        return -1; /* a lone 6-bit remnant: truncated */
    }
    return 0;
}
int tm_b64_dec_wrapped(const char *s, size_t slen, tm_buf *out) {
    return tm_b64_dec(s, slen, out);
}

int tm_memeq(const void *a, const void *b, size_t n) {
    const volatile uint8_t *x = a, *y = b;
    uint8_t diff = 0;
    for (size_t i = 0; i < n; i++)
        diff |= (uint8_t)(x[i] ^ y[i]);
    return diff == 0;
}

const void *tm_memmem(const void *hay, size_t hl, const char *needle, size_t nl) {
    if (nl > hl) return NULL;
    const uint8_t *h = hay;
    for (size_t i = 0; i + nl <= hl; i++)
        if (h[i] == (uint8_t)needle[0] && !memcmp(h + i, needle, nl)) return h + i;
    return NULL;
}

int64_t tm_now_ms(void) {
#ifdef _WIN32
    FILETIME ft;
    ULARGE_INTEGER u;
    GetSystemTimeAsFileTime(&ft);
    u.LowPart = ft.dwLowDateTime;
    u.HighPart = ft.dwHighDateTime;
    /* FILETIME ticks (100 ns) since 1601-01-01 -> ms since Unix epoch */
    return (int64_t)((u.QuadPart - 116444736000000000ULL) / 10000);
#else
    struct timeval tv;
    gettimeofday(&tv, NULL);
    return (int64_t)tv.tv_sec * 1000 + tv.tv_usec / 1000;
#endif
}
int64_t tm_mono_ms(void) {
#ifdef _WIN32
    static LARGE_INTEGER freq;
    if (!freq.QuadPart) QueryPerformanceFrequency(&freq);
    LARGE_INTEGER t;
    QueryPerformanceCounter(&t);
    return (int64_t)(t.QuadPart * 1000 / freq.QuadPart);
#else
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (int64_t)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
#endif
}

void tm_log(int level, const char *fmt, ...) {
    if (level > tm_log_level) return;
    static const char *tag[] = {"ERROR", "WARN", "info", "debug"};
    fprintf(stderr, "[%s] ", tag[level & 3]);
    va_list ap;
    va_start(ap, fmt);
    vfprintf(stderr, fmt, ap);
    va_end(ap);
    fprintf(stderr, "\n");
}

const char *tm_find_line(const char *doc, size_t doclen, const char *kw, size_t *linelen) {
    size_t klen = strlen(kw);
    const char *p = doc, *end = doc + doclen;
    while (p < end) {
        const char *nl = memchr(p, '\n', (size_t)(end - p));
        size_t llen = nl ? (size_t)(nl - p + 1) : (size_t)(end - p);
        /* keyword matches at line start, space-terminated:
           docs/torspec/spec/dir-spec/netdoc.md */
        if (llen >= klen && !memcmp(p, kw, klen) &&
            (llen == klen || p[klen] == ' ' || p[klen] == '\r' || p[klen] == '\n')) {
            if (linelen) *linelen = llen;
            return p;
        }
        p += llen;
    }
    return NULL;
}

int tm_parse_portlist(const char *s, tm_port_range **out, size_t *nout) {
    size_t cap = 8, n = 0;
    tm_port_range *r = tm_malloc(cap * sizeof *r);
    if (!r) return -1;
    const char *p = s;
    /* accepts non-NUL slices: CR/LF also delimit items */
    for (;;) {
        while (*p && (*p == ',' || *p == ' ' || *p == '\r' || *p == '\n'))
            p++;
        if (!*p) break;
        if (*p < '0' || *p > '9') {
            if (*p == '*') {
                p++;
                continue;
            } /* "*" = all ports, ignored */
            free(r);
            return -1;
        }
        char *endp;
        long lo = strtol(p, &endp, 10);
        if (endp == p) {
            free(r);
            return -1;
        }
        long hi = lo;
        p = endp;
        if (*p == '-') {
            p++;
            hi = strtol(p, &endp, 10);
            if (endp == p) {
                free(r);
                return -1;
            }
            p = endp;
        }
        if (n == cap) {
            cap *= 2;
            tm_port_range *nr = realloc(r, cap * sizeof *nr);
            if (!nr) {
                free(r);
                return -1;
            }
            r = nr;
        }
        r[n].lo = (uint16_t)lo;
        r[n].hi = (uint16_t)hi;
        n++;
        if (*p == 0) break;
        if (*p == '\n' || *p == '\r') break; /* end of line/slice */
    }
    *out = r;
    *nout = n;
    return 0;
}
int tm_portlist_allows(const tm_port_range *r, size_t n, uint16_t port) {
    for (size_t i = 0; i < n; i++)
        if (port >= r[i].lo && port <= r[i].hi) return 1;
    return 0;
}
