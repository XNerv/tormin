#include <string.h>
#include <stdlib.h>
#include <stdio.h>
#include <time.h>
#include "consensus.h"
#include "../tor-spec/crypto.h"
#include "../common/proto.h"

#ifdef _WIN32
static time_t
timegm_win (struct tm * t)
{
    return _mkgmtime(t);
}
#define TM_TIMEGM timegm_win
#else
#define TM_TIMEGM timegm
#endif

static int
parse_netdoc_datetime (const char * s, int64_t * out)
{
    int Y, Mo, D, h, m, sec;
    if (sscanf(s, "%d-%d-%d %d:%d:%d", &Y, &Mo, &D, &h, &m, &sec) != 6)
        return -1;
    struct tm t;
    memset(&t, 0, sizeof t);
    t.tm_year = Y - 1900;
    t.tm_mon  = Mo - 1;
    t.tm_mday = D;
    t.tm_hour = h;
    t.tm_min  = m;
    t.tm_sec  = sec;
    *out      = (int64_t) TM_TIMEGM(&t);
    return 0;
}

void
tm_consensus_init (tm_consensus * c)
{
    memset(c, 0, sizeof *c);
}

void
tm_consensus_free (tm_consensus * c)
{
    if (c->r)
    {
        for (size_t i = 0; i < c->n; i++)
        {
            free(c->r[i].accept);
            free(c->r[i].reject);
        }
        free(c->r);
    }
    for (int i = 0; i < c->n_flags && i < TOR_ND_KNOWN_FLAGS_MAX; i++)
        free((void *) c->flag_names[i]);
    for (int i = 0; i < c->nsig; i++)
        free((void *) c->sigs[i].sig);
    memset(c, 0, sizeof *c);
}

/* "shared-rand-*-value" NUM_REVEALS SP VALUE: skip the reveal count, decode
 * the 256-bit value from base64
 * (docs/torspec/spec/dir-spec/consensus-formats.md:411-417). 0 on success. */
static int
parse_srv_value (const char * line, size_t llen, uint8_t out[32])
{
    tm_buf d;
    size_t i  = 0;
    int    rc = -1;
    while (i < llen && (line[i] == ' ' || line[i] == '\t'))
        i++;
    while (i < llen && line[i] >= '0' && line[i] <= '9')
        i++; /* NUM_REVEALS */
    while (i < llen && (line[i] == ' ' || line[i] == '\t'))
        i++;
    tm_buf_init(&d);
    if (i < llen && tm_b64_dec(line + i, llen - i, &d) == 0 && d.len == 32)
    {
        memcpy(out, d.b, 32);
        rc = 0;
    }
    tm_buf_free(&d);
    return rc;
}

static tm_cons_relay *
cur_relay (tm_consensus * c)
{
    return c->n ? &c->r[c->n - 1] : NULL;
}
static tm_cons_relay *
push_relay (tm_consensus * c)
{
    if (c->n >= TM_CONS_MAX_RELAYS)
        return NULL;
    if (c->n == c->cap)
    {
        size_t          ncap = c->cap ? c->cap * 2 : CONS_GROW_INIT;
        tm_cons_relay * nr   = tm_realloc(c->r, ncap * sizeof *nr);
        if (!nr)
            return NULL;
        memset(nr + c->cap, 0, (ncap - c->cap) * sizeof *nr);
        c->r   = nr;
        c->cap = ncap;
    }
    tm_cons_relay * r = &c->r[c->n++];
    memset(r, 0, sizeof *r);
    return r;
}

static int
flag_bit (tm_consensus * c, const char * name, size_t nlen)
{
    for (int i = 0; i < c->n_flags; i++)
        if (strlen(c->flag_names[i]) == nlen &&
            !strncmp(c->flag_names[i], name, nlen))
            return i;
    return -1;
}

int
tm_cons_flag (tm_consensus * c, const tm_cons_relay * r, const char * name)
{
    size_t i = 0;
    while (name[i])
        i++;
    int b = flag_bit(c, name, i);
    if (b < 0)
        return 0;
    return (r->flagbits >> b) & 1;
}

static void
split_flags (tm_consensus * c, const char * line, size_t llen)
{
    c->n_flags = 0;
    size_t p   = 0;
    while (p < llen && c->n_flags < TOR_ND_KNOWN_FLAGS_MAX)
    {
        while (p < llen &&
               (line[p] == ' ' || line[p] == '\r' || line[p] == '\n'))
            p++;
        size_t s = p;
        while (p < llen && line[p] != ' ' && line[p] != '\r' && line[p] != '\n')
            p++;
        if (p > s)
        {
            char * nm = tm_malloc(p - s + 1);
            if (!nm)
                break;
            memcpy(nm, line + s, p - s);
            nm[p - s]                   = 0;
            c->flag_names[c->n_flags++] = nm;
        }
    }
}

static int
consensus_parse_inner (tm_consensus * c, const char * doc, size_t len)
{
    tm_consensus_init(c);
    c->doc  = doc;
    c->dlen = len;
    size_t       linelen;
    const char * p;
    if (!(p = tm_find_line(doc, len, TOR_ND_VERSION, &linelen)))
        return -1;
    if (strncmp(p, TOR_ND_VERSION " 3", sizeof(TOR_ND_VERSION) + 1))
        return -1;
    if (!(p = tm_find_line(doc, len, TOR_ND_VOTE_STATUS, &linelen)))
        return -1;
    if (strncmp(p, TOR_ND_VOTE_STATUS " consensus",
                sizeof(TOR_ND_VOTE_STATUS) + 9))
        return -1;
    p = tm_find_line(doc, len, TOR_ND_CONSENSUS_METHOD, &linelen);
    if (p)
    {
        /* strict value parse: anything else is a malformed consensus */
        uint64_t m;
        if (linelen < sizeof TOR_ND_CONSENSUS_METHOD)
            return -1;
        if (tm_parse_num(p + sizeof TOR_ND_CONSENSUS_METHOD,
                         linelen - sizeof TOR_ND_CONSENSUS_METHOD, 0,
                         TOR_PORT_MAX, &m))
            return -1;
        c->method = (int) m;
    }
    if ((p = tm_find_line(doc, len, TOR_ND_VALID_AFTER, &linelen)))
        if (parse_netdoc_datetime(p + sizeof TOR_ND_VALID_AFTER,
                                  &c->valid_after))
            return -1;
    if ((p = tm_find_line(doc, len, TOR_ND_FRESH_UNTIL, &linelen)))
        parse_netdoc_datetime(p + sizeof TOR_ND_FRESH_UNTIL, &c->fresh_until);
    if ((p = tm_find_line(doc, len, TOR_ND_VALID_UNTIL, &linelen)))
        if (parse_netdoc_datetime(p + sizeof TOR_ND_VALID_UNTIL,
                                  &c->valid_until))
            return -1;
    /* shared random values, preamble items of a consensus
     * (docs/torspec/spec/dir-spec/consensus-formats.md:409-435). Fail-safe:
     * a missing or malformed line leaves has_sr_* at 0, and the onion-service
     * code then applies the SR-less client rule
     * (docs/torspec/spec/rend-spec/shared-random.md:22-38). */
    if ((p = tm_find_line(doc, len, TOR_ND_SR_CURRENT, &linelen)))
        c->has_sr_cur =
            parse_srv_value(p + sizeof TOR_ND_SR_CURRENT,
                            linelen - sizeof TOR_ND_SR_CURRENT, c->sr_cur)
                ? 0
                : 1;
    if ((p = tm_find_line(doc, len, TOR_ND_SR_PREVIOUS, &linelen)))
        c->has_sr_prev =
            parse_srv_value(p + sizeof TOR_ND_SR_PREVIOUS,
                            linelen - sizeof TOR_ND_SR_PREVIOUS, c->sr_prev)
                ? 0
                : 1;
    if (!(p = tm_find_line(doc, len, TOR_ND_KNOWN_FLAGS, &linelen)))
        return -1;
    if (linelen < sizeof TOR_ND_KNOWN_FLAGS)
        return -1; /* bare kw: no payload */
    split_flags(c, p + sizeof TOR_ND_KNOWN_FLAGS,
                linelen - sizeof TOR_ND_KNOWN_FLAGS);
    /* relays: walk the r/ lines */
    const char *q = doc, *end = doc + len;
    while (q < end)
    {
        const char * nl = memchr(q, '\n', (size_t) (end - q));
        size_t       ll = nl ? (size_t) (nl - q) : (size_t) (end - q);
        if (ll >= 2 && q[0] == 'r' && q[1] == ' ')
        {
            /* r-line (consensus-method 27+): r Name IDb64(27) YYYY-MM-DD
               HH:MM:SS Address ORPort DirPort [V6ORPort [V6DirPort]];
               method>=28 moved IPv6 to the a-line, so the optional V6
               fields are parsed-then-ignored here.
               docs/torspec/spec/dir-spec/consensus-formats.md#item:r */
            char   line[160];
            size_t lcp = ll < sizeof line - 1 ? ll : sizeof line - 1;
            memcpy(line, q, lcp);
            line[lcp] = 0; /* sscanf class includes \n: parse a line copy */
            char name[24], idb64[64], d1[16], d2[16], ip[64];
            int  orp = 0, dirp = 0;
            int  got = sscanf(line + 2, "%23s %63s %15s %15s %63s %d %d", name,
                              idb64, d1, d2, ip, &orp, &dirp);
            if (got >= 6)
            {
                tm_cons_relay * r = push_relay(c);
                if (!r)
                    break;
                strncpy(r->nick, name, sizeof r->nick - 1);
                tm_buf d;
                tm_buf_init(&d);
                tm_b64_dec(idb64, strlen(idb64), &d);
                int okd = (d.len == TM_SHA1_LEN);
                if (okd)
                    memcpy(r->digest, d.b, TM_SHA1_LEN);
                tm_buf_free(&d);
                if (!okd)
                {
                    c->n--;
                    break;
                }
                strncpy(r->address, ip, sizeof r->address - 1);
                r->orport = (uint16_t) orp;
                /* the DirPort column decides whether a descriptor can be
                 * fetched over HTTP from this relay at all
                 * (docs/torspec/spec/dir-spec/consensus-formats.md:666-698) */
                r->dirport = (uint16_t) dirp;
            }
        }
        else if (ll >= 2 && q[0] == 's' && q[1] == ' ')
        {
            tm_cons_relay * r = cur_relay(c);
            if (r)
            {
                size_t i = 2;
                while (i < ll)
                {
                    while (i < ll && (q[i] == ' ' || q[i] == '\r'))
                        i++;
                    size_t s = i;
                    while (i < ll && q[i] != ' ' && q[i] != '\r' &&
                           q[i] != '\n')
                        i++;
                    if (i > s)
                    {
                        int b = flag_bit(c, q + s, i - s);
                        if (b >= 0)
                            r->flagbits |= 1ull << b;
                    }
                }
            }
        }
        else if (ll >= 3 && q[0] == 'p' && q[1] == 'r' && q[2] == ' ')
        {
            /* pr line: subprotocol capabilities of this relay
               (docs/torspec/spec/dir-spec/consensus-formats.md:846-855). We
               only need the HSDir capability: v3 descriptors may only be
               published to and fetched from servers advertising HSDir=2
               (docs/torspec/spec/rend-spec/hsdesc.md:5-8,
               docs/torspec/spec/tor-spec/subprotocol-versioning.md:47). Ranges
               such as HSDir=1-2 advertise every value in the range, so the
               upper bound is what we keep. */
            tm_cons_relay * r = cur_relay(c);
            const char *    t =
                r ? (const char *) tm_memmem(q, ll, "HSDir=", 6) : NULL;
            if (t)
            {
                long         v = strtol(t + 6, NULL, 10);
                const char * u = t + 6;
                while (*u && *u >= '0' && *u <= '9')
                    u++;
                if (*u == '-')
                    v = strtol(u + 1, NULL, 10); /* upper bound of a range */
                if (v > 0 && v < 256)
                    r->hsdir_proto = (uint8_t) v;
            }
        }
        else if (ll >= 2 && q[0] == 'w' && q[1] == ' ')
        {
            tm_cons_relay * r  = cur_relay(c);
            const char *    bw = (const char *) tm_memmem(
                q, ll, TOR_ND_BANDWIDTH, sizeof(TOR_ND_BANDWIDTH) - 1);
            if (r && bw)
            {
                const char * val =
                    bw + sizeof(TOR_ND_BANDWIDTH) - 1; /* after "Bandwidth=" */
                unsigned long long v    = strtoull(val, NULL, 10);
                const char *       unit = val;
                while (*unit && *unit >= '0' && *unit <= '9')
                    unit++;
                if (*unit == 'G')
                    v *= 1000000;
                else if (*unit == 'M')
                    v *= 1000;
                r->bw = v;
            }
        }
        else if (ll >= 2 && q[0] == 'm' && q[1] == ' ')
        {
            tm_cons_relay * r = cur_relay(c);
            if (r)
            {
                size_t s = 2, e = s;
                while (e < ll && q[e] != ' ' && q[e] != '\r')
                    e++;
                tm_buf d;
                tm_buf_init(&d);
                tm_b64_dec(q + s, e - s, &d);
                /* m = unpadded base64 SHA256 of the microdescriptor:
                   docs/torspec/spec/dir-spec/computing-consensus.md#item:md:m
                 */
                if (d.len == TM_SHA256_LEN)
                    memcpy(r->mdigest, d.b, TM_SHA256_LEN);
                else if (d.len == TM_SHA1_LEN)
                { /* legacy sha1 m-line: unsupported */
                }
                tm_buf_free(&d);
            }
        }
        else if (ll >= 4 && q[0] == 'i' && q[1] == 'd' && q[2] == ' ' &&
                 q[3] == 'e')
        {
            /* id ed25519 b64 */
            tm_cons_relay * r = cur_relay(c);
            if (r)
            {
                /* id line:
                 * docs/torspec/spec/dir-spec/consensus-formats.md#item:id */
                size_t s = 11, e = s; /* "id ed25519 " = 11-char prefix */
                while (e < ll && q[e] != ' ' && q[e] != '\r' && q[e] != '\n')
                    e++;
                tm_buf d;
                tm_buf_init(&d);
                tm_b64_dec(q + s, e - s, &d);
                if (d.len == TM_ED_PUB_LEN)
                {
                    memcpy(r->ed_pub, d.b, TM_ED_PUB_LEN);
                    r->has_ed = 1;
                }
                tm_buf_free(&d);
            }
        }
        else if (ll >= 2 && q[0] == 'p' && q[1] == ' ' && ll > 9 &&
                 !strncmp(q, TOR_MD_P_ACCEPT, 8) /* full-descriptor form */)
        {
            tm_cons_relay * r = cur_relay(c);
            if (r)
            {
                tm_port_range * prs;
                size_t          np;
                int             prc = tm_parse_portlist(q + 9, &prs, &np);
                if (!prc)
                {
                    if (np)
                    {
                        tm_port_range * tmp = tm_realloc(
                            r->accept, (r->n_accept + np) * sizeof *r->accept);
                        if (!tmp)
                        {
                            free(prs);
                            return -1; /* OOM: dropping the policy line is
                                          fail-open */
                        }
                        r->accept = tmp;
                        memcpy(r->accept + r->n_accept, prs, np * sizeof *prs);
                        r->n_accept += np;
                    }
                    free(prs);
                }
            }
        }
        else if (ll >= 2 && q[0] == 'p' && q[1] == ' ' && ll > 9 &&
                 !strncmp(q, TOR_MD_P_REJECT, 8))
        {
            tm_cons_relay * r = cur_relay(c);
            if (r)
            {
                tm_port_range * prs;
                size_t          np;
                if (!tm_parse_portlist(q + 9, &prs, &np))
                {
                    if (np)
                    {
                        tm_port_range * tmp = tm_realloc(
                            r->reject, (r->n_reject + np) * sizeof *r->reject);
                        if (!tmp)
                        {
                            free(prs);
                            return -1; /* OOM: dropping the policy line is
                                          fail-open */
                        }
                        r->reject = tmp;
                        memcpy(r->reject + r->n_reject, prs, np * sizeof *prs);
                        r->n_reject += np;
                    }
                    free(prs);
                }
            }
        }
        else if (ll >= sizeof TOR_ND_SIGNATURE && q[0] == 'd' &&
                 !strncmp(q, TOR_ND_SIGNATURE, sizeof(TOR_ND_SIGNATURE) - 1))
        {
            if (c->nsig < TOR_ND_SIGNATURES_MAX)
            {
                /* document hash: everything up to the FIRST occurrence of
                   the keyword "directory-signature" plus one space
                   docs/torspec/spec/dir-spec/consensus-formats.md#item:directory-signature
                 */
                if (c->signed_prefix_len == 0)
                    c->signed_prefix_len =
                        (size_t) (q - doc) +
                        sizeof TOR_ND_SIGNATURE; /* kw + 1 space */
                int    sha256 = 0;
                size_t t1 = sizeof TOR_ND_SIGNATURE, te = t1; /* after kw+SP */
                while (te < ll && q[te] != ' ')
                    te++;
                size_t s2;
                if (te - t1 == 6 && !strncmp(q + t1, TOR_ND_ALG_SHA256,
                                             sizeof(TOR_ND_ALG_SHA256) - 1))
                {
                    sha256 = 1;
                    s2     = te + 1;
                }
                else
                    s2 = t1;
                size_t i = s2;
                while (i < ll && q[i] != ' ' && q[i] != '\r')
                    i++;
                char   hx[64] = {0};
                size_t hlen   = i - s2;
                if (hlen > 40)
                    hlen = 40; /* 40-hex fp */
                memcpy(hx, q + s2, hlen);
                if (tm_hex_dec(hx, 40, c->sigs[c->nsig].identity,
                               TM_SHA1_LEN) != TM_SHA1_LEN)
                {
                    return -1;
                }
                s2 = ++i;
                while (i < ll && q[i] != ' ' && q[i] != '\r')
                    i++;
                memset(hx, 0, sizeof hx);
                hlen = i - s2;
                if (hlen > 40)
                    hlen = 40;
                memcpy(hx, q + s2, hlen);
                if (tm_hex_dec(hx, 40, c->sigs[c->nsig].signing, TM_SHA1_LEN) !=
                    TM_SHA1_LEN)
                    return -1;
                c->sigs[c->nsig].sha256 = sha256;
                /* the SIGNATURE object lives on the following lines
                   (netdoc Object: docs/torspec/spec/dir-spec/netdoc.md) */
                const char * cp   = q + ll + 1;
                int          seen = 0;
                tm_buf       sig;
                tm_buf_init(&sig);
                while (cp < end)
                {
                    const char * cnl = memchr(cp, '\n', (size_t) (end - cp));
                    size_t cl = cnl ? (size_t) (cnl - cp) : (size_t) (end - cp);
                    if (cl >= 11 && !strncmp(cp, TOR_PEM_BEGIN " ", 11))
                    {
                        seen = 1;
                        cp += cl + 1;
                        continue;
                    }
                    if (seen && cl >= 9 && !strncmp(cp, TOR_PEM_END " ", 9))
                    {
                        cp += cl + 1;
                        break;
                    }
                    if (seen)
                        tm_b64_dec(cp, cl, &sig);
                    cp += cl + 1;
                }
                c->sigs[c->nsig].sig =
                    tm_malloc((size_t) (sig.len ? sig.len : 1));
                memcpy((void *) c->sigs[c->nsig].sig, sig.b, sig.len);
                c->sigs[c->nsig].sig_len = sig.len;
                tm_buf_free(&sig);
                c->nsig++;
                q = cp;
                continue;
            }
        }
        q += ll + 1;
    }
    /* cache exit-policy 80/443 */
    for (size_t i = 0; i < c->n; i++)
    {
        tm_cons_relay * r = &c->r[i];
        /* "exitsite" proxy policy: plain HTTP + HTTPS permitted */
        r->is_exitsit = tm_exit_allows(r, 80) && tm_exit_allows(r, 443);
    }
    return 0;
}

int
tm_exit_allows (const tm_cons_relay * r, uint16_t port)
{
    /* p-line policy: any match in reject denies, otherwise an accept
       entry must cover the port (aggregated order approximation)
       docs/torspec/spec/dir-spec/computing-microdescriptors.md#item:p */
    if (r->n_reject && tm_portlist_allows(r->reject, r->n_reject, port))
        return 0;
    if (r->n_accept)
        return tm_portlist_allows(r->accept, r->n_accept, port);
    return 0;
}

int
tm_consensus_parse (tm_consensus * c, const char * doc, size_t len)
{
    int rc = consensus_parse_inner(c, doc, len);
    if (rc)
        tm_consensus_free(c); /* contract: failure self-cleans partial state */
    return rc;
}

tm_cons_relay *
tm_consensus_find_ed (tm_consensus * c, const uint8_t ed[32])
{
    for (size_t i = 0; i < c->n; i++)
        if (c->r[i].has_ed && !memcmp(c->r[i].ed_pub, ed, 32))
            return &c->r[i];
    return NULL;
}

int
tm_consensus_verify (tm_consensus * c, const tm_authkeys * keys)
{
    if (!c->signed_prefix_len)
        return -1;
    int good = 0;
    for (int i = 0; i < c->nsig; i++)
    {
        int ki = tm_authkeys_find(keys, c->sigs[i].identity);
        if (ki < 0)
            continue;
        const tm_authkey * k = &keys->keys[ki];
        if (memcmp(k->sign_digest, c->sigs[i].signing, 20))
            continue;
        /* PKCS1 signature (sha1 or sha256) over the signed prefix
           docs/torspec/spec/dir-spec/netdoc.md#signing */
        int ok =
            c->sigs[i].sha256
                ? tm_rsa_p1_sha256_verify(k->sign_der.b, k->sign_der.len,
                                          c->doc, c->signed_prefix_len,
                                          c->sigs[i].sig, c->sigs[i].sig_len)
                : tm_rsa_p1_sha1_verify(k->sign_der.b, k->sign_der.len, c->doc,
                                        c->signed_prefix_len, c->sigs[i].sig,
                                        c->sigs[i].sig_len);
        if (!ok)
            good++;
    }
    return good;
}
