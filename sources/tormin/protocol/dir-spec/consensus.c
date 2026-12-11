/* tormin - consensus documents: netdoc parse of the r line,
 * directory-flags, shared-random values and the relay table with
 * microdigest bindings, plus detached-signature quorum verification.
 * Normative home (read-only torspec clone; module map: docs/spec-map.md):
 *   docs/torspec/spec/dir-spec/consensus-formats.md
 *   docs/torspec/spec/dir-spec/netdoc.md
 * Decision: docs/decisions/ADR-004-raw-digest-signatures.md.
 */
#include <string.h>
#include <stdlib.h>
#include <stdio.h>
#include <time.h>
#include "consensus.h"
#include "../tor-spec/crypto.h"
#include "../common/proto.h"
#include "../common/util.h" /* tm_timegm: C99 civil->epoch, no OS clock calls */

/* netdoc "YYYY-MM-DD hh:mm:ss" datetime text -> epoch (UTC):
 * line in: timestamp substring of a preamble item; out out: unix UTC
 * seconds. Returns 0 on a full 6-field parse, -1 otherwise
 * (docs/torspec/spec/dir-spec/consensus-formats.md) */
static int
parse_netdoc_datetime (const char * line, int64_t * out)
{
    int Y, Mo, D, h, m, sec;
    if (sscanf(line, "%d-%d-%d %d:%d:%d", &Y, &Mo, &D, &h, &m, &sec) != 6)
        return -1;
    struct tm t;
    memset(&t, 0, sizeof t);
    t.tm_year = Y - 1900;
    t.tm_mon  = Mo - 1;
    t.tm_mday = D;
    t.tm_hour = h;
    t.tm_min  = m;
    t.tm_sec  = sec;
    *out      = tm_timegm(&t);
    return 0;
}

void
tm_consensus_init (tm_consensus * cons)
{
    memset(cons, 0, sizeof *cons);
}

void
tm_consensus_free (tm_consensus * cons)
{
    if (cons->r)
    {
        for (size_t i = 0; i < cons->n; i++)
        {
            free(cons->r[i].accept);
            free(cons->r[i].reject);
        }
        free(cons->r);
    }
    for (int i = 0; i < cons->n_flags && i < TOR_ND_KNOWN_FLAGS_MAX; i++)
        free((void *) cons->flag_names[i]);
    for (int i = 0; i < cons->nsig; i++)
        free((void *) cons->sigs[i].sig);
    memset(cons, 0, sizeof *cons);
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

/* relay currently accumulating r/-s/-line items (cons->n - 1), or NULL */
static tm_cons_relay *
cur_relay (tm_consensus * cons)
{
    return cons->n ? &cons->r[cons->n - 1] : NULL;
}
/* append a zeroed relay row (growth CONS_GROW_INIT then doubling, cap
 * TM_CONS_MAX_RELAYS); cons in/out; returns the new row or NULL */
static tm_cons_relay *
push_relay (tm_consensus * cons)
{
    if (cons->n >= TM_CONS_MAX_RELAYS)
        return NULL;
    if (cons->n == cons->cap)
    {
        size_t          ncap = cons->cap ? cons->cap * 2 : CONS_GROW_INIT;
        tm_cons_relay * nr   = tm_realloc(cons->r, ncap * sizeof *nr);
        if (!nr)
            return NULL;
        memset(nr + cons->cap, 0, (ncap - cons->cap) * sizeof *nr);
        cons->r   = nr;
        cons->cap = ncap;
    }
    tm_cons_relay * r = &cons->r[cons->n++];
    memset(r, 0, sizeof *r);
    return r;
}

/* positional bit of a flag name in the known-flags line: name in: flag
 * spelling, nlen in: its length (no NUL needed). Returns index or -1 */
static int
flag_bit (tm_consensus * cons, const char * name, size_t nlen)
{
    for (int i = 0; i < cons->n_flags; i++)
        if (strlen(cons->flag_names[i]) == nlen &&
            !strncmp(cons->flag_names[i], name, nlen))
            return i;
    return -1;
}

int
tm_cons_flag (tm_consensus * cons, const tm_cons_relay * relay,
              const char * name)
{
    size_t i = 0;
    while (name[i])
        i++;
    int b = flag_bit(cons, name, i);
    if (b < 0)
        return 0;
    return (relay->flagbits >> b) & 1;
}

/* split the known-flags payload into cons->flag_names (heap, freed by
 * tm_consensus_free): line in: flag list text, llen in: its length */
static void
split_flags (tm_consensus * cons, const char * line, size_t llen)
{
    cons->n_flags = 0;
    size_t pos    = 0;
    while (pos < llen && cons->n_flags < TOR_ND_KNOWN_FLAGS_MAX)
    {
        while (pos < llen &&
               (line[pos] == ' ' || line[pos] == '\r' || line[pos] == '\n'))
            pos++;
        size_t s = pos;
        while (pos < llen && line[pos] != ' ' && line[pos] != '\r' &&
               line[pos] != '\n')
            pos++;
        if (pos > s)
        {
            char * nm = tm_malloc(pos - s + 1);
            if (!nm)
                break;
            memcpy(nm, line + s, pos - s);
            nm[pos - s]                       = 0;
            cons->flag_names[cons->n_flags++] = nm;
        }
    }
}

/* line-walk parse of a netdoc consensus into cons (out: filled table;
 * doc/len in: document bytes, referenced while cons lives). Full
 * contract in consensus.h; on -1 the caller self-cleans.
 * docs/torspec/spec/dir-spec/consensus-formats.md, netdoc.md */
static int
consensus_parse_inner (tm_consensus * cons, const char * doc, size_t len)
{
    tm_consensus_init(cons);
    cons->doc  = doc;
    cons->dlen = len;
    size_t       linelen;
    const char * pos;
    if (!(pos = tm_find_line(doc, len, TOR_ND_VERSION, &linelen)))
        return -1;
    if (strncmp(pos, TOR_ND_VERSION " 3", sizeof(TOR_ND_VERSION) + 1))
        return -1;
    if (!(pos = tm_find_line(doc, len, TOR_ND_VOTE_STATUS, &linelen)))
        return -1;
    if (strncmp(pos, TOR_ND_VOTE_STATUS " consensus",
                sizeof(TOR_ND_VOTE_STATUS) + 9))
        return -1;
    pos = tm_find_line(doc, len, TOR_ND_CONSENSUS_METHOD, &linelen);
    if (pos)
    {
        /* strict value parse: anything else is a malformed consensus */
        uint64_t m;
        if (linelen < sizeof TOR_ND_CONSENSUS_METHOD)
            return -1;
        if (tm_parse_num(pos + sizeof TOR_ND_CONSENSUS_METHOD,
                         linelen - sizeof TOR_ND_CONSENSUS_METHOD, 0,
                         TOR_PORT_MAX, &m))
            return -1;
        cons->method = (int) m;
    }
    if ((pos = tm_find_line(doc, len, TOR_ND_VALID_AFTER, &linelen)))
        if (parse_netdoc_datetime(pos + sizeof TOR_ND_VALID_AFTER,
                                  &cons->valid_after))
            return -1;
    if ((pos = tm_find_line(doc, len, TOR_ND_FRESH_UNTIL, &linelen)))
        parse_netdoc_datetime(pos + sizeof TOR_ND_FRESH_UNTIL,
                              &cons->fresh_until);
    if ((pos = tm_find_line(doc, len, TOR_ND_VALID_UNTIL, &linelen)))
        if (parse_netdoc_datetime(pos + sizeof TOR_ND_VALID_UNTIL,
                                  &cons->valid_until))
            return -1;
    /* shared random values, preamble items of a consensus
     * (docs/torspec/spec/dir-spec/consensus-formats.md:409-435). Fail-safe:
     * a missing or malformed line leaves has_sr_* at 0, and the onion-service
     * code then applies the SR-less client rule
     * (docs/torspec/spec/rend-spec/shared-random.md:22-38). */
    if ((pos = tm_find_line(doc, len, TOR_ND_SR_CURRENT, &linelen)))
        cons->has_sr_cur =
            parse_srv_value(pos + sizeof TOR_ND_SR_CURRENT,
                            linelen - sizeof TOR_ND_SR_CURRENT, cons->sr_cur)
                ? 0
                : 1;
    if ((pos = tm_find_line(doc, len, TOR_ND_SR_PREVIOUS, &linelen)))
        cons->has_sr_prev =
            parse_srv_value(pos + sizeof TOR_ND_SR_PREVIOUS,
                            linelen - sizeof TOR_ND_SR_PREVIOUS, cons->sr_prev)
                ? 0
                : 1;
    if (!(pos = tm_find_line(doc, len, TOR_ND_KNOWN_FLAGS, &linelen)))
        return -1;
    if (linelen < sizeof TOR_ND_KNOWN_FLAGS)
        return -1; /* bare kw: no payload */
    split_flags(cons, pos + sizeof TOR_ND_KNOWN_FLAGS,
                linelen - sizeof TOR_ND_KNOWN_FLAGS);
    /* relays: walk the r/ lines */
    const char *line = doc, *end = doc + len;
    while (line < end)
    {
        size_t ll = tm_line_len(line, end);
        if (ll >= 2 && line[0] == 'r' && line[1] == ' ')
        {
            /* r-line (consensus-method 27+): r Name IDb64(27) YYYY-MM-DD
               HH:MM:SS Address ORPort DirPort [V6ORPort [V6DirPort]];
               method>=28 moved IPv6 to the a-line, so the optional V6
               fields are parsed-then-ignored here.
               docs/torspec/spec/dir-spec/consensus-formats.md#item:r */
            char   lbuf[160];
            size_t lcp = ll < sizeof lbuf - 1 ? ll : sizeof lbuf - 1;
            memcpy(lbuf, line, lcp);
            lbuf[lcp] = 0; /* sscanf class includes \n: parse a line copy */
            char name[24], idb64[64], d1[16], d2[16], ip[64];
            int  orp = 0, dirp = 0;
            int  got = sscanf(lbuf + 2, "%23s %63s %15s %15s %63s %d %d", name,
                              idb64, d1, d2, ip, &orp, &dirp);
            if (got >= 6)
            {
                tm_cons_relay * r = push_relay(cons);
                if (!r)
                    break;
                strncpy(r->nick, name, sizeof r->nick - 1);
                int okd = (tm_b64_exact(idb64, strlen(idb64), r->digest,
                                        TM_SHA1_LEN) == 0);
                if (!okd)
                {
                    cons->n--;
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
        else if (ll >= 2 && line[0] == 's' && line[1] == ' ')
        {
            tm_cons_relay * r = cur_relay(cons);
            if (r)
            {
                size_t i = 2;
                while (i < ll)
                {
                    while (i < ll && (line[i] == ' ' || line[i] == '\r'))
                        i++;
                    size_t s = i;
                    while (i < ll && line[i] != ' ' && line[i] != '\r' &&
                           line[i] != '\n')
                        i++;
                    if (i > s)
                    {
                        int b = flag_bit(cons, line + s, i - s);
                        if (b >= 0)
                            r->flagbits |= 1ull << b;
                    }
                }
            }
        }
        else if (ll >= 3 && line[0] == 'p' && line[1] == 'r' && line[2] == ' ')
        {
            /* pr line: subprotocol capabilities of this relay
               (docs/torspec/spec/dir-spec/consensus-formats.md:846-855). We
               only need the HSDir capability: v3 descriptors may only be
               published to and fetched from servers advertising HSDir=2
               (docs/torspec/spec/rend-spec/hsdesc.md:5-8,
               docs/torspec/spec/tor-spec/subprotocol-versioning.md:47). Ranges
               such as HSDir=1-2 advertise every value in the range, so the
               upper bound is what we keep. */
            tm_cons_relay * r = cur_relay(cons);
            const char *    t =
                r ? (const char *) tm_memmem(line, ll, "HSDir=", 6) : NULL;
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
        else if (ll >= 2 && line[0] == 'w' && line[1] == ' ')
        {
            tm_cons_relay * r  = cur_relay(cons);
            const char *    bw = (const char *) tm_memmem(
                line, ll, TOR_ND_BANDWIDTH, sizeof(TOR_ND_BANDWIDTH) - 1);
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
        else if (ll >= 2 && line[0] == 'm' && line[1] == ' ')
        {
            tm_cons_relay * r = cur_relay(cons);
            if (r)
            {
                size_t s = 2, e = s;
                while (e < ll && line[e] != ' ' && line[e] != '\r')
                    e++;
                /* m = unpadded base64 SHA256 of the microdescriptor:
                   docs/torspec/spec/dir-spec/computing-consensus.md#item:md:m
                   (a legacy SHA1-length m line decodes to 20 bytes and is
                   left unsupported, exactly as the old hand-rolled form) */
                (void) tm_b64_exact(line + s, e - s, r->mdigest, TM_SHA256_LEN);
            }
        }
        else if (ll >= 4 && line[0] == 'i' && line[1] == 'd' &&
                 line[2] == ' ' && line[3] == 'e')
        {
            /* id ed25519 b64 */
            tm_cons_relay * r = cur_relay(cons);
            if (r)
            {
                /* id line:
                 * docs/torspec/spec/dir-spec/consensus-formats.md#item:id */
                size_t s = 11, e = s; /* "id ed25519 " = 11-char prefix */
                while (e < ll && line[e] != ' ' && line[e] != '\r' &&
                       line[e] != '\n')
                    e++;
                if (tm_b64_exact(line + s, e - s, r->ed_pub, TM_ED_PUB_LEN) ==
                    0)
                    r->has_ed = 1;
            }
        }
        else if (ll >= 2 && line[0] == 'p' && line[1] == ' ' && ll > 9 &&
                 !strncmp(line, TOR_MD_P_ACCEPT, 8) /* full-descriptor form */)
        {
            tm_cons_relay * r = cur_relay(cons);
            if (r)
            {
                tm_port_range * prs;
                size_t          np;
                int             prc = tm_parse_portlist(line + 9, &prs, &np);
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
        else if (ll >= 2 && line[0] == 'p' && line[1] == ' ' && ll > 9 &&
                 !strncmp(line, TOR_MD_P_REJECT, 8))
        {
            tm_cons_relay * r = cur_relay(cons);
            if (r)
            {
                tm_port_range * prs;
                size_t          np;
                if (!tm_parse_portlist(line + 9, &prs, &np))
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
        else if (ll >= sizeof TOR_ND_SIGNATURE && line[0] == 'd' &&
                 !strncmp(line, TOR_ND_SIGNATURE, sizeof(TOR_ND_SIGNATURE) - 1))
        {
            if (cons->nsig < TOR_ND_SIGNATURES_MAX)
            {
                /* document hash: everything up to the FIRST occurrence of
                   the keyword "directory-signature" plus one space
                   docs/torspec/spec/dir-spec/consensus-formats.md#item:directory-signature
                 */
                if (cons->signed_prefix_len == 0)
                    cons->signed_prefix_len =
                        (size_t) (line - doc) +
                        sizeof TOR_ND_SIGNATURE; /* kw + 1 space */
                int    sha256 = 0;
                size_t t1 = sizeof TOR_ND_SIGNATURE, te = t1; /* after kw+SP */
                while (te < ll && line[te] != ' ')
                    te++;
                size_t s2;
                if (te - t1 == 6 && !strncmp(line + t1, TOR_ND_ALG_SHA256,
                                             sizeof(TOR_ND_ALG_SHA256) - 1))
                {
                    sha256 = 1;
                    s2     = te + 1;
                }
                else
                    s2 = t1;
                size_t i = s2;
                while (i < ll && line[i] != ' ' && line[i] != '\r')
                    i++;
                char   hx[64] = {0};
                size_t hlen   = i - s2;
                if (hlen > 40)
                    hlen = 40; /* 40-hex fp */
                memcpy(hx, line + s2, hlen);
                if (tm_hex_dec(hx, 40, cons->sigs[cons->nsig].identity,
                               TM_SHA1_LEN) != TM_SHA1_LEN)
                {
                    return -1;
                }
                s2 = ++i;
                while (i < ll && line[i] != ' ' && line[i] != '\r')
                    i++;
                memset(hx, 0, sizeof hx);
                hlen = i - s2;
                if (hlen > 40)
                    hlen = 40;
                memcpy(hx, line + s2, hlen);
                if (tm_hex_dec(hx, 40, cons->sigs[cons->nsig].signing,
                               TM_SHA1_LEN) != TM_SHA1_LEN)
                    return -1;
                cons->sigs[cons->nsig].sha256 = sha256;
                /* the SIGNATURE object lives on the following lines
                   (netdoc Object: docs/torspec/spec/dir-spec/netdoc.md) */
                const char * cp = line + ll + 1;
                tm_buf       sig;
                size_t       obj_end = 0;
                tm_buf_init(&sig);
                /* the SIGNATURE object lives on the following armor lines
                   (netdoc Object: docs/torspec/spec/dir-spec/netdoc.md); a
                   missing END walks to the buffer end, as before */
                if (tm_netdoc_object(doc, len, (size_t) (cp - doc), &sig,
                                     &obj_end) == 0)
                    cp = doc + obj_end;
                else
                    cp = end;
                cons->sigs[cons->nsig].sig =
                    tm_malloc((size_t) (sig.len ? sig.len : 1));
                memcpy((void *) cons->sigs[cons->nsig].sig, sig.b, sig.len);
                cons->sigs[cons->nsig].sig_len = sig.len;
                tm_buf_free(&sig);
                cons->nsig++;
                line = cp;
                continue;
            }
        }
        line += ll + 1;
    }
    /* exit-policy decisions live in the policy engine (policy.h / ADR-011),
     * applied at path selection (build.c) and stream open (client.c); the
     * per-relay 80/443 "exitsite" cache and tm_exit_allows were dead and
     * contradicted ADR-011 reject-summary semantics - removed 2026-12-09. */
    return 0;
}

int
tm_consensus_parse (tm_consensus * cons, const char * doc, size_t len)
{
    int rc = consensus_parse_inner(cons, doc, len);
    /* contract: failure self-cleans partial state */
    if (rc)
        tm_consensus_free(cons);
    return rc;
}

tm_cons_relay *
tm_consensus_find_ed (tm_consensus * cons, const uint8_t ed[32])
{
    for (size_t i = 0; i < cons->n; i++)
        if (cons->r[i].has_ed && !memcmp(cons->r[i].ed_pub, ed, 32))
            return &cons->r[i];
    return NULL;
}

/* verify consensus signatures (cons in: parsed doc + authority keys,
 * auth in: certificate set from authcerts.h; returns count of valid
 * signatures; caller applies the majority gate, ADR-005/010; full
 * contract in consensus.h).
 * docs/torspec/spec/dir-spec/consensus-formats.md */
int
tm_consensus_verify (tm_consensus * cons, const tm_authkeys * auth)
{
    if (!cons->signed_prefix_len)
        return -1;
    int good = 0;
    for (int i = 0; i < cons->nsig; i++)
    {
        int ki = tm_authkeys_find(auth, cons->sigs[i].identity);
        if (ki < 0)
            continue;
        const tm_authkey * k = &auth->keys[ki];
        if (memcmp(k->sign_digest, cons->sigs[i].signing, 20))
            continue;
        /* PKCS1 signature (sha1 or sha256) over the signed prefix
           docs/torspec/spec/dir-spec/netdoc.md#signing */
        /* rc: 0 = signature VALID (the core's 0-means-success convention -
         * do NOT read this variable as a boolean) */
        int rc = cons->sigs[i].sha256
                     ? tm_rsa_p1_sha256_verify(
                           k->sign_der.b, k->sign_der.len, cons->doc,
                           cons->signed_prefix_len, cons->sigs[i].sig,
                           cons->sigs[i].sig_len)
                     : tm_rsa_p1_sha1_verify(k->sign_der.b, k->sign_der.len,
                                             cons->doc, cons->signed_prefix_len,
                                             cons->sigs[i].sig,
                                             cons->sigs[i].sig_len);
        if (!rc)
            good++; /* one more VALID signature counted */
    }
    return good;
}
