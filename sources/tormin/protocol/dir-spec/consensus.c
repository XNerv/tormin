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
    int year, month, day, hour, minute, sec;
    if (sscanf(line, "%d-%d-%d %d:%d:%d", &year, &month, &day, &hour, &minute,
               &sec) != 6)
        return -1;
    struct tm parts;
    memset(&parts, 0, sizeof parts);
    parts.tm_year = year - 1900;
    parts.tm_mon  = month - 1;
    parts.tm_mday = day;
    parts.tm_hour = hour;
    parts.tm_min  = minute;
    parts.tm_sec  = sec;
    *out          = tm_timegm(&parts);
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
    if (cons->relays)
    {
        for (size_t i = 0; i < cons->n; i++)
        {
            free(cons->relays[i].accept);
            free(cons->relays[i].reject);
        }
        free(cons->relays);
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
    tm_buf buf;
    size_t i  = 0;
    int    rc = -1;
    while (i < llen && (line[i] == ' ' || line[i] == '\t'))
        i++;
    while (i < llen && line[i] >= '0' && line[i] <= '9')
        i++; /* NUM_REVEALS */
    while (i < llen && (line[i] == ' ' || line[i] == '\t'))
        i++;
    tm_buf_init(&buf);
    if (i < llen && tm_b64_dec(line + i, llen - i, &buf) == 0 && buf.len == 32)
    {
        memcpy(out, buf.bytes, 32);
        rc = 0;
    }
    tm_buf_free(&buf);
    return rc;
}

/* relay currently accumulating r/-s/-line items (cons->n - 1), or NULL */
static tm_cons_relay *
cur_relay (tm_consensus * cons)
{
    return cons->n ? &cons->relays[cons->n - 1] : NULL;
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
        tm_cons_relay * nr   = tm_realloc(cons->relays, ncap * sizeof *nr);
        if (!nr)
            return NULL;
        memset(nr + cons->cap, 0, (ncap - cons->cap) * sizeof *nr);
        cons->relays = nr;
        cons->cap    = ncap;
    }
    tm_cons_relay * relay = &cons->relays[cons->n++];
    memset(relay, 0, sizeof *relay);
    return relay;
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
    int bit = flag_bit(cons, name, i);
    if (bit < 0)
        return 0;
    return (relay->flagbits >> bit) & 1;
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
        size_t start = pos;
        while (pos < llen && line[pos] != ' ' && line[pos] != '\r' &&
               line[pos] != '\n')
            pos++;
        if (pos > start)
        {
            char * nm = tm_malloc(pos - start + 1);
            if (!nm)
                break;
            memcpy(nm, line + start, pos - start);
            nm[pos - start]                   = 0;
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
        uint64_t value;
        if (linelen < sizeof TOR_ND_CONSENSUS_METHOD)
            return -1;
        if (tm_parse_num(pos + sizeof TOR_ND_CONSENSUS_METHOD,
                         linelen - sizeof TOR_ND_CONSENSUS_METHOD, 0,
                         TOR_PORT_MAX, &value))
            return -1;
        cons->method = (int) value;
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
                tm_cons_relay * relay = push_relay(cons);
                if (!relay)
                    break;
                strncpy(relay->nick, name, sizeof relay->nick - 1);
                int okd = (tm_b64_exact(idb64, strlen(idb64), relay->digest,
                                        TM_SHA1_LEN) == 0);
                if (!okd)
                {
                    cons->n--;
                    break;
                }
                strncpy(relay->address, ip, sizeof relay->address - 1);
                relay->orport = (uint16_t) orp;
                /* the DirPort column decides whether a descriptor can be
                 * fetched over HTTP from this relay at all
                 * (docs/torspec/spec/dir-spec/consensus-formats.md:666-698) */
                relay->dirport = (uint16_t) dirp;
            }
        }
        else if (ll >= 2 && line[0] == 's' && line[1] == ' ')
        {
            tm_cons_relay * relay = cur_relay(cons);
            if (relay)
            {
                size_t i = 2;
                while (i < ll)
                {
                    while (i < ll && (line[i] == ' ' || line[i] == '\r'))
                        i++;
                    size_t start = i;
                    while (i < ll && line[i] != ' ' && line[i] != '\r' &&
                           line[i] != '\n')
                        i++;
                    if (i > start)
                    {
                        int bit = flag_bit(cons, line + start, i - start);
                        if (bit >= 0)
                            relay->flagbits |= 1ull << bit;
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
            tm_cons_relay * relay = cur_relay(cons);
            const char *    hsdir =
                relay ? (const char *) tm_memmem(line, ll, "HSDir=", 6) : NULL;
            if (hsdir)
            {
                long         value = strtol(hsdir + 6, NULL, 10);
                const char * cur   = hsdir + 6;
                while (*cur && *cur >= '0' && *cur <= '9')
                    cur++;
                if (*cur == '-')
                    value = strtol(cur + 1, NULL, 10); /* range upper bound */
                if (value > 0 && value < 256)
                    relay->hsdir_proto = (uint8_t) value;
            }
        }
        else if (ll >= 2 && line[0] == 'w' && line[1] == ' ')
        {
            tm_cons_relay * relay = cur_relay(cons);
            const char *    bw    = (const char *) tm_memmem(
                line, ll, TOR_ND_BANDWIDTH, sizeof(TOR_ND_BANDWIDTH) - 1);
            if (relay && bw)
            {
                const char * text =
                    bw + sizeof(TOR_ND_BANDWIDTH) - 1; /* after "Bandwidth=" */
                unsigned long long value = strtoull(text, NULL, 10);
                const char *       unit  = text;
                while (*unit && *unit >= '0' && *unit <= '9')
                    unit++;
                if (*unit == 'G')
                    value *= 1000000;
                else if (*unit == 'M')
                    value *= 1000;
                relay->bw = value;
            }
        }
        else if (ll >= 2 && line[0] == 'm' && line[1] == ' ')
        {
            tm_cons_relay * relay = cur_relay(cons);
            if (relay)
            {
                size_t start = 2, stop = start;
                while (stop < ll && line[stop] != ' ' && line[stop] != '\r')
                    stop++;
                /* m = unpadded base64 SHA256 of the microdescriptor:
                   docs/torspec/spec/dir-spec/computing-consensus.md#item:md:m
                   (a legacy SHA1-length m line decodes to 20 bytes and is
                   left unsupported, exactly as the old hand-rolled form) */
                (void) tm_b64_exact(line + start, stop - start, relay->mdigest,
                                    TM_SHA256_LEN);
            }
        }
        else if (ll >= 4 && line[0] == 'i' && line[1] == 'd' &&
                 line[2] == ' ' && line[3] == 'e')
        {
            /* id ed25519 b64 */
            tm_cons_relay * relay = cur_relay(cons);
            if (relay)
            {
                /* id line:
                 * docs/torspec/spec/dir-spec/consensus-formats.md#item:id */
                size_t start = 11, stop = start; /* len of "id ed25519 " */
                while (stop < ll && line[stop] != ' ' && line[stop] != '\r' &&
                       line[stop] != '\n')
                    stop++;
                if (tm_b64_exact(line + start, stop - start, relay->ed_pub,
                                 TM_ED_PUB_LEN) == 0)
                    relay->has_ed = 1;
            }
        }
        else if (ll >= 2 && line[0] == 'p' && line[1] == ' ' && ll > 9 &&
                 !strncmp(line, TOR_MD_P_ACCEPT, 8) /* full-descriptor form */)
        {
            tm_cons_relay * relay = cur_relay(cons);
            if (relay)
            {
                tm_port_range * prs;
                size_t          np;
                int             prc = tm_parse_portlist(line + 9, &prs, &np);
                if (!prc)
                {
                    if (np)
                    {
                        tm_port_range * tmp = tm_realloc(
                            relay->accept,
                            (relay->n_accept + np) * sizeof *relay->accept);
                        if (!tmp)
                        {
                            free(prs);
                            return -1; /* OOM: dropping the policy line is
                                          fail-open */
                        }
                        relay->accept = tmp;
                        memcpy(relay->accept + relay->n_accept, prs,
                               np * sizeof *prs);
                        relay->n_accept += np;
                    }
                    free(prs);
                }
            }
        }
        else if (ll >= 2 && line[0] == 'p' && line[1] == ' ' && ll > 9 &&
                 !strncmp(line, TOR_MD_P_REJECT, 8))
        {
            tm_cons_relay * relay = cur_relay(cons);
            if (relay)
            {
                tm_port_range * prs;
                size_t          np;
                if (!tm_parse_portlist(line + 9, &prs, &np))
                {
                    if (np)
                    {
                        tm_port_range * tmp = tm_realloc(
                            relay->reject,
                            (relay->n_reject + np) * sizeof *relay->reject);
                        if (!tmp)
                        {
                            free(prs);
                            return -1; /* OOM: dropping the policy line is
                                          fail-open */
                        }
                        relay->reject = tmp;
                        memcpy(relay->reject + relay->n_reject, prs,
                               np * sizeof *prs);
                        relay->n_reject += np;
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
                memcpy((void *) cons->sigs[cons->nsig].sig, sig.bytes, sig.len);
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
        if (cons->relays[i].has_ed && !memcmp(cons->relays[i].ed_pub, ed, 32))
            return &cons->relays[i];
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
                           k->sign_der.bytes, k->sign_der.len, cons->doc,
                           cons->signed_prefix_len, cons->sigs[i].sig,
                           cons->sigs[i].sig_len)
                     : tm_rsa_p1_sha1_verify(k->sign_der.bytes, k->sign_der.len,
                                             cons->doc, cons->signed_prefix_len,
                                             cons->sigs[i].sig,
                                             cons->sigs[i].sig_len);
        if (!rc)
            good++; /* one more VALID signature counted */
    }
    return good;
}
