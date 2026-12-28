/**
 * @file
 * @brief Consensus documents: the netdoc line-walk that builds the relay
 * table from the r, s, p, pr, w, m and id items, the shared-random preamble
 * values, and detached-signature verification and counting.
 *
 * Raw-digest signatures:
 * docs/decisions/ADR-004-raw-digest-signatures.md.
 * @par Spec
 * - docs/torspec/spec/dir-spec/consensus-formats.md: common line items.
 * - docs/torspec/spec/dir-spec/computing-consensus.md#flavor:microdesc:
 *   microdesc-flavor relay layout.
 * - docs/torspec/spec/dir-spec/computing-consensus.md#item:md:m: the m item.
 * - docs/torspec/spec/dir-spec/netdoc.md: Object and signature grammar.
 */
#include <string.h>
#include <stdlib.h>
#include <stdio.h>
#include <time.h>
#include "consensus.h"
#include "../tor-spec/crypto.h"
#include "../common/proto.h"
#include "../common/util.h" /* tm_timegm: C99 civil->epoch, no OS clock calls */

/**
 * @brief Convert a netdoc YYYY-MM-DD hh:mm:ss timestamp into epoch seconds.
 * @param line Timestamp payload (in; bounded slice, first 19 characters
 * parsed).
 * @param line_len Payload length including optional CR/LF (in).
 * @param out Epoch seconds on success (out; untouched on failure).
 * @return 0 on success; -1 for malformed or out-of-range fields.
 */
static int
parse_netdoc_datetime (const char * line, size_t line_len, int64_t * out)
{
    uint64_t  year, month, day, hour, minute, sec;
    struct tm parts;
    if (!line || !out)
        return -1;
    while (line_len > 0 &&
           (line[line_len - 1] == '\n' || line[line_len - 1] == '\r'))
        line_len--;
    if (line_len < 19 || line[4] != '-' || line[7] != '-' ||
        line[10] != ' ' || line[13] != ':' || line[16] != ':')
        return -1;
    if (tm_parse_num(line, 4, 0, 9999, &year) ||
        tm_parse_num(line + 5, 2, 1, 12, &month) ||
        tm_parse_num(line + 8, 2, 1, 31, &day) ||
        tm_parse_num(line + 11, 2, 0, 23, &hour) ||
        tm_parse_num(line + 14, 2, 0, 59, &minute) ||
        tm_parse_num(line + 17, 2, 0, 60, &sec))
        return -1;
    memset(&parts, 0, sizeof parts);
    parts.tm_year = (int) year - 1900;
    parts.tm_mon  = (int) month - 1;
    parts.tm_mday = (int) day;
    parts.tm_hour = (int) hour;
    parts.tm_min  = (int) minute;
    parts.tm_sec  = (int) sec;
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

/**
 * @brief Decode the value of a shared-rand-*-value preamble item, skipping its
 * NUM_REVEALS field.
 * @param line Preamble item text (in; optional leading whitespace, then
 *             optional NUM_REVEALS digits (skipped, not validated) and the
 *             base64 payload).
 * @param llen Byte count of line (in).
 * @param out The 256-bit value (out; 32 bytes, written only when decoding
 *            succeeds and the payload is exactly 32 bytes).
 * @return 0 when the base64 payload decoded successfully to exactly 32 bytes;
 *         -1 on any other length or a decode failure, leaving out untouched.
 */
static int
parse_srv_value (const char * line, size_t llen, uint8_t out[32])
{
    tm_buf buf;
    size_t pos = 0;
    int    rc  = -1;
    while (pos < llen && (line[pos] == ' ' || line[pos] == '\t'))
        pos++;
    while (pos < llen && line[pos] >= '0' && line[pos] <= '9')
        pos++; /* NUM_REVEALS */
    while (pos < llen && (line[pos] == ' ' || line[pos] == '\t'))
        pos++;
    tm_buf_init(&buf);
    if (pos < llen && tm_b64_dec(line + pos, llen - pos, &buf) == 0 &&
        buf.len == 32)
    {
        memcpy(out, buf.bytes, 32);
        rc = 0;
    }
    tm_buf_free(&buf);
    return rc;
}

/**
 * @brief The relay row whose s, p, pr, w, m and id continuation lines are
 * still being read.
 * @param cons Consensus being parsed (in; only n and relays are read).
 * @return The last active row, relays[n - 1], or NULL when n is zero. The
 *         pointer remains owned by cons and is invalidated by relay-table
 *         reallocation.
 */
static tm_cons_relay *
cur_relay (tm_consensus * cons)
{
    return cons->n ? &cons->relays[cons->n - 1] : NULL;
}

/**
 * @brief Append a zeroed relay row, growing the table on demand.
 * @param cons Consensus being parsed (in/out; n advances on success, and
 *             relays and cap grow from CONS_GROW_INIT then by doubling).
 * @return The fresh row, owned by cons, or NULL when the table already holds
 *         TM_CONS_MAX_RELAYS active rows or the growth allocation failed.
 *         Capacity can exceed the active-row ceiling after doubling.
 */
static tm_cons_relay *
push_relay (tm_consensus * cons)
{
    if (cons->n >= TM_CONS_MAX_RELAYS)
        return NULL;
    if (cons->n == cons->cap)
    {
        size_t          ncap = cons->cap ? cons->cap * 2 : CONS_GROW_INIT;
        tm_cons_relay * new_relays =
            tm_realloc(cons->relays, ncap * sizeof *new_relays);
        if (!new_relays)
            return NULL;
        memset(new_relays + cons->cap, 0,
               (ncap - cons->cap) * sizeof *new_relays);
        cons->relays = new_relays;
        cons->cap    = ncap;
    }
    tm_cons_relay * relay = &cons->relays[cons->n++];
    memset(relay, 0, sizeof *relay);
    return relay;
}

/**
 * @brief Position of a flag spelling in the known-flags line, which is also
 * its bit position in tm_cons_relay.flagbits.
 * @param cons Consensus whose known-flags table is searched (in).
 * @param name Flag spelling to look up (in; not required to be
 *             NUL-terminated).
 * @param nlen Byte length of name (in).
 * @return Index into cons->flag_names, or -1 when the spelling is absent
 *         from the known-flags line, which is how an unknown flag reads as
 *         unset rather than as an error.
 */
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

/**
 * @brief Split the known-flags payload into the heap-owned flag table of a
 * consensus: n_flags restarts at 0 and flag_names slots are freshly allocated,
 * later released by tm_consensus_free.
 * The walk stops at TOR_ND_KNOWN_FLAGS_MAX names or at the first allocation
 * failure, whichever comes first; no error is returned. Existing flag-name
 * allocations are not released here, so the normal caller supplies a zeroed
 * consensus.
 * @param cons Consensus being parsed (out; expected zeroed).
 * @param line The known-flags payload (in; bounded by llen).
 * @param llen Byte count of line (in).
 */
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

static char *
next_field (char ** cursor)
{
    char * p = *cursor;
    char * start;
    while (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n')
        p++;
    if (!*p)
    {
        *cursor = p;
        return NULL;
    }
    start = p;
    while (*p && *p != ' ' && *p != '\t' && *p != '\r' && *p != '\n')
        p++;
    if (*p)
    {
        *p = 0;
        p++;
    }
    *cursor = p;
    return start;
}

/**
 * @brief Line-walk a consensus netdoc into the preamble fields, the
 * known-flags vocabulary, the relay table and the signature rows.
 * @param cons Table to fill (out; zeroed at entry).
 * @param doc Document bytes (in; borrowed through cons->doc).
 * @param len Byte count of doc (in).
 * @return 0 when the walk reaches the end; -1 on a fatal parse error, after
 *         which tm_consensus_parse() frees the partial state.
 * @note The line parsers require a readable NUL sentinel after the
 *       document, normally at doc[len]. A bad r identity, relay-table
 *       exhaustion, or relay-array growth failure ends relay processing but
 *       still returns 0; fresh-until and port-list errors are ignored.
 */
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
    {
        if (linelen <= sizeof TOR_ND_VALID_AFTER)
            return -1;
        if (parse_netdoc_datetime(pos + sizeof TOR_ND_VALID_AFTER,
                                  linelen - sizeof TOR_ND_VALID_AFTER,
                                  &cons->valid_after))
            return -1;
    }
    if ((pos = tm_find_line(doc, len, TOR_ND_FRESH_UNTIL, &linelen)))
    {
        if (linelen > sizeof TOR_ND_FRESH_UNTIL)
            (void) parse_netdoc_datetime(pos + sizeof TOR_ND_FRESH_UNTIL,
                                         linelen - sizeof TOR_ND_FRESH_UNTIL,
                                         &cons->fresh_until);
    }
    if ((pos = tm_find_line(doc, len, TOR_ND_VALID_UNTIL, &linelen)))
    {
        if (linelen <= sizeof TOR_ND_VALID_UNTIL)
            return -1;
        if (parse_netdoc_datetime(pos + sizeof TOR_ND_VALID_UNTIL,
                                  linelen - sizeof TOR_ND_VALID_UNTIL,
                                  &cons->valid_until))
            return -1;
    }
    /*
     * Shared-random values are preamble items of a consensus
     * (docs/torspec/spec/dir-spec/consensus-formats.md). Each value is decoded
     * independently; a missing or malformed line leaves its has_sr_* flag at
     * 0, and consumers apply the missing-value rules in
     * docs/torspec/spec/rend-spec/shared-random.md.
     */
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
        return -1; /* keyword is too short for a payload */
    split_flags(cons, pos + sizeof TOR_ND_KNOWN_FLAGS,
                linelen - sizeof TOR_ND_KNOWN_FLAGS);
    /* relays: walk the r/ lines */
    const char *line = doc, *end = doc + len;
    while (line < end)
    {
        size_t llen = tm_line_len(line, end);
        if (llen >= 2 && line[0] == 'r' && line[1] == ' ')
        {
            /*
             * Microdesc-flavor r layout: r nickname identity publication-date
             * publication-time IP ORPort [DirPort]. The plain consensus
             * descriptor digest is not a field in this layout; no IPv6 fields
             * are parsed. The tokenizer reads seven fields and ignores extra
             * fields. See
             * docs/torspec/spec/dir-spec/computing-consensus.md#item:md:r.
             */
            char   lbuf[160];
            size_t copy_len = llen < sizeof lbuf - 1 ? llen : sizeof lbuf - 1;
            memcpy(lbuf, line, copy_len);
            lbuf[copy_len] =
                0; /* terminate the line copy before tokenization */
            char *   cursor    = lbuf + 2;
            char *   name      = next_field(&cursor);
            char *   idb64     = next_field(&cursor);
            char *   date_txt  = next_field(&cursor);
            char *   time_txt  = next_field(&cursor);
            char *   ip        = next_field(&cursor);
            char *   orp_text  = next_field(&cursor);
            char *   dirp_text = next_field(&cursor);
            uint64_t orp = 0, dirp = 0;
            if (name && idb64 && date_txt && time_txt && ip && orp_text &&
                tm_parse_num(orp_text, strlen(orp_text), 0, TOR_PORT_MAX,
                             &orp) == 0 &&
                (!dirp_text || tm_parse_num(dirp_text, strlen(dirp_text), 0,
                                            TOR_PORT_MAX, &dirp) == 0))
            {
                tm_cons_relay * relay = push_relay(cons);
                if (!relay)
                    break;
                snprintf(relay->nick, sizeof relay->nick, "%s", name);
                int digest_ok = (tm_b64_exact(idb64, strlen(idb64),
                                              relay->digest, TM_SHA1_LEN) == 0);
                if (!digest_ok)
                {
                    cons->n--;
                    break;
                }
                snprintf(relay->address, sizeof relay->address, "%s", ip);
                relay->orport = (uint16_t) orp;
                /*
                 * DirPort is the directory port; 0 means no directory port.
                 * See docs/torspec/spec/dir-spec/computing-consensus.md
                 * (#item:md:r).
                 */
                relay->dirport = (uint16_t) dirp;
            }
        }
        else if (llen >= 2 && line[0] == 's' && line[1] == ' ')
        {
            tm_cons_relay * relay = cur_relay(cons);
            if (relay)
            {
                size_t i = 2;
                while (i < llen)
                {
                    while (i < llen && (line[i] == ' ' || line[i] == '\r'))
                        i++;
                    size_t start = i;
                    while (i < llen && line[i] != ' ' && line[i] != '\r' &&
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
        else if (llen >= 3 && line[0] == 'p' && line[1] == 'r' &&
                 line[2] == ' ')
        {
            /*
             * pr line: subprotocol capabilities of this relay
             * (docs/torspec/spec/dir-spec/consensus-formats.md). Only the
             * HSDir capability is needed: v3 descriptors require HSDir=2
             * (docs/torspec/spec/rend-spec/hsdesc.md and
             * docs/torspec/spec/tor-spec/subprotocol-versioning.md). For a
             * range such as HSDir=1-2, the upper bound is the value retained.
             */
            tm_cons_relay * relay = cur_relay(cons);
            const char *    hsdir =
                relay ? (const char *) tm_memmem(line, llen, "HSDir=", 6)
                         : NULL;
            if (hsdir)
            {
                const char *cur = hsdir + 6, *token_end;
                uint64_t    value;
                if (tm_parse_u64_prefix(cur, &value, &token_end))
                    return -1;
                if (*token_end == '-')
                {
                    if (tm_parse_u64_prefix(token_end + 1, &value, &token_end))
                        return -1;
                }
                if (*token_end && *token_end != ' ' && *token_end != '\r' &&
                    *token_end != '\n')
                    return -1;
                if (value > 0 && value < 256)
                    relay->hsdir_proto = (uint8_t) value;
            }
        }
        else if (llen >= 2 && line[0] == 'w' && line[1] == ' ')
        {
            tm_cons_relay * relay        = cur_relay(cons);
            const char *    bandwidth_kw = (const char *) tm_memmem(
                line, llen, TOR_ND_BANDWIDTH, sizeof(TOR_ND_BANDWIDTH) - 1);
            if (relay && bandwidth_kw)
            {
                const char * text = bandwidth_kw + sizeof(TOR_ND_BANDWIDTH) -
                                    1; /* after "Bandwidth=" */
                const char * token_end;
                uint64_t     value;
                if (tm_parse_u64_prefix(text, &value, &token_end))
                    return -1;
                if (*token_end == 'G')
                {
                    if (value > UINT64_MAX / 1000000)
                        return -1;
                    value *= 1000000;
                    token_end++;
                }
                else if (*token_end == 'M')
                {
                    if (value > UINT64_MAX / 1000)
                        return -1;
                    value *= 1000;
                    token_end++;
                }
                if (*token_end && *token_end != ' ' && *token_end != '\r' &&
                    *token_end != '\n')
                    return -1;
                relay->bandwidth = value;
            }
        }
        else if (llen >= 2 && line[0] == 'm' && line[1] == ' ')
        {
            tm_cons_relay * relay = cur_relay(cons);
            if (relay)
            {
                size_t start = 2, stop = start;
                while (stop < llen && line[stop] != ' ' && line[stop] != '\r')
                    stop++;
                /*
                 * m in a microdesc consensus: unpadded base64 SHA-256
                 * (Secure Hash Algorithm 256-bit) of the microdescriptor.
                 * See docs/torspec/spec/dir-spec/computing-consensus.md
                 * (#item:md:m).
                 * No separate validity flag is stored for this fixed field.
                 */
                (void) tm_b64_exact(line + start, stop - start, relay->mdigest,
                                    TM_SHA256_LEN);
            }
        }
        else if (llen >= 4 && line[0] == 'i' && line[1] == 'd' &&
                 line[2] == ' ' && line[3] == 'e')
        {
            /* id ed25519: unpadded base64 Ed25519 identity key. */
            tm_cons_relay * relay = cur_relay(cons);
            if (relay)
            {
                /*
                 * id line: docs/torspec/spec/dir-spec/consensus-formats.md
                 * (#item:id).
                 * The cited item is votes-only; this parser also accepts it as
                 * a continuation line.
                 */
                size_t start = 11, stop = start; /* len of "id ed25519 " */
                while (stop < llen && line[stop] != ' ' && line[stop] != '\r' &&
                       line[stop] != '\n')
                    stop++;
                if (tm_b64_exact(line + start, stop - start, relay->ed_pub,
                                 TM_ED_PUB_LEN) == 0)
                    relay->has_ed = 1;
            }
        }
        else if (llen >= 2 && line[0] == 'p' && line[1] == ' ' && llen > 9 &&
                 !strncmp(line, TOR_MD_P_ACCEPT, 8) /* compact port list */)
        {
            tm_cons_relay * relay = cur_relay(cons);
            if (relay)
            {
                tm_port_range * ranges;
                size_t          n_ranges;
                int rc = tm_parse_portlist(line + 9, &ranges, &n_ranges);
                if (!rc)
                {
                    if (n_ranges)
                    {
                        tm_port_range * grown_ranges = tm_realloc(
                            relay->accept, (relay->n_accept + n_ranges) *
                                               sizeof *relay->accept);
                        if (!grown_ranges)
                        {
                            free(ranges);
                            return -1; /* OOM: fail the parse */
                        }
                        relay->accept = grown_ranges;
                        memcpy(relay->accept + relay->n_accept, ranges,
                               n_ranges * sizeof *ranges);
                        relay->n_accept += n_ranges;
                    }
                    free(ranges);
                }
            }
        }
        else if (llen >= 2 && line[0] == 'p' && line[1] == ' ' && llen > 9 &&
                 !strncmp(line, TOR_MD_P_REJECT, 8)) /* compact port list */
        {
            tm_cons_relay * relay = cur_relay(cons);
            if (relay)
            {
                tm_port_range * ranges;
                size_t          n_ranges;
                if (!tm_parse_portlist(line + 9, &ranges, &n_ranges))
                {
                    if (n_ranges)
                    {
                        tm_port_range * grown_ranges = tm_realloc(
                            relay->reject, (relay->n_reject + n_ranges) *
                                               sizeof *relay->reject);
                        if (!grown_ranges)
                        {
                            free(ranges);
                            return -1; /* OOM: fail the parse */
                        }
                        relay->reject = grown_ranges;
                        memcpy(relay->reject + relay->n_reject, ranges,
                               n_ranges * sizeof *ranges);
                        relay->n_reject += n_ranges;
                    }
                    free(ranges);
                }
            }
        }
        else if (llen >= sizeof TOR_ND_SIGNATURE && line[0] == 'd' &&
                 !strncmp(line, TOR_ND_SIGNATURE, sizeof(TOR_ND_SIGNATURE) - 1))
        {
            if (cons->nsig < TOR_ND_SIGNATURES_MAX)
            {
                /*
                 * Signed prefix: everything through the first recorded
                 * directory-signature keyword and one following byte (normally
                 * a space). See
                 * docs/torspec/spec/dir-spec/consensus-formats.md
                 * (#item:directory-signature).
                 */
                if (cons->signed_prefix_len == 0)
                    cons->signed_prefix_len =
                        (size_t) (line - doc) +
                        sizeof TOR_ND_SIGNATURE; /* kw + 1 space */
                int    sha256      = 0;
                size_t token_start = sizeof TOR_ND_SIGNATURE,
                       token_end   = token_start; /* after kw+SP */
                while (token_end < llen && line[token_end] != ' ')
                    token_end++;
                size_t fld_start;
                if (token_end - token_start == 6 &&
                    !strncmp(line + token_start, TOR_ND_ALG_SHA256,
                             sizeof(TOR_ND_ALG_SHA256) - 1))
                {
                    sha256    = 1;
                    fld_start = token_end + 1;
                }
                else
                    fld_start = token_start;
                size_t scan = fld_start;
                while (scan < llen && line[scan] != ' ' && line[scan] != '\r')
                    scan++;
                char   hex[64] = {0};
                size_t hex_len = scan - fld_start;
                if (hex_len > 40)
                    hex_len = 40; /* 40-hex fp */
                memcpy(hex, line + fld_start, hex_len);
                if (tm_hex_dec(hex, 40, cons->sigs[cons->nsig].identity,
                               TM_SHA1_LEN) != TM_SHA1_LEN)
                {
                    return -1;
                }
                fld_start = ++scan;
                while (scan < llen && line[scan] != ' ' && line[scan] != '\r')
                    scan++;
                memset(hex, 0, sizeof hex);
                hex_len = scan - fld_start;
                if (hex_len > 40)
                    hex_len = 40;
                memcpy(hex, line + fld_start, hex_len);
                if (tm_hex_dec(hex, 40, cons->sigs[cons->nsig].signing,
                               TM_SHA1_LEN) != TM_SHA1_LEN)
                    return -1;
                cons->sigs[cons->nsig].sha256 = sha256;
                const char * next_line        = line + llen + 1;
                tm_buf       sig;
                size_t       obj_end = 0;
                tm_buf_init(&sig);
                /*
                 * The SIGNATURE object lives on following netdoc armor lines
                 * (docs/torspec/spec/dir-spec/netdoc.md). Labels are not
                 * compared and base64 errors are not gated; a missing END
                 * walks to the document end and retains decoded bytes.
                 */
                if (tm_netdoc_object(doc, len, (size_t) (next_line - doc), &sig,
                                     &obj_end) == 0)
                    next_line = doc + obj_end;
                else
                    next_line = end;
                cons->sigs[cons->nsig].sig =
                    tm_malloc((size_t) (sig.len ? sig.len : 1));
                if (!cons->sigs[cons->nsig].sig)
                {
                    tm_buf_free(&sig);
                    return -1;
                }
                memcpy((void *) cons->sigs[cons->nsig].sig, sig.bytes, sig.len);
                cons->sigs[cons->nsig].sig_len = sig.len;
                tm_buf_free(&sig);
                cons->nsig++;
                line = next_line;
                continue;
            }
        }
        line += llen + 1;
    }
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
tm_consensus_find_ed (tm_consensus * cons, const uint8_t ed_id[32])
{
    for (size_t i = 0; i < cons->n; i++)
        if (cons->relays[i].has_ed &&
            !memcmp(cons->relays[i].ed_pub, ed_id, 32))
            return &cons->relays[i];
    return NULL;
}

int
tm_consensus_verify (tm_consensus * cons, const tm_authkeys * auth)
{
    if (!cons->signed_prefix_len)
        return -1;
    int good = 0;
    for (int i = 0; i < cons->nsig; i++)
    {
        int key_idx = tm_authkeys_find(auth, cons->sigs[i].identity);
        if (key_idx < 0)
            continue;
        const tm_authkey * key = &auth->keys[key_idx];
        if (memcmp(key->sign_digest, cons->sigs[i].signing, 20))
            continue;
        /*
         * RSA PKCS#1 v1.5 raw-digest verification (SHA-1 or SHA-256) over the
         * signed prefix (docs/torspec/spec/dir-spec/netdoc.md#signing and
         * docs/decisions/ADR-004-raw-digest-signatures.md).
         */
        /*
         * rc: 0 = signature VALID (the core's 0-means-success convention;
         * do NOT read this variable as a boolean).
         */
        int rc = cons->sigs[i].sha256
                     ? tm_rsa_p1_sha256_verify(
                           key->sign_der.bytes, key->sign_der.len, cons->doc,
                           cons->signed_prefix_len, cons->sigs[i].sig,
                           cons->sigs[i].sig_len)
                     : tm_rsa_p1_sha1_verify(
                           key->sign_der.bytes, key->sign_der.len, cons->doc,
                           cons->signed_prefix_len, cons->sigs[i].sig,
                           cons->sigs[i].sig_len);
        if (!rc)
            good++; /* one more VALID signature counted */
    }
    return good;
}
