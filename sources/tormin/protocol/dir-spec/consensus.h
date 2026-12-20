/* tormin — netdoc consensus (microdesc flavor)
 * (line items: docs/torspec/spec/dir-spec/consensus-formats.md) */
#ifndef TORMIN_CONSENSUS_H
#define TORMIN_CONSENSUS_H
#include <stdint.h>
#include "../common/util.h"
#include "authcerts.h"

#define TM_CONS_MAX_RELAYS 12000

/* dynamic flag bits: position within the known-flags line */
typedef struct
{
    char     nick[24];
    uint8_t  digest[20]; /* SHA1(DER K_rsa relay) (r-line, hex) */
    uint8_t  ed_pub[32]; /* id-line; zero if absent */
    int      has_ed;
    char     address[64];
    uint16_t orport;
    uint16_t dirport;     /* r-line DirPort; 0 = no directory port (item:r) */
    uint8_t  mdigest[32]; /* m-line: SHA-256 digest of the microdescriptor */
    uint64_t bandwidth;   /* w-line, Kbit/s (0 = unknown) */
    uint64_t flagbits;    /* positional mask from known-flags */
    uint8_t  hsdir_proto; /* pr line: highest HSDir subprotocol advertised, 0 =
                             none */
    tm_port_range * accept;
    size_t          n_accept;
    tm_port_range * reject;
    size_t          n_reject;
} tm_cons_relay;

typedef struct
{
    int     method;
    int64_t valid_after, fresh_until, valid_until; /* unix UTC */
    /* shared random values: "shared-rand-previous-value" and
     * "shared-rand-current-value" of the preamble (NUM_REVEALS then the 256-bit
     * value in base64), docs/torspec/spec/dir-spec/consensus-formats.md:409-435
     * and docs/torspec/spec/rend-spec/shared-random.md:13-18. has_sr_* is 0
     * when the line is absent or undecodable: the onion-service HSDir
     * selection then falls back to the SR-less client rule
     * (docs/torspec/spec/rend-spec/shared-random.md:22-38). */
    uint8_t         sr_cur[32];
    int             has_sr_cur;
    uint8_t         sr_prev[32];
    int             has_sr_prev;
    const char *    flag_names[64];
    int             n_flags;
    tm_cons_relay * relays;
    size_t          n, cap;
    const char *    doc;
    size_t          dlen;
    /* signatures */
    struct
    {
        uint8_t         identity[20], signing[20];
        int             sha256;
        const uint8_t * sig;
        size_t          sig_len;
    } sigs[32];
    int    nsig;
    size_t signed_prefix_len; /* up to "directory-signature" + 1 space */
} tm_consensus;

/* empty consensus; cons out: zeroed, valid input to parse/free */
void tm_consensus_init (tm_consensus * cons);
/* release doc, relays, and signature storage; cons out: zeroed */
void tm_consensus_free (tm_consensus * cons);
/* parse a consensus netdoc into cons; cons out (self-cleans on failure),
 * doc in: owned by the caller but referenced while cons lives, len in:
 * its byte count. Returns 0 on success, -1 on malformed input
 * (docs/torspec/spec/dir-spec/consensus-formats.md, netdoc.md) */
int tm_consensus_parse (tm_consensus * cons, const char * doc, size_t len);
/* 1 if the relay row carries the named flag; cons in: parsed consensus
 * (owns the known-flags line), relay in: row to test, name in: flag
 * spelling; returns 1/0, unknown names read as absent
 * (consensus-formats.md) */
int tm_cons_flag (tm_consensus * cons, const tm_cons_relay * relay,
                  const char * name);
/* number of valid signatures from known authorities; cons in: parsed
 * doc + authority keys, auth in: certificate set (authcerts.h);
 * returns count of verified signatures (>= 0, -1 with no signed prefix);
 * caller applies the majority gate, ADR-005/010
 * (docs/torspec/spec/dir-spec/consensus-formats.md, netdoc.md#signing) */
int tm_consensus_verify (tm_consensus * cons, const tm_authkeys * auth);
/* relay lookup by ed25519 identity / by index (index access is direct:
 * cons->relays[idx]); cons in: parsed consensus, ed in: 32-byte key. Returns
 * the matching row (owned by cons) or NULL */
tm_cons_relay * tm_consensus_find_ed (tm_consensus * cons,
                                      const uint8_t  ed_id[32]);
/* 1 if the relay policy allows connecting to port */
/* NOTE: exit-policy decisions are made by the policy engine (policy.h,
 * ADR-011); the former tm_exit_allows summary helper was dead code and was
 * removed 2026-12-09. */

#endif
