/* tormin — protocol constants (single source of wire truth)
 * Each value cites its normative home in the Tor specification, vendored in
 * this repo under docs/torspec/spec/ (page index:
 * docs/torspec/spec/SUMMARY.md). */
#ifndef TORMIN_PROTO_H
#define TORMIN_PROTO_H
#include <stdint.h>

/* Cell geometry — docs/torspec/spec/tor-spec/cell-packet-format.md +
 * docs/torspec/spec/tor-spec/preliminaries.md */
#define TOR_CELL_BODY_LEN 509 /* CELL_BODY_LEN */
#define TOR_CELL_OVERHEAD_V 1 /* command octet, link <4 fixed cells */
#define TOR_CELL_OVERHEAD_4 5 /* CircID(4)+command, link 4 */

/* Link protocol versions we speak —
 * docs/torspec/spec/tor-spec/negotiating-channels.md */
#define TOR_LINK_VERSION_MIN 3
#define TOR_LINK_VERSION_MAX 4

/* Relay-cell envelope — docs/torspec/spec/tor-spec/relay-cells.md
 * (Command|Recognized|StreamID|
 * Digest|Length) */
#define TOR_RELAY_CMD_OFF 0
#define TOR_RELAY_REC_OFF 1
#define TOR_RELAY_SID_OFF 3
#define TOR_RELAY_DIG_OFF 5 /* 4 octets */
#define TOR_RELAY_LEN_OFF 9 /* 2 octets */
#define TOR_RELAY_HDR_LEN 11

/* Handshake types — docs/torspec/spec/tor-spec/create-created-cells.md#CREATE
 */
#define TOR_HTYPE_NTOR 0x0002
#define TOR_HTYPE_NTOR_V3 0x0003

/* Link specifiers for EXTEND2 —
 * docs/torspec/spec/tor-spec/create-created-cells.md#EXTEND */
#define TOR_LS_IPV4 0x00    /* len 6: addr(4)+port(2) */
#define TOR_LS_DIGEST 0x02  /* len 20: SHA1(DER(KP_relayid_rsa)) */
#define TOR_LS_ED25519 0x03 /* len 32: KP_relayid_ed */

/* Directory HTTP paths — docs/torspec/spec/dir-spec/general-use-http-urls.md */
#define TOR_DIR_CONSENSUS_MD "/tor/status-vote/current/consensus-microdesc"
#define TOR_DIR_KEYS_ALL "/tor/keys/all"
#define TOR_DIR_MICRO_PREFIX "/tor/micro/d/"
/* v3 onion service descriptors: GET /tor/hs/3/<z> with z the base64 of the
 * blinded public key; the ".z" suffix is not supported on these URLs
 * (docs/torspec/spec/rend-spec/deriving-keys.md:429-437) */
#define TOR_DIR_HS3_PREFIX "/tor/hs/3/"
/* digests per /tor/micro/d/ GET: the spec ceiling is 92
 * (directory-cache-operation.md:128-129); 64 keeps the 44-char-token URL
 * inside HTTP_REQ_BUF */
#define TOR_MD_BATCH_MAX 64

/* Circuit flow control: the legacy window constants live with their wire
 * documentation in tor-spec/relaymsg.h (TM_CIRC_WINDOW, TM_SENDME_INCR,
 * docs/torspec/spec/tor-spec/flow-control.md) - removed from here 2026-12-11
 * to keep this registry the single home per symbol. */

/* netdoc grammar keywords (docs/torspec/spec/dir-spec/consensus-formats.md
 * and docs/torspec/spec/dir-spec/creating-key-certificates.md). Parse sites
 * must match these exactly; the
 * payload of each line starts at (keyword length + 1) bytes past its start. */
#define TOR_ND_VERSION "network-status-version"
#define TOR_ND_VOTE_STATUS "vote-status"
#define TOR_ND_CONSENSUS_METHOD "consensus-method"
#define TOR_ND_VALID_AFTER "valid-after"
#define TOR_ND_FRESH_UNTIL "fresh-until"
#define TOR_ND_VALID_UNTIL "valid-until"
#define TOR_ND_KNOWN_FLAGS "known-flags"
#define TOR_ND_DIR_SOURCE "dir-source"
#define TOR_ND_KEY_CERT_VERSION "dir-key-certificate-version"
#define TOR_ND_KEY_CERTIFICATION "dir-key-certification"
#define TOR_ND_KEY_EXPIRES "dir-key-expires"
#define TOR_ND_SIGNATURE "directory-signature"
#define TOR_ND_ALG_SHA256 "sha256"
#define TOR_ND_BANDWIDTH "Bandwidth="
/* shared random values: "shared-rand-previous-value" NUM_REVEALS VALUE and
 * "shared-rand-current-value" NUM_REVEALS VALUE
 * (docs/torspec/spec/dir-spec/consensus-formats.md:409-418,
 * docs/torspec/spec/rend-spec/shared-random.md:13-18) */
#define TOR_ND_SR_CURRENT "shared-rand-current-value"
#define TOR_ND_SR_PREVIOUS "shared-rand-previous-value"
#define TOR_ND_KNOWN_FLAGS_MAX 64
#define TOR_ND_SIGNATURES_MAX 32

/* microdescriptor items
 * (docs/torspec/spec/dir-spec/computing-microdescriptors.md). "onion-key" is
 * the canonical first item of every document; batch responses are concatenated
 * documents, so the same item marks the boundaries. */
#define TOR_MD_FIRST_ITEM "onion-key"
#define TOR_MD_NTOR_ONION_KEY "ntor-onion-key "
#define TOR_MD_ID_ED25519 "id ed25519 "
#define TOR_MD_ID_RSA1024 "id rsa1024 "
#define TOR_MD_P_ACCEPT "p accept "
#define TOR_MD_P_REJECT "p reject "

/* v3 onion service descriptor items
 * (docs/torspec/spec/rend-spec/hsdesc-outer.md:8,16,30,42,60,71) */
#define TOR_HS_KEYWORD "hs-descriptor"
#define TOR_HS_LIFETIME "descriptor-lifetime"
#define TOR_HS_CERT "descriptor-signing-key-cert"
#define TOR_HS_REV "revision-counter"
#define TOR_HS_SUPER "superencrypted"
#define TOR_HS_SIG "signature"

/* PEM-style delimiters used inside netdoc objects */
#define TOR_PEM_BEGIN "-----BEGIN"
#define TOR_PEM_END "-----END"

/* document and cache naming (our state layout; mirrors tor cached-* files) */
#define TOR_DOC_CONSENSUS "consensus.txt"
#define TOR_DOC_KEYSALL_FMT "keysall_%d.txt"
#define TOR_DOC_MD_FMT "md_%s.txt"
#define TOR_CACHE_SUBDIR "tormin-cache"
#define TOR_CACHE_CHUNK 8192

/* engineering budgets (NOT protocol values): polling granularity, HTTP
 * deadlines, candidate-sampling limits, retry ceilings */
#define POLL_STEP_MS 20           /* select() granularity in pumps */
#define DIR_ATTEMPT_MAX_MS 30000  /* per HTTP attempt ceiling */
#define DIR_ATTEMPT_MIN_MS 1500   /* do not start a try with less left */
#define DIR_ATTEMPT_FLOOR_MS 5000 /* per fallback-dir attempt floor */
#define DIR_BODY_MIN_OK 2000      /* a valid consensus is well above this */
#define DIR_BODY_MAX 16777216     /* hard ceiling on any directory GET body */
#define TOR_PORT_MAX 65535u       /* widest uint16 service port (wire truth) */
#define DIR_ROUND_NAP_MS 15000    /* sleep between fetch rounds */
#define DIR_MD_FETCH_MS 12000     /* microdesc batch GET deadline */
#define KEYS_FETCH_MS 15000       /* key-certificate GET deadline */
/* v3 onion-service descriptor lookups: the whole-call budget, the per-GET cap
 * and the per-attempt floor (engineering budgets, not protocol values; the
 * protocol side is docs/torspec/spec/rend-spec/deriving-keys.md#urls) */
#define HS_FETCH_BUDGET_MS 30000
#define HS_FETCH_ATTEMPT_MS 10000
#define HS_FETCH_MIN_LEFT_MS 500
#define DIRECT_FETCH_MS 10000 /* override-directory (tests) GET deadline */
#define CH_CONNECT_TIMEOUT_MS 15000   /* TCP connect budget */
#define CH_SETUP_TIMEOUT_MS 25000     /* channel handshake budget */
#define EXTEND_WAIT_MS 30000          /* per EXTEND2 round-trip ceiling */
#define BUILD_MAX_ATTEMPTS 12         /* circuit-build retries per call */
#define CANDIDATE_POOL 64             /* sampled candidates per role */
#define CANDIDATE_PICK_TRIALS 400     /* weighted sampling give-up limit */
#define CREATED2_WAIT_MS 25000        /* first-hop handshake ceiling */
#define OPEN_STREAM_WAIT_MS 30000     /* CLI: BEGIN->CONNECTED ceiling */
#define STREAM_WRITE_WAIT_MS 20000    /* CLI: DATA send window */
#define STREAM_READ_WAIT_MS 25000     /* CLI: response read ceiling */
#define CLI_DEFAULT_TIMEOUT_MS 120000 /* --timeout default */
#define RESOLVE_WAIT_MS 20000         /* CLI: RESOLVE->RESOLVED ceiling */
#define CONS_GROW_INIT 4096           /* relay-array growth block */
#define HTTP_REQ_BUF 4096             /* request-line + headers staging */
#define RECV_BUF 4096                 /* socket read staging */
#define ADDR_BUF 256                  /* host text capacity */
#define URL_BUF 512                   /* path + query capacity */
#define EXT2_BODY_BUF 512             /* EXTENDED2 hdata capture */
#define BUF_COMPACT_MIN 4096          /* tm_buf compaction threshold */
#define MOCK_JOIN_MS 2000             /* mock thread join deadline */
#define SOCKS_WAIT_MS 15000           /* per RESOLVE/DATA wait in socks */
/* conservative chunk; spec max 498
 * (docs/torspec/spec/tor-spec/relay-cells.md) */
#define TOR_STREAM_DATA_CHUNK 495
#define TM_SHA1_HEX_LEN 40
/* Length field width of variable cells */
#define TOR_VAR_CELL_BODY_MAX 65535u
#define TOR_RELAY_DATA_MAX (TOR_CELL_BODY_LEN - TOR_RELAY_HDR_LEN)
#define TOR_SECONDS_PER_HOUR 3600

/* docs/torspec/spec/cert-spec.md: ed25519 signature tail of every Tor
 * certificate; TOR_CERT_MIN_DER is the smallest structurally possible
 * certificate. */
#define TOR_CERT_SIG_LEN 64
#define TOR_CERT_MIN_DER 40

#endif /* TORMIN_PROTO_H */
