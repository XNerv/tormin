/**
 * @file
 * @brief Protocol constants, netdoc grammar keywords, URL shapes and
 * engineering budgets - the single source of wire truth for tormin.
 * Each value cites its normative home in the Tor specification, vendored in
 * this repo under docs/torspec/spec/ (page index:
 * docs/torspec/spec/SUMMARY.md).
 * Before use: parse sites must match the TOR_ND_*, TOR_MD_* and TOR_HS_*
 * keyword tokens exactly, and the payload of each line starts at (keyword
 * length + 1) bytes past the line start; circuit flow control lives in
 * tor-spec/relaymsg.h, not here. */
#ifndef TORMIN_PROTO_H
#define TORMIN_PROTO_H
#include <stdint.h>

/** @brief CELL_BODY_LEN: the 509-byte body of every fixed-size cell.
 * Cell geometry - docs/torspec/spec/tor-spec/cell-packet-format.md +
 * docs/torspec/spec/tor-spec/preliminaries.md */
#define TOR_CELL_BODY_LEN 509 /* CELL_BODY_LEN */
#define TOR_CELL_OVERHEAD_V 1 /**< command octet, link <4 fixed cells. */
#define TOR_CELL_OVERHEAD_4 5 /**< CircID(4)+command, link 4. */

/** @brief lowest link protocol version we speak: 3, spoken in-protocol.
 * Link protocol versions we speak -
 * docs/torspec/spec/tor-spec/negotiating-channels.md */
#define TOR_LINK_VERSION_MIN 3
/** @brief highest link protocol version we speak: 4, the 4-octet CircID
 * version.
 * Link protocol versions we speak -
 * docs/torspec/spec/tor-spec/negotiating-channels.md */
#define TOR_LINK_VERSION_MAX 4

/** @brief Relay-cell envelope: offset of the 1-octet Command field.
 * Relay-cell envelope - docs/torspec/spec/tor-spec/relay-cells.md
 * (Command|Recognized|StreamID|Digest|Length) */
#define TOR_RELAY_CMD_OFF 0
/** @brief Relay-cell envelope: offset of the 2-octet Recognized field;
 * nonzero means the relay understood. */
#define TOR_RELAY_REC_OFF 1
/** @brief Relay-cell envelope: offset of the 2-octet big-endian StreamID. */
#define TOR_RELAY_SID_OFF 3
#define TOR_RELAY_DIG_OFF 5 /**< Digest offset, 4 octets. */
#define TOR_RELAY_LEN_OFF 9 /**< Length offset, 2 octets. */
/** @brief Relay-cell envelope size: 11 octets before Data
 * (Command+Recognized+StreamID+Digest+Length). */
#define TOR_RELAY_HDR_LEN 11

/** @brief HDATA handshake type 0x0002: ntor v2 (ntor-curve25519-sha256-1).
 * Handshake types -
 * docs/torspec/spec/tor-spec/create-created-cells.md#CREATE */
#define TOR_HTYPE_NTOR 0x0002
/** @brief HDATA handshake type 0x0003: ntor-v3, selected when only the ed25519
 * identity is known (ADR-003 rule).
 * Handshake types -
 * docs/torspec/spec/tor-spec/create-created-cells.md#CREATE */
#define TOR_HTYPE_NTOR_V3 0x0003

/** @brief EXTEND2 link specifier 0x00: TLS over TCP on IPv4.
 * Link specifiers for EXTEND2 -
 * docs/torspec/spec/tor-spec/create-created-cells.md#EXTEND */
#define TOR_LS_IPV4 0x00    /* len 6: addr(4)+port(2) */
#define TOR_LS_DIGEST 0x02  /**< SHA1(DER(KP_relayid_rsa)); len 20. */
#define TOR_LS_ED25519 0x03 /**< KP_relayid_ed; len 32. */

/** @brief Directory path: the current consensus in microdesc format.
 * Directory HTTP paths - docs/torspec/spec/dir-spec/general-use-http-urls.md */
#define TOR_DIR_CONSENSUS_MD "/tor/status-vote/current/consensus-microdesc"
/** @brief Directory path: every authority key certificate in one document.
 * Directory HTTP paths - docs/torspec/spec/dir-spec/general-use-http-urls.md */
#define TOR_DIR_KEYS_ALL "/tor/keys/all"
/** @brief Directory path prefix for a microdescriptor digest list.
 * Directory HTTP paths - docs/torspec/spec/dir-spec/general-use-http-urls.md */
#define TOR_DIR_MICRO_PREFIX "/tor/micro/d/"
/** @brief v3 onion service descriptors: GET /tor/hs/3/<z> with z the base64 of
 * the blinded public key; the .z suffix is not supported on these URLs.
 * Cite: docs/torspec/spec/rend-spec/deriving-keys.md:429-437 */
#define TOR_DIR_HS3_PREFIX "/tor/hs/3/"
/** @brief Digests per /tor/micro/d/ GET: the spec ceiling is 92
 * (directory-cache-operation.md:128-129); 64 keeps the 44-char-token URL inside
 * HTTP_REQ_BUF.
 * Cite: docs/torspec/spec/dir-spec/directory-cache-operation.md:128-129 */
#define TOR_MD_BATCH_MAX 64

/* Circuit flow control: the legacy window constants live with their wire
 * documentation in tor-spec/relaymsg.h (TM_CIRC_WINDOW, TM_SENDME_INCR,
 * docs/torspec/spec/tor-spec/flow-control.md) - removed from here 2026-12-11
 * to keep this registry the single home per symbol. */

/** @brief netdoc keyword: the consensus line declaring the document format
 * version.
 * Netdoc grammar keywords (consensus-formats.md and
 * creating-key-certificates.md): parse sites must match these exactly; the
 * payload of each line starts at (keyword length + 1) bytes past the line
 * start. */
#define TOR_ND_VERSION "network-status-version"
/** @brief netdoc keyword: the consensus line declaring the document kind,
 * which must read consensus. */
#define TOR_ND_VOTE_STATUS "vote-status"
/** @brief netdoc keyword: the consensus line naming the consensus method;
 * its value must parse as a number. */
#define TOR_ND_CONSENSUS_METHOD "consensus-method"
/** @brief netdoc keyword: the consensus validity start timestamp; a
 * malformed value rejects the document. */
#define TOR_ND_VALID_AFTER "valid-after"
/** @brief netdoc keyword: the timestamp until which the consensus may be
 * served as fresh. */
#define TOR_ND_FRESH_UNTIL "fresh-until"
/** @brief netdoc keyword: the consensus validity end timestamp; a malformed
 * value rejects the document. */
#define TOR_ND_VALID_UNTIL "valid-until"
/** @brief netdoc keyword: the consensus line listing the router flags it may
 * set. */
#define TOR_ND_KNOWN_FLAGS "known-flags"
/** @brief netdoc keyword: the line opening a directory authority entry
 * (nickname, identity, address and ports). */
#define TOR_ND_DIR_SOURCE "dir-source"
/** @brief netdoc keyword: first line of an authority key certificate
 * document. */
#define TOR_ND_KEY_CERT_VERSION "dir-key-certificate-version"
/** @brief netdoc keyword: the line before which an authority key certificate
 * is signed. */
#define TOR_ND_KEY_CERTIFICATION "dir-key-certification"
/** @brief netdoc keyword: the expiry timestamp of an authority key
 * certificate. */
#define TOR_ND_KEY_EXPIRES "dir-key-expires"
/** @brief netdoc keyword: a signature line; everything up to its first
 * occurrence plus one space is the signed text. */
#define TOR_ND_SIGNATURE "directory-signature"
/** @brief netdoc keyword: the algorithm token after directory-signature
 * naming SHA-256. */
#define TOR_ND_ALG_SHA256 "sha256"
/** @brief text marker searched inside w lines; the number following it is
 * the declared bandwidth. */
#define TOR_ND_BANDWIDTH "Bandwidth="
/** @brief netdoc keyword: the shared-rand-current-value line (NUM_REVEALS
 * VALUE).
 * Cite: docs/torspec/spec/dir-spec/consensus-formats.md:409-418 and
 * docs/torspec/spec/rend-spec/shared-random.md:13-18 */
#define TOR_ND_SR_CURRENT "shared-rand-current-value"
/** @brief netdoc keyword: the shared-rand-previous-value line (NUM_REVEALS
 * VALUE).
 * Cite: docs/torspec/spec/dir-spec/consensus-formats.md:409-418 and
 * docs/torspec/spec/rend-spec/shared-random.md:13-18 */
#define TOR_ND_SR_PREVIOUS "shared-rand-previous-value"
/** @brief cap on the flag tokens kept from the known-flags line. */
#define TOR_ND_KNOWN_FLAGS_MAX 64
/** @brief cap on the signature sections kept from one consensus. */
#define TOR_ND_SIGNATURES_MAX 32

/** @brief Microdescriptor items: the canonical first item of every document, so
 * it also marks document boundaries in concatenated batch responses.
 * Cite: docs/torspec/spec/dir-spec/computing-microdescriptors.md */
#define TOR_MD_FIRST_ITEM "onion-key"
/** @brief microdescriptor item line: the ntor onion key, 32 base64 bytes. */
#define TOR_MD_NTOR_ONION_KEY "ntor-onion-key "
/** @brief microdescriptor item line: the ed25519 identity, 32 base64 bytes. */
#define TOR_MD_ID_ED25519 "id ed25519 "
/** @brief microdescriptor item line: the rsa1024 identity, a 20-byte SHA-1
 * digest in base64. */
#define TOR_MD_ID_RSA1024 "id rsa1024 "
/** @brief microdescriptor item line: accepted exit-policy ranges. */
#define TOR_MD_P_ACCEPT "p accept "
/** @brief microdescriptor item line: rejected exit-policy ranges. */
#define TOR_MD_P_REJECT "p reject "

/** @brief v3 onion service descriptor items: the mandatory first line
 * hs-descriptor <version>.
 * Cite: docs/torspec/spec/rend-spec/hsdesc-outer.md:8,16,30,42,60,71 */
#define TOR_HS_KEYWORD "hs-descriptor"
/** @brief v3 onion service descriptor item: descriptor-lifetime line,
 * minutes 30 to 720, exactly once. */
#define TOR_HS_LIFETIME "descriptor-lifetime"
/** @brief v3 onion service descriptor item: the signing-key certificate
 * line. */
#define TOR_HS_CERT "descriptor-signing-key-cert"
/** @brief v3 onion service descriptor item: the revision counter, exactly
 * once. */
#define TOR_HS_REV "revision-counter"
/** @brief v3 onion service descriptor item: the superencrypted blob line. */
#define TOR_HS_SUPER "superencrypted"
/** @brief v3 onion service descriptor item: the descriptor signature line. */
#define TOR_HS_SIG "signature"

/** @brief PEM-style delimiters used inside netdoc objects: the line opening
 * an armored block. */
#define TOR_PEM_BEGIN "-----BEGIN"
/** @brief PEM-style delimiters used inside netdoc objects: the line closing
 * an armored block. */
#define TOR_PEM_END "-----END"

/** @brief cache file name of the stored consensus.
 * Document and cache naming (our state layout; mirrors tor cached-* files). */
#define TOR_DOC_CONSENSUS "consensus.txt"
/** @brief printf format of the cache file name for one authority
 * key-certificate dump. */
#define TOR_DOC_KEYSALL_FMT "keysall_%d.txt"
/** @brief printf format of the cache file name for one microdescriptor,
 * keyed by hex digest. */
#define TOR_DOC_MD_FMT "md_%s.txt"
/** @brief directory name under the system temp path that holds the document
 * cache. */
#define TOR_CACHE_SUBDIR "tormin-cache"
#define TOR_CACHE_CHUNK 8192 /**< staging size, in bytes, for cache file I/O. */

/** @brief select() granularity in pumps (ms).
 * Engineering budgets (NOT protocol values): polling granularity, HTTP
 * deadlines, candidate-sampling limits, retry ceilings. */
#define POLL_STEP_MS 20           /* select() granularity in pumps */
#define DIR_ATTEMPT_MAX_MS 30000  /**< per HTTP attempt ceiling (ms). */
#define DIR_ATTEMPT_MIN_MS 1500   /**< no new try with less left (ms). */
#define DIR_ATTEMPT_FLOOR_MS 5000 /**< per fallback-dir attempt floor (ms). */
#define DIR_BODY_MIN_OK 2000      /**< a valid consensus is well above this. */
#define DIR_BODY_MAX 16777216     /**< hard ceiling on any dir GET body. */
#define TOR_PORT_MAX 65535u       /**< widest uint16 port (wire truth). */
#define DIR_ROUND_NAP_MS 15000    /**< sleep between fetch rounds (ms). */
#define DIR_MD_FETCH_MS 12000     /**< microdesc batch GET deadline (ms). */
#define KEYS_FETCH_MS 15000       /**< key-certificate GET deadline (ms). */
/** @brief v3 onion-service descriptor lookups: the whole-call budget (ms).
 * Engineering budgets, NOT protocol values; the per-GET cap and the
 * per-attempt floor are the two constants below; the protocol side is
 * docs/torspec/spec/rend-spec/deriving-keys.md#urls. */
#define HS_FETCH_BUDGET_MS 30000
/** @brief per-GET cap (ms) for one descriptor-fetch attempt. */
#define HS_FETCH_ATTEMPT_MS 10000
/** @brief per-attempt floor (ms) of the descriptor-fetch budget. */
#define HS_FETCH_MIN_LEFT_MS 500
#define DIRECT_FETCH_MS 10000 /**< override-dir (tests) GET deadline (ms). */
#define CH_CONNECT_TIMEOUT_MS 15000   /**< TCP connect budget (ms). */
#define CH_SETUP_TIMEOUT_MS 25000     /**< channel handshake budget (ms). */
#define EXTEND_WAIT_MS 30000          /**< EXTEND2 round-trip ceiling (ms). */
#define BUILD_MAX_ATTEMPTS 12         /**< circuit-build retries per call. */
#define CANDIDATE_POOL 64             /**< sampled candidates per role. */
#define CANDIDATE_PICK_TRIALS 400     /**< weighted sampling give-up limit. */
#define CREATED2_WAIT_MS 25000        /**< first-hop handshake ceiling (ms). */
#define OPEN_STREAM_WAIT_MS 30000     /**< CLI wait BEGIN->CONNECTED (ms). */
#define STREAM_WRITE_WAIT_MS 20000    /**< CLI: DATA send window (ms). */
#define STREAM_READ_WAIT_MS 25000     /**< CLI: response read ceiling (ms). */
#define CLI_DEFAULT_TIMEOUT_MS 120000 /**< --timeout default (ms). */
#define RESOLVE_WAIT_MS 20000         /**< CLI wait RESOLVE->RESOLVED (ms). */
#define CONS_GROW_INIT 4096           /**< relay-array growth block. */
#define HTTP_REQ_BUF 4096             /**< request-line + headers staging. */
#define RECV_BUF 4096                 /**< socket read staging (bytes). */
#define ADDR_BUF 256                  /**< host text capacity (bytes). */
#define URL_BUF 512                   /**< path + query capacity (bytes). */
#define EXT2_BODY_BUF 512             /**< EXTENDED2 hdata capture (bytes). */
#define BUF_COMPACT_MIN 4096          /**< tm_buf compaction threshold. */
#define MOCK_JOIN_MS 2000             /**< mock thread join deadline (ms). */
#define SOCKS_WAIT_MS 15000           /**< per RESOLVE/DATA wait (ms). */
/** @brief STREAM_DATA payload per cell: a conservative chunk; spec max 498.
 * Cite: docs/torspec/spec/tor-spec/relay-cells.md */
#define TOR_STREAM_DATA_CHUNK 495
#define TM_SHA1_HEX_LEN 40 /**< length in hex characters of a SHA-1 digest. */
/** @brief variable cell body ceiling: the Length field is 2 octets, so 65535.
 * Length field width of variable cells. */
#define TOR_VAR_CELL_BODY_MAX 65535u
/** @brief largest relay Data a cell body can carry: 509 minus the 11-octet
 * envelope. */
#define TOR_RELAY_DATA_MAX (TOR_CELL_BODY_LEN - TOR_RELAY_HDR_LEN)
/** @brief seconds per hour, the unit step of certificate expiry arithmetic. */
#define TOR_SECONDS_PER_HOUR 3600

/** @brief ed25519 signature tail of every Tor certificate: 64 bytes, taken as
 * the last bytes of the DER and verified over everything before them.
 * Cite: docs/torspec/spec/cert-spec.md */
#define TOR_CERT_SIG_LEN 64
/** @brief decoded-length floor below which a certificate is rejected before
 * parsing; not the smallest structurally possible certificate, which is far
 * larger.
 * Cite: docs/torspec/spec/cert-spec.md:32-45 */
#define TOR_CERT_MIN_DER 40

#endif /* TORMIN_PROTO_H */
