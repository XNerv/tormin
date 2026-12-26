/**
 * @file
 * @brief Protocol constants, netdoc grammar keywords, URL shapes and
 * engineering budgets - the single source of wire truth for tormin.
 * Protocol values cite their normative home in the Tor specification, vendored
 * in this repo under docs/torspec/spec/ (page index:
 * docs/torspec/spec/SUMMARY.md); engineering budgets and cache names are
 * identified as local choices. For line-keyword macros, parse sites must match
 * the token exactly. Unless the macro value already includes the required
 * trailing space, the payload starts at (keyword length + 1) bytes past the
 * line start; macros with a trailing space already include that byte. Circuit
 * flow-control constants are outside this registry.
 * @par Spec
 * - docs/torspec/spec/tor-spec/preliminaries.md
 * - docs/torspec/spec/tor-spec/relay-cells.md
 * - docs/torspec/spec/tor-spec/create-created-cells.md
 * - docs/torspec/spec/tor-spec/negotiating-channels.md
 * - docs/torspec/spec/dir-spec/netdoc.md
 * - docs/torspec/spec/dir-spec/consensus-formats.md
 * - docs/torspec/spec/dir-spec/creating-key-certificates.md
 * - docs/torspec/spec/dir-spec/general-use-http-urls.md
 * - docs/torspec/spec/dir-spec/computing-microdescriptors.md
 * - docs/torspec/spec/dir-spec/directory-cache-operation.md
 * - docs/torspec/spec/rend-spec/deriving-keys.md
 * - docs/torspec/spec/rend-spec/hsdesc-outer.md
 * - docs/torspec/spec/rend-spec/shared-random.md
 * - docs/torspec/spec/cert-spec.md
 */
#ifndef TORMIN_PROTO_H
#define TORMIN_PROTO_H
#include <stdint.h>

/**
 * @brief CELL_BODY_LEN: the 509-byte body of every fixed-size cell.
 * Cell geometry - docs/torspec/spec/tor-spec/cell-packet-format.md +
 * docs/torspec/spec/tor-spec/preliminaries.md
 */
#define TOR_CELL_BODY_LEN 509

/**
 * @brief Command-field contribution (1 octet) to fixed-cell overhead before
 * link version 4; CircID overhead is separate.
 * For v < 4, CircID is 2 octets and the complete pre-body overhead is 3
 * octets; this macro is not that complete overhead.
 * docs/torspec/spec/tor-spec/preliminaries.md#msg-len
 */
#define TOR_CELL_OVERHEAD_V 1
/**
 * @brief Complete pre-body overhead for link 4: a 4-octet CircID plus the
 * 1-octet Command field.
 * docs/torspec/spec/tor-spec/preliminaries.md#msg-len
 */
#define TOR_CELL_OVERHEAD_4 5

/**
 * @brief Lowest link protocol version offered by this implementation: 3.
 * Link protocol versions we speak -
 * docs/torspec/spec/tor-spec/negotiating-channels.md#VERSIONS-cells
 */
#define TOR_LINK_VERSION_MIN 3

/**
 * @brief Highest link protocol version offered by this implementation: 4,
 * with a 4-octet CircID. This is the implemented range, not every version in
 * the specification.
 * Link protocol versions we speak -
 * docs/torspec/spec/tor-spec/negotiating-channels.md#VERSIONS-cells
 */
#define TOR_LINK_VERSION_MAX 4

/**
 * @brief Relay-cell envelope: offset of the 1-octet Command field.
 * Relay-cell envelope - docs/torspec/spec/tor-spec/relay-cells.md
 * (Command|Recognized|StreamID|Digest|Length)
 */
#define TOR_RELAY_CMD_OFF 0

/**
 * @brief Offset of the 2-octet Recognized field. A nonzero value is the
 * encrypted-cell recognition hint; it does not mean the relay command is
 * understood.
 */
#define TOR_RELAY_REC_OFF 1

/**
 * @brief Relay-cell envelope: offset of the 2-octet big-endian StreamID.
 */
#define TOR_RELAY_SID_OFF 3
/**
 * @brief Offset of the 4-octet Digest field in the relay-cell envelope.
 */
#define TOR_RELAY_DIG_OFF 5
/**
 * @brief Offset of the 2-octet big-endian Length field in the relay-cell
 * envelope.
 */
#define TOR_RELAY_LEN_OFF 9

/**
 * @brief Relay-cell envelope size: 11 octets before Data
 * (Command+Recognized+StreamID+Digest+Length).
 */
#define TOR_RELAY_HDR_LEN 11

/**
 * @brief HDATA handshake type 0x0002: ntor, called ntor-v2 in this repository;
 * PROTOID is "ntor-curve25519-sha256-1".
 * Handshake types - docs/torspec/spec/tor-spec/create-created-cells.md#CREATE
 * and docs/torspec/spec/tor-spec/create-created-cells.md#ntor
 */
#define TOR_HTYPE_NTOR 0x0002

/**
 * @brief HDATA handshake type 0x0003: ntor-v3, ntor with extra data.
 * The implementation selects it when only the Ed25519 identity is known
 * (ADR-003); that selection is local policy, not an HTYPE encoding rule.
 * Handshake types - docs/torspec/spec/tor-spec/create-created-cells.md#CREATE
 * and docs/torspec/spec/tor-spec/create-created-cells.md#ntor-v3
 */
#define TOR_HTYPE_NTOR_V3 0x0003

/**
 * @brief EXTEND2 link specifier 0x00: TLS over TCP on IPv4, with a 4-octet
 * network-order address and a 2-octet big-endian ORPort.
 * Link specifiers for EXTEND2 -
 * docs/torspec/spec/tor-spec/create-created-cells.md#EXTEND
 */
#define TOR_LS_IPV4 0x00

/**
 * @brief Legacy RSA identity link specifier: SHA1(DER(KP_relayid_rsa)), 20
 * octets. See docs/torspec/spec/tor-spec/create-created-cells.md#EXTEND.
 */
#define TOR_LS_DIGEST 0x02
/**
 * @brief Ed25519 identity link specifier: KP_relayid_ed, 32 octets. See
 * docs/torspec/spec/tor-spec/create-created-cells.md#EXTEND.
 */
#define TOR_LS_ED25519 0x03

/**
 * @brief Directory path: the current consensus in microdesc format.
 * Directory HTTP paths - docs/torspec/spec/dir-spec/general-use-http-urls.md
 */
#define TOR_DIR_CONSENSUS_MD "/tor/status-vote/current/consensus-microdesc"

/**
 * @brief Directory path: every authority key certificate in one document.
 * Directory HTTP paths - docs/torspec/spec/dir-spec/general-use-http-urls.md
 */
#define TOR_DIR_KEYS_ALL "/tor/keys/all"

/**
 * @brief Directory path prefix for a microdescriptor digest list.
 * Directory HTTP paths - docs/torspec/spec/dir-spec/general-use-http-urls.md
 */
#define TOR_DIR_MICRO_PREFIX "/tor/micro/d/"

/**
 * @brief v3 onion service descriptors: GET /tor/hs/3/z with z the base64 of
 * the blinded public key; the .z suffix is not supported on these URLs.
 * See docs/torspec/spec/rend-spec/deriving-keys.md#urls
 */
#define TOR_DIR_HS3_PREFIX "/tor/hs/3/"

/**
 * @brief Digests per /tor/micro/d/ GET: the spec ceiling is 92
 * (directory-cache-operation.md); 64 keeps the conservative 44-char-per-digest
 * URL allocation inside HTTP_REQ_BUF (actual unpadded tokens are 43 chars).
 * See docs/torspec/spec/dir-spec/directory-cache-operation.md,
 * anchor #download-md-from-auth.
 */
#define TOR_MD_BATCH_MAX 64

/**
 * @brief netdoc keyword: the consensus line declaring the document format
 * version.
 * Netdoc grammar keywords (docs/torspec/spec/dir-spec/consensus-formats.md and
 * docs/torspec/spec/dir-spec/creating-key-certificates.md): parse sites must
 * match these exactly; the payload of each line starts at (keyword length + 1)
 * bytes past the line start.
 */
#define TOR_ND_VERSION "network-status-version"

/**
 * @brief Netdoc vote-status keyword; the full-consensus parser checks for the
 * "vote-status consensus" prefix.
 */
#define TOR_ND_VOTE_STATUS "vote-status"

/**
 * @brief Netdoc consensus-method keyword; when present, its value is parsed as
 * an unsigned decimal in the range 0..65535.
 */
#define TOR_ND_CONSENSUS_METHOD "consensus-method"

/**
 * @brief Netdoc validity-start timestamp. Fewer than six numeric fields reject
 * the document; text after the sixth field is ignored and numeric ranges are
 * not validated.
 */
#define TOR_ND_VALID_AFTER "valid-after"

/**
 * @brief Netdoc fresh-until timestamp; parse failures are ignored by the
 * consensus parser. Text after the sixth field is ignored and numeric ranges
 * are not validated.
 */
#define TOR_ND_FRESH_UNTIL "fresh-until"

/**
 * @brief Netdoc validity-end timestamp. Fewer than six numeric fields reject
 * the document; text after the sixth field is ignored and numeric ranges are
 * not validated.
 */
#define TOR_ND_VALID_UNTIL "valid-until"

/**
 * @brief netdoc keyword: the consensus line listing the router flags it may
 * set.
 */
#define TOR_ND_KNOWN_FLAGS "known-flags"

/**
 * @brief Netdoc keyword introducing a directory authority entry.
 * The arguments are nickname, fingerprint, hostname, IP address, DirPort and
 * ORPort. See docs/torspec/spec/dir-spec/consensus-formats.md#item:dir-source.
 */
#define TOR_ND_DIR_SOURCE "dir-source"

/**
 * @brief Netdoc keyword: first line of an authority key certificate document;
 * version 3, at start, exactly once.
 * See docs/torspec/spec/dir-spec/creating-key-certificates.md,
 * anchor #item:dir-key-certificate-version.
 */
#define TOR_ND_KEY_CERT_VERSION "dir-key-certificate-version"

/**
 * @brief Netdoc keyword: authority key-certificate signature item, at end,
 * exactly once. The signed prefix includes the newline after this keyword
 * line.
 * See docs/torspec/spec/dir-spec/creating-key-certificates.md,
 * anchor #item:dir-key-certification,
 * and docs/torspec/spec/dir-spec/netdoc.md#signing.
 */
#define TOR_ND_KEY_CERTIFICATION "dir-key-certification"

/**
 * @brief Netdoc keyword: authority key-certificate expiry date and time.
 * See docs/torspec/spec/dir-spec/creating-key-certificates.md,
 * anchor #item:dir-key-expires.
 */
#define TOR_ND_KEY_EXPIRES "dir-key-expires"

/**
 * @brief Netdoc keyword: a signature line. The signed prefix includes
 * everything through the first recorded directory-signature keyword and its
 * following space, not the following newline. See
 * docs/torspec/spec/dir-spec/consensus-formats.md#item:directory-signature.
 */
#define TOR_ND_SIGNATURE "directory-signature"

/**
 * @brief netdoc keyword: the algorithm token after directory-signature
 * naming SHA-256.
 * The specification also permits sha1 and defaults to sha1 when the token is
 * omitted. See docs/torspec/spec/dir-spec/consensus-formats.md,
 * anchor #item:directory-signature.
 */
#define TOR_ND_ALG_SHA256 "sha256"

/**
 * @brief Text marker searched inside w lines; an unsuffixed decimal value is
 * bandwidth in kilobytes per second. The parser multiplies an M suffix by 1000
 * and a G suffix by 1000000; it does not convert to kilobits per second.
 * See docs/torspec/spec/dir-spec/consensus-formats.md#item:w.
 */
#define TOR_ND_BANDWIDTH "Bandwidth="

/**
 * @brief netdoc keyword: the shared-rand-current-value line (NUM_REVEALS
 * VALUE).
 * See docs/torspec/spec/dir-spec/consensus-formats.md,
 * anchor #item:shared-rand-current-value, and
 * docs/torspec/spec/rend-spec/shared-random.md
 */
#define TOR_ND_SR_CURRENT "shared-rand-current-value"

/**
 * @brief netdoc keyword: the shared-rand-previous-value line (NUM_REVEALS
 * VALUE).
 * See docs/torspec/spec/dir-spec/consensus-formats.md,
 * anchor #item:shared-rand-current-value, and
 * docs/torspec/spec/rend-spec/shared-random.md
 */
#define TOR_ND_SR_PREVIOUS "shared-rand-previous-value"

/**
 * @brief cap on the flag tokens kept from the known-flags line.
 */
#define TOR_ND_KNOWN_FLAGS_MAX 64

/**
 * @brief cap on the signature sections kept from one consensus.
 */
#define TOR_ND_SIGNATURES_MAX 32

/**
 * @brief Microdescriptor items: the canonical first item of every document, so
 * it also marks document boundaries in concatenated batch responses.
 * See docs/torspec/spec/dir-spec/computing-microdescriptors.md
 */
#define TOR_MD_FIRST_ITEM "onion-key"

/**
 * @brief Microdescriptor ntor-onion-key line: the 32-octet Curve25519 key
 * KP_ntor in base64; padding depends on the consensus method. The trailing
 * space is part of the macro value.
 * See docs/torspec/spec/dir-spec/computing-microdescriptors.md,
 * anchor #item:ntor-onion-key.
 */
#define TOR_MD_NTOR_ONION_KEY "ntor-onion-key "

/**
 * @brief Microdescriptor Ed25519 identity line: the 32-octet KP_relayid_ed in
 * base64 without trailing padding; the trailing space is part of the macro
 * value. See
 * docs/torspec/spec/dir-spec/computing-microdescriptors.md#item:id:ed25519.
 */
#define TOR_MD_ID_ED25519 "id ed25519 "

/**
 * @brief Microdescriptor RSA1024 identity line: the 20-octet SHA-1 digest
 * SHA1(DER(KP_relayid_rsa)) in base64 without trailing padding; the trailing
 * space is part of the macro value. See
 * docs/torspec/spec/dir-spec/computing-microdescriptors.md#item:id:rsa1024.
 */
#define TOR_MD_ID_RSA1024 "id rsa1024 "

/**
 * @brief Microdescriptor p accept line with a PortList, at most once; the
 * trailing space is part of the macro value. See
 * docs/torspec/spec/dir-spec/computing-microdescriptors.md#item:p.
 */
#define TOR_MD_P_ACCEPT "p accept "

/**
 * @brief Microdescriptor p reject line with a PortList, at most once; the
 * trailing space is part of the macro value. See
 * docs/torspec/spec/dir-spec/computing-microdescriptors.md#item:p.
 */
#define TOR_MD_P_REJECT "p reject "

/**
 * @brief v3 onion service descriptor item: the mandatory first line
 * hs-descriptor <version>, with version 3 and exactly one occurrence.
 * See docs/torspec/spec/rend-spec/hsdesc-outer.md (outer-wrapper grammar).
 */
#define TOR_HS_KEYWORD "hs-descriptor"

/**
 * @brief v3 onion service descriptor item: descriptor-lifetime line with
 * LifetimeMinutes from 30 to 720, exactly once.
 * See docs/torspec/spec/rend-spec/hsdesc-outer.md.
 */
#define TOR_HS_LIFETIME "descriptor-lifetime"

/**
 * @brief v3 onion service descriptor item: the signing-key certificate line,
 * exactly once, with an ED25519 CERT Object.
 * See docs/torspec/spec/rend-spec/hsdesc-outer.md#descriptor-signing-key-cert.
 */
#define TOR_HS_CERT "descriptor-signing-key-cert"

/**
 * @brief v3 onion service descriptor item: the revision counter, exactly
 * once; implementations must be able to parse 64-bit values.
 * See docs/torspec/spec/rend-spec/hsdesc-outer.md.
 */
#define TOR_HS_REV "revision-counter"

/**
 * @brief v3 onion service descriptor item: the superencrypted blob line,
 * exactly once. See docs/torspec/spec/rend-spec/hsdesc-outer.md.
 */
#define TOR_HS_SUPER "superencrypted"

/**
 * @brief v3 onion service descriptor item: the descriptor signature line,
 * exactly once at end. See docs/torspec/spec/rend-spec/hsdesc-outer.md.
 */
#define TOR_HS_SIG "signature"

/**
 * @brief Prefix of an opening netdoc armor line.
 * A space, one or more space-separated label keywords, and closing hyphens
 * follow this prefix; the line ends with LF.
 * See docs/torspec/spec/dir-spec/netdoc.md#netdoc-syntax.
 */
#define TOR_PEM_BEGIN "-----BEGIN"

/**
 * @brief Prefix of a closing netdoc armor line.
 * A space, one or more space-separated label keywords, and closing hyphens
 * follow this prefix; the line ends with LF. The BEGIN and END labels must
 * match. See docs/torspec/spec/dir-spec/netdoc.md#netdoc-syntax.
 */
#define TOR_PEM_END "-----END"

/**
 * @brief Document-store key for the stored consensus (local naming; the
 * reference filesystem store maps the key to a file name).
 */
#define TOR_DOC_CONSENSUS "consensus.txt"

/**
 * @brief Printf format for one authority key-certificate store key; %d is the
 * authority index. The reference filesystem store maps the key to a file name.
 */
#define TOR_DOC_KEYSALL_FMT "keysall_%d.txt"

/**
 * @brief Printf format for one microdescriptor store key; %s is the hex digest.
 * The reference filesystem store maps the key to a file name.
 */
#define TOR_DOC_MD_FMT "md_%s.txt"

/**
 * @brief directory name under the system temp path that holds the document
 * cache.
 */
#define TOR_CACHE_SUBDIR "tormin-cache"

/**
 * @brief Cache chunk size in bytes (local engineering constant).
 */
#define TOR_CACHE_CHUNK 8192

/**
 * @brief Poll/readable wait interval used by pump loops (ms).
 * Local engineering budget, not a protocol value; the related constants below
 * cover HTTP deadlines, candidate-sampling limits and retry ceilings.
 */
#define POLL_STEP_MS 20

/**
 * @brief Per-authority-attempt timeout slice cap (ms).
 */
#define DIR_ATTEMPT_MAX_MS 30000

/**
 * @brief Do not start another authority attempt when less than or equal to
 * this many milliseconds remain.
 */
#define DIR_ATTEMPT_MIN_MS 1500

/**
 * @brief Minimum timeout slice assigned to a fallback-directory
 * attempt (ms).
 */
#define DIR_ATTEMPT_FLOOR_MS 5000

/**
 * @brief Directory response body-length threshold in bytes; a qualifying 200
 * response must exceed it.
 */
#define DIR_BODY_MIN_OK 2000

/**
 * @brief Maximum accepted Content-Length value for a directory response
 * (bytes). This checks the header promise; it does not limit bytes received.
 */
#define DIR_BODY_MAX 16777216

/**
 * @brief Maximum uint16_t numeric value (65535); this is a parser/storage
 * ceiling, not a claim that port 0 is valid on the wire.
 */
#define TOR_PORT_MAX 65535u

/**
 * @brief Maximum sleep between fetch rounds (ms).
 */
#define DIR_ROUND_NAP_MS 15000

/**
 * @brief Microdescriptor batch GET timeout budget (ms).
 */
#define DIR_MD_FETCH_MS 12000

/**
 * @brief Key-certificate GET timeout budget (ms).
 */
#define KEYS_FETCH_MS 15000

/**
 * @brief v3 onion-service descriptor lookups: the whole-call budget (ms).
 * Engineering budgets, NOT protocol values; the per-GET cap and the
 * per-attempt floor are the two constants below; the protocol side is
 * docs/torspec/spec/rend-spec/deriving-keys.md#urls.
 */
#define HS_FETCH_BUDGET_MS 30000

/**
 * @brief Per-GET timeout cap (ms) for one descriptor-fetch attempt.
 */
#define HS_FETCH_ATTEMPT_MS 10000

/**
 * @brief Per-attempt floor (ms) of the descriptor-fetch budget.
 */
#define HS_FETCH_MIN_LEFT_MS 500

/**
 * @brief Override-directory (tests) GET timeout budget (ms).
 */
#define DIRECT_FETCH_MS 10000

/**
 * @brief TCP connect budget (ms).
 */
#define CH_CONNECT_TIMEOUT_MS 15000

/**
 * @brief channel handshake budget (ms).
 */
#define CH_SETUP_TIMEOUT_MS 25000

/**
 * @brief EXTEND2 wait timeout budget (ms).
 */
#define EXTEND_WAIT_MS 30000

/**
 * @brief Maximum circuit-build attempts per call.
 */
#define BUILD_MAX_ATTEMPTS 12

/**
 * @brief Sampled-candidate capacity per role.
 */
#define CANDIDATE_POOL 64

/**
 * @brief Weighted-sampling give-up limit (trial count).
 */
#define CANDIDATE_PICK_TRIALS 400

/**
 * @brief First-hop handshake wait budget (ms).
 */
#define CREATED2_WAIT_MS 25000

/**
 * @brief CLI BEGIN-to-CONNECTED wait budget (ms).
 */
#define OPEN_STREAM_WAIT_MS 30000

/**
 * @brief CLI DATA-send timeout budget (ms).
 */
#define STREAM_WRITE_WAIT_MS 20000

/**
 * @brief CLI response-read timeout budget (ms).
 */
#define STREAM_READ_WAIT_MS 25000
/**
 * @brief Default CLI --timeout value in milliseconds.
 */
#define CLI_DEFAULT_TIMEOUT_MS 120000

/**
 * @brief CLI wait RESOLVE->RESOLVED (ms).
 */
#define RESOLVE_WAIT_MS 20000

/**
 * @brief Initial relay-array capacity in entries; later growth doubles it.
 */
#define CONS_GROW_INIT 4096

/**
 * @brief Request-line and headers staging capacity in bytes.
 */
#define HTTP_REQ_BUF 4096

/**
 * @brief Socket read staging size (bytes).
 */
#define RECV_BUF 4096

/**
 * @brief Host text capacity (bytes).
 */
#define ADDR_BUF 256

/**
 * @brief Path plus query capacity (bytes).
 */
#define URL_BUF 512

/**
 * @brief EXTENDED2 relay-message payload capture (bytes), including the
 * 2-octet HLEN field and HDATA; this is a local buffer-size choice.
 */
#define EXT2_BODY_BUF 512

/**
 * @brief tm_buf compaction threshold in consumed bytes; compaction requires
 * off to be strictly greater than this value and off * 2 to be greater than
 * len. Draining the payload resets the counters instead.
 */
#define BUF_COMPACT_MIN 4096

/**
 * @brief mock thread join deadline (ms).
 */
#define MOCK_JOIN_MS 2000

/**
 * @brief Per-RESOLVE/DATA wait timeout budget (ms).
 */
#define SOCKS_WAIT_MS 15000

/**
 * @brief DATA payload per cell: a conservative chunk; the relay envelope
 * leaves at most 498 Data octets.
 * See docs/torspec/spec/tor-spec/relay-cells.md#relay-cells.
 */
#define TOR_STREAM_DATA_CHUNK 495

/**
 * @brief length in hex characters of a SHA-1 digest.
 */
#define TM_SHA1_HEX_LEN 40

/**
 * @brief Variable cell body ceiling in bytes: the 2-octet Length field allows
 * 65535.
 */
#define TOR_VAR_CELL_BODY_MAX 65535u

/**
 * @brief largest relay Data a cell body can carry: 509 minus the 11-octet
 * envelope.
 */
#define TOR_RELAY_DATA_MAX (TOR_CELL_BODY_LEN - TOR_RELAY_HDR_LEN)

/**
 * @brief seconds per hour, the unit step of certificate expiry arithmetic.
 */
#define TOR_SECONDS_PER_HOUR 3600

/**
 * @brief Tor Ed25519 certificate signature tail: 64 octets, taken as the last
 * octets of the DER and verified over everything before them. This is not the
 * signature length of every Tor certificate format.
 * See docs/torspec/spec/cert-spec.md#ed-certs.
 */
#define TOR_CERT_SIG_LEN 64

/**
 * @brief Local parser precheck floor (40 octets) for Tor Ed25519 certificate
 * DER; inputs below it are rejected before field parsing. This is not a
 * normative minimum certificate length.
 * See docs/torspec/spec/cert-spec.md#ed-certs.
 */
#define TOR_CERT_MIN_DER 40

#endif /* TORMIN_PROTO_H */
