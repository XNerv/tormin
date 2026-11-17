/* tormin — protocol constants (single source of wire truth)
 * Each value cites its normative home in the Tor specification, published at
 * https://spec.torproject.org/ . */
#ifndef TORMIN_PROTO_H
#define TORMIN_PROTO_H
#include <stdint.h>

/* Cell geometry — tor-spec/cell-packet-format.md + preliminaries.md */
#define TOR_CELL_BODY_LEN   509          /* CELL_BODY_LEN */
#define TOR_CELL_OVERHEAD_V 1            /* command octet, link <4 fixed cells */
#define TOR_CELL_OVERHEAD_4 5            /* CircID(4)+command, link 4 */

/* Link protocol versions we speak — tor-spec/negotiating-channels.md */
#define TOR_LINK_VERSION_MIN 3
#define TOR_LINK_VERSION_MAX 4

/* Relay-cell envelope — tor-spec/relay-cells.md (Command|Recognized|StreamID|
 * Digest|Length) */
#define TOR_RELAY_CMD_OFF   0
#define TOR_RELAY_REC_OFF   1
#define TOR_RELAY_SID_OFF   3
#define TOR_RELAY_DIG_OFF   5            /* 4 octets */
#define TOR_RELAY_LEN_OFF   9            /* 2 octets */
#define TOR_RELAY_HDR_LEN   11

/* Handshake types — tor-spec/create-created-cells.md#CREATE */
#define TOR_HTYPE_NTOR      0x0002
#define TOR_HTYPE_NTOR_V3   0x0003

/* Link specifiers for EXTEND2 — tor-spec/create-created-cells.md#EXTEND */
#define TOR_LS_IPV4         0x00         /* len 6: addr(4)+port(2) */
#define TOR_LS_DIGEST       0x02         /* len 20: SHA1(DER(KP_relayid_rsa)) */
#define TOR_LS_ED25519      0x03         /* len 32: KP_relayid_ed */

/* Directory HTTP paths — dir-spec/general-use-http-urls.md */
#define TOR_DIR_CONSENSUS_MD "/tor/status-vote/current/consensus-microdesc"
#define TOR_DIR_KEYS_ALL     "/tor/keys/all"
#define TOR_DIR_MICRO_PREFIX "/tor/micro/d/"
#define TOR_MD_BATCH_MAX     20          /* URL length kept under the ~1 KB cap */

/* Circuit flow control — tor-spec/flow-control.md (legacy windows) */
#define TOR_CIRC_WINDOW     1000
#define TOR_SENDME_INCR     100

#endif /* TORMIN_PROTO_H */
