/* tormin — relay message envelope (docs/torspec/spec/tor-spec/relay-cells.md)
 */
#ifndef TORMIN_RELAYMSG_H
#define TORMIN_RELAYMSG_H
#include <stdint.h>
#include <stddef.h>
#include "../common/util.h"

#define TM_CIRC_WINDOW                                                         \
    1000 /* docs/torspec/spec/tor-spec/flow-control.md: DATA-cell windows      \
          */
#define TM_SENDME_INCR 100
#define TM_SENDME_VER0 0
#define TM_SENDME_VER1 1

#define TM_RELAY_HEADER_LEN 11 /* cmd|recog|strid|digest|len */
#define TM_RELAY_BODY_LEN 509

/* commands */
#define TM_RELAY_SENDME 5 /* relay-cells table: 5 */
#define TM_RELAY_BEGIN 1
#define TM_RELAY_DATA 2
#define TM_RELAY_END 3
#define TM_RELAY_CONNECTED 4
#define TM_RELAY_EXTEND 6
#define TM_RELAY_EXTENDED 7
#define TM_RELAY_TRUNCATE 8
#define TM_RELAY_TRUNCATED 9
#define TM_RELAY_DROP 10
#define TM_RELAY_RESOLVE 11
#define TM_RELAY_RESOLVED 12
#define TM_RELAY_BEGIN_DIR 13
#define TM_RELAY_EXTEND2 14
#define TM_RELAY_EXTENDED2 15

/* END reason codes (docs/torspec/spec/tor-spec/closing-streams.md — 1-byte
 * reason) */
#define TM_END_OK 1 /* legacy alias == REASON_MISC */
#define TM_END_REASON_MISC 1
#define TM_END_REASON_RESOLVEFAILED 2
#define TM_END_REASON_CONNECTREFUSED 3
#define TM_END_REASON_EXITPOLICY 4
#define TM_END_REASON_DESTROY 5
#define TM_END_REASON_DONE 6
#define TM_END_REASON_TIMEOUT 7
#define TM_END_REASON_NOROUTE 8
#define TM_END_REASON_HIBERNATING 9
#define TM_END_REASON_INTERNAL 10
#define TM_END_REASON_RESOURCELIMIT 11
#define TM_END_REASON_CONNRESET 12
#define TM_END_REASON_TORPROTOCOL 13
#define TM_END_REASON_NOTDIRECTORY 14

/* RESOLVED answer types (docs/torspec/spec/tor-spec/remote-hostname-lookup.md)
 */
#define TM_RES_TYPE_ERROR 0xF0
#define TM_RES_TYPE_ERROR_INV 0xF1 /* invalid/unsupported: same handling */
#define TM_RES_TYPE_HOSTNAME 0x00  /* PTR answer: hostname */
#define TM_RES_TYPE_IPV4 0x04      /* A answer: 4-octet IPv4 */
#define TM_RES_TYPE_IPV6                                                       \
    0x06 /* AAAA answer: 16 octets (skip in an                                 \
          * A-only walk; remote-hostname-lookup.md) */

/* Build a 509-byte body with digest=0 and recognized=0: out (inout: body
 * appended), cmd/streamid (in), data (in: dl bytes), dl (in: byte count).
 * Returns 0, -1 if dl overflows the body. */
int tm_relay_encode (tm_buf * out, uint8_t cmd, uint16_t streamid,
                     const void * data, size_t dl);
/* Interpret a 509-byte (post-peel) body: body (in: len bytes), len (in:
 * byte count); cmd/streamid/data/dl/recognized (out: data points into
 * body). recognized: field nonzero. Returns 0, -1 if body < 11-byte
 * header. */
int tm_relay_decode (const uint8_t * body, size_t len, uint8_t * cmd,
                     uint16_t * streamid, const uint8_t ** data, size_t * dl,
                     int * recognized);
/* The 4 digest bytes inside the 509-byte body (offsets 5..8) */
#define TM_RELAY_DIGEST_OFF 5
#endif
