/**
 * @file
 * @brief tormin - the relay-message envelope: the wire constants and the two
 * codec calls every relay cell carries inside its body.
 *
 * Declares the relay command identifiers, the RELAY_END reason codes, the
 * RESOLVED answer types and the legacy flow-control window constants, plus the
 * pair tm_relay_encode()/tm_relay_decode() that relaymsg.c implements. Three
 * things must be known before the first prototype: every relay message is one
 * fixed 509-byte body (11 header octets, Length payload octets, the rest
 * padding); the Digest octets are left zero here for the onion layer to stamp;
 * and the payload a decode hands back points into the caller's own body, so it
 * lives and dies with it.
 *
 * @par Spec
 * - docs/torspec/spec/tor-spec/relay-cells.md: envelope field order, the
 *   command table, the Recognized and Digest rules, the padding shape.
 * - docs/torspec/spec/tor-spec/flow-control.md: the window constants and the
 *   two SENDME versions.
 * - docs/torspec/spec/tor-spec/closing-streams.md: the 1-byte RELAY_END reason.
 * - docs/torspec/spec/tor-spec/remote-hostname-lookup.md: the RESOLVED
 *   answer types. */
#ifndef TORMIN_RELAYMSG_H
#define TORMIN_RELAYMSG_H
#include <stdint.h>
#include <stddef.h>
#include "../common/util.h"

/** @brief The flow-control window a fresh circuit starts both of its
 * counters with: how many DATA-bearing relay cells may be sent, or consumed,
 * before a RELAY_SENDME must credit more - the spec default when the
 * consensus carries no circwindow. */
#define TM_CIRC_WINDOW                                                         \
    1000 /* docs/torspec/spec/tor-spec/flow-control.md: DATA-cell windows      \
          */
#define TM_SENDME_INCR 100 /**< The DATA-cell count a RELAY_SENDME credits */
/** @brief SENDME version 0: the unauthenticated form, whose payload is
 * ignored - the cell only credits the window. */
#define TM_SENDME_VER0 0
/** @brief SENDME version 1: the authenticated form, whose payload carries the
 * 20-byte rolling digest of the cell that triggered it.
 * @note A v1 whose digest does not match the remembered trigger tears the
 * circuit down; this client always emits v1. */
#define TM_SENDME_VER1 1

/** @brief The enveloped-message header: Command(1), Recognized(2),
 * StreamID(2), Digest(4), Length(2) - eleven octets at the front of every
 * relay body, ahead of the payload and the padding. */
#define TM_RELAY_HEADER_LEN 11 /* cmd|recog|strid|digest|len */
/** @brief Size of the unencrypted relay body in bytes: the envelope plus its
 * padding, fixed for every relay cell in both directions. */
#define TM_RELAY_BODY_LEN 509

/** @brief Relay command 5, the command code the envelope carries: this one
 * acknowledges traffic and credits the flow-control window. */
#define TM_RELAY_SENDME 5 /* relay-cells table: 5 */
/** @brief Relay command 1: the forward request that opens a stream on the
 * exit. */
#define TM_RELAY_BEGIN 1
/** @brief Relay command 2: stream payload, in either direction, and the only
 * command the flow-control windows count. */
#define TM_RELAY_DATA 2
/** @brief Relay command 3: closes a stream, in either direction; its body
 * opens with the TM_END_REASON_* octet. */
#define TM_RELAY_END 3
/** @brief Relay command 4: the backward answer saying a stream opened; it
 * releases data queued behind it. */
#define TM_RELAY_CONNECTED 4
/** @brief Relay command 6: TAP circuit extension, obsolete - this client
 * extends only with TM_RELAY_EXTEND2. */
#define TM_RELAY_EXTEND 6
/** @brief Relay command 7: the obsolete TAP reply to an extension; never
 * sent on the circuits this client builds. */
#define TM_RELAY_EXTENDED 7
/** @brief Relay command 8: ask a relay to drop nodes from the circuit; no
 * reply is expected. */
#define TM_RELAY_TRUNCATE 8
/** @brief Relay command 9: a relay reports the circuit was truncated; the
 * client treats it as fatal and tears the circuit down. */
#define TM_RELAY_TRUNCATED 9
/** @brief Relay command 10: long-range padding - acknowledged by being
 * counted, never answered. */
#define TM_RELAY_DROP 10
/** @brief Relay command 11: ask the exit to look up a name; the body is the
 * hostname, or an in-addr.arpa name for a reverse lookup. */
#define TM_RELAY_RESOLVE 11
/** @brief Relay command 12: the lookup answer, carrying the RESOLVE's
 * StreamID and back-to-back Type|Length|Value|TTL records. */
#define TM_RELAY_RESOLVED 12
/** @brief Relay command 13: open a stream to a directory cache instead of to
 * an exit. */
#define TM_RELAY_BEGIN_DIR 13
/** @brief Relay command 14: extend the circuit - the forward half of the
 * modern extension. */
#define TM_RELAY_EXTEND2 14
/** @brief Relay command 15: the extension reply; the client keeps the first
 * one it sees for the pending EXTEND2. */
#define TM_RELAY_EXTENDED2 15

/** @brief A RELAY_END reason code: the 1-byte reason that opens a RELAY_END
 * body, naming why the stream closed. OK is a second spelling of REASON_MISC
 * - both 1. */
#define TM_END_OK 1 /* legacy alias == REASON_MISC */
/** @brief Reason 1, the catch-all: what a peer sends with nothing more
 * specific, and what an empty RELAY_END means. Reasons outside this set must
 * be accepted too. */
#define TM_END_REASON_MISC 1
/** @brief Reason 2: the exit could not look up the hostname. */
#define TM_END_REASON_RESOLVEFAILED 2
/** @brief Reason 3: the remote host refused the connection. */
#define TM_END_REASON_CONNECTREFUSED 3
/** @brief Reason 4: the relay refuses that host or port; its RELAY_END may
 * carry the address and TTL behind the reason byte. */
#define TM_END_REASON_EXITPOLICY 4
/** @brief Reason 5: the circuit itself is being destroyed, so the stream
 * goes with it. */
#define TM_END_REASON_DESTROY 5
/** @brief Reason 6: the anonymized TCP connection was closed - the ordinary
 * end of a stream. */
#define TM_END_REASON_DONE 6
/** @brief Reason 7: the connection timed out, or the relay timed out while
 * connecting. */
#define TM_END_REASON_TIMEOUT 7
/** @brief Reason 8: a routing error while the exit tried to reach the
 * destination. */
#define TM_END_REASON_NOROUTE 8
/** @brief Reason 9: the relay is temporarily hibernating. */
#define TM_END_REASON_HIBERNATING 9
/** @brief Reason 10: an internal error at the relay. */
#define TM_END_REASON_INTERNAL 10
/** @brief Reason 11: the relay has no resources to fulfil the request. */
#define TM_END_REASON_RESOURCELIMIT 11
/** @brief Reason 12: the connection was unexpectedly reset. */
#define TM_END_REASON_CONNRESET 12
/** @brief Reason 13: the stream is closed because of a Tor protocol
 * violation. */
#define TM_END_REASON_TORPROTOCOL 13
/** @brief Reason 14: the client sent a BEGIN_DIR to a relay that is not a
 * directory. */
#define TM_END_REASON_NOTDIRECTORY 14

/** @brief RESOLVED answer type, the Type octet of a Type|Length|Value|TTL
 * record: an error answer, transient.
 * @note An error answer excludes every other answer and its Value is
 * meaningless - implementations must ignore it; this client maps both error
 * types to the same failure. */
#define TM_RES_TYPE_ERROR 0xF0
#define TM_RES_TYPE_ERROR_INV 0xF1 /**< Nontransient error; same handling */
#define TM_RES_TYPE_HOSTNAME 0x00  /**< PTR answer: DNS-order name, no NUL */
#define TM_RES_TYPE_IPV4 0x04      /**< A answer: 4 octets, network order */
/** @brief AAAA answer: 16 octets in network order.
 * @note The client's RESOLVED walk reads IPv4, hostname and error records
 * only, so an IPv6 record is stepped over: a name with nothing but AAAA
 * answers ends as a failure, and the spec's IPv4-first rule is what makes
 * the common answer reachable. */
#define TM_RES_TYPE_IPV6                                                       \
    0x06 /* AAAA answer: 16 octets (skip in an                                 \
          * A-only walk; remote-hostname-lookup.md) */

/** @brief Append one enveloped relay message to out: 11 header octets with
 * Recognized and Digest zero, dl payload bytes, then the padding that fills the
 * body to 509 bytes.
 * @param out Buffer to append to (in/out; caller owns init/free; the message
 *            starts at its current length).
 * @param cmd The TM_RELAY_* command identifier (in).
 * @param streamid The StreamID of the message (in; 0 when it addresses the
 *                 circuit rather than a stream).
 * @param data The payload (in; dl bytes; read only when dl is nonzero).
 * @param dl Bytes of data (in; at most 498, what the body leaves behind the
 *           header).
 * @return 0 when the message was written; -1 when dl is too large for the body,
 * in which case nothing is appended.
 * @note The padding is four zero octets then random bytes. A buffer that cannot
 * grow is not reported: an allocation failure inside the appends still leaves
 * this call returning 0, so an oversized dl is the only failure a caller can
 * see.
 * @see tm_relay_decode. */
int tm_relay_encode (tm_buf * out, uint8_t cmd, uint16_t streamid,
                     const void * data, size_t dl);
/** @brief Read the enveloped header back out of a decrypted 509-byte body.
 * @param body The post-peel body (in; len bytes; read, never written).
 * @param len Bytes present at body (in; below the 11-byte header the call
 *            fails).
 * @param cmd The command octet (out).
 * @param streamid The StreamID, big-endian (out).
 * @param data Payload start (out; eleven octets into body, so it lives only as
 *             long as body does).
 * @param dl Bytes of payload (out; the Length field clamped down to what body
 *           actually holds).
 * @param recognized Whether either Recognized octet is nonzero (out; zero marks
 *                   a cell destined for this hop, nonzero one to forward -
 *                   accidentally zero with P=2^-16).
 * @return 0 when every field was filled; -1 when len is shorter than the
 * 11-byte header, and then no out parameter is written.
 * @see tm_relay_encode. */
int tm_relay_decode (const uint8_t * body, size_t len, uint8_t * cmd,
                     uint16_t * streamid, const uint8_t ** data, size_t * dl,
                     int * recognized);
/** @brief Offset of the 4 digest octets inside the 509-byte body, at offsets
 * 5..8: the field the onion layer zeroes before hashing the body and stamps
 * with the running digest on the way out. */
#define TM_RELAY_DIGEST_OFF 5
#endif
