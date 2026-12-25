/**
 * @file
 * @brief tormin - relay-message wire constants and the envelope codec.
 *
 * Declares the relay command identifiers, RELAY_END reason codes, RESOLVED
 * answer types, legacy flow-control constants, and tm_relay_encode() and
 * tm_relay_decode(), implemented by relaymsg.c. The codec handles an
 * unencrypted 509-byte relay-cell body: an 11-octet envelope, Length payload
 * octets, and padding. tm_relay_encode() writes Recognized and Digest as zero;
 * the circuit layer stamps Digest before onion encryption. tm_relay_decode()
 * returns a payload pointer into the caller's body, so the body remains
 * borrowed and must outlive that pointer.
 *
 * @par Spec
 * - docs/torspec/spec/tor-spec/relay-cells.md: envelope field order, the
 *   command table, the Recognized and Digest rules, the padding shape.
 * - docs/torspec/spec/tor-spec/flow-control.md: the window constants and the
 *   two SENDME versions.
 * - docs/torspec/spec/tor-spec/closing-streams.md: the 1-byte RELAY_END reason.
 * - docs/torspec/spec/tor-spec/remote-hostname-lookup.md: the RESOLVED
 *   answer types.
 */
#ifndef TORMIN_RELAYMSG_H
#define TORMIN_RELAYMSG_H
#include <stdint.h>
#include <stddef.h>
#include "../common/util.h"

/**
 * @brief Initial circuit-level package (send) and deliver (receive)
 * flow-control windows, in DATA-bearing relay cells; the default when the
 * consensus has no circwindow.
 */
#define TM_CIRC_WINDOW 1000

/**
 * @brief Circuit-level flow-control increment credited by a RELAY_SENDME, in
 * DATA-bearing relay cells (100).
 */
#define TM_SENDME_INCR 100

/**
 * @brief SENDME version 0: unauthenticated; the payload is ignored.
 */
#define TM_SENDME_VER0 0

/**
 * @brief SENDME version 1: authenticated; its DATA starts with the 20-byte
 * rolling digest of the triggering DATA-bearing cell.
 *
 * @note A mismatch tears down the circuit; this client emits version 1 for
 * circuit-level SENDMEs.
 */
#define TM_SENDME_VER1 1

/**
 * @brief Envelope size in octets: Command(1), Recognized(2), StreamID(2),
 * Digest(4), Length(2), before Data and Padding.
 */
#define TM_RELAY_HEADER_LEN 11

/**
 * @brief Fixed unencrypted relay-cell body size in bytes (509), including the
 * envelope, Data, and Padding.
 */
#define TM_RELAY_BODY_LEN 509

/**
 * @brief Relay command 5: acknowledge DATA-bearing traffic and credit flow
 * control. Circuit-level SENDMEs use StreamID zero.
 */
#define TM_RELAY_SENDME 5

/**
 * @brief Relay command 1: forward request to open a stream to an exit or onion
 * service.
 */
#define TM_RELAY_BEGIN 1

/**
 * @brief Relay command 2: stream payload in either direction; the only command
 * counted by the legacy flow-control windows.
 */
#define TM_RELAY_DATA 2

/**
 * @brief Relay command 3: close a stream in either direction. A nonempty
 * payload starts with a TM_END_REASON_* octet; an empty payload is to be
 * treated as TM_END_REASON_MISC.
 */
#define TM_RELAY_END 3

/**
 * @brief Relay command 4: backward response that a stream opened successfully;
 * queued DATA may then be delivered.
 */
#define TM_RELAY_CONNECTED 4

/**
 * @brief Relay command 6: obsolete TAP circuit-extension request; this client
 * uses TM_RELAY_EXTEND2 instead.
 */
#define TM_RELAY_EXTEND 6

/**
 * @brief Relay command 7: obsolete TAP circuit-extension response.
 */
#define TM_RELAY_EXTENDED 7

/**
 * @brief Relay command 8: request partial circuit teardown at StreamID zero;
 * the relay answers with TM_RELAY_TRUNCATED.
 */
#define TM_RELAY_TRUNCATE 8

/**
 * @brief Relay command 9: backward report of partial circuit truncation; the
 * current client treats it as fatal and marks the circuit down.
 */
#define TM_RELAY_TRUNCATED 9

/**
 * @brief Relay command 10: long-range padding dummy; recipients drop it and
 * send no response.
 */
#define TM_RELAY_DROP 10

/**
 * @brief Relay command 11: forward hostname lookup. The payload is a
 * NUL-terminated hostname or in-addr.arpa name (the latter for a reverse
 * lookup).
 */
#define TM_RELAY_RESOLVE 11

/**
 * @brief Relay command 12: backward lookup response with the RESOLVE's
 * StreamID and consecutive Type(1)|Length(1)|Value(Length)|TTL(4) records.
 */
#define TM_RELAY_RESOLVED 12

/**
 * @brief Relay command 13: forward request to open a stream to a directory
 * cache instead of an exit; this client sends an empty wire body.
 */
#define TM_RELAY_BEGIN_DIR 13

/**
 * @brief Relay command 14: forward request to extend a circuit with the modern
 * extension mechanism.
 */
#define TM_RELAY_EXTEND2 14

/**
 * @brief Relay command 15: backward response to TM_RELAY_EXTEND2, carrying the
 * extension result in its payload.
 */
#define TM_RELAY_EXTENDED2 15

/**
 * @brief RELAY_END reason value 1; numerically equivalent to
 * TM_END_REASON_MISC.
 */
#define TM_END_OK 1

/**
 * @brief RELAY_END reason 1: catch-all for unlisted reasons; an empty RELAY_END
 * body is treated as this reason. Implementations must accept unlisted reason
 * values.
 */
#define TM_END_REASON_MISC 1

/**
 * @brief RELAY_END reason 2: the exit could not look up the hostname.
 */
#define TM_END_REASON_RESOLVEFAILED 2

/**
 * @brief RELAY_END reason 3: the remote host refused the connection.
 */
#define TM_END_REASON_CONNECTREFUSED 3

/**
 * @brief RELAY_END reason 4: the relay refuses the host or port. The payload
 * may continue with an IPv4 or IPv6 address and a 4-octet TTL.
 */
#define TM_END_REASON_EXITPOLICY 4

/**
 * @brief RELAY_END reason 5: the circuit itself is being destroyed, so the
 * stream goes with it.
 */
#define TM_END_REASON_DESTROY 5

/**
 * @brief RELAY_END reason 6: the anonymized TCP connection was closed; the
 * ordinary end of a stream.
 */
#define TM_END_REASON_DONE 6

/**
 * @brief RELAY_END reason 7: the connection timed out, or the relay timed out
 * while connecting.
 */
#define TM_END_REASON_TIMEOUT 7

/**
 * @brief RELAY_END reason 8: a routing error while the exit tried to reach the
 * destination.
 */
#define TM_END_REASON_NOROUTE 8

/**
 * @brief RELAY_END reason 9: the relay is temporarily hibernating.
 */
#define TM_END_REASON_HIBERNATING 9

/**
 * @brief RELAY_END reason 10: an internal error at the relay.
 */
#define TM_END_REASON_INTERNAL 10

/**
 * @brief RELAY_END reason 11: the relay has no resources to fulfill the
 * request.
 */
#define TM_END_REASON_RESOURCELIMIT 11

/**
 * @brief RELAY_END reason 12: the connection was unexpectedly reset.
 */
#define TM_END_REASON_CONNRESET 12

/**
 * @brief RELAY_END reason 13: the stream is closed because of a Tor protocol
 * violation.
 */
#define TM_END_REASON_TORPROTOCOL 13

/**
 * @brief RELAY_END reason 14: the client sent RELAY_BEGIN_DIR to a relay that
 * is not a directory server.
 */
#define TM_END_REASON_NOTDIRECTORY 14

/**
 * @brief RESOLVED Type octet 0xF0: transient error answer.
 *
 * @note An error answer must not be accompanied by other answers; its Value is
 * ignored. When encountered by the client's RESOLVED walk, both error types
 * produce the same failure result.
 */
#define TM_RES_TYPE_ERROR 0xF0

/**
 * @brief RESOLVED Type octet 0xF1: nontransient error answer; handled like
 * TM_RES_TYPE_ERROR, including ignoring Value.
 */
#define TM_RES_TYPE_ERROR_INV 0xF1

/**
 * @brief RESOLVED Type octet 0x00: hostname (PTR) answer in DNS presentation
 * order (for example, www.example.com), without a terminating NUL.
 */
#define TM_RES_TYPE_HOSTNAME 0x00

/**
 * @brief RESOLVED Type octet 0x04: IPv4 (A) answer, exactly 4 octets in network
 * byte order.
 */
#define TM_RES_TYPE_IPV4 0x04

/**
 * @brief RESOLVED Type octet 0x06: IPv6 (AAAA) answer, exactly 16 octets in
 * network byte order.
 *
 * @note The client's RESOLVED walk skips IPv6 records and reads IPv4,
 * hostname, and error records only. An answer set containing only IPv6 records
 * therefore ends as a failure; the specification's IPv4-first rule makes the
 * common IPv4 answer reachable.
 */
#define TM_RES_TYPE_IPV6 0x06

/**
 * @brief Append one unencrypted 509-byte relay body to out.
 *
 * The appended body contains the 11-octet envelope with Recognized and Digest
 * zero, the big-endian Length, dl payload octets, and padding to 509 octets.
 * The circuit layer stamps Digest before onion encryption is applied.
 *
 * @param out Initialized growable buffer to append to (in/out; caller owns
 *            initialization and release; the body starts at out->len).
 * @param cmd Relay command identifier (in; a TM_RELAY_* value).
 * @param streamid StreamID in host byte order (in; encoded as 2 big-endian
 *                 octets; 0 for circuit-level control messages).
 * @param data Payload bytes (in; dl octets; may be NULL only when dl is 0).
 * @param dl Payload size in octets (in; at most 498).
 * @return 0 when dl is within the body limit, even if an append allocation
 *         fails; -1 when dl exceeds 498, before anything is appended.
 *
 * @note Padding is up to four zero octets followed by random octets; if fewer
 *       than four padding octets remain, all are zero. Append allocation
 *       failures are not checked, so a partial body can be appended while this
 *       function still returns 0.
 * @see tm_relay_decode()
 */
int tm_relay_encode (tm_buf * out, uint8_t cmd, uint16_t streamid,
                     const void * data, size_t dl);

/**
 * @brief Decode the envelope from a decrypted relay body.
 *
 * Normally body is a 509-byte post-decryption body; len may be any available
 * byte count. The Length field is clamped to the bytes available after the
 * envelope rather than rejected.
 *
 * @param body Decrypted body bytes (in; at least len readable octets; never
 *             written).
 * @param len Available byte count at body (in; less than 11 fails).
 * @param cmd Command octet (out; must be non-NULL).
 * @param streamid StreamID in host byte order (out; decoded from 2 big-endian
 *                 octets; must be non-NULL).
 * @param data Payload start (out; body + TM_RELAY_HEADER_LEN; borrowed and
 *             valid only while body storage remains alive; must be non-NULL).
 * @param dl Payload size in octets (out; the wire Length clamped to len - 11;
 *           must be non-NULL; at most 498 for a 509-byte body).
 * @param recognized Nonzero when either Recognized octet is nonzero (out; must
 *                   be non-NULL). Zero does not alone prove local delivery:
 *                   the digest must be checked; accidental zero has probability
 *                   2^-16.
 * @return 0 when len is at least 11 and all outputs were filled; -1 when len is
 *         less than 11, with every output left untouched.
 * @see tm_relay_encode()
 */
int tm_relay_decode (const uint8_t * body, size_t len, uint8_t * cmd,
                     uint16_t * streamid, const uint8_t ** data, size_t * dl,
                     int * recognized);

/**
 * @brief Zero-based offset of the 4-octet Digest field in a relay body; the
 * field occupies offsets 5 through 8.
 *
 * The circuit layer zeros this field before hashing and stamps it with the
 * running digest before onion encryption.
 */
#define TM_RELAY_DIGEST_OFF 5
#endif
