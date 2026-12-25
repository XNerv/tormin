/**
 * @file
 * @brief tormin - relay-message wire constants and the envelope codec.
 *
 * Declares the relay command identifiers, RELAY_END reason codes, RESOLVED
 * answer types, legacy flow-control constants, and tm_relay_encode() and
 * tm_relay_decode(), implemented by
 * sources/tormin/protocol/tor-spec/relaymsg.c. The encoder appends an
 * unencrypted 509-byte relay-cell body: an 11-octet envelope, Length payload
 * octets, and padding. tm_relay_encode() writes Recognized and Digest as zero;
 * the circuit layer stamps Digest before onion encryption. tm_relay_decode()
 * returns a payload pointer into the caller's body, so the body remains
 * borrowed and must outlive that pointer.
 *
 * @par Spec
 * - docs/torspec/spec/tor-spec/relay-cells.md#relay-cells: envelope field
 *   order and the command table.
 * - docs/torspec/spec/tor-spec/relay-cells.md#digest-field: Recognized and
 *   Digest rules.
 * - docs/torspec/spec/tor-spec/relay-cells.md#relay-cell-padding: padding
 *   shape.
 * - docs/torspec/spec/tor-spec/flow-control.md#flow-control: window constants.
 * - docs/torspec/spec/tor-spec/flow-control.md#sendme-message-format: SENDME
 *   versions and payload fields.
 * - docs/torspec/spec/tor-spec/closing-streams.md#closing-streams: the
 *   1-byte RELAY_END reason.
 * - docs/torspec/spec/tor-spec/remote-hostname-lookup.md: RESOLVED answer
 *   types and record layout.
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
 *
 * Stream-level flow control uses a different increment (50); this constant is
 * for circuit-level windows.
 */
#define TM_SENDME_INCR 100

/**
 * @brief SENDME version 0: unauthenticated; the DATA section is ignored.
 */
#define TM_SENDME_VER0 0

/**
 * @brief SENDME version 1: authenticated; DATA carries the rolling digest of
 * the triggering DATA-bearing cell, truncated to 20 octets.
 *
 * The body is VERSION(1) | DATA_LEN(2) | DATA(DATA_LEN). DATA_LEN below 20 is
 * malformed; when DATA_LEN exceeds 20, only the first 20 DATA octets are the
 * digest.
 *
 * @note A mismatch tears down the circuit; this client emits version 1 for
 * circuit-level SENDMEs.
 *
 * @par Spec
 * docs/torspec/spec/tor-spec/flow-control.md#sendme-message-format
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
 * control. Circuit-level SENDMEs use StreamID zero; a nonzero StreamID
 * denotes stream-level flow control.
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
 * queued DATA may then be delivered. The body may be empty or carry the
 * connected address and TTL (time to live) information.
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
 * the relay forwards DESTROY and answers with TM_RELAY_TRUNCATED.
 *
 * Current Tor implementations do not support partial circuit teardown;
 * clients SHOULD NOT send this command.
 *
 * @par Spec
 * docs/torspec/spec/tor-spec/tearing-down-circuits.md#tearing-down-circuits
 */
#define TM_RELAY_TRUNCATE 8

/**
 * @brief Relay command 9: backward report of partial circuit truncation.
 *
 * The payload is a one-octet circuit-close reason. The current client marks
 * the circuit down when it receives this command.
 *
 * @par Spec
 * docs/torspec/spec/tor-spec/tearing-down-circuits.md#tearing-down-circuits
 */
#define TM_RELAY_TRUNCATED 9

/**
 * @brief Relay command 10: long-range padding dummy at StreamID zero;
 * recipients must drop it.
 */
#define TM_RELAY_DROP 10

/**
 * @brief Relay command 11: forward hostname lookup. A forward lookup carries
 * a NUL-terminated hostname; a reverse lookup carries an in-addr.arpa name.
 *
 * The StreamID must be nonzero and distinct; TM_RELAY_RESOLVED uses the same
 * StreamID.
 *
 * @par Spec
 * docs/torspec/spec/tor-spec/remote-hostname-lookup.md
 */
#define TM_RELAY_RESOLVE 11

/**
 * @brief Relay command 12: backward lookup response with the StreamID of the
 * RELAY_RESOLVE message and consecutive Type(1)|Length(1)|Value(Length)|TTL(4)
 * records.
 *
 * An error answer excludes every other answer. If IPv4 answers are present,
 * one must be first.
 *
 * @par Spec
 * docs/torspec/spec/tor-spec/remote-hostname-lookup.md
 */
#define TM_RELAY_RESOLVED 12

/**
 * @brief Relay command 13: forward request to open a stream to a directory
 * cache instead of an exit; this client sends an empty wire body.
 */
#define TM_RELAY_BEGIN_DIR 13

/**
 * @brief Relay command 14: forward request to extend a circuit.
 *
 * The body starts with NSPEC (number of link specifiers), followed by repeated
 * LSTYPE(1) | LSLEN(1) | LSPEC(LSLEN) entries, HTYPE(2), HLEN(2), and HDATA
 * (handshake data) (HLEN octets). It is sent in a RELAY_EARLY cell.
 *
 * @par Spec
 * docs/torspec/spec/tor-spec/create-created-cells.md#EXTEND
 */
#define TM_RELAY_EXTEND2 14

/**
 * @brief Relay command 15: backward response to TM_RELAY_EXTEND2.
 *
 * The body is HLEN(2) | HDATA (handshake data) (HLEN octets), matching a
 * CREATED2 cell body.
 *
 * @par Spec
 * docs/torspec/spec/tor-spec/create-created-cells.md#EXTEND
 */
#define TM_RELAY_EXTENDED2 15

/**
 * @brief RELAY_END reason value 1; numerically equivalent to
 * TM_END_REASON_MISC.
 *
 * This name is an alias, not a separate Tor wire reason.
 */
#define TM_END_OK 1

/**
 * @brief RELAY_END reason 1: catch-all for unlisted reasons; an empty RELAY_END
 * body is treated as this reason. Implementations must accept unlisted reason
 * values.
 */
#define TM_END_REASON_MISC 1

/**
 * @brief RELAY_END reason 2: the hostname could not be looked up.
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
 * @brief RELAY_END reason 8: a routing error while attempting to contact the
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
 * ignored.
 */
#define TM_RES_TYPE_ERROR 0xF0

/**
 * @brief RESOLVED Type octet 0xF1: nontransient error answer; its Value is
 * ignored.
 */
#define TM_RES_TYPE_ERROR_INV 0xF1

/**
 * @brief RESOLVED Type octet 0x00: hostname answer in standard DNS (Domain
 * Name System) presentation order (for example, www.example.com), without a
 * terminating NUL.
 */
#define TM_RES_TYPE_HOSTNAME 0x00

/**
 * @brief RESOLVED Type octet 0x04: IPv4 address answer, exactly 4 octets in
 * network byte order.
 */
#define TM_RES_TYPE_IPV4 0x04

/**
 * @brief RESOLVED Type octet 0x06: IPv6 address answer, exactly 16 octets in
 * network byte order.
 *
 * @note The client's RESOLVED walk currently skips IPv6 records and reads
 * IPv4, hostname, and error records only. An answer set containing only IPv6
 * records therefore ends as a failure in that walk. This is an implementation
 * limitation, not a restriction in the specification.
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
 * envelope rather than rejected. Digest and Recognized are not validated.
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
 *                   for a forwarded cell, Recognized is usually nonzero but
 *                   can accidentally be zero with probability 2^-16; the
 *                   running Digest must then be checked.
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
