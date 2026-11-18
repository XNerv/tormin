<a id="tor-spec.txt-2"></a>

# Channels {#channels}

A channel is a direct encrypted connection
between two Tor relays,
or between a client and a relay.

Channels are implemented as
[TLS](https://www.rfc-editor.org/rfc/rfc8446) sessions over TCP.

Clients and relays may both open new channels;
only a relay may be the recipient of a channel.

> Historical note:
> in some older documentation,
> channels were sometimes called "connections".
> This proved to be confusing,
> and we are trying not to use the term.

As part of establishing a channel,
the responding relay will always prove cryptographic ownership
of one or more [**relay identities**](./relay-keys.md),
using a [handshake](./negotiating-channels.md)
that combines TLS facilities
and a series of Tor cells.

<span id="does-initiator-authenticate">
As part of this handshake,
the initiator MAY also prove cryptographic ownership
of its own relay identities,
if it has any:
public relays SHOULD prove their identities when they initiate a channel,
whereas clients and bridges SHOULD NOT do so.
</span>

Parties should usually reuse an existing channel
rather than opening new a channel to the same relay.
There are exceptions here;
we discuss them more below. <!-- TODO: add anchor link -->

To open a channel,
a client or relay must know the IP address and port
of the target relay.
(This is sometimes called
the "OR address" or "OR port" for the relay.)
In most cases, the participant will also know
one or more expected identities for the target relay,
and will reject the channel
if the target relay cannot cryptographically prove
ownership of those identities.

> (When initiating a connection, if a reasonably live consensus is
> available, then the expected identity key is taken from that
> consensus. But when initiating a connection otherwise, the expected
> identity key is the one given in the hard-coded authority or
> fallback list.  Finally, when creating a connection because of an
> EXTEND/EXTEND2 message, the expected identity key is the one given in
> the message.)

<!-- TODO: Integrate that paragraph better, or put it in a better place. -->

Opening a channel is multi-step process:

1. The initiator opens
   a new TLS session with certain properties,
   and the responding relay checks and enforces those properties.
2. Both parties
   exchange cells over this TLS session
   in order to establish their identity or identities.
3. Both parties verify that the identities that they received
   are the ones that they expected.
   (If any expected key is missing or not as expected,
   the party MUST close the connection.)

Once this is done, the channel is Open,
and regular cells can be exchanged.

## Channel lifetime

Channels are not permanent.
Either side MAY close a channel if there are no circuits running on it
and an amount of time (KeepalivePeriod, defaults to 5 minutes)
has passed since the last time any traffic was transmitted over it.
Clients SHOULD
also hold a TLS connection with no circuits open, if it is likely that a
circuit will be built soon using that connection.

<!-- TODO: Give a forward-reference to explain predicted circuits
     and how we decide that a channel is "likely" to be used. -->

## Link throttling

Each client or relay should do appropriate bandwidth throttling to
keep its user happy.

Communicants rely on TCP's default flow control to push back when they
stop reading.

The mainline Tor implementation uses token buckets (one for reads,
one for writes) for the rate limiting.

Since 0.2.0.x, Tor has let the user specify an additional pair of
token buckets for "relayed" traffic, so people can deploy a Tor relay
with strict rate limiting, but also use the same Tor as a client. To
avoid partitioning concerns we combine both classes of traffic over a
given relay connection, and keep track of the last time we read or wrote
a high-priority (non-relayed) cell. If it's been less than N seconds
(currently N=30), we give the whole connection high priority, else we
give the whole connection low priority. We also give low priority
to reads and writes for connections that are serving directory
information. See [proposal 111] for details.

[proposal 111]: ../proposals/111-local-traffic-priority.txt

## Link padding{#link-padding}

Link padding can be created by sending PADDING or VPADDING cells
along the connection; relay messages of type "DROP" can be used for
long-range padding.  The bodies of PADDING cells, VPADDING cells, or DROP
message are filled with padding bytes.
See [Cell Packet format](./cell-packet-format.md#cell-packet-format).

If the link protocol is version 5 or higher, link level padding is
enabled as per padding-spec.txt. On these connections, clients may
negotiate the use of padding with a PADDING_NEGOTIATE command
whose format is as follows:

```text
         Version           [1 byte]
         Command           [1 byte]
         ito_low_ms        [2 bytes]
         ito_high_ms       [2 bytes]
```

Currently, only version 0 of this cell is defined. In it, the command
field is either 1 (stop padding) or 2 (start padding). For the start
padding command, a pair of timeout values specifying a low and a high
range bounds for randomized padding timeouts may be specified as unsigned
integer values in milliseconds. The ito_low_ms field should not be lower
than the current consensus parameter value for nf_ito_low (default:
1500).  The ito_high_ms field should not be lower than ito_low_ms.
(If any party receives an out-of-range value, they clamp it so
that it is in-range.)

For the stop padding command, the timeout fields should be sent as
zero (to avoid client distinguishability) and ignored by the recipient.

For more details on padding behavior, see padding-spec.txt.