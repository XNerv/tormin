<a id="tor-spec.txt-7"></a>

# Legacy Flow control{#flow-control}

This section describes Tor's legacy flow control, used by Tor versions prior to Tor 0.4.7.

This mechanism is deprecated in favor of [congestion control](congestion-control.md),
but it is still in use on one-hop directory circuits. See
[Arti#2412](https://gitlab.torproject.org/tpo/core/arti/-/issues/2412) for details.

## Legacy Circuit-level flow control

To control a circuit's bandwidth usage, each relay keeps track of two
'windows', consisting of how many DATA-bearing relay cells it is allowed to
originate or willing to consume.

(For the purposes of flow control,
we call a relay cell "DATA-bearing"
if it holds a DATA relay message.
Note that this design does _not_ limit relay cells that don't contain
a DATA message;
this limitation may be addressed in the future.)

These two windows are respectively named: the package window (packaged for
transmission) and the deliver window (delivered for local streams).

Because of our leaky-pipe topology, every relay on the circuit has a pair
of windows, and the client has a pair of windows for every relay on the
circuit.
These windows apply only to _originated_ and _consumed_ cells.
They do not, however, apply to _relayed_ cells,
and a relay
that is never used for streams will never decrement its windows or cause the
client to decrement a window.

Each 'window' value is initially set based on the consensus parameter
'circwindow' in the directory (see dir-spec.txt), or to 1000
DATA-bearing relay cells if
no 'circwindow' value is given. In each direction, cells that are not
RELAY\_DATA cells do not affect the window.

A relay or client (depending on the stream direction) sends a RELAY\_SENDME message
to indicate that it is willing to receive more DATA-bearing cells when its deliver
window goes down below a full increment (100). For example, if the window
started at 1000, it should send a RELAY\_SENDME when it reaches 900.

When a relay or client receives a RELAY\_SENDME, it increments its package window
by a value of 100 (circuit window increment) and proceeds to sending the
remaining DATA-bearing cells.

If a package window reaches 0, the relay or client stops reading from TCP
connections for all streams on the corresponding circuit, and sends no more
DATA-bearing cells until receiving a RELAY\_SENDME message.

If a deliver window goes below 0, the circuit should be torn down.

Starting with tor-0.4.1.1-alpha,
authenticated SENDMEs are supported (version 1, see below).
This means that both the relay and client need to remember
the [rolling digest][digest-field] of the relay cell
that precedes (triggers) a RELAY\_SENDME.
This can be known if the package window
gets to a multiple of the circuit window increment (100).

When the RELAY\_SENDME version 1 arrives, it will contain a digest that MUST
match the one remembered. This represents a proof that the end point of the
circuit saw the sent relay cells. On failure to match, the circuit should be torn
down.

To ensure unpredictability, random bytes should be added to at least one
RELAY\_DATA cell within one increment window. In other word,
at every 100 data-bearing cells (increment),
random bytes should be introduced in at least one cell.

<a id="tor-spec.txt-7.3.1"></a>

### SENDME Message Format

A circuit-level RELAY\_SENDME message always has its StreamID=0.

A relay or client must obey these two consensus parameters in order to know which
version to emit and accept.

```text
      'sendme_emit_min_version': Minimum version to emit.
      'sendme_accept_min_version': Minimum version to accept.
```

If a RELAY\_SENDME version is received that is below the minimum accepted
version, the circuit should be closed.

The body of a RELAY\_SENDME message contains the following:

| Field      | Size in bytes |
|------------|---------------|
| `VERSION`  | 1             |
| `DATA_LEN` | 2             |
| `DATA`     | `DATA_LEN`    |

The VERSION tells us what is expected in the DATA section of length
DATA\_LEN and how to handle it. The recognized values are:

* 0x00: The rest of the message should be ignored.

* 0x01: Authenticated SENDME. The DATA section MUST contain:
  
  DIGEST   \[20 bytes\]
  
  If the DATA\_LEN value is less than 20 bytes,
  the message should be dropped and the circuit closed.
  If the value is more than 20 bytes,
  then the first 20 bytes should be read to get the DIGEST value.
  
  The DIGEST is the [rolling digest][digest-field] value
  from the DATA-bearing relay cell that immediately preceded (triggered)
  this RELAY\_SENDME.
  This value is matched on the other side
  from the previous cell sent that the relay/client
  must remember.
 
  (Note that if the digest in use has an output length greater than 20
  bytes—as is the case for the hop of an onion service rendezvous
  circuit created by the hs_ntor handshake—we truncate the digest
  to 20 bytes here.)

If the VERSION is unrecognized or below the minimum accepted version (taken
from the consensus), the circuit should be torn down.
As an exception, relays accept version 0 SENDME cells on circuits that
were made with CREATE\_FAST, since such circuits have no way to negotiate
parameters and also so obsolete Tors are able to fetch a consensus to
discover that they are obsolete.

<a id="tor-spec.txt-7.4"></a>

## Legacy Stream-level flow control

Edge nodes use RELAY\_SENDME messages to implement end-to-end flow
control for individual connections across circuits. Similarly to
circuit-level flow control, edge nodes begin with a window of
DATA-bearing cells
(500) per stream, and increment the window by a fixed value (50)
upon receiving a RELAY\_SENDME message. Edge nodes initiate RELAY\_SENDME
messages when both a) the window is \<= 450, and b) there are less than
ten cells' worth of data remaining to be flushed at that edge.

Stream-level RELAY\_SENDME messages are distinguished by having nonzero
StreamID. They are still empty; the body still SHOULD be ignored.

[digest-field]: ./relay-cells.md#digest-field
