# A short introduction to Tor {#tor-intro}

### Basic functionality {#basics}

Tor is a distributed overlay network designed to anonymize
low-latency TCP-based applications
such as web browsing, secure shell, and instant messaging.
The network is built of a number of servers, called **relays**
(also called "onion routers" or "ORs" in some older documentation).

To connect to the network,
a client needs to download an up-to-date signed directory
of the relays on the network.
These directory documents are generated and signed
by a set of semi-trusted **directory authority** servers,
and are cached by the relays themselves.
(If a client does not yet have a directory,
it finds a cache by looking at a list of stable cache locations,
distributed along with its source code.)

> For more information on the directory subsystem,
> see the [directory protocol specification](../dir-spec).

After the client knows the relays on the network,
it can pick a relay and open a [**channel**](../tor-spec/channels.md)
to one of these relays.
A channel is an encrypted reliable non-anonymous transport
between a client and a relay or a relay and a relay,
used to transmit messages called [**cells**](../tor-spec/cell-packet-format.md).
(Under the hood, a channel is just a TLS connection over TCP,
with a specified encoding for cells.)

To anonymize its traffic,
a client chooses a **path**—a sequence of relays on the network—
and opens a channel to the first relay on the path
(if it does not already have a channel open to that relay).
The client then uses that channel to build
a multi-hop cryptographic structure
called a [**circuit**](../tor-spec/circuit-management.md).
A circuit is built over a sequence of relays (typically three).
Every relay in the circuit knows its precessor and successor,
but no other relays in the circuit.
Many circuits can be multiplexed over a single channel.

```mermaid
---
config:
  theme: neutral
---
sequenceDiagram
	autonumber
	participant DAS as directory_authority
	participant client
	box DarkGrey Tor network
		participant entry_relay
		participant middle_relay
		participant exit_relay
	end
	participant web_resource

	Note over DAS: generate and sign <br/> the directory document <br/>(list of relays)
	client ->> DAS: 
	DAS ->> client: directory document
	client ->> client: cache
	Note over client: pick 3 relays<br/>to build a circuit
	critical building a circuit
		client ->> entry_relay: open a channel
		entry_relay ->> middle_relay: open a channel
		middle_relay ->> exit_relay: open a channel
	end

	client ->> web_resource: communicate through circuit  build from 3-relays
```

> For more information on how paths are selected,
> see the [path specification](../path-spec).
> The first hop on a path,
> also called a **guard node**,
> has complicated rules for its selection;
> for more on those, see the [guard specification](../guard-spec).

Once a circuit exists,
the client can use it to exchange fixed-length
[**relay cells**](../tor-spec/relay-cells.md)
with any relay on the circuit.
These relay cells are wrapped in multiple layers of encryption:
as part of building the circuit,
the client [negotiates](../tor-spec/create-created-cells.md)
a separate set of symmetric keys
with each relay on the circuit.
Each relay removes (or adds)
a [single layer of encryption](../tor-spec/routing-relay-cells.md)
for each relay cell before passing it on.

A client uses these relay cells
to exchange [**relay messages**](../tor-spec/relay-cells.md) with relays on a circuit.
These "relay messages" in turn are used
to actually deliver traffic over the network.
In the [simplest use case](../tor-spec/opening-streams.md),
the client sends a `BEGIN` message
to tell the last relay on the circuit
(called the **exit node**)
to create a new session, or **stream**,
and associate that stream
with a new TCP connection to a target host.
The exit node replies with a `CONNECTED` message
to say that the TCP connection has succeeded.
Then the client and the exit exchange `DATA` messages
to represent the contents of the anonymized stream.

> Note that as of 2023,
> the specifications do not perfectly distinguish
> between relay cells and relay messages.
> This is because, until recently,
> there was a 1-to-1 relationship between the two:
> every relay cell held a single relay message.
> As [proposal 340](../proposals/340-packed-and-fragmented.md) is implemented,
> we will revise the specifications
> for improved clarify on this point.

Other kinds of relay messages can be used
for more advanced functionality.

```mermaid
---
config:
  class:
    hideEmptyMembersBox: true
  theme: neutral
---
classDiagram
direction TB
	%% structure
	Tor_network "1" o-- "*" relay
	server <|-- relay
	relay <|-- entry
	entry <|-- guard_node
	relay <|-- middle
	relay <|-- exit
	server <|-- directory_authority
	relay <-- onion_router: alias
	circuit "1" --> "3..N" relay: is build over

	relay_cell --> circuit: transfered over
	relay_cell "1" o-- "1..*" relay_message
	relay_message o-- traffic_to_deliver
```

<!-- TODO: I'm not so sure about the vocabulary in this part. -->

Using a system called **conflux**
a client can build multiple circuits to the _same_ exit node,
and associate those circuits within a **conflux set**.
Once this is done,
relay messages can be sent over _either_ circuit in the set,
depending on capacity and performance.

```mermaid
---
title: conflux set
config:
  theme: neutral
---
flowchart LR
	%% declarations
		client(client)

		%% circuit 1
		N1.1((entry<br/>node))
		N1.2((middle<br/>node))

		%% circuit 2
		N2.1((entry<br/>node))
		N2.2((middle<br/>node))

		%% circuit 3
		N3.1((entry<br/>node))
		N3.2((middle<br/>node))

		exit_node((exit<br>node))

		web_resource(web<br/>resource)

	%% flow representation
		client --- N1.1
		client --- N2.1
		client --- N3.1

		%% circuit 1
		N1.1 --- N1.2
		N1.2 --- exit_node

		%% circuit 2
		N2.1 --- N2.2
		N2.2 --- exit_node

		%% circuit 3
		N3.1 --- N3.2
		N3.2 --- exit_node

		exit_node --- web_resource

	  %% Legend ()
		  F[Legend:<br>🟥 circuit 1<br>🟦 circuit 2<br>🟩 circuit 3]
		  style F fill:#ffffff,stroke:#000,color:#000

	%% diagram styling
		linkStyle 0,3,4 stroke:red,stroke-width:4px;
		linkStyle 1,5,6 stroke:blue,stroke-width:4px;
		linkStyle 2,7,8 stroke:green,stroke-width:4px;
```

> For more on conflux,
> which has been integrated into the C tor implementation,
> but not yet (as of 2023) into this document,
> see [proposal 329](../proposals/329-traffic-splitting.md).

### Advanced topics: Onion services and responder anonymity {#onions}

In addition to _initiating_ anonymous communications,
clients can also arrange to _receive_ communications
without revealing their identity or location.
This is called **responder anonymity**,
and the mechanism Tor uses to achieve it
is called **onion services**
(or "hidden services" or "rendezvous services"
in some older documentation).

> For the details on onion services,
> see the [Tor Rendezvous Specification](../rend-spec).

### Advanced topics: Censorship resistence {#anticensorship}

In some places, Tor is censored.
Typically, censors do this by blocking connections
to the addresses of the known Tor relays,
and by blocking traffic that resembles Tor.

To resist this censorship,
some Tor relays, called **bridges**,
are unlisted in the public directory:
their addresses are distributed by [other means][distributors]
(To distinguish ordinary published relays from bridges,
we sometimes call them **public relays**.)

Additionally, Tor clients and bridges can use extension programs,
called [**pluggable transports**](../pt-spec),
that obfuscate their traffic to make it harder to detect.


[distributors]: https://gitlab.torproject.org/tpo/anti-censorship/rdsys/-/blob/main/doc/distributors.md
