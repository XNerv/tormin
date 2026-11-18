# Computing a consensus from a set of votes { #computing-consensus }

> Note that many of the URLs here have [variants ending in ".z"][dot-z].

Given a set of votes, authorities compute the contents of the consensus.

Whenever we speak of a "majority" we mean more than half,
and unless otherwise specified (eg a "majority of the authorities"),
majorities are of the actual votes.
(Note that this is potentially confusing style; 
we should clarify every case where we say "majority".)

The consensus status, along with as many signatures as the server
currently knows (see section 3.10 below), should be available at

`http://<hostname>/tor/status-vote/next/consensus`

Unfortunately, information about the consensus-from-votes calculation
is split between the description below, and the specifications for
individual items.  Both sets of information should be read together;
necessary information for computing a correct vote may appear
in either location, or spread across both.

## Contents of the consensus document

The contents of the consensus document are as follows:

The **`valid-after`**, **`valid-until`**, and **`fresh-until`**
times are taken as
the median of the respective values from all the votes.

The times in the **`voting-delay`** line are taken as the median of the
VoteSeconds and DistSeconds times in the votes.

**`known-flags`** is the union of all flags known by any voter.

Entries are given on the **`params`** line for every keyword on which a
majority of authorities (total authorities, not just those
participating in this vote) voted on, or if at least three
authorities voted for that parameter. The values given are the
low-median of all votes on that keyword.

(In consensus methods 7 to 11 inclusive, entries were given on
the "params" line for every keyword on which *any* authority voted,
the value given being the low-median of all votes on that keyword.)

**`client-versions`** and **`server-versions`** are
[sorted in ascending order](../version-spec.md#comparing-versions);
A version is recommended in the consensus if it is recommended
by more than half of the voting authorities that included a
client-versions or server-versions lines in their votes.

With consensus methods 19 through 33, a **`package`** line is generated for a
given PACKAGENAME/VERSION pair if at least three authorities list such a
package in their votes.  (Call these lines the "input" lines for
PACKAGENAME.)  The consensus will contain every "package" line that is
listed verbatim by more than half of the authorities listing a line for
the PACKAGENAME/VERSION pair, and no others.

The authority item groups
(**`dir-source`**, **`contact`**, **`fingerprint`**, **`vote-digest`**)
are taken from the votes of the voting
authorities. These groups are sorted by the digests of the
authorities identity keys, in ascending order.  If the consensus
method is 3 or later, a dir-source line must be included for
every vote with legacy-key entry, using the legacy-key's
fingerprint, the voter's ordinary nickname with the string
"-legacy" appended, and all other fields as from the original
vote's dir-source line.

## Routerstatuses

A routerstatus (aka a "router status entry"):

 * is included according to the rules in
   [Deciding which routerstatuses to include](#choosing-routerstatuses).

 * For any given RSA identity digest, we include at most
   one routerstatus.

 * For any given Ed25519 identity, we include at most one routerstatus.

 * A routerstatus has a flag set if that is included by more than half
   of the authorities who care about that flag.

 * The `Named` and `Unnamed` flags are set like any other flags,
   except in consensus methods 1 to 99:

   In consensus methods 1 to 99:
   The Named flag appears if it is included for this routerstatus by
   _any_ authority, and if all authorities that list it list the same
   nickname. However, if consensus-method 2 or later is in use, and
   any authority calls this identity/nickname pair Unnamed, then
   this routerstatus does not get the Named flag.

   In consensus-methods 2 to 99, the Unnamed flag is
   set for a routerstatus if any authorities have voted for a different
   identities to be Named with that nickname, or if any authority
   lists that nickname/ID pair as Unnamed.

   Note that authorities no longer vote for the Named and Unnamed flags,
   so this special handling is now irrelevant.

 * Routers that
   do not have the Running flag are not listed at all.

 * The [**`w`** item](consensus-formats.md#item:w)
   quotes `Bandwidth` as the low-median of bandwidth values, as follows:

   If at least three votes included a `w` item with `Measured`
   for this relay, the median is of those `Measured`.

   Otherwise, the median is of the `Bandwidth` from each vote.
   In this case the `w` item also contains `Unmeasured=1`.
   Furthermore, if at least three votes had any `Measured` at all
   (for any relay), the output `Bandwidth` is capped at the calculated
   [`maxunmeasuredbw` consensus network parameter](../param-spec.md#voting).

   (The consensus does not contain any other keywords.
   Other keywords in votes are ignored.)

 * If 3 or more
   authorities provide a Measured= keyword in their votes for
   a router, the authorities produce a consensus containing a
   Bandwidth= keyword equal to the median of the Measured= votes.

 * Any router that is determined to get
   the BadExit flag doesn't count when we're calculating weights.

 * Only consensus
   parameters that more than half of the total number of
   authorities voted for are included in the consensus.

 * Microdesc consensuses
   omit any router for which no microdesc was agreed upon.

 * If the votes do not
   produce a majority consensus about a relay's Ed25519 key
   (see [Deciding which Ids to include](#choosing-relay-ids) below):
   in consensus methods 100 onwards, that relay id-tuple is not included;
   in earlier consensus methods,
   the consensus must include a NoEdConsensus flag on
   the "s" line for each such relay.

\[ As of 0.4.9.1-alpha, authorities no longer advertise or negotiate
any consensus methods lower than 32. \]

 * Authorities handle the
   "MiddleOnly" flag specially when computing a consensus.  When the
   voters agree to include "MiddleOnly" in a routerstatus, they
   automatically remove "Exit", "Guard", "V2Dir", and "HSDir"
   and add "BadExit" (if "BadExit" is in the output `known-flags`).
   (Except in consensus methods 31 or earlier.)

 * And the consensus
   flavor is "microdesc", then the "Publication" field in the "r"
   line is set to "2038-01-01 00:00:00".
   (Except in consensus methods 32 or earlier.)

## Signatures

The signatures at the end of a consensus document are sorted in
ascending order by identity digest.

## Ties

All ties in computing medians are broken in favor of the smaller or
earlier item.

<a id="dir-spec.txt-3.8.0.1"></a>

## Deciding which routerstatuses to include { #choosing-routerstatuses }

### Deciding which Ids to include { #choosing-relay-ids }

This sorting algorithm is used for consensus-method 22 and later.

 * First, consider each listing by tuple of <Ed,Rsa> identities
   (the "id-tuple").

 * For each id-tuple that is listed by more than half of the
    total authorities (not just total votes), include it.  (It is not
    possible for any other <id-Ed, id-RSA'> to have as many votes.)
    We
    consider that Ed key to be "consensus"; see description of the
    NoEdConsensus flag.

  * Log any other id-RSA values corresponding to an id-Ed we included, and any
    other id-Ed values corresponding to an id-RSA we included.

  * Consensus methods up to 99 only:
    For each <id-RSA> that is not yet included, if it is listed by more than
    half of the total authorities, and we do not already have it listed with
    some <id-Ed>, include it, but do not consider its Ed identity canonical.

To "include an id-tuple", is to list a routerstatus with that id-tuple
in the output (subject to other rules that might specify to omit it).

The routerstatus is computed from all the routerstatuses in the votes,
that specified that id-tuple.
When describing consensus calculations,
we write "the most voters" etc., or "for this relay",
to refer to these input routerstatuses.

<a id="dir-spec.txt-3.8.0.2"></a>

### Deciding which descriptors etc. to include { #choosing-relay-descs }

Two routerstatuses match if they have the same
(descriptor digest, published time, nickname, IP, ports> tuple
(the "status-tuple").

A status-tuple belongs to an id-tuple if it matches both ID parts.

With consensus methods 99 and earlier,
an old-style status-tuple with no Ed opinion
belongs to an id-tuple if its RSA identity matches.

For every included id-tuple,
consider the status-tuples belonging to that identity.
Group them into sets of matching status-tuples.
Include the status-tuple that matches the largest set,
breaking ties in favor of the most recently published,
and then in favor of the smaller server descriptor digest.

Some consensus routerstatus fields which are not part of the status-tuple
are nevertheless calculated only from vote routerstatuses
that specified exactly the same status-tuple
(and therefore the same routerdesc)
with other votes even for the same id-tuple disregarded.
When describing consensus calculations,
we write "most votes **for this status-tuple**" etc.,
or "for this \[router] descriptor",
to refer to those input routerstatuses.

<a id="dir-spec.txt-3.8.1"></a>

## Forward compatibility { #consensus-method-list }

Future versions of Tor will need to include new information in the
consensus documents, but it is important that all authorities (or at least
half) generate and sign the same signed consensus.

To achieve this, authorities list in their votes their supported methods
for generating consensuses from votes.  Later methods will be assigned
higher numbers.  Currently specified methods:

 * **1** -- The first implemented version.
 * **2** -- Added support for the Unnamed flag.
 * **3** -- Added legacy ID key support to aid in authority ID key rollovers
 * **4** -- No longer list routers that are not running in the consensus
 * **5** -- adds support for "w" and "p" lines.
 * **6** -- Prefers measured bandwidth values rather than advertised
 * **7** -- Provides keyword=integer pairs of consensus parameters
 * **8** -- Provides microdescriptor summaries
 * **9** -- Provides weights for selecting flagged routers in paths
 * **10** -- Fixes edge case bugs in router flag selection weights
 * **11** -- Don't consider BadExits when calculating bandwidth weights
 * **12** -- Params are only included if enough auths voted for them
 * **13** -- Omit router entries with missing microdescriptors.
 * **14** -- Adds support for "a" lines in ns consensuses and microdescriptors.
 * **15** -- Adds support for "p6" lines.
 * **16** -- Adds ntor keys to microdescriptors
 * **17** -- Adds "Unmeasured=1" flags to "w" lines; cap unmeasured bandwidths.
 * **18** -- Adds 'id' to microdescriptors.
 * **19** -- Adds "package" lines to consensuses
 * **20** -- Adds GuardFraction information to microdescriptors.
 * **21** -- Adds Ed25519 keys to microdescriptors.
 * **22** -- Instantiates Ed25519 voting algorithm correctly.
 * **23** -- Adds shared randomness protocol data.
 * **24** -- No longer lists routers that are not Valid in the consensus.
 * **25** -- Vote on recommended-protocols and required-protocols.
 * **26** -- Initialize bandwidth weights to 1 to avoid division-by-zero.
 * **27** -- Adds support for "a" lines in microdescriptor consensuses.
 * **28** -- Removes "a" lines from microdescriptors.
 * **29** -- Canonicalizes families in microdescriptors.
 * **30** -- Removes padding from ntor-onion-key.
 * **31** -- Uses correct parsing for bwweightscale and maxunmeasuredbw
             when computing weights
 * **32** -- Adds special handling for MiddleOnly flag.
 * **33** -- Sets "publication" field in microdesc consensus "r" lines
             to a meaningless value.
 * **34** -- Removes "package" lines from consensus.
 * **35** -- Includes "family-ids" entry in microdescriptors.
 * **36** -- Conditionally omits TAP keys from microdescriptors.
 * **37** -- Remove TAP keys and family lists from microdescriptors.
 * **38** -- Instert dummy TAP keys into microdescriptors.
 * *39 until 99 (inclusive)* -- Unallocated but reserved for CTor before Arti will be rolled out.
 * **100** -- First Arti consensus method.
   - Do not include relays without a canonical Ed identity.
   - Relay's `platform` is included in routerstatus `v` in its entirety.
 * *100 and onwards* -- Unallocated but reserved for the first Arti consensus method implementation and onwards.

Before generating a consensus, an authority must decide which consensus
method to use.  To do this, it looks for the highest version number
supported by more than 2/3 of the authorities voting.  If it supports this
method, then it uses it.  Otherwise, it falls back to the newest consensus
method that it supports (which will probably not result in a sufficiently
signed consensus).

All authorities MUST support method 25; authorities SHOULD support
more recent methods as well.  Authorities SHOULD NOT support or
advertise support for any method before 25.  Clients MAY assume that
they will never see a current valid signed consensus for any method
before method 25.

Consensus method 100 onward are for the Arti reimplementation.
Despite our efforts, the specification is still somewhat ambiguous,
so Arti may make different choices for details of the representation,
We do not attempt to describe or enumerate them here.

The table above contains only a summary of the differences.
Differences between consensus methods will be specified in detail
in the specific text for the item(s) or calculations(s) in question.
The main text should always describe the most recent method,
with differences stated with wording like
"in consensus methods before ..." (meaning "strictly before"),
so that deleting historical consensus method changes
doesn't render the main text inaccurate.

(The consensuses generated by new methods must be parsable by
implementations that only understand the old methods, and must not cause
those implementations to compromise their anonymity.  This is a means for
making changes in the contents of consensus; not for making
backward-incompatible changes in their format.)

The following methods have incorrect implementations; authorities SHOULD
NOT advertise support for them:

"21" -- Did not correctly enable support for ed25519 key collation.

<a id="dir-spec.txt-3.8.2"></a>

## Exit policy summaries {#exit-summary}

Exit policy summaries appear in:

 * [`ipv6-policy` in server descriptors](server-descriptor-format.md#item:ipv6-policy)
 * [`p` in votes and consensuses](consensus-formats.md#item:p)
 * [`p` in microdescriptors](computing-microdescriptors.md#item:p)
 * [`p6` in microdescriptors](computing-microdescriptors.md#item:p6)

The format is:

 * _keyword_ `accept`|`reject` _PortList_
 * **_PortList_** = _PortOrRange_ \[ `,` _PortList_ \] 
 * **_PortOrRange_** = INT `-` INT | INT

> For the avoidance of doubt, _PortList_ is a single argument,
> so it cannot contain spaces.

<!--
  TODO Does this accept additional (ignored) arguments, or not?
  That would be a good way to make documents that are misleading to humans
  (and one could easily accidentally write parser bugs).
 -->

### Semantics {#exit-summary:semantics}

A port should be summarised as accepted iff
the full exit policy permits "most" "public" addresses
on that port.

For the purposes of this definition,
"most" addresses are permitted if no more than
2^25 IPv4 addresses (two /8's worth, or one /7's worth),
or
2^112 IPv6 addresses (one /16's worth),
are blocked
(disregarding any addresses that are not "public").

At least all globally routeable unicast addresses
not designated special purpose by IANA
are "public".
At least all unspecified, link-local, localhost, and private use
addresses are not "public".
Exit relay implementations SHOULD use a compiled-in
list of non-"public" networks,
and SHOULD block those networks by default.
<!-- TODO we should actually specify something here maybe -->

> Note that this notion of "public"
> is definitely not suitable for use by Tor clients trying to
> avoid accidentally leaking local traffic to the Tor network.
>
> Also, there is a
> [separate definition of "public" for IPv4 addresses](computing-microdescriptors.md#item:p:public-ipv4)
> used by directory authorities when computing IPv4 policy summaries.

Port 0 is not a real port.  Connections to it are never permitted.
It SHOULD NOT be listed in an exit summary,
and if seen in one it SHOULD be tolerated but MUST NOT be used.

### Source

The summary is generated from the
[router's full exit policy](server-descriptor-format.md#item:accept).
In the case of IPv6 this is done by the router itself.
In the case of IPv4 this is done by the directory authority
(according to a
[hardened, approximate algorithm](computing-microdescriptors.md#item:p:algorithm)).

### Representation

Whether the summary shows the list of accepted ports or the list of
rejected ports depends on which list is shorter (has a shorter string
representation).  In case of ties we choose the list of accepted
ports.  As an exception to this rule an allow-all policy is
represented as "accept 1-65535" instead of "reject " and a reject-all
policy is similarly given as "reject 1-65535".

Summary items are compressed, that is instead of "80-88,89-100" there
only is a single item of "80-100", similarly instead of "20,21" a
summary will say "20-21".

Port lists are sorted in ascending order.

The maximum allowed length of a policy summary (including the "accept "
or "reject ") is 1000 characters.  If a summary exceeds that length we
use an accept-style summary and list as much of the port list as is
possible within these 1000 bytes.  \[XXXX be more specific.\]

<a id="dir-spec.txt-3.8.3"></a>

## Computing Bandwidth Weights {#bandwidth-weights}

Let weight_scale = 10000, or the value of the "bwweightscale" parameter.
(Before consensus method 31 there was a bug in parsing bwweightscale, so
that if there were any consensus parameters after it alphabetically, it
would always be treated as 10000. A similar bug existed for
"maxunmeasuredbw".)

G, M, E, and D are initialized to 1 and
T to 4.

Let G be the total bandwidth for Guard-flagged nodes.

Let M be the total bandwidth for non-flagged nodes.

Let E be the total bandwidth for Exit-flagged nodes.

Let D be the total bandwidth for Guard+Exit-flagged nodes.

Let T = G+M+E+D

Consider Wgd, Wmd, Wed, Wme, Wmg, Wgg, Wee.
(Refer to the [`bandwidth-weights` consensus
item](consensus-formats.md#item:bandwidth-weights)
for definitions of these coefficients.)

Balanced network conditions then arise from solutions to the following
system of equations:

```
Wgg*G + Wgd*D == M + Wmd*D + Wme*E + Wmg*G  (guard bw = middle bw)
Wgg*G + Wgd*D == Wee*E + Wed*D              (guard bw = exit bw)
Wed*D + Wmd*D + Wgd*D == D              (aka: Wed+Wmd+Wdg = weight_scale)
Wmg*G + Wgg*G == G                      (aka: Wgg = weight_scale-Wmg)
Wme*E + Wee*E == E                      (aka: Wee = weight_scale-Wme)
```

We are short 2 constraints with the above set. The remaining constraints
come from examining different cases of network load.

#### Case 1: E >= T/3 && G >= T/3 (Neither Exit nor Guard Scarce)

In this case, the additional two constraints are: Wmg == Wmd,
Wed == 1/3.

This leads to the solution:

```
    Wgd = weight_scale/3
    Wed = weight_scale/3
    Wmd = weight_scale/3
    Wee = (weight_scale*(E+G+M))/(3*E)
    Wme = weight_scale - Wee
    Wmg = (weight_scale*(2*G-E-M))/(3*G)
    Wgg = weight_scale - Wmg
```

> TODO explicit inclusion of weight_scale in the formulae is clutter.
> It could be eliminated by appropriate general definitions about
> how the arithmetic is done.

#### Case 2: E < T/3 && G < T/3 (Both are scarce)

Let R denote the more scarce class (Rare) between Guard vs Exit.

Let S denote the less scarce class.

##### Subcase a: R+D \< S

In this subcase, we simply devote all of D bandwidth to the
scarce class.

```text
    Wgg = Wee = weight_scale
    Wmg = Wme = Wmd = 0;
    if E < G:
      Wed = weight_scale
      Wgd = 0
    else:
      Wed = 0
      Wgd = weight_scale
```

##### Subcase b: R+D >= S

In this case, if M \<= T/3, we have enough bandwidth to try to achieve
a balancing condition.

Add constraints Wgg = weight_scale, Wmd == Wgd to maximize bandwidth in
the guard position while still allowing exits to be used as middle nodes:

```
    Wee = (weight_scale\*(E - G + M))/E
    Wed = (weight_scale\*(D - 2*E + 4*G - 2*M))/(3*D)
    Wme = (weight_scale\*(G-M))/E
    Wmg = 0
    Wgg = weight_scale
    Wmd = (weight_scale - Wed)/2
    Wgd = (weight_scale - Wed)/2
```

If this system ends up with any values out of range (ie negative, or
above weight_scale), use the constraints Wgg == weight_scale and Wee ==
weight_scale, since both those positions are scarce:

```text
    Wgg = weight_scale
    Wee = weight_scale
    Wed = (weight_scale*(D - 2*E + G + M))/(3*D)
    Wmd = (weight_Scale*(D - 2*M + G + E))/(3*D)
    Wme = 0
    Wmg = 0
    Wgd = weight_scale - Wed - Wmd

    If M > T/3, then the Wmd weight above will become negative. Set it to 0
    in this case:
         Wmd = 0
         Wgd = weight_scale - Wed
```

#### Case 3: One of E < T/3 or G < T/3

Let S be the scarce class (of E or G).

##### Subcase a: (S+D) < T/3:

```
    if G=S:
        Wgg = Wgd = weight_scale;
        Wmd = Wed = Wmg = 0;
        // Minor subcase, if E is more scarce than M,
        // keep its bandwidth in place.
        if (E < M) Wme = 0;
        else Wme = (weight_scale*(E-M))/(2*E);
        Wee = weight_scale-Wme;
    if E=S:
        Wee = Wed = weight_scale;
        Wmd = Wgd = Wme = 0;
        // Minor subcase, if G is more scarce than M,
        // keep its bandwidth in place.
        if (G < M) Wmg = 0;
        else Wmg = (weight_scale*(G-M))/(2*G);
        Wgg = weight_scale-Wmg;
```

##### Subcase b: (S+D) >= T/3

```
    if G=S:
        Add constraints Wgg = weight_scale, Wmd == Wed to maximize bandwidth
        in the guard position, while still allowing exits to be
        used as middle nodes:

        Wgg = weight_scale
        Wgd = (weight_scale*(D - 2*G + E + M))/(3*D)
        Wmg = 0
        Wee = (weight_scale*(E+M))/(2*E)
        Wme = weight_scale - Wee
        Wmd = (weight_scale - Wgd)/2
        Wed = (weight_scale - Wgd)/2

    if E=S:
        Add constraints Wee == weight_scale, Wmd == Wgd to maximize bandwidth
        in the exit position:

        Wee = weight_scale;
        Wed = (weight_scale*(D - 2*E + G + M))/(3*D);
        Wme = 0;
        Wgg = (weight_scale*(G+M))/(2*G);
        Wmg = weight_scale - Wgg;
        Wmd = (weight_scale - Wed)/2;
        Wgd = (weight_scale - Wed)/2;
```

#### Calcuilations

To ensure consensus, all calculations are performed using integer arithmetic
with a fixed precision.

The output precision is determined by the bwweightscale consensus
parameter (defaults at 10000, Min: 1, Max: INT32_MAX). (See note above
about parsing bug in bwweightscale before consensus method 31.)

Intermediate values are calculated using
checked twos-complement signed 64-bit arithmetic.
Intermediate value fractions/ratios/weights are
binary fixed point with 16 fractional bits;
i.e. the calculations are performed as described above
but as if weight_scale was 2^16,
and then the value converted for output:
output = (real_weight_scale * internal_result) / 2^16.

> This gives (roughly) a precision of 16ppm.
> Because of range loss in multiplications, the maximum value after
> multiplication is 2^31, supporting link speeds up to around 21Tbit/s.
>
> <!-- i64::MAX 2^63, but after raw multiplication we must divide by scale,
>      and raw represents 1/scale Kbit/s, where scale is 2^16,
>      so real meaning of the maximum product is roughly 2^31 Kbit/s.
>      2^31 * 10^3 * 10 / 10^12 gives us 21.5 Tbit/s. -->
>
> Using a constant, large, scale for the fixed point arithmetic
> avoids the need to plumb the scale through the complex calculations,
> while retaining determinism and allowing
> output in the terse, lower-precision, form.

Implementations MUST check all sums and multiplications for overflow.
On overflow, implementations MUST omit bandwidth weights.

Additionally,
if the total bandwidth sum is ever greater than
1/10 of the maximum representable value,
implementations MUST log a warning.

> As of Nov 2026, our current total bandwidth weights are around
> 200 Mbyte/s, or about 2 Gbit/s.
> That's about 10,000 times smaller than the maximum range,
> and provides a comfortable magic for growth.
>
> If and when this range is close to being exceeded, we could
> (in a new consensus method):
>   - use 128-bit arithmetic;
>   - change the fixed value of 2^16, reducing precision; or
>   - require faithful IEEE754 at every dirauth.

In consensus methods 99 and earlier,
the actual output weight_scale is used for intermediate calculations,
using a different (32-bit) type, and different under/overflow rules.

#### Other weights

For future balancing improvements, Tor clients support 11 additional weights
for directory requests and middle weighting.
(See [`bandwidth-weights`](consensus-formats.md#item:bandwidth-weights)
for the complete list of weights.)
These weights are currently
set at weight_scale, with the exception of the following groups of
assignments:

 * Directory requests use middle weights:

   Wbd=Wmd, Wbg=Wmg, Wbe=Wme, Wbm=Wmm

 * Handle bridges and strange exit policies:

   Wgm=Wgg, Wem=Wee, Weg=Wed

<a id="dir-spec.txt-3.9"></a>

## Computing consensus flavors {#flavors}

Consensus flavors are variants of the consensus that clients can choose
to download and use instead of the unflavored consensus.  The purpose
of a consensus flavor is to remove or replace information in the
unflavored consensus without forcing clients to download information
they would not use anyway.

Directory authorities can produce and serve an arbitrary number of
flavors of the same consensus.  A downside of creating too many new
flavors is that clients will be distinguishable based on which flavor
they download.  A new flavor should not be created when adding a field
instead wouldn't be too onerous.

Examples for consensus flavors include:

 - Publishing hashes of microdescriptors instead of hashes of
   full descriptors (see section 3.9.2).

 - Including different digests of descriptors, instead of the
   perhaps-soon-to-be-totally-broken SHA1.

Consensus flavors are derived from the unflavored consensus once the
voting process is complete.  This is to avoid consensus synchronization
problems.

Every consensus flavor has a name consisting of a sequence of one
or more alphanumeric characters and dashes.  For compatibility,
the original (unflavored) consensus type is called "ns".

The supported consensus flavors are defined as part of the
authorities' consensus method.

All consensus flavors have in common that their first line is
"network-status-version" where version is 3 or higher, and the flavor
is a string consisting of alphanumeric characters and dashes:

"network-status-version" SP version \[SP flavor\] NL

<a id="dir-spec.txt-3.9.1"></a>

### ns consensus

The ns consensus flavor is equivalent to the unflavored consensus.
When the flavor is omitted from the "network-status-version" line,
it should be assumed to be "ns". Some implementations may explicitly
state that the flavor is "ns" when generating consensuses, but should
accept consensuses where the flavor is omitted.

<a id="dir-spec.txt-3.9.2"></a>

### Microdescriptor consensus {#flavor:microdesc}

The microdescriptor consensus is a consensus flavor that contains
microdescriptor hashes instead of descriptor hashes and that omits
exit-policy summaries which are contained in microdescriptors.  The
microdescriptor consensus was designed to contain elements that are
small and frequently changing.  Clients use the information in the
microdescriptor consensus to decide which servers to fetch information
about and which servers to fetch information from.

The microdescriptor consensus is based on the unflavored consensus with
the following exceptions:

### `network-status-version` --- indicates this is an md consensus {#item:md:network-status-version}

 * **`network-status-version`** _version_ `microdesc`
 * At start, exactly once.

The flavor name of a microdescriptor consensus is **`microdesc`**.

### `r` --- digest argument omitted {#item:md:r}

 * **`r`** _nickname_ _identity_ _publication_
  _IP_ _orport_ _DirPort_
 * Exactly once at the start of each routerstatus.

Similar to [plain `r` items](consensus-formats.md#item:r),
but without the digest element.

### `p` --- not included in md consensus {#item:md:p}

 * **`p`**
 * Not included in microdesc consensus routerstatus.

Exit policy summaries are contained in microdescriptors and
therefore omitted in the microdescriptor consensus.

### `m` --- microdescriptor hashes {#item:md:m}

 * **`m`** _digest_
 * Exactly once in each routerstatus.

**_digest_** is the base64 of the SHA256 hash of the router's
microdescriptor with trailing =s omitted.

The _digest_ included is the one listed by a majority of votes,
for this relay and consensus method.
If there is no such digest, the relay is not included in the md consensus.

In consensus methods 99 and earlier, the _digest_ is
the most common (for this relay and consensus method)
amongst the votes,
breaking ties in favour of the lexically earliest,
even if that is a minority (perhaps only one vote).

> For a given router
> descriptor digest and the current consensus method, there should only be a
> single microdescriptor digest in the `m` items of all votes.
> If different votes have different microdescriptor digests for
> the same descriptor digest and the current consensus method, at least one
> of the authorities is broken.
>
> The inclusion of microdescriptors from a small number of authorities
> in consensus methods 99 and earlier is avoided
> by voters avoiding generating votes with missing microdescriptors
> for those consensus methods
> (for example by not listing the relay at all).

\[\*Before consensus method 13, this field was sometimes erroneously
omitted.\]

### Signatures

Additionally, a microdescriptor consensus SHOULD use the sha256 digest
algorithm for its signatures.

<a id="dir-spec.txt-3.10"></a>

[dot-z]: ./standards-compliance.md#dot-z
