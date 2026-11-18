<a id="dir-spec.txt-B"></a>

# General-use HTTP URLs

Unless otherwise stated,
"fingerprints" in these URLs are base16-encoded SHA1 hashes.

> Note that these URLs have [variants ending in ".z"][dot-z].

The most recent v3 consensus should be available at:

`http://<hostname>/tor/status-vote/current/consensus`

Similarly, the v3 microdescriptor consensus should be available at:

`http://<hostname>/tor/status-vote/current/consensus-microdesc`

A directory cache SHOULD start serving a new consensus document
as soon as it is available and valid,
regardless of how many router microdescriptors the cache is missing.

> Clients with an existing valid copy of the Tor directory
> won't be troubled by these missing descriptors because
> [they don't start to use a new consensus right away](client-operation.html#download-ns).
>
> Even for new clients, in practice most microdescriptors
> don't change from one consensus to the next,
> so a cache is likely to have a complete enough set
> even if it serves a new consensus right away.

Starting with Tor version 0.2.1.1-alpha is also available at:

`http://<hostname>/tor/status-vote/current/consensus/<F1>+<F2>+<F3>`

Where F1, F2, etc. are fingerprints of the authority identity keys
(`SHA1(DER(KP_auth_id_rsa))`) for
the authorities that the client trusts.
Servers will only return a consensus if more than half of the requested
authorities have signed the document, otherwise a 404 error will be sent
back.  The fingerprints can be shortened to a length of any multiple of
two, using only the leftmost part of the encoded fingerprint.  Tor uses
3 bytes (6 hex characters) of the fingerprint.

Clients SHOULD sort the fingerprints in ascending order.  Server MUST
accept any order.

Clients SHOULD use this format when requesting consensus documents from
directory authority servers and from caches running a version of Tor
that is known to support this URL format.

Consensus documents are also available
[as diffs](directory-cache-operation.html#diff-requests)
by specifying a `X-Or-Diff-From-Consensus` header,
or by fetching from:

```text
http://<hostname>/tor/status-vote/current/consensus/diff/<HASH>/<FPRLIST>
http://<hostname>/tor/status-vote/current/consensus-<FLAVOR>/diff/<HASH>/<FPRLIST>
```

With `<HASH>` being the SHA3-256 hash of the signed part of the consensus
including the first `directory-signature<SPACE><EOF>` and `<FPRLIST>`
a plus concatenated list of authority identity fingerprints as used
elsewhere throughout the specification.

A concatenated set of all the current
[authority key certificates](creating-key-certificates.html)
(from the current consensus)
should be available at:

`http://<hostname>/tor/keys/all`

The authority key certificate for this authority should be available at:

`http://<hostname>/tor/keys/authority`

The authority key certificate for an authority whose authority identity fingerprint
(`HEX(SHA1(DER(KP_auth_id_rsa)))`)
is `<F>` should be available at:

`http://<hostname>/tor/keys/fp/<F>`

The authority key certificate whose signing key fingerprint
(`HEX(SHA1(DER(KP_auth_sign_rsa)))`)
is `<F>` should be
available at:

`http://<hostname>/tor/keys/sk/<F>`

The authority key certificate whose authority identity key fingerprint is `<F>` and whose signing
key fingerprint is `<S>` should be available at:

`http://<hostname>/tor/keys/fp-sk/<F>-<S>`

(As usual, clients may request multiple certificates using:

`http://<hostname>/tor/keys/fp-sk/<F1>-<S1>+<F2>-<S2>`  )

\[The above fp-sk format was not supported before Tor 0.2.1.9-alpha.\]

The most recent descriptor for a relay whose identity key has a
fingerprint
(`HEX(SHA1(DER(KP_relayid_rsa)))`)
of `<F>` should be available at:

`http://<hostname>/tor/server/fp/<F>`

The most recent descriptors for relays with identity fingerprints
`<F1>`, `<F2>`,`<F3>` should be available at:

`http://<hostname>/tor/server/fp/<F1>+<F2>+<F3>`

(NOTE: Due to squid proxy url limitations at most 96 fingerprints can be
retrieved in a single request.

Implementations SHOULD NOT download descriptors by identity key
fingerprint. This allows a corrupted server (in collusion with a cache) to
provide a unique descriptor to a client, and thereby partition that client
from the rest of the network.)

The server descriptor with SHA1 (descriptor) digest `<D>` (in hex) should be
available at:

`http://<hostname>/tor/server/d/<D>`

The most recent descriptors with SHA1 digests `<D1>`, `<D2>`, `<D3>` should be
available at:

`http://<hostname>/tor/server/d/<D1>+<D2>+<D3>.z`

The most recent 
[router descriptor](router-operation-formats.html)
for this server should be at:

`http://<hostname>/tor/server/authority`

This is used by authorities, and also if a server is configured
as a bridge.  The official Tor implementations (starting at
0.1.1.x) use this resource to test whether a server's own DirPort
is reachable.  It is also useful for debugging purposes.

> The path element **`authority`** here is misleading.
> This is nothing to do with directory authorities.
> It's the server's own router descriptor,
> `authority` refers here merely to the fact that
> this server is (obviously) authoritative for its own descriptor.

A concatenated set of the most recent available descriptors
for all known servers should be available at:

`http://<hostname>/tor/server/all`

> `all` is used for archiving and monitoring.
> Descriptors may be missing,
> for example descriptors for relays recently added to the consensus,
> which the directory server hasn't yet managed to obtained.

Microdescriptors are available at:

`http://<hostname>/tor/micro/d/<D1>-<D2>-<D3>`

whereas `<Dn`> are base64 encoded SHA256 hashes of the microdescriptors
with the trailing =s omitted.  -s are used instead of +s to separate
items, since the + character is used in base64 encoding.
(See also [Downloading microdescriptors]

Extra-info documents are available at the URLS:

```text
      http://<hostname>/tor/extra/d/...
      http://<hostname>/tor/extra/fp/...
      http://<hostname>/tor/extra/all
      http://<hostname>/tor/extra/authority
```

(These work like the `/tor/server/` URLs: they support fetching extra-info
documents by their SHA1 digest, by the fingerprint of their servers,
or all at once. When serving by fingerprint, we serve the
extra-info that corresponds to the descriptor we would serve by
that fingerprint. Only directory authorities of version
0.2.0.1-alpha or later are guaranteed to support the first
three classes of URLs.  Caches may support them, and MUST
support them if they have advertised "caches-extra-info".)

Clients SHOULD use upper case letters (A-F) when base16-encoding
fingerprints.  Servers MUST accept both upper and lower case fingerprints
in requests.

[dot-z]: ./standards-compliance.md#dot-z
[Downloading microdescriptors]: directory-cache-operation.md#download-md-from-auth
