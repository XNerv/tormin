# ADR-013 — Backend interfaces are public; the product implements none

Date: 2026-11-19. Status: accepted.
Context: tormin grew with winsock calls scattered through the directory and
rendezvous code, `QueryPerformanceCounter` in util, `fopen` in the cache, and
OpenSSL EVP/BIGNUM/SSL in the crypto, TLS and keyblinding paths. That layout
cannot be ported (POSIX), swapped (a different crypto/TLS library), or tested
deterministically (real sockets, real clock, real disk) without touching
protocol code — and protocol code is exactly what the torspec anchors pin in
place. The kernel/git tradition keeps such seams as small function tables
owned by the consumer (curl's `lib/vtls/`, OpenSSL's `providers/`).
Decision: include/tormin/tormin.h section 2 declares five C99 interfaces —
transport, clock, store, crypto, tls — as const vtables of function pointers
with fixed-size byte buffers (no external type ever crosses the boundary).
`sources/tormin/protocol/` is pure C99: it includes the public header for the
interface types and calls only through `tm_if` (the registered bundle, set
once via `tormin_set_interfaces()` before `tormin_new()`); a CI gate forbids
`<winsock2.h>`, `<windows.h>` and `<openssl/...>` includes inside it, and no
file is ever opened or OS clock read directly there - disk and clock work
crosses the store/clock interfaces (`fopen` appears in no protocol file; C99
`time()`/`clock()` are the documented pre-registration fallback in
common/util.c only). Reference implementations live one-file-per-interface under
`sources/tormin-cli/backends/<interface>/<family>.c` and are aggregated in
`tormin_interfaces_reference`; the CLI links them, embedders may substitute.
The link edges tell the dependency story: `tormin.lib` carries no OpenSSL or
winsock reference at all; OpenSSL appears only in the backends.
Consequences: swapping mbedTLS or SChannel is a new sibling directory plus
`-DTM_TLS=schannel`; a POSIX port adds transport/clock/store files and
touches no protocol line; unit tests can inject memory/fake backends later
without any production-code change. The cost is one indirection per OS/crypto
call (irrelevant at 509-byte cells) and a link-time error if an embedder
forgets to register — which is the point: the interfaces MUST be implemented
by the embedder.
Links: include/tormin/tormin.h (section 2), docs/torspec/spec/tor-spec/
negotiating-channels.md#tls (exporter semantics the tls interface preserves),
docs/spec-map.md, ADR-010 (scope).
