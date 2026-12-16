/* tormin — directory authorities + key-certificate documents
 * (key certificates: docs/torspec/spec/dir-spec/creating-key-certificates.md)
 */
#ifndef TORMIN_AUTHCERTS_H
#define TORMIN_AUTHCERTS_H
#include <stdint.h>
#include "../common/util.h"

typedef struct
{
    const char * nick;
    const char * ip;
    uint16_t     dirport;
    uint8_t      v3ident[20];
} tm_authority;

extern const tm_authority tm_authorities[];
extern const int          tm_n_authorities;

/* Fallback directory mirrors (list embedded from Tor releases) */
typedef struct
{
    const char * ip;
    uint16_t     orport;
    uint8_t      id[20];
} tm_fallback;
extern const tm_fallback tm_fallback_dirs[];
extern const int         tm_n_fallbacks;

/* one authority key, extracted from /tor/keys/all */
typedef struct
{
    uint8_t fingerprint[20]; /* fingerprint item (== v3ident for v3) */
    tm_buf  id_der;          /* PKCS#1 DER dir-identity-key  */
    tm_buf  sign_der;        /* PKCS#1 DER dir-signing-key   */
    uint8_t id_digest[20];   /* SHA1(DER(identity)) */
    uint8_t sign_digest[20]; /* SHA1(DER(signing)) */
    int64_t published, expires;
} tm_authkey;

typedef struct
{
    tm_authkey keys[24];
    int        n;
} tm_authkeys;

/* start with an empty set; auth out: zeroed, valid input to the calls
 * below */
void tm_authkeys_init (tm_authkeys * auth);
/* release all owned storage; auth in/out: zeroed on return */
void tm_authkeys_free (tm_authkeys * auth);
/* parses a /tor/keys/all document (netdoc with N dir-key-certificate
 * blocks; auth out: keys APPENDED, each certificate's internal
 * signature verified during parse; doc in: borrowed bytes, referenced
 * only during the call; len in: its size. Returns 0 when every block
 * parsed, -1 on the first malformed or mis-signed certificate
 * (docs/torspec/spec/dir-spec/creating-key-certificates.md) */
int tm_authkeys_parse (tm_authkeys * auth, const char * doc, size_t len);
/* (tm_authkey_validate was declared with no definition anywhere - removed
 * as dead declaration 2026-12-11; the internal certification (RSA
 * raw-digest over the prefix up to "dir-key-certification"+NL) and digest
 * consistency are verified inside tm_authkeys_parse itself
 * (docs/torspec/spec/dir-spec/creating-key-certificates.md)) */
/* index of the key with this identity fingerprint, or -1; auth in:
 * key set, fp in: 20-byte identity digest (== v3ident for v3)
 * (docs/torspec/spec/dir-spec/creating-key-certificates.md) */
int tm_authkeys_find (const tm_authkeys * auth, const uint8_t identity[20]);
/* fetches across authorities until a valid document is assembled,
 * unioning partial views and refreshing the on-disk cache per authority
 * (ADR-005-keys-all-union); auth out: replaced, owned keys freed first.
 * Returns 0 at majority coverage, -1 otherwise
 * (docs/torspec/spec/dir-spec/general-use-http-urls.md) */
int tm_authkeys_fetch (tm_authkeys * auth);
/* insert keys from src that auth does not already hold (by fingerprint);
 * auth in/out: destination (DER copies are made), src in: borrowed set.
 * Returns auth's new key count (docs/decisions/ADR-005-keys-all-union.md) */
int tm_authkeys_merge (tm_authkeys * auth, const tm_authkeys * src);

#endif
