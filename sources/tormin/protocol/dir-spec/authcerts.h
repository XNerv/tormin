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

/* start with an empty set */
void tm_authkeys_init (tm_authkeys * a);
/* release all owned storage */
void tm_authkeys_free (tm_authkeys * a);
/* parses a /tor/keys/all document (netdoc with N dir-key-certificate) */
int tm_authkeys_parse (tm_authkeys * a, const char * doc, size_t len);
/* validates the internal certification (RSA raw-digest over the prefix
   up to "dir-key-certification"+NL) and digest consistency */
int tm_authkey_validate (const tm_authkey * k);
/* index of the key with this identity fingerprint, or -1 */
int tm_authkeys_find (const tm_authkeys * a, const uint8_t fp[20]);
/* fetches across authorities until a valid document is assembled */
int tm_authkeys_fetch (tm_authkeys * a);
/* insert keys from src that a does not already hold (by fingerprint) */
int tm_authkeys_merge (tm_authkeys * a, const tm_authkeys * src);

#endif
