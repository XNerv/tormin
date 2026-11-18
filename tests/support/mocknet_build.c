/* mocknet_build - synthetic documents (consensus / key-certs / microdescs) */
#include <stdlib.h>
#include <string.h>
#include <stdio.h>
#include <time.h>
#include <openssl/rsa.h>
#include <openssl/evp.h>
#include "tormin/mocknet.h"
#include "tormin/crypto.h"
#include "tormin/proto.h"
#include "tormin/util.h"
#include "mocknet_backend.h"

static void b64_nopad(tm_buf *b, const uint8_t *p, size_t n) {
    char *s = tm_b64_enc(p, n);
    size_t l = strlen(s);
    while (l && s[l - 1] == '=')
        l--;
    tm_buf_put(b, s, l);
    free(s);
}
static void pem_obj(tm_buf *b, const char *label, const uint8_t *p, size_t n) {
    char *s = tm_b64_enc(p, n);
    char hdr[80];
    snprintf(hdr, sizeof hdr, "%s\n-----BEGIN %s-----\n", label, "RSA PUBLIC KEY");
    tm_buf_put(b, hdr, strlen(hdr));
    size_t i = 0, sl = strlen(s);
    while (i < sl) {
        size_t take = sl - i < 64 ? sl - i : 64;
        tm_buf_put(b, s + i, take);
        tm_buf_putc(b, '\n');
        i += take;
    }
    snprintf(hdr, sizeof hdr, "-----END %s-----\n", "RSA PUBLIC KEY");
    tm_buf_put(b, hdr, strlen(hdr));
    free(s);
}
static void sig_obj(tm_buf *b, const uint8_t *sig, size_t n, const char *marker) {
    char *s = tm_b64_enc(sig, n);
    char hdr[80];
    snprintf(hdr, sizeof hdr, "-----BEGIN %s-----\n", marker);
    tm_buf_put(b, hdr, strlen(hdr));
    size_t i = 0, sl = strlen(s);
    while (i < sl) {
        size_t take = sl - i < 64 ? sl - i : 64;
        tm_buf_put(b, s + i, take);
        tm_buf_putc(b, '\n');
        i += take;
    }
    snprintf(hdr, sizeof hdr, "-----END %s-----\n", marker);
    tm_buf_put(b, hdr, strlen(hdr));
    free(s);
}
static void iso_time(char out[20], int64_t off) {
    time_t t = time(NULL) + (time_t)off;
    struct tm g;
#ifdef _WIN32
    gmtime_s(&g, &t);
#else
    gmtime_r(&t, &g);
#endif
    strftime(out, 20, "%Y-%m-%d %H:%M:%S", &g);
}

static RSA *gen_rsa(int bits) {
    RSA *rsa = RSA_new();
    BIGNUM *e = BN_new();
    BN_set_word(e, RSA_F4);
    RSA_generate_key_ex(rsa, bits, e, NULL);
    BN_free(e);
    return rsa;
}

static size_t rsa_pub_der(RSA *k, uint8_t *out, size_t cap) {
    uint8_t *der = out;
    int l = i2d_RSAPublicKey(k, &der);
    return l > 0 && (size_t)l <= cap ? (size_t)l : 0;
}

#define PUT(b, s) tm_buf_put(b, s, strlen(s))

int mocknet_build_material(mocknet_material *mm, int n_relays) {
    memset(mm, 0, sizeof *mm);
    mm->n = n_relays;
    mm->auth_id = gen_rsa(2048);
    mm->auth_sign = gen_rsa(2048);
    uint8_t der[2048];
    size_t l;
    l = rsa_pub_der(mm->auth_id, der, sizeof der);
    tm_sha1(der, l, mm->auth_id_fp);
    l = rsa_pub_der(mm->auth_sign, der, sizeof der);
    tm_sha1(der, l, mm->auth_sign_fp);
    for (int i = 0; i < n_relays; i++) {
        mock_relay_keys *r = &mm->r[i];
        tm_ed25519_keygen(r->id_seed, r->id_pub);
        tm_ed25519_keygen(r->sg_seed, r->sg_pub);
        uint8_t priv[32];
        tm_x25519_keygen(priv, r->onion_pub);
        memcpy(r->onion_priv, priv, 32);
        tm_rand(r->rsa_digest, 20);
        r->orport = 0; /* filled in by mocknet_run */
    }
    return 0;
}

/* microdescriptor for relay i; writes its digest out */
size_t mocknet_microdesc(const mock_relay_keys *r, char *out, size_t cap, uint8_t digest[32]) {
    tm_buf b;
    tm_buf_init(&b);
    /* onion-key opens the microdesc:
     * docs/torspec/spec/dir-spec/computing-microdescriptors.md */
    PUT(&b, "onion-key\n"); /* mandatory first item (spec) */
    tm_buf_put(&b, TOR_MD_NTOR_ONION_KEY, sizeof TOR_MD_NTOR_ONION_KEY - 1);
    b64_nopad(&b, r->onion_pub, 32);
    tm_buf_put(&b, "\n" TOR_MD_ID_ED25519, sizeof("\n" TOR_MD_ID_ED25519) - 1);
    b64_nopad(&b, r->id_pub, 32);
    tm_buf_put(&b, "\n" TOR_MD_ID_RSA1024, sizeof("\n" TOR_MD_ID_RSA1024) - 1);
    b64_nopad(&b, r->rsa_digest, 20);
    PUT(&b, "\np accept " MOCK_MD_ACCEPT "\n"); /* item:p: exactly one, ports only */
    if (b.len + 1 > cap) {
        tm_buf_free(&b);
        return 0;
    }
    memcpy(out, b.b, b.len);
    out[b.len] = 0;
    tm_sha256(b.b, b.len, digest);
    size_t l = b.len;
    tm_buf_free(&b);
    return l;
}

/* full synthetic consensus; *out is malloc'd */
char *mocknet_consensus(const mocknet_material *mm, const size_t *md_len,
                        const uint8_t (*md_digest)[32], const uint16_t *ports,
                        size_t *out_len) {
    char t_after[20], t_fresh[20], t_until[20];
    iso_time(t_after, -TOR_SECONDS_PER_HOUR);
    iso_time(t_fresh, TOR_SECONDS_PER_HOUR);
    iso_time(t_until, 2 * TOR_SECONDS_PER_HOUR);
    tm_buf c;
    tm_buf_init(&c);
    PUT(&c, "network-status-version 3 microdesc\n"
            "vote-status consensus\nconsensus-method 38\n");
    char line[256];
    snprintf(line, sizeof line, "valid-after %s\nfresh-until %s\nvalid-until %s\n", t_after,
             t_fresh, t_until);
    PUT(&c, line);
    PUT(&c,
        "voting-delay 300 300\n"
        "known-flags Authority Exit Fast Guard HSDir Running Stable V2Dir Valid\n"
        "bandwidth-weights "
        "Wmd=1.0,Wme=1.0,Wmg=1.0,Wsd=1.0,Wse=1.0,Wsg=1.0,Wcb=1.0,Wb=1.0,Wkg=1.0,Wkb=1.0,Wkl=1."
        "0,Wik=1.0\n"
        "dir-source mockauth dead0000000000000000000000000000000000 mockauth 127.0.0.1 1 1\n"
        "contact mock@localhost\nvote-digest 0000000000000000000000000000000000000000\n");
#ifdef MKCONS_TRACE
    printf("[tr] after header len=%zu tail=[%.40s]\n", c.len, c.b + c.len - 20);
#endif
    for (int i = 0; i < mm->n; i++) {
#ifdef MKCONS_TRACE
        printf("[tr] loop i=%d len=%zu tail=[%.30s]\n", i, c.len,
               c.b + (c.len > 30 ? c.len - 30 : 0));
#endif
        const mock_relay_keys *r = &mm->r[i];
        tm_buf d;
        tm_buf_init(&d);
        b64_nopad(&d, r->rsa_digest, 20);
        snprintf(line, sizeof line, "r M%02d %s 2026-01-01 00:00:00 127.0.0.1 %u 0\n", i + 1,
                 (char *)d.b, ports[i]);
        tm_buf_put(&c, line, strlen(line));
#ifdef MKCONS_TRACE
        printf("[tr] rline i=%d slen=%zu out=[%s]\n", i, strlen(line), line);
#endif
        tm_buf_free(&d);
        const char *flags = i == 0 ? "s Fast Guard Running Stable V2Dir Valid\n"
                                   : (i + 1 == mm->n ? "s Exit Fast Running Valid\n"
                                                     : "s Fast Running Valid\n");
        tm_buf_put(&c, flags, strlen(flags));
        PUT(&c, "p accept 80,443,1024-65535\nw Bandwidth=1000000\n");
        tm_buf_put(&c, "m ", 2);
        b64_nopad(&c, md_digest[i], 32);
        tm_buf_put(&c, "\n", 1);
    }
    /* signed part = everything up to "directory-signature " (keyword + space;
       the literal token "sha256" stays OUT of the hash)
       docs/torspec/spec/dir-spec/consensus-formats.md#item:directory-signature */
    PUT(&c, TOR_ND_SIGNATURE " ");
    {
        uint8_t sig[1024];
        uint8_t dig[32];
        size_t signed_len = c.len;
        PUT(&c, TOR_ND_ALG_SHA256 " ");
        tm_sha256(c.b, signed_len, dig);
        int r = RSA_private_encrypt(32, dig, sig, mm->auth_sign, RSA_PKCS1_PADDING);
        if (r <= 0) {
            tm_buf_free(&c);
            return NULL;
        }
        char hx[64];
        char *h = tm_hex_enc(mm->auth_id_fp, 20);
        memcpy(hx, h, 41);
        free(h);
        tm_buf_put(&c, hx, 40);
        tm_buf_putc(&c, ' ');
        h = tm_hex_enc(mm->auth_sign_fp, 20);
        memcpy(hx, h, 41);
        free(h);
        tm_buf_put(&c, hx, 40);
        tm_buf_putc(&c, '\n');
        sig_obj(&c, sig, (size_t)r, "SIGNATURE");
    }
    char *doc = tm_malloc(c.len + 1);
    memcpy(doc, c.b, c.len);
    doc[c.len] = 0;
    *out_len = c.len;
    tm_buf_free(&c);
    return doc;
}

char *mocknet_keys_all(const mocknet_material *mm, size_t *out_len) {
    tm_buf k;
    tm_buf_init(&k);
    char line[128];
    PUT(&k, TOR_ND_KEY_CERT_VERSION " 3\n");
    char *h = tm_hex_enc(mm->auth_id_fp, 20);
    snprintf(line, sizeof line, "fingerprint %s\n", h);
    free(h);
    tm_buf_put(&k, line, strlen(line));
    char iso[20];
    iso_time(iso, -(24 * TOR_SECONDS_PER_HOUR) * 30);
    snprintf(line, sizeof line, "dir-key-published %s\n", iso); /* -30d */
    tm_buf_put(&k, line, strlen(line));
    iso_time(iso, (24 * TOR_SECONDS_PER_HOUR) * 300);
    snprintf(line, sizeof line, TOR_ND_KEY_EXPIRES " %s\n", iso); /* +300d */
    tm_buf_put(&k, line, strlen(line));
    uint8_t der[2048];
    size_t l;
    l = rsa_pub_der(mm->auth_id, der, sizeof der);
    pem_obj(&k, "dir-identity-key", der, l);
    l = rsa_pub_der(mm->auth_sign, der, sizeof der);
    pem_obj(&k, "dir-signing-key", der, l);
    /* crosscert: the signing key signs SHA1(DER(identity))
       docs/torspec/spec/dir-spec/creating-key-certificates.md#item:dir-key-crosscert */
    {
        uint8_t dig[20], sig[1024];
        l = rsa_pub_der(mm->auth_id, der, sizeof der);
        tm_sha1(der, l, dig);
        int r = RSA_private_encrypt(20, dig, sig, mm->auth_sign, RSA_PKCS1_PADDING);
        PUT(&k, "dir-key-crosscert\n");
        sig_obj(&k, sig, (size_t)r, "ID SIGNATURE");
    }
    /* certification: the identity key signs from the start through the
       line "dir-key-certification" itself
       (netdoc prefix: docs/torspec/spec/dir-spec/netdoc.md#signing) */
    {
        PUT(&k, TOR_ND_KEY_CERTIFICATION "\n");
        uint8_t dig[20], sig[1024];
        tm_sha1(k.b, k.len, dig);
        int r = RSA_private_encrypt(20, dig, sig, mm->auth_id, RSA_PKCS1_PADDING);
        sig_obj(&k, sig, (size_t)r, "SIGNATURE");
    }
    char *doc = tm_malloc(k.len + 1);
    memcpy(doc, k.b, k.len);
    doc[k.len] = 0;
    *out_len = k.len;
    tm_buf_free(&k);
    return doc;
}
