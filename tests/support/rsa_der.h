#ifndef TORMIN_TEST_RSA_DER_H
#define TORMIN_TEST_RSA_DER_H

#include <stddef.h>
#include <stdint.h>
#include <openssl/bn.h>
#include <openssl/core_names.h>
#include <openssl/evp.h>

static size_t
tormin_der_len_octets (size_t n)
{
    if (n < 128)
        return 1;
    if (n <= 0xff)
        return 2;
    if (n <= 0xffff)
        return 3;
    return 4;
}

static void
tormin_der_put_len (unsigned char ** p, size_t n)
{
    if (n < 128)
        *(*p)++ = (unsigned char) n;
    else if (n <= 0xff)
    {
        *(*p)++ = 0x81;
        *(*p)++ = (unsigned char) n;
    }
    else if (n <= 0xffff)
    {
        *(*p)++ = 0x82;
        *(*p)++ = (unsigned char) (n >> 8);
        *(*p)++ = (unsigned char) n;
    }
    else
    {
        *(*p)++ = 0x83;
        *(*p)++ = (unsigned char) (n >> 16);
        *(*p)++ = (unsigned char) (n >> 8);
        *(*p)++ = (unsigned char) n;
    }
}

static void
tormin_der_put_int (unsigned char ** p, const BIGNUM * bn)
{
    size_t n = (size_t) BN_num_bytes(bn);
    *(*p)++  = 0x02;
    tormin_der_put_len(p, n);
    BN_bn2bin(bn, *p);
    *p += n;
}

static int
tormin_rsa_public_key_der (EVP_PKEY * pkey, uint8_t * out, size_t cap)
{
    BIGNUM *        n = NULL, *e = NULL;
    unsigned char * p = out;
    size_t          n_len, e_len, content_len, total;
    if (!EVP_PKEY_get_bn_param(pkey, OSSL_PKEY_PARAM_RSA_N, &n) ||
        !EVP_PKEY_get_bn_param(pkey, OSSL_PKEY_PARAM_RSA_E, &e))
        return -1;
    n_len       = (size_t) BN_num_bytes(n);
    e_len       = (size_t) BN_num_bytes(e);
    content_len = 1 + tormin_der_len_octets(n_len) + n_len + 1 +
                  tormin_der_len_octets(e_len) + e_len;
    total       = 1 + tormin_der_len_octets(content_len) + content_len;
    if (total > cap)
    {
        BN_free(n);
        BN_free(e);
        return -1;
    }
    *p++ = 0x30;
    tormin_der_put_len(&p, content_len);
    tormin_der_put_int(&p, n);
    tormin_der_put_int(&p, e);
    BN_free(n);
    BN_free(e);
    return (int) (p - out);
}

#endif
