/**
 * @file
 * @brief OpenSSL toolchain and runtime probe for the MSVC build.
 * This is not a unit test. It prints compiled-against and runtime versions, a
 * SHA3-256 digest, an X25519 agreement, an Ed25519 sign/verify probe, and a
 * live TLS exporter attempt against github.com:443. The exporter label is the
 * one associated with the TLS interface (see
 * docs/torspec/spec/tor-spec/negotiating-channels.md), but the call currently
 * passes 40 rather than the label's full 44-byte length.
 */
#include <stdio.h>
#include <string.h>
#include <openssl/ssl.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/x509.h>
#include <openssl/rand.h>

#ifdef _WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
#pragma comment(lib, "ws2_32.lib")
#endif

/**
 * @brief Print n bytes as lowercase hexadecimal on one labelled line.
 * @param tag Label printed before the bytes (in; NUL-terminated).
 * @param bytes Bytes to print (in; n bytes).
 * @param n Byte count (in).
 * @return 0 unconditionally; output errors are not reported.
 */
static int
hexdump (const char * tag, const unsigned char * bytes, int n)
{
    printf("%s: ", tag);
    for (int i = 0; i < n; i++)
        printf("%02x", bytes[i]);
    printf("\n");
    return 0;
}

/**
 * @brief Print OpenSSL versions and the results of the crypto and TLS probes.
 * The verdicts are in the output rather than the exit status: x25519 prints
 * OK or FAILED, ed25519 prints OK or its failure marker, and the TLS line
 * carries the negotiated version and exporter result.
 * @return 0 after the probes, regardless of their reported outcomes.
 * @note The Ed25519 verdict is computed as ok > 0 && vok == 0. OpenSSL returns
 * 1 for a valid EVP_DigestVerify() result, so this condition is not a reliable
 * verification verdict. The probe also passes an EVP_PKEY_CTX to
 * EVP_DigestSignInit() and EVP_DigestVerifyInit(), which expect an EVP_MD_CTX.
 * @note The exporter call uses a 40-byte label length although the literal is
 * 44 bytes; OpenSSL therefore receives a truncated label. TLS certificate
 * verification is disabled for this probe.
 */
int
main (void)
{
    printf("compiled against %s\n", OPENSSL_VERSION_STR);
    printf("runtime        %s\n", OpenSSL_version(OPENSSL_VERSION));

    /* SHA3-256 */
    unsigned char md[32];
    unsigned int  mlen = 0;
    EVP_Digest("abc", 3, md, &mlen, EVP_sha3_256(), NULL);
    hexdump("sha3_256(abc)", md, (int) mlen); /* expected 3a985da7...11431532 */

    /* X25519 */
    EVP_PKEY *     key_a = NULL, *key_b = NULL;
    EVP_PKEY_CTX * kctx = EVP_PKEY_CTX_new_id(EVP_PKEY_X25519, NULL);
    EVP_PKEY_keygen_init(kctx);
    EVP_PKEY_keygen(kctx, &key_a);
    EVP_PKEY_CTX_free(kctx);
    kctx = EVP_PKEY_CTX_new_id(EVP_PKEY_X25519, NULL);
    EVP_PKEY_keygen_init(kctx);
    EVP_PKEY_keygen(kctx, &key_b);
    EVP_PKEY_CTX_free(kctx);
    unsigned char  ss1[32], ss2[32];
    size_t         l1 = 32, l2 = 32;
    EVP_PKEY_CTX * dctx = EVP_PKEY_CTX_new(key_a, NULL);
    EVP_PKEY_derive_init(dctx);
    EVP_PKEY_derive_set_peer(dctx, key_b);
    EVP_PKEY_derive(dctx, ss1, &l1);
    EVP_PKEY_CTX_free(dctx);
    dctx = EVP_PKEY_CTX_new(key_b, NULL);
    EVP_PKEY_derive_init(dctx);
    EVP_PKEY_derive_set_peer(dctx, key_a);
    EVP_PKEY_derive(dctx, ss2, &l2);
    EVP_PKEY_CTX_free(dctx);
    printf("x25519 derive: %s\n",
           (l1 == 32 && l2 == 32 && !memcmp(ss1, ss2, 32)) ? "OK" : "FAILED");

    /* Ed25519 sign/verify */
    EVP_PKEY * key = NULL;
    kctx           = EVP_PKEY_CTX_new_id(EVP_PKEY_ED25519, NULL);
    EVP_PKEY_keygen_init(kctx);
    EVP_PKEY_keygen(kctx, &key);
    EVP_PKEY_CTX_free(kctx);
    unsigned char  sig[64];
    size_t         siglen = sizeof(sig);
    EVP_PKEY_CTX * sc     = EVP_PKEY_CTX_new(key, NULL);
    int            ok =
        EVP_DigestSignInit(sc, NULL, NULL, NULL, NULL) > 0
                       ? EVP_DigestSign(sc, sig, &siglen, (const unsigned char *) "oi", 2)
                       : -1;
    EVP_PKEY_CTX_free(sc);
    EVP_PKEY_CTX * vc = EVP_PKEY_CTX_new(key, NULL);
    EVP_DigestVerifyInit(vc, NULL, NULL, NULL, NULL);
    int vok =
        EVP_DigestVerify(vc, sig, siglen, (const unsigned char *) "oi", 2);
    EVP_PKEY_CTX_free(vc);
    printf("ed25519 sign/verify (DigestSign style, like tor-cert): %s\n",
           (ok > 0 && vok == 0) ? "OK" : "FALHOU");

    /* TLS 1.3 to github.com + key exporter */
#ifdef _WIN32
    WSADATA wsa;
    WSAStartup(MAKEWORD(2, 2), &wsa);
#endif
    SSL_CTX *          ctx = SSL_CTX_new(TLS_client_method());
    SSL *              ssl = SSL_new(ctx);
    int                fd  = (int) socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in sa;
    memset(&sa, 0, sizeof(sa));
    sa.sin_family       = AF_INET;
    sa.sin_port         = htons(443);
    struct hostent * he = gethostbyname("github.com");
    memcpy(&sa.sin_addr, he->h_addr, 4);
    if (connect(fd, (struct sockaddr *) &sa, sizeof(sa)) == 0)
    {
        SSL_set_fd(ssl, fd);
        SSL_set_tlsext_host_name(ssl, "github.com");
        SSL_set_verify(ssl, SSL_VERIFY_NONE, NULL);
        if (SSL_connect(ssl) == 1)
        {
            unsigned char km[32];
            int           eok = SSL_export_keying_material(
                ssl, km, sizeof(km),
                "EXPORTER FOR TOR TLS CLIENT BINDING AUTH0003", 40,
                (const unsigned char *) "ctx", 3, 0);
            printf("tls: %s exporter: %d\n", SSL_get_version(ssl), eok);
        }
        else
        {
            printf("tls FAILED: %s\n", ERR_error_string(ERR_get_error(), NULL));
        }
        SSL_shutdown(ssl);
        SSL_free(ssl);
        closesocket(fd);
    }
    else
        printf("tcp connect failed\n");
    SSL_CTX_free(ctx);
    return 0;
}
