/**
 * @file
 * @brief Offline test interfaces for core unit tests.
 *
 * Crypto uses OpenSSL. Transport and TLS fail closed, storage is in-memory,
 * and the test clock uses only the C standard library.
 */
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include "tormin/tormin.h"

static int
test_transport_init (void)
{
    return 0;
}

static int
test_transport_dial (tormin_handle * out, const char * addr, uint16_t port)
{
    (void) out;
    (void) addr;
    (void) port;
    return -1;
}

static int
test_transport_dial_poll (tormin_handle sock)
{
    (void) sock;
    return -1;
}

static tormin_handle
test_transport_listen (const char * addr, uint16_t port, uint16_t * bound)
{
    (void) addr;
    (void) port;
    (void) bound;
    return 0;
}

static int
test_transport_accept (tormin_handle listener, tormin_handle * out,
                       uint32_t * peer_ip_be, uint16_t * peer_port)
{
    (void) listener;
    (void) out;
    (void) peer_ip_be;
    (void) peer_port;
    return -1;
}

static int
test_transport_readable (tormin_handle sock, int timeout_ms)
{
    (void) sock;
    (void) timeout_ms;
    return -1;
}

static int
test_transport_send (tormin_handle sock, const void * buf, int len)
{
    (void) sock;
    (void) buf;
    (void) len;
    return -1;
}

static int
test_transport_recv (tormin_handle sock, void * buf, int cap)
{
    (void) sock;
    (void) buf;
    (void) cap;
    return -1;
}

static void
test_transport_close (tormin_handle sock)
{
    (void) sock;
}

static int
test_transport_native (tormin_handle sock)
{
    return (int) (uintptr_t) sock;
}

static const tormin_transport test_transport = {
    test_transport_init,   test_transport_dial,   test_transport_dial_poll,
    test_transport_listen, test_transport_accept, test_transport_readable,
    test_transport_send,   test_transport_recv,   test_transport_close,
    test_transport_native};

static int64_t
test_clock_now_ms (void)
{
    clock_t value = clock();
    if (value == (clock_t) -1)
        return 0;
    return (int64_t) value * 1000 / (int64_t) CLOCKS_PER_SEC;
}

static int64_t
test_clock_wall_ms (void)
{
    time_t value = time(NULL);
    if (value == (time_t) -1)
        return 0;
    return (int64_t) value * 1000;
}

static void
test_clock_sleep_ms (int millis)
{
    clock_t start;
    if (millis <= 0)
        return;
    start = clock();
    if (start == (clock_t) -1)
        return;
    for (;;)
    {
        clock_t now = clock();
        if (now == (clock_t) -1)
            return;
        if ((double) (now - start) * 1000.0 / (double) CLOCKS_PER_SEC >=
            (double) millis)
            return;
    }
}

static const tormin_clock test_clock = {test_clock_now_ms, test_clock_wall_ms,
                                        test_clock_sleep_ms};

typedef struct test_doc
{
    char *            name;
    uint8_t *         data;
    size_t            len;
    struct test_doc * next;
} test_doc_t;

static test_doc_t * g_docs;

static test_doc_t *
test_find_doc (const char * name)
{
    test_doc_t * doc = g_docs;
    while (doc)
    {
        if (strcmp(doc->name, name) == 0)
            return doc;
        doc = doc->next;
    }
    return NULL;
}

static int
test_store_put (const char * name, const void * data, size_t len)
{
    test_doc_t * doc;
    uint8_t *    copy;
    if (!name || !*name || len == 0 || !data)
        return -1;
    copy = malloc(len);
    if (!copy)
        return -1;
    memcpy(copy, data, len);
    doc = test_find_doc(name);
    if (!doc)
    {
        doc = calloc(1, sizeof *doc);
        if (!doc)
        {
            free(copy);
            return -1;
        }
        doc->name = malloc(strlen(name) + 1);
        if (!doc->name)
        {
            free(doc);
            free(copy);
            return -1;
        }
        memcpy(doc->name, name, strlen(name) + 1);
        doc->next = g_docs;
        g_docs    = doc;
    }
    free(doc->data);
    doc->data = copy;
    doc->len  = len;
    return 0;
}

static int
test_store_get (const char * name, void ** data, size_t * len)
{
    test_doc_t * doc;
    uint8_t *    copy;
    if (!name || !data || !len)
        return -1;
    doc = test_find_doc(name);
    if (!doc)
        return -1;
    copy = malloc(doc->len ? doc->len : 1);
    if (!copy)
        return -1;
    if (doc->len)
        memcpy(copy, doc->data, doc->len);
    *data = copy;
    *len  = doc->len;
    return 0;
}

static void
test_store_set_dir (const char * dir)
{
    (void) dir;
}

static const tormin_store test_store = {test_store_put, test_store_get,
                                        test_store_set_dir};

static void *
test_tls_ctx_client (void)
{
    return NULL;
}

static void *
test_tls_ctx_server_selfsigned (uint8_t ** der, size_t * len)
{
    if (der)
        *der = NULL;
    if (len)
        *len = 0;
    return NULL;
}

static void
test_tls_ctx_free (void * ctx)
{
    (void) ctx;
}

static void *
test_tls_session (void * ctx, tormin_handle sock, int is_server,
                  const char * sni)
{
    (void) ctx;
    (void) sock;
    (void) is_server;
    (void) sni;
    return NULL;
}

static int
test_tls_handshake (void * tls)
{
    (void) tls;
    return -1;
}

static int
test_tls_state (void * tls)
{
    (void) tls;
    return -1;
}

static const char *
test_tls_version (void * tls)
{
    (void) tls;
    return "test";
}

static int
test_tls_write (void * tls, const void * data, size_t n)
{
    (void) tls;
    (void) data;
    (void) n;
    return -1;
}

static int
test_tls_read (void * tls, void * buf, int cap)
{
    (void) tls;
    (void) buf;
    (void) cap;
    return -1;
}

static const uint8_t *
test_tls_peer_der (void * tls, size_t * len)
{
    (void) tls;
    if (len)
        *len = 0;
    return NULL;
}

static int
test_tls_exporter (void * tls, const char * label, const uint8_t * ctx,
                   size_t clen, size_t want, uint8_t * out)
{
    (void) tls;
    (void) label;
    (void) ctx;
    (void) clen;
    (void) want;
    (void) out;
    return -1;
}

static void
test_tls_free (void * tls)
{
    (void) tls;
}

static const tormin_tls test_tls = {
    test_tls_ctx_client, test_tls_ctx_server_selfsigned,
    test_tls_ctx_free,   test_tls_session,
    test_tls_handshake,  test_tls_state,
    test_tls_version,    test_tls_write,
    test_tls_read,       test_tls_peer_der,
    test_tls_exporter,   test_tls_free};

const tormin_interfaces tormin_interfaces_test = {
    &test_transport, &test_clock, &test_store, &tormin_crypto_openssl,
    &test_tls};
