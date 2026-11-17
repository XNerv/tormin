/* lt_live — validação na rede Tor real:
   bootstrap de consensus → circuito guard/middle/exit → HTTP GET do IP
   público através do Tor vs. obtido direto. Diferença prova o túnel. */
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "test.h"
#include "tormin/bootstrap.h"
#include "tormin/client.h"
#include "tormin/dirhttp.h"
#include "tormin/net.h"
#include "tormin/util.h"

static void trim(char *s) {
    size_t l = strlen(s);
    while (l && (s[l-1] == '\r' || s[l-1] == '\n' || s[l-1] == ' ')) s[--l] = 0;
    size_t i = 0; while (s[i] == ' ' || s[i] == '\r' || s[i] == '\n') i++;
    if (i) memmove(s, s + i, strlen(s + i) + 1);
}

/* corpo HTTP após \r\n\r\n */
static void body_of(char *resp, size_t len, char *out, size_t cap) {
    char *e = tm_memmem(resp, len, "\r\n\r\n", 4);
    if (!e) { snprintf(out, cap, "%.60s", resp); return; }
    size_t bl = len - (size_t)(e - resp) - 4;
    if (bl >= cap) bl = cap - 1;
    memcpy(out, e + 4, bl); out[bl] = 0;
    trim(out);
}

static int resolve_first(const char *host, char *ip, size_t cap) {
    struct hostent *he = gethostbyname(host);
    if (!he || !he->h_addr) return -1;
    uint8_t *a = (uint8_t*)he->h_addr;
    snprintf(ip, cap, "%u.%u.%u.%u", a[0], a[1], a[2], a[3]);
    return 0;
}

static void tm_tests_run(void) {
    WSADATA wd; WSAStartup(MAKEWORD(2,2), &wd);
    tm_log_level = 3;
    setvbuf(stdout, NULL, _IONBF, 0);

    T_CASE("bootstrap: key-certs das authorities");
    static tm_bootstrap boot;
    int rc = -1;
    for (int t = 0; t < 3 && rc; t++) rc = tm_boot_init(&boot);
    if (rc) { printf("   SKIPPED: sem acesso às authorities (rede/ban)\n"); return; }
    printf("   %d authorities conhecidas\n", boot.keys.n);

    T_CASE("bootstrap: consenso v3 microdesc");
    int sigs = 0;
    rc = -1;
    for (int t = 0; t < 3 && rc; t++) {
        rc = tm_boot_load_consensus(&boot, 0, &sigs);
        if (rc) { printf("   retry consenso (%d)\n", t); Sleep(20000); }
    }
    if (rc) { printf("   SKIPPED: authorities em rate-limit (tentar mais tarde)\n"); return; }
    printf("   %zu relays, %d assinaturas válidas\n", boot.cons.n, sigs);
    T_CHECK(sigs >= 4);

    T_CASE("circuito 3-hop na rede real");
    tm_client *cl = tm_client_new(&boot);
    rc = -1;
    for (int t = 0; t < 4 && rc; t++) {
        rc = tm_client_build(cl, 80, 240000);
        if (rc) { printf("   retry circuito (%d)\n", t); Sleep(5000); }
    }
    if (rc) { printf("   SKIPPED: sem caminho utilizável (orports bloqueadas?)\n");
        tm_client_free(cl); return; }
    T_CHECK(tm_client_up(cl));

    T_CASE("HTTP GET ip echo via Tor");
    tm_stream *st = tm_stream_open(cl, "checkip.amazonaws.com", 80, 45000);
    T_CHECK(st != NULL);
    char via_tor[64] = {0};
    if (st) {
        const char *req = "GET / HTTP/1.0\r\nHost: checkip.amazonaws.com\r\n"
                          "Connection: close\r\n\r\n";
        size_t n;
        T_CHECK(tm_stream_write(st, req, strlen(req), &n, 20000) == 0);
        tm_buf resp; tm_buf_init(&resp);
        char part[4096];
        int64_t t0 = tm_mono_ms();
        for (;;) {
            if (tm_stream_read(st, part, sizeof part, &n, 30000)) break;
            if (!n) break;
            tm_buf_put(&resp, part, n);
            if (tm_mono_ms() - t0 > 90000) break;
        }
        char body[128];
        body_of((char*)resp.b, resp.len, body, sizeof body);
        snprintf(via_tor, sizeof via_tor, "%s", body);
        printf("   IP via Tor: %s (%zu bytes resp)\n", via_tor, resp.len);
        tm_buf_free(&resp);
        tm_stream_close(st);
    }
    /* corpo JSON/HTML? api.ipify devolve só o IP */
    T_CHECK(strchr(via_tor, '.') != NULL && strlen(via_tor) <= 15);

    T_CASE("comparação com IP direto");
    char direct[64] = {0};
    char ipn[64];
    if (!resolve_first("checkip.amazonaws.com", ipn, sizeof ipn)) {
        tm_buf b; tm_buf_init(&b);
        int dst = 0;
        if (tm_http_get(ipn, 80, "/", &b, &dst, 20000) == 0) {
            char bd[128];
            body_of((char*)b.b, b.len, bd, sizeof bd);
            snprintf(direct, sizeof direct, "%s", bd);
        }
        tm_buf_free(&b);
    }
    printf("   IP direto: %s | via Tor: %s\n", direct, via_tor);
    if (direct[0] && via_tor[0]) T_CHECK(strcmp(direct, via_tor) != 0);
    else printf("   (IP direto indisponível — só valida formato via Tor)\n");
    char last_oct[64];
    (void)last_oct;

    tm_client_free(cl);
    tm_boot_free(&boot);
}
T_MAIN()
