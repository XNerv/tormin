#include "test.h"
#include "tormin/util.h"

static void t_buf(void) {
    T_CASE("tm_buf básico + big-endian");
    tm_buf x; tm_buf_init(&x);
    uint8_t seed[] = {1,2,3};
    T_CHECK(tm_buf_put(&x, seed, 3) == 0);
    T_CHECK(tm_buf_put_be(&x, 0x0102, 2) == 0);
    T_CHECK(tm_buf_put_be(&x, 0xdeadbeefULL, 4) == 0);
    T_EQINT(x.len, 9);
    T_EQBIN(x.b, "\x01\x02\x03\x01\x02\xde\xad\xbe\xef", 9);
    uint64_t v;
    T_CHECK(tm_buf_get_be(&x, &v, 3) == 0 && v == 0x010203);
    T_CHECK(tm_buf_get_be(&x, &v, 2) == 0 && v == 0x0102);
    T_CHECK(tm_buf_get_be(&x, &v, 4) == 0 && v == 0xdeadbeef);
    T_EQINT(x.len - x.off, 0);
    uint8_t out[4];
    T_CHECK(tm_buf_get(&x, out, 4) == -1);
    tm_buf_free(&x);
    /* consumo com compaction */
    tm_buf_init(&x);
    for (int i = 0; i < 5000; i++) {
        tm_buf_putc(&x, (uint8_t)i);
        if (x.len > 1000) tm_buf_consume(&x, 900);
    }
    T_CHECK(x.len - x.off < 1100);
    tm_buf_free(&x);
}

static void t_hex(void) {
    T_CASE("hex");
    uint8_t b[8];
    T_EQINT(tm_hex_dec("deadBEEF00010203", 16, b, sizeof b), 8);
    T_EQBIN(b, "\xde\xad\xbe\xef\x00\x01\x02\x03", 8);
    char *h = tm_hex_enc(b, 8);
    T_EQSTR(h, "deadbeef00010203");
    free(h);
    T_CHECK(tm_hex_dec("zz", 2, b, sizeof b) == -1);
    T_CHECK(tm_hex_dec("abc", 3, b, sizeof b) == -1);
}

static void t_b64(void) {
    T_CASE("base64 (RFC 4648 com/sem padding)");
    /* vetores RFC 4648: "" "f" "fo" "foo" "foob" "fooba" "foobar" */
    const struct { const char *raw, *enc; } v[] = {
        {"", ""}, {"f", "Zg=="}, {"fo", "Zm8="}, {"foo", "Zm9v"},
        {"foob", "Zm9vYg=="}, {"fooba", "Zm9vYmE="}, {"foobar", "Zm9vYmFy"},
    };
    for (size_t i = 0; i < 7; i++) {
        char *e = tm_b64_enc((const uint8_t *)v[i].raw, strlen(v[i].raw));
        T_EQSTR(e, v[i].enc);
        free(e);
        tm_buf out; tm_buf_init(&out);
        T_CHECK(tm_b64_dec(v[i].enc, strlen(v[i].enc), &out) == 0);
        T_EQINT(out.len, strlen(v[i].raw));
        if (out.len == strlen(v[i].raw)) T_EQBIN(out.b, v[i].raw, out.len);
        tm_buf_free(&out);
        /* sem padding (estilo Tor: "=" removido) */
        char nopad[16]; int j = 0;
        for (const char *p = v[i].enc; *p; p++) if (*p != '=') nopad[j++] = *p;
        tm_buf_init(&out);
        T_CHECK(tm_b64_dec(nopad, (size_t)j, &out) == 0);
        T_EQINT(out.len, strlen(v[i].raw));
        if (out.len == strlen(v[i].raw)) T_EQBIN(out.b, v[i].raw, out.len);
        tm_buf_free(&out);
    }
    /* linhas quebradas (formato PEM do netdoc, 64 colunas) */
    tm_buf out; tm_buf_init(&out);
    T_CHECK(tm_b64_dec_wrapped("Zm9v\nYmFy\n", 10, &out) == 0);
    T_EQSTR((char *)out.b, "foobar");
    tm_buf_free(&out);
}

static void t_findline(void) {
    T_CASE("tm_find_line");
    const char *doc = "network-status-version 3\nvote-status consensus\n"
                      "r Foo AAA BBB 2026-11-15 12:00:00 1.2.3.4 9001 0\n"
                      "s Fast Guard Running Stable Valid\nw Bandwidth=1234\n";
    size_t ll;
    const char *p = tm_find_line(doc, strlen(doc), "vote-status", &ll);
    T_CHECK(p != NULL);
    T_CHECK(p && ll == strlen("vote-status consensus\n"));
    p = tm_find_line(doc, strlen(doc), "w", &ll);
    T_CHECK(p && !strncmp(p, "w Bandwidth=1234", 16));
    p = tm_find_line(doc, strlen(doc), "r", &ll);
    T_CHECK(p && p[2] == 'F');
    /* palavra prefixada não deve casar linha de outra keyword: "r" casa "r " e não "router" */
    const char *doc2 = "router foo bar 9001 0 0\n";
    T_CHECK(tm_find_line(doc2, strlen(doc2), "r", &ll) == NULL);
}

static void t_portlist(void) {
    T_CASE("portlist");
    tm_port_range *r; size_t n;
    T_CHECK(tm_parse_portlist("80,443,600-700,1024-65535", &r, &n) == 0);
    T_EQINT(n, 4);
    T_CHECK(tm_portlist_allows(r, n, 80));
    T_CHECK(tm_portlist_allows(r, n, 699));
    T_CHECK(!tm_portlist_allows(r, n, 599));
    T_CHECK(!tm_portlist_allows(r, n, 444));
    free(r);
}

static void tm_tests_run(void) {
    t_buf(); t_hex(); t_b64(); t_findline(); t_portlist();
}
T_MAIN()
