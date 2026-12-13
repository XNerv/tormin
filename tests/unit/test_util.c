/* test_util — buffer, encoding and parsing helpers used across the stack. */
#include "../test.h"
#include "../../sources/tormin/protocol/common/util.h"

static void
t_buf (void)
{
    /* The shared byte buffer must append and read N-octet big-endian integers
     * in wire order, fail cleanly past the end, and compact so consumed bytes
     * never grow the live region. Normative: https://spec.torproject.org/tor-
     * spec/preliminaries.md#notation-and-encoding: byte-order mistakes
     * misparse every wire field in the stack. */
    SCENARIO("the byte buffer stores big-endian integers in wire order and "
             "compacts consumed data");
    tm_buf   x;
    uint64_t v;
    uint8_t  out[4];
    GIVEN("an empty growable buffer") { tm_buf_init(&x); }

    WHEN("bytes and big-endian integers are appended")
    {
        uint8_t seed[] = {1, 2, 3};
        T_CHECK(tm_buf_put(&x, seed, 3) == 0);
        T_CHECK(tm_buf_put_be(&x, 0x0102, 2) == 0);
        T_CHECK(tm_buf_put_be(&x, 0xdeadbeefULL, 4) == 0);
    }

    THEN("the content is the big-endian encoding of what was written")
    {
        T_EQINT(x.len, 9);
        T_EQBIN(x.bytes, "\x01\x02\x03\x01\x02\xde\xad\xbe\xef", 9);
    }

    WHEN("the same integers are read back")
    {
        T_CHECK(tm_buf_get_be(&x, &v, 3) == 0 && v == 0x010203);
        T_CHECK(tm_buf_get_be(&x, &v, 2) == 0 && v == 0x0102);
        T_CHECK(tm_buf_get_be(&x, &v, 4) == 0 && v == 0xdeadbeef);
    }

    THEN("the buffer is exhausted and further reads fail")
    {
        T_EQINT(x.len - x.off, 0);
        T_CHECK(tm_buf_get(&x, out, 4) == -1);
    }
    tm_buf_free(&x);
    WHEN("bytes are appended while most of the buffer is consumed")
    {
        /* consumption with compaction */
        tm_buf_init(&x);
        for (int i = 0; i < 5000; i++)
        {
            tm_buf_putc(&x, (uint8_t) i);
            if (x.len > 1000)
                tm_buf_consume(&x, 900);
        }
    }

    THEN("the live length stays small (compaction works)")
    {
        T_CHECK(x.len - x.off < 1100);
    }
    tm_buf_free(&x);
}

static void
t_hex (void)
{
    /* Base-16 digests appear in descriptors and netdocs: decoding must accept
     * mixed case, encoding must emit lowercase, and malformed input (odd
     * length, non-hex digits) must be refused, never truncated. Normative:
     * https://spec.torproject.org/dir-spec/server-descriptor-format.md#item:
     * fingerprint + tor-spec/preliminaries.md#notation-and-encoding. */
    SCENARIO("the hex codec round-trips mixed-case input to lowercase output "
             "and refuses "
             "malformed strings");
    uint8_t b[8];
    char *  h;
    WHEN("a mixed-case 16-character hex string is decoded")
    {
        T_EQINT(tm_hex_dec("deadBEEF00010203", 16, b, sizeof b), 8);
    }

    THEN("the decoded bytes match")
    {
        T_EQBIN(b, "\xde\xad\xbe\xef\x00\x01\x02\x03", 8);
    }

    AND("encoding them again yields lowercase hex")
    {
        h = tm_hex_enc(b, 8);
        T_EQSTR(h, "deadbeef00010203");
        free(h);
    }

    THEN("invalid hex is refused")
    {
        T_CHECK(tm_hex_dec("zz", 2, b, sizeof b) == -1);
        T_CHECK(tm_hex_dec("abc", 3, b, sizeof b) == -1);
    }
}

static void
t_b64 (void)
{
    /* Netdoc bodies are RFC 4648 base64, sometimes unpadded (Tor style) and
     * wrapped at 64 columns; all three shapes must decode to identical
     * bytes. Normative: https://spec.torproject.org/dir-spec/netdoc.html
     * ("netdoc-syntax"; dir-spec/netdoc.md#netdoc-syntax; RFC 4648 vectors).
     * A padding bug here drops the last byte of every digest it touches. */
    SCENARIO(
        "base64 matches the RFC 4648 vectors and decodes padded, unpadded and "
        "line-wrapped input");
    /* RFC 4648 vectors: "" "f" "fo" "foo" "foob" "fooba" "foobar" */
    const struct
    {
        const char *raw, *enc;
    } v[] = {
        {"", ""},
        {"f", "Zg=="},
        {"fo", "Zm8="},
        {"foo", "Zm9v"},
        {"foob", "Zm9vYg=="},
        {"fooba", "Zm9vYmE="},
        {"foobar", "Zm9vYmFy"},
    };
    tm_buf out;
    GIVEN("the RFC 4648 sample strings and their encodings")
    {
        tm_buf_init(&out);
        tm_buf_free(&out);
    }

    WHEN("each sample is encoded, decoded padded, and decoded unpadded")
    {
        for (size_t i = 0; i < 7; i++)
        {
            char * e = tm_b64_enc((const uint8_t *) v[i].raw, strlen(v[i].raw));
            T_EQSTR(e, v[i].enc);
            free(e);
            tm_buf_init(&out);
            T_CHECK(tm_b64_dec(v[i].enc, strlen(v[i].enc), &out) == 0);
            T_EQINT(out.len, strlen(v[i].raw));
            if (out.len == strlen(v[i].raw))
                T_EQBIN(out.bytes, v[i].raw, out.len);
            tm_buf_free(&out);
            /* without padding (Tor style: '=' removed) */
            char nopad[16];
            int  j = 0;
            for (const char * p = v[i].enc; *p; p++)
                if (*p != '=')
                    nopad[j++] = *p;
            tm_buf_init(&out);
            T_CHECK(tm_b64_dec(nopad, (size_t) j, &out) == 0);
            T_EQINT(out.len, strlen(v[i].raw));
            if (out.len == strlen(v[i].raw))
                T_EQBIN(out.bytes, v[i].raw, out.len);
            tm_buf_free(&out);
        }
    }

    THEN("wrapped lines (the netdoc PEM format, 64 columns) decode too")
    {
        tm_buf_init(&out);
        T_CHECK(tm_b64_dec_wrapped("Zm9v\nYmFy\n", 10, &out) == 0);
        T_EQSTR((char *) out.bytes, "foobar");
        tm_buf_free(&out);
    }
}

static void
t_findline (void)
{
    /* Every netdoc section starts with a keyword, and lookup must match the
     * whole word at line start - "r" must never answer with a "router" line.
     * Normative: https://spec.torproject.org/dir-spec/netdoc.md#netdoc-
     * structure: a prefix match feeds the parser the wrong section's
     * data. */
    SCENARIO("the netdoc line lookup finds a keyword's own line and never "
             "another keyword's");
    const char * doc  = "network-status-version 3\nvote-status consensus\n"
                        "r Foo AAA BBB 2026-11-15 12:00:00 1.2.3.4 9001 0\n"
                        "s Fast Guard Running Stable Valid\nw Bandwidth=1234\n";
    const char * doc2 = "router foo bar 9001 0 0\n";
    size_t       ll;
    const char * p;
    GIVEN("a small status document and a one-line router descriptor")
    {
        /* doc and doc2 are declared above so every later step can see them */
    }

    WHEN("the line for a multi-word keyword is looked up")
    {
        p = tm_find_line(doc, strlen(doc), "vote-status", &ll);
    }

    THEN("the whole line is found")
    {
        T_CHECK(p != NULL);
        T_CHECK(p && ll == strlen("vote-status consensus\n"));
    }

    WHEN("a one-letter keyword is looked up")
    {
        p = tm_find_line(doc, strlen(doc), "w", &ll);
    }

    THEN("its line is found")
    {
        T_CHECK(p && !strncmp(p, "w Bandwidth=1234", 16));
    }

    WHEN("the routerstatus keyword is looked up")
    {
        p = tm_find_line(doc, strlen(doc), "r", &ll);
    }

    THEN("the r-line is found") { T_CHECK(p && p[2] == 'F'); }

    AND("a prefix word must not match another keyword's line: \"r\" matches "
        "\"r \" but not "
        "\"router\"")
    {
        T_CHECK(tm_find_line(doc2, strlen(doc2), "r", &ll) == NULL);
    }
}

static void
t_portlist (void)
{
    /* Exit-policy port lists mix single ports and ranges; parsing must yield
     * exactly the listed ranges and matching must admit only ports inside
     * them. Normative: https://spec.torproject.org/dir-spec/server-descriptor-
     * format.md#item:accept: a boundary off by one lets streams through
     * ports the exit never promised to serve. */
    SCENARIO("a parsed port list admits exactly the listed ports and range "
             "members and refuses "
             "everything else");
    tm_port_range * r;
    size_t          n;
    WHEN("a mixed list of single ports and ranges is parsed")
    {
        T_CHECK(tm_parse_portlist("80,443,600-700,1024-65535", &r, &n) == 0);
    }

    THEN("four ranges are produced") { T_EQINT(n, 4); }

    AND("listed ports and range members are allowed while unlisted ports are "
        "refused")
    {
        T_CHECK(tm_portlist_allows(r, n, 80));
        T_CHECK(tm_portlist_allows(r, n, 699));
        T_CHECK(!tm_portlist_allows(r, n, 599));
        T_CHECK(!tm_portlist_allows(r, n, 444));
    }
    free(r);
}

static void
t_num (void)
{
    /* Every decimal number the stack takes (Content-Length, ports, CIDR bits,
     * consensus method) crosses from hostile text into a machine value here.
     * A permissive parser silently invents zeros or wraps overflows.
     * Normative: CERT INT32-C / CWE-475 - garbage must fail closed, never be
     * guessed. */
    SCENARIO("the decimal parser accepts bounded unsigned slices and refuses "
             "sign, garbage and "
             "overflow");
    uint64_t v;
    WHEN("plain digits with surrounding blanks are parsed")
    {
        T_CHECK(tm_parse_num(" 42\r\n", 5, 0, 100, &v) == 0 && v == 42);
        T_CHECK(tm_parse_num("00042", 5, 0, 100, &v) == 0 && v == 42);
    }

    THEN("values outside the declared bounds are refused")
    {
        T_CHECK(tm_parse_num("101", 3, 0, 100, &v) == -1);
        T_CHECK(tm_parse_num("42", 2, 43, 100, &v) == -1);
    }

    WHEN("the text is not a plain unsigned number")
    {
        T_CHECK(tm_parse_num("", 0, 0, 9, &v) == -1);
        T_CHECK(tm_parse_num(" ", 1, 0, 9, &v) == -1);
        T_CHECK(tm_parse_num("abc", 3, 0, 9, &v) == -1);
        T_CHECK(tm_parse_num("-1", 2, 0, 99, &v) == -1);
        T_CHECK(tm_parse_num("+1", 2, 0, 99, &v) == -1);
        T_CHECK(tm_parse_num("12x", 3, 0, 99, &v) == -1);
        T_CHECK(tm_parse_num("1.5", 3, 0, 99, &v) == -1);
        T_CHECK(tm_parse_num("1 2", 3, 0, 99, &v) == -1);
        T_CHECK(tm_parse_num("0x1f", 4, 0, 99, &v) == -1);
    }

    THEN("decimal overflow fails closed instead of wrapping")
    {
        char big[40];
        memset(big, '9', sizeof big - 1);
        big[sizeof big - 1] = 0;
        T_CHECK(tm_parse_num(big, sizeof big - 1, 0, UINT64_MAX, &v) == -1);
    }
}

static void
tm_tests_run (void)
{
    t_buf();
    t_hex();
    t_b64();
    t_findline();
    t_portlist();
    t_num();
}
T_MAIN()
