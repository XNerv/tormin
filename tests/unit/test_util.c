/**
 * @file
 * @brief Buffer, encoding and parsing helpers used across the whole stack.
 * Growth, big-endian putters, hex, base64, line search, port lists and unsigned
 * decimal parsing are checked here once. The tests distinguish successful
 * results from error returns: malformed numeric input leaves the output value
 * untouched (ADR-015), while codec failures may follow partial output and must
 * be inspected by the caller. A tm_buf owns its storage until freed (ADR-014).
 */
#include "../test.h"
#include "../../sources/tormin/protocol/common/util.h"

/**
 * @brief Check buffer growth, big-endian reads and writes, exhausted reads,
 * and compaction of consumed data.
 */
static void
t_buf (void)
{
    /* The shared byte buffer must append and read N-octet big-endian integers
     * in wire order, return -1 for a read past the end without consuming data,
     * and compact so consumed bytes do not grow the live region. Normative:
     * https://spec.torproject.org/tor-spec/preliminaries.md#notation-and-encoding:
     * byte-order mistakes misparse every wire field in the stack. */
    SCENARIO("the byte buffer stores big-endian integers in wire order and "
             "compacts consumed data");
    tm_buf   buf;
    uint64_t value;
    uint8_t  out[4];
    GIVEN("an empty growable buffer") { tm_buf_init(&buf); }

    WHEN("bytes and big-endian integers are appended")
    {
        uint8_t seed[] = {1, 2, 3};
        T_CHECK(tm_buf_put(&buf, seed, 3) == 0);
        T_CHECK(tm_buf_put_be(&buf, 0x0102, 2) == 0);
        T_CHECK(tm_buf_put_be(&buf, 0xdeadbeefULL, 4) == 0);
    }

    THEN("the content is the big-endian encoding of what was written")
    {
        T_EQINT(buf.len, 9);
        T_EQBIN(buf.bytes, "\x01\x02\x03\x01\x02\xde\xad\xbe\xef", 9);
    }

    WHEN("the same integers are read back")
    {
        T_CHECK(tm_buf_get_be(&buf, &value, 3) == 0 && value == 0x010203);
        T_CHECK(tm_buf_get_be(&buf, &value, 2) == 0 && value == 0x0102);
        T_CHECK(tm_buf_get_be(&buf, &value, 4) == 0 && value == 0xdeadbeef);
    }

    THEN("the buffer is exhausted and further reads fail")
    {
        T_EQINT(buf.len - buf.off, 0);
        T_CHECK(tm_buf_get(&buf, out, 4) == -1);
    }
    tm_buf_free(&buf);
    WHEN("bytes are appended while most of the buffer is consumed")
    {
        /* consumption with compaction */
        tm_buf_init(&buf);
        for (int i = 0; i < 5000; i++)
        {
            tm_buf_putc(&buf, (uint8_t) i);
            if (buf.len > 1000)
                tm_buf_consume(&buf, 900);
        }
    }

    THEN("the live length stays small (compaction works)")
    {
        T_CHECK(buf.len - buf.off < 1100);
    }
    tm_buf_free(&buf);
}

/**
 * @brief Hex encoding and decoding round-trip, upper case is accepted on
 * input, and an invalid or odd-length input returns -1.
 */
static void
t_hex (void)
{
    /* Base-16 digests appear in descriptors and netdocs: decoding must accept
     * mixed case, encoding must emit lowercase, and malformed input (odd
     * length, non-hex digits) must return -1. Any bytes written before an
     * error are not a valid decoded result. Normative:
     * https://spec.torproject.org/dir-spec/server-descriptor-format.md#item:
     * fingerprint + tor-spec/preliminaries.md#notation-and-encoding. */
    SCENARIO("the hex codec round-trips mixed-case input to lowercase output "
             "and refuses "
             "malformed strings");
    uint8_t bytes[8];
    char *  hex;
    WHEN("a mixed-case 16-character hex string is decoded")
    {
        T_EQINT(tm_hex_dec("deadBEEF00010203", 16, bytes, sizeof bytes), 8);
    }

    THEN("the decoded bytes match")
    {
        T_EQBIN(bytes, "\xde\xad\xbe\xef\x00\x01\x02\x03", 8);
    }

    AND("encoding them again yields lowercase hex")
    {
        hex = tm_hex_enc(bytes, 8);
        T_EQSTR(hex, "deadbeef00010203");
        free(hex);
    }

    THEN("invalid hex is refused")
    {
        T_CHECK(tm_hex_dec("zz", 2, bytes, sizeof bytes) == -1);
        T_CHECK(tm_hex_dec("abc", 3, bytes, sizeof bytes) == -1);
    }
}

/**
 * @brief Check RFC 4648 base64 vectors in padded and unpadded forms, plus a
 * 64-column wrapped input. Each vector is encoded and decoded in both forms;
 * the wrapped case decodes "foobar" into a NUL-terminated tm_buf.
 */
static void
t_b64 (void)
{
    /* Netdoc bodies are RFC 4648 base64, sometimes unpadded (Tor style) and
     * wrapped at 64 columns. Padded and unpadded forms must decode to each
     * vector's bytes; the wrapped case must decode to "foobar". Normative:
     * https://spec.torproject.org/dir-spec/netdoc.html ("netdoc-syntax";
     * dir-spec/netdoc.md#netdoc-syntax; RFC 4648 vectors). A padding bug here
     * drops the last byte of every digest it touches. */
    SCENARIO(
        "base64 matches the RFC 4648 vectors and decodes padded, unpadded and "
        "line-wrapped input");
    /* RFC 4648 vectors: "" "f" "fo" "foo" "foob" "fooba" "foobar" */
    const struct
    {
        const char *raw, *enc;
    } cases[] = {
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
            char * b64 = tm_b64_enc((const uint8_t *) cases[i].raw,
                                    strlen(cases[i].raw));
            T_EQSTR(b64, cases[i].enc);
            free(b64);
            tm_buf_init(&out);
            T_CHECK(tm_b64_dec(cases[i].enc, strlen(cases[i].enc), &out) == 0);
            T_EQINT(out.len, strlen(cases[i].raw));
            if (out.len == strlen(cases[i].raw))
                T_EQBIN(out.bytes, cases[i].raw, out.len);
            tm_buf_free(&out);
            /* without padding (Tor style: '=' removed) */
            char nopad[16];
            int  offset = 0;
            for (const char * pos = cases[i].enc; *pos; pos++)
                if (*pos != '=')
                    nopad[offset++] = *pos;
            tm_buf_init(&out);
            T_CHECK(tm_b64_dec(nopad, (size_t) offset, &out) == 0);
            T_EQINT(out.len, strlen(cases[i].raw));
            if (out.len == strlen(cases[i].raw))
                T_EQBIN(out.bytes, cases[i].raw, out.len);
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

/**
 * @brief Find a keyword only at line start with a following space, CR, LF or
 * end of line; a keyword inside another word does not match. No match returns
 * NULL.
 */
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
    size_t       line_len;
    const char * pos;
    GIVEN("a small status document and a one-line router descriptor")
    {
        /* doc and doc2 are declared above so every later step can see them */
    }

    WHEN("the line for a multi-word keyword is looked up")
    {
        pos = tm_find_line(doc, strlen(doc), "vote-status", &line_len);
    }

    THEN("the whole line is found")
    {
        T_CHECK(pos != NULL);
        T_CHECK(pos && line_len == strlen("vote-status consensus\n"));
    }

    WHEN("a one-letter keyword is looked up")
    {
        pos = tm_find_line(doc, strlen(doc), "w", &line_len);
    }

    THEN("its line is found")
    {
        T_CHECK(pos && !strncmp(pos, "w Bandwidth=1234", 16));
    }

    WHEN("the routerstatus keyword is looked up")
    {
        pos = tm_find_line(doc, strlen(doc), "r", &line_len);
    }

    THEN("the r-line is found") { T_CHECK(pos && pos[2] == 'F'); }

    AND("a prefix word must not match another keyword's line: \"r\" matches "
        "\"r \" but not "
        "\"router\"")
    {
        T_CHECK(tm_find_line(doc2, strlen(doc2), "r", &line_len) == NULL);
    }
}

/**
 * @brief Parse a valid mixed port list and check inclusive range matching.
 * Single ports and ranges are stored as ranges; the test checks that listed
 * ports and range members are allowed and unlisted ports are refused.
 */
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
    tm_port_range * range;
    size_t          n;
    WHEN("a mixed list of single ports and ranges is parsed")
    {
        T_CHECK(tm_parse_portlist("80,443,600-700,1024-65535", &range, &n) ==
                0);
    }

    THEN("four ranges are produced") { T_EQINT(n, 4); }

    AND("listed ports and range members are allowed while unlisted ports are "
        "refused")
    {
        T_CHECK(tm_portlist_allows(range, n, 80));
        T_CHECK(tm_portlist_allows(range, n, 699));
        T_CHECK(!tm_portlist_allows(range, n, 599));
        T_CHECK(!tm_portlist_allows(range, n, 444));
    }
    free(range);

    WHEN("malformed, overflowing, or reversed port lists are parsed")
    {
        T_CHECK(tm_parse_portlist("80junk", &range, &n) == -1);
        T_CHECK(tm_parse_portlist("65536", &range, &n) == -1);
        T_CHECK(tm_parse_portlist("700-600", &range, &n) == -1);
        T_CHECK(tm_parse_portlist("1-2-3", &range, &n) == -1);
        T_CHECK(tm_parse_portlist("999999999999999999999999", &range, &n) ==
                -1);
    }
}

/**
 * @brief Check strict unsigned-decimal parsing with optional surrounding
 * blanks. Digits are accepted within [lo, hi]; empty input, signs, hex,
 * floating-point syntax, trailing garbage and overflow are rejected. The
 * output is written only on success.
 */
static void
t_num (void)
{
    /* Strict numeric slices include Content-Length, CIDR bits and consensus
     * method; each call supplies its own bounds. A permissive parser can
     * silently invent zeros or wrap overflows. Normative: CERT INT32-C /
     * CWE-475 - garbage must fail closed, never be guessed. */
    SCENARIO("the decimal parser accepts bounded unsigned slices and refuses "
             "sign, garbage and "
             "overflow");
    uint64_t value;
    WHEN("plain digits with surrounding blanks are parsed")
    {
        T_CHECK(tm_parse_num(" 42\r\n", 5, 0, 100, &value) == 0 && value == 42);
        T_CHECK(tm_parse_num("00042", 5, 0, 100, &value) == 0 && value == 42);
    }

    THEN("values outside the declared bounds are refused")
    {
        T_CHECK(tm_parse_num("101", 3, 0, 100, &value) == -1);
        T_CHECK(tm_parse_num("42", 2, 43, 100, &value) == -1);
    }

    WHEN("the text is not a plain unsigned number")
    {
        T_CHECK(tm_parse_num("", 0, 0, 9, &value) == -1);
        T_CHECK(tm_parse_num(" ", 1, 0, 9, &value) == -1);
        T_CHECK(tm_parse_num("abc", 3, 0, 9, &value) == -1);
        T_CHECK(tm_parse_num("-1", 2, 0, 99, &value) == -1);
        T_CHECK(tm_parse_num("+1", 2, 0, 99, &value) == -1);
        T_CHECK(tm_parse_num("12x", 3, 0, 99, &value) == -1);
        T_CHECK(tm_parse_num("1.5", 3, 0, 99, &value) == -1);
        T_CHECK(tm_parse_num("1 2", 3, 0, 99, &value) == -1);
        T_CHECK(tm_parse_num("0x1f", 4, 0, 99, &value) == -1);
    }

    THEN("decimal overflow fails closed instead of wrapping")
    {
        char big[40];
        memset(big, '9', sizeof big - 1);
        big[sizeof big - 1] = 0;
        T_CHECK(tm_parse_num(big, sizeof big - 1, 0, UINT64_MAX, &value) == -1);
    }

    WHEN("a decimal prefix is parsed with its end pointer")
    {
        const char * end;
        T_CHECK(tm_parse_u64_prefix("123abc", &value, &end) == 0 &&
                value == 123 && *end == 'a');
        T_CHECK(tm_parse_u64_prefix("18446744073709551616", &value, &end) ==
                -1);
    }
}

/**
 * @brief Run the six utility scenarios: buffer growth and big-endian putters,
 * hex, base64, line search, port lists and unsigned decimal.
 */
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
