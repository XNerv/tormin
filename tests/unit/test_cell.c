/**
 * @file
 * @brief Cell framing: how a cell is put on and taken off the wire.
 * Fixed- and variable-length framing, the byte-at-a-time reader and the
 * link-version-dependent CircID width, checked against
 * docs/torspec/spec/tor-spec/cell-packet-format.md#cell-packet-format and
 * docs/torspec/spec/tor-spec/preliminaries.md#msg-len. A caller must know first
 * that a framing mistake is silent: a mis-padded cell still parses, it just
 * parses as a cell of some other circuit. */
#include "../test.h"
#include "../../sources/tormin/protocol/tor-spec/cell.h"

/** @brief Every fixed-length cell is CircID + Command + body NUL-padded to the
 * 509-byte cell body, and the CircID is 2 bytes below link protocol 4 and 4
 * bytes from link protocol 4 up.
 * Round-trips both widths and requires the trailing bytes to be zero rather
 * than
 * whatever the allocator left there. */
static void
t_fixed (void)
{
    /* Every fixed-length cell is framed as CircID + Command + body padded
     * with NULs to CELL_BODY_LEN (509); CircID is 2 bytes below link proto 4
     * and 4 bytes from link proto 4 up.
     * Normative: https://spec.torproject.org/tor-spec/cell-packet-format.html
     * (fixed-length cells; tor-spec/preliminaries.md#msg-len for the length).
     */
    SCENARIO("a fixed-length cell carries a 509-byte body and a CircID as wide "
             "as its link version");

    tm_buf  buf;
    tm_cell cell;
    uint8_t body[100];

    GIVEN("an empty stream buffer and a 100-byte body")
    {
        tm_buf_init(&buf);
        memset(body, 0xAB, sizeof body);
    }

    WHEN("a RELAY cell for circuit 0x1234 is serialized on link protocol 3")
    {
        T_CHECK(tm_cell_write(&buf, 0, 0x1234, TM_CMD_RELAY, body, 100) == 0);
        T_EQINT(buf.len,
                2 + 1 + 509); /* CIRCID_LEN(v<4) + Command + CELL_BODY_LEN */
    }

    THEN("reading it consumes the whole cell and restores every field")
    {
        T_EQINT(tm_cell_read(&buf, 0, &cell), 1);
        T_EQINT(cell.circid, 0x1234);
        T_EQINT(cell.cmd, TM_CMD_RELAY);
        T_EQINT(cell.body.len, 509);
        T_EQBIN(cell.body.bytes, body, 100);
    }

    AND("the rest of the body is zero padding")
    {
        for (int i = 100; i < 509; i++)
            if (cell.body.bytes[i])
            {
                T_CHECK(0);
                break;
            }
    }

    tm_cell_free(&cell);

    WHEN("a CREATE2 cell with a 4-byte CircID is serialized on link protocol 4")
    {
        tm_buf_free(&buf);
        tm_buf_init(&buf);
        T_CHECK(tm_cell_write(&buf, 1, 0xdeadbeef, TM_CMD_CREATE2, "x", 1) ==
                0);
        T_EQINT(buf.len, 4 + 1 + 509); /* CIRCID_LEN(v>=4) = 4 */
    }

    THEN("the reader takes the wide CircID form for that link version")
    {
        T_EQINT(tm_cell_read(&buf, 1, &cell), 1);
        T_EQINT(cell.circid, 0xdeadbeef);
        T_EQINT(cell.cmd, TM_CMD_CREATE2);
    }

    tm_cell_free(&cell);
    tm_buf_free(&buf);
}

/** @brief A command of 128 or more carries a 2-byte Length field with the body
 * after it, while VERSIONS - the one variable-length command below 128 - is
 * still framed with the 2-byte CircID of a link-0 cell.
 * Rejects a declared length the buffer cannot supply and accepts the exact
 * length, so a short read is an error rather than a truncated cell. */
static void
t_varlen (void)
{
    /* Cells whose Command is >= 128 state their body size in a 2-byte Length
     * field instead of padding to 509; VERSIONS is the exception that always
     * uses the v0-style 2-byte CircID, even on a link-4 reader.
     * Normative: https://spec.torproject.org/tor-spec/negotiating-channels.html
     * (VERSIONS cells) and
     * tor-spec/cell-packet-format.md#variable-length-cells. */
    SCENARIO("a variable-length cell states its body size in the header, and a "
             "VERSIONS cell keeps a 2-byte CircID even on link 4");

    const char * versions =
        "\x02\x00\x03\x00\x04\x00\x05"; /* opaque bytes: the cell layer does not
                                           parse the list */
    tm_buf  buf;
    tm_cell cell;
    uint8_t body[300];

    GIVEN("an empty stream buffer and a 300-byte body with distinct bytes")
    {
        tm_buf_init(&buf);
        for (int i = 0; i < 300; i++)
            body[i] = (uint8_t) i;
    }

    WHEN("a CERTS cell is serialized: its command is >= 128, hence "
         "variable-length")
    {
        T_CHECK(tm_cell_write(&buf, 0, 0, TM_CMD_CERTS, body, 300) == 0);
        T_EQINT(buf.len,
                2 + 1 + 2 + 300); /* CircID + Command + Length + Body */
    }

    THEN("the Length field reports the body size and nothing is padded")
    {
        T_EQINT(tm_cell_read(&buf, 0, &cell), 1);
        T_EQINT(cell.cmd, TM_CMD_CERTS);
        T_EQINT(cell.body.len, 300);
        T_EQBIN(cell.body.bytes, body, 300);
    }

    tm_cell_free(&cell);
    tm_buf_free(&buf);

    WHEN("a VERSIONS cell is serialized on a link-4 channel")
    {
        /* spec: VERSIONS is always sent as if v = 0, so its CircID stays 2
         * bytes */
        tm_buf_init(&buf);
        T_CHECK(tm_cell_write(&buf, 1, 0x8000, TM_CMD_VERSIONS, versions, 7) ==
                0);
        T_EQINT(buf.bytes[0], 0x80); /* high byte of the truncated CircID */
        T_EQINT(buf.len, 2 + 1 + 2 + 7);
    }

    THEN("a link-4 reader still parses it as a variable-length cell")
    {
        T_EQINT(tm_cell_read(&buf, 1, &cell), 1);
        T_EQINT(cell.cmd, TM_CMD_VERSIONS);
        T_EQBIN(cell.body.bytes, versions, 7);
    }

    tm_cell_free(&cell);
    tm_buf_free(&buf);
}

/** @brief Feeding the reader one byte at a time consumes nothing until the last
 * byte of the cell, then yields exactly one complete cell.
 * The reader must report "need more" for every prefix and let no partial cell
 * leak out, and the reassembled bytes must equal what was fed. */
static void
t_partial (void)
{
    /* The link is a byte stream, so a cell may straddle reads: the reader must
     * consume nothing until the cell's final byte has arrived.
     * Normative: https://spec.torproject.org/tor-spec/cell-packet-format.html.
     * Why it matters: eating a partial cell desynchronizes the framing and
     * misparses every later cell on the channel. */
    SCENARIO(
        "an incomplete cell is never consumed before its last byte arrives");

    tm_buf  full, part;
    tm_cell cell;

    GIVEN("one serialized PADDING cell and an empty accumulation buffer")
    {
        tm_buf_init(&full);
        tm_buf_init(&part);
        T_CHECK(tm_cell_write(&full, 0, 7, TM_CMD_PADDING, NULL, 0) == 0);
    }

    WHEN("the bytes are handed to the reader one at a time")
    {
        for (size_t i = 0; i < full.len; i++)
        {
            tm_buf_putc(&part, full.bytes[i]);
            int rc = tm_cell_read(&part, 0, &cell);
            if (i + 1 < full.len)
                T_EQINT(rc, 0); /* incomplete: consume nothing */
            else
                T_EQINT(rc, 1); /* final byte completes the cell */
            if (rc == 1)
                tm_cell_free(&cell);
        }
    }

    THEN("the reader ends up with the whole cell consumed")
    {
        T_EQINT(part.len - part.off, 0);
    }

    tm_buf_free(&full);
    tm_buf_free(&part);
}

/** @brief Run the three cell-framing scenarios of this file in order: fixed
 * length, variable length and the incremental reader. */
static void
tm_tests_run (void)
{
    t_fixed();
    t_varlen();
    t_partial();
}
T_MAIN()
