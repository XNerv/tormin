#include "test.h"
#include "tormin/cell.h"

static void t_fixed(void) {
    T_CASE("célula fixed (link v3/v4)");
    tm_buf s; tm_buf_init(&s);
    uint8_t body[100]; memset(body, 0xAB, sizeof body);
    T_CHECK(tm_cell_write(&s, 0, 0x1234, TM_CMD_RELAY, body, 100) == 0);
    T_EQINT(s.len, 2 + 1 + 509);
    tm_cell c;
    T_EQINT(tm_cell_read(&s, 0, &c), 1);
    T_EQINT(c.circid, 0x1234);
    T_EQINT(c.cmd, TM_CMD_RELAY);
    T_EQINT(c.body.len, 509);
    T_EQBIN(c.body.b, body, 100);
    for (int i = 100; i < 509; i++) if (c.body.b[i]) { T_CHECK(0); break; }
    tm_cell_free(&c);
    /* link v4: circid 4B */
    tm_buf_free(&s); tm_buf_init(&s);
    T_CHECK(tm_cell_write(&s, 1, 0xdeadbeef, TM_CMD_CREATE2, "x", 1) == 0);
    T_EQINT(s.len, 4 + 1 + 509);
    T_EQINT(tm_cell_read(&s, 1, &c), 1);
    T_EQINT(c.circid, 0xdeadbeef);
    T_EQINT(c.cmd, TM_CMD_CREATE2);
    tm_cell_free(&c);
    tm_buf_free(&s);
}

static void t_varlen(void) {
    T_CASE("célula varlen (CERTS) + VERSIONS especial");
    tm_buf s; tm_buf_init(&s);
    uint8_t body[300]; for (int i = 0; i < 300; i++) body[i] = (uint8_t)i;
    T_CHECK(tm_cell_write(&s, 0, 0, TM_CMD_CERTS, body, 300) == 0);
    T_EQINT(s.len, 2 + 1 + 2 + 300);
    tm_cell c;
    T_EQINT(tm_cell_read(&s, 0, &c), 1);
    T_EQINT(c.cmd, TM_CMD_CERTS);
    T_EQINT(c.body.len, 300);
    T_EQBIN(c.body.b, body, 300);
    tm_cell_free(&c);
    tm_buf_free(&s);
    /* VERSIONS: v0 mesmo com link4? spec: sempre 2B circid */
    tm_buf_init(&s);
    const char *vs = "\x02\x00\x03\x00\x04\x00\x05"; /* lengths: 3 ver? corpo = LENS+VALUES */
    T_CHECK(tm_cell_write(&s, 1, 0x8000, TM_CMD_VERSIONS, vs, 7) == 0);
    T_EQINT(s.b[0], 0x80);   /* circid 2B */
    T_EQINT(s.len, 2 + 1 + 2 + 7);
    T_EQINT(tm_cell_read(&s, 1, &c), 1);
    T_EQINT(c.cmd, TM_CMD_VERSIONS);
    T_EQBIN(c.body.b, vs, 7);
    tm_cell_free(&c);
    tm_buf_free(&s);
}

static void t_partial(void) {
    T_CASE("leitura parcial: 0 até completar");
    tm_buf full, part; tm_buf_init(&full); tm_buf_init(&part);
    T_CHECK(tm_cell_write(&full, 0, 7, TM_CMD_PADDING, NULL, 0) == 0);
    tm_cell c;
    for (size_t i = 0; i < full.len; i++) {
        tm_buf_putc(&part, full.b[i]);
        int r = tm_cell_read(&part, 0, &c);
        if (i + 1 < full.len) T_EQINT(r, 0);
        else T_EQINT(r, 1);
        if (r == 1) tm_cell_free(&c);
    }
    T_EQINT(part.len - part.off, 0);
    tm_buf_free(&full); tm_buf_free(&part);
}

static void tm_tests_run(void) { t_fixed(); t_varlen(); t_partial(); }
T_MAIN()
