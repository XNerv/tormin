/* test_ntor3_vec — valida o ntor-v3 contra os VETORES OFICIAIS do tor
   (src/test/test_ntor_v3.c: "from python implementation, confirmed with rust") */
#include <string.h>
#include "test.h"
#include "tormin/ntor.h"
#include "tormin/crypto.h"
#include "tormin/util.h"

static void hx(const char *hex, uint8_t *out, size_t n) {
    T_CHECK(tm_hex_dec(hex, strlen(hex), out, n) == (int)n);
}

static void tm_tests_run(void) {
    uint8_t b_priv[32], B[32], ID[32], x[32], X[32], y_pub[32];
    uint8_t ver[5], cm[11];
    hx("4051daa5921cfa2a1c27b08451324919538e79e788a81b38cbed097a5dff454a", b_priv, 32);
    hx("f8307a2bc1870b00b828bb74dbb8fd88e632a6375ab3bcd1ae706aaa8b6cdd1d", B, 32);
    hx("9fad2af287ef942632833d21f946c6260c33fae6172b60006e86e4a6911753a2", ID, 32);
    hx("b825a3719147bcbe5fb1d0b0fcb9c09e51948048e2e3283d2ab7b45b5ef38b49", x, 32);
    hx("252fe9ae91264c91d4ecb8501f79d0387e34ad8ca0f7c995184f7d11d5da4f46", X, 32);
    hx("4bf4814326fdab45ad5184f5518bd7fae25dc59374062698201a50a22954246d", y_pub, 32);
    hx("78797a7a79", ver, 5);
    hx("68656c6c6f20776f726c64", cm, 11);

    T_CASE("ntor-v3: onionskin igual ao vetor oficial");
    tm_ntor3_cstate st;
    tm_buf hd; tm_buf_init(&hd);
    T_CHECK(tm_ntor3_client_create_x(&st, x, X, B, ID, ver, 5, cm, 11, &hd) == 0);
    T_EQINT(hd.len, 139);   /* 32*4 + 11 + 32 */
    uint8_t want_skin[139];
    hx("9fad2af287ef942632833d21f946c6260c33fae6172b60006e86e4a6911753a2"
       "f8307a2bc1870b00b828bb74dbb8fd88e632a6375ab3bcd1ae706aaa8b6cdd1d"
       "252fe9ae91264c91d4ecb8501f79d0387e34ad8ca0f7c995184f7d11d5da4f46"
       "3bebd9151fd3b47c180abc9e044d53565f04d82bbb3bebed3d06cea65db8be9c"
       "72b68cd461942088502f67", want_skin, 139);
    T_EQBIN(hd.b, want_skin, 139);

    T_CASE("ntor-v3: finish reproduz keys do vetor (primeiros 92B do KEYSTREAM)");
    /* replay do handshake do servidor: Y|AUTH|ENC(SM) — do mesmo teste tor */
    tm_buf rep; tm_buf_init(&rep);
    uint8_t server_hsk[74];
    hx("4bf4814326fdab45ad5184f5518bd7fae25dc59374062698201a50a22954246d"
       "2fc5f8773ca824542bc6cf6f57c7c29bbf4e5476461ab130c5b18ab0a9127665"
       "1202c3e1e87c0d32054c", server_hsk, 74);
    uint8_t keys[92];
    T_CHECK(tm_ntor3_client_finish_x(&st, server_hsk, 74, ver, 5, keys) == 0);
    uint8_t want_keys[92];
    hx("9c19b631fd94ed86a817e01f6c80b0743a43f5faebd39cfaa8b00fa8bcc65c3b"
       "feaa403d91acbd68a821bf6ee8504602b094a254392a07737d5662768c7a9fb1"
       "b2814bb34780eaee6e867c773e28c212ead563e98a1cd5d5b4576f5e", want_keys, 92);
    T_EQBIN(keys, want_keys, 92);
    (void)rep; (void)y_pub; (void)b_priv;
    tm_buf_free(&hd);
}
T_MAIN()
