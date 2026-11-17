/* test_ntor3 — handshake ntor-v3 (HTYPE 0x0003): auto-consistência e
   rejeição de adulteração. Não há vetores oficiais publicados, então o
   par cliente/servidor é exercitado juntos e comparado. */
#include <string.h>
#include "test.h"
#include "tormin/ntor.h"
#include "tormin/crypto.h"

static void tm_tests_run(void) {
    T_CASE("ntor-v3: cliente e servidor derivam as mesmas chaves");
    tm_ntor_keys kp;
    uint8_t id_seed[32], id_pub[32];
    T_CHECK(tm_ntor_keygen(&kp) == 0);
    T_CHECK(tm_ed25519_keygen(id_seed, id_pub) == 0);

    tm_ntor3_cstate cs;
    tm_buf hd; tm_buf_init(&hd);
    T_CHECK(tm_ntor3_client_create(&cs, kp.pub, id_pub, &hd) == 0);
    T_EQINT(hd.len, TM_NTOR3_HDATA_CLIENT_LEN);
    /* KEYID no hdata deve ser B */
    T_CHECK(!memcmp(hd.b + 32, kp.pub, 32));

    tm_buf rep; tm_buf_init(&rep);
    uint8_t keys_s[92];
    T_CHECK(tm_ntor3_server_handle(&kp, id_pub, hd.b, hd.len, &rep, keys_s) == 0);
    T_EQINT(rep.len, 65);   /* Y|AUTH|MSG(1) */

    uint8_t keys_c[92];
    T_CHECK(tm_ntor3_client_finish(&cs, rep.b, rep.len, keys_c) == 0);
    T_EQBIN(keys_c, keys_s, 92);

    T_CASE("ntor-v3: servidor rejeita ID esperado errado");
    uint8_t other_seed[32], other_pub[32];
    T_CHECK(tm_ed25519_keygen(other_seed, other_pub) == 0);
    tm_buf rep2; tm_buf_init(&rep2);
    uint8_t k2[92];
    T_CHECK(tm_ntor3_server_handle(&kp, other_pub, hd.b, hd.len, &rep2, k2) != 0);
    tm_buf_free(&rep2);

    T_CASE("ntor-v3: cliente rejeita AUTH adulterado");
    rep.b[40] ^= 0x01;
    T_CHECK(tm_ntor3_client_finish(&cs, rep.b, rep.len, keys_c) != 0);
    tm_buf_free(&rep);
    tm_buf_free(&hd);
}
T_MAIN()
