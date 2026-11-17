#include "test.h"
#include "tormin/circuit.h"
#include "tormin/relaymsg.h"
#include "tormin/crypto.h"

static void rnd_keys(uint8_t k[92]) { tm_rand(k, 92); }

static void t_onehop(void) {
    T_CASE("circuito 1-hop: wrap/digest/recicle + resposta carimbada");
    uint8_t k[92]; rnd_keys(k);
    tm_circuit *cl = tm_circuit_new_client();
    T_CHECK(tm_circuit_append_hop(cl, k, NULL) == 0);
    tm_circuit *r1 = tm_circuit_new_relay_side(k);
    tm_buf body; tm_buf_init(&body);
    T_CHECK(tm_circuit_wrap(cl, 1, TM_RELAY_DATA, 7, "hello", 5, &body) == 0);
    T_EQINT(body.len - body.off, 509);
    uint8_t plain[509]; int rec;
    /* recv em buffer mutável */
    T_CHECK(tm_circuit_relay_recv_fwd(r1, body.b, 509, plain, &rec) == 1);
    T_EQINT(rec, 1);
    uint8_t cmd; uint16_t sid; const uint8_t *d; size_t dl; int r;
    T_CHECK(tm_relay_decode(plain, 509, &cmd, &sid, &d, &dl, &r) == 0);
    T_EQINT(cmd, TM_RELAY_DATA); T_EQINT(sid, 7); T_EQINT(dl, 5); r = 0;
    T_EQBIN(d, "hello", 5);
    /* resposta do relay */
    tm_buf back; tm_buf_init(&back);
    T_CHECK(tm_relay_encode(&back, TM_RELAY_DATA, 7, "world", 5) == 0);
    uint8_t b2[509]; memcpy(b2, back.b, 509);
    T_CHECK(tm_circuit_relay_send_back(r1, b2, 509, 1) == 0);
    int from; uint8_t plain2[509];
    T_CHECK(tm_circuit_unwrap_back(cl, b2, 509, &from, plain2) == 1);
    T_EQINT(from, 1);
    T_CHECK(tm_relay_decode(plain2, 509, &cmd, &sid, &d, &dl, &r) == 0);
    T_EQINT(cmd, TM_RELAY_DATA); T_EQINT(dl, 5);
    T_EQBIN(d, "world", 5);
    /* adulterar célula encaminhada → relay não reconhece (pass-through) */
    tm_buf_free(&body); tm_buf_init(&body);
    T_CHECK(tm_circuit_wrap(cl, 1, TM_RELAY_DATA, 8, "abc", 3, &body) == 0);
    body.b[100] ^= 0x10;
    T_CHECK(tm_circuit_relay_recv_fwd(r1, body.b, 509, plain, &rec) == 0);
    T_EQINT(rec, 0);
    tm_buf_free(&body); tm_buf_free(&back);
    tm_circuit_free(cl); tm_circuit_free(r1);
}

static void t_threehop(void) {
    T_CASE("circuito 3-hop: pass-through, destinos e origem de resposta");
    uint8_t k1[92], k2[92], k3[92];
    rnd_keys(k1); rnd_keys(k2); rnd_keys(k3);
    tm_circuit *cl = tm_circuit_new_client();
    T_CHECK(tm_circuit_append_hop(cl, k1, NULL) == 0);
    T_CHECK(tm_circuit_append_hop(cl, k2, NULL) == 0);
    T_CHECK(tm_circuit_append_hop(cl, k3, NULL) == 0);
    tm_circuit *r1 = tm_circuit_new_relay_side(k1);
    tm_circuit *r2 = tm_circuit_new_relay_side(k2);
    tm_circuit *r3 = tm_circuit_new_relay_side(k3);
    tm_buf body; tm_buf_init(&body);
    /* célula p/ hop3 passa por 1 e 2 sem reconhecimento */
    T_CHECK(tm_circuit_wrap(cl, 3, TM_RELAY_DATA, 9, "xyz", 3, &body) == 0);
    uint8_t plain[509]; int rec;
    T_CHECK(tm_circuit_relay_recv_fwd(r1, body.b, 509, plain, &rec) == 0); T_EQINT(rec, 0);
    T_CHECK(tm_circuit_relay_recv_fwd(r2, body.b, 509, plain, &rec) == 0); T_EQINT(rec, 0);
    T_CHECK(tm_circuit_relay_recv_fwd(r3, body.b, 509, plain, &rec) == 1); T_EQINT(rec, 1);
    uint8_t cmd; uint16_t sid; const uint8_t *d; size_t dl; int r;
    T_CHECK(tm_relay_decode(plain, 509, &cmd, &sid, &d, &dl, &r) == 0);
    T_EQINT(cmd, TM_RELAY_DATA); T_EQINT(sid, 9); T_EQBIN(d, "xyz", 3);
    /* resposta originada no hop3: carimba Db3, camadas bwd 3→1 */
    T_CHECK(tm_circuit_relay_send_back(r3, plain, 509, 1) == 0);
    T_CHECK(tm_circuit_relay_send_back(r2, plain, 509, 0) == 0);
    T_CHECK(tm_circuit_relay_send_back(r1, plain, 509, 0) == 0);
    int from;
    T_CHECK(tm_circuit_unwrap_back(cl, plain, 509, &from, body.b) == 1);
    T_EQINT(from, 3);
    T_CHECK(tm_relay_decode(body.b, 509, &cmd, &sid, &d, &dl, &r) == 0);
    T_EQINT(cmd, TM_RELAY_DATA); T_EQINT(sid, 9); T_EQBIN(d, "xyz", 3);
    /* célula p/ hop2 (ex.: EXTEND2): só r2 reconhece */
    tm_buf_free(&body); tm_buf_init(&body);
    T_CHECK(tm_circuit_wrap(cl, 2, TM_RELAY_EXTEND2, 0, "E2", 2, &body) == 0);
    T_CHECK(tm_circuit_relay_recv_fwd(r1, body.b, 509, plain, &rec) == 0);
    T_CHECK(tm_circuit_relay_recv_fwd(r2, body.b, 509, plain, &rec) == 1);
    uint8_t cmd2 = plain[0];
    (void)cmd2;
    /* EXTENDED2 do hop2 de volta */
    T_CHECK(tm_circuit_relay_send_back(r2, plain, 509, 1) == 0);
    T_CHECK(tm_circuit_relay_send_back(r1, plain, 509, 0) == 0);
    T_CHECK(tm_circuit_unwrap_back(cl, plain, 509, &from, body.b) == 1);
    T_EQINT(from, 2);
    T_CHECK(tm_relay_decode(body.b, 509, &cmd, &sid, &d, &dl, &r) == 0);
    T_EQINT(cmd, TM_RELAY_EXTEND2);   /* origem carimbou o envelope recebido? não: plain era a célula recebida p/ r2 */
    tm_buf_free(&body);
    tm_circuit_free(cl); tm_circuit_free(r1); tm_circuit_free(r2); tm_circuit_free(r3);
}

static void t_rolling(void) {
    /* KAT não-simétrico: valida o WRAP do circuito contra o uso direto das
       primitivas (stream AES + SHA1 encadeado). Se alguém voltar a usar
       IV=0 POR CÉLULA em tm_circuit_wrap, o 2º células falha aqui — e é
       exatamente o bug que quebrou EXTEND2 dest>=2 na rede real (0.4.9). */
    T_CASE("duas células sequenciais p/ hop-1: stream rolante + digest encadeado");
    uint8_t k[92]; rnd_keys(k);
    tm_circuit *cl = tm_circuit_new_client();
    T_CHECK(tm_circuit_append_hop(cl, k, NULL) == 0);
    tm_buf A; tm_buf_init(&A);
    T_CHECK(tm_circuit_wrap(cl, 1, TM_RELAY_DATA, 7, "hello", 5, &A) == 0);
    T_EQINT(A.len, 509);
    uint8_t pA[509];
    tm_aes *s0 = tm_aes_ctr_new(k + 40);
    T_CHECK(s0 && tm_aes_ctr_crypt(s0, A.b, 509, pA) == 0);
    tm_aes_ctr_free(s0);
    uint8_t z[509]; memcpy(z, pA, 509);
    memset(z + TM_RELAY_DIGEST_OFF, 0, 4);
    tm_md *m = tm_md_new_sha1();
    T_CHECK(m && tm_md_update(m, k, 20) == 0 && tm_md_update(m, z, 509) == 0);
    uint8_t cmd; uint16_t sid; const uint8_t *d; size_t dl; int r; int from;
    T_CHECK(tm_relay_decode(pA, 509, &cmd, &sid, &d, &dl, &r) == 0);
    T_EQINT(cmd, TM_RELAY_DATA); T_EQBIN(d, "hello", 5);
    /* 2ª célula: mesmo payload — stream deve estar 509B adiante */
    tm_buf B; tm_buf_init(&B);
    T_CHECK(tm_circuit_wrap(cl, 1, TM_RELAY_DATA, 8, "hello", 5, &B) == 0);
    tm_aes *s1 = tm_aes_ctr_new(k + 40);
    uint8_t adv[509];
    T_CHECK(tm_aes_ctr_crypt(s1, B.b, 509, adv) == 0);   /* só avança o contador */
    uint8_t pB[509];
    T_CHECK(tm_aes_ctr_crypt(s1, B.b, 509, pB) == 0);
    tm_aes_ctr_free(s1);
    T_CHECK(tm_relay_decode(pB, 509, &cmd, &sid, &d, &dl, &r) == 0);
    T_EQINT(cmd, TM_RELAY_DATA); T_EQINT(sid, 8); T_EQBIN(d, "hello", 5);
    /* encadeamento: digest_B = SHA1(Df|zA|zB)[0:4] — zB é pB com digest zerado;
       o próprio campo comparado não entra na conta (é zerado antes do update) */
    uint8_t zb[509]; memcpy(zb, pB, 509);
    memset(zb + TM_RELAY_DIGEST_OFF, 0, 4);
    T_CHECK(tm_md_update(m, zb, 509) == 0);
    uint8_t dexp[20];
    T_CHECK(tm_md_digest_now(m, dexp, 20) == 0);
    tm_md_free(m);
    T_EQBIN(pB + TM_RELAY_DIGEST_OFF, dexp, 4);   /* encadeamento Df ✓ */
    /* resposta em 2 ondas: hops[0].b_s do cliente também é rolante */
    (void)from;
    tm_buf_free(&A); tm_buf_free(&B);
    tm_circuit_free(cl);
}

static void tm_tests_run(void) { t_onehop(); t_threehop(); t_rolling(); }
T_MAIN()
