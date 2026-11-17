#include <string.h>
#include <stdlib.h>
#include "tormin/circuit.h"
#include "tormin/crypto.h"

typedef struct {
    uint8_t kf[16];           /* Kf: client->hop */
    uint8_t kb[16];           /* Kb: hop->client */
    /* AES-128-CTR: IV=0 INICIAL, contador ROLANTE por camada-direção —
       avança 509B para cada célula que PASSA por este hop (nunca reset por
       célula). Tor real: um crypto_cipher_t por camada. O "IV=0 por célula"
       da rodada 6 estava errado (só coincidia na 1ª célula de cada camada —
       por isso dest=1 passava e dest>=2 morria com DESTROY(11) na rede real).
       Mock não pega isso: os dois lados usavam o mesmo estado errado. */
    tm_aes *f_s;              /* stream Kf (forward: client->exit) */
    tm_aes *b_s;              /* stream Kb (backward: exit->client) */
    tm_md  *d_send;           /* semeado Df — estado de envio do cliente p/ hop */
    tm_md  *d_recv;           /* semeado Db — hop->client reconhecidas (no cliente);
                                 no relay: checagem de células vindas do cliente
                                 na verdade usa d_recv_fwd semeado com Df */
    tm_md  *d_recv_fwd;       /* lado relay: checagem de fwd (semeado Df) */
    tm_md  *d_bwd_send;       /* lado relay: carimba respostas (semeado Db) */
    uint8_t id20[20];
} hopsec;

struct tm_circuit {
    int is_client;
    hopsec hops[TM_MAX_HOPS];
    int n;
    struct tm_circuit *down;
};

static hopsec *hop_from_keys(const uint8_t keys[92], hopsec *h) {
    memset(h, 0, sizeof *h);
    memcpy(h->kf, keys + 40, 16);
    memcpy(h->kb, keys + 56, 16);
    h->d_send = tm_md_new_sha1();
    h->d_recv = tm_md_new_sha1();
    h->d_recv_fwd = tm_md_new_sha1();
    h->d_bwd_send = tm_md_new_sha1();
    if (!h->d_send || !h->d_recv || !h->d_recv_fwd || !h->d_bwd_send) {
        tm_md_free(h->d_send); tm_md_free(h->d_recv);
        tm_md_free(h->d_recv_fwd); tm_md_free(h->d_bwd_send);
        memset(h, 0, sizeof *h);
        return NULL;
    }
    tm_md_update(h->d_send, keys, 20);        /* Df */
    tm_md_update(h->d_recv_fwd, keys, 20);    /* Df — checagem lado relay */
    tm_md_update(h->d_recv, keys + 20, 20);   /* Db */
    tm_md_update(h->d_bwd_send, keys + 20, 20); /* Db — carimbo lado relay */
    h->f_s = tm_aes_ctr_new(h->kf);
    h->b_s = tm_aes_ctr_new(h->kb);
    if (!h->f_s || !h->b_s) {
        tm_aes_ctr_free(h->f_s); tm_aes_ctr_free(h->b_s);
        h->f_s = h->b_s = NULL;
        return NULL;
    }
    return h;
}

tm_circuit *tm_circuit_new_client(void) {
    tm_circuit *c = tm_calloc(sizeof *c);
    if (c) c->is_client = 1;
    return c;
}

tm_circuit *tm_circuit_new_relay_side(const uint8_t keys[92]) {
    tm_circuit *c = tm_calloc(sizeof *c);
    if (!c) return NULL;
    if (!hop_from_keys(keys, &c->hops[0])) { free(c); return NULL; }
    c->n = 1;
    return c;
}

void tm_circuit_free(tm_circuit *c) {
    if (!c) return;
    for (int i = 0; i < c->n; i++) {
        tm_md_free(c->hops[i].d_send);
        tm_md_free(c->hops[i].d_recv);
        tm_md_free(c->hops[i].d_recv_fwd);
        tm_md_free(c->hops[i].d_bwd_send);
        tm_aes_ctr_free(c->hops[i].f_s);
        tm_aes_ctr_free(c->hops[i].b_s);
        c->hops[i].f_s = c->hops[i].b_s = NULL;
    }
    free(c);
}

int tm_circuit_append_hop(tm_circuit *c, const uint8_t keys[92], const uint8_t id20[20]) {
    if (c->n >= TM_MAX_HOPS) return -1;
    if (!hop_from_keys(keys, &c->hops[c->n])) return -1;
    if (id20) memcpy(c->hops[c->n].id20, id20, 20);
    c->n++;
    return 0;
}

int tm_circuit_nops(const tm_circuit *c) { return c->n; }

int tm_circuit_digest_at(const tm_circuit *c, int hop, int dir, uint8_t out[20]) {
    if (hop < 1 || hop > c->n) return -1;
    tm_md *s;
    switch (dir) {
    case 0: s = c->hops[hop - 1].d_send; break;        /* client -> hop chain */
    case 1: s = c->hops[hop - 1].d_recv; break;        /* hop -> client chain */
    case 2: s = c->hops[hop - 1].d_recv_fwd; break;    /* relay: fwd cells in */
    default: s = c->hops[hop - 1].d_bwd_send; break;   /* relay: cells out to client */
    }
    return tm_md_digest_now(s, out, 20);
}

void tm_circuit_set_down(tm_circuit *c, struct tm_circuit *d) { c->down = d; }
struct tm_circuit *tm_circuit_get_down(tm_circuit *c) { return c->down; }

/* carimba o digest (estado s) no corpo 509 e atualiza s com o corpo zerado */
static int stamp_digest(tm_md *s, uint8_t *body509) {
    memset(body509 + TM_RELAY_DIGEST_OFF, 0, 4);
    if (tm_md_update(s, body509, TM_RELAY_BODY_LEN)) return -1;
    uint8_t full[20];
    if (tm_md_digest_now(s, full, sizeof full)) return -1;
    memcpy(body509 + TM_RELAY_DIGEST_OFF, full, 4);
    return 0;
}

/* verifica digest sem alterar s se não reconhecida; retorna 1 e avança s */
static int check_digest(tm_md **s, const uint8_t *body509) {
    tm_md *st = tm_md_clone(*s);
    if (!st) return -1;
    uint8_t tmp[TM_RELAY_BODY_LEN];
    memcpy(tmp, body509, TM_RELAY_BODY_LEN);
    memset(tmp + TM_RELAY_DIGEST_OFF, 0, 4);
    uint8_t full[20];
    int ok = tm_md_update(st, tmp, TM_RELAY_BODY_LEN) == 0 &&
             tm_md_digest_now(st, full, sizeof full) == 0 &&
             !memcmp(full, body509 + TM_RELAY_DIGEST_OFF, 4);
    if (ok) { tm_md_free(*s); *s = st; }
    else    { tm_md_free(st); }
    return ok ? 1 : 0;
}

int tm_circuit_wrap(tm_circuit *c, int dest_hop, uint8_t cmd, uint16_t streamid,
                    const void *data, size_t dl, tm_buf *body_out) {
    if (dest_hop < 1 || dest_hop > c->n) return -1;
    size_t before = body_out->len;
    if (tm_relay_encode(body_out, cmd, streamid, data, dl)) return -1;
    uint8_t *body = body_out->b + before;      /* 509 a partir daqui */
    if (stamp_digest(c->hops[dest_hop - 1].d_send, body)) return -1;
    /* camadas: Kf_dest ... Kf_1 (aplicar na ordem dest→1) */
    for (int i = dest_hop; i >= 1; i--)
        if (tm_aes_ctr_crypt(c->hops[i - 1].f_s, body, TM_RELAY_BODY_LEN, body)) return -1;
    return 0;
}

int tm_circuit_unwrap_back(tm_circuit *c, const uint8_t *body, size_t len,
                            int *from_hop, uint8_t *plain_out) {
    if (len != TM_RELAY_BODY_LEN) return -1;
    uint8_t work[TM_RELAY_BODY_LEN];
    memcpy(work, body, len);
    for (int i = 1; i <= c->n; i++) {
        if (tm_aes_ctr_crypt(c->hops[i - 1].b_s, work, TM_RELAY_BODY_LEN, work)) return -1;
        int recognized;
        uint8_t cmd; uint16_t sid; const uint8_t *d; size_t dl;
        if (tm_relay_decode(work, TM_RELAY_BODY_LEN, &cmd, &sid, &d, &dl, &recognized) == 0 &&
            !recognized) {
            int ok = check_digest(&c->hops[i - 1].d_recv, work);
            if (ok) {
                memcpy(plain_out, work, TM_RELAY_BODY_LEN);
                *from_hop = i;
                return 1;
            }
        }
    }
    return 0; /* irreconhecível */
}

/* ---------- lado relay ---------- */

int tm_circuit_relay_recv_fwd(tm_circuit *c, uint8_t *body, size_t len,
                              uint8_t *plain_out, int *recognized) {
    if (len != TM_RELAY_BODY_LEN) return -1;
    *recognized = 0;
    /* descasca Kf_self (camada externa que o cliente pôs para nós) */
    if (tm_aes_ctr_crypt(c->hops[0].f_s, body, TM_RELAY_BODY_LEN, body)) return -1;
    uint8_t cmd; uint16_t sid; const uint8_t *d; size_t dl;
    int rec;
    if (tm_relay_decode(body, TM_RELAY_BODY_LEN, &cmd, &sid, &d, &dl, &rec) == 0 && !rec) {
        if (check_digest(&c->hops[0].d_recv_fwd, body)) {
            memcpy(plain_out, body, TM_RELAY_BODY_LEN);
            *recognized = 1;
            return 1;
        }
    }
    /* pass-through: body já contém a célula sem nossa camada (pronta p/ encaminhar) */
    return 0;
}

/* envia p/ cima (direção cliente): só aplica nossa camada Kb (sem digest:
 * quem originou carimbou; quem verifica é o destino final) */
int tm_circuit_relay_send_back(tm_circuit *c, uint8_t *body, size_t len, int originated) {
    if (len != TM_RELAY_BODY_LEN) return -1;
    if (originated) {
        if (stamp_digest(c->hops[0].d_bwd_send, body)) return -1;
    }
    if (tm_aes_ctr_crypt(c->hops[0].b_s, body, TM_RELAY_BODY_LEN, body)) return -1;
    return 0;
}

int tm_circuit_relay_stamp(tm_circuit *c, const uint8_t *body509, uint8_t *out509) {
    memcpy(out509, body509, TM_RELAY_BODY_LEN);
    if (stamp_digest(c->hops[0].d_bwd_send, out509)) return -1;
    return 0;
}
