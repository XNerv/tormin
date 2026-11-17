/* tormin — mocknet: mock relay/diretório para testes de integração */
#ifndef TORMIN_MOCKNET_H
#define TORMIN_MOCKNET_H
#include <stdint.h>

typedef struct tm_mocknet tm_mocknet;

typedef struct {
    const char *dir_ip;         /* NULL = 127.0.0.1 */
    int n_relays;               /* 1..8 (típico 3) */
} tm_mockcfg;

/* Malha completa em localhost: dir HTTP mock + N relays + authority RSA fake
   assinando um consenso sintético com os relays. */
tm_mocknet *tm_mocknet_start(const tm_mockcfg *cfg);
void        tm_mocknet_stop(tm_mocknet *m);
uint16_t    tm_mocknet_echo_port(tm_mocknet *m);      /* alvo TCP p/ streams */
uint16_t    tm_mocknet_dir_port(tm_mocknet *m);
const char *tm_mocknet_dir_ip(tm_mocknet *m);

#endif
