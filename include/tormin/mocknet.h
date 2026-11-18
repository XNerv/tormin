/* tormin — mocknet: in-process relay/dir mocks for integration tests */
#ifndef TORMIN_MOCKNET_H
#define TORMIN_MOCKNET_H
#include <stdint.h>

typedef struct tm_mocknet tm_mocknet;

typedef struct {
    const char *dir_ip;         /* NULL = 127.0.0.1 */
    int n_relays;               /* 1..8 (typical 3) */
} tm_mockcfg;

/* Full localhost mesh: mock HTTP dir + N relays + a fake RSA authority
    signing a synthetic consensus over the relays. */
tm_mocknet *tm_mocknet_start(const tm_mockcfg *cfg);
/* stop all mock threads and free */
void        tm_mocknet_stop(tm_mocknet *m);
uint16_t    tm_mocknet_echo_port(tm_mocknet *m);      /* TCP target for streams */
/* listening port of the mock directory */
uint16_t    tm_mocknet_dir_port(tm_mocknet *m);
/* mock directory IP as text */
const char *tm_mocknet_dir_ip(tm_mocknet *m);

#endif
