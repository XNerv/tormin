/* tormin — HTTP mínimo para dirport (plain HTTP/1.0, sem TLS) */
#ifndef TORMIN_DIRHTTP_H
#define TORMIN_DIRHTTP_H
#include "tormin/util.h"

typedef struct { const char *ip; uint16_t port; } tm_dir;
/* overrides p/ mocknet; retorna NULL se usar authorities reais */
void tm_dir_set_overrides(const tm_dir *dirs, int n);
const tm_dir *tm_dir_get_overrides(int *n);

/* GET blocking com timeout. status = código HTTP; body = corpo (sem decode gzip).
   Retorna 0 ok (status 2xx), -1 erro de transporte, >0 = status HTTP != 2xx. */
/* HTTPS simples p/ espelhos fallback (ORPort serve TLS) */
int tm_https_get(const char *ip, uint16_t port, const char *path,
                 tm_buf *body, int *status, int timeout_ms);
int tm_http_get(const char *ip, uint16_t port, const char *path,
                tm_buf *body, int *status, int timeout_ms);

#endif
