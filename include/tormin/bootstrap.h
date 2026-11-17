/* tormin — bootstrap de diretório */
#ifndef TORMIN_BOOTSTRAP_H
#define TORMIN_BOOTSTRAP_H
#include "tormin/consensus.h"
#include "tormin/authcerts.h"
#include "tormin/microdesc.h"

typedef struct {
    char *doc;                    /* texto do consenso (assinado em cima dele) */
    size_t doc_len;
    tm_consensus cons;
    tm_authkeys keys;
    int loaded;
} tm_bootstrap;

/* override p/ testes de integração (mock dir em localhost) — ver dirhttp.h */
int tm_boot_init(tm_bootstrap *b);            /* keys via fetch (ou override) */
int tm_boot_load_consensus(tm_bootstrap *b, int timeout_ms, int *sigs_ok);
/* baixa microdescs para os índices dados (arrays paralelos) */
int tm_boot_fetch_mds(tm_bootstrap *b, const int *idx, int n, tm_microdesc *out);
/* um microdescritor pelo índice do relay no consenso */
int tm_boot_fetch_one_md(tm_consensus *cons, int idx, tm_microdesc *out);
void tm_boot_free(tm_bootstrap *b);

/* docs sintéticos p/ mocknet */
int tm_boot_mock_install(tm_bootstrap *b, const char *consensus_doc, size_t clen,
                         const char *keys_doc, size_t klen);

/* cache simples em disco (dir de estado do cliente) */
int tm_cache_put(const char *name, const void *b, size_t n);
int tm_cache_get(const char *name, tm_buf *out);

#endif
