/* tormin — seleção de caminhos (guard/middle/exit) */
#ifndef TORMIN_PATHSEL_H
#define TORMIN_PATHSEL_H
#include "tormin/consensus.h"
#include "tormin/microdesc.h"

typedef struct {
    int idx[3];           /* índice em cons->r: guard, middle, exit; -1 falha */
    tm_cons_relay *r[3];
    tm_microdesc *md[3];
} tm_path;

/* microdescs já baixados (paralelo a cons->r por idx) */
typedef struct { int idx; tm_microdesc md; } tm_mdx;

/* escolhe guard/middle/exit com filtros de flags, política do exit p/ porta,
   keys ntor presentes, sem repetir relay nem /16, ponderado por bandwidth */
int tm_path_pick(tm_consensus *cons, const tm_mdx *mds, int n_mds,
                 uint16_t want_port, tm_path *out);

/* sub-rede /16 (primeiros 2 oxtetos) — comparação de IPv4 */
int tm_same_subnet16(const tm_cons_relay *a, const tm_cons_relay *b);

#endif
