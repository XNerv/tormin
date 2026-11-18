/* tormin - public API glue for v3 onion services (PHASE B).
 * Adapts the internal engine (src/rend_client.c) to the opaque surface of
 * include/tormin/tormin.h; the pipeline and its citations live in
 * rend_client.c / rend_intro.c / rend.c. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "tormin/tormin.h"
#include "tormin/rend_client.h"
#include "tormin/bootstrap.h"
#include "tormin/util.h"

/* the struct tormin layout is owned by app/tormin.c; the two accessors below
 * are the declared bridge (tormin_boot_ref / tormin_fail). */
tm_bootstrap *tormin_boot_ref(tormin *t);
void tormin_fail(tormin *t, const char *msg);

struct tormin_onion {
    tormin *t;
    tm_hsclient *cli;
};

tormin_onion *tormin_onion_open(tormin *t, const char *onion_addr, int timeout_ms) {
    tormin_onion *o;
    if (!t || !onion_addr) return NULL;
    if (tormin_bootstrap(t, timeout_ms > 30000 ? timeout_ms : 30000)) return NULL;
    o = (tormin_onion *)calloc(1, sizeof *o);
    if (!o) return NULL;
    o->t = t;
    o->cli = tm_hsclient_new(tormin_boot_ref(t));
    if (!o->cli) {
        free(o);
        return NULL;
    }
    if (tm_hsclient_open(o->cli, onion_addr, timeout_ms)) {
        char msg[260];
        snprintf(msg, sizeof msg, "onion %s: stage=%s: %s", tm_hsclient_service_id(o->cli),
                 tm_hsclient_stage_name(tm_hsclient_stage(o->cli)),
                 tm_hsclient_stage_msg(o->cli));
        tm_hsclient_free(o->cli);
        free(o);
        tormin_fail(t, msg);
        return NULL;
    }
    return o;
}

int tormin_onion_close(tormin_onion *o) {
    if (!o) return 0;
    tm_hsclient_free(o->cli);
    free(o);
    return 0;
}

tormin_stream *tormin_onion_connect(tormin_onion *o, uint16_t port, int timeout_ms) {
    tm_hsstream *s;
    if (!o) return NULL;
    s = tm_hsclient_connect(o->cli, port, timeout_ms > 0 ? timeout_ms : 60000);
    if (!s) tormin_fail(o->t, tm_hsclient_stage_msg(o->cli));
    return (tormin_stream *)s;
}

const char *tormin_onion_service_id(const tormin_onion *o) {
    return o ? tm_hsclient_service_id(o->cli) : NULL;
}
