#include <stdlib.h>
#include <string.h>
#include <stdio.h>
#include "tormin/client.h"
#include "tormin/channel.h"
#include "tormin/circuit.h"
#include "tormin/relaymsg.h"
#include "tormin/ntor.h"
#include "tormin/pathsel.h"
#include "tormin/crypto.h"
#include "tormin/util.h"
#include "tormin/tls.h"

struct tm_stream {
    tm_client *cl;
    uint16_t sid;
    int state;      /* 0=new, 1=connected, 2=EOF(END), 3=closed */
    tm_buf rx;
    int end_reason;
    struct tm_stream *next;
};

struct tm_client {
    tm_bootstrap *boot;
    tm_tlsctx *tlsctx;
    tm_chan *chan;  /* canal com guard */
    tm_circuit *circ;
    tm_cons_relay *hops[3];
    tm_microdesc md[3];
    uint32_t circid;
    int up;
    uint16_t next_sid;
    uint64_t sent_cells, recv_cells;
    /* Legacy circuit flow control (tor-spec/flow-control.md): windows count
     * ONLY DATA-bearing cells; package window grows with SENDMEs received,
     * deliver window is credited back by SENDMEs we emit every 100 cells.
     * prop289: remember the trigger digest of every 100th cell. */
    uint32_t pack_window, deliv_window;
    uint32_t out_data, in_data;
    uint8_t trig_fwd[20], trig_bwd[20];
    uint16_t res_sid;                        /* pending RESOLVE streamID */
    struct tm_stream *streams;
    /* captura EXTENDED2 do builder */
    int ext2_done;
    uint8_t ext2[512]; size_t ext2_len;
    /* RESOLVE */
    int res_done; uint8_t res_ip[4]; int res_type;
    uint8_t res_name[256]; size_t res_name_len;   /* TYPE 0x00 answer (PTR) */
};

tm_client *tm_client_new(tm_bootstrap *boot) {
    tm_client *c = tm_calloc(sizeof *c);
    if (!c) return NULL;
    c->boot = boot;
    c->next_sid = 1;
    c->tlsctx = tm_tls_client_ctx();
    return c;
}

void tm_client_free(tm_client *c) {
    if (!c) return;
    tm_client_destroy_circuit(c);
    while (c->streams) {                /* circuits are gone: no END cells */
        tm_stream *nx = c->streams->next;
        tm_buf_free(&c->streams->rx); free(c->streams); c->streams = nx;
    }
    for (int i = 0; i < 3; i++) tm_microdesc_free(&c->md[i]);
    if (c->tlsctx) tm_tlsctx_free(c->tlsctx);
    free(c);
}

/* ---------- recepção/despacho ---------- */

static void flow_sendme_v1(tm_client *c);

static tm_stream *find_stream(tm_client *c, uint16_t sid) {
    for (tm_stream *s = c->streams; s; s = s->next) if (s->sid == sid) return s;
    return NULL;
}

static int handle_relay_cell(tm_client *c, const uint8_t *plain, int from_hop) {
    uint8_t cmd; uint16_t sid; const uint8_t *d; size_t dl; int rec;
    if (tm_relay_decode(plain, TM_RELAY_BODY_LEN, &cmd, &sid, &d, &dl, &rec)) return -1;
    switch (cmd) {
    case TM_RELAY_DATA: {
tm_stream *s = find_stream(c, sid);
if (!s) {
    /* opening-streams: DATA for an unknown stream is a protocol error ->
     * the circuit must be closed */
    tm_log(TM_LOG_W, "DATA em stream desconhecido %u: derrubando circuito", (unsigned)sid);
    c->up = 0; return -1;
}
if (dl && s->state < 2) tm_buf_put(&s->rx, d, dl);  /* DATA before CONNECTED is queued */
if (s->state < 2) {
    c->in_data++;
    if (c->in_data % TM_SENDME_INCR == 0)
        tm_circuit_digest_at(c->circ, from_hop, 1, c->trig_bwd);
    if (c->deliv_window) c->deliv_window--;
    if (c->deliv_window == 0 && c->up) {
        /* flow-control.md: credit the sender when deliver window empties */
        c->deliv_window = TM_SENDME_INCR;      /* re-arm per increment */
        flow_sendme_v1(c);
    }
}
c->recv_cells++;
return 1;
    }
    case TM_RELAY_CONNECTED: {
tm_stream *s = find_stream(c, sid);
if (s) s->state = 1;
return 1;
    }
    case TM_RELAY_END: {
tm_stream *s = find_stream(c, sid);
/* closing-streams.md: body = 1 reason byte (+extras for some reasons);
 * empty END == REASON_MISC; unknown values MUST be accepted */
int reason = dl >= 1 ? (int)d[0] : TM_END_REASON_MISC;
if (s) { s->state = 2; s->end_reason = reason; }
tm_log(TM_LOG_D, "END sid=%u reason=%d", (unsigned)sid, reason);
return 1;
    }
    case TM_RELAY_TRUNCATED:
/* tearing-down-circuits: a client told the circuit was truncated answers
 * DESTROY (done by the teardown path when we mark the circuit down) */
tm_log(TM_LOG_D, "TRUNCATED (hop %d): derrubando circuito", from_hop);
c->up = 0;
return 1;
    case TM_RELAY_EXTENDED2:
if (!c->ext2_done && dl <= sizeof c->ext2) {
    memcpy(c->ext2, d, dl); c->ext2_len = dl; c->ext2_done = 1;
}
return 1;
    case TM_RELAY_RESOLVED:
/* remote-hostname-lookup: RESOLVED carries the RESOLVE's StreamID */
if (sid != c->res_sid) return 1;
/* spec: respostas Type(1)|Len(1)|Value|TTL(4), uma atrás da outra */
if (!c->res_done) {
    size_t o = 0; c->res_type = -2;      /* -2 = nenhuma resposta vista */
    while (o + 2 <= dl && c->res_type == -2) {
        uint8_t t = d[o]; size_t l = d[o + 1];
        if (o + 2 + l + 4 > dl) break;
        if (t == 0x04 && l == 4) { memcpy(c->res_ip, d + o + 2, 4); c->res_type = 4; }
        else if (t == 0x00 && l && l < sizeof c->res_name) {
            memcpy(c->res_name, d + o + 2, l); c->res_name_len = l; c->res_type = 0;
        }
        else if (t == 0xF0 || t == 0xF1) { c->res_type = -1; }
        o += 2 + l + 4;
    }
    if (c->res_type == -2) c->res_type = -1;
    c->res_done = 1;
}
return 1;
    case TM_RELAY_SENDME: {
/* flow-control.md: circuit-level SENDME has StreamID 0; body =
 * VERSION(1)|DATA_LEN(2)|DATA. v1 carries the trigger digest (prop289)
 * which MUST match what we remembered, else tear down the circuit. */
if (sid != 0) return 1;                        /* stream-level: not used */
if (dl >= 3) {
    uint8_t ver = d[0];
    size_t dlen = ((size_t)d[1] << 8) | d[2];
    if (ver == TM_SENDME_VER0) { /* empty/no-op */ }
    else if (ver == TM_SENDME_VER1) {
        if (dlen < 20 || dl < 3 + 20 ||
            !tm_memeq(d + 3, c->trig_fwd, 20)) {
            tm_log(TM_LOG_W, "SENDME v1 digest incorreto: derrubando circuito");
            c->up = 0; return -1;
        }
    } else {
        tm_log(TM_LOG_W, "SENDME versao %u nao reconhecida: derrubando circuito", ver);
        c->up = 0; return -1;
    }
}
c->pack_window += TM_SENDME_INCR;              /* credit for our sends */
c->sent_cells = 0;
return 1;
    }
    default:
tm_log(TM_LOG_D, "relay cmd=%d hop=%d len=%zu %.40s", cmd, from_hop, dl,
       dl ? (const char*)d : "");
return 1;
    }
}

/* roda a máquina do canal; processa células até esgotar; retorna -1 erro */
static int pump_once(tm_client *c, int wait_ms) {
    if (!c->chan) return -1;
    tm_chan_pump(c->chan);
    for (int guard = 0; guard < 100000; guard++) {
tm_cell cell;
int r = tm_chan_next_cell(c->chan, &cell);
if (r == 0) break;
if (r < 0) return -1;
if (cell.cmd == TM_CMD_RELAY_EARLY) {
    /* relay-early.md: RELAY_EARLY inbound toward the origin is a protocol
     * violation — close the circuit immediately */
    tm_log(TM_LOG_W, "RELAY_EARLY recebido (violacao de protocolo)");
    if (cell.circid == c->circid) c->up = 0;
} else if (cell.cmd == TM_CMD_RELAY) {
    if (cell.circid != c->circid) {            /* routing-relay-cells: drop */
        tm_cell_free(&cell); continue;
    }
    int from = 0; uint8_t plain[TM_RELAY_BODY_LEN];
    int ok = tm_circuit_unwrap_back(c->circ, cell.body.b, TM_RELAY_BODY_LEN, &from, plain);
    if (ok == 1) handle_relay_cell(c, plain, from);
} else if (cell.cmd == TM_CMD_DESTROY) {
    tm_log(TM_LOG_D, "DESTROY canal cid=%08x reason=%d", cell.circid,
           cell.body.len ? cell.body.b[0] : -1);
    if (cell.circid == c->circid) c->up = 0;
} else if (cell.cmd == TM_CMD_VERSIONS || cell.cmd == TM_CMD_NETINFO ||
   cell.cmd == TM_CMD_CERTS || cell.cmd == TM_CMD_AUTH_CHALLENGE) {
    /* handshake tardio: ignorável (já consumido pelo pump) */
}
tm_cell_free(&cell);
    }
    if (wait_ms > 0) tm_sock_pending_data(tm_chan_fd(c->chan), wait_ms);
    return c->up ? 0 : -1;
}

static int wait_pred(tm_client *c, int *flag, int timeout_ms) {
    int64_t t0 = tm_mono_ms();
    for (;;) {
if (*flag) return 0;
if (pump_once(c, 20) < 0) return -2;
if (tm_mono_ms() - t0 > timeout_ms) { tm_log(TM_LOG_D, "wait_pred TIMEOUT %dms", timeout_ms); return -1; }
    }
}

/* ---------- envio de relay cells ---------- */

static uint16_t next_stream_id(tm_client *c) {
    uint16_t id = c->next_sid++;
    if (c->next_sid == 0) c->next_sid = 1;   /* StreamID 0 = circuit-level only */
    return id;
}

static void flow_note_sent_data(tm_client *c) {
    if (c->pack_window) c->pack_window--;
    c->out_data++;
    if (c->out_data % TM_SENDME_INCR == 0)   /* remember trigger digest */
        tm_circuit_digest_at(c->circ, tm_circuit_nops(c->circ), 0, c->trig_fwd);
}

static void flow_sendme_v1(tm_client *c) {
    uint8_t b[3 + 20];
    b[0] = TM_SENDME_VER1; b[1] = 0; b[2] = 20;
    memcpy(b + 3, c->trig_bwd, 20);
    tm_buf sb; tm_buf_init(&sb);
    tm_circuit_wrap(c->circ, tm_circuit_nops(c->circ), TM_RELAY_SENDME, 0, b, sizeof b, &sb);
    tm_chan_send_cell(c->chan, c->circid, TM_CMD_RELAY, sb.b, sb.len);
    tm_buf_free(&sb);
}

static int send_relay(tm_client *c, int cmd, int dest_hop, uint16_t sid,
      const void *data, size_t dl, int early) {
    if (!c->up) return -1;
    tm_buf b; tm_buf_init(&b);
    if (tm_circuit_wrap(c->circ, dest_hop, (uint8_t)cmd, sid, data, dl, &b)) { tm_buf_free(&b); return -1; }
    if (getenv("TORMIN_CELL")) {
        FILE *fd = fopen("reldump.txt", "a");
        if (fd) {
            fprintf(fd, "cmd=%d dest=%d cid=%08x dl=%zu plain=", cmd, dest_hop, c->circid, dl);
            for (size_t zi = 0; zi < dl && zi < 200; zi++) fprintf(fd, "%02x", ((const uint8_t*)data)[zi]);
            fprintf(fd, "\n wire48=");
            for (size_t zi = 0; zi < 48; zi++) fprintf(fd, "%02x", b.b[zi]);
            fprintf(fd, "\n");
            fclose(fd);
        }
    }
    int rc = tm_chan_send_cell(c->chan, c->circid, early ? TM_CMD_RELAY_EARLY : TM_CMD_RELAY,
       b.b, b.len);
    tm_buf_free(&b);
    c->sent_cells++;
    if (!rc && cmd == TM_RELAY_DATA) flow_note_sent_data(c);   /* windows: DATA only */
    return rc;
}

/* ---------- construção do circuito ---------- */

static int open_channel(tm_client *c, const char *ip, uint16_t port, const uint8_t ed[32]) {
    tm_conn cn;
    if (tm_conn_connect_nb(&cn, ip, port) < 0) return -1;
    int64_t t0 = tm_mono_ms();
    while (tm_conn_connect_poll(&cn) == 0) {
if (tm_mono_ms() - t0 > 15000) { tm_sock_close(cn.fd); return -1; }
tm_sock_pending_data(cn.fd, 20);
    }
    if (tm_conn_connect_poll(&cn) < 0) { tm_sock_close(cn.fd); return -1; }
    tm_tls *tls = tm_tls_new(c->tlsctx, cn.fd, 0, NULL);
    if (!tls) { tm_sock_close(cn.fd); return -1; }
    tm_chan *ch = tm_chan_new_client(tls, ed);
    if (!ch) { tm_tls_free(tls); tm_sock_close(cn.fd); return -1; }
    uint32_t ipbe = 0;
    if (!tm_ip4_parse(ip, &ipbe)) tm_chan_set_peer_ipv4(ch, ipbe);
    while (tm_mono_ms() - t0 < 25000) {
int st = tm_chan_pump(ch);
if (st == TM_CH_OPEN) { c->chan = ch; return 0; }
if (st == TM_CH_ERR) { tm_chan_free(ch); return -1; }
tm_sock_pending_data(tm_chan_fd(ch), 10);
    }
    tm_chan_free(ch);
    return -1;
}

static int extend_hop(tm_client *c, int hop /*1-based*/, tm_cons_relay *target,
      tm_microdesc *tmd) {
    tm_ntor_cstate cs;
    tm_ntor3_cstate cs3;
    int use3 = tmd->has_ed && !tmd->has_rsa_digest;   /* method≥37: só ed25519 */
    tm_buf hd; tm_buf_init(&hd);
    if (use3 ? tm_ntor3_client_create(&cs3, tmd->ntor_onion, tmd->ed_pub, &hd)
     : tm_ntor_client_create(&cs, tmd->rsa_id_digest, tmd->ntor_onion, &hd)) {
tm_buf_free(&hd); return -1;
    }
    tm_buf body; tm_buf_init(&body);
    int nspec = getenv("TORMIN_NO_RSA") ? 2 : 3;
    tm_buf_putc(&body, nspec);   /* [00]ipv4+port, [02]rsa-digest(r-line), [03]ed */
    tm_buf_putc(&body, 0x00); tm_buf_putc(&body, 6);
    uint32_t ipbe = 0; tm_ip4_parse(target->address, &ipbe);
    tm_buf_put(&body, &ipbe, 4);
    tm_buf_put_be(&body, target->orport, 2);
    if (nspec == 3) {
        tm_buf_putc(&body, 0x02); tm_buf_putc(&body, 20);
        tm_buf_put(&body, target->digest, 20); /* FP da r-line = node_id */
    }
    tm_buf_putc(&body, 0x03); tm_buf_putc(&body, 32);
    tm_buf_put(&body, tmd->ed_pub, 32);
    tm_buf_put_be(&body, use3 ? 0x0003 : 0x0002, 2);
    tm_buf_put_be(&body, hd.len, 2);
    tm_buf_put(&body, hd.b, hd.len);
    size_t hlen_saved = hd.len;
    tm_buf_free(&hd);

    c->ext2_done = 0;
    int dest = hop - 1;    /* último hop atual (1-based p/ wrap) */
    int64_t ts0 = tm_mono_ms();
    tm_log(TM_LOG_D, "EXTEND2->%s %s:%u ns=%d htype=%d hlen=%zu (dest=%d)",
           target->nick, target->address, target->orport, nspec,
           use3 ? 3 : 2, hlen_saved, dest);
    int early = (getenv("TORMIN_LATE") && dest >= 2) ? 0 : 1;
    if (send_relay(c, TM_RELAY_EXTEND2, dest, 0, body.b, body.len, early)) { tm_buf_free(&body); return -1; }
    tm_buf_free(&body);
    int wr = wait_pred(c, &c->ext2_done, 30000);
    if (wr) { tm_log(TM_LOG_D, "ext dest=%d wait=%d em %lldms", dest, wr,
                     (long long)(tm_mono_ms()-ts0)); return -1; }
    /* EXTENDED2 body = HLEN(2)|HDATA */
    if (c->ext2_len < 2) return -1;
    size_t hl = (size_t)((c->ext2[0] << 8) | c->ext2[1]);
    if (c->ext2_len < 2 + hl) return -1;
    uint8_t keys[92];
    int frc = use3 ? tm_ntor3_client_finish(&cs3, c->ext2 + 2, hl, keys)
     : tm_ntor_client_finish(&cs, c->ext2 + 2, hl, keys);
    tm_log(TM_LOG_D, "EXTENDED2 dest=%d hl=%zu finish_rc=%d em %lldms", dest, hl,
           frc, (long long)(tm_mono_ms()-ts0));
    if (frc) return -1;
    return tm_circuit_append_hop(c->circ, keys, tmd->rsa_id_digest);
}

void tm_client_destroy_circuit(tm_client *c) {
    if (c->chan && c->circid) {
uint8_t b[1] = { 0 };
tm_chan_send_cell(c->chan, c->circid, TM_CMD_DESTROY, b, 1);
    }
    if (c->circ) { tm_circuit_free(c->circ); c->circ = NULL; }
    if (c->chan) { tm_chan_free(c->chan); c->chan = NULL; }
    c->circid = 0; c->up = 0;
}

int tm_client_up(tm_client *c) { return c->up && pump_once(c, 0) == 0; }

int tm_client_build(tm_client *c, uint16_t want_port, int timeout_ms) {
    int64_t deadline = tm_mono_ms() + timeout_ms;
    const char *onehop = getenv("TORMIN_ONEHOP");
    int nroles = (onehop && *onehop) ? 1 : 3;
    for (int attempt = 0; attempt < 12; attempt++) {
tm_cons_relay *sel[3] = {0,0,0};
tm_microdesc md[3]; memset(md, 0, sizeof md);
int fail = 0;
for (int role = 0; role < nroles && !fail; role++) {
    if (onehop && *onehop && role == 0) {
        /* diag: força o relay com este IPv4 (ou nick) como hop-1 */
        int idx = -1;
        for (size_t i = 0; i < c->boot->cons.n; i++)
            if (!strcmp(c->boot->cons.r[i].address, onehop) ||
                !strcmp(c->boot->cons.r[i].nick, onehop)) { idx = (int)i; break; }
        if (idx < 0) { tm_log(TM_LOG_D, "ONEHOP: relay %s não está no consenso", onehop); return -1; }
        sel[0] = &c->boot->cons.r[idx];
        tm_microdesc m0; memset(&m0, 0, sizeof m0);
        if (tm_boot_fetch_one_md(&c->boot->cons, idx, &m0)) { fail = 1; break; }
        tm_microdesc_free(&md[0]); md[0] = m0;
        continue;
    }
    /* 64 candidatos ponderados por role (sem md) e UMA busca em lote
       por URL de digestos b64 — evita 1 conexão por candidato sob
       rate-limit de directory */
    int cand[64]; int nc = 0;
    int banacc[3], nb2 = 0;
    for (int k = 0; k < 3; k++) if (sel[k]) banacc[nb2++] = (int)(sel[k] - c->boot->cons.r);
    for (int g = 0; g < 400 && nc < 64; g++) {
int all[67]; int nall = 0;
for (int k = 0; k < nb2 && nall < 67; k++) all[nall++] = banacc[k];
for (int k = 0; k < nc && nall < 67; k++) all[nall++] = cand[k];
int p = tm_path_pick_one(&c->boot->cons, role, want_port, all, nall);
if (p < 0 && role == 2 && getenv("TORMIN_ANYHOP3"))
    p = tm_path_pick_one(&c->boot->cons, 1, want_port, all, nall);
if (p < 0) break;
int dup = 0;
for (int k = 0; k < nc; k++) if (cand[k] == p) dup = 1;
if (dup) continue;
cand[nc++] = p;
    }
    if (!nc) { fail = 1; break; }
    tm_microdesc *ms = tm_calloc(sizeof *ms * (size_t)nc);
    tm_boot_fetch_mds(c->boot, cand, nc, ms);
    int tc = -1;
    for (int t = 0; t < nc && tc < 0; t++) {
if (!ms[t].has_ntor || !ms[t].has_ed) continue;
if (role == 2 && !getenv("TORMIN_ANYHOP3") && ms[t].n_accept &&
    !tm_portlist_allows(ms[t].accept, ms[t].n_accept, want_port)) continue;
tc = t;
    }
    if (tc < 0) {
tm_log(TM_LOG_D, "role %d: %d candidatos, nenhum md válido", role, nc);
for (int t = 0; t < nc; t++) tm_microdesc_free(&ms[t]);
free(ms);
fail = 1; break;
    }
    tm_log(TM_LOG_D, "role %d: %d candidatos, tc=%d ok", role, nc, tc);
    sel[role] = &c->boot->cons.r[cand[tc]];
    md[role] = ms[tc];
    for (int t = 0; t < nc; t++) if (t != tc) tm_microdesc_free(&ms[t]);
    free(ms);
}
if (fail) {
    tm_log(TM_LOG_D, "selecao falhou (tentativa)");
    for (int i = 0; i < 3; i++) tm_microdesc_free(&md[i]);   /* not yet owned */
    if (tm_mono_ms() > deadline) return -1; continue;
}
/* saneamento: mds transferidos para o cliente */
c->hops[0] = sel[0]; c->hops[1] = sel[1]; c->hops[2] = sel[2];
for (int i = 0; i < 3; i++) { tm_microdesc_free(&c->md[i]); c->md[i] = md[i]; }

if (open_channel(c, sel[0]->address, sel[0]->orport, c->md[0].ed_pub)) {
    tm_log(TM_LOG_D, "canal falhou p/ %s %s:%u", sel[0]->nick, sel[0]->address, sel[0]->orport);
    continue;
}
c->circ = tm_circuit_new_client();
c->circid = tm_chan_new_circid(c->chan);

/* CREATE2 hop1 — ntor-v3 quando só há ed25519 (method 38) */
tm_ntor_cstate cs; tm_ntor3_cstate cs3; int use3 = 0;
tm_buf hd; tm_buf_init(&hd);
use3 = c->md[0].has_ed && !c->md[0].has_rsa_digest;
if (use3 ? tm_ntor3_client_create(&cs3, c->md[0].ntor_onion, c->md[0].ed_pub, &hd)
 : tm_ntor_client_create(&cs, c->md[0].rsa_id_digest, c->md[0].ntor_onion, &hd)) {
    tm_buf_free(&hd); tm_client_destroy_circuit(c); return -1;
}
tm_buf cb; tm_buf_init(&cb);
tm_buf_put_be(&cb, use3 ? 0x0003 : 0x0002, 2);
tm_buf_put_be(&cb, hd.len, 2);
tm_buf_put(&cb, hd.b, hd.len);
size_t hd_len_dbg = hd.len;
tm_buf_free(&hd);
if (getenv("TORMIN_FAST")) {
    uint8_t fast[20]; tm_rand(fast, 20);
    tm_chan_send_cell(c->chan, c->circid, 5, fast, 20);   /* CREATE_FAST */
}
if (getenv("TORMIN_CELL")) {
    FILE *fd = fopen("celldump.txt", "a");
    if (fd) {
        fprintf(fd, "cid=%08x len=%zu ", c->circid, cb.len);
        for (size_t zi = 0; zi < cb.len; zi++) fprintf(fd, "%02x", cb.b[zi]);
        fprintf(fd, "\n");
        fclose(fd);
    }
}
if (tm_chan_send_cell(c->chan, c->circid, TM_CMD_CREATE2, cb.b, cb.len)) {
    tm_buf_free(&cb); tm_client_destroy_circuit(c); return -1;
}
tm_buf_free(&cb);

/* aguarda CREATED2 */
uint8_t keys[92]; int got = 0, bad = 0;
int64_t t0 = tm_mono_ms();
while (!got && !bad && tm_mono_ms() - t0 < 25000) {
    tm_chan_pump(c->chan);
    tm_cell cell;
    int r = tm_chan_next_cell(c->chan, &cell);
    if (r == 1) {
if ((cell.cmd == TM_CMD_RELAY || cell.cmd == TM_CMD_RELAY_EARLY) && !got) {
    uint8_t pl[TM_RELAY_BODY_LEN]; int fh = 0;
    if (tm_circuit_unwrap_back(c->circ, cell.body.b, TM_RELAY_BODY_LEN, &fh, pl) == 1) {
uint8_t rc2; uint16_t s2; const uint8_t *dd; size_t dl2; int rec2;
if (tm_relay_decode(pl, sizeof pl, &rc2, &s2, &dd, &dl2, &rec2) == 0 &&
    rc2 == 2 && !rec2) {
    tm_log(TM_LOG_D, "CREATE_FAILED hop1 reason=%d", dd[0]);
    bad = 1; break;
}
    }
}
if (cell.cmd == TM_CMD_CREATED2 && cell.circid == c->circid && cell.body.len >= 2) {
    size_t hl = (size_t)((cell.body.b[0] << 8) | cell.body.b[1]);
    int frc = -99;
    if (cell.body.len >= 2 + hl)
frc = use3 ? tm_ntor3_client_finish(&cs3, cell.body.b + 2, hl, keys)
   : tm_ntor_client_finish(&cs, cell.body.b + 2, hl, keys);
    tm_log(TM_LOG_D, "CREATED2 de %s: hl=%zu bodylen=%zu finish_rc=%d",
   sel[0]->nick, hl, cell.body.len, frc);
    if (frc == 0) got = 1; else bad = 1;
} else if (cell.cmd == TM_CMD_DESTROY) { tm_log(TM_LOG_D, "DESTROY de %s cid=%08x", sel[0]->nick, cell.circid); bad = 1; }
else tm_log(TM_LOG_D, "cmd=%d cid=%08x durante espera CREATED2", cell.cmd, cell.circid);
tm_cell_free(&cell);
    } else {
if (tm_chan_pump(c->chan) == TM_CH_ERR) bad = 1;
tm_sock_pending_data(tm_chan_fd(c->chan), 10);
    }
}
if (!got) { tm_log(TM_LOG_D, "CREATED2 ausente de %s", sel[0]->nick); tm_client_destroy_circuit(c); continue; }
if (tm_circuit_append_hop(c->circ, keys, c->md[0].rsa_id_digest)) {
    tm_client_destroy_circuit(c); continue;
}
c->up = 1;
c->pack_window = c->deliv_window = TM_CIRC_WINDOW;   /* flow-control default */
c->out_data = c->in_data = 0;
memset(c->trig_fwd, 0, 20); memset(c->trig_bwd, 0, 20);
if (onehop && *onehop) { tm_log(TM_LOG_N, "circuito 1-hop: %s", c->hops[0]->nick); return 0; }
if (extend_hop(c, 2, c->hops[1], &c->md[1])) {
    tm_log(TM_LOG_D, "extend MIDDLE falhou (%s)", c->hops[1]->nick);
    tm_client_destroy_circuit(c); continue;
}
if (getenv("TORMIN_RESOLVE2") && tm_circuit_nops(c->circ) == 2) {
    /* diag: uma célula destinada ao hop-2 (middle) — se o middle reconhece
       a camada dupla, RESOLVED volta; senão DESTROY(11) → wrap digest bug */
    tm_buf rb; tm_buf_init(&rb);
    const char *hn = "example.org";
    tm_buf_put(&rb, hn, strlen(hn));
    tm_buf_putc(&rb, 0);            /* spec format */
    c->res_done = 0; c->res_type = 0;
    send_relay(c, TM_RELAY_RESOLVE, 2, c->next_sid++, rb.b, rb.len, 0);
    tm_buf_free(&rb);
    int pr = wait_pred(c, &c->res_done, 12000);
    tm_log(TM_LOG_D, "RESOLVE2 probe: wait=%d tipo=%04x up=%d", pr, c->res_type, c->up);
    if (pr < 0) { tm_client_destroy_circuit(c); continue; }
}
if (extend_hop(c, 3, c->hops[2], &c->md[2])) {
    tm_log(TM_LOG_D, "extend EXIT falhou (%s)", c->hops[2]->nick);
    tm_client_destroy_circuit(c); continue;
}
tm_log(TM_LOG_N, "circuito: %s → %s → %s",
       c->hops[0]->nick, c->hops[1]->nick, c->hops[2]->nick);
return 0;
    }
    return -1;
}

/* ---------- streams ---------- */

static int is_dotted4(const char *h) {
    int d = 0, n = 0;
    for (const char *p = h; *p; p++) {
if (*p == '.') d++;
else if (*p < '0' || *p > '9') return 0;
n++;
    }
    return d == 3 && n <= 15;
}

tm_stream *tm_stream_open(tm_client *c, const char *host, uint16_t port, int timeout_ms) {
    if (!c->up) return NULL;
    tm_stream *s = tm_calloc(sizeof *s);
    if (!s) return NULL;
    s->cl = c;
    tm_buf_init(&s->rx);
    s->sid = next_stream_id(c);
    s->next = c->streams; c->streams = s;

    tm_buf b; tm_buf_init(&b);   /* BEGIN (spec opening-streams): "ADDR:PORT" NUL-terminado */
    char ap[300];
    int al = snprintf(ap, sizeof ap, "%s:%u", host, (unsigned)port);
    if (al < 0 || al >= (int)sizeof ap) { tm_buf_free(&b); tm_stream_close(s); return NULL; }
    tm_buf_put(&b, ap, (size_t)al);
    tm_buf_putc(&b, 0);   /* FLAGS ausente == 0 → omitido */
    int nops = tm_circuit_nops(c->circ);
    if (send_relay(c, TM_RELAY_BEGIN, nops, s->sid, b.b, b.len, 0)) { tm_buf_free(&b); tm_stream_close(s); return NULL; }
    tm_buf_free(&b);

    int64_t t0 = tm_mono_ms();
    while (s->state == 0 && tm_mono_ms() - t0 < timeout_ms) {
if (pump_once(c, 20) < 0) break;
    }
    if (s->state != 1) {           /* sem CONNECTED (END/timeout/canal caído) */
tm_log(TM_LOG_D, "stream_open falhou: estado=%d sid=%u", s->state, (unsigned)s->sid);
tm_stream_close(s); return NULL; }
    return s;
}

int tm_stream_read(tm_stream *s, void *buf, size_t cap, size_t *n, int timeout_ms) {
    *n = 0;
    int64_t t0 = tm_mono_ms();
    for (;;) {
if (s->rx.len > s->rx.off) {
    size_t avail = s->rx.len - s->rx.off;
    size_t take = avail < cap ? avail : cap;
    memcpy(buf, s->rx.b + s->rx.off, take);
    tm_buf_consume(&s->rx, take);
    *n = take;
    return 0;
}
if (s->state >= 2) return 0;      /* EOF */
if (pump_once(s->cl, 20) < 0) return -1;
if (tm_mono_ms() - t0 > timeout_ms) { tm_log(TM_LOG_D, "wait_pred TIMEOUT %dms", timeout_ms); return -1; }
    }
}

int tm_stream_write(tm_stream *s, const void *buf, size_t len, size_t *n, int timeout_ms) {
    size_t off = 0;
    *n = 0;
    int64_t t0 = tm_mono_ms();
    while (off < len) {
size_t chunk = len - off > 495 ? 495 : len - off;
if (s->state >= 2) return -1;
/* flow-control.md: with a zero package window we MUST stop sending
 * DATA-bearing cells until a SENDME credits the circuit back */
while (s->cl->up && s->cl->pack_window == 0) {
    if (pump_once(s->cl, 50) < 0) return -1;
    if (tm_mono_ms() - t0 > timeout_ms) return -1;
}
if (!s->cl->up) return -1;
if (send_relay(s->cl, TM_RELAY_DATA, tm_circuit_nops(s->cl->circ),
       s->sid, (const uint8_t*)buf + off, chunk, 0)) return -1;
off += chunk; *n = off;
if (tm_mono_ms() - t0 > timeout_ms) break;
    }
    return 0;
}

int tm_stream_eof(tm_stream *s) { return s->state >= 2 && s->rx.len == s->rx.off; }

void tm_stream_close(tm_stream *s) {
    if (!s) return;
    tm_client *c = s->cl;
    if (c->up && s->state < 2) {
        /* closing-streams: originators SHOULD send REASON_MISC, 1 byte */
        uint8_t reason = TM_END_REASON_MISC;
send_relay(c, TM_RELAY_END, tm_circuit_nops(c->circ), s->sid, &reason, 1, 0);
    }
    tm_stream **pp = &c->streams;
    while (*pp) { if (*pp == s) { *pp = s->next; break; } pp = &(*pp)->next; }
    tm_buf_free(&s->rx);
    free(s);
}

/* shared RESOLVE driver: wants_type 4 (A) or 0 (PTR hostname) */
static int resolve_want(tm_client *c, const char *name, int wants_type, int timeout_ms) {
    if (!c->up) return -1;
    tm_buf b; tm_buf_init(&b);
    tm_buf_put(&b, name, strlen(name));
    tm_buf_putc(&b, 0);   /* remote-hostname-lookup: hostname NUL; FLAGS absent */
    int dest = tm_circuit_nops(c->circ);
    uint16_t rsid = next_stream_id(c);
    c->res_sid = rsid;
    if (send_relay(c, TM_RELAY_RESOLVE, dest, rsid, b.b, b.len, 0)) { tm_buf_free(&b); return -1; }
    tm_buf_free(&b);
    c->res_done = 0; c->res_type = 0; c->res_name_len = 0;
    if (wait_pred(c, &c->res_done, timeout_ms)) return -1;
    return c->res_type == wants_type ? 0 : -1;
}

int tm_client_resolve(tm_client *c, const char *hostname, uint8_t ip4[4], int timeout_ms) {
    int rc = resolve_want(c, hostname, 4, timeout_ms);
    if (!rc) memcpy(ip4, c->res_ip, 4);
    return rc;
}

int tm_client_resolve_ptr(tm_client *c, const char *arpa, char *out, size_t cap,
                          int timeout_ms) {
    int rc = resolve_want(c, arpa, 0, timeout_ms);
    if (rc) return rc;
    if (c->res_name_len >= cap) return -1;
    memcpy(out, c->res_name, c->res_name_len); out[c->res_name_len] = 0;
    return 0;
}
