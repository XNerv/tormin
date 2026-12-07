# STATUS — 2026-11-17 (rodada 5 — CAUSA-RAIZ do EXTEND2 encontrada e corrigida)

## ★ MVP ALCANÇADO — 2026-11-17 04:43–04:52 (rede real, múltiplas provas)
- `lt_live` PASSOU 3× (run1/run2 watchdog + manual): circuito 3-hop real +
  GET `checkip.amazonaws.com` via Tor; IP via exit ≠ IP direto.
  ex.: `StormyCloud → whatconfig → TorIceCreamExit` (via=45.84.107.100,
  direto=177.80.133.156) — 6 checks, 0 falhas, exit=0.
- USO MÍNIMO REAL via SOCKS5: `tormin --socks 127.0.0.1:9150` +
  `curl --socks5-hostname …` → 109.70.100.1 (exit `ruebe`) vs 177.80.133.156
  direto; circuito montado sob demanda `3934mBietschhorn → formaldehyde → rueb`. ✓
- Consenso da noite: 9612 relays, 8 assinaturas válidas, método 38.
- Todo o pipeline spec-verificado ON-LINE: TLS1.3→CERTS→AUTH_CHALLENGE→NETINFO→
  CREATE2(ntor-v3)→EXTEND2×2→BEGIN→CONNECTED→DATA×n→END(DONE).


## VERDE NA REDE REAL (log rt2/rt3 — 2026-11-17 01:40–02:20)
- bootstrap com cache OK (9599 relays, 8 assinaturas validas)
- CREATE2 ntor-v3 em guards reais OK OK finish_rc=0
- **EXTENDED2 dest=1 OK OK e dest=2 OK OK — CIRCUITO 3-HOP REAL ESTABELECIDO**
  ex.: Quintex518 -> ken -> artikel10ber41 (maos dadas por 250-330ms por extend)
- pendencia unica: validacao do GET HTTP via circuito (rede do host caiu as
  02:30 — ate ping 8.8.8.8 falha — watchdog tenta rt5 quando voltar)

## CAUSA-RAIZ no 3 (definitiva): cifrador de circuito e STREAM ROLANTE por hop
- A "correcao" da rodada 6 ("IV=0 POR CELULA") estava ERRADA: misdiagnostico da
  era pre-NETINFO (quando nada passava mesmo). Modelo real (spec preliminaries:
  "128-bit AES in counter mode, with an IV of all 0 bytes" = IV INICIAL; e
  relay_crypto_tor1.c: um crypto_cipher_t POR CAMADA criado uma vez):
  **AES-128-CTR por (hop, direcao) com contador que AVANCA 509B por celula que
  PASSA por aquela camada — nunca reseta por celula.**
- Por que escapou: mocknet usava o MESMO estado errado dos dois lados; na rede
  real dest=1 funciona na 1a celula da camada (rolante == fresh em offset 0);
  so celulas multi-camada (dest>=2, ou 2a celula p/ guard) morriam c/ DESTROY(11).
- Corrigido em circuit.c: tm_aes_ctr_new/crypt por hop (f_s/b_s), ambos os lados.
  **Regra de ouro: mock auto-consistente NAO prova fio; detector = assimetria
  posicional (pos-1 sim / pos-2 nao) + probes (ONEHOP, ANYHOP3, RESOLVE2).**

## Wire-format de streams corrigido para a SPEC (rodada 5)
- RELAY_BEGIN: corpo = "host:porta\\0" (spec opening-streams), NAO
  LEN(2)|ADDR|PORT(2)|REASON(4) (formato antigo); FLAGS 0 omitido.
- RELAY_RESOLVE: host\\0 (sem tamanho), StreamID != 0 obrigatorio.
- RELAY_RESOLVED: lista Type(1)|Len(1)|Value|TTL(4) (0x04=IPv4; F0/F1=erro).
- RELAY_CONNECTED: IPv4 = ADDR(4)|TTL(4) ou vazio — mock ajustado.
- TM_RELAY_SENDME: valor 5 (header tinha 0 — tabela relay-cells).
- TM_RELAY_TRUNCATED=9 adicionado + log (era silencio).
- mocknet (BEGIN/RESOLVE/CONNECTED) reescrito no formato CANONICO da spec.

## Investigacao (receita p/ repetir barato)
- DESTROY(11) = END_CIRC_REASON_DESTROYED: propagacao generica de falha a
  jusante (relay.c:364 unrecognized-no-fim->TORPROTOCOL vira 11 ao subir;
  connectfail idem) — **razao 11 NAO discrimina; o TEMPO sim (~250-330ms =
  round-trip guard->middle->guard sem attempt ao 3o hop ou create rejeitado).**
- Probes (env em client.c): TORMIN_ONEHOP ip (1-hop ao alvo: testa skin v3
  direto no exit — OK), TORMIN_NO_RSA (sem LS[02]), TORMIN_ANYHOP3 (3o hop
  non-exit: falha igual => problema POSICIONAL), TORMIN_RESOLVE2 (RESOLVE ao
  hop-2: DESTROY => celula multicamada irreconhecivel => cifrador).
- api.ipify.org:80 falhava ATE direto (HTTP-plain fora do ar p/ nos); lt_live
  agora usa checkip.amazonaws.com (eco plaintext estavel, testado direto OK).

## Estado de testes
- unit 11/11 OK  |  integ 1/1 OK (SOCKS CONNECT ponta a ponta no mock spec-true)
- live: circuito 3-hop OK OK; GET final aguardando rede do host voltar (rt5)

## Adendos rodada 5.1 (03:0x–03:3x, à espera da WAN)
- BUG EXTRA achado na revisão: `tm_stream_open` retornava stream VIVO quando a
  primeira resposta era END (só testava state==0) — as falhas de rt2/rt3
  pareciam "CONNECTED ok" quando eram END. Corrigido: exige CONNECTED (state=1).
- ctest: lt_live SÓ é registrado com -DTORMIN_LIVE=ON (o exe continua sempre
  compilado; run_live.ps1 inalterado). Default `ctest` = 12/12 sem tocar rede.
- Watchdog (build\watchdog2.ps1, janela ~3h) roda lt_live sozinho (rt5/rt6.log)
  quando a WAN voltar. Veredito em build\watchdog.log.
- A WAN deste host está caída desde ~02:25 (gateway responde; DNS/egresso não).
  Nada no código depende disso — tudo até o EXTENDED2 dest=2 foi provado ON-LINE
  em rt2/rt3/rt4 (01:40–02:20).


## Adendo rodada 5.2 (04:2x)
- KAT anti-regressão adicionado (test_circuit t_rolling): valida o wrap de 2
  células contra as primitivas cruas (AES-stream contínuo + SHA1 encadeado)
  — o "IV=0 por célula" da rodada 6 agora FALHA em teste offline, não só na rede.
- unit 11/11, integ 1/1 ✓✓. ctest default não toca rede (lt_live opt-in).
- WAN deste host SEGUE FORA desde ~02:25 (12h35→13h5x; gateway OK, egress/
  DNS IPv4 mortos, IPv6 nunca roteou). Único item MVP sem evidência on-line:
  GET HTTP pós-circuito (formatos corrigidos e confirmados na parser-side do
  tor: begin_cell_parse "addr:port\0"; RESOLVE host\0; CONNECTED ADDR|TTL).
  Watchdog pwsh job (até ~08:20) roda lt_live (rt5/rt6.log) sozinho ao voltar.

## Pendencias
1. rt5: confirmar GET via Tor (watchdog roda sozinho quando a rede voltar).
2. ctest -L live fora do default; README com desvios.
3. (pos-MVP) SENDME autenticado prop289; keepalive; padding.

---

# STATUS — 2026-11-16 (rodada 4, fim parcial)

## Verde
- ctest -L unit: **9/9** (novo test_pathsel sobre consensus real de 9500 relays)
- ctest -L integ: **it_mocknet PASSOU** (bootstrap mock → circuito 3-hop → eco →
  RESOLVE → SOCKS5 CONNECT ponta a ponta; 23 checks, ~0.8s)
- ctest -L live: lt_live executando (job) — design: SKIPPED explícito se rede
  banir, senão prova IP-via-Tor ≠ IP-direto

## Corrigidos nesta rodada (bugs que SEMPRE afetariam a rede real)
- **Consenso microdesc NÃO tem linha p** — política de exit vive no
  MICRODESCRIPTOR. pathsel filtra por flags; o builder checa md.accept.
- /tor/keys/all por auth = view parcial → UNION multi-authority.
- rate-limit por IP nas dirports: primeiro fetch ok (30-120s), repetição =
  conexão morta → budget global no bootstrap + retries com backoff no live.
- ORPorts de exit reais: ALCANÇADAS daqui (8/8 amostras em 9001/443/44x).
  Fallback dirs em orport falam TLS-que-negoceia-nada (handshake silencia) —
  mantidas como tentativa secundária.
- mock: pumps em TODOS canais por iteração (não só até OPEN); EXTENDED2 só
  leva HLEN|HDATA (sem HTYPE); backward pass-through = cifra Kb próprio e NÃO
  re-empacota header.
- socks: separar timeout de poll (5ms) de timeout de protocolo (30s).

## Cifra de relay cells: IV=0 POR CÉLULA (armadilha histórica, rodada 6)
- **Spec `torspec/spec/tor-spec/preliminaries.md`: "128-bit AES in counter mode, with an IV of all
  0 bytes"** — o contador **recomeça a cada célula**; estado rolante é só do
  digest. A implementação antiga mantinha `tm_aes*` contínuo entre células:
  mocknet passava (mesmo estado dos dois lados), relay real → digest inválido
  no EXTEND2 → **DESTROY reason=1 (PROTOCOL)** — `torspec/spec/tor-spec/routing-relay-cells.md`:
  unrecognized cell no fim do circuito = erro → DESTROY.
- Corrigido: `tm_aes128_ctr_cell()` one-shot; hop guarda `kf[16]/kb[16]`.
- **Regra de ouro da sessão: mock auto-consistente NÃO prova formato de fio.
  Em dúvida, SPEC primeiro; código do tor como desempate.**

## NETINFO other_addr — o silêncio dos relays reais explicado (fim rodada 4/5)
- **`connection_or_send_netinfo` real envia `other_addr = endereço do PEER`
  (family=4,len=4,IPv4)**. Com family=0/len=0, `channeltls.c` responde
  `tor_addr_from_netinfo_addr() == -1` → **`connection_or_close_for_error`** —
  o relay fecha/descarta silenciosamente ANTES de processar QUALQUER célula
  nossa (por isso o handshake parecia OK — o relay manda tudo dele, e o nosso
  NETINFO+CREATE2 caíam no vazio).
- **EXTEND2 precisa LS[02] com o FP da linha `r` do consenso** —
  `check_extend_cell`: `if (tor_digest_is_zero(node_id)) return -1` — sem
  [02] o guard abandona o extend em silêncio. O digest da r-line É o
  SHA1(DER(rsa)) do relay mesmo em method 38 (o que sumiu foi só a linha
  `id rsa1024` do microdescritor).
- Com isso: **CREATED2 de relay real chega e valida (finish_rc=0) ✓✓✓** —
  ntor-v3 confirmado na rede.

- **BUG-Raiz nº1**: o loop de espera por CREATED2 NUNCA chamava `tm_chan_pump`
  (nem em mocknet de forma eficaz) e `try_flush` desistia em WANT_WRITE **sem
  retry no estado OPEN** → NETINFO/CREATE2 ficavam presos no outq → **canal
  jamais established no relay → silêncio absoluto**. Em localhost loopback o
  buffer nunca enchia — por isso mocknet passava. (channel.c pump flusha
  primeiro agora; wait_pred/pump_once/drive-flush.)
- **BUG-Raiz nº2**: consensus method 38 não traz RSA nos microdescs → ntor(2)
  com NODEID zero é descartado; **ntor-v3 (HTYPE 3) é obrigatório** — ID =
  ed25519, VER = `"circuit extend"` **14 bytes**, CM = [00], tags SHAKE/SHA3
  — implementado e **validado byte a byte contra os VETORES OFICIAIS do tor**
  (test_ntor3_vec: onionskin de 139B e 92B do KEYSTREAM idênticos) ✓✓✓
- EXTEND2 sem LS[02] quando não há rsa digest (NSPEC=2 ipv4+ed).
- Autoridades reordenadas por responsividade (tor26/dizum primeiro, moria1
  por último); batch md ≤20/URL; timeout de dir p/ md 12s.
- unit 11/11, integ 1/1 ✓✓✓

## Formato REAL de microdescritores (descoberto na rede, 2026-11-16)
- **`snprintf` em `char req[512]` troncava URLs de lote sem o `\r\n\r\n`** —
  servidor ficava esperando o resto da requisição (timeout, sem HTTP). Buffers
  de requisição HTTP: ≥ 4 KB para URLs de batch. (causa-raiz dos "md ruins")
- **cache em disco** (`%TEMP%\tormin-cache\`): keysall_<t>.txt por auth,
  consensus.txt (validade checada), md_<hex>.txt por digesto — bootstrap
  instantâneo e tolerante a rate-limit, como o tor real usa estado em disco.
- URLs de batch: ≤ 20 digestos/GET (não 100) para caber no limite do httpd.
- Batch vem **ordenado por digest** e docs **concatenados sem separador**;
  fronteira canônica = início de linha "onion-key" (assert do tor).
- URL: `/tor/micro/d/<b64(32B sem '=')-…>` — **base64**, NÃO hex (prop261).

## Rede real — fatos medidos desta máquina (2026-11-16)
- Authorities dirport 80/443: **alcance OK mas com rate-limit por IP agressivo**:
  primeiro fetch do consensus 3.3MB em ~30-130s (throttle ~26-100KB/s por IP);
  fetches repetidos em minutos → **0 bytes / conexão morta** (anti-abuso).
  → bootstrap = sequencial com timeout 150s/auth + 2 rounds (sem paralelismo).
- Fallback dirs na ORPort (TLS+HTTP): **TCP OK 9001 mas handshake TLS silencia**
  (servidores mudos p/ ClientHello puro? tor exige link TLS negociado) —
  manter como tentativa secundária com timeout curto.
- **ORPorts de EXIT reais: ALCANÇADAS** (8/8 amostras: 9001/443/444-448 OK) —
  circuito 3-hop real é viável daqui.
- moria1:9231 instável (timeout); as outras 7 dir respondem.
- HTTP dir: enviar APENAS "GET + Host" (headers extras podem travar).

## Armadilhas corrigidas (por dia)
- assinaturas authority/consensus = **PKCS1 raw-digest SEM DigestInfo** (crypto.c
  tenta EVP e cai p/ RSA_private_decrypt+memcmp) — provado byte a byte.
- /tor/keys/all real devolve views PARCIAIS por mirror → UNION multi-auth (≥quórum).
- consensus real não tem linha `id` — ed25519/rsa digest via microdescritor.
- microdesc identified by SHA256 do DOC (com \n final) — mapeamento por hash.
- linhas de netdoc são fatias sem NUL — parsers NÃO podem usar *p==0.
- p accept 80,443,1024-65535: parse precisa aceitar \n como delimitador de item.
- canais mock: pompear (recv) canais SEMPRE, não só até OPEN (bug clássico).
- HTTP/1.0 sem Content-Length = close-delimited: esperar EOF de verdade.
- socks: timeout de POLL ≠ timeout de PROTOCOLO (greeting lia com 5ms → EOF falso).

## Pendências
- lt_live: primeira execução em andamento (job background).
- README/DESIGN com desvios; scripts/run_live.ps1; ctest -L live registrado.

# STATUS — 2026-11-15 (rodada 3, fim)

## Verde (ctest -L unit: 8/8)
- test_consensus: parse do consenso REAL (method 38, 9500 relays, flags por
  known-flags, digests b64, m-line sha256, p-policy ranges) + 8/8 assinaturas
  RSA-SHA256 validadas contra key-certs reais (validate dir-key-certification
  SHA1-raw incluído). fixtures: tests/fixtures/{consensus_live.txt,keys_all.txt}
- **DESCOBERTA CRÍTICA**: assinaturas RSA do protocolo Tor = PKCS1-v1.5 sobre o
  digest CRU, SEM DigestInfo ASN.1 (tor-gencert: RSA_private_encrypt(DIGEST_LEN)).
  EVP_DigestVerify falha p/ isso; rsa_p1_verify tenta DigestInfo e cai em
  RSA_public_decrypt+memcmp do digest. NUNCA "corrigir" só p/ EVP puro.
- dirhttp: GET plain p/ dirport 80/443/9231 — FUNCIONA desta máquina (7/8 auths OK).
- authcerts.c: 8 authorities hardcoded (auth_dirs.inc do tor 0.4.9.17: nick/ip/
  dirport/v3ident) + fallback list = tools/torsrc/tor-0.4.9.17/src/app/config/
  fallback_dirs.inc (306 entradas; portar p/ C quando necessário).
- consensus-method 38: r-line = name + digest-b64(20B RSA) + date + ip + orp + dirp;
  NÂO há linha 'id' no consensus — ed25519 vem do MICRODESCRIPTOR (id ed25519).

## Verde (ctest -L unit rodadas 2-3: 7 módulos)
- test_util/cell/cert/cryptp(=crypto)/ntor/circuit/channel
- Canal completo: TLS1.3 self-signed (P-256) → VERSIONS(3,4→4) → CERTS(tipos 4+5
  verificados: cadeia ed25519 + SHA256(TLS cert) == cert5.subject + identidade == esperado)
  → AUTH_CHALLENGE (método [00 03]; cliente NÃO autentica, conforme spec) → NETINFO → OPEN
  + troca de células RELAY/DESTROY nos dois sentidos (link4, CircID MSB=1 do cliente).
- Motor de cebola validado por loopback 1-hop e 3-hop (camadas Kf N..1, Kb por hop,
  digests rolantes Df/Db incremental-SHA1 com clone p/ não destruir estado em não-reconhecido).

## Corrigido no caminho (armadilhas! não re-regredir)
1. CERTS cell: N(1 byte) + por cert: Type(1)|Len(2) — NÃO (version1|count2). [spec negotiating-channels#CERTS-cells]
2. NETINFO: TIME(4)|ATYPE(1)|ALEN(1)|AVAL|NMYADDR(1)|[...]* — sem campos de porta (link≥3).
3. ntor v2 hdata cliente = NODEID(20)|B(32)|X(32); resposta = Y(32)|AUTH(32);
   KEY_SEED=HMAC_SHA256(key=t_key,msg=secret_input); keys=KDF(m_expand,92)= Df20|Db20|Kf16|Kb16|n20.
4. Relay NUNCA recriptogra na direção forward; no backward cifra com Kb próprio (sem mexer digest).
5. EXTEND2: handshake do novo hop é CLIENTE↔hopN (transportado pelo hop anterior), não hop-hop.
6. tm_md_final consome o ctx EVP — para rolling digests usar tm_md_digest_now (clone interno).
7. OpenSSL: peer cert DER vem do i2d (heap OpenSSL) → liberar com OPENSSL_free, NUNCA free()
   (corrompia o heap = travamento). OPENSSL_free é macro: incluir openssl/crypto.h no usuário.
8. SSL_write/read com socket não-bloqueante mapeiam WANT_* → AGAIN; try_flush tem guard.
9. MSVC: in_addr_t → INADDR_NONE; structs anônimas em protótipos não compilam.

## Pendente (nesta ordem)
A. dirhttp (HTTP GET plain p/ dirport) + authcerts (authorities hardcoded + /tor/keys/id*) +
   consensus (parse netdoc r/s/w/m/a + params + bandwidth-weights + verify ≥½ assinaturas
   RSA-SHA1 com DER de chaves-identidade + janela fresh-until) + microdesc (p/ ntor onion key B,
   id rsa1024→ID digest p/ CREATE2, p-policy, a IPv6) → fixture real salvo em tests/fixtures.
B. pathsel (guard/middle/exit por flags+bandwidth, subnet /16, sem repetir).
C. client circuits over channel: CREATE2 ntor → 3×EXTEND2 via relay cells → streams
   BEGIN/DATA/END/CONNECTED + janela SENDME (params G100/R10).
D. socks5 (CONNECT + RESOLVE F0/F1) + reactor select + main CLI (--fetch URL, --socks).
E. mock_relay.c/mock_dir.c (servidor in-proc: canal responder + processa CREATE2/EXTEND2/
   BEGIN; dir HTTP serve consenso assinado por authority RSA de teste gerada no test)
   → tests/integ/it_mocknet.c.
F. tests/live/lt_live.c: bootstrap + circuito 3 hops + GET ip público through Tor vs direto.
G. scripts/run_live.ps1; README com desvios.

## Fontes de verdade
Spec: the torspec clone (docs/torspec) ; working notes kept out-of-repo
Ferramentas: scripts\build.cmd ; tools\gen_headers.pl (headers OpenSSL .h.in)
Listas de authorities/fallbacks: usar IPs/ports dos dir-spec + fallback list do C tor
(via web quando implementar A; hardcoded array em src/authcerts.c).
