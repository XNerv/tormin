# tormin — cliente Tor MVP em C puro

Implementação mínima do protocolo Tor (espec `D:\temp\torspec\spec`) a partir de
zero, com validação contra a rede real. Windows/MSVC + OpenSSL 3.2.3.

## Build & testes

```bat
scripts\build.cmd            :: VS env + cmake -G Ninja + build (MSVC x64 Debug)
ctest -L unit                :: 11 testes unitários (rápidos, sem rede)
ctest -L integ               :: it_mocknet — malha sintética localhost (1 teste)
scripts\run_live.ps1         :: lt_live — rede Tor real (pode demorar por rate-limit)
build\tormin.exe --help
```

Dependências: nenhuma além do toolchain VS (cl/cmake/ninja) e OpenSSL 3.2.3
(runtime + headers renderizados em `third_party/` — ver `tools/gen_headers.pl`).

## O que funciona (MVP)

- **Diretório**: bootstrap via authorities hardcoded (as 8 oficiais + lista de
  fallback dirs do tor 0.4.9.17); parse/verificação criptográfica do
  **consenso v3 microdesc** (todas assinaturas RSA; esquema *raw digest* PKCS1);
  key-certs com validação de `dir-key-certification` e digests; microdescritores
  identificados por SHA-256 do próprio documento; merge union de views parciais.
- **Canal**: TCP + TLS1.3 (sem verificação de cadeia — os documentos assinados
  são a âncora) → VERSIONS (link 3/4; **link4 com CircID 4B/MSB**) → CERTS
  (cadeia tipo 4+5: identity→signing→SHA256(cert TLS), identidade batida com a
  esperada) → AUTH_CHALLENGE (cliente **não** autentica: MUST NOT) → NETINFO.
- **Circuitos**: handshake **ntor (HTYPE 2)** e **ntor-v3 (HTYPE 3, SHA3/SHAKE,
  ID ed25519)** — método 38 não traz RSA nos microdescritores, então clientes
  modernos **sempre** usam ntor-v3; chaves de circuito em 92B
  (Df|Db|Kf|Kb|nonce); digest rolante incremental SHA-1; camadas onion Kf/Kb
  por hop com **contador AES-CTR rolante** por (hop,direção) — IV=0 só inicial
  (spec preliminaries); CREATE2 no guard + **EXTEND2** (LS ipv4+rsa+ed) nos
  hops 2-3; BEGIN/RESOLVE/RESOLVED no formato canônico da spec v3 atual;
  seleção guard/middle/exit por flags + política do exit (do microdescritor) +
  peso de bandwidth + colisão de /16 (isenção p/ loopback de teste); janelas
  SENDME (100 forward / 1000 backward).
- **Streams**: BEGIN (IP ou hostname resolvido no exit)/CONNECTED/DATA/END e
  RESOLVE/RESOLVED; servidor **SOCKS5** (CONNECT + extensão RESOLVE F0/F1
  `--socks`), `--fetch http://…` via circuito, `--resolve`.
- **Validação real — MVP PROVADO on-line (2026-11-17)**: `lt_live` baixa o
  consenso, monta circuito 3-hop na rede, faz `GET http://checkip.amazonaws.com/`
  pelo Tor vs. direto (IPs diferem → túnel provado; 3× exit=0). Também via
  SOCKS5 real: `tormin --socks 127.0.0.1:9150` +
  `curl --socks5-hostname 127.0.0.1:9150 http://checkip.amazonaws.com/`.

## Desvios conscientes do espec (escopo MVP)

| Área | Omissão | Justificativa |
|---|---|---|
| Handshake | ntor e ntor-v3 (sem CREATE_FAST) | v3 é o obrigatório no método 38 |
| Link | sem LinkAuth v2+/AUTHENTICATE | cliente MUST NOT autenticar p/ circuitos próprios |
| Celulas | sem padding de circuito/canal | prop281/282 opcionais |
| HS | v2/v3 não suportados | fora do escopo |
| Fluxo | congestion control (BBR) não; janelas v0/legado SENDME fixos | param-spec default |
| Vanguards | sem estado persistente de guardas | MVP single-circuit |
| PT/obfs, bridges | não | rede aberta |
| DoS cell, cell padding, RELAY_COMMAND_*/congestion | ignorados | opcionais no espec |
| DNS | via exit (BEGIN hostname / RESOLVE) — sem getaddrinfo local no path de dados | conforme spec |
| TLS | sem pinning de cadeia de dir; verificação = cert DER amarrado à cadeia CERTS | modelo do próprio Tor |
| HTTP dir | GET+Host, HTTP/1.0, sem gzip/zstd/pipeline | mínimo aceito |
| Consenso | exige ≥ metade das authorities conhecidas assinando; janela valid-after/until | conforme client-operation |
| Microdesc | cache em disco (\%TEMP%\tormin-cache) com validade de consenso | evita rate-limit das dirs |

## Estrutura

```
include/tormin/*.h   APIs por módulo (util crypto cell cert ntor circuit relaymsg
                     channel tls net dirhttp authcerts consensus microdesc pathsel
                     bootstrap client socks mocknet)
src/*.c              implementações (~5,5 mil linhas com mocknet)
tests/unit           8 executáveis, fixtures reais em tests/fixtures
tests/integ          it_mocknet (malha localhost completa)
tests/live           lt_live (rede real; SKIPPED explícito quando rate-limit)
tools/torsrc         tor-0.4.9.17 extraído p/ consulta de comportamento de ref.
tools/smoke          probes auxiliares (gen_headers, mkcons, rawprobe…)
docs/STATUS.md       diário técnico (armadilhas descobertas por rodada)
```

## Ameaças conhecidas deste MVP

- Sem verificação de cadeia TLS dos dir mirrors: MITM na rede de diretório só
  é tolerada porque todo material é assinado e verificado (consenso → mds →
  chaves dos relays) — mesma filosofia do Tor, com cache de authority trust-on-
  first-use implícito na lista hardcoded.
- Sem anti-correlation de guardas, sem estado em disco: cada execução escolhe
  caminhos novos (mais seguro p/ testes; não ideal p/ produção).
