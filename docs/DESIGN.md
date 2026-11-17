# DESIGN — mapeamento espec ↔ implementação

## Módulos e cláusulas do espec

| Módulo | Cobre | Notas |
|---|---|---|
| `crypto.c` | primitives (INTRO/prop110/217/327): SHA1/256, HMAC, AES-128-ctr/ecb, X25519, ed25519 (seed-only), RSA PKCS1 (DigestInfo **e** raw-digest), HKDF-Expand via EVP_KDF | raw-digest: autoridades usam RSA_private_encrypt sobre digest cru — ver STATUS rodada 3 |
| `cell.c` | cell-spec: header 3B/5B (link 4), células ≤512, octet counters | |
| `cert.c` | cert-spec: EXTENSIONS tor cert 4/5; cadeia identity→signing→SHA256(TLS-DER) | |
| `ntor.c` | prop327 §ntor-v2: hdata Y/H, KEY_SEED=HMAC(t_key, D\|G\|X\|Y\|ID), KDF=HKDF-Expand 92B | |
| `relaymsg.c` | relay cells: 9B header + 20B digest + payload; digest rolante | |
| `circuit.c` | path-spec: camadas onion (Kf forward na ordem inversa ao empilhar), digests Df/Db incrementais (clone p/ check), relay-side recv_fwd/send_back | forward pass-through NÃO recriptogra; backward pass-through só cifra com Kb próprio |
| `channel.c` | link-spec: VERSIONS(2B circid!), CERTS, AUTH_CHALLENGE (cliente não responde), NETINFO; link 4: circid 4B MSB por direção; padding inativo tolerado | |
| `dirhttp.c` | directory-http: GET+Host HTTP/1.0; close-delimited; HTTPS p/ fallback | |
| `authcerts.c` | creating-key-certificates: 8 authorities hardcoded; validação certification SHA1-raw do prefixo até "dir-key-certification\n"; union de views parciais | |
| `consensus.c` | netdoc + dir-spec: r/s/w/p/m/v; known-flags dinâmico; assinatura = hash até "directory-signature " + espaço; sha256 raw | fixture real 9.5k relays verificado |
| `microdesc.c` | computing-microdescriptors: ntor-onion-key, id ed25519/rsa1024, p; digest=SHA256(doc) | |
| `pathsel.c` | guard-spec (flags Guard/Stable/V2Dir) + middle/exit por pesos W* simplificados (Bandwidth=), colisão /16 | |
| `bootstrap.c` | client-operation: keys→consensus→mds sob demanda | |
| `client.c` | circuit-built: CREATE2+EXTEND2 (LS 00/02/03), streams BEGIN/CONNECTED/DATA/END, RESOLVE/RESOLVED, janelas v0 (100↑/1000↓ SENDME) | |
| `socks.c` | control-spec §socks + extensões F0/F1 RESOLVE | |
| `mocknet_*` | harness: authority fake RSA, relays TLS+certs reais, dir HTTP, eco TCP | |

## Fluxo canônico implementado

```
bootstrap: GET /tor/keys/all (union) → GET /tor/status-vote/current/consensus-microdesc
           → verifica directory-signature (≥ quórum) → janela de validade
           → p/ cada hop candidato: GET /tor/micro/d/<digest-hex> (match por SHA256)
circuito:  TCP→TLS1.3→VERSIONS→CERTS(+ver cadeia vs md.ed)→AUTH_CHALLENGE→NETINFO
           CREATE2(ntor) → append hop1
           RELAY_EARLY EXTEND2 → hop2 via relay side do guard → CREATED2→EXTENDED2
           EXTEND2 hop3 idem  (guard/middle repassam pass-through, cifrando backward)
stream:    BEGIN(dest=hopN) → CONNECTED → DATA⇄ → END
```

## Decisões de projeto
1. **Um único canal guard-only por cliente**; extensão via EXTEND2 (nunca CREATE direto a hops não-guard) conforme guard-spec.
2. **Pump por select/poll manual** — sem threads no path de dados (exceto o fetch de diretório, que agora é sequencial).
3. **Confiança = criptografia de diretório**: TLS sem pinning é aceitável pois tudo que importa vem assinado (consenso→md→onion key/ed id).
4. mocknet exercita exatamente os mesmos módulos de wire do cliente real.
