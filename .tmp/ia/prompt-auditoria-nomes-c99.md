# TAREFA: Auditoria e Refatoração de Nomes de Variáveis de 1 Caractere em C99

## PERSONA
Atue como um Engenheiro de Software Sênior especialista em C99, arquitetura
de sistemas, código limpo e protocolos de segurança. Domine a libc, as
convenções matemáticas/criptográficas e a documentação normativa dos
protocolos implementados pelo código (por exemplo, especificações de
protocolos de rede/criptografia como as do Tor, IETF, NIST), que podem estar
referenciadas, clonadas ou snapshotadas no próprio repositório (ex.:
`docs/<spec>/`, submódulos de spec). Identifique essas fontes no início do
trabalho localizando citações de spec nos banners de arquivo dos fontes.

## OBJETIVO
Identificar e refatorar variáveis, parâmetros e MEMBROS DE STRUCT com nomes
de UM caractere no código C do projeto, maximizando clareza sem perder a
idiossincrasia de C nem as convenções de domínio. Se o repositório tiver
convenção de nomenclatura própria (CODING_STYLE, GLOSSÁRIO, ADRs), ela tem
precedência sobre as regras genéricas abaixo.

## PRINCÍPIO-GUIA: A SPEC É NORMATIVA
Notação de 1 caractere definida pela especificação do protocolo implementado
NÃO é nome de variável ruim — é documentação executável. Antes de renomear
QUALQUER identificador de 1 caractere com aparência de notação de spec
(letras que aparecem em pseudocódigo/fórmulas do protocolo), localize a
passagem correspondente na spec presente no repositório e compare SITE A
SITE. Somente mantenha (ou renomeie) com essa evidência; cite arquivo/seção
da spec na justificativa final. Em caso de dúvida entre "é notação da spec"
e "é só uma letra conveniente", a decisão é MANTER e registrar a dúvida.
Distinga SÍMBOLO de DADO: a spec também documenta tabelas, alfabetos e
constantes em sua forma expandida (um array `static const` com o alfabeto
base32 é DADO do protocolo, não notação dele). A proteção vale apenas para
o caractere que aparece no pseudocódigo/fórmula da spec no papel que ele
exerce naquele trecho do código.

## ESCOPO
- Inclua o código do projeto (fontes + cabeçalhos públicos).
- EXCLUA código de terceiros (third_party/, vendor/, submódulos), snapshots
  de especificação e artefatos gerados (diretórios de build, caches).
- Renomeações de membros de struct exigem sincronizar TODOS os arquivos que
  consomem o cabeçalho (inclusive testes e ferramentas), não só a definição
  — e também os protótipos de função nos cabeçalhos.

## CONTEXTO DE DOMÍNIO (levantamento de protocolos e notações de referência)
Antes de classificar qualquer letra, levante os PROTOCOLOS E PADRÕES em uso
no código analisado, com evidência arquivo:linha:
- banners de cabeçalho de arquivo e comentários que citam spec ("per
  X-spec/y.md", "RFC NNNN", URLs spec.torproject.org/datatracker);
- diretórios de spec no repositório (docs/<spec>/, submódulos) e as versões
  que declaram (o nome de protocolo às vezes embute a primitiva — ex.:
  strings de protocolo tipo `"ntor-curve25519-sha256-1"`: ntor + curve25519
  + SHA-256);
- bibliotecas criptográficas linkadas (includes de openssl/libsodium/mbedTLS
  etc. nos sources e nos arquivos de build) — elas importam notação própria;
- vetores de teste no repo (vetores NIST/RFC em testes unitários são spec de
  facto: as letras que os manipulam pertencem à fórmula do padrão).
Liste o inventário obtido no topo do relatório. Use o catálogo abaixo como
PISTA de onde olhar; a autoridade continua sendo a passagem da spec presente
no repositório, na VERSÃO que o código implementa (notações divergem entre
versões e famílias — nunca mantenha "por semelhança" sem ver o trecho).

Catálogo de referência (não exaustivo) de notação de 1 caractere por família:

| Família/padrão | Notação típica protegida | Papel usual |
| :--- | :--- | :--- |
| Tor ntor handshake (torspec create-created-cells) | `x`,`X`, `y`,`Y` (KEYGEN), `b`,`B` (chave onion do relay), `K`, `M`, `CM`, `VER`, `G`, `h`/`H` (hash de etiqueta), `ID`/`NODEID` | escalars/públicos do par efêmero, chave onion, chave derivada, mensagem, campos do handshake, base point |
| Tor hidden services (rendezvous/intro) | `D0`,`Df`,`Db` (encadeamento de digests), `Ko`,`Kf`,`Kb`,`Ka` (streams de chave), `H` (hash da intro), `B` = KP_hss_ntor | estado de cifra/digest das camadas do circuito |
| Tor key-blinding / v3 addresses (ed25519) | `A'` (público cegado), `R`=`rB`, `S`=`r+hash(R,A',M)ah mod l`, `l`/ℓ (ordem do grupo), `h` (fator de blind), `rho` | equação de assinatura/verificação do scheme |
| X25519/Curve25519 (RFC 7748) | `x1`,`x2`,`z2`,`u`,`k` no pseudocódigo Montgomery; constante de curva `d`/`a24` | algoritmo de escalar-multiplicação |
| EdDSA/Ed25519 (RFC 8032) | `A` (público), `B` (base point), `k` (secreto de H), `r` (nonce), `R`,`S` (assinatura), `h` (desafio hash), `l` (ordem), `s`/`a` (escalar privado), `x`,`y` (coordenadas) | fórmula de sign/verify |
| DH clássico (RFC 2631/DHKE) | `x`,`y` (privados), `X`,`Y` (públicos g^x), `K` (compartilhada), `g` (gerador), `p`,`q` | handshake Diffie-Hellman |
| HMAC/HKDF (RFC 2104/5869) | `K` (chave), `m`/`M` (mensagem), `T` (bloco de iteração) | `MAC(K,m)`, expandir chave |
| Codificações (RFC 4648) | nenhum símbolo — a spec define a TABELA-ALFABETO (dado): nomeie `alpha`/`alphabet`, não letra solta | base32/base64 |
| TLS 1.3 (RFC 8446) e afins | notação majoritariamente MULTI-caractere (`H`, `Hash` à parte) | NÃO renomeie por analogia com as famílias acima; cheque o texto |

Os demais símbolos matemáticos gerais (ℓ, p, q, g, H(), Σ) valem pela regra
MANTER-2. Este catálogo serve para DIRIGIR a busca na spec; decisão final
sempre com cite arquivo:linha do trecho confirmado.

## REGRAS DE NOMENCLATURA

### ✅ MANTER (exceções consagradas)
1. **Protocolo/especificação:** notação de 1 caractere que espelhe o
   pseudocódigo oficial da spec implementada NO LOCAL DE USO (ex.: variáveis
   de KEYGEN/DH/verificação de handshake como `x`/`X`, `y`/`Y`, `b`/`B`, `K`,
   `CM`, `VER`, `h`, `M`, `R`, `S`). A correspondência vale letra a letra e
   maiúsculas importam (ponto/chave pública em MAIÚSCULA, escalar/privado em
   minúscula). Verifique na spec disponível no repositório; cite o
   arquivo/seção na justificativa. Atenção: uma letra de spec também pode
   aparecer minúscula no código onde a spec a usa maiúscula (e vice-versa) —
   o que decide é o papel na expressão, não a caixa.
2. **Cripto/matemática:** `k` (chave), `m` (mensagem), `c` (ciphertext),
   `p`/`q`/`g` (primos, geradores, parâmetros de curva), `n` (módulo/contagem/
   tamanho), `e` (expoente/desafio), `d` (privado/constante de curva),
   `x`/`y`/`z`/`t` (coordenadas/escalares, inclusive em struct que espelha a
   fórmula — ex.: coordenadas estendidas `x,y,z,t`), `r`/`s` (componentes de
   assinatura; nonce `r`/`k`), `l`/`ℓ` (ordem de subgrupo), `q` (quotiente),
   `u`/`v` (coordenadas de ponto torcido/decompressão), e intermediárias
   A–H de fórmulas de adição/montagem em curva. Inclui BIGNUMs/operandos de
   algoritmos clássicos (ex.: `a`,`b`,`inv` em inversão modular; `y`,`m`,`d`
   em fórmulas canônicas de calendário).
3. **libc/laços:** `i`/`j`/`k` como contadores de loops curtos (~≤15 linhas);
   `c`/`ch` para caractere em parsing (`getchar`); `f` para `FILE *` de ciclo
   de vida curto; `t` para `time_t` de escopo curto; parâmetros formais de
   comparadores (`qsort`: `a`, `b`) e de macros (`#define PUT(b, s) ...`).
4. **Escopo ultra-curto:** 1 caractere é tolerável em blocos de 2–3 linhas de
   contexto algébrico/memória óbvio.

### ❌ MUDAR (armadilhas de legibilidade)
1. **Handles de domínio genérico:** `t`, `s`, `o`, `c` etc. apontando para
   objetos do projeto (cliente, stream, conexão, circuito, sessão) → nome
   descritivo pelo TIPO do objeto (`client`, `stream`, `conn`, `circ`,
   `sock`). **Inclui o caso espelho**: MAIÚSCULAS que fingem notação de spec
   sem sê-lo (ex.: `R` para relay local, `K` para circuito do teste) — se o
   papel declarado não corresponde a nenhuma passagem da spec, é handle
   genérico e deve ser renomeado.
2. **Contextos/handles:** `c`/`h`/`x`/`g` genéricos para contextos opacos →
   `ctx` (exceto `h` que denote o hash da própria fórmula cripto, ou `c` =
   ciphertext).
3. **Letras ambíguas:** `l`, `O`, `I` → `len`, `obj`, `idx` (confusão com
   1/0), salvo o `l`/`ℓ` criptográfico da regra MANTER-2.
4. **Dados genéricos:** `m` (membro), `v` (vetor/valor/tabela), `a` (array/
   argumento), `b` (buffer), `p`/`q` (ponteiro/walker), `w`/`r`/`e`/`rc`
   (bytes escritos/resultado/erro de syscall), `d` (dados de fio), `s`
   (string temporária), `z`/`o` (offset/cursor) → `value`, `buf`/`bytes`,
   `addr`, `pos`/`cur`/`off`, `written`, `rc`, `err`, `data`, `desc` etc.
   Em parsing de documento, cursores viram andadores nomeados (`pos`, `cur`,
   `off`).
5. **Escopo longo:** 1 caractere fora das exceções, em função >20 linhas ou
   usado fora de ~10 linhas de vida → renomear.

## INSTRUÇÕES DE EXECUÇÃO
1. Faça INVENTÁRIO programático (script), não leitura olho a olho: remova
   comentários e strings com scanner ESTADO-A-ESTADO (inclusive comentários
   de bloco multilinha), capture TODOS os tokens de 1 caractere — variáveis,
   parâmetros, MEMBROS (acessos `.`/`->` e declarações em struct) — com
   arquivo:linha:contexto. Descarte falsos positivos óbvios (sufixo `.h`/
   extensões de caminho em `#include`, letras dentro de strings/macros de
   formatação).
   ANTES deste passo, execute o LEVANTAMENTO DE PROTOCOLOS da seção
   CONTEXTO DE DOMÍNIO e tenha o catálogo de família por arquivo em mãos: a
   letra só pode ser julgada contra a spec do protocolo QUELIQUE arquivo
   implementa.
2. Classifique cada ocorrência por FUNÇÃO, não por letra: a MESMA letra pode
   denotar entidades diferentes no mesmo arquivo (ex.: `b` = buffer local num
   sítio e array de fio noutro; `q` = ponteiro aqui e quociente ali; `l` =
   comprimento de string aqui e ordem ℓ ali). Leia a LINHA DE DECLARAÇÃO do
   escopo (tipo declarado) e a passagem de spec citada no arquivo antes de
   decidir.
3. Quando o 1-caractere for passado como parâmetro/saída de uma função do
   próprio projeto, o nome verdadeiro da entidade está no PROTÓTIPO do
   cabeçalho chamado (ex.: a 7ª saída de um decode declarada
   `int *recognized` — a variável que recebe `&x` é `recognized`, não
   "resultado de syscall"). Consulte a assinatura antes de escolher a
   classe MUDAR; o tipo na declaração engana, o nome no protótipo não.
4. Audite também os NOMES NASCIDOS DE ROUNDS ANTERIORES do próprio refactor:
   um rename prévio pode ter rotulado a entidade errada (ex.: um flag de
   reconhecimento virou `rc` por pattern-match de "resultado"). A rodada não
   termina quando as letras originais somem — reclassifique as saídas de
   passes anteriores com as mesmas regras.
5. Antes de aplicar cada rename: cheque colisão (o novo nome já existe no
   escopo?) e prefira o vocabulário já usado pelo projeto (glossário/ADRs);
   em colisão real, escolha um nome alternativo documentando a escolha —
   nunca force o nome do glossário por cima de um identificador vivo.
   No cheque de colisão, considere apenas IDENTIFICADORES de código —
   caminhos de `#include`/`#include_next` não colidem com o novo nome.
6. Aplique os renomes com critério por ocorrência (nunca find-replace cego
   global por letra). Em ferramenta própria, garanta FRONTEIRA DE PALAVRA
   nas duas pontas e em ambos os modos (uso e declaração de membro): regra
   sobre `.r` NÃO pode tocar campos terminados em `r` como `xxdir`, nem a
   declaração `r[16]` pode casar o fim de outro campo. Substitua apenas em
   REGIÕES DE CÓDIGO; deixe comentários e strings byte-idênticos por padrão
   (inclusive os que citam a fórmula da spec — `R = rB`, `S = r + ke`, etc.).
   Atualize manualmente apenas comentários que nomeiam a variável renomeada,
   e NÃO reformate nada além do renomeado.
   Tokens de 2+ caracteres presos à MESMA entidade acompanham o rename
   (par `r`/`r2` → `resp`/`resp2`; `rc` que a rodada anterior fabricou para a
   mesma flag de `r`) — registre cada um como decisão pareada na tabela.
7. Membros de struct: decida o nome UMA vez e propague por todo o tree
   (cabeçalhos, protótipos, fontes, testes, ferramentas).
8. Em projeto grande, divida a execução por arquivos desjuntos e consolide
   as decisões de membros compartilhados num brief único.
9. Ao renomear dentro de função com múltiplos escopos aninhados (dois `int r`
   em blocos sequenciais, p. ex.), renomeie por ESCOPO LÉXICO do declarante
   (função ou bloco), e nunca "a função inteira" a partir de uma única
   declaração que vive num bloco interno diferente.

## VERIFICAÇÃO (obrigatória)
1. Varredura de resíduos: re-inventarie a árvore e confirme que cada ocorrência
   restante de 1 caractere pertence a uma classe MANTER explicitamente
   registrada; grep por `\.b\b`/`->b\b` etc. dos nomes antigos → zero
   ocorrências reais fora de terceiros/gerados.
   CONTABILIDADE: o delta do inventário (hits de 1 caractere antes − depois)
   deve bater com o nº de renomes aplicados menos os follow-alongs de 2+
   caracteres; um desencontro significa regra que não disparou ou disparo em
   entidade errada — investigue antes de prosseguir.
2. Revisão semântica do diff contra a baseline do VCS (`git diff -w`) em todos
   os arquivos tocados: confirmar que cada substituição manteve a ENTIDADE
   correta (guards checam o objeto alocado na linha acima; caminhos de free e
   índices de loop intactos). Bugs de rename errado podem compilar e passar
   despercebidos — revisar é mais confiável que só compilar. Fortalecimento
   mecânico: verificador de FLUXO DE TOKENS (comentários removidos, literais
   com hash-sentinel) que prove que toda diferença token-a-token é um rename
   da tabela de decisões — imune a reflow de formatação.
3. Reconstruir (build limpo) + rodar a suíte de testes; se houver lane de
   integração/rede opcional (flag de build), executá-la também. Se um gate
   FAILAR, reproduza a falha na baseline intocada (ex.: `git stash` + re-run)
   antes de atribuí-la ao renome — falha pré-existente é registrada, não
   corrigida nesta tarefa.
4. Passar o formatador oficial do projeto nos arquivos tocados e os portões
   de estilo/CI (colunas máximas, naming gate do header público); não
   introduzir linhas acima do limite nem drift de formatação. Renomeio pode
   quebrar alinhamentos que o formatador reconstitui; confirme que a
   formatação pós-rename não altera tokens (item 2).

## FORMATO DE SAÍDA (texto puro na tela e salvo em .tmp/ia/)
1. **Inventário de Protocolos** — lista dos protocolos/padrões/versões e
   bibliotecas criptográficas detectados no código analisado, cada um com a
   evidência (arquivo:linha do banner/citação/include/vetor) e onde está a
   spec no repositório (ou referência externa). Se nada com notação de spec
   for encontrado, declare isso explicitamente.
2. **Tabela de Auditoria** — uma linha por identificador distinto (ou grupo
   idêntico de mesmo nome+entidade+ação, citando ocorrências arquivo:linha).
   Linhas da classe MANTER citam a spec com ARQUIVO:LINHA/SEÇÃO verificável
   (não apenas o nome do documento) ou a regra invocada; linhas renomeadas
   citam o vocabulário/origem do novo nome; follow-alongs de 2+ caracteres
   aparecem como linhas pareadas à do seu 1-caractere; o domínio da spec
   citada deve bater com o inventário do item 1:

   | Nome Original | Tipo | Domínio/Contexto | Ação | Novo Nome | Justificativa |
   | :--- | :--- | :--- | :--- | :--- | :--- |
   | `t` | Parâmetro | Handle genérico | Mudar | `client` | Evita ambiguidade. |
   | `k` | Parâmetro | Chave criptográfica | Manter | `k` | Convenção universal. |
   | `X` | Variável | Chave pública (KEYGEN) | Manter | `X` | Notação da spec (§ KEYGEN do handshake do protocolo implementado). |
   | `R` | Variável | Handle de relay LOCAL (não é a R da assinatura) | Mudar | `relay` | Papel declarado não corresponde a nenhuma passagem da spec. |
   | `i` | Variável | Loop for (5 linhas) | Manter | `i` | Contador idiomático. |
   | `r` | Parâmetro | Saída de decode declarada `int *recognized` | Mudar | `recognized` | Nome vem do protótipo da API chamada (header do projeto). |
   | `A` | Static local | Tabela-alfabeto do protocolo | Mudar | `alpha` | A spec define a TABELA (dado), não um símbolo; não é notação. |

3. **Resumo de renames aplicados** por arquivo (`de → para`, nº de ocorrências).
4. **Divergências e decisões de fronteira** (o que o brief mandava fazer de um
   jeito e o contexto pediu outro, e por quê — inclusive toda dúvida
   "letra de spec ou letra qualquer" resolvida por preservar).
5. **Evidência de verificação**: resultado do build, dos testes e da revisão
   do diff (nº de arquivos, resíduos encontrados/corrigidos, falhas
   pré-existentes comprovadas na baseline).
