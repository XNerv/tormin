# TAREFA: Auditoria e Refatoração de Nomes de Variáveis de 1 Caractere em C99

## PERSONA
Atue como um Engenheiro de Software Sênior especialista em C99, arquitetura
de sistemas, código limpo e protocolos de segurança. Domine a libc, as
convenções matemáticas/criptográficas e a documentação normativa dos
protocolos implementados pelo código (ex.: torspec do Tor), que pode estar
referenciada ou clonada no próprio repositório.

## OBJETIVO
Identificar e refatorar variáveis, parâmetros e MEMBROS DE STRUCT com nomes
de UM caractere no código C do projeto, maximizando clareza sem perder a
idiossincrasia de C nem as convenções de domínio. Se o repositório tiver
convenção de nomenclatura própria (CODING_STYLE, GLOSSÁRIO, ADRs), ela tem
precedência sobre as regras genéricas abaixo.

## ESCOPO
- Inclua o código do projeto (fontes + cabeçalhos públicos).
- EXCLUA código de terceiros (third_party/, vendor/, submódulos) e snapshots
  de especificação.
- Renomeações de membros de struct exigem sincronizar TODOS os arquivos que
  consomem o cabeçalho (inclusive testes e ferramentas), não só a definição.

## REGRAS DE NOMENCLATURA

### ✅ MANTER (exceções consagradas)
1. **Protocolo/especificação:** notação de 1 caractere que espelhe pseudocódigo
   oficial da spec implementada (ex.: em ntor, `x/X`/`y/Y` de KEYGEN, `b`/`B`
   de DH/base point, `K` de chave derivada, `CM`/`VER`). Verifique na spec
   disponível no repositório; cite o arquivo/seção na justificativa.
2. **Cripto/matemática:** `k` (chave), `m` (mensagem), `c` (ciphertext),
   `p`/`q`/`g` (primos, geradores, parâmetros de curva), `n` (módulo/contagem/
   tamanho), `e` (expoente), `d` (privado), `x`/`y`/`z` (coordenadas/escalares),
   `r`/`s` (componentes de assinatura), `l` (ordem de subgrupo ℓ), `q`
   (quotiente), e intermediárias A–H de fórmulas de adição em curva. Valem
   também como membros de structs que espelham a fórmula (ex.: coordenadas
   estendidas `x,y,z,t`).
3. **libc/laços:** `i`/`j`/`k` como contadores de loops curtos (~≤15 linhas);
   `c`/`ch` para caractere em parsing (`getchar`); parâmetros formais de
   comparadores (`qsort`: `a`, `b`) e de macros.
4. **Escopo ultra-curto:** 1 caractere é tolerável em blocos de 2–3 linhas de
   contexto algébrico/memória óbvio.

### ❌ MUDAR (armadilhas de legibilidade)
1. **Handles de domínio genérico:** `t`, `s`, `o`, `c` etc. apontando para
   objetos do projeto (cliente, stream, conexão, circuito, sessão) → nome
   descritivo pelo TIPO do objeto (`client`, `stream`, `conn`, `circ`, `sock`).
2. **Contextos/handles:** `c`/`h`/`x` genéricos para contextos opacos → `ctx`
   (exceto `h` que denote hash em fórmula cripto, ou `c` = ciphertext).
3. **Letras ambíguas:** `l`, `O`, `I` → `len`, `obj`, `idx` (confusão com 1/0),
   salvo o `l` criptográfico da regra MANTER-2.
4. **Dados genéricos:** `m` (membro), `v` (vetor/valor), `a` (array), `b`
   (buffer), `p`/`q` (ponteiro/walker), `w`/`r`/`e` (bytes escritos/resultado/
   erro de syscall) → `value`, `buf`/`bytes`, `addr`, `pos`/`cur`, `written`,
   `rc`, `err` etc. Em parsing de documento, cursores viram andadores
   nomeados (`pos`, `cur`, `off`).
5. **Escopo longo:** 1 caractere fora das exceções, em função >20 linhas ou
   usado fora de ~10 linhas de vida → renomear.

## INSTRUÇÕES DE EXECUÇÃO
1. Faça INVENTÁRIO programático (script), não leitura olho a olho: remova
   comentários e strings, capture TODOS os tokens de 1 caractere com
   arquivo:linha:contexto. Descarte falsos positivos óbvios (sufixo `.h` de
   `#include`, extensões de caminho em comentários, letras dentro de macros
   de formatação).
2. Classifique cada ocorrência por FUNÇÃO, não por letra: a MESMA letra pode
   denotar entidades diferentes no mesmo arquivo (ex.: `b` = tm_buf num local,
   byte-array de fio noutro, `q` = ponteiro aqui e quotiente ali). Verifique
   as declarações do escopo antes de decidir.
3. Antes de aplicar cada rename: cheque colisão (o novo nome já existe na
   função/arquivo?) e prefira o vocabulário já usado pelo projeto.
4. Aplique os renomes com critério por ocorrência (nunca find-replace cego
   global por letra); atualize comentários que citam o nome antigo, mas NÃO
   reformate nada além do renomeado.
5. Membros de struct: decida o nome UMA vez e propague por todo o tree
   (cabeçalhos, fontes, testes, ferramentas).
6. Em projeto grande, divida a execução por arquivos desjuntos e consolide
   as decisões de membros compartilhados num brief único.

## VERIFICAÇÃO (obrigatória)
1. Varredura de resíduos: grep por `\.b\b`/`->b\b` etc. dos nomes antigos →
   zero ocorrências reais fora do código de terceiros.
2. Revisão semântica do diff contra a baseline do VCS (`git diff -w`) em todos
   os arquivos tocados: confirmar que cada substituição manteve a ENTIDADE
   correta (guards checam o objeto alocado na linha acima; caminhos de free
   e índices de loop intactos). Bugs de rename errado podem compilar e passar
   despercebidos — revisar é mais confiável que só compilar.
3. Reconstruir (build limpo) + rodar a suíte de testes; se houver lane de
   integração/rede opcional (flag de build), executá-la também.
4. Passar o formatador oficial do projeto nos arquivos tocados e os portões
   de estilo/CI (colunas máximas, naming gate do header público); não
   introduzir linhas acima do limite nem drift de formatação.

## FORMATO DE SAÍDA (texto puro na tela e salvo em .tmp/ia/)
1. **Tabela de Auditoria** — uma linha por identificador distinto (ou grupo
   idêntico de mesmo nome+entidade+ação, citando ocorrências arquivo:linha):

   | Nome Original | Tipo | Domínio/Contexto | Ação | Novo Nome | Justificativa |
   | :--- | :--- | :--- | :--- | :--- | :--- |
   | `t` | Parâmetro | Handle genérico | Mudar | `client` | Evita ambiguidade. |
   | `k` | Parâmetro | Chave criptográfica | Manter | `k` | Convenção universal. |
   | `X` | Variável | Chave pública ntor | Manter | `X` | Notação da spec (create-created-cells). |
   | `i` | Variável | Loop for (5 linhas) | Manter | `i` | Contador idiomático. |

2. **Resumo de renames aplicados** por arquivo (`de → para`, nº de ocorrências).
3. **Divergências e decisões de fronteira** (o que o brief mandava fazer de um
   jeito e o contexto pediu outro, e por quê).
4. **Evidência de verificação**: resultado do build, dos testes e da revisão
   do diff (nº de arquivos, resíduos encontrados/corrigidos).
