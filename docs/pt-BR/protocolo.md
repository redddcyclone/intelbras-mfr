# Protocolo proprietário: trailer de mensagens RX (MFR 3000 V)

[English](../en/protocol.md) · [Testes](testing.md)

## Escopo e origem da evidência

Análise **offline, somente leitura**, das capturas históricas `01_aplicativo.pcap` e `02_fechadura.pcap`, originalmente realizadas com a **MFR 3000 V** (`4UYLTLTE`) conectada ao MCA 1002. Dados decodificados após autenticação da camada NWK Zigbee e descriptografia da camada proprietária AES-256-CBC; o byte externo de sequência APS/ZDO não integra o texto claro abaixo. Nenhuma chave, PIN, credencial ou payload sensível é publicado neste documento.

- 2.899 quadros capturados; 1.217 quadros NWK protegidos autenticados (nenhuma falha MIC na amostra).
- 229 mensagens proprietárias recuperadas no perfil `0x0000`, cluster `0x0FA0`, endpoint 0.
- Contagens por **formato do texto claro**, não por opcode de operação (por exemplo, `0x39` é um tipo de mensagem dentro de RX05).

| Formato | Direção observada | Captura 01 | Captura 02 | Total | Bytes adicionais |
| --- | --- | ---: | ---: | ---: | --- |
| `0x05` (RX05) | Fechadura → hub | 67 | 66 | 133 | **9** |
| `0x23` (RX23) | Fechadura → hub | 34 | 34 | 68 | **9** |
| `0x04` (TX04) | Hub → fechadura | 20 | 4 | 24 | **0** |
| `0x24` (TX24) | Hub → fechadura | 2 | 2 | 4 | **0** |

**Limite da afirmação:** RX05 e RX23 foram os únicos formatos **recebidos da fechadura nessa amostra**. Não há RX04 nem outros formatos RX nas duas capturas. O decoder atual trata um possível `0x04` recebido sem trailer, mas isso não foi comprovado por estas capturas. Os dados não demonstram que outros formatos, firmwares ou modelos nunca usem trailer. O TX24 observado aqui é a mensagem enviada pelo hub, e não deve ser confundido com um possível heartbeat `0x24` recebido em outros modelos.

## Estrutura depois da descriptografia AES-CBC e remoção do PKCS#7

- **RX05:** `[05][comprimento BE16][tipo][aux][tamanho do corpo BE16][corpo][trailer de 9 B]`. O comprimento do corpo e o comprimento externo declarado não incluem o trailer.
- **RX23:** `[23][comprimento BE16][prefixo opaco de 5 B][campos TLV][trailer de 9 B]`. A extremidade da área declarada fica em `3 + comprimento BE16`; o trailer vem depois.
- **TX04:** `[04][comprimento BE16][tipo][aux][tamanho do corpo BE16][corpo]`, sem trailer.
- **TX24:** estrutura própria de sincronização de relógio, sem esse trailer.

O trailer está **dentro do texto claro proprietário descriptografado**, mas **fora do comprimento declarado**. Não é o padding PKCS#7 removido pelo AES, nem o MIC de segurança NWK Zigbee.

## Conteúdo dos nove bytes

Em **201/201** mensagens RX05/RX23, o trailer apresenta:

```text
XX 00 00 00 00 00 00 00 00
```

- O primeiro byte `XX` assumiu **113 valores distintos** no conjunto de RX.
- As outras **oito posições foram zero em todas as 201 amostras**.
- O comprimento constante **não** significa que os nove bytes sejam semanticamente descartáveis; a necessidade de validação pelo hub ainda é desconhecida.

### Comparação de mensagens com corpo idêntico

Foram identificadas **17** mensagens RX05 / tipo `0x39` / corpo `01`, com todo o cabeçalho e corpo iguais. Somente o primeiro byte do trailer diferiu:

| Primeiro byte | Ocorrências |
| --- | ---: |
| `4B` | 7 |
| `4A` | 4 |
| `53` | 2 |
| `5C` | 2 |
| `65` | 1 |
| `54` | 1 |

Assim, `XX` **não pode ser apenas uma função determinística do cabeçalho e corpo isolados**.

### Padrão aritmético, ainda não explicado

Para estudo, defina, com aritmética módulo 256:

```text
residual = (XX - soma_dos_bytes_do_cabecalho_e_corpo) & 0xFF
```

Nas **24 respostas RX05 diretamente associadas aos comandos do hub** nessas capturas, o residual, na ordem de ocorrência, foi `203, 204, ..., 226`, sem interrupção, atravessando as duas capturas. Em eventos espontâneos, também aparecem sequências crescentes curtas e reinícios. Isso **sugere** a contribuição de um contador ou estado interno, talvez combinada a uma soma aditiva. A expressão acima é uma **transformação exploratória dos dados**, não uma fórmula comprovada de geração/verificação de `XX`.

Hipóteses ainda abertas: checksum com contador, metadados de um protocolo interno do módulo ou informação de controle. Não foi demonstrado se o MCA 1002 lê, verifica ou simplesmente ignora o trailer. Um relatório anterior de firmware documenta uma função genérica de soma de bytes em `0x3005D8AC`, mas **não existe vínculo de fluxo de dados comprovado** entre ela e este trailer; não usá-la como prova do algoritmo.

## Implicações para implementação e compatibilidade

- O decoder da MFR 3000 V valida **o comprimento** de nove bytes em RX05/RX23, mas não usa nem valida o **conteúdo** do trailer. Não introduzir validação especulativa de `XX`.
- Não reutilizar automaticamente essa exigência em MFR 1001, MFR 7000 ou outros firmwares REXENSE; cada variante requer amostras de recepção e testes próprios.
- Não introduzir dumps do texto claro, chaves de rede ou credenciais nos logs para investigar esse campo.
- Para fechar a semântica, será necessário comparar mais sequências e/ou demonstrar por engenharia reversa o tratamento exato do campo no código do hub ou da fechadura.

**Estado:** estrutura, direção e variação confirmadas nestas duas capturas; algoritmo e propósito do primeiro byte **não determinados**.
