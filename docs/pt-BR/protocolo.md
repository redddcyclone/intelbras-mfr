# Protocolo técnico Intelbras MFR

[English](../en/protocol.md) · [Testes](testing.md) · [Segurança](security.md)

Referência de engenharia reversa para manutenção do converter e da extensão. A referência homologada é MFR 3000 V (`4UYLTLTE`, REXENSE, firmware 1.0.0). Não é especificação oficial da Intelbras. Os dados de outros modelos são experimentais; compatibilidade de um opcode não garante compatibilidade de todos os comandos.

**Como ler a evidência:** as contagens abaixo foram reextraídas em 03/12/2026 das duas capturas históricas disponíveis (`01_aplicativo.pcap`, `02_fechadura.pcap`), autenticando a camada NWK e analisando o texto claro proprietário. Zero ocorrências nessas duas capturas não significa ausência de suporte: o catálogo inclui também comportamentos implementados e homologados posteriormente. A referência de implementação é [codec.mjs](../../zigbee2mqtt/external_extensions/intelbras_mfr/codec.mjs), [main.mjs](../../zigbee2mqtt/external_extensions/intelbras_mfr/main.mjs) e [converter](../../zigbee2mqtt/external_converters/intelbras_mfr.mjs) na revisão `a4e513b1a15bdc80417eead8b38db97819284608`. Os demais PCAPs do acervo histórico não foram reabertos nesta revisão; este é um catálogo evolutivo, não um inventário exaustivo de todo o tráfego já capturado.

## 1. Como ler uma mensagem Zigbee

Pense nas camadas como envelopes: primeiro a rede entrega a mensagem ao equipamento; depois o endpoint identifica a interface, o cluster identifica a família de mensagens, e o conteúdo proprietário informa o evento ou comando.

```text
Rede Zigbee (NWK)
  └─ APS: profile + endpoints + cluster
       └─ Payload (conteúdo da mensagem)
            └─ formato proprietário → tipo/DP → valor
```

| Termo | Significado |
| --- | --- |
| IEEE / EUI-64 | Identificador de 64 bits do equipamento; distinto do endereço curto de rede. |
| NWK | Camada de rede Zigbee; endereço curto pode mudar ao reconectar. |
| APS | Camada que entrega dados entre aplicações Zigbee. |
| Endpoint (EP) | Interface lógica do equipamento; EP0 é reservado a ZDO, EP1 é a interface normal da fechadura. |
| Profile ID | Família de interface: `0x0000` é ZDO, `0x0104` é Home Automation. |
| Cluster | Identifica um serviço/conjunto de mensagens. Ex.: bateria `0x0001`, proprietário `0x0FA0` (4000 em decimal). |
| ZCL | Zigbee Cluster Library, define comandos e atributos padronizados. |
| ZDO | Zigbee Device Object, usado para gerenciamento; a MFR também usa seu endpoint reservado de forma proprietária. |
| RX / TX | Direções vistas pelo coordenador: RX recebe da fechadura, TX envia à fechadura. |
| Formato | Primeiro byte do conteúdo proprietário depois de retirar a sequência e descriptografar, quando aplicável. Ex.: RX05 significa formato 0x05 recebido. |
| Opcode / tipo | Código de operação ou de resposta dentro dos formatos 04/05. |
| DP (data point) | Nome adotado neste projeto para o identificador de um campo TLV do RX23; não implica protocolo Tuya. |
| TLV | Type-Length-Value (tipo, comprimento e valor); aqui também existe o byte auxiliar. |
| Aux | Campo auxiliar; alguns valores são conhecidos por associação, significado geral não determinado. |
| BE16 / BE32 | Inteiro de 2 / 4 bytes em big endian (byte mais significativo primeiro). |
| ACK / confirmação | Pode indicar transporte, aceitação pela aplicação ou resultado físico; não são equivalentes. |

**Exemplo:** `RX23 / DP08` significa mensagem da fechadura no cluster proprietário, formato 0x23, campo DP 0x08. O valor `01` desse campo indica mecanismo destravado. Não confundir DP08 com cluster 0x0008 ou opcode 0x08 de ZCL.

## 2. Interfaces e clusters

| Tráfego | Profile | Cluster | Endpoints |
| --- | --- | --- | --- |
| Proprietário | `0x0000` | `0x0FA0` | EP0 → EP0 |
| Default Response ZCL usado pelo transporte | `0x0104` | `0x0FA0` | EP1 do coordenador → EP0 da fechadura |
| Telemetria ZCL padrão | `0x0104` | Vários (abaixo) | EP1 → EP1 |

O uso de EP0 é a razão de o converter comum não bastar: a extensão precisa de APIs privadas do herdsman. O Default Response (ZCL comando `0x0B`) é uma mensagem de transporte separada, não uma resposta RX05 nem autorização de acesso. Nas duas capturas há 229 mensagens proprietárias EP0 → EP0 e mais 202 mensagens APS no cluster 0x0FA0 sob profile 0x0104, EP1 → EP0. Os clusters padrão abaixo são referência de descoberta/telemetria; nem todos tiveram sua operação funcional homologada em todos os modelos.

| Cluster | Nome ZCL | Uso |
| --- | --- | --- |
| `0x0000` | genBasic | Identificação do equipamento, modelo, fabricante e firmware. |
| `0x0001` | genPowerCfg | Atributo `0x0021`: bateria em unidades de 0,5%; dividir por 2. Implementado. |
| `0x0003` | genIdentify | Identificação Zigbee; não é um comando proprietário da MFR. |
| `0x0009` | genAlarms | Cluster padrão de alarmes; não confundir com tipo RX05 `0x09`. |
| `0x0019` | genOta | Consulta de imagem OTA observada; atualização da fechadura não homologada. |
| `0x0020` | genPollCtrl | Controle de polling/check-in de dispositivo a bateria; não confundir com heartbeat proprietário. |
| `0x0101` | closuresDoorLock | Interface ZCL padrão; não constitui a interface proprietária de controle validada. |
| `0x0B05` | haDiagnostic | Atributo `0x011D`: lastMessageRssi (inteiro com sinal, dBm, medido pela fechadura). Implementado. |

A auditoria histórica `MFR3000V_v50_33_AUDITORIA_ZCL_PADRAO.md` registrou relatórios de bateria e RSSI, além de consultas OTA, no acervo mais amplo. O RSSI da fechadura não é o LQI medido pelo coordenador.

## 3. Formatos proprietários

O encapsulamento da MFR 3000 V usa sequência externa seguida de conteúdo AES-256-CBC com padding PKCS#7, além da proteção Zigbee. CBC com padding válido não é autenticação de aplicação. As tabelas descrevem semântica para diagnóstico, não vetores de transmissão.

| Formato | Direção observada | Função |
| --- | --- | --- |
| TX04 | Coordenador → fechadura | Solicitações tipadas (opcode). |
| RX05 | Fechadura → coordenador | Respostas e estados/alertas tipados. |
| RX23 | Fechadura → coordenador | Notificações TLV e observação do relógio. |
| TX24 | Coordenador → fechadura | Sincronização do relógio. |
| RX04 | Não observado nas duas capturas | Decoder possui ramo sem trailer; sem evidência nessa amostra. |
| RX24 | Não observado na MFR 3000 V nessa amostra | Heartbeat sem corpo relatado na MFR 7000. |

O formato 04/05 contém um opcode, byte aux, comprimento e corpo. O formato 23 contém um prefixo de 5 bytes e um ou mais campos TLV (`DP + aux + tamanho BE16 + valor`). No prefixo RX23, o código atual reconhece o campo do relógio quando o primeiro byte do prefixo é zero e o valor BE32 está na faixa de datas suportada. Isso não comprova pedido de sincronização. A descrição detalhada do trailer aparece na seção histórica ao final.

## 4. RX05: catálogo de respostas e estados

Contagem de frames nas duas capturas; comprimentos em bytes. Aux indica o valor observado ou exigido pelo decoder, não um mapa geral desse campo.

| Tipo | Aux | Corpo (B) | PCAPs (n) | Interpretação |
| --- | --- | --- | --- | --- |
| `0x09` | `0x04`* | 1 | 2 | Alerta. `00`: falhas consecutivas de digital; `01`: PIN; `04`: lingueta bloqueada; `07`: possível violação. Outros valores não classificados. |
| `0x0A` | `0x02` | 4 | 34 | Bateria em percentual inteiro (0–100), não em meios percentuais. Amostra: 80%. |
| `0x18` | `0x00` | 7 | 4 | Resposta de criação de senha temporária. |
| `0x19` | `0x00` | 7 | 4 | Resposta de exclusão de senha temporária. |
| `0x1A` | `0x00` | 7 | 0 | Resposta de edição de senha temporária programada; implementada posteriormente. |
| `0x2F` | `0x04` | 1 | 34 | Mecanismo: `00` destravado, `01` travado, `02` anormal/bloqueado. `02` sozinho não identifica a causa. |
| `0x31` | `0x00` | 3 | 9 | Resposta ao controle remoto; status `00` indica aceitação pela fechadura, não movimento confirmado. Outros status não são sucesso. |
| `0x36` | `0x00` | 9 | 6 | Retorno do processo de cadastro de credencial (início, leituras, conclusão, falha ou cancelamento). |
| `0x37` | `0x00` | 9 | 0 | Resposta de exclusão individual de credencial; confirmada apenas quando correlacionada à operação. |
| `0x39` | `0x01` | 1 | 34 | Correlacionado a DP08: `00` travado, `01` destravado. Finalidade exata desconhecida; não é fonte independente de estado na integração. |
| `0xCD` | `0x00` | 17 | 1 | Resposta de criação de perfil de usuário; status `00` e eco correspondente. |
| `0xCE` | `0x00` | 17 | 0 | Resposta de alteração da política de acesso; status `00` e eco correspondente. |
| `0xCF` | `0x00` | 3 | 1 | Resposta de exclusão de usuário; status `00` e identidade correlacionada. |
| `0xD3` | `0x04` | 1 | 4 | Volume reportado, inteiro de 0 a 5. Zero é um valor válido. |

* O aux `04` foi observado para RX05/09 e exigido para os alertas de obstrução e possível violação. O decoder das falhas consecutivas não exige esse aux. Os valores `00`/ `01` correspondem a cinco falhas consecutivas no comportamento testado da MFR 3000 V; o limiar em outros modelos não está confirmado. Não confundir estado `2F=02` com alerta `09=04` ou `09=07`.

**Status de operação (não confundir com estado do mecanismo):**

- RX05/36: `00` início, `FC` leitura, `FD` falha/expiração, `FE` cancelamento, `FF` conclusão. Sucesso exige sessão, método, ID e demais campos coerentes; `FF` isolado é insuficiente. O progresso inicial indica leituras esperadas, não concluídas (5 digitais / 2 leituras de PIN na referência).
- RX05/37: `FF` com identidade correlacionada confirma exclusão individual; outros resultados não são sucesso.
- RX05/18,19,1A: status `01` indica sucesso reportado, exigindo correlação com a referência e credencial. Outros valores não são classificados genericamente.
- RX05/CD,CE,CF: status `00` positivo, com identidade correspondente e eco do perfil quando aplicável.
- RX05/31: status `00` aceito; o histórico de acesso remoto e o estado físico exigem evidência adicional.

## 5. RX23: catálogo de data points

Contagem de campos TLV, não de frames. Aux `—` significa não observado nessas duas capturas ou não estabelecido aqui, não valor zero.

| DP | Aux observado | Valor (B) | PCAPs (n) | Interpretação |
| --- | --- | --- | --- | --- |
| `0x01` | `0x02` | 4 | 7 | Acesso por digital. Referência de credencial nos 16 bits baixos; bits altos não interpretados. |
| `0x02` | — | 4 | 0 | Acesso por PIN pessoal; referência de credencial nos 16 bits baixos, homologado em testes posteriores. |
| `0x03` | `0x02` | 4 | 2 | Acesso por PIN temporário. O evento não distingue uso único de programado. |
| `0x05` | — | — | 0 | RFID na MFR 7000 segundo relato comunitário. Não observado na MFR 3000 V. |
| `0x07` | `0x02` | 4 | 2 | Abertura por dentro. Não atribuir pessoa ou credencial. |
| `0x08` | `0x01` | 1 | 34 | Posição do mecanismo: `00` travado, `01` destravado (polaridade oposta ao RX05/2F). |
| `0x16` | `0x01` | 1 | 6 | Notificação auxiliar observada; significado exato não determinado, não confirma operação por si só. |
| `0x29` | `0x02` | 4 | 6 | Evento de abertura remota; não identifica a conta ou pessoa por si só. |
| `0xD5` | — | 4 | 0 | Acesso por senha de administrador (primeiro byte do valor `01`); não representa usuário comum. |
| `0xD6` | `0x00` | 7 | 11 | Mudança de cadastro. Categoria: `00` PIN pessoal, `02` digital, `03` temporária, `06` usuário; ação: `00` adição, `01` remoção, `03` edição. Referência D6 não é necessariamente ID da credencial. |

**Identidades:** perfil de usuário, ID de credencial (escopado por método), referência de senha temporária e referência D6 não são sinônimos. Um acesso reconhecido por método ainda pode ter pessoa desconhecida. Não publicar os valores privados. O relógio e o estado do mecanismo tampouco identificam uma pessoa.

## 6. Catálogo de comandos TX implementados

Lista funcional dos comandos presentes no codec atual. Não inclui payloads de acionamento, segredos nem instruções para contornar a autorização. Zero em PCAPs indica comando validado ou implementado fora dessa amostra, não ausência de suporte.

| Formato / opcode | PCAPs (n) | Operação | Evidência esperada |
| --- | --- | --- | --- |
| `0x04` / `0x18` | 4 | Criar senha temporária | RX05/18 + correlação; D6 auxilia |
| `0x04` / `0x19` | 4 | Excluir senha temporária | RX05/19 + correlação |
| `0x04` / `0x1A` | 0 | Editar senha temporária programada | RX05/1A + correlação |
| `0x04` / `0x31` | 9 | Controle remoto de posição | RX05/31 e posição física reportada |
| `0x04` / `0x36` | 1 | Iniciar/cancelar cadastro de digital ou PIN | RX05/36 e sessão correlacionada |
| `0x04` / `0x37` | 0 | Excluir credencial individual | RX05/37 correlacionado |
| `0x04` / `0xCD` | 1 | Criar perfil de usuário | RX05/CD + eco exato |
| `0x04` / `0xCE` | 0 | Alterar validade/rotina de acesso | RX05/CE + eco exato |
| `0x04` / `0xCF` | 1 | Excluir perfil de usuário | RX05/CF correlacionado |
| `0x04` / `0xD3` | 4 | Ajustar volume (0–5) | RX05/D3 com valor reportado |
| `0x24` | 4 | Sincronizar relógio | Sem ACK de aplicação identificado; verificar RX23 posterior |

**Confirmação:** distinguir envio aceito pelo adaptador, entrega APS, retorno da aplicação e posição física. O serviço de sincronização do relógio usa a zona horária da instalação; o RX23 posterior permite medir desvio, mas não é ACK inequívoco de TX24. Não existe sincronização periódica homologada por iniciativa da fechadura. Consultas de estado não devem ser inferidas de uma operação de escrita. Importação integral de usuários/credenciais existentes ainda não foi descoberta.

## 7. Variantes de modelo e transporte

| Modelo | Zigbee modelID | Evidência |
| --- | --- | --- |
| MFR 3000 V | `4UYLTLTE` | Referência física. AES-CBC RX/TX, trailer RX05/RX23 de 9 B; ZStack homologado. |
| MFR 1001 | `gfj5esbz` | RX AES-CBC com RX05/RX23 sem trailer segundo testes comunitários; tratamento na branch experimental. Escritas ainda não homologadas. Mensagens curtas periódicas: hipótese de heartbeat, não confirmado. |
| MFR 4000 | `w1ulysrx` | Identificação conhecida; protocolo ainda não homologado. |
| MFR 7000 | `LC0001` | Relato de 20 frames RX em texto claro proprietário, comprimentos consistentes, RX24 vazio a cada ~5 min e DP05 RFID. TX desconhecido. |

A recepção Ember é experimental; relato da MFR 7000 em ZBDongle-E (EmberZNet 7.4.4/EZSP 13) indica necessidade de bit `0x0002` em `APPLICATION_ZDO_FLAGS` nesse ambiente. O relato não valida a alteração para todos os coordenadores. Não ativar fallback automático de encapsulamento, não generalizar o trailer e não considerar recepção prova de escrita.

Fontes comunitárias: [issue MFR 1001](https://github.com/redddcyclone/intelbras-mfr/issues/2), [branch experimental MFR 1001](https://github.com/redddcyclone/intelbras-mfr/tree/experimental/mfr1001), [relato MFR 7000 no Zigbee2MQTT](https://github.com/Koenkk/zigbee2mqtt/issues/31012#issuecomment-7357476825).

## 8. Pendências e limites

- Semântica do aux, DP16, finalidade específica de RX05/39, bits altos das referências de acesso e primeiro byte do trailer.
- Estados de falha não catalogados, leitura integral de usuários existentes e comportamento do RTC em longos períodos.
- Compatibilidade de TX nos outros modelos, diferenças de alertas e heartbeat; backend Ember em hardware.
- Consolidar o restante do acervo privado quando disponível. Não presumir que mensagens não vistas sejam inexistentes; manter evidências sanitizadas e testes de regressão separados.

## 9. Registro histórico: trailer RX de nove bytes

### Escopo e origem da evidência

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

### Estrutura depois da descriptografia AES-CBC e remoção do PKCS#7

- **RX05:** `[05][comprimento BE16][tipo][aux][tamanho do corpo BE16][corpo][trailer de 9 B]`. O comprimento do corpo e o comprimento externo declarado não incluem o trailer.
- **RX23:** `[23][comprimento BE16][prefixo de 5 B (parcialmente interpretado; ver seção 3)][campos TLV][trailer de 9 B]`. A extremidade da área declarada fica em `3 + comprimento BE16`; o trailer vem depois.
- **TX04:** `[04][comprimento BE16][tipo][aux][tamanho do corpo BE16][corpo]`, sem trailer.
- **TX24:** estrutura própria de sincronização de relógio, sem esse trailer.

O trailer está **dentro do texto claro proprietário descriptografado**, mas **fora do comprimento declarado**. Não é o padding PKCS#7 removido pelo AES, nem o MIC de segurança NWK Zigbee.

### Conteúdo dos nove bytes

Em **201/201** mensagens RX05/RX23, o trailer apresenta:

```text
XX 00 00 00 00 00 00 00 00
```

- O primeiro byte `XX` assumiu **113 valores distintos** no conjunto de RX.
- As outras **oito posições foram zero em todas as 201 amostras**.
- O comprimento constante **não** significa que os nove bytes sejam semanticamente descartáveis; a necessidade de validação pelo hub ainda é desconhecida.

#### Comparação de mensagens com corpo idêntico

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

#### Padrão aritmético, ainda não explicado

Para estudo, defina, com aritmética módulo 256:

```text
residual = (XX - soma_dos_bytes_do_cabecalho_e_corpo) & 0xFF
```

Nas **24 respostas RX05 diretamente associadas aos comandos do hub** nessas capturas, o residual, na ordem de ocorrência, foi `203, 204, ..., 226`, sem interrupção, atravessando as duas capturas. Em eventos espontâneos, também aparecem sequências crescentes curtas e reinícios. Isso **sugere** a contribuição de um contador ou estado interno, talvez combinada a uma soma aditiva. A expressão acima é uma **transformação exploratória dos dados**, não uma fórmula comprovada de geração/verificação de `XX`.

Hipóteses ainda abertas: checksum com contador, metadados de um protocolo interno do módulo ou informação de controle. Não foi demonstrado se o MCA 1002 lê, verifica ou simplesmente ignora o trailer. Um relatório anterior de firmware documenta uma função genérica de soma de bytes em `0x3005D8AC`, mas **não existe vínculo de fluxo de dados comprovado** entre ela e este trailer; não usá-la como prova do algoritmo.

### Implicações para implementação e compatibilidade

- O decoder da MFR 3000 V valida **o comprimento** de nove bytes em RX05/RX23, mas não usa nem valida o **conteúdo** do trailer. Não introduzir validação especulativa de `XX`.
- Não reutilizar automaticamente essa exigência em MFR 1001, MFR 7000 ou outros firmwares REXENSE; cada variante requer amostras de recepção e testes próprios.
- Não introduzir dumps do texto claro, chaves de rede ou credenciais nos logs para investigar esse campo.
- Para fechar a semântica, será necessário comparar mais sequências e/ou demonstrar por engenharia reversa o tratamento exato do campo no código do hub ou da fechadura.

**Estado:** estrutura, direção e variação confirmadas nestas duas capturas; algoritmo e propósito do primeiro byte **não determinados**.
