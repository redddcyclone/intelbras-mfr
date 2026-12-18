# MFR 1001 — Fase 3 ampliada (issue #2)

Branch experimental exclusiva. O firmware 1.1.0 confirmou fisicamente volume 0–3, telemetria e ajuste manual do RTC. Após esse ajuste o desvio UTC foi −7 s, comparado a +10.793 s na interpretação como epoch local. A fase atual interpreta RX23 como UTC, publica diagnóstico de relógio compatível com HA e testa as demais formas de aplicação da MFR 7000 **encapsuladas no transporte específico da MFR 1001**. Compatibilidade dessas operações ainda não foi validada em hardware. Não é a implementação da MFR 7000 inteira.

## Preparação

- Faça backup. Realize os testes em fechadura própria, com porta aberta e acesso físico alternativo, de preferência em uma unidade de teste. Não faça reset nem repareamento. Não teste em fechadura cuja autorização remota de produção não pode ser alterada.
- Atualize apenas o pacote Zigbee2MQTT (conversor e extensão completa, incluindo módulos), reinicie Z2M e mantenha a transmissão da integração HA desabilitada.
- Restrinja o acesso ao broker a usuários de confiança. Use apenas MQTT fresco (retain:false, qos:0). Não compartilhe PINs, chaves, conteúdo bruto do broker ou log debug integral. O PIN temporário abaixo é escolhido pelo proprietário exclusivamente para o teste: mensagens MQTT e logs de terceiros podem registrá-lo. Nunca utilize credenciais de produção.
- Aguarde 45 s entre transmissões, exceto CANCEL_PIN (pode ser enviado durante o cadastro iniciado, até 120 s). Entre etapas confirme a resposta candidata e o resultado físico. Não repita falhas automaticamente. Uma aceitação local ou uma confirmação EP1 não comprova entrega EP0 ou sucesso físico.
- Faça uma abertura por PIN para obter observação UTC recente e dentro de 60 s de desvio. O relógio deve estar sincronizado antes de registrar autorização remota ou PIN temporário. A observação expira em 10 min.
- As sessões são voláteis (45 min), vinculadas ao único modelo/IEEE/NWK selecionado; desabilitar a opção impede TX. Uma reinicialização perde os registros locais do experimento, não apaga credenciais na fechadura. Verifique a limpeza física antes de reiniciar, encerrar ou abrir outra sessão.

## 1. Relógio e volume

Primeiro habilite *Experimental clock probe* e, antes de qualquer ajuste manual, arme uma resposta única:

```yaml
action: mqtt.publish
data:
  topic: zigbee2mqtt/Porta da Sala/set
  payload: '{"mfr1001_clock_probe":"next_request:America/Sao_Paulo"}'
  retain: false
  qos: 0
```

Substitua nome e base topic da instalação e confirme o fuso. Aguarde até 10 minutos. Se a solicitação RX24 não aparecer, registre como inconclusiva, cancele com `{"mfr1001_clock_probe":"cancel"}` e não provoque reset. Se a hora estiver incorreta e bloquear ensaios dependentes do RTC, use `{"mfr1001_clock_probe":"manual:America/Sao_Paulo"}` uma única vez após o cancelamento, aguarde 45 s e abra por PIN. Desabilite essa opção após testar.

Habilite *MFR 1001 volume control*. Altere o volume em Exposes, confirme fisicamente, espere 45 s e restaure o nível habitual. Mantenha o probe de volume anterior desligado.

## 2. Comandos experimentais

Habilite **Experimental MFR 7000 compatibility**. O comando usa um objeto no tópico set do dispositivo, por exemplo:

```yaml
action: mqtt.publish
data:
  topic: zigbee2mqtt/Porta da Sala/set
  payload: '{"mfr1001_compatibility_trial":{"action":"BEGIN","confirm":"OWNER_PRESENT_TEST_ONLY"}}'
  retain: false
  qos: 0
```

Nos demais passos, substitua apenas o objeto interno do payload (as tabelas mostram **o objeto interno**, não o payload inteiro).

### 2A. Autorização e controle remotos

Execute somente se tiver certeza de que a autorização de teste pode ser criada sem comprometer a configuração remota de produção. A forma experimental pode ocupar/substituir um registro de autorização existente em firmware ainda desconhecido. Se não for possível confirmar isso, pule este bloco. A autorização de teste usa material aleatório local e duração de 30 min; não há alternativa com segredo fixo ou tentativa sem autorização.

| Objeto | Resultado a observar |
|---|---|
| `{"action":"REGISTER_REMOTE","confirm":"OWNER_VERIFIED_REMOTE_TEST_ALLOWED"}` | `registration_reply_observed` (não basta transport_accepted) |
| `{"action":"LOCK"}` | movimento real e `remote_reply_observed` |
| `{"action":"UNLOCK"}` | movimento real e `remote_reply_observed` |

Não envie o próximo controle se houver recusa, erro ou resultado físico inesperado. Nenhuma escrita é repetida automaticamente. Aguarde expiração da autorização e verifique a configuração oficial antes de voltar à operação normal.

### 2B. PIN pessoal

Escolha um grupo livre **confirmado pelo proprietário**, entre 1 e 998; não presuma o limite de capacidade da MFR 1001 nem use um grupo ocupado. Se não conseguir confirmar o grupo, teste somente em unidade de bancada sem credenciais de produção. O número 17 é exemplo, não uma indicação de que está livre.

1. `{"action":"START_PIN","group":17,"confirm":"OWNER_VERIFIED_UNUSED_TEST_GROUP"}` — confirme entrada no modo de cadastro.
2. `{"action":"CANCEL_PIN"}` — cancele via MQTT, sem esperar o cooldown de 45 s, durante o cadastro, até 120 s após o início. Observe o retorno e a saída do modo.
3. Após 45 s, repita START_PIN para testar o cancelamento **pela fechadura**. Observe se chega a mensagem terminal. Se não houver conclusão detectada, confirme fisicamente que o cadastro terminou e encerre a sessão com END; não force outro cadastro.
4. Após 45 s, repita START_PIN, conclua normalmente com um PIN descartável no teclado e aguarde `test_pin_observed`. A extensão apenas guarda a referência candidata em memória, com correlação de início/fim.
5. Use o PIN criado para abrir a fechadura. Depois, envie `{"action":"DELETE_PIN","confirm":"OWNER_VERIFIED_DISPOSABLE_PIN"}`. Não fornece IDs; somente o PIN recém-observado pode ser alvo. Confirme a exclusão pela própria fechadura. Caso a resposta esteja ausente ou seja recusa, faça a limpeza por procedimento oficial, não repita.

### 2C. Senhas temporárias

Somente se a função for suportada pela fechadura e houver certeza de que a referência utilizada está livre. Utilize um PIN de seis dígitos aleatório, descartável, **sem compartilhar o valor**. Substitua PIN_TESTE pelo valor privado; o exemplo não é literalmente aceito. Escolha referência livre confirmada, 1–255; 19 é apenas exemplo.

| Objeto | Teste |
|---|---|
| `{"action":"CREATE_TEMP","category":0,"reference":19,"pin":"PIN_TESTE","confirm":"OWNER_VERIFIED_UNUSED_TEST_REFERENCE"}` | Uso único, formato da 7000 com validade de 24h; aguarde resposta `test_temp_reply_observed` e use uma vez. |
| `{"action":"DELETE_TEMP","confirm":"OWNER_VERIFIED_DISPOSABLE_TEMP_PIN"}` | Exclusão somente do slot recém-observado. Se o PIN de uso único já estiver consumido, confirme fisicamente a inatividade antes de `CLEAR_TEMP`. |
| `{"action":"CLEAR_TEMP","confirm":"OWNER_VERIFIED_TEST_PIN_INACTIVE"}` | Limpa apenas o registro local, sem transmissão. Não use se não tiver confirmado a inatividade. |
| `{"action":"CREATE_TEMP","category":32,"reference":19,"pin":"PIN_TESTE","confirm":"OWNER_VERIFIED_UNUSED_TEST_REFERENCE"}` | Novo PIN descartável, janela de 15 min começando em 60 s; escolha referência livre novamente. |
| `{"action":"EDIT_TEMP","confirm":"OWNER_VERIFIED_DISPOSABLE_TEMP_PIN"}` | Encurta em 2 min a validade do PIN agendado, se ainda válido. |
| `{"action":"DELETE_TEMP","confirm":"OWNER_VERIFIED_DISPOSABLE_TEMP_PIN"}` | Exclui o próprio PIN de teste, após verificar o funcionamento na janela. |

Aguarde pelo menos 45 s entre TX e confirme cada resposta e o resultado físico antes de avançar. Não divulgue PIN temporário mesmo após o teste. Se o firmware não confirmar, não tente uma segunda criação, nem envie exclusão por grupo ou slot arbitrário; remova pelo procedimento oficial.

### 2D. Encerrar ou continuar após uma etapa inconclusiva

Se uma etapa estiver inconclusiva, verifique fisicamente e limpe somente as credenciais descartáveis através do procedimento oficial. Depois envie `{"action":"END","confirm":"OWNER_VERIFIED_TEST_CLEANUP"}`. END limpa somente a sessão local e nunca envia comando para a fechadura. É possível abrir outra sessão com BEGIN para testar outras funções independentes, mas não registrar outra autorização dentro da validade da primeira neste processo. Não prossiga antes de identificar e resolver o estado físico incerto. Desabilite as opções experimentais ao terminar.

## 3. Resultado

Em uma única resposta, informe horários, versões, resultado físico e linhas sanitizadas `[MFR1001-DIAG]` sobre relógio, volume, candidatos de protocolo, estados e `compatibility`. Informe abertura por PIN cadastrado, por dentro, e por administrador se aplicável. Não inclua PINs, identificadores de pessoa, códigos de autorização ou logs brutos. O HA continua monitorando apenas; registro de credenciais e controles normais ainda não foram integrados. Informe se possui o MCA 1002 para futuras capturas autorizadas pelo procedimento oficial.

Não foram liberados cadastro biométrico/RFID, PIN dinâmico, remoção de grupo inteiro, escrita administrativa legada, autorização persistente, reset ou comandos arbitrários. Os códigos retornados são candidatos de interpretação da 7000, não comprovação de compatibilidade total.
