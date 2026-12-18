# MFR 1001: fase 2 da família convencional (issue #2)

Branch experimental exclusiva, separada de `main` e da MFR 7000. O teste do firmware 1.1.0 (ZStack/Z2M 2.14.4, build `e133053`) confirmou fisicamente os níveis de volume 1 e 3, ambos com eco RX05/13. Portanto o volume observado 0–3 passa a ser publicado pela extensão, sem atualização otimista. Os níveis 0 e 2 ainda serão verificados. A MFR 1001 continua usando o envelope CBC; compartilhar a gramática de um comando não comprova compatibilidade dos demais.

## Instalação

Faça backup e mantenha acesso físico alternativo. Atualize o conversor e a extensão **completa**, inclusive seus módulos, do pacote Z2M deste commit; reinicie o Z2M. O pacote HA não foi alterado nesta fase (mantenha o da fase 1). Mantenha a transmissão HA desabilitada e as opções experimentais desabilitadas inicialmente. Não instale esta branch em outro modelo nem refaça o pareamento. Confira nome da fechadura em Z2M e o base topic. O dashboard HA antigo pode apresentar controles indisponíveis (a migração multimodelo ainda não foi realizada).

## Rodada única

Use as ações de desenvolvedor HA (`mqtt.publish`), substituindo `Porta da Sala` pelo friendly name real, e ajuste o base topic se necessário. Todos os envios devem ser explícitos, com `retain: false` e `qos: 0`. Não use o frontend Z2M para enviar probes: ele não constitui uma entrega MQTT fresca verificada. Aguarde pelo menos 45 s entre transmissões, inspecione o resultado físico e **não repita automaticamente** uma operação que não respondeu.

1. **Passivo / acesso:** acompanhe 10–15 minutos, abra por PIN de usuário, por dentro e, se o administrador permitir abertura, por PIN de administrador. Compare estado, histórico e bateria. Se conveniente e sem risco de bloqueio, digite apenas um PIN incorreto, seguido do PIN correto. Não faça uma série de erros. Registre o método e o horário de cada evento. O log `reference_zero` é apenas candidato de distinção entre administrador e usuário; não compartilhe o PIN nem o identificador pessoal.
2. **Volume:** habilite *Experimental conventional-family volume probe*. Envie nível 2, depois 0 (somente se aceitável ficar temporariamente sem som) e restaure o original 3, ou o nível real anterior. Confirme cada nível pelo som físico e pelo volume observado no Z2M/HA. Caso o som não mude ou o retorno não coincida, registre, não force repetidamente. Desabilite esta opção após restaurar.

```yaml
action: mqtt.publish
data:
  topic: zigbee2mqtt/Porta da Sala/set
  payload: '{"mfr1001_volume_probe_level": 2}'
  retain: false
  qos: 0
```

3. **Relógio manual:** antes de enviar, registre os deltas passivos em `[MFR1001-DIAG] clock observation` após uma abertura por PIN. Confirme NTP do servidor e fuso real da instalação. Habilite *Experimental clock probe* e execute a ação abaixo **uma vez**, alterando o fuso se necessário. Abra fisicamente por PIN e aguarde o relock para colher novas amostras. O registro `transport accepted` não implica RTC correto; compare `delta_utc_seconds` e `delta_local_seconds` antes/depois, ou anote que a fechadura reportou epoch indisponível.

```yaml
action: mqtt.publish
data:
  topic: zigbee2mqtt/Porta da Sala/set
  payload: '{"mfr1001_clock_probe":"manual:America/Sao_Paulo"}'
  retain: false
  qos: 0
```

4. **Resposta a solicitação:** aguarde 45 s desde o último envio. Se a fechadura estiver funcionando normalmente, envie o mesmo YAML com `"next_request:America/Sao_Paulo"` no lugar de `manual:...`. Isto **não** envia nada imediatamente: arma uma única resposta experimental ao próximo RX24 vazio, por até 10 minutos (não é um sincronizador periódico). Aguarde a linha `clock probe submitting mode=next_request` e repita uma abertura por PIN para obter novas observações. Anote se houve mensagem candidata RX24, submissão, confirmação de entrega e deltas. Depois do teste, cancele explicitamente substituindo o valor por `"cancel"` e desabilite *Experimental clock probe*. Desabilitar impede envio enquanto a opção estiver desligada; o cancelamento/restart limpa a autorização, que nunca persiste após reinício.

## Resultado a devolver

Envie apenas horários, versão, resultado físico, volume observado, deltas UTC/local e linhas sanitizadas `[MFR1001-DIAG]`. Não publique PINs, chaves, códigos de autorização, identificadores pessoais ou logs debug brutos. Identificadores AF de respostas devem ser comparados ao TX correspondente: ACK de outro endpoint/ID não confirma a tentativa. Este build não publica o antigo `clock_observation` local para 1001 enquanto a base UTC/local não estiver comprovada.

## Limites

Não testar remoto, autorização remota, cadastro/exclusão pelo protocolo nem reset. O status 0x03 + DP16 anterior não demonstra equivalência com o mecanismo de autorização da 7000, cuja consulta é de registro local e não leitura da fechadura. A sincronização manual e a resposta RX24 continuam hipóteses; o teste não muda o comportamento de sincronização dos outros modelos nem a pendência pós-merge da MFR 3000 V. Testes físicos não comprovam capacidade de credenciais ou compatibilidade de outros firmwares.
