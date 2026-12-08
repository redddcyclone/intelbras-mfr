# MFR 1001: fase 1 da hipótese de família convencional (issue #2)

Branch experimental exclusiva. Base histórica a9ebd05, reutilizando os módulos puros de gramática e framing da MFR 7000 e56e02a, sem transportar automaticamente seu registro de credenciais ou runtime HA. A semelhança visual e de respostas não comprova protocolo comum. A MFR 1001 é CBC e possui PIN, não RFID/biometria. Manual: https://backend.intelbras.com/sites/default/files/2026-03/Manual_MFR1001_01-26_site.pdf (100 senhas, divisão no modo inteligente não confirmada).

## Instalação
Faça backup e mantenha acesso físico alternativo. Instale os dois pacotes do mesmo commit, reinicie Z2M e HA separadamente. Preserve .storage, credenciais, configurações e pareamento. Não use HACS/Marketplace para esta atualização. Não instale esta branch na MFR 3000 V ou MFR 7000. Mantenha transmissão HA desabilitada. Os escritores antigos estão bloqueados também na extensão, inclusive opção nativa residual; o dashboard HA antigo ainda pode exibir controles indisponíveis (migração multimodelo não realizada nesta fase).

## Teste passivo
Observe 15 minutos sem operação e teste PIN e abertura por dentro. Compare estado/bateria/histórico. Procure linhas [MFR1001-DIAG] conventional family candidate. Uma estrutura 0x24 vazia é apenas candidata a solicitação de horário; não enviamos sincronização. O parser LC0001 é aplicado ao conteúdo CBC somente para diagnóstico estrutural sanitizado. A identidade de credencial e os eventos administrativos não são adotados.

## Teste de volume isolado
Somente após confirmar monitoramento: habilite Experimental conventional-family volume probe na aba Settings (specific) da MFR 1001. Envie pelo serviço mqtt.publish do HA, topic zigbee2mqtt/<nome da fechadura>/set (ajuste base topic se necessário), payload JSON com mfr1001_volume_probe_level: 2, retain false, QoS 0. Use valor entre 0 e 3 diferente do volume atual; não teste outros comandos. O frontend Z2M não é uma origem MQTT fresca verificada. Compare som antes/depois e procure confirmação AF e candidato de eco 0x13. O probe não confirma aplicação automaticamente, não atualiza volume otimisticamente, não repete e exige 45 s entre tentativas. Desabilite a opção depois. Envie somente linhas sanitizadas [MFR1001-DIAG], horários, versões e resultado físico. Logs debug brutos podem expor material de chave; não publique PINs, chaves, códigos ou referências pessoais.

## Fora do escopo desta fase
Não registrar autorização remota, desbloquear remotamente, cadastrar/excluir PIN, alterar grupos ou resetar a fechadura. Status 0x03 + DP16 na issue #2 é semelhante ao observado na issue #4, mas não demonstra equivalência de autorização. Se houver evidência da família convencional, migrar a branch para a arquitetura multimodelo, parametrizar modelo/formato de transmissão/gramática, habilitar apenas PIN e operações comprovadas e homologar o runtime. Nenhuma mudança em main ou experimental/mfr7000.
