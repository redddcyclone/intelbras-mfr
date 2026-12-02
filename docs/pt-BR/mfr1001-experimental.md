# MFR 1001 — investigação experimental (issue #2)

Somente para teste supervisionado do modelo gfj5esbz. Não é uma release homologada. Não usar esta branch como atualização da MFR 3000 V.

Base: main e2403eeeedb210d5d61dda161b295b888d757da2. Incorpora as duas adaptações RX/identidade da PR #3, com agradecimento ao colaborador. Não altera encoder, autorização, retries, temporização ou critérios de sucesso. O diagnóstico UART não gera confirmações.

## Instalação
Faça backup da instalação e preserve o acesso físico alternativo. Baixe o ZIP desta branch; use os diretórios custom_components/intelbras_mfr e zigbee2mqtt do MESMO commit. Substitua os arquivos correspondentes seguindo installation.md; não apague a configuração, banco de dados, credenciais ou .storage. Não faça reset nem novo pareamento. Não combine com arquivos modificados por terceiros. Reinicie o Zigbee2MQTT e o Core do HA. Atualize o navegador sem cache. Não instale pelo Marketplace durante este teste, para não substituir o código experimental pela release.

## Coleta
Ative logs debug do Zigbee2MQTT. Observe pelo menos 15 minutos sem operar a fechadura; registre os horários de dois ou três frames periódicos. Teste uma alteração de volume usando a interface existente, anotando horário e resultado físico. Não repita cadastro, exclusões ou comandos de destravamento nesta etapa. Caso o painel falhe, registre o console do navegador sem editar os arquivos.

Envie um log abrangendo a inicialização, o intervalo ocioso e o teste, com todas as linhas [MFR1001-DIAG] e contexto de transporte. Revise e oculte PINs, chaves, tokens, dados de pessoas e outros segredos; logs debug do Z2M podem incluir payloads sensíveis. Informe modelo físico e firmware do coordenador (ZStack já foi informado na PR), e as alterações anteriores feitas na dashboard, se disponíveis.

Os diagnósticos registram tamanho e candidato de cabeçalho consistente de frames curtos, sem despejar o plaintext, e IDs/status de transporte local/parsed/UART. Um cabeçalho candidato não é prova de semântica, e coincidência temporal/ID não prova causalidade. SRSP 0 não prova entrega. Não interpreta novos comandos nem converte frames curtos em eventos. Modelo ainda não homologado.
