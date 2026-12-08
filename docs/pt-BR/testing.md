# Testes comunitários

[English](../en/testing.md) · [Início](../../README.md)

Informe modelo comercial e `model_id` Zigbee, fabricante Zigbee, tipo de adaptador (`zstack`, `ember`, outro), modelo e firmware do coordenador, versão do Zigbee2MQTT e, se disponível, do zigbee-herdsman. Informe também se a fechadura já está emparelhada e possui credenciais existentes, sem informar seus valores.

## ZStack

A referência homologada é CC2652P2, ZStack, MFR 3000 V (`4UYLTLTE`), Zigbee2MQTT 2.14.3 e herdsman 11.2.0. Outros modelos e versões são experimentais. O [converter](../../zigbee2mqtt/external_converters/intelbras_mfr.mjs) e a [extensão](../../zigbee2mqtt/external_extensions/intelbras_mfr-aps.mjs) trabalham juntos. O converter isolado não oferece o transporte proprietário. Utilize arquivos da mesma revisão, incluindo toda a pasta de módulos da extensão. Consulte [Instalação](installation.md) e [Segurança](security.md). Comece pela identificação e telemetria, sem enviar comandos administrativos. Para Ember, siga o procedimento experimental abaixo.


## Ember (experimental)

Use o converter e a pasta completa da extensão da mesma revisão. Faça backup dos arquivos existentes e mantenha um meio independente de entrada. Reinicie o Zigbee2MQTT. Confira a mensagem `Ember (experimental) lock transport ready` e informe o resultado da leitura de `APPLICATION_ZDO_FLAGS`, firmware do coordenador e versão do herdsman. Observe primeiro eventos espontâneos da fechadura; só então teste o volume presencialmente. Não teste acesso ou administração de credenciais antes de verificar a comunicação bidirecional. Nenhuma configuração do NCP é modificada. Aceite local de envio não comprova operação física. Se a recepção falhar, interrompa os testes e restaure os arquivos anteriores. Não publique logs brutos nem PINs.

## Limites dos testes

Os quatro modelos compartilham o mesmo código do converter. Os limites de credenciais, formato de PIN temporário, volume e comandos proprietários foram definidos com base na MFR 3000 V. Não presuma que esses valores ou operações sejam válidos em outros modelos. Informe eventuais diferenças sem tentar preencher a capacidade da fechadura para descobri-la.

Não envie PINs, chaves, payloads, backups, logs de depuração integrais, endereços IEEE ou dados pessoais. Mantenha acesso alternativo e supervisão física. Não teste cadastro, exclusão ou revogação antes de reconciliar credenciais preexistentes. Não use a integração como único meio de acesso. Abra uma issue com informações do ambiente e passos reproduzíveis, sem dados sensíveis.

## Referência técnica

Consulte [Protocolo proprietário: trailer RX da MFR 3000 V](protocolo.md) para o formato de mensagens e os limites da evidência das capturas históricas.


## Testes experimentais cruzados de transporte (branch MFR 7000)

A implementação do protocolo é compartilhada entre ZStack e Ember. MFR 7000 + ZStack e MFR 3000 V + Ember são combinações de hardware experimentais; testes simulados não comprovam a entrega ou recepção física. Verifique primeiro os eventos espontâneos e informe firmware, adaptador e versões do Z2M/herdsman. O Ember ainda depende da exposição dos frames ZDO não suportados pelo NCP; a extensão apenas lê a flag e não a modifica. Não comece por operações administrativas.
