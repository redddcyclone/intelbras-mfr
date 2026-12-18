# MFR 1001: fase 3 (issue #2)

Branch experimental exclusiva. No firmware 1.1.0, Cristiano confirmou os quatro níveis de volume (0–3), a telemetria e o ajuste manual do RTC. Após esse ajuste, um reporte teve desvio UTC de −7 s e desvio na interpretação local de +10.793 s. Portanto, nesta fase, o RX23 é interpretado como UTC e publicado no contrato de diagnóstico do HA (projeção local com o mesmo offset). Epoch zero continua indisponível. A proximidade temporal do reporte não comprova causalidade. RX24 vazio continua candidato a solicitação do horário: a resposta armada ainda não foi exercitada fisicamente.

## Instalação

Faça backup, mantenha acesso físico alternativo e a porta aberta durante os testes físicos. Atualize o conversor e a extensão **completa**, inclusive seus módulos, do pacote Z2M desta branch; reinicie o Z2M. Não refaça pareamento nem reset de fábrica. Mantenha o componente HA anterior e a transmissão HA desabilitada. Mantenha as opções experimentais desligadas até o teste respectivo. Não use este pacote nos outros modelos.

## Rodada única

1. **Relógio por solicitação:** antes de qualquer sincronização manual, confirme NTP e fuso do servidor. Habilite *Experimental clock probe*, arme uma resposta única com a ação abaixo (substitua o nome/base topic e ajuste o fuso real) e observe por até 10 minutos. Não exige nova sincronização manual caso o RTC já esteja certo.

```yaml
action: mqtt.publish
data:
  topic: zigbee2mqtt/Porta da Sala/set
  payload: '{"mfr1001_clock_probe":"next_request:America/Sao_Paulo"}'
  retain: false
  qos: 0
```

   A autorização não envia nada imediatamente. Apenas RX24 vazio, no modelo selecionado e dentro do prazo, pode disparar uma transmissão, respeitando o bloqueio de 45 s. Se aparecer `clock probe submitting mode=next_request`, registre o horário e observe o próximo acesso e seu desvio UTC. Se não houver RX24, registre como inconclusivo. Opcionalmente, numa ocasião em que seja seguro realizar uma troca normal das pilhas, com porta aberta e acesso alternativo, observe o comportamento do RTC após a troca: não faça reset/repareamento nem tente descarregar ou alterar o RTC à força. Cancele a autorização com `{"mfr1001_clock_probe":"cancel"}` (mesmo MQTT) e desabilite a opção. Nenhuma autorização sobrevive ao reinício da extensão.

2. **Volume nativo:** habilite somente *MFR 1001 volume control*. Use o controle **Volume** em Exposes do Z2M para selecionar outro nível (0–3) e, após pelo menos 45 s, restaure o nível habitual. Confira tanto o som físico quanto o retorno observado. O controle não confirma otimistamente o valor; não repita automaticamente falhas. O MQTT equivalente é `{"mfr_volume_reported":2}`, não o probe antigo. Mantenha o probe antigo desligado. Outros controles continuam somente leitura.

3. **Cadastro local e exclusão:** com a porta aberta e acesso alternativo, crie pela própria fechadura um PIN descartável mediante o procedimento oficial, sem modificar credenciais existentes. Registre os horários de início, conclusão, abertura com esse PIN e exclusão apenas desse PIN. Observe também uma abertura por PIN de usuário existente, uma por dentro e, se suportado, uma por PIN de administrador. Não divulgue os PINs, números de usuários ou identificadores; não provoque bloqueio por repetição de erros. Se a interface não permitir identificar inequivocamente o PIN descartável para exclusão, pule a exclusão. A extensão não transmite comandos de administração.

4. **Telemetria:** compare os eventos do Z2M/HA com os horários reais; confirme a observação de relógio após as aberturas. O campo compatível `clock_local_epoch` é derivado do UTC confirmado; `drift_seconds` é a diferença UTC. `recent_sync_request` indica somente aceitação local nos 180 s anteriores, não sucesso físico. O log também informa a idade da tentativa, quando disponível.

## Resultado a devolver

Envie uma única sequência: versão, resultados físicos, horários e linhas sanitizadas `[MFR1001-DIAG]` relevantes (`clock observation`, `clock probe`, `conventional family candidate`, `frame shape`, `TLV shape`, `access observation`). Essas linhas incluem apenas a estrutura candidata dos campos administrativos, não seus identificadores, PINs ou dados brutos. Não publique log debug completo, chaves ou dados reais de credenciais. ACKs EP1 e confirmações AF com outro ID não comprovam entrega de transmissão EP0. Informe se possui o MCA 1002 e o Mibo Smart disponíveis para uma futura investigação com o procedimento oficial, sem mudar o pareamento agora.

## Limites

A compatibilidade nos comandos de volume e RTC não comprova a compatibilidade dos comandos de cadastro, autorização ou abertura remota da MFR 7000. Esta fase não habilita esses comandos nem os escritores HA legados; os eventos administrativos candidatos são apenas diagnóstico, não atualizações de cadastro. Nenhuma alteração na MFR 7000, na main ou na pendência de RTC da MFR 3000 V.
