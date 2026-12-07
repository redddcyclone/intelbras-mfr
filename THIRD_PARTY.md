# Third-party dependencies / Dependências de terceiros

Runtime dependencies, not bundled copies / Dependências de execução, não cópias distribuídas:

| Project | Upstream license | Source |
| --- | --- | --- |
| Home Assistant Core | Apache-2.0 | https://github.com/home-assistant/core |
| Home Assistant Frontend | Apache-2.0 | https://github.com/home-assistant/frontend |
| Zigbee2MQTT | GPL-3.0 | https://github.com/Koenkk/zigbee2mqtt |
| zigbee-herdsman | MIT | https://github.com/Koenkk/zigbee-herdsman |
| zigbee-herdsman-converters | MIT | https://github.com/Koenkk/zigbee-herdsman-converters |
| Voluptuous | BSD-3-Clause | https://github.com/alecthomas/voluptuous |

These are upstream project licenses, not an inventory of every transitive dependency. The extension executes inside Zigbee2MQTT and uses internal APIs. Apache-2.0 is compatible with GPLv3, but a combined work subject to GPLv3 must comply with GPLv3. Copied third-party code, if any, retains its applicable license and notices.

Estas são as licenças dos projetos upstream, não um inventário de todas as dependências transitivas. A extensão roda dentro do Zigbee2MQTT e utiliza APIs internas. Apache-2.0 é compatível com GPLv3, mas uma obra combinada sujeita à GPLv3 deve cumprir GPLv3. Eventual código copiado de terceiros mantém os avisos e condições aplicáveis.


## Browser PIN cryptography (experimental LC0001)

`custom_components/intelbras_mfr/pin-browser-crypto.js` contains the browser-compatible RSA dependency closure of node-forge 1.4.4, from [upstream commit 7437e75874da8b4cffaf19ab0345696b7b2b1f31](https://github.com/digitalbazaar/forge/tree/7437e75874da8b4cffaf19ab0345696b7b2b1f31). BSD license selected; full upstream license and module notices are embedded in the file. Module bodies are wrapped in a private CommonJS loader with local CSPRNG adapters (including Miller–Rabin witness randomness); no TLS, CDN or external runtime dependency. Review upstream security advisories and update the pinned source before distribution.
