# Community testing

[Português](../pt-BR/testing.md) · [Home](../../README.md)

Report the commercial lock model and Zigbee `model_id`, Zigbee manufacturer, adapter type (`zstack`, `ember`, other), coordinator model and firmware, Zigbee2MQTT version and, if available, zigbee-herdsman version. State whether the lock is already paired and has existing credentials, without disclosing them.

## ZStack

The validated reference is CC2652P2, ZStack, MFR 3000 V (`4UYLTLTE`), Zigbee2MQTT 2.14.3 and herdsman 11.2.0. Other models and versions are experimental. The [converter](../../zigbee2mqtt/external_converters/intelbras_mfr.mjs) and [extension](../../zigbee2mqtt/external_extensions/intelbras_mfr-aps.mjs) work together. The converter alone does not provide proprietary transport. Use files from the same revision, including the entire extension module directory. See [Installation](installation.md) and [Security](security.md). Start with identification and telemetry, not administrative commands. For Ember, follow the experimental procedure below.


## Ember (experimental)

Use the complete converter and extension directory from the same revision. Back up the existing files and keep an independent means of entry. Restart Zigbee2MQTT. Verify the log contains `Ember (experimental) lock transport ready` and report the read-only `APPLICATION_ZDO_FLAGS` result, coordinator firmware and herdsman version. First observe spontaneous lock events; only then test volume while physically present. Do not test access or credential administration until bidirectional communication is verified. No NCP settings are modified. A successful local send is not evidence of a physical operation. If reception fails, stop testing and restore the previous extension files. Do not publish raw debug logs or PINs.

## Test boundaries

All four models share the same converter implementation. Credential limits, temporary PIN format, volume and proprietary commands are based on the MFR 3000 V. Do not assume these values or operations are valid for other models. Report differences without attempting to fill the lock to determine its capacity.

Do not share PINs, keys, payloads, backups, complete debug logs, IEEE addresses or personal data. Keep independent entry and physical supervision. Do not test enrollment, deletion or revocation until existing credentials have been reconciled. Do not rely on the integration as your only means of access. Open an issue with environment details and reproducible steps, without sensitive information.

## Technical reference

See [Proprietary protocol: MFR 3000 V RX trailer](protocol.md) for message framing and the limitations of historical capture evidence.


## Experimental cross-transport testing (MFR 7000 branch)

The protocol implementation is shared across ZStack and Ember. MFR 7000 + ZStack and MFR 3000 V + Ember are experimental hardware combinations; synthetic transport tests do not establish real delivery or receive support. First verify spontaneous events and report coordinator firmware, adapter and Z2M/herdsman versions. Ember still requires its NCP to expose unsupported ZDO frames; the extension only reads the flag and does not modify it. Never begin with administrative writes.
