# MFR 7000 Home Assistant homologation (experimental branch)

Use matching HA and Zigbee2MQTT ZIPs from a successful validation run on experimental/mfr7000, not the public HACS release. Back up HA configuration and Z2M data first. For LC0001 use an HA configuration without a previous Intelbras MFR registry, and one recognized lock on the Z2M network. Keep alternative physical access.

1. Install the matching packages using the normal manual installation layout. Restart Z2M and HA.
2. Accept normal MQTT discovery of Intelbras MFR, or add the integration manually with the MQTT base topic. Confirm the discovered address. No experimental checkbox or manually entered IEEE is required.
3. Leave lock control and automatic authorization renewal disabled initially. Do not enable managed Z2M writes yet. Check dashboard, entities, model name, battery, signal, position and observed physical accesses.
4. Reload the integration and restart HA. Verify registry and history survive and no device control is transmitted. Report versions, commit, redacted screenshots and sanitized errors.
5. Stop at the read-only checkpoint until administrative and control tests are agreed. Do not register/replace authorization or reset the lock.

For the MFR 3000 V regression, update the existing installation in place after a full backup, retaining the original entry and storage. First check existing users, history, settings and entities; then test a known access with alternative entry available. No reset, new enrollment or credential deletion is necessary for the first smoke test.

The public catalogue does not yet admit MFR 7000. Do not downgrade an LC0001 registry to a public build or convert a 3000 V registry to LC0001.
