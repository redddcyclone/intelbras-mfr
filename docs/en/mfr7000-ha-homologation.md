# MFR 7000 Home Assistant homologation (experimental only)

Use the matching HA and Zigbee2MQTT ZIPs from a successful validation run on experimental/mfr7000, not the public HACS release. Back up your HA configuration and Z2M data first. Use an isolated HA configuration with no previous Intelbras MFR registry, and exactly one recognized lock on the Z2M network. Keep a working alternative physical means of entry. Do not reset the lock or delete its stored authorization.

1. Install the matching packages using the existing manual installation layout. Restart Z2M and HA.
2. In HA Settings > Devices & services > Add integration, select Intelbras MFR manually. Enter the MQTT base topic, enable experimental MFR 7000 and enter the actual IEEE from your own Z2M device page. Confirm the discovery.
3. Leave lock control and automatic authorization renewal disabled. Do not enable managed write options in Z2M yet. Inspect the dashboard, entities, model name, battery, signal, and observed position; verify physical opening events without creating or deleting credentials. Never share private IEEE, PINs, authorization codes, raw captures or HA backups publicly.
4. Reload the integration and restart HA. Confirm the local registry and history survive, and that no device commands are transmitted. Report versions, candidate commit, screenshots with identifying details redacted, and sanitized error messages.
5. Stop at this read-only checkpoint. Administrative writes and physical control are separate subsequent test stages; do not register/replace authorization yet.

The public catalogue does not admit MFR 7000. Do not use a public release to downgrade an experimental registry. No conversion from the MFR 3000 V database is supported.
