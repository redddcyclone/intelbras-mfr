# MFR 7000 / Ember — phase 1 (passive experimental trial)

[Issue #4 — samples and verified startup workaround](https://github.com/redddcyclone/intelbras-mfr/issues/4)

**Not a release. Do not install from this branch on a production MFR 3000 V setup.**
This trial admits the reported LC0001 / REXENSE MFR 7000 through the Ember EP0 receive path only. All proprietary writes and automatic ZCL default responses for LC0001 are blocked. The standard Zigbee stack still operates normally (including its own network traffic). Native Z2M controls are not exposed for this model. The HA administrative integration is intentionally unchanged and still does not admit LC0001.

## Prerequisites and reversible installation

- Tested collaborator setup: Z2M 2.14.3, herdsman 11.2.0, ZBDongle-E, EmberZNet 7.4.4 / EZSP 13.
- Keep an independent means of physical entry; no reset, re-pairing or credential changes. Back up the existing converter and extension files and Z2M configuration. Only one compatible MFR may be present in the coordinator database.
- Keep the opt-in preload that already worked in issue #4: the early read/modify/write of APPLICATION_ZDO_FLAGS bit 0x0002, with readback, after version negotiation and before network initialization. **Do not apply it a second time, do not patch the adapter at runtime, and do not attempt a late NCP configuration write.** The extension only reads the flag. This global NCP setting can affect other ZDO handling and is reset on adapter/NCP restart; the known workaround must run on each startup. If it fails, stop the test; don't force the flag. Reuse Pedro's exact existing compose overlay, preserving any other NODE_OPTIONS. A built-in solution for general HA add-on/other installations is not delivered here.
- From this branch, install the matching converter `zigbee2mqtt/external_converters/intelbras_mfr.mjs`, extension loader `zigbee2mqtt/external_extensions/intelbras_mfr-aps.mjs`, and **entire** `zigbee2mqtt/external_extensions/intelbras_mfr/` directory into the corresponding Z2M data locations. Do not mix revisions. Leave the HA integration alone. Restart the entire Z2M process. Keep basic controls off (the trial removes the option and rejects stale enabled settings).
- Confirm the startup log reports Ember and flag 0x0002 (other bits may be present). The herdsman unsupported-ZDO-parser log may continue: its parser catches the error, while the extension listens to the raw EZSP event. Do not suppress other ZDO errors globally.

## Controlled observations, no write testing yet

Observe idle for at least 10–15 minutes. Test one each of normal fingerprint, PIN, inside-handle, and RFID access, with the subsequent normal relock. If comfortable, a single wrong PIN (do not deliberately trigger lockout). Keep a physical alternative; stop if behavior becomes abnormal. Do not test volume, remote lock/unlock, enrollment, deletion, policies, or clock writes in this phase.

Expected in Z2M: last access method (including RFID), actuator position, normal standard battery and RSSI reports. Not a door-contact sensor. References in private diagnostic events are opaque, never inferred person IDs.

Subscribe privately to your base topic followed by `/intelbras_mfr/rx_meta`, `/intelbras_mfr/events`, and `/intelbras_mfr/mfr7000_observation`. The latter contains heartbeat, state_correlation, incorrect_pin and battery_candidate. The candidate is not substituted for standard battery percentage. An incorrect PIN is not labeled repeated failures. The all-zero RX23 prefix is not an RTC measurement. Unknown formats/types and inconsistent lengths are rejected. No plaintext/ciphertext fallback, no additional proprietary ACK, no HA administrative confirmation or recovery events for this trial.

Please report: whether all four methods and state changes appear; heartbeat interval; any decode rejection reasons; whether normal behavior and unrelated mesh devices remain unaffected. Share only sanitized diagnostic logs (raw herdsman logs can expose identifiers or sensitive data). If the lock appears to require application acknowledgments, report the symptom; do not enable TX. Restore the previous converter and extension files and remove the preload overlay if rolling back to the original configuration, then restart Z2M. Do not factory-reset.

## Evidence

78 public non-heartbeat frames plus a heartbeat sample from issue #4 are used in automated tests. The 78 frames comprise 9 access events (2 fingerprint, 2 PIN, 4 inside, 1 RFID), 17 DP08, 17 RX05/39, 17 RX05/2F, 17 RX05/0A, and 1 incorrect PIN. The sample has no trailer and a zero prefix in RX23. Proprietary TX encapsulation, administrative procedures, RTC and other alert codes remain unknown; do not infer them from the MFR 3000 V. Tests simulate the EZSP callback and verify no extension-generated RF TX; hardware retest is required.
