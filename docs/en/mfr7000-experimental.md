# MFR 7000 / Ember — experimental phase 2: volume only

[Issue #4](https://github.com/redddcyclone/intelbras-mfr/issues/4) confirmed passive reception on LC0001 at commit 584c269. This phase tests the unverified outbound volume operation in two explicitly selected encapsulations. No HA installation, reset, pairing or credential changes.

1. Back up the previous converter and extension, keep the working Ember preload, and replace the converter and complete extension directory with the matching files from this branch. Restart Z2M. Keep basic controls disabled; no generic writes or automatic ZCL Default Responses are enabled.
2. Enable **Experimental volume trial** in the MFR 7000 device options. Observe/note the original sound volume before testing. Use the private authenticated MQTT broker and the device's normal set topic (e.g. `zigbee2mqtt/<friendly_name>/set`). Send one probe, not retained, once, with the explicit mode and a different nonzero volume within the known 0–5 range. Example:
   ```json
   {"mfr7000_volume_trial":{"mode":"plaintext","volume":3}}
   ```
3. Wait at least 45 seconds. Check actual sound and `<base>/intelbras_mfr/mfr7000_volume_trial` (or `[MFR7000-VOLUME]` log entries) for submission, local acceptance, delivery callback and any D3 volume observation. A local acceptance or matching echo is not proof of physical change. If normal behavior continues, send a second explicit probe using the other mode with a different nonzero volume (choose a value distinguishable from the current one):
   ```json
   {"mfr7000_volume_trial":{"mode":"aes_cbc","volume":2}}
   ```
   Again wait at least 45 seconds; check physical effect and logs. No automatic fallback or retry. If one mode works, restore original volume with that mode after the interval, or use the lock's normal local settings. If behavior is abnormal, stop, disable the option, and restore locally.
4. Disable the experimental option. Please report each mode, requested and observed volume, delivery/echo evidence, and whether opening/relocking keeps the Z2M position consistent. Do not share raw keys, PINs or identifiers. If neither works, do not keep sending commands.

The RX path remains plaintext-only; an unrecognized/encrypted reply will be logged as a rejected frame, not silently reinterpreted. D3 plaintext echo with aux 4 (as in MFR 3000 V) and one byte 0–5 is a hypothesis until hardware testing. State aliases are synchronized from proprietary observations and standard DoorLock reports are ignored by the trial converter; prior cached values may remain until the first position observation. Standard battery/RSSI still work. The preload remains manual, and herdsman parser noise is unchanged. No general MFR 7000 control support is claimed.
