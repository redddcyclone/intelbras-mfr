# MFR 7000: issue #4 capture inventory (experimental)

Source: [session A](https://github.com/redddcyclone/intelbras-mfr/issues/4#issuecomment-7443964453), [B](https://github.com/redddcyclone/intelbras-mfr/issues/4#issuecomment-7444269262), [C and D](https://github.com/redddcyclone/intelbras-mfr/issues/4#issuecomment-7445068607). December 5, 2026. Reported physical observations, not independent hardware validation.

| Session | APS rows |
|---|---:|
| A | 314 |
| B | 243 |
| C | 316 |
| D | 121 |
| Total | 994 |

436 proprietary inbound frames are retained in the regression test; retransmissions remain. No outbound payloads, credential digits, network keys or device addresses are copied. Other APS rows include default responses and standard Zigbee traffic.

## Model-specific decisions still requiring validation

- LC0001 uses plaintext application frames with NWK security, no nine-byte trailer. RX23 prefix is UTC or zero when unsynchronized. Keep UTC separate from the 3000 V clock interpretation.
- Volume: observed field 0x13, range 0–3. The corrected opt-in trial uses only plaintext 0x13, 0–3 and APS_RETRY. The old AES-CBC/D3 trial has been removed. Physically validated 4/4 levels on EmberZNet 7.4.4 with APS acknowledgement and matching application echo, [issue #4 result](https://github.com/redddcyclone/intelbras-mfr/issues/4#issuecomment-7464967310).
- Enrollment 0x36: PIN, fingerprint and RFID; fingerprint requires three readings, bad FC reading is nonterminal. Preserve model-specific terminal validation and retry behavior. PIN mismatch reason differs from 3000 V.
- Individual deletion 0x37: FF success; observed 00 failure. Group deletion also uses 0x37, not 0xCF; app only permits empty groups. Group creation is app-side; do not infer firmware support for profiles or schedules.
- Temporary PINs 0x18/0x1A/0x19: observed category high byte 00/20, reference interpretation unresolved; DP03 does not distinguish modes. Session D documents an additional dynamic PIN modality (format C1, DP04, five-minute lifetime). No dynamic PIN writer in this phase.
- RX24 time requests and remote credential renewal observed. No automatic TX or credential registration. A separately enabled, fresh-MQTT-only remote trial uses the existing fixed-width control field; acceptance is unverified. No fallback or optimistic state. If refused, stop rather than repeatedly sending.
- IDs appear scoped by credential type; group and credential reuse must be correlated without attributing old history to new credentials.

## Rollout

1. Read-only capture fixtures, envelope/observation decoder (this commit).
2. Correct opt-in volume trial and physical verification (completed); controlled remote trial (pending).
3. Model-scoped credential operations and HA registry adaptation, incremental physical validation.
4. Separate review of remote authorization and dynamic PINs; preserve stable 3000 V behavior.

Volume physical test completed; remote physical validation pending. Enable the volume trial only for controlled testing on LC0001 after CI passes. Set a different volume, wait 45 seconds between requests, confirm the physical sound and capture the MFR7000-VOLUME log lines. Restore the original level and disable the option when finished. Local submission, APS delivery and application echo are separate observations.

Remote trial: enable only on the paired test lock while physically present with an alternate entry method available. Use a fresh non-retained MQTT publish with the explicit one-shot action. Test from a known physical state, wait 45 seconds between actions, inspect the motor and report the MFR7000-REMOTE observations separately. Stop on refusal or ambiguous results. Disable the remote trial after testing. No credential changes are part of this build.
