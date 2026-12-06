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
- Volume: observed field 0x13, range 0–3. Existing experimental D3 probe is obsolete; do not enable it. A dedicated corrected volume trial is the next TX milestone.
- Enrollment 0x36: PIN, fingerprint and RFID; fingerprint requires three readings, bad FC reading is nonterminal. Preserve model-specific terminal validation and retry behavior. PIN mismatch reason differs from 3000 V.
- Individual deletion 0x37: FF success; observed 00 failure. Group deletion also uses 0x37, not 0xCF; app only permits empty groups. Group creation is app-side; do not infer firmware support for profiles or schedules.
- Temporary PINs 0x18/0x1A/0x19: observed category high byte 00/20, reference interpretation unresolved; DP03 does not distinguish modes. Session D documents an additional dynamic PIN modality (format C1, DP04, five-minute lifetime). No dynamic PIN writer in this phase.
- RX24 time requests and remote credential renewal observed. No automatic TX, credential registration, remote control, or administrative confirmation added by this phase.
- IDs appear scoped by credential type; group and credential reuse must be correlated without attributing old history to new credentials.

## Rollout

1. Read-only capture fixtures, envelope/observation decoder (this commit).
2. Correct opt-in volume trial and physical verification, with delivery separated from application echo.
3. Model-scoped credential operations and HA registry adaptation, incremental physical validation.
4. Separate review of remote authorization and dynamic PINs; preserve stable 3000 V behavior.

No physical test claimed. Keep the MFR 7000 trial controls off until a corrected build is ready.
