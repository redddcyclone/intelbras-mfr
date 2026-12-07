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
- RX24 time requests and remote credential renewal observed. No automatic TX or credential registration. A separately enabled, fresh-MQTT-only remote trial uses the existing fixed-width control field; zero-field unlock was rejected twice with RX05/31 03 00 01 and RX23/16=0, with APS delivery confirmed; no actuator movement and no DP29. [Physical result](https://github.com/redddcyclone/intelbras-mfr/issues/4#issuecomment-7465259575). Lock command was not tested. No fallback or optimistic state. If refused, stop rather than repeatedly sending.
- IDs appear scoped by credential type; group and credential reuse must be correlated without attributing old history to new credentials.

## Rollout

1. Read-only capture fixtures, envelope/observation decoder (this commit).
2. Correct opt-in volume trial and physical verification (completed); controlled remote trial and A/B registration (physical success with authorized code); manual clock trial (delivered, observed UTC drift -2 to -3 s).
3. Model-scoped credential operations and HA registry adaptation, incremental physical validation.
4. Separate review of remote authorization and dynamic PINs; preserve stable 3000 V behavior.

Volume and authorized remote control physical tests completed. Zero-field remote unlock refused. Persistence, renewal and firmware expiry enforcement remain pending. Enable the volume trial only for controlled testing on LC0001 after CI passes. Set a different volume, wait 45 seconds between requests, confirm the physical sound and capture the MFR7000-VOLUME log lines. Restore the original level and disable the option when finished. Local submission, APS delivery and application echo are separate observations.

Remote trial: enable only on the paired test lock while physically present with an alternate entry method available. Use a fresh non-retained MQTT publish with the explicit one-shot action. Test from a known physical state, wait 45 seconds between actions, inspect the motor and report the MFR7000-REMOTE observations separately. Stop on refusal or ambiguous results. Disable the remote trial after testing. No credential changes are part of this build.

## Authorization follow-up

The new evidence is consistent with a registered authorization requirement on LC0001, not a transport failure. DP16 is a boolean observation, not a motor state or proof of the meaning of every possible status. Do not reuse a captured owner's credential, expose credentials in MQTT diagnostics, automatically register/rotate authorization, or alter existing access rights without an explicit owner-approved migration plan. Before any authorized provisioning implementation, establish whether the manufacturer's normal commissioning flow permits a new integration credential, whether it replaces or coexists with existing authorization, its revocation mechanism, persistence across restart/re-pairing, and behavior at expiry. Keep secrets out of logs, retained MQTT, repository and fixtures. The next section describes the separately opted-in, bounded owner-approved experiment; production provisioning remains pending.

## Manual clock trial

The captured TX24 carries UTC and local epochs. The isolated experimental clock command uses the existing zone calculation, with an explicit installation time zone, a fresh non-retained MQTT request, and APS acknowledgement. No automatic responses or credential writes. Compare the next physical access/state report's UTC epoch with the coordinator UTC clock; a small drift is supporting evidence, not an application acknowledgement or proof of the local offset. The device owner should verify server time and the configured time zone before enabling this trial. Do not deliberately change the lock to an incorrect time. Disable the trial after testing.

## Owner-approved A/B authorization experiment

[Additional physical result](https://github.com/redddcyclone/intelbras-mfr/issues/4#issuecomment-7465362015): existing authorization accepted for both lock and unlock; no new registration tested. This build adds a separate opt-in, MQTT-only experiment for two locally generated random authorization records, A and B. Each expires after 30 minutes by request (firmware enforcement unverified); unlike the hub's observed one-year interval, this short duration is deliberate to limit residual authorization. No automatic registration, renewal, repeat or fallback. Do not use the experiment on a lock without the owner's explicit approval and alternate access. Registration may replace the existing remote authorization; recovery through the normal manufacturer commissioning flow may be required. Keep the owner present, and do not rely on remote control for entry during the experiment. The records live only in RAM, are discarded on restart/target change, and cannot be recovered by this extension. Do not restart mid-test. Do not enable raw EZSP/APS logging, which can disclose credentials, or share raw radio traces. No known revocation command is implemented; expiry enforcement remains unverified. Do not assume disabling the trial revokes a physical authorization.

Run the clock experiment first with correct installation time zone; after each command wait at least 45 seconds and inspect the application reply and physical result. Register A, test A, register B, test A and B independently from known physical states. Stop if registration is rejected or ambiguous. A status refusal after B is expected evidence, not a reason to retry. Disable the option after testing; confirm physical access is still working and normal remote authorization can be restored if necessary. Do not send captured owner credentials or new trial secrets to the issue.

## Physical A/B outcome and persistence follow-up

[Issue #4 A/B and clock results](https://github.com/redddcyclone/intelbras-mfr/issues/4#issuecomment-7467355487): both registrations received status 00 and both codes operated the motor before replacement. A was refused with status 02 after B was registered, while B worked. Both 02 and 03 are observed refusals, not fully decoded reasons. DP16=1/0 tracked success/refusal; DP29 appeared for both directions, so it must not automatically be interpreted as a successful entry. PIN, RFID and fingerprint continued working. UTC clock observations after TX24 were -2 to -3 s; no pre-sync baseline or independent local-offset measurement. Physical expiry and pairing persistence are not established.

The separate opt-in persistent trial saves one generated record to a local 0600 file, bound to model and IEEE. A pending record is persisted before registration and becomes confirmed only on local acceptance, APS delivery and matching RX30 observation. Restart sends nothing; an unresolved pending record fails closed. Manual renewal keeps the same code and requests another 30-minute interval. No automatic registration or renewal, no use after local expiry, no raw codes in integration diagnostics. The file is sensitive; do not share it or raw adapter debug logs, and exclude it from public diagnostics. Mode 0600 is filesystem access control, not encryption at rest. Disabling the option does not revoke a physical credential. The owner must keep independent access and approve potential replacement of previous authorization. This trial is not production authorization management.

## Persistence result and physical credential trial

[All nine persistence/renewal steps passed](https://github.com/redddcyclone/intelbras-mfr/issues/4#issuecomment-7468051785), with no registration on restart, same-code renewal, mode 0600 and preserved conventional credentials. Expiry enforcement remains untested.

The new owner-present credential trial is opt-in and fresh-MQTT-only. Select a group known to be unused by the owner. Enrollment is performed locally at the lock with a disposable PIN/finger/tag; no secret is supplied over MQTT. Start, observe progress/terminal result, explicitly close using the same group/type, wait for close echo. Close is exempt from the 45-second inter-probe guard because the device times out in approximately 20 seconds. No automatic writes or registry mutations. Only a slot observed during a matching enrollment start and success in the current process may be deleted. Deletion refusal does not remove local evidence; success removes it. Do not restart before cleanup. If uncertain, stop and use normal owner administration to remove any test credential. No group deletion or deletion of existing credentials in this build. The 45-second guard applies between separate probes; tests are experimental and do not replace physical verification.

## Enrollment terminal handling correction

[Physical PIN A1–A5 result](https://github.com/redddcyclone/intelbras-mfr/issues/4#issuecomment-7468355734): PIN enrollment and both cancellation mechanisms worked. A CLOSE 24 seconds after FD was APS-delivered but got no FE reply. The extension incorrectly kept the session indefinitely. FD and a matched successful FF now release the local session; a matching subsequent CLOSE is a local no-op. Active CLOSE still uses radio and requires a matching FE or terminal observation. If no terminal observation arrives, no automatic assumption of success is made; after 45 seconds the physically present owner may explicitly reset the stalled local session after verifying that the lock is idle. No TX on reset.

Observed test credential metadata (IEEE, group, kind, slot; no PIN/biometric/tag data) is persisted locally with mode 0600. A successful deletion observation removes it; refusal retains it. Explicit owner-confirmed ADOPT_TEST is a local-only recovery path for known disposable credentials from an earlier build or an interrupted session. Do not adopt unknown slots or any existing non-test credential. Before deleting after restart, verify the known disposable credential still opens the door and that its recorded identity is unchanged. Never change the reserved test group outside this trial. The previous instruction requiring CLOSE after a terminal outcome and forbidding restart has been superseded. No automatic deletion or group deletion.

## Credential trial completion and requested clock experiment

[All eight follow-up points physically passed](https://github.com/redddcyclone/intelbras-mfr/issues/4#issuecomment-7468981633). Test credential store ended empty; all original credentials remained usable. Two administrative commands were APS-confirmed but received no application reply near an RX24 request (owner report); causal link remains unproven. Mixed-method failures also caused lockout after three attempts, but no dedicated lockout frame was observed; do not infer a lockout threshold.

The next isolated test adds optional RX24 response and application reply timeout observations. Enable requested clock sync only on the selected LC0001 Ember target. Initialize the actual IANA zone with a manual clock trial after each process restart; no startup transmission or automatic authorization renewal. A valid empty RX24 may trigger one TX24, with 15-second coalescing and a bounded 15-second pending window. No clock transmission during active enrollment or a recent (10-second) command. Deferred requests can expire without a response. A credential START/CLOSE/DELETE without the appropriate reply after 10 seconds is reported as outcome unknown (checked at 5-second intervals), not applied or successful; no automatic retry or removal of credential evidence. A missing START/CLOSE reply still requires owner idle review to clear a stalled session. These changes isolate clock behavior before adding further credential writers.
