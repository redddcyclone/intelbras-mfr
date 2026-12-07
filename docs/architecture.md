# Intelbras MFR architecture

## Direction

The final integration has one logical domain and model-specific capabilities, not one copied integration per lock. Differences in frame syntax, transport, available credentials and confirmation semantics are explicit. Do not interpret discovery of a model as proof of support.

```text
Home Assistant UI and services
  -> model capabilities / registry / administrative operation coordinator
  -> versioned MQTT operation contract
  -> Zigbee2MQTT extension operation coordinator
  -> model protocol codec
  -> coordinator transport
  -> lock
```

Reverse traffic follows the inverse boundary. Local transport acceptance, APS delivery, correlated application reply and physical observation are distinct evidence. A receipt does not imply success. Secrets must not appear in diagnostics or ordinary MQTT state.

## First migration: protocol boundaries

| Module | Responsibility |
|---|---|
| models.mjs | Recognized model IDs, wire family, validation status. No admission changes. |
| common.mjs | Device identity, shared constants and validation helpers. |
| wire.mjs | Shared envelope, sequence allocation and time conversion. |
| codec-cbc.mjs | CBC-family encrypted writers and receive grammar. |
| codec-lc0001.mjs | LC0001 plaintext writers, receive grammar and outbound shape validation. |
| codec.mjs | Stable application-facing codec API and model dispatch. |
| transport.mjs / zstack.mjs / ember.mjs | Adapter selection, queue, APS submission, callback correlation. No interpretation of credential business outcomes. |
| main.mjs | Extension lifecycle, model selection, transport routing, MQTT ingress guard and shared event publication. |
| operations-mfr3000v.mjs | MFR 3000 V administrative operations, authorization, CBC reply correlation, access attribution, clock follow-up and confirmation outbox. Other CBC models retain the existing unverified compatibility route. |
| operations-lc0001.mjs | LC0001 operation state, experimental authorization and credential workflows, reply correlation, request-driven clock handling. Receives explicit runtime ports from the extension. |
| persistence.mjs | Existing operation and recovery storage; trial storage remains isolated until migration. |

The plaintext encoders are deliberately not accessible through generic CBC administrative methods. Experimental MQTT commands and log schemas are unchanged. Shared wire sequence semantics are preserved. Packaging continues to use explicit source inventory.

## Planned integration sequence

1. Protocol separation (this change). Preserve behavior and test both families.
2. Model-specific operation services and a single operation coordinator. Move experimental state out of the extension entrypoint. Define request/response correlation, deadlines and cancellation behavior before unifying commands.
3. Versioned common MQTT contract, explicit model capability projection and persistent time zone. Remote authorization lifecycle with conservative expiry and pending-state recovery.
4. Model-aware HA registry and access semantics. Distinguish per-kind credential slots, temporary categories, dynamic PIN lifetime, remote access vs actuator changes, and model-specific enrollment progress. Do not invent capacities or user policies. Avoid duplicate access history events.
5. Model-aware interface and clean-install/upgrade testing. Remove experimental surfaces only when replacements and cleanup/migration are validated.
6. Remote deployment checks, final physical regression for MFR 3000 V and MFR 7000, then review and merge.

## Invariants

- No new transmissions during discovery, startup or configuration-only actions.
- Selected model/IEEE/transport and explicit operation authority are checked again at dispatch.
- No silent retries of uncertain administrative operations or optimistic state.
- Never infer physical inventory from local registry alone; avoid destructive bulk operations.
- Preserve existing MFR 3000 V contracts, registry data and UI until an explicit compatible migration is tested.
- Other recognized CBC models remain unverified. LC0001 is experimentally physically validated on the tested Ember environment, not yet admitted to HA.

## Open evidence gaps

Actual remote authorization expiry and the exact meanings of refusal statuses 02/03, simultaneous RX24 collision, lockout thresholds, and untested model variants remain unresolved. A missing reply is uncertainty, not rejection. Physical validation of individual experimental operations is not final integration certification.

## Second migration: LC0001 service boundary

The LC0001 workflows now belong to a composed service (LC0001Operations), not the extension class. The service owns its volatile state and trial stores. The extension supplies only runtime ports for active target, model, transport, MQTT packet context, logging and event publication. It delegates LC0001 RX, delivery callbacks, periodic polling, target change and stop. There is no inheritance, proxy forwarding, or hidden access to CBC transaction state.

The old experimental bridge keys and diagnostics are deliberately preserved, and the service's internal state is no longer attached directly to the extension. The regression fixtures now inspect the service rather than the extension's fields. Reset clears volatile correlations and preserves disk evidence. This is a structural migration, not a new operation contract; the existing trial gate, delays, storage layout and limitations remain. Next: replace per-operation attempts and duplicated checks with a single bounded transaction coordinator before enabling the model in HA.

## Third migration: symmetric model services

Both validated models now have composed operational services. Model profiles explicitly select an operation service independently of wire family. Main owns lifecycle, target selection, MQTT ingress guard, access publication and RX deduplication. It routes RX/delivery/poll through the active service, and delegates model-specific access attribution via explicit observation hooks. No generic model is privileged as the default. The existing MQTT bridge names remain compatibility adapters for now; they still route legacy CBC commands to the CBC service, which checks active target and model before writing. Unknown model IDs have no operation service. MFR 1001 and MFR 4000 retain their prior unverified CBC route, not a new support claim.

The 3000 V service owns one-shot arm, command correlation, default responses, RX18/D6 clock follow-up and temporary confirmation recovery. The local confirmation outbox path and MQTT evidence schemas are unchanged. Reset marks old pending default response jobs complete so queued jobs cannot be sent after a target switch. Shared access recovery stays in the extension pending a unified evidence service. New transmission behavior is not enabled. The next migration will define the common transaction lifecycle and operation contract; directory relocation is deferred to avoid overlay upgrade leaving orphaned modules.

## Fourth migration: shared transaction submission boundary

`transaction-coordinator.mjs` owns queue leases, target/adapter/selection generation binding, deadline revalidation, exclusivity and bounded transport evidence. LC0001 writes (including requested clock) use exclusive leases. CBC explicit commands, clock follow-up and ZCL default responses use compatible shared leases to preserve their existing interaction. Reset invalidates old leases even if the same IEEE returns after an intervening ambiguous selection. Correlation is registered before submission; endpoint and transaction ID are matched only in the current selection. Duplicate callbacks are suppressed. The journal is process-local (32 leases, 256 receipts, 60 s), does not store frames or credentials, and keeps old IDs reserved through reset until expiry. CBC ACK work also observes its queue age at actual dispatch.

Application reply matching, CBC arm/native interlocks and attribution counters, LC0001 session/cooldown policies, and persistent pending evidence remain with the model services. No change to MQTT contracts, HA admission or stored schemas. This is the transport transaction foundation, not yet a unified application operation lifecycle. Physical regression remains required; short transport-ID wrap and throughput must be validated before release. Next: normalized capability and request/result contracts.

## Fifth migration: versioned semantic MQTT contract (first vertical slice)

The private device /set key `mfr_operation_v1` takes a JSON string with exactly version (1), operation_id (32 lowercase hex), operation, target {ieee_addr, model_id}, expires_at (UTC Unix milliseconds, at most 15 s in future), parameters. First supported operations: volume.set {level} (0–5 CBC, 0–3 LC0001), clock.sync {time_zone}. Only the two validated model IDs are admitted to this new contract. The existing CBC arm remains required; LC0001 still requires the existing per-operation trial opt-ins and cooldowns. Strict fresh non-retained MQTT packet metadata, model and IEEE match, current NWK, and queue deadline are mandatory. No arm, startup traffic, remote control or credential provisioning is introduced by the gateway.

The model service maps semantic commands to its existing validated methods. The transaction coordinator attaches requestId to sanitized transport evidence. The result topic is <base>/intelbras_mfr/operation_result_v1 (QoS 1, non-retained), fields: version, operation_id, operation, target, observed_at, stage (submission/delivery), submission (accepted/unknown), delivery (null/confirmed/expired/failed), application_confirmed=false, physical_confirmed=false, reason. Invalid envelope/target/packet metadata is refused without publishing a misleading result; delegated exceptions conservatively produce unknown. Early delivery is included in the submission result; later delivery produces a separate result. No PIN, authorization code, raw frame or user identity in this contract. The bounded in-memory ID history (256 entries, 120 s after admission for finished requests) rejects replay within the process; it is not durable exactly-once delivery. Do not retry automatically after uncertainty or restart.

The Python helper builds and matches v1 envelopes without HA imports. It is not yet connected to runtime services. All legacy keys and UI remain unchanged. Clock and volume are the initial non-secret vertical slice; additional operations require explicit authorization, lifecycle/evidence and secret-handling design before admission. No final application confirmation yet.

## Sixth migration: managed LC0001 remote authorization

The opt-in `mfr7000_managed_remote` enables the v1 lifecycle, with a dedicated RemoteAuthorization service and mode-0600 atomic `intelbras_mfr_remote_authorization.json` (schema v2). It reuses the tested 30-minute 0x30 and 0x31 encoders, retains the existing exclusive lease and cooldown, and stores pending state before submission. Confirmation requires local acceptance, successful APS delivery and the correlated RX30 success shape. No startup registration, automatic renewal, retries, or remote operation from discovery. Real expiry remains unverified; the local expiry gate is conservative. The code stays local in plaintext with file permissions, not in MQTT or diagnostic logs.

Operations: authorization.inspect {} (local), authorization.register {confirm:OWNER_APPROVED_REPLACE_REMOTE_AUTHORIZATION} (only absent managed record), authorization.adopt {confirm:OWNER_VERIFIED_LEGACY_AUTHORIZATION} (local import of unexpired confirmed legacy record; no RF and no new proof), authorization.renew {} (same code, unexpired confirmed record), authorization.recover {confirm:OWNER_APPROVED_REPLACE_REMOTE_AUTHORIZATION,expected_operation_id} (explicit replacement after at least 45 s, matching expired/uncertain record), remote.lock {} and remote.unlock {} (only confirmed unexpired record). Known 0x31 refusal with correlated APS and acceptance requires review; it does not identify the exact refusal cause. No guessed physical result. Status is non-retained QoS1 on intelbras_mfr/remote_authorization_status; local-only operations use v1 submission not_sent. Pending is never silently cleared after crash. The legacy file is retained; legacy authorization/zero-code remote trial writers are blocked if managed option enabled or managed record exists. Other trial operations remain available under existing arbitration. HA helpers support the envelope but runtime HA remains unchanged.

A new registration may replace the original hub authorization; owner consent and alternate entry are essential. The status record is not a physical inventory. The 45 s correlation window is bounded but RX30/31 do not echo the requested code. Missing confirmation remains uncertain, even after a local deadline. Physical regression of the integrated lifecycle and automatic renewal policy are still release gates.

Every managed 0x31 control now persists control_pending and the control operation ID before transmission, preventing a restart or failed final write from resurrecting the previous confirmed state. Successful correlated RX31 plus APS and local acceptance restores the registered state; known refusal sets review_required. Missing evidence leaves control_pending. authorization.resume {confirm:OWNER_VERIFIED_CONTROL_IDLE,expected_operation_id} is a local-only owner-reviewed recovery for a matching uncertain control after 45 s, with an unexpired registration; it does not assert physical success, validate the remote code, or retransmit. Known refusal cannot use resume. Status includes control_operation_id, and the latest control ID cannot be resent across restart. Earlier operation IDs are still bounded by the v1 expiry and in-process history, not a durable exactly-once ledger.

## Seventh migration: persistent installation timezone

LC0001 now exposes the optional per-device Zigbee2MQTT setting `mfr_time_zone` (IANA text, e.g. America/Sao_Paulo). Zigbee2MQTT is the single configuration owner; no extra JSON settings store or duplicated HA setting is introduced. The extension resolves the active device's option on every requested clock response, and checks it again at queue dispatch. Invalid configured values fail closed; a missing/empty value preserves the previous manual-session compatibility path. Explicit manual synchronization must agree with a configured valid zone. No default host timezone and no radio transmission on startup, option change, or discovery. Automatic response still requires the existing explicit RX24 opt-in, actual validated empty RX24, coalescing, bounded deadline and operation arbitration.

A saved timezone is configuration, not RTC evidence. Time-dependent trial credential creation/edit retains the initialization guard, now satisfied by local acceptance of either manual or requested TX24 in the current process and matching effective zone. Actual RTC application confirmation is not implied; after restart the first valid requested synchronization can initialize this session without a manual command. A change while queued cancels the old request; later genuine RX24 can use the new setting. Real Zigbee2MQTT frontend persistence/upgrade and physical RTC verification remain pending.

MFR 3000 V is independent: its 0x31 control continues using the physically tested eight zero bytes (not ASCII digits) and no 0x30 registration or managed remote authorization. One-shot local command authorization is not the same as a lock-side remote authorization. CBC clock synchronization still uses explicit installation timezone from HA and existing bounded RX18/D6 follow-up only; no speculative periodic or requested clock support is introduced. New timezone option and managed remote option are LC0001-only in this migration. No change to the HA runtime or other model admission.

## Eighth migration: model capability catalogue

The canonical editable data is `custom_components/intelbras_mfr/model_catalog.json`. Its identical distribution copy in the Z2M extension is required because HA and Z2M are installed independently. The packaging check rejects byte drift, duplicate IDs, unverified model capability claims, and invalid HA admission. The JavaScript and Python loaders expose immutable profiles, explicit capability lookup and v1 operation admission. No fallback from an unknown model to the 3000 V capability profile. The existing default model in the HA router is retained exclusively for backward compatibility of the already admitted configuration.

Profiles distinguish recognition, wire family, service selection, physical evidence and HA admission. 3000 V has documented smart-mode limits (100 fingerprints, 100 PINs, 10 temporary PINs), CBC zero-filled remote control field, and existing user policies. LC0001 has experimentally validated RFID, dynamic PIN (300 s), temporary modes, and registered remote authorization; limits remain null rather than guessed, and group scheduling is not observed. Its capability list describes tested operations, not proof that every capability is ready for production or that unlisted hardware features are absent. LC0001 is still not admitted to HA. Unverified 1001 and 4000 retain their previous CBC compatibility route but have null capabilities and no v1 operations.

Both v1 validators consume the catalogue for volume bounds and operation admission. HA identity and existing 3000 V registry capacity constants derive from the same data; VolumeControl reads the selected model rather than assuming six levels. Existing converter exposes, legacy command validators, registry algorithms, UI rendering and runtime v1 dispatch from HA remain unchanged at this stage; they will be migrated with their own regression coverage. No new command, secret format, firmware assumption, or physical transmission is introduced.

## Ninth migration, part 1: documented capacities and credential identities

The official MFR 7000 installation manual (section 2, https://backend.intelbras.com/sites/default/files/2025-01/Manual_instalacao_MFR7000_02-24_site.pdf) lists 100 fingerprints, 100 tags and eight passwords plus administrator. An alternate official shop listing advertises 15 passwords without a verified smart-mode partition. The January 2026 user manual does not establish this split. Catalogue limits for biometrics and RFID are 100; the documented password counts are separate from the unknown smart-mode personal/temporary/dynamic limits. Never enforce the standalone count as a smart-mode limit.

credential_identity.py defines explicit physical identities and a read-only CBC projection. group_registry.py is the LC0001 offline metadata domain, bound to exact model/IEEE, with stable local UUIDs, group/kind/slot identities, temporary category/reference/slot, and one current dynamic record (300 s lifetime). Group naming is local. Reuse preserves retired records. Capacity is local occupancy, not a complete physical inventory. Owner-verified retirement/inactivity does not transmit.

This is part one of the registry migration. Existing CBC Registry and Storage are untouched; no new disk store or HA admission. Durable operation reservations, application evidence correlation, reset/generation handling, schedule editing and integration into a shared persistence envelope remain required. Do not reconstruct credentials from access observations or store PIN values, RFID UIDs or biometric templates. Model-specific domain logic is not a second integration.

## Ninth migration, part 2: shared durable registry infrastructure

RegistryPersistence retains the existing HA Store key, outer version and backup/verification path. Legacy schema 1 data still loads through Registry, with the existing identity migration. The new LC0001 aggregate uses inner schema 2 with an explicit model and IEEE binding, nested group registry and operation journal. The caller must explicitly select LC0001 and the IEEE; neither a populated nor empty legacy file is implicitly converted. Mismatches are refused before HA Store load, without rewriting or rotating the backup. Runtime configuration still selects only the legacy model.

GroupRegistryState provides the first durable slice (permanent bio/PIN/RFID enrollment and deletion). Exactly one active reservation across the group registry, persisted before any future dispatch. Enrollment reserves local capacity without guessing a slot; deletion retains the confirmed record. Restart preserves reserved/uncertain state and never retransmits. Normalized, independently correlated application evidence must match model, IEEE, generation, operation, group, kind and slot; successful delivery alone cannot commit credentials. Explicit owner review of no effect closes a pending reservation locally, not proof of RF success. The adapter that establishes correlation from actual MQTT/RF is still pending.

The shared persistence service serializes group mutations on a copy of the last verified snapshot, validates the aggregate, checkpoints the prior file and verifies the new disk contents before returning. Storage failure latches fault. Arbitrary group snapshots cannot be saved via the legacy API. Tests use temporary real files and a minimal Store fake, including legacy byte preservation, mismatched model/IEEE, competing reservations, restart, failure and malformed data. No live HA Store or physical regression yet. Temporal credential reservations, edit, group removal, generation/reset, authenticated application evidence and HA runtime wiring remain subsequent work.

## Ninth migration, part 3: durable temporal operations

The same schema-2 aggregate and single reservation now cover temporal_create (one-time, scheduled or dynamic), temporal_edit (scheduled only), and temporal_delete (temporary only). temporal_profile.py validates the non-secret profile against the observed encoder restrictions: category 0/32, reference 1–255, 24 h one-time, scheduled 600–86400 s with a weekday mask and increasing daily window, dynamic 300 s. The exact intended UTC validity and daily window are reserved before dispatch; future runtime must use that same profile or refuse, not silently regenerate it. The normalized confirmation carries the submitted profile for correlation (not a claim that RX echoes all fields), model, IEEE, generation, operation ID, kind, slot and application/delivery evidence. No dynamic slot is invented.

The journal retains original and edited profiles; current registry validity changes only after confirmed edit, with stable record UUID. A pending delete does not release the record. A pending create reserves identity/capacity; only one active dynamic record. Explicit owner review of confirmed OTP inactivity before expiry records consumed; scheduled and dynamic expiry requires owner verification and end + 60 s. A pending creation reviewed inactive after expiry does not fabricate a slot or record. Pending edit waits for both possible validity windows plus 60 s, then records verified inactivity rather than guessing which profile took effect. No dynamic deletion, automatic cleanup, secret fields, RF dispatch, HA admission or MQTT change. The earlier schema-2 permanent journal shape remains valid. Runtime evidence correlation, secure PIN provisioning/display, group deletion and generation/reset are still pending.

## Ninth migration, part 4: group deletion and verified factory reset

The shared durable aggregate now reserves deletion of an explicitly owner-verified empty group. Local empty metadata is insufficient: unknown physical credentials may exist. A confirmed group deletion requires independently correlated application success and delivery for the exact operation, model, IEEE, generation, group and group-delete sentinel slot 999. A pending deletion retains the local group and blocks competing mutations. Reuse after confirmation creates a new profile UUID and preserves old metadata and credential history.

Factory reset review is a local-only operation, bound to exact IEEE, expected current generation and explicit OWNER_VERIFIED_FACTORY_RESET confirmation. It is never a reset command. It retires current group and confirmed credential metadata, preserves already consumed/expired/retired rows and all prior operation records, increments generation, and marks a pending operation superseded_reset rather than successful or no-effect. A reset journal entry references the superseded operation and proves generation order. Temporal profile replay incorporates resets; stale-generation replies cannot confirm a closed operation. This intentionally does not restore credentials or migrate an old group identity into a new generation. Storage failure leaves the prior verified snapshot and latches fault.

This is still an offline domain and persistence feature. Before wiring reset review into HA, require explicit authenticated owner authorization, stop all dispatch and enrollment, reconcile the Z2M trial/managed secret stores and invalidate transport/application correlation state. Do not assume a local reset marker clears physical state or the remote authorization store. No MQTT, RF, HA admission, or CBC schema changes in this migration. Tests use real temporary files with a Store fake. Next: connect normalized application evidence and durable operation IDs to the versioned MQTT contract, with restart recovery and no speculative success.

## Ninth migration, part 5a: permanent credential application evidence bridge

The opt-in LC0001-only mfr7000_managed_credentials service admits credential.enroll, credential.delete and group.delete through v1. Requests carry the durable HA operation UUID, generation, group/kind and exact slot for deletes; deletion requires explicit consent. The previously tested 0x36/37 encoders are reused. Legacy credential and group-delete trial writers are blocked by the option or durable mailbox; legacy trial metadata must be empty first. No additional persistent user/credential inventory in Z2M.

The single mode-0600 atomic credential evidence mailbox persists pending before RF; matching enrollment stage 0 and FF with same slot (or exact deletion FF), local acceptance and correlated APS delivery are required before confirmed evidence is persisted and published non-retained QoS1 on intelbras_mfr/credential_evidence_v1. The HA helper builds requests from committed reservations, validates trusted live message binding, commits before building credential.ack, and handles exact duplicate evidence after restart. credential.result explicitly replays confirmed evidence without RF. ACK retains a tombstone; credential.review requires owner-verified no effect and elapsed 120s, local only. New managed writes wait for mailbox acknowledgement/review and a 120s conservative correlation window. Generation mismatch blocks dispatch pending future reset reconciliation. No automatic retries, startup writes or optimistic registry changes. The evidence identifies a correlated application result, not proof of physical state, and the MQTT broker/ACL is the trust boundary; no cryptographic authentication is invented.

This slice is not live HA runtime wiring. Enrollment cancellation via MQTT, progress UI, temporal operations and secure PIN delivery, coordinated reset reconciliation and real hardware regression remain required. The helper accepts a caller-established trusted_live_message flag; the runtime must actually enforce it. Do not resend a reserved operation after restart just because it is still reserved. Physical lock frames do not carry HA operation IDs; correlation is bounded by current target/session/shape/window, not absolute proof against independent concurrent administration. The 120s window is conservative, not yet physically validated.

## Ninth migration, part 5b: temporal credential evidence and private PIN vault

User-facing terminology is unified: LC0001 groups are users in HA, with model-specific physical identity. No separate Groups page is intended.

temporal.create/edit/delete reuse the managed evidence mailbox and exact reserved non-secret profile. PIN generation occurs in Z2M; the existing private mailbox now carries a vault of confirmed temporal PIN material (bounded 256 records, 128 KiB file; not advertised lock capacity). Pending creation secret is persisted before TX; old confirmed profile/secret remain until edit/delete confirmation. Successful RX18/1A/19 or C1, local acceptance and APS are needed to atomically update mailbox and vault before publishing sanitized evidence. No PIN in MQTT requests, results or HA registry. Local-only credential.inactive removes matching private material after verified inactivity. Dynamic deletion is not supported. Legacy trial writers are disabled while managed mailbox exists, and legacy test stores must be empty before new managed dispatch. Existing permanent mailbox schema stays readable.

The HA adapter maps temporal reservations and commits exact profile evidence before ACK; duplicate evidence is idempotent. Profile fields reflect the submitted request, not a claim that the lock echoed all of them. The vault is plaintext mode 0600, not encrypted; owner-only PIN presentation remains a release blocker. No live HA UI, automatic cleanup, coordinated reset, enrollment cancellation or secure PIN retrieval yet. The inactive cleanup request must be wired to durable HA review before use. Pending creation/edit recovery still needs coordinated cross-store inactivity review, and no automatic retry is allowed. Real MQTT trust enforcement and physical regression remain required.

## Ninth migration, part 5c: managed enrollment cancellation and recovery

credential.cancel references the existing enrollment UUID and generation. Only the live matching session, with stage-0 slot observed and local START acceptance, may send CLOSE. The existing exclusive lease and queue deadline apply. The cancel UUID is persisted before RF, so duplicate CLOSE and restart retransmission are refused. FE sentinel closure and cancel APS are reported on credential_progress_v1, not converted into a credential success or no-effect claim. FD is also an observation. A racing matched FF may still confirm a credential. Pending operations without correlated success remain reserved until explicit owner review; no automatic retry. Progress messages contain no PIN or names.

credential.review_expired is a local-only idempotent recovery for pending temporal operations, matching the mailbox UUID and generation, requiring owner-verified inactivity, elapsed correlation window and both possible validity windows plus 60 s. It removes only matching private material, retains a reviewed_inactive tombstone, and never transmits. HA request helper permits review/no-effect and expired review only after the corresponding durable HA review. If Z2M reconciliation fails, the runtime must retry only the local review or block new administrative work, not retransmit the original command. The runtime must serialize this two-store reconciliation. Credential cancellation still needs physical regression and UI wiring; PIN presentation and coordinated reset remain unfinished. No change to CBC control or HA admission.

## Ninth migration, part 5d: sealed PIN presentation primitive

The separately opt-in LC0001 credential.reveal operation takes a freshly generated RSA-2048 SPKI public key, exact current creation UUID, generation, kind, slot and profile, and explicit consent. The vault now persists the original creation UUID and retains it through edits; older entries without this provenance cannot be revealed (no guessed migration). Pending mailbox state, mismatched identity, expired validity or in-flight transmission blocks reveal. A confirmed scheduled credential can be displayed before its start. Local only, no Zigbee transmission. The response is non-retained QoS0 on intelbras_mfr/pin_sealed_v1, RSA-OAEP-SHA256 with a deterministic label binding request UUID, target, deadline and full credential identity. No plaintext PIN in request or response. The existing private vault remains plaintext mode 0600.

The HA PendingPinReveal primitive builds a ten-second ephemeral challenge from the verified current registry, associates it with the authenticated administrator's principal, checks trusted live response binding, rechecks current registry state and consumes the key once. The runtime must actually enforce HA authorization and private WebSocket response routing, destroy pending challenges on disconnect/timeout, never use entity state, Recorder, bus events, logs or public service responses for secrets. This is not a live dashboard endpoint yet. Python cryptography is used for standardized OAEP and cross-language roundtrip tests. MQTT writers with access to administrative /set remain trusted: a malicious authorized writer can submit its own public key; encryption protects passive observers, not a compromised broker or authorized writer. Restrict MQTT ACLs. No cryptographic claim of owner authentication at Z2M. No automatic reveal, retry, startup commands or new HA admission. Pending cross-store reset reconciliation and runtime integration remain release gates.
