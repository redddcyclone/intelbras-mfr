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
| main.mjs | Existing application coordinator; still contains experimental workflows, to be decomposed next. |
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
