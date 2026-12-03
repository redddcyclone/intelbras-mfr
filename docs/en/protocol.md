# Intelbras MFR technical protocol

[Português](../pt-BR/protocolo.md) · [Testing](testing.md) · [Security](security.md)

Reverse-engineering reference for maintaining the converter and extension. The validated reference is MFR 3000 V (`4UYLTLTE`, REXENSE, firmware 1.0.0). This is not an official Intelbras specification. Other models are experimental; matching one opcode does not imply compatibility of all commands.

**Reading the evidence:** counts below were re-extracted on 2026-12-03 from the two available historical captures (`01_aplicativo.pcap`, `02_fechadura.pcap`) with NWK authentication and proprietary plaintext analysis. Zero occurrences in these files does not mean unsupported: the catalog also includes behavior implemented and validated later. Implementation reference: [codec.mjs](../../zigbee2mqtt/external_extensions/intelbras_mfr/codec.mjs), [main.mjs](../../zigbee2mqtt/external_extensions/intelbras_mfr/main.mjs) and [converter](../../zigbee2mqtt/external_converters/intelbras_mfr.mjs) at revision `a4e513b1a15bdc80417eead8b38db97819284608`. The rest of the historical PCAP collection was not reopened for this revision; this is a living catalog, not an exhaustive inventory of all captured traffic.

## 1. Reading a Zigbee message

Think in layers: the network delivers the message to the device; the endpoint identifies an interface, the cluster identifies a message family, and proprietary content identifies the event or operation.

```text
Zigbee network (NWK)
  └─ APS: profile + endpoints + cluster
       └─ Payload (message content)
            └─ proprietary format → type/DP → value
```

| Term | Meaning |
| --- | --- |
| IEEE / EUI-64 | 64-bit device identifier, distinct from the short network address. |
| NWK | Zigbee network layer; the short address may change on reconnection. |
| APS | Layer delivering data between Zigbee applications. |
| Endpoint (EP) | Logical device interface; EP0 is reserved for ZDO, EP1 is the normal lock interface. |
| Profile ID | Interface family: `0x0000` is ZDO, `0x0104` is Home Automation. |
| Cluster | Identifies a service/message family. E.g., battery `0x0001`, proprietary `0x0FA0` (4000 decimal). |
| ZCL | Zigbee Cluster Library, standard commands and attributes. |
| ZDO | Zigbee Device Object for management; MFR also uses its reserved endpoint in a proprietary way. |
| RX / TX | Directions from the coordinator: RX receives from lock, TX sends to lock. |
| Format | First proprietary content byte after removing the sequence and decrypting where applicable. E.g., RX05 means received format 0x05. |
| Opcode / type | Operation or response code inside formats 04/05. |
| DP (data point) | Project term for an RX23 TLV field identifier; does not imply the Tuya protocol. |
| TLV | Type-Length-Value; here also an auxiliary byte. |
| Aux | Auxiliary field; some values are associated with known messages, overall semantics undetermined. |
| BE16 / BE32 | 2-/4-byte big-endian integer (most significant byte first). |
| ACK / confirmation | May indicate transport, application acceptance or physical result; these are not equivalent. |

**Example:** `RX23 / DP08` means a message from the lock on the proprietary cluster, format 0x23, DP field 0x08. Its value `01` indicates an unlocked actuator. Do not confuse DP08 with cluster 0x0008 or ZCL opcode 0x08.

## 2. Interfaces and clusters

| Traffic | Profile | Cluster | Endpoints |
| --- | --- | --- | --- |
| Proprietary | `0x0000` | `0x0FA0` | EP0 → EP0 |
| ZCL Default Response used by transport | `0x0104` | `0x0FA0` | Coordinator EP1 → lock EP0 |
| Standard ZCL telemetry | `0x0104` | Various (below) | EP1 → EP1 |

Use of EP0 is why a conventional converter is insufficient: the extension requires private herdsman APIs. The Default Response (ZCL command `0x0B`) is a separate transport message, not an RX05 reply or an access authorization. The two captures contain 229 EP0 → EP0 proprietary messages and 202 further APS messages on cluster 0x0FA0 under profile 0x0104, EP1 → EP0. The standard clusters below are discovery/telemetry references; not all functional operations have been validated on every model.

| Cluster | ZCL name | Use |
| --- | --- | --- |
| `0x0000` | genBasic | Device identification, model, manufacturer and firmware. |
| `0x0001` | genPowerCfg | Attribute `0x0021`: battery in half-percent units; divide by 2. Implemented. |
| `0x0003` | genIdentify | Zigbee identification; not a proprietary MFR command. |
| `0x0009` | genAlarms | Standard alarm cluster; distinct from RX05 type `0x09`. |
| `0x0019` | genOta | OTA image queries observed; lock firmware upgrade not validated. |
| `0x0020` | genPollCtrl | Battery-device polling/check-in; distinct from proprietary heartbeat. |
| `0x0101` | closuresDoorLock | Standard ZCL interface; not the validated proprietary control interface. |
| `0x0B05` | haDiagnostic | Attribute `0x011D`: lastMessageRssi (signed integer, dBm, measured by lock). Implemented. |

The historical `MFR3000V_v50_33_AUDITORIA_ZCL_PADRAO.md` audit recorded battery and RSSI reports and OTA queries in the larger collection. Lock-measured RSSI is not coordinator-measured LQI.

## 3. Proprietary frame formats

The MFR 3000 V encapsulation uses an outer sequence followed by AES-256-CBC content with PKCS#7 padding, in addition to Zigbee protection. Valid CBC padding is not application authentication. The tables document diagnostic semantics, not transmission vectors.

| Format | Observed direction | Function |
| --- | --- | --- |
| TX04 | Coordinator → lock | Typed requests (opcode). |
| RX05 | Lock → coordinator | Typed replies and states/alerts. |
| RX23 | Lock → coordinator | TLV notifications and clock observation. |
| TX24 | Coordinator → lock | Clock synchronization. |
| RX04 | Not observed in the two captures | Decoder has a no-trailer branch; no evidence in this sample. |
| RX24 | Not observed on MFR 3000 V in this sample | Empty-body heartbeat reported on MFR 7000. |

Format 04/05 contains an opcode, aux byte, length and body. Format 23 contains a five-byte prefix and one or more TLV fields (`DP + aux + length BE16 + value`). In the RX23 prefix, the current code recognizes the clock field when its first byte is zero and the BE32 value is within the supported date range. This is not evidence of a synchronization request. The detailed trailer analysis is retained in the historical section below.

## 4. RX05: response and state catalog

Frame counts in the two captures; lengths in bytes. Aux denotes the observed or decoder-required value, not a general map of that field.

| Type | Aux | Body (B) | PCAPs (n) | Interpretation |
| --- | --- | --- | --- | --- |
| `0x09` | `0x04`* | 1 | 2 | Alert. `00`: repeated fingerprint failures; `01`: PIN; `04`: bolt obstruction; `07`: possible tampering. Other values unclassified. |
| `0x0A` | `0x02` | 4 | 34 | Battery as whole percent (0–100), not half-percent units. Sample: 80%. |
| `0x18` | `0x00` | 7 | 4 | Temporary PIN creation response. |
| `0x19` | `0x00` | 7 | 4 | Temporary PIN deletion response. |
| `0x1A` | `0x00` | 7 | 0 | Scheduled temporary PIN edit response; implemented later. |
| `0x2F` | `0x04` | 1 | 34 | Actuator: `00` unlocked, `01` locked, `02` abnormal/jammed. `02` alone does not identify the cause. |
| `0x31` | `0x00` | 3 | 9 | Remote control response; status `00` indicates device acceptance, not confirmed movement. Other statuses are not success. |
| `0x36` | `0x00` | 9 | 6 | Credential enrollment response (start, readings, completion, failure or cancellation). |
| `0x37` | `0x00` | 9 | 0 | Individual credential removal response; confirmed only when correlated with the operation. |
| `0x39` | `0x01` | 1 | 34 | Correlates with DP08: `00` locked, `01` unlocked. Exact purpose unknown; not an independent state source in the integration. |
| `0xCD` | `0x00` | 17 | 1 | User profile creation response; status `00` and matching echo. |
| `0xCE` | `0x00` | 17 | 0 | Access-policy update response; status `00` and matching echo. |
| `0xCF` | `0x00` | 3 | 1 | User deletion response; status `00` and correlated identity. |
| `0xD3` | `0x04` | 1 | 4 | Reported volume, integer 0 to 5. Zero is valid. |

* Aux `04` was observed for RX05/09 and is required for obstruction and possible-tampering alarms. The repeated-failure decoder does not require this aux. Values `00`/`01` correspond to five consecutive failures in tested MFR 3000 V behavior; thresholds on other models are not confirmed. Do not conflate `2F=02` state with `09=04` or `09=07` alarms.

**Operation status (distinct from actuator state):**

- RX05/36: `00` start, `FC` reading, `FD` failed/expired, `FE` cancellation, `FF` completion. Success requires coherent session, method, ID and other fields; `FF` alone is insufficient. Initial progress indicates expected readings, not completed readings (5 fingerprint / 2 PIN entries on the reference).
- RX05/37: `FF` with correlated identity confirms individual removal; other results are not success.
- RX05/18,19,1A: status `01` indicates reported success and requires reference and credential correlation. Other values are not generically classified.
- RX05/CD,CE,CF: positive status `00` with matching identity and profile echo where applicable.
- RX05/31: status `00` accepted; remote access history and physical state require additional evidence.

## 5. RX23: data point catalog

Counts refer to TLV fields, not frames. Aux `—` means not observed in these two captures or not established here, not zero.

| DP | Observed aux | Value (B) | PCAPs (n) | Interpretation |
| --- | --- | --- | --- | --- |
| `0x01` | `0x02` | 4 | 7 | Fingerprint access. Credential reference in low 16 bits; high bits uninterpreted. |
| `0x02` | — | 4 | 0 | Personal PIN access; credential reference in low 16 bits, validated in later tests. |
| `0x03` | `0x02` | 4 | 2 | Temporary PIN access. The event does not distinguish one-time from scheduled. |
| `0x05` | — | — | 0 | RFID on MFR 7000 per community report. Not observed on MFR 3000 V. |
| `0x07` | `0x02` | 4 | 2 | Opening from inside. Do not attribute a person or credential. |
| `0x08` | `0x01` | 1 | 34 | Actuator position: `00` locked, `01` unlocked (opposite polarity to RX05/2F). |
| `0x16` | `0x01` | 1 | 6 | Observed auxiliary notification; exact meaning undetermined, not operation confirmation by itself. |
| `0x29` | `0x02` | 4 | 6 | Remote opening event; does not itself identify an account or person. |
| `0xD5` | — | 4 | 0 | Administrator PIN access (first value byte `01`); not an ordinary user. |
| `0xD6` | `0x00` | 7 | 11 | Registry change. Category: `00` personal PIN, `02` fingerprint, `03` temporary, `06` user; action: `00` add, `01` remove, `03` edit. D6 reference is not necessarily credential ID. |

**Identities:** user profile, credential ID (method-scoped), temporary PIN reference and D6 reference are not synonyms. A recognized access method may still have an unknown person. Do not publish private values. Neither clock nor actuator state identifies a person.

## 6. Implemented TX command catalog

Functional inventory of commands in the current codec. It omits actuation payloads, secrets and authorization-bypass instructions. Zero in PCAPs indicates a command validated or implemented outside this sample, not lack of support.

| Format / opcode | PCAPs (n) | Operation | Expected evidence |
| --- | --- | --- | --- |
| `0x04` / `0x18` | 4 | Create temporary PIN | RX05/18 + correlation; D6 supporting |
| `0x04` / `0x19` | 4 | Delete temporary PIN | RX05/19 + correlation |
| `0x04` / `0x1A` | 0 | Edit scheduled temporary PIN | RX05/1A + correlation |
| `0x04` / `0x31` | 9 | Remote actuator control | RX05/31 and reported actuator position |
| `0x04` / `0x36` | 1 | Start/cancel fingerprint or PIN enrollment | RX05/36 and correlated session |
| `0x04` / `0x37` | 0 | Remove individual credential | Correlated RX05/37 |
| `0x04` / `0xCD` | 1 | Create user profile | RX05/CD + exact echo |
| `0x04` / `0xCE` | 0 | Update access validity/schedule | RX05/CE + exact echo |
| `0x04` / `0xCF` | 1 | Delete user profile | Correlated RX05/CF |
| `0x04` / `0xD3` | 4 | Set volume (0–5) | RX05/D3 with reported value |
| `0x24` | 4 | Synchronize clock | No identified application ACK; check subsequent RX23 |

**Confirmation:** distinguish adapter submission acceptance, APS delivery, application response and physical position. Clock synchronization uses the installation time zone; subsequent RX23 permits drift measurement but is not an unambiguous TX24 ACK. Periodic lock-initiated synchronization has not been validated. A write operation is not a state query. Full import of existing users/credentials has not been discovered.

## 7. Model and transport variants

| Model | Zigbee modelID | Evidence |
| --- | --- | --- |
| MFR 3000 V | `4UYLTLTE` | Physical reference. AES-CBC RX/TX, 9-byte RX05/RX23 trailer; validated ZStack. |
| MFR 1001 | `gfj5esbz` | RX AES-CBC with trailerless RX05/RX23 per community tests; handled on experimental branch. Writes not validated. Short periodic messages: heartbeat hypothesis, unconfirmed. |
| MFR 4000 | `w1ulysrx` | Known identity; protocol not yet validated. |
| MFR 7000 | `LC0001` | Report of 20 proprietary plaintext RX frames with consistent declared lengths, empty RX24 about every five minutes and RFID DP05. TX unknown. |

Ember reception is experimental; an MFR 7000 report on ZBDongle-E (EmberZNet 7.4.4/EZSP 13) indicates bit `0x0002` in `APPLICATION_ZDO_FLAGS` was necessary in that setup. It does not validate the change for all coordinators. Do not enable automatic encapsulation fallback, generalize trailers or treat reception as proof of writes.

Community sources: [MFR 1001 issue](https://github.com/redddcyclone/intelbras-mfr/issues/2), [MFR 1001 experimental branch](https://github.com/redddcyclone/intelbras-mfr/tree/experimental/mfr1001), [MFR 7000 Zigbee2MQTT report](https://github.com/Koenkk/zigbee2mqtt/issues/31012#issuecomment-7357476825).

## 8. Open questions and limits

- Aux semantics, DP16, exact purpose of RX05/39, high bits of access references and first trailer byte.
- Uncataloged failure statuses, full import of existing users and long-term RTC behavior.
- TX compatibility on other models, alert and heartbeat differences; Ember backend on hardware.
- Consolidate the remainder of the private capture collection when available. Do not assume unseen messages do not exist; keep sanitized evidence and regression tests separate.

## 9. Historical record: nine-byte RX trailer

### Scope and evidence

**Offline, read-only** analysis of historical `01_aplicativo.pcap` and `02_fechadura.pcap` captures of the **MFR 3000 V** (`4UYLTLTE`) connected to the MCA 1002 hub. Frames were decoded after Zigbee NWK authentication and proprietary AES-256-CBC decryption. The outer APS/ZDO sequence byte is not part of the decrypted structures shown below. No network keys, PINs, credential values or sensitive payloads are published here.

- 2,899 captured frames; 1,217 protected NWK frames authenticated (zero MIC failures in the sample).
- 229 proprietary messages recovered on profile `0x0000`, cluster `0x0FA0`, endpoint 0.
- The rows classify the **decrypted frame format**, not an operation opcode (for example, `0x39` is a message type inside RX05).

| Frame format | Observed direction | Capture 01 | Capture 02 | Total | Extra bytes |
| --- | --- | ---: | ---: | ---: | --- |
| `0x05` (RX05) | Lock → hub | 67 | 66 | 133 | **9** |
| `0x23` (RX23) | Lock → hub | 34 | 34 | 68 | **9** |
| `0x04` (TX04) | Hub → lock | 20 | 4 | 24 | **0** |
| `0x24` (TX24) | Hub → lock | 2 | 2 | 4 | **0** |

**Scope limitation:** RX05 and RX23 were the only frame formats **received from the lock in these two captures**. No inbound RX04 or other inbound formats appeared. The current decoder also has a no-trailer branch for potential inbound `0x04`, but this capture set does not validate it. This does **not** establish that all other possible frames, firmware versions or lock models lack a trailer. The outbound TX24 observed here must not be conflated with a possible inbound `0x24` heartbeat in other models.

### Structure after AES-CBC decryption and PKCS#7 unpadding

- **RX05:** `[05][declared length BE16][type][aux][body length BE16][body][9-byte trailer]`. The declared lengths exclude the trailer.
- **RX23:** `[23][declared length BE16][5-byte prefix (partly interpreted; see section 3)][TLV fields][9-byte trailer]`. The declared area ends at `3 + declared length BE16`, followed by the trailer.
- **TX04:** `[04][declared length BE16][type][aux][body length BE16][body]`, without this trailer.
- **TX24:** a separate clock-synchronization structure, without this trailer.

The trailer is **inside the decrypted proprietary plaintext**, but **outside the declared message length**. It is neither PKCS#7 padding nor the Zigbee NWK security MIC.

### Nine-byte trailer contents

All **201/201** RX05 and RX23 frames contained:

```text
XX 00 00 00 00 00 00 00 00
```

- The leading `XX` had **113 distinct values** across the sample.
- The following **eight bytes were zero in all 201 frames**.
- Fixed length does **not** prove the trailer is semantically optional; whether the original hub validates it remains unknown.

#### Identical messages, differing trailers

**17** RX05 / type `0x39` / body `01` frames had the same complete header and body, but six distinct first trailer bytes:

| First byte | Occurrences |
| --- | ---: |
| `4B` | 7 |
| `4A` | 4 |
| `53` | 2 |
| `5C` | 2 |
| `65` | 1 |
| `54` | 1 |

Therefore, `XX` is **not determined solely by the header and body**.

#### Arithmetic pattern, not yet explained

Define an exploratory quantity modulo 256:

```text
residual = (XX - sum_of_header_and_body_bytes) & 0xFF
```

For **24 RX05 responses associated with hub commands** in the sample, the residual was `203, 204, ..., 226` in occurrence order, with no gap across the capture-file boundary. Spontaneous events also exhibit short increasing sequences and resets. This **suggests** an internal counter or other changing state combined with an additive operation. The expression is an **analytical transformation**, not a proven generation or verification algorithm for `XX`.

Open hypotheses include checksum plus counter, internal module-protocol metadata, and control information. There is no proof that the MCA 1002 reads, checks or ignores the trailer. An earlier firmware report identified a generic byte-sum routine at `0x3005D8AC`, but **no data-flow relationship to this trailer has been established**; that routine is not evidence of the trailer algorithm.

### Implementation and compatibility implications

- The MFR 3000 V decoder enforces the **nine-byte length** for RX05/RX23 but does not interpret or validate trailer **contents**. Do not add speculative validation of `XX`.
- Do not extend this requirement automatically to MFR 1001, MFR 7000 or other REXENSE firmware. Each needs independent reception samples and tests.
- Never log raw decrypted plaintext, network keys or credentials for this investigation.
- Establishing semantics requires more correlated sequences and/or a verified reverse-engineered path handling this field in the original hub or lock firmware.

**Status:** framing, direction and byte variation confirmed on this two-capture sample; the first byte's algorithm and purpose remain **undetermined**.
