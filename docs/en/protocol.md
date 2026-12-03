# Proprietary protocol: RX message trailer (MFR 3000 V)

[Português](../pt-BR/protocolo.md) · [Testing](testing.md)

## Scope and evidence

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

## Structure after AES-CBC decryption and PKCS#7 unpadding

- **RX05:** `[05][declared length BE16][type][aux][body length BE16][body][9-byte trailer]`. The declared lengths exclude the trailer.
- **RX23:** `[23][declared length BE16][5-byte opaque prefix][TLV fields][9-byte trailer]`. The declared area ends at `3 + declared length BE16`, followed by the trailer.
- **TX04:** `[04][declared length BE16][type][aux][body length BE16][body]`, without this trailer.
- **TX24:** a separate clock-synchronization structure, without this trailer.

The trailer is **inside the decrypted proprietary plaintext**, but **outside the declared message length**. It is neither PKCS#7 padding nor the Zigbee NWK security MIC.

## Nine-byte trailer contents

All **201/201** RX05 and RX23 frames contained:

```text
XX 00 00 00 00 00 00 00 00
```

- The leading `XX` had **113 distinct values** across the sample.
- The following **eight bytes were zero in all 201 frames**.
- Fixed length does **not** prove the trailer is semantically optional; whether the original hub validates it remains unknown.

### Identical messages, differing trailers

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

### Arithmetic pattern, not yet explained

Define an exploratory quantity modulo 256:

```text
residual = (XX - sum_of_header_and_body_bytes) & 0xFF
```

For **24 RX05 responses associated with hub commands** in the sample, the residual was `203, 204, ..., 226` in occurrence order, with no gap across the capture-file boundary. Spontaneous events also exhibit short increasing sequences and resets. This **suggests** an internal counter or other changing state combined with an additive operation. The expression is an **analytical transformation**, not a proven generation or verification algorithm for `XX`.

Open hypotheses include checksum plus counter, internal module-protocol metadata, and control information. There is no proof that the MCA 1002 reads, checks or ignores the trailer. An earlier firmware report identified a generic byte-sum routine at `0x3005D8AC`, but **no data-flow relationship to this trailer has been established**; that routine is not evidence of the trailer algorithm.

## Implementation and compatibility implications

- The MFR 3000 V decoder enforces the **nine-byte length** for RX05/RX23 but does not interpret or validate trailer **contents**. Do not add speculative validation of `XX`.
- Do not extend this requirement automatically to MFR 1001, MFR 7000 or other REXENSE firmware. Each needs independent reception samples and tests.
- Never log raw decrypted plaintext, network keys or credentials for this investigation.
- Establishing semantics requires more correlated sequences and/or a verified reverse-engineered path handling this field in the original hub or lock firmware.

**Status:** framing, direction and byte variation confirmed on this two-capture sample; the first byte's algorithm and purpose remain **undetermined**.
