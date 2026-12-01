# First release candidate: v0.1.0

Status: published as [v0.1.0 public beta](https://github.com/redddcyclone/intelbras-mfr/releases/tag/v0.1.0); maintainer confirmed tagged installation in the isolated HA VM.

## Release notes draft

- Local integration for MFR 3000 V with Zigbee2MQTT and Home Assistant.
- Automatic discovery and bilingual dashboard, reported position, battery, signal and volume.
- Local access history, people, fingerprints, PINs, access schedules and temporary passwords.
- Optional native Zigbee2MQTT lock and volume controls.
- Explicit Home Assistant user delegation and remote access account badges when correlation is unambiguous.
- Bounded event and administrative confirmation recovery, with review of inconclusive operations.

Reference hardware: MFR 3000 V, CC2652P2 / ZStack. Reference software: Home Assistant 2026.11.3, Zigbee2MQTT 2.14.3, zigbee-herdsman 11.2.0. Ember and other lock models are experimental. Keep independent physical access. See the installation and security guides.

## Verification record

- Targeted physical regression: reported passed on the reference hardware, including remote access account badge. Direct retained/duplicate guard exercise and truly simultaneous requests remain unverified.
- Fresh HA setup, simulated MQTT events, persistence and bridge availability: passed in an isolated VM, not a fresh physical radio pairing.
- Marketplace custom repository installation and default-branch update: passed in the isolated VM. Installation of the published v0.1.0 prerelease over the default-branch installation was also confirmed in the same VM. Updating between two distinct tagged versions remains untested.
- CI: successful for the released commit 667d70aa60c85e524a3552125599465b5e00c14c (30 automated tests, hassfest and HACS checks).
- Candidate packaging: explicit inventory, byte/CRC checks and loader import checks. CI artifacts are not releases.

## Remaining work before a stable release

The beta archives and checksums were verified by the release workflow and public beta publication was authorized by the maintainer. Complete remaining privacy, distribution-rights and hardware reviews before a stable release. The release-check command remains a separate gate; this document is not a substitute for its required human review. Do not claim validation of experimental hardware, factory pairing, migration of existing physical credentials or a complete security audit.

Release notes and source archives must distinguish the HA integration (Marketplace) from the separately installed Z2M components.
