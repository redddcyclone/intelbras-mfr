# Distribution / Distribuição

## Repository layout

- `custom_components/intelbras_mfr/`: Home Assistant integration, dashboard, translations and artwork.
- `zigbee2mqtt/external_converters/intelbras_mfr.mjs`: Zigbee2MQTT external converter.
- `zigbee2mqtt/external_extensions/intelbras_mfr-aps.mjs`: Zigbee2MQTT external extension loader (required for proprietary operations).
- `zigbee2mqtt/external_extensions/intelbras_mfr/`: required extension modules (main, common, codec, persistence, transport selection, ZStack backend and experimental Ember backend). Keep this directory intact.
- `zigbee2mqtt/device_icons/mfr3000v.png`: optional device image.
- `hacs.json`: Marketplace metadata.

## Building packages

From the repository root, with Python and Node.js installed:

```sh
python3 tools/package.py --check
python3 tools/package.py --build
```

The build creates separate HA and Z2M ZIP files in `dist/`. The HA package retains `custom_components/`; the Z2M package strips the repository-only `zigbee2mqtt/` prefix so its component paths are relative to the Z2M data directory. The explicit inventory excludes runtime data and experimental files. License notices are stored once at the repository root and included at the root of each standalone distribution archive. Copy only the component directories into the application configuration; no license subdirectory is required. The build verifies module imports through a temporary loader in the extracted Z2M package. These commands perform local checks, not hardware tests or official Marketplace validation, and do not publish anything.

## Installation boundaries

Marketplace manages only the HA integration. Install the converter and extension in the Z2M data directory, following the [English](en/installation.md) or [Portuguese](pt-BR/installation.md) installation guide. Use matching revisions of the Z2M files. See the [security guide](en/security.md) before enabling external JavaScript or control commands.

## Maintainers

Keep the Git tag and manifest version consistent (`v` prefix on the tag). Review CI results, test changes and review the distribution contents before creating a release. Storage schemas and browser cache keys are independent of the public version.

## Candidate validation (2026-12-01)

Reference ZStack/MFR 3000 V: user-reported targeted physical regression, including credential management, temporary PINs, access recovery, delegated permissions and remote account badge. Isolated HA VM: discovery, dashboard setup, simulated telemetry/access, restart persistence and bridge offline/online recovery passed. Marketplace installation over the manually installed candidate passed in the same isolated VM, including dashboard and data preservation after restart. The maintainer also confirmed the subsequent Marketplace update and restart from 13158ad to 289951c. This validates the default-branch update flow. The maintainer also confirmed installation of the published v0.1.0 prerelease in the same VM. An update between two tagged releases remains untested. These tests do not validate a fresh radio pairing, Ember or other models. A retained restart publication arrived before the MQTT guard; no unintended action was observed, but this is not a direct guard test. Fully overlapping controls remain unverified on hardware. No release gates are automatically waived by this merge.

Marketplace is built into HA 2026.11+. Keep `hacs.json` and the HACS validation action; no separate HACS installation is needed. Before the first GitHub release, Marketplace installs the default branch. The custom repository installation and subsequent default-branch update passed in the isolated VM. Installation of the v0.1.0 tagged prerelease passed; recheck the update between tagged releases when a subsequent version is available. See https://contributors.home-assistant.io/marketplace/how-it-works/.

The validation workflow builds separate HA and Z2M archives and exposes them as a CI artifact with SHA-256 checksums. These are candidate builds, not published releases. Match the archives to the exact commit and check the CI result before distribution.

## Publishing a beta

The maintainer explicitly requests a beta by committing `.github/release-request.json` with a full validated main commit SHA, successful validation run ID, matching version tag, `prerelease: true`, and a versioned notes file. The release workflow verifies the candidate's CI, archived source bytes, checksums, and exact inventory before creating a draft and publishing it as a prerelease. It refuses existing releases and tags, never overwrites assets, and does not use a personal token. For a new beta, update the request only after review and successful candidate CI. The existing `tools/package.py --release-check` remains the separate full-release human-review gate; beta publication does not assert all of its gates passed. The initial beta is authorized by the maintainer, with the remaining physical and privacy-review limitations documented in the release notes and validation record.

## Development maintenance

The merged experimental branch was retired after confirming its complete ancestry in `main`. The one-time deletion workflow is removed. Incremental deployment is now manual-only: use it when maintaining an existing development installation with a known installed commit SHA. Normal public installations use the Marketplace and matching Z2M release package. Validation and beta publication remain active. The last release request is retained as a publication record; ordinary code or documentation changes do not request a new release.
