"""Local distribution checks and explicit-inventory packaging."""
from __future__ import annotations
import argparse
import ast
import json
from pathlib import Path, PurePosixPath
import re
import subprocess
import tempfile
import zipfile

ROOT = Path(__file__).resolve().parents[1]
DOMAIN = 'intelbras_mfr'
HA = f'custom_components/{DOMAIN}/'
Z2M_ROOT = 'zigbee2mqtt/'
Z2M = tuple(Z2M_ROOT + name + '/' for name in ('external_converters', 'external_extensions', 'device_icons'))
LICENSE_FILES = ('LICENSE', 'NOTICE', 'THIRD_PARTY.md')
RELEASE_GATES = (
    'code_and_documentation_rights_confirmed', 'image_redistribution_rights_confirmed',
    'z2m_gpl_distribution_review_completed', 'physical_regression_passed',
    'real_clean_install_passed', 'public_version_and_metadata_approved',
    'official_ci_passed', 'marketplace_install_upgrade_passed',
    'final_privacy_review_passed', 'public_distribution_authorized',
)


def inspect():
    paths = json.loads((ROOT / 'tools/source_inventory.json').read_text())
    assert len(paths) == len(set(paths)), 'duplicate inventory path'
    # HACS installs the tracked HA tree, while the manual archive uses this
    # inventory. Both distributions must contain exactly the same sources.
    tracked = subprocess.check_output(['git', '-C', str(ROOT), 'ls-files', '-z']).decode().split('\0')
    assert set(paths) == {p for p in tracked if p.startswith((HA, Z2M_ROOT))}, 'Tracked source inventory mismatch'
    assert not any(re.search(r'\.(pcapng?|sqlite3?|db|pem|key|log)$|(^|/)\.storage(/|$)', p, re.I)
                   for p in tracked), 'Unexpected private/runtime file in tracked source'
    for name in paths:
        rel = PurePosixPath(name)
        assert not rel.is_absolute() and '..' not in rel.parts and '\\' not in name, name
        assert name.startswith((HA, *Z2M)), name
        p = ROOT / name
        assert p.is_file() and not any(x.is_symlink() for x in [p, *p.parents] if x != ROOT.parent), name
        assert p.suffix in {'.py', '.js', '.mjs', '.json', '.yaml', '.png'}, name
        if p.suffix == '.py':
            ast.parse(p.read_text(encoding='utf-8'), filename=name)
        elif p.suffix == '.json':
            json.loads(p.read_text(encoding='utf-8'))
        elif p.suffix in {'.js', '.mjs'}:
            subprocess.run(['node', '--check', str(p)], check=True, capture_output=True)
    hacs = json.loads((ROOT / 'hacs.json').read_text())
    manifest = json.loads((ROOT / HA / 'manifest.json').read_text())
    assert manifest['domain'] == DOMAIN and re.fullmatch('[a-z0-9_-]+', DOMAIN)
    assert re.fullmatch(r'\d+\.\d+\.\d+', manifest['version']), 'Review version handling before changing release scheme'
    assert hacs['name'] == manifest['name'] and not hacs.get('content_in_root') and not hacs.get('zip_release')
    assert (ROOT / HA / 'brand/icon.png').is_file()
    assert sorted(p.name for p in (ROOT / 'custom_components').iterdir() if p.is_dir()) == [DOMAIN]
    assert (ROOT / 'README.md').is_file()
    ha = [p for p in paths if p.startswith(HA)]
    z2m = [p for p in paths if p.startswith(Z2M)]
    required = {
        'external_converters/intelbras_mfr.mjs',
        'external_extensions/intelbras_mfr-aps.mjs',
        'device_icons/mfr3000v.png',
        *(f'external_extensions/intelbras_mfr/{module}.mjs' for module in
          ('main', 'common', 'models', 'wire', 'codec', 'codec-cbc', 'codec-lc0001',
           'persistence', 'operations-lc0001', 'operations-mfr3000v', 'transaction-coordinator', 'operation-contract', 'remote-authorization', 'managed-credentials', 'temporal-profile', 'pin-reveal', 'reset-reconciliation', 'transport', 'zstack', 'ember')),
    }
    required.add('external_extensions/intelbras_mfr/model_catalog.json')
    assert set(z2m) == {Z2M_ROOT + name for name in required}, 'Z2M inventory mismatch'
    ha_catalog = ROOT / HA / 'model_catalog.json'
    z2m_catalog = ROOT / Z2M_ROOT / 'external_extensions/intelbras_mfr/model_catalog.json'
    assert ha_catalog.read_bytes() == z2m_catalog.read_bytes(), 'Model catalogue copies differ'
    catalogue = json.loads(ha_catalog.read_text(encoding='utf-8'))
    assert catalogue['schema_version'] == 1
    profiles = catalogue['models']
    assert len({p['id'] for p in profiles}) == len(profiles), 'Duplicate model ID'
    assert catalogue['legacy_ha_model_id'] in {p['id'] for p in profiles if p['ha_admitted']}
    for profile in profiles:
        if profile['validation'] == 'unverified':
            assert profile['capabilities'] is None and not profile['ha_admitted']
        if profile['ha_admitted']:
            assert profile['validation'] == 'physically_validated' and profile['capabilities'] is not None
        capabilities = profile['capabilities']
        if capabilities is None:
            continue
        assert capabilities['evidence'] == profile['validation']
        assert set(capabilities['credential_limits']) == set(capabilities['credential_kinds'])
        assert all(limit is None or type(limit) is int and limit > 0 for limit in capabilities['credential_limits'].values())
        assert len(capabilities['volume_levels']) == len(set(capabilities['volume_levels']))
        assert len(capabilities['contract_v1']) == len(set(capabilities['contract_v1']))
        if capabilities['remote_authorization'] == 'zero_bytes':
            assert not any(op.startswith('authorization.') for op in capabilities['contract_v1'])
    actual = {p.relative_to(ROOT).as_posix() for p in (ROOT / Z2M_ROOT).rglob('*') if p.is_file()}
    assert actual == set(z2m), 'Unexpected or missing Z2M source files'
    loader = (ROOT / Z2M_ROOT / 'external_extensions/intelbras_mfr-aps.mjs').as_uri()
    subprocess.run(['node', '--input-type=module', '-e',
                    'const m = await import(process.argv[1]); if (typeof m.default !== "function") throw Error("Invalid extension export");',
                    loader], check=True)
    print(f'Local checks: {len(paths)} source files; HA {len(ha)}; Z2M {len(z2m)}; version {manifest["version"]}')
    for name in LICENSE_FILES:
        root = ROOT / name
        assert root.is_file() and not root.is_symlink(), name
        assert not any(p != root for base in (ROOT / 'custom_components', ROOT / 'zigbee2mqtt') for p in base.rglob(name)), f'duplicate {name}'
    return manifest, ha, z2m


def build(manifest, groups):
    output = ROOT / 'dist'
    output.mkdir(exist_ok=True)
    for kind, paths in zip(('ha', 'z2m'), groups):
        entries = {name.removeprefix(Z2M_ROOT) if kind == 'z2m' else name: name for name in paths}
        assert len(entries) == len(paths) and not set(entries).intersection(LICENSE_FILES)
        entries.update({name: name for name in LICENSE_FILES})
        dest = output / f'intelbras_mfr-{manifest["version"]}-{kind}.zip'
        with zipfile.ZipFile(dest, 'w', zipfile.ZIP_DEFLATED) as z:
            for archive_name, source_name in sorted(entries.items()):
                z.write(ROOT / source_name, archive_name)
        with zipfile.ZipFile(dest) as z:
            assert z.testzip() is None and set(z.namelist()) == set(entries)
            for archive_name, source_name in entries.items():
                assert z.read(archive_name) == (ROOT / source_name).read_bytes(), archive_name
            if kind == 'z2m':
                with tempfile.TemporaryDirectory() as tmp:
                    z.extractall(tmp)
                    loader = Path(tmp) / 'external_extensions/intelbras_mfr-aps.mjs'
                    # Also exercise a temporary sibling loader, as used by Z2M.
                    temporary_loader = loader.with_name('intelbras_mfr-load-check.mjs')
                    temporary_loader.write_bytes(loader.read_bytes())
                    subprocess.run(['node', '--input-type=module', '-e',
                                    'const m = await import(process.argv[1]); if (typeof m.default !== "function") throw Error("Invalid extension export");',
                                    temporary_loader.as_uri()], check=True)
        print(f'{dest.name}: {len(entries)} files, CRC and bytes OK')


def release_check(manifest, review_path):
    missing = []
    model_source = (ROOT / HA / 'model_catalog.py').read_text(encoding='utf-8')
    if not re.search(r'^EXPERIMENTAL_LC0001_BUILD = False: missing.append('real codeowners')
    if not manifest.get('issue_tracker'): missing.append('issue_tracker URL')
    if 'github.com/' not in manifest.get('documentation', ''): missing.append('project documentation URL (review this check if hosted elsewhere)')
    review = json.loads(Path(review_path).read_text(encoding='utf-8'))
    if review.get('selected_license') != 'Apache-2.0': missing.append('license selection review')
    if review.get('public_version') != manifest['version'] or review.get('planned_tag') != 'v' + manifest['version']:
        missing.append('public version/tag mismatch')
    flags = review.get('gates', {})
    if set(flags) != set(RELEASE_GATES): missing.append('release gate schema mismatch')
    missing.extend(key for key in RELEASE_GATES if flags.get(key) is not True)
    if missing:
        raise SystemExit('Publication blocked: ' + ', '.join(missing))
    print('Basic publication metadata present; human review and official CI still required.')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    action = parser.add_mutually_exclusive_group(required=True)
    action.add_argument('--check', action='store_true')
    action.add_argument('--build', '--draft', dest='build', action='store_true')
    action.add_argument('--release-check', metavar='REVIEW_JSON', type=Path)
    args = parser.parse_args()
    manifest, ha, z2m = inspect()
    if args.build: build(manifest, (ha, z2m))
    if args.release_check: release_check(manifest, args.release_check)
, model_source, re.M):
        missing.append('experimental HA admission disabled')
    if not manifest.get('codeowners'): missing.append('real codeowners')
    if not manifest.get('issue_tracker'): missing.append('issue_tracker URL')
    if 'github.com/' not in manifest.get('documentation', ''): missing.append('project documentation URL (review this check if hosted elsewhere)')
    review = json.loads(Path(review_path).read_text(encoding='utf-8'))
    if review.get('selected_license') != 'Apache-2.0': missing.append('license selection review')
    if review.get('public_version') != manifest['version'] or review.get('planned_tag') != 'v' + manifest['version']:
        missing.append('public version/tag mismatch')
    flags = review.get('gates', {})
    if set(flags) != set(RELEASE_GATES): missing.append('release gate schema mismatch')
    missing.extend(key for key in RELEASE_GATES if flags.get(key) is not True)
    if missing:
        raise SystemExit('Publication blocked: ' + ', '.join(missing))
    print('Basic publication metadata present; human review and official CI still required.')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    action = parser.add_mutually_exclusive_group(required=True)
    action.add_argument('--check', action='store_true')
    action.add_argument('--build', '--draft', dest='build', action='store_true')
    action.add_argument('--release-check', metavar='REVIEW_JSON', type=Path)
    args = parser.parse_args()
    manifest, ha, z2m = inspect()
    if args.build: build(manifest, (ha, z2m))
    if args.release_check: release_check(manifest, args.release_check)
