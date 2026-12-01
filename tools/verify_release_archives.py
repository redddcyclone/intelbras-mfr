"""Verify candidate packages against the exact validated Git checkout."""
import hashlib
import json
from pathlib import Path, PurePosixPath
import re
import subprocess
import sys
import zipfile

source, assets = map(Path, sys.argv[1:3])
version = sys.argv[3]
assert re.fullmatch(r'\d+\.\d+\.\d+', version)
ha = 'custom_components/intelbras_mfr/'
z2m = 'zigbee2mqtt/'
inventory = json.loads((source / 'tools/source_inventory.json').read_text())
assert len(inventory) == len(set(inventory))
assert all(p.startswith((ha, z2m)) and not PurePosixPath(p).is_absolute()
           and '..' not in PurePosixPath(p).parts for p in inventory)
tracked = subprocess.check_output(['git', '-C', str(source), 'ls-files', '-z']).decode().split('\0')
assert set(inventory) == {p for p in tracked if p.startswith((ha, z2m))}
assert not any(re.search(r'\.(pcapng?|sqlite3?|db|pem|key|log)$|(^|/)\.storage(/|$)', p, re.I)
               for p in tracked), 'Unexpected private/runtime file in source archive'
manifest = json.loads((source / ha / 'manifest.json').read_text())
assert manifest['version'] == version
names = {kind: f'intelbras_mfr-{version}-{kind}.zip' for kind in ('ha', 'z2m')}
assert {p.name for p in assets.iterdir()} == {*names.values(), 'SHA256SUMS'}
checks = {}
for line in (assets / 'SHA256SUMS').read_text().splitlines():
    digest, name = line.split()
    assert name in names.values() and name not in checks and re.fullmatch(r'[a-f0-9]{64}', digest)
    checks[name] = digest
assert set(checks) == set(names.values())
for kind, name in names.items():
    path = assets / name
    assert hashlib.sha256(path.read_bytes()).hexdigest() == checks[name]
    mapping = {p if kind == 'ha' else p.removeprefix(z2m): p
               for p in inventory if p.startswith(ha if kind == 'ha' else z2m)}
    mapping.update({p: p for p in ('LICENSE', 'NOTICE', 'THIRD_PARTY.md')})
    with zipfile.ZipFile(path) as archive:
        assert archive.testzip() is None
        assert len(archive.namelist()) == len(mapping)
        assert set(archive.namelist()) == set(mapping)
        for destination, original in mapping.items():
            assert archive.read(destination) == (source / original).read_bytes(), destination
    print(f'{name}: SHA-256, CRC, inventory and source bytes verified')
