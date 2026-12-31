"""Verify built package members, manifests and the delivery copies."""
from pathlib import Path
import hashlib,json,struct,subprocess,zipfile
ROOT=Path(__file__).resolve().parents[2]
sha=lambda b:hashlib.sha256(b).hexdigest()
with zipfile.ZipFile(ROOT/'tproxy-yq.zip') as current:
    assert current.testzip() is None
    gist=json.loads(current.read('Tools/gist-sync-component.json'))
    assert len(set(current.namelist()))==len(current.namelist())
    assert 'Scripts/clashctl_armv7' not in current.namelist()
    assert not any(n.startswith('Tools/kano-f50-helper-bundled') for n in current.namelist())
    for name in ['Scripts/clashctl_arm64','Tools/kano-f50-helper-converter']:
        assert current.getinfo(name).file_size>0 and (current.getinfo(name).external_attr>>16)&0o111
    entry='Tools/kano-f50-helper'
    assert entry in gist['files'] and (current.getinfo(entry).external_attr>>16)&0o111
    assert current.read(entry)==(ROOT/'binary-helper/kano-f50-helper').read_text(encoding='utf-8').encode()
    assert current.read(entry).startswith(b'#!/system/bin/sh\n')
    assert json.loads(current.read('Tools/components.json'))['gist_sync']==gist
    for name,expected in gist['files'].items():assert sha(current.read(name))==expected,name
    assert gist['age_included'] is True and gist['age_builtin'] is True
    assert 'Tools/age' not in gist['files'] and 'Tools/age' not in current.namelist()
    assert not (ROOT/'build/gist-sync/clash/Tools/age').exists()
    assert 'Tools/age.LICENSE' in gist['files'] and 'Tools/kano-gist-sync' in gist['files']
    age=json.loads(subprocess.check_output(['go','list','-m','-json','filippo.io/age'],cwd=ROOT/'gist-sync/native'))
    assert current.read('Tools/age.LICENSE')==(Path(age['Dir'])/'LICENSE').read_bytes()
    binary=current.read('Tools/kano-gist-sync')
    assert binary[:4]==b'\x7fELF' and struct.unpack('<H',binary[18:20])[0]==183
    assert (current.getinfo('Tools/kano-gist-sync').external_attr>>16)&0o111
    assert current.read('Tools/kano-gist-sync')==(ROOT/'build/gist-sync/bin/kano-gist-sync-linux-arm64').read_bytes()
source=(ROOT/'猫猫TProxy.js').read_text(encoding='utf-8');release=json.loads((ROOT/'gist-sync/release.json').read_text())
assert gist['version']==release['version']
assert gist['protocol']==release['protocol']==1
assert 'F50_FULL_COMPONENT_RELEASE' not in source
assert (ROOT/'dist/gist-sync/猫猫TProxy.js').read_bytes()==(ROOT/'猫猫TProxy.js').read_bytes()
assert (ROOT/'dist/gist-sync/tproxy-yq-gistsync-full.zip').read_bytes()==(ROOT/'tproxy-yq.zip').read_bytes()
metadata=subprocess.check_output(['go','version','-m',str(ROOT/'build/gist-sync/bin/kano-gist-sync-linux-arm64')],text=True)
assert 'dep\tfilippo.io/age\t'+age['Version']+'\t' in metadata
assert 'vcs.revision=' not in metadata and 'vcs.modified=' not in metadata,'Git state must not change the rebuilt package hash'
print(json.dumps({'gist_manifest_members':len(gist['files']),'arm64_elf_verified':True},indent=2))
