"""Verify the shipped ARM64 CLI against the official age tools."""
from pathlib import Path
import json,os,subprocess
ROOT=Path(__file__).resolve().parents[2];TOOLS=ROOT/'.cache/gist-sync/tools';BUILD=ROOT/'build/gist-sync'
native=[str(TOOLS/'qemu-aarch64'),str(BUILD/'clash/Tools/kano-gist-sync')]
age=[*native,'age']
legacy=str(TOOLS/'age-amd64/age')
keygen=str(TOOLS/'age-amd64/age-keygen')
identity=subprocess.check_output([keygen],stderr=subprocess.DEVNULL)
recipient=subprocess.check_output([keygen,'-y'],input=identity).decode().strip()
key=next(line for line in identity.splitlines() if not line.startswith(b'#') and line)+b'\n'
plain=b'proxies: []\nrules: [MATCH,DIRECT]\n' * 4096
assert subprocess.check_output([*age,'version']).strip().startswith(b'age v')
for flags in ([],['--armor']):
    cipher=subprocess.check_output([legacy,*flags,'-r',recipient],input=plain)
    assert subprocess.check_output([*age,'decrypt'],input=key+cipher)==plain
    for bad in [cipher[:-20],b'not an age ciphertext']:
        result=subprocess.run([*age,'decrypt'],input=key+bad,capture_output=True)
        assert result.returncode==1 and not result.stdout and result.stderr==b'age: operation failed\n'
    encrypted=subprocess.check_output([*age,'encrypt',*flags,recipient],input=plain)
    read_fd,write_fd=os.pipe()
    with os.fdopen(read_fd,'rb'):
        with os.fdopen(write_fd,'wb') as writer:
            writer.write(key)
        actual=subprocess.check_output([legacy,'-d','-i',f'/proc/self/fd/{read_fd}'],
                                       pass_fds=(read_fd,),input=encrypted)
    assert actual==plain
version=json.loads(subprocess.check_output([*native,'version']))
release=json.loads((ROOT/'gist-sync/release.json').read_text())
assert version['goarch']=='arm64' and version['version']==release['version'] and version['protocol']==release['protocol']
helper_env=dict(os.environ,KANO_F50_HELPER_ENTRY='1')
helper=json.loads(subprocess.check_output([*native,'version'],env=helper_env))
assert helper['goarch']=='arm64' and 'convert-subscription' in helper['commands']
alias=json.loads(subprocess.check_output([native[0],'-0','kano-f50-helper-linux-arm64',native[1],'version']))
assert alias==helper
print('PASS ARM64 built-in age binary and armor interoperability, corruption rejection, Gist and helper entry points under QEMU')
