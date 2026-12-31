"""Build GistSync from repository sources and refresh the complete component package."""
from pathlib import Path
import gzip,hashlib,json,os,shutil,subprocess,sys,tempfile,urllib.request,zipfile
from gist_test_tools import CACHE, fetch
from update_package_core import CORE, VERSION_FILE, COMPONENTS, core_metadata

ROOT=Path(__file__).resolve().parents[1]
BUILD=ROOT/'build/gist-sync'
PACKAGE=ROOT/'tproxy-yq.zip'
RELEASE=json.loads((ROOT/'gist-sync/release.json').read_text(encoding='utf-8'))
OWNED={'Tools/kano-gist-sync','Tools/kano-f50-helper','Tools/age.LICENSE','Scripts/Clash.GistSync','Scripts/Clash.ConfigCommit','Tools/gist-sync-component.json','Tools/full-component-release.json'}
OBSOLETE={'Tools/age','Scripts/clashctl_armv7','Tools/kano-f50-helper-bundled','Tools/kano-f50-helper-bundled-armv7','Tools/mosdns_arm64'}
sha=lambda b:hashlib.sha256(b).hexdigest()

def package_source():
    """The 64 MB component package ships as a release asset; fetch it when the checkout has none."""
    if PACKAGE.is_file():return PACKAGE
    url=os.environ.get('F50_PACKAGE_URL','https://github.com/Chunlion/ufi-mihomo/releases/latest/download/tproxy-yq.zip')
    with urllib.request.urlopen(url,timeout=300) as response,tempfile.NamedTemporaryFile(dir=ROOT,prefix='.package-',suffix='.zip',delete=False) as tmp:
        shutil.copyfileobj(response,tmp);temporary=Path(tmp.name)
    os.replace(temporary,PACKAGE)
    print(f'downloaded component package from {url}')
    return PACKAGE

def refresh_core(files, metadata):
    spec=json.loads((ROOT/'gist-sync/test-tools.json').read_text(encoding='utf-8'))['mihomo']
    android=spec['android_arm64_v8']
    data=files.get(CORE,b'')
    if sha(data)!=android['binary_sha256']:
        archive=CACHE/Path(android['source']).name
        compressed=archive.read_bytes() if archive.is_file() else b''
        if sha(compressed)!=android['archive_sha256']:
            compressed=fetch(android['source'],archive,android['archive_sha256'])
        data=gzip.decompress(compressed)
    core=core_metadata(data,spec['version'])
    if core['core_sha256']!=android['binary_sha256']:
        raise SystemExit('Android Mihomo binary checksum mismatch')
    files[CORE]=data
    files[VERSION_FILE]=(spec['version']+'\n').encode()
    metadata['core']=core

def build_native(arch, output):
    version=RELEASE['version']
    env=dict(os.environ,GOOS='linux',GOARCH=arch,CGO_ENABLED='0')
    output.parent.mkdir(parents=True,exist_ok=True)
    subprocess.run(['go','build','-buildvcs=false','-trimpath',f'-ldflags=-s -w -buildid= -X main.version={version}','-o',str(output),'.'],
                   cwd=ROOT/'gist-sync/native',env=env,check=True)

def main():
    if '--prepare-package' in sys.argv[1:]:
        package_source()
        return
    BUILD.mkdir(parents=True,exist_ok=True)
    package_source()
    # sync_gist_plugin uses build_plugin.js once for the plugin, ConfigCommit and profiles.
    subprocess.run(['node','scripts/sync_gist_plugin.js'],cwd=ROOT,check=True)
    release=RELEASE
    for arch in ['arm64','amd64']:
        build_native(arch, BUILD/f'bin/kano-gist-sync-linux-{arch}')
    tools=BUILD/'clash/Tools';tools.mkdir(parents=True,exist_ok=True)
    shutil.copyfile(BUILD/'bin/kano-gist-sync-linux-arm64',tools/'kano-gist-sync')
    wrapper=(ROOT/'binary-helper/kano-f50-helper').read_text(encoding='utf-8')
    (tools/'kano-f50-helper').write_text(wrapper,encoding='utf-8',newline='\n')
    (tools/'age').unlink(missing_ok=True)
    age_module=subprocess.check_output(['go','list','-m','-f','{{.Dir}}','filippo.io/age'],cwd=ROOT/'gist-sync/native',text=True).strip()
    shutil.copyfile(Path(age_module)/'LICENSE',tools/'age.LICENSE')
    # QEMU runs the staged tools directly, before ZIP permissions take effect.
    for name in ('kano-gist-sync','kano-f50-helper'):
        (tools/name).chmod(0o755)
    names=sorted(OWNED-{'Tools/full-component-release.json','Tools/gist-sync-component.json'})
    manifest={'version':release['version'],'protocol':release['protocol'],'platform':'linux-arm64','age_included':True,'age_builtin':True,'files':{n:sha((BUILD/'clash'/n).read_bytes()) for n in names}}
    (tools/'gist-sync-component.json').write_text(json.dumps(manifest,indent=2)+'\n',encoding='utf-8',newline='\n')
    with zipfile.ZipFile(PACKAGE) as z:
        files={i.filename:z.read(i) for i in z.infolist() if not i.is_dir() and i.filename not in OWNED
               and i.filename not in OBSOLETE and not i.filename.startswith('Tools/imosdns/')}
    with tempfile.TemporaryDirectory(dir=BUILD) as temporary_service:
        service=Path(temporary_service)/'Clash.Service'
        service.write_bytes(files['Scripts/Clash.Service'])
        subprocess.run(['node','scripts/refresh_package_service.js',str(service)],cwd=ROOT,check=True)
        files['Scripts/Clash.Service']=service.read_bytes()
    metadata=json.loads(files[COMPONENTS])
    refresh_core(files,metadata)
    metadata.pop('mosdns',None)
    metadata['full_package_version']=release['version'];metadata['gist_sync']=manifest
    files[COMPONENTS]=(json.dumps(metadata,indent=2)+'\n').encode()
    for name in OWNED-{'Tools/full-component-release.json'}:files[name]=(BUILD/'clash'/name).read_bytes()
    with tempfile.NamedTemporaryFile(dir=PACKAGE.parent,prefix='.gist-package-',suffix='.zip',delete=False) as tmp:temporary=Path(tmp.name)
    try:
        with zipfile.ZipFile(temporary,'w',zipfile.ZIP_DEFLATED,compresslevel=6) as z:
            for name,data in sorted(files.items()):
                info=zipfile.ZipInfo(name,(2026,10,15,0,0,0));info.create_system=3;info.compress_type=zipfile.ZIP_DEFLATED
                executable=name.startswith('Scripts/') or name in {'Tools/kano-gist-sync','Tools/yq_linux_arm64','Proxy/Clash.Core'} or name.startswith('Tools/kano-f50-helper')
                info.external_attr=(0o100755 if executable else 0o100644)<<16;z.writestr(info,data)
        os.replace(temporary,PACKAGE)
    finally:temporary.unlink(missing_ok=True)
    subprocess.run(['node','scripts/build_plugin.js','--check'],cwd=ROOT,check=True)
    output=ROOT/'dist/gist-sync';output.mkdir(parents=True,exist_ok=True)
    shutil.copyfile(PACKAGE,output/'tproxy-yq-gistsync-full.zip')
    shutil.copyfile(ROOT/'猫猫TProxy.js',output/'猫猫TProxy.js')
    report={'version':release['version'],'go':subprocess.check_output(['go','version'],text=True).strip(),
            'plugin_sha256':sha((ROOT/'猫猫TProxy.js').read_bytes()),'package_sha256':sha(PACKAGE.read_bytes()),'native_sha256':{a:sha((BUILD/f'bin/kano-gist-sync-linux-{a}').read_bytes()) for a in ['arm64','amd64']},'manifest':manifest}
    (BUILD/'build.json').write_text(json.dumps(report,indent=2)+'\n',encoding='utf-8')
    print(json.dumps({k:v for k,v in report.items() if k!='manifest'},indent=2))

if __name__=='__main__':main()
