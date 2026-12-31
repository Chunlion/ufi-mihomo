'use strict';

const test = require('node:test');
const { spawnSync } = require('node:child_process');
const { fs, path, assert, shell, shellApi, quote, temp, write, source } = require('./optimization_harness');
const yq = process.env.F50_TEST_YQ;
const config = 'secret: existing-secret\nproxies:\n  - {name: Test, type: socks5, server: example.com, port: 1080}\n';

function installCase(options = {}) {
  const dir = temp(), root = path.join(dir, 'clash'), pkg = path.join(dir, 'package');
  const writePackage = (relative, text) => write(pkg, relative, text);
  writePackage('Scripts/clashctl_arm64', options.controller ?? '#!/bin/sh\necho F50_CONTROLLER=8.0.0-compat.2.3\n');
  writePackage('Tools/f50-controller.version', '8.0.0-compat.2.3\n');
  const coreScript = version => `#!/bin/sh\n[ "$1" = -v ] || exit 1\necho "Mihomo Meta ${version} android arm64"\n`;
  writePackage('Proxy/Clash.Core', options.packageVersion ? coreScript(options.packageVersion) : '#!/bin/sh\necho Mihomo-test\n');
  writePackage('Tools/yq_linux_arm64', `#!/bin/sh\nexec ${quote(yq)} "$@"\n`);
  writePackage('Proxy/config.yaml', options.invalidConfig ? 'rules: [\n' : options.config ?? config);
  writePackage('Tools/template.yaml', config);
  writePackage('Tools/template.base.yaml', config);
  const startOutput = options.startOutput || 'START_STATE=started_verified_process';
  writePackage('Scripts/Clash.Service', `#!/bin/sh
if [ "$1" = version ]; then echo F50_CONTROLLER=8.0.0-compat.2.3; exit 0; fi
${options.verifyStopped ? 'case "$1" in verify-stopped|verify-clean) exit 0 ;; esac' : ''}
echo started > "$CLASH_ROOT/started"
printf '%s\\n' ${quote(startOutput)}
exit ${options.startRc || 0}
`);
  writePackage('Proxy/WebUI/zashboard/index.html', '<title>zashboard</title><script src="./assets/main.js"></script>');
  writePackage('Proxy/WebUI/zashboard/manifest.webmanifest', '{"name":"zashboard","short_name":"zashboard"}');
  writePackage('Proxy/WebUI/zashboard/registerSW.js', 'register');
  writePackage('Proxy/WebUI/zashboard/assets/main.js', 'zashboard');
  const components = path.resolve(__dirname,'../../build/gist-sync/clash');
  if (!options.legacy) for (const rel of ['Tools/kano-gist-sync','Tools/age.LICENSE','Tools/gist-sync-component.json','Scripts/Clash.GistSync','Scripts/Clash.ConfigCommit']) writePackage(rel,fs.readFileSync(path.join(components,rel)));
  if (options.missing) fs.rmSync(path.join(pkg, options.missing));
  if (options.old) {
    write(root, 'Proxy/config.yaml', config + 'custom-old: retained\n');
    write(root, 'Proxy/Clash.Core', options.tightSpace ? Buffer.alloc(512 * 1024) : 'old core');
    if (options.installedVersion) {
      const live = write(root, 'Proxy/Clash.Core', coreScript(options.installedVersion));
      fs.chmodSync(live, 0o755);
      write(root, 'Tools/mihomo.version', options.packageVersion + '\n');
    }
    if (options.largeProvider) write(root, 'Proxy/proxies/local.yaml', Buffer.alloc(512 * 1024));
    write(root, 'Scripts/Clash.Service', '#!/bin/sh\necho START_STATE=started_verified_process\n');
    if (options.stopped) write(root, 'Policy/stopped', 'explicit stop');
  }
  const zip = write(dir, 'upload.zip', 'mock archive');
  const cleanupFault = options.stagingCleanupFailure ? write(dir, 'cleanup-fault', 'once') : '';
  const interruptFault = options.interruptDuringCleanup ? write(dir, 'interrupt-fault', 'once') : '';
  const api = shellApi(source, `buildF50HttpSubscriptionPatchScript = () => 'true'; buildF50OriginalServicePatchScript = () => ${JSON.stringify(options.patchFailure ? 'false' : 'true')}; rotateClashLogCmd = () => ''; ${options.lowSpace ? '' : "dataSpaceGuardCmd = () => '';"}`);
  const mocks = `
${options.lowSpace ? 'df() { printf "Filesystem 1K-blocks Used Available Use%% Mounted\\\\nfixture 100000 99000 1000 99%% /data\\\\n"; }' : ''}
${options.panelPostcheckFailure ? 'f50_validate_zashboard() { case "$1" in "$F50_ROOT/"*) echo F50_ERROR=missing_main_asset; return 1;; *) return 0;; esac; }' : ''}
f50_limit() {
 shift
 case "$1" in
 */Tools/kano-gist-sync) if [ "$2" = start-daemon ]; then printf resumed > ${quote(path.join(root,'gist-resumed'))}; return 0; fi; ${options.runtimeProbeFailure ? 'echo \'{"ok":true,"version":"1.0.0-rc4","protocol":1}\'; return 1;' : ''} ${options.futureVersion ? 'echo \'{"ok":true,"version":"1.1.0","protocol":1}\'; return 0;' : ''} shift; ${quote(path.resolve(__dirname,'../../build/gist-sync/bin/kano-gist-sync-linux-amd64'))} "$@";;
 *) "$@";;
 esac
}
${options.tightSpace ? 'df() { echo header; echo "fixture 100000 48544 51456 49% /data"; }' : ''}
unzip() {
  if [ "$1" = -Z1 ]; then printf '%s\\n' ${quote(options.unsafeZip ? '../escape' : 'Scripts/clashctl_arm64')} ${options.missing === 'Proxy/Clash.Core' ? '' : 'Proxy/Clash.Core'}; return 0; fi
  if [ "$1" = -l ]; then echo '4096 10 files'; return 0; fi
  if [ "$1" = -q ]; then cp -R ${quote(pkg + '/.')} "$4/"; return $?; fi
  return 1
}
f50_inspect() {
  F50_OLD_RUNNING=${options.running ? 1 : 0}; F50_OLD_FOUND=${options.old ? 1 : 0}
  ${options.unknownLockEntry ? 'printf foreign > "$F50_DATA/clash.install.lock.d/unknown"' : ''}
  echo F50_INSPECT_OK=1
}
f50_clean_environment() {
  clean_calls=$((\${clean_calls:-0} + 1))
  ${interruptFault ? `if [ -f ${quote(interruptFault)} ]; then rm -f ${quote(interruptFault)}; kill -TERM "$$"; fi` : ''}
  if [ ${options.rollbackCleanupFailure ? 1 : 0} = 1 ] && [ "$clean_calls" -gt 1 ]; then return 1; fi
  return ${options.cleanupFailure ? 1 : 0}
}
f50_drop_detached_tun_rules() { return 0; }
f50_disable_unsupported_ipv6_dns_hijack() { return 0; }
f50_verify_zashboard_endpoint() { return ${options.panelFailure ? 1 : 0}; }
${options.lockCleanupFailure ? 'rmdir() { case "$1" in */clash.install.lock.d) return 1;; esac; command rmdir "$@"; }' : ''}
${options.backupRenameFailure || options.commitFailure || options.rollbackRenameFailure ? `mv() {
  ${options.backupRenameFailure ? 'case "$1:$2" in "$F50_ROOT":"$F50_ROOT".rollback.install.*) return 1;; esac' : ''}
  ${options.commitFailure ? '[ "$1" != "$PKG" ] || [ "$2" != "$F50_ROOT" ] || return 1' : ''}
  ${options.rollbackRenameFailure ? '[ "$1" != "$BACKUP" ] || [ "$2" != "$F50_ROOT" ] || return 1' : ''}
  command mv "$@"
}` : ''}
${cleanupFault ? `rm() { case "$1:$2" in -rf:*/.f50-install.*) if [ -f ${quote(cleanupFault)} ]; then command rm -f ${quote(cleanupFault)}; return 1; fi;; esac; command rm "$@"; }` : ''}
`;
  let install;
  if (options.staged) {
    const inspect = api.inspect(true).replace('f50_inspect || exit 1', () => mocks + '\nf50_inspect || exit 1');
    const receipt = shell(inspect, { F50_ROOT: root });
    assert.equal(receipt.status, 0, receipt.stderr);
    const file = receipt.stdout.match(/F50_PATCH=(.+):[a-f0-9]{64}/)[1];
    if (options.tamper) fs.appendFileSync(file, 'false\n');
    const staged = '/data/' + path.basename(file);
    install = api.install(zip, receipt.stdout.replace(file, staged)).replace(staged, file);
  } else install = api.install(zip);
  const script = install.replace('# The transaction owns staging', () => mocks + '\n# The transaction owns staging');
  const execute = () => shell(script, { F50_ROOT: root.replace(/\\/g, '/') });
  return { dir, root, result: execute(), execute };
}

for (const tamper of [true, false]) test('staged patch / ' + (tamper ? 'reject changed script before activation' : 'rollback after failed start'), { skip: !yq }, () => {
  const { dir, root, result } = installCase({ old: true, running: true, staged: true, tamper, startRc: 124 });
  try {
    assert.equal(result.status, 1);
    assert.match(result.stdout, tamper ? /F50_INSTALL_CODE=service_patch_failed/ : /F50_ROLLBACK=restored$/m);
    if (tamper) assert.doesNotMatch(result.stdout, /F50_ROLLBACK=/);
    assert.equal(fs.readFileSync(path.join(root, 'Proxy/Clash.Core'), 'utf8'), 'old core');
  } finally { fs.rmSync(dir, { recursive: true, force: true }); }
});

test('failed rollback retains the old backup and reports blocked cleanup', { skip: !yq }, () => {
  const { dir, result } = installCase({ old: true, running: true, startRc: 124, rollbackCleanupFailure: true });
  try {
    assert.equal(result.status, 1);
    assert.match(result.stdout, /^F50_ROLLBACK=blocked_by_cleanup$/m);
    const match = result.stdout.match(/^F50_RECOVERY_BACKUP=(.+)$/m);
    assert.ok(match);
    assert.equal(fs.readFileSync(path.join(match[1], 'Proxy/Clash.Core'), 'utf8'), 'old core');
    assert.ok(fs.readdirSync(dir).some(name => name.startsWith('.f50-install.')));
  } finally { fs.rmSync(dir, { recursive: true, force: true }); }
});

test('failed rollback rename retains the old configuration and the recovery directory', { skip: !yq }, () => {
  const c = installCase({ old: true, running: true, startRc: 124, rollbackRenameFailure: true });
  try {
    assert.equal(c.result.status, 1, c.result.stdout + c.result.stderr);
    assert.match(c.result.stdout, /^F50_ROLLBACK=restore_directory_failed$/m);
    const backup = c.result.stdout.match(/^F50_RECOVERY_BACKUP=(.+)$/m)?.[1];
    const work = c.result.stdout.match(/^F50_RECOVERY_WORK=(.+)$/m)?.[1];
    assert.ok(backup);
    assert.ok(work);
    assert.equal(fs.readFileSync(path.join(backup, 'Proxy/Clash.Core'), 'utf8'), 'old core');
    assert.match(fs.readFileSync(path.join(backup, 'Proxy/config.yaml'), 'utf8'), /custom-old: retained/);
    assert.ok(fs.existsSync(work));
    assert.doesNotMatch(c.result.stdout, /^KANO_INSTALL_OK=1$/m);
  } finally { fs.rmSync(c.dir, { recursive: true, force: true }); }
});

test('installation interruption preserves the old configuration and permits a complete retry', { skip: !yq }, () => {
  const { dir, root, result, execute } = installCase({ old: true, running: true, interruptDuringCleanup: true });
  try {
    assert.equal(result.status, 1, result.stdout + result.stderr);
    assert.match(result.stdout, /^F50_INSTALL_CODE=interrupted$/m);
    assert.match(result.stdout, /^F50_ROLLBACK=restored_stopped$/m);
    assert.equal(fs.readFileSync(path.join(root, 'Proxy/Clash.Core'), 'utf8'), 'old core');
    assert.match(fs.readFileSync(path.join(root, 'Proxy/config.yaml'), 'utf8'), /custom-old: retained/);
    assert.equal(fs.existsSync(path.join(dir, 'clash.install.lock.d')), false);
    const retry = execute();
    assert.equal(retry.status, 0, retry.stdout + retry.stderr);
    assert.match(retry.stdout, /^F50_INSTALL_TRANSACTION_STATE=complete$/m);
    assert.match(retry.stdout, /^KANO_INSTALL_OK=1$/m);
    assert.match(fs.readFileSync(path.join(root, 'Proxy/config.yaml'), 'utf8'), /custom-old: retained/);
  } finally { fs.rmSync(dir, { recursive: true, force: true }); }
});

for (const [name, options, status] of [
  ['new installation', {}, 'installed_running'],
  ['running upgrade', { old: true, running: true }, 'installed_running'],
  ['explicitly stopped upgrade', { old: true, stopped: true }, 'installed_stopped'],
  ['running upgrade with stale stop latch', { old: true, stopped: true, running: true }, 'installed_running'],
  ['old installation without explicit stop latch', { old: true }, 'installed_running'],
]) {
  test(name, { skip: !yq }, () => {
    const { dir, root, result } = installCase(options);
    try {
      assert.equal(result.status, 0, result.stderr + result.stdout);
      assert.match(result.stdout, new RegExp('F50_INSTALL_STATUS=' + status));
      assert.equal(fs.existsSync(path.join(root, 'started')), status === 'installed_running');
      if (options.old) assert.match(fs.readFileSync(path.join(root, 'Proxy/config.yaml'), 'utf8'), /custom-old: retained/);
      assert.match(fs.readFileSync(path.join(root, 'Proxy/config.yaml'), 'utf8'), /secret: existing-secret/);
    } finally { fs.rmSync(dir, { recursive: true, force: true }); }
  });
}

for (const [installedVersion, packageVersion, keep] of [
  ['v1.19.36', 'v1.19.35', true],
  ['v1.19.36', 'v1.19.9', true],
  ['v1.19.35', 'v1.19.36', false],
  ['v1.19.36', 'v1.19.36', false],
  ['v1.20.0-alpha', 'v1.19.36', false],
]) test(`component update / installed ${installedVersion}, package ${packageVersion}`, { skip: !yq }, () => {
  const { dir, root, result } = installCase({ old: true, running: true, installedVersion, packageVersion });
  try {
    assert.equal(result.status, 0, result.stderr + result.stdout);
    assert.match(result.stdout, /^F50_INSTALL_STATUS=installed_running$/m);
    assert.equal(/^F50_CORE_PRESERVED=newer_installed$/m.test(result.stdout), keep);
    const actual = spawnSync(path.join(root, 'Proxy/Clash.Core'), ['-v'], { encoding: 'utf8' });
    assert.equal(actual.status, 0, actual.stderr);
    assert.equal(actual.stdout.trim(), 'Mihomo Meta ' + (keep ? installedVersion : packageVersion) + ' android arm64');
  } finally { fs.rmSync(dir, { recursive: true, force: true }); }
});

for (const [name, options, fits] of [
  ['full package replaces old core', {}, true],
  ['full package copies provider data', { largeProvider: true }, false],
  ['patch copies old core', { missing: 'Proxy/Clash.Core' }, false],
]) test('upgrade space check / ' + name, { skip: !yq }, () => {
  const { dir, result } = installCase({ old: true, tightSpace: true, ...options });
  try {
    assert.equal(result.status, fits ? 0 : 1, result.stdout + result.stderr);
    assert.match(result.stdout, fits ? /^KANO_INSTALL_OK=1$/m : /^F50_INSTALL_CODE=data_space_insufficient_for_archive$/m);
    if (!fits) assert.match(result.stdout, /^F50_SPACE_KB=available:51456 required:\d+$/m);
  } finally { fs.rmSync(dir, { recursive: true, force: true }); }
});

test('fresh install defers activation on a confirmed offline service error', { skip: !yq }, () => {
  const { dir, root, result } = installCase({ startOutput: 'F50_ERROR=dial tcp: network is unreachable', startRc: 1, verifyStopped: true });
  try {
    assert.equal(result.status, 0, result.stdout + result.stderr);
    assert.match(result.stdout, /^F50_INSTALL_STATUS=installed_waiting_network$/m);
    assert.ok(fs.existsSync(path.join(root, 'Policy/stopped')));
  } finally { fs.rmSync(dir, { recursive: true, force: true }); }
});

test('first installation without subscriptions installs components and keeps the core stopped', { skip: !yq }, () => {
  const { dir, root, result } = installCase({ config: 'proxies: []\nrules: [MATCH,DIRECT]\n' });
  try {
    assert.equal(result.status, 0, result.stdout + result.stderr);
    assert.match(result.stdout, /^F50_INSTALL_STATUS=installed_needs_configuration$/m);
    assert.match(result.stdout, /^F50_CONFIG_STATE=missing_subscription$/m);
    assert.match(result.stdout, /^KANO_INSTALL_OK=1$/m);
    assert.equal(fs.existsSync(path.join(root, 'started')), false);
    assert.equal(fs.existsSync(path.join(root, 'Policy/stopped')), true);
  } finally { fs.rmSync(dir, { recursive: true, force: true }); }
});

for (const [name, providers, ready] of [
  ['empty HTTP URL', { Empty: { type: 'http', url: '' } }, false],
  ['missing HTTP URL', { Empty: { type: 'http' } }, false],
  ['trailing empty HTTP URL', { Valid: { type: 'http', url: 'https://example.test/sub' }, Empty: { type: 'http', url: '' } }, false],
  ['valid HTTP URL', { Valid: { type: 'http', url: 'https://example.test/sub' } }, true],
]) {
  test('installation preflight handles ' + name, { skip: !yq }, () => {
    const { dir, root, result } = installCase({ config: config + 'proxy-providers: ' + JSON.stringify(providers) + '\n' });
    try {
      assert.equal(result.status, ready ? 0 : 1, result.stdout + result.stderr);
      if (ready) {
        assert.match(result.stdout, /^F50_INSTALL_STATUS=installed_running$/m);
        assert.match(result.stdout, /^F50_CONFIG_STATE=ready$/m);
      } else {
        assert.match(result.stdout, /^F50_INSTALL_CODE=invalid_subscription$/m);
        assert.match(result.stdout, /^F50_INSTALL_COMPONENTS_OK=0$/m);
        assert.doesNotMatch(result.stdout, /^F50_ROLLBACK=|^KANO_INSTALL_OK=1$/m);
      }
      assert.equal(fs.existsSync(path.join(root, 'started')), ready);
    } finally { fs.rmSync(dir, { recursive: true, force: true }); }
  });
}

for (const [name, options, code] of [
  ['low data space', { old: true, lowSpace: true }, 'data_space_low'],
  ['panel postcheck failure', { old: true, panelPostcheckFailure: true }, 'panel_postcheck_failed'],
  ['unsafe ZIP path', { unsafeZip: true }, 'unsafe_archive_path'],
  ['missing controller', { missing: 'Scripts/clashctl_arm64' }, 'missing_controller'],
  ['unexecutable controller', { controller: '#!/bin/sh\nexit 126\n' }, 'controller_not_executable'],
  ['controller without the protocol marker', { controller: '#!/bin/sh\necho unrelated-command\n' }, 'controller_protocol_mismatch'],
  ['missing fresh core', { missing: 'Proxy/Clash.Core' }, 'missing_core'],
  ['missing YAML component', { missing: 'Tools/yq_linux_arm64' }, 'yaml_parser_not_executable'],
  ['invalid YAML', { invalidConfig: true }, 'config_probe_failed'],
  ['start timeout', { old: true, running: true, startRc: 124 }, 'start_timeout'],
  ['invalid core config', { old: true, running: true, startOutput: 'F50_ERROR=original_config_invalid', startRc: 1 }, 'invalid_config'],
  ['network application failure', { old: true, running: true, startOutput: 'F50_ERROR=iptables_apply_failed', startRc: 8 }, 'network_apply_failed'],
  ['route failure on fresh install', { startOutput: 'F50_ERROR=route: network is unreachable', startRc: 1, verifyStopped: true }, 'network_apply_failed'],
  ['service patch failure', { old: true, running: true, patchFailure: true }, 'service_patch_failed'],
  ['backup rename failure', { old: true, running: true, backupRenameFailure: true }, 'backup_rename_failed'],
  ['candidate activation rename failure', { old: true, running: true, commitFailure: true }, 'commit_failed'],
]) {
  test(name + ' preserves failure code and old installation', { skip: !yq }, () => {
    const { dir, root, result } = installCase(options);
    try {
      assert.equal(result.status, 1, result.stderr + result.stdout);
      assert.match(result.stdout, new RegExp('^F50_INSTALL_CODE=' + code + '$', 'm'));
      assert.ok(!result.stdout.includes('KANO_INSTALL_OK=1'));
      if (options.old) {
        if (options.lowSpace || options.patchFailure || options.missing?.startsWith('Tools/') || options.runtimeProbeFailure) assert.ok(!result.stdout.includes('F50_ROLLBACK='), 'candidate failure never enters activation');
        else assert.match(result.stdout, /^F50_ROLLBACK=restored$/m);
        assert.equal(fs.readFileSync(path.join(root, 'Proxy/Clash.Core'), 'utf8'), 'old core');
        assert.match(fs.readFileSync(path.join(root, 'Proxy/config.yaml'), 'utf8'), /custom-old: retained/);
      }
    } finally { fs.rmSync(dir, { recursive: true, force: true }); }
  });
}

test('panel HTTP failure reports a warning and retains successfully started components', { skip: !yq }, () => {
  const { dir, root, result } = installCase({ old: true, running: true, panelFailure: true });
  try {
    assert.equal(result.status, 0, result.stdout + result.stderr);
    assert.match(result.stdout, /^F50_HEALTH_PANEL=failed$/m);
    assert.match(result.stdout, /^F50_INSTALL_COMPONENTS_OK=1$/m);
    assert.match(result.stdout, /^KANO_INSTALL_OK=1$/m);
    assert.ok(!result.stdout.includes('F50_ROLLBACK=restored'));
    assert.ok(fs.existsSync(path.join(root, 'started')));
  } finally { fs.rmSync(dir, { recursive: true, force: true }); }
});

for (const option of ['lockCleanupFailure', 'unknownLockEntry', 'stagingCleanupFailure']) {
  test('successful installation with ' + option + ' reports finalization failure and permits only safe retry', { skip: !yq }, () => {
    const { dir, root, result, execute } = installCase({ [option]: true });
    try {
      assert.equal(result.status, 1, result.stdout + result.stderr);
      assert.match(result.stdout, /^F50_INSTALL_COMPONENTS_OK=1$/m);
      assert.match(result.stdout, /^F50_INSTALL_TRANSACTION_STATE=finalize_failed$/m);
      assert.match(result.stdout, /^KANO_INSTALL_OK=0$/m);
      assert.ok(!result.stdout.includes('F50_ROLLBACK='));
      assert.ok(fs.existsSync(path.join(root, 'started')));
      const retry = execute();
      if (option === 'stagingCleanupFailure') {
        assert.equal(retry.status, 0, retry.stdout + retry.stderr);
        assert.match(retry.stdout, /^F50_INSTALL_TRANSACTION_STATE=complete$/m);
      } else {
        assert.equal(retry.status, 1);
        assert.match(retry.stdout, /^F50_INSTALL_CODE=installation_busy$/m);
        if (option === 'unknownLockEntry') assert.equal(fs.readFileSync(path.join(dir, 'clash.install.lock.d/unknown'), 'utf8'), 'foreign');
      }
    } finally { fs.rmSync(dir, { recursive: true, force: true }); }
  });
}

test('repeated full update preserves legacy private identity and exact settings bytes', {skip:!yq},()=>{
 const c=installCase({old:true,stopped:true});
 try {
  assert.equal(c.result.status,0,c.result.stdout+c.result.stderr);
  const settings='{"url":"https://gist.githubusercontent.com/fixture/0123456789abcdef/raw/one.age","intervalHours":24,"auto":false}\n';
  const key='fixture-private-identity-never-log\n';
  const notes='{"192.168.0.2":"phone"}\n';
  write(c.root,'Tools/device_notes.json',notes);
  write(c.root,'Tools/gist-sync/settings.conf',settings);write(c.root,'Tools/gist-sync/sources/fixture/identity.txt',key);
  fs.chmodSync(path.join(c.root,'Tools/gist-sync/sources/fixture/identity.txt'),0o600);
  for(let i=0;i<2;i++){
   const r=c.execute();assert.equal(r.status,0,r.stdout+r.stderr);
   assert.equal(fs.readFileSync(path.join(c.root,'Tools/gist-sync/settings.conf'),'utf8'),settings);
   assert.equal(fs.readFileSync(path.join(c.root,'Tools/gist-sync/sources/fixture/identity.txt'),'utf8'),key);
   assert.equal(fs.statSync(path.join(c.root,'Tools/gist-sync/sources/fixture/identity.txt')).mode&0o777,0o600);
   assert.equal(fs.readFileSync(path.join(c.root,'Tools/device_notes.json'),'utf8'),notes);
  }
 }finally{fs.rmSync(c.dir,{recursive:true,force:true});}
});

test('full update drops standalone age and the installed ARM64 program reads and writes age backups', { skip: !yq }, () => {
  const c = installCase({ old: true, stopped: true });
  try {
    assert.equal(c.result.status, 0, c.result.stdout + c.result.stderr);
    const tools = path.resolve(__dirname, '../../.cache/gist-sync/tools');
    const age = path.join(tools, 'age-amd64/age');
    const qemu = process.env.F50_TEST_QEMU || path.join(tools, 'qemu-aarch64');
    const installed = path.join(c.root, 'Tools/kano-gist-sync');
    const oldAge = write(c.root, 'Tools/age', fs.readFileSync(age));
    const saved = ['Tools/gist-sync/identity.key', 'Tools/gist-sync/sources/fixture/identity.enc']
      .map((name, i) => {
        const bytes = require('node:crypto').randomBytes(i ? 120 : 32);
        const file = write(c.root, name, bytes);
        fs.chmodSync(file, 0o600);
        return { file, bytes };
      });
    const update = c.execute();
    assert.equal(update.status, 0, update.stdout + update.stderr);
    assert.match(update.stdout, /KANO_INSTALL_OK=1/);
    assert.ok(!fs.existsSync(oldAge));
    for (const { file, bytes } of saved) {
      assert.ok(fs.readFileSync(file).equals(bytes));
      assert.equal(fs.statSync(file).mode & 0o777, 0o600);
    }
    const manifest = JSON.parse(fs.readFileSync(path.join(c.root, 'Tools/gist-sync-component.json')));
    assert.equal(manifest.age_builtin, true);
    assert.equal(manifest.age_included, true);
    assert.ok(!Object.hasOwn(manifest.files, 'Tools/age'));
    const run = (binary, args, input) => {
      const result = spawnSync(binary, args, { cwd: c.root, input });
      assert.ifError(result.error);
      assert.equal(result.status, 0, path.basename(binary) + ' failed');
      return result.stdout;
    };
    const builtin = (args, input) => run(qemu, [installed, 'age', ...args], input);
    assert.match(builtin(['version']).toString(), /^age \S+\n$/);
    const keygen = age + '-keygen';
    const key = run(keygen, []).toString().split('\n').find(line => line && !line.startsWith('#')) + '\n';
    const recipient = run(keygen, ['-y'], key).toString().trim();
    const original = Buffer.from('rules:\r\n  - MATCH,DIRECT\r\n');
    const legacy = run(age, ['-a', '-r', recipient], original);
    assert.deepEqual(builtin(['decrypt'], Buffer.concat([Buffer.from(key), legacy])), original);
    const backup = write(c.dir, 'backup.age', builtin(['encrypt', recipient], original));
    assert.deepEqual(run(age, ['-d', '-i', '-', backup], key), original);
    assert.ok(!fs.readdirSync(c.dir, { recursive: true }).some(name => path.basename(name) === 'identity.txt'));
  } finally { fs.rmSync(c.dir, { recursive: true, force: true }); }
});

test('upgrade preserves hidden custom provider and rule files referenced by the configuration', { skip: !yq }, () => {
  const c = installCase({ old: true, stopped: true });
  try {
    assert.equal(c.result.status, 0, c.result.stdout + c.result.stderr);
    const provider = 'proxies: [{name: Local, type: socks5, server: example.com, port: 1080}]\n';
    const rules = 'payload: [DOMAIN,example.com]\n';
    write(c.root, 'Proxy/.provider.yaml', provider);
    write(c.root, 'Proxy/.rules/direct.yaml', rules);
    write(c.root, 'Proxy/config.yaml', config + 'proxy-providers:\n  custom: {type: file, path: ./.provider.yaml}\nrule-providers:\n  custom: {type: file, behavior: classical, path: ./.rules/direct.yaml}\n');
    const result = c.execute();
    assert.equal(result.status, 0, result.stdout + result.stderr);
    assert.equal(fs.readFileSync(path.join(c.root, 'Proxy/.provider.yaml'), 'utf8'), provider);
    assert.equal(fs.readFileSync(path.join(c.root, 'Proxy/.rules/direct.yaml'), 'utf8'), rules);
  } finally { fs.rmSync(c.dir, { recursive: true, force: true }); }
});

for(const options of [{futureVersion:true},{missing:'Tools/gist-sync-component.json'},{missing:'Tools/age.LICENSE'},{missing:'Tools/kano-gist-sync'},{runtimeProbeFailure:true},{legacy:true}]) {
 test('compatible package installs without release pins '+JSON.stringify(options),{skip:!yq},()=>{
  const c=installCase(options);
  try {assert.equal(c.result.status,0,c.result.stdout+c.result.stderr);assert.match(c.result.stdout,/KANO_INSTALL_OK=1/);}
  finally {fs.rmSync(c.dir,{recursive:true,force:true});}
 });
}

test('legacy online update retains installed GistSync and its settings',{skip:!yq},()=>{
 const c=installCase({legacy:true,old:true,stopped:true});
 try {
  assert.equal(c.result.status,0,c.result.stdout+c.result.stderr);
  const components=path.resolve(__dirname,'../../build/gist-sync/clash');
  const files=['Tools/kano-gist-sync','Scripts/Clash.GistSync','Scripts/Clash.ConfigCommit'];
  for(const rel of files)write(c.root,rel,fs.readFileSync(path.join(components,rel)));
  const legacyAge=fs.readFileSync(path.resolve(__dirname,'../../.cache/gist-sync/tools/age-amd64/age'));
  write(c.root,'Tools/age',legacyAge);
  const settings='{"auto":false,"intervalHours":24}\n';
  write(c.root,'Tools/gist-sync/settings.conf',settings);
  const result=c.execute();assert.equal(result.status,0,result.stdout+result.stderr);
  for(const rel of files)assert.deepEqual(fs.readFileSync(path.join(c.root,rel)),fs.readFileSync(path.join(components,rel)));
  assert.deepEqual(fs.readFileSync(path.join(c.root,'Tools/age')),legacyAge);
  assert.equal(fs.readFileSync(path.join(c.root,'Tools/gist-sync/settings.conf'),'utf8'),settings);
 }finally{fs.rmSync(c.dir,{recursive:true,force:true});}
});

for(const auto of [false,true])for(const subscriptionAuto of [false,true])test('installation resumes enabled Gist or subscription scheduling '+JSON.stringify({auto,subscriptionAuto}),{skip:!yq},()=>{
 const c=installCase({old:true,stopped:true});try{
  write(c.root,'Tools/gist-sync/settings.conf',JSON.stringify({auto}));
  write(c.root,'Tools/subscription-settings.json',JSON.stringify({auto:subscriptionAuto,intervalHours:6}));
  const result=c.execute();assert.equal(result.status,0,result.stdout+result.stderr);
  assert.equal(fs.existsSync(path.join(c.root,'gist-resumed')),auto||subscriptionAuto);
  assert.deepEqual(JSON.parse(fs.readFileSync(path.join(c.root,'Tools/subscription-settings.json'),'utf8')),{auto:subscriptionAuto,intervalHours:6});
 }finally{fs.rmSync(c.dir,{recursive:true,force:true});}
});
