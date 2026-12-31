'use strict';

// 导出配置包时按名称兜底：mac_bypass.txt 是 tproxy 模式下 device_bypass 的派生镜像，
// 从未保存过网络设置的设备上本来就不存在，缺它不该让整份导出失败。
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { execFileSync } = require('node:child_process');
const { readSourceSection } = require('../../scripts/source_sections');
const { shellFunction } = require('./plugin_source');
const source = fs.readFileSync(path.resolve(__dirname, '../..', '猫猫TProxy.js'), 'utf8');

const canRunSh = (() => {
  try {
    execFileSync('sh', ['-c', 'exit 0'], { stdio: 'ignore' });
    return true;
  } catch {
    return false;
  }
})();

const copyBackupFile = () => {
  const block = readSourceSection(source, 'export_config_package');
  const copy = shellFunction(block, 'copy_backup_file');
  assert.ok(block.indexOf('${copyBackupFilesCmd}') > block.indexOf(copy), 'missing copy_backup_file markers');
  // 模板里的 JS 插值在设备端才求值，这里换成 no-op，只跑分支逻辑。
  return copy.split('\n')
    .map(line => (/\$\{shellQuote\(/.test(line) ? '            :' : line.replaceAll('\\\\', '\\'))).join('\n');
};

const runPacked = (calls) => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'f50-pack-'));
  const file = path.join(dir, 'probe.sh');
  fs.writeFileSync(file, ['set -e', 'PKG_DIR=$(mktemp -d)', 'packed_count=0', 'omitted_count=0', copyBackupFile(), ...calls].join('\n'));
  return execFileSync('sh', [file], { encoding: 'utf8' });
};

test('a missing mac_bypass.txt is defaulted instead of failing the export', { skip: !canRunSh && 'sh unavailable' }, () => {
  const out = runPacked([
    'copy_backup_file /nonexistent/mac mac_bypass.txt',
    'test -f "$PKG_DIR/mac_bypass.txt"',
    'test ! -s "$PKG_DIR/mac_bypass.txt"',
    'echo COUNT=$packed_count',
  ]);
  assert.match(out, /DEFAULTED: mac_bypass\.txt/);
  assert.match(out, /COUNT=1/);
});

test('optional list keeps mac_bypass.txt next to device_bypass.txt', () => {
  assert.match(copyBackupFile(), /sub_user_agent\.conf\|mac_bypass\.txt\|device_bypass\.txt/);
});

test('config.yaml stays a hard requirement', { skip: !canRunSh && 'sh unavailable' }, () => {
  assert.throws(
    () => runPacked(['copy_backup_file /nonexistent/config config.yaml', 'echo SHOULD_NOT_REACH']),
    (error) => {
      const stdout = String(error.stdout || '');
      assert.match(stdout, /MISSING_REQUIRED: config\.yaml/);
      assert.doesNotMatch(stdout, /SHOULD_NOT_REACH/, 'set -e must abort the export right away');
      return true;
    },
  );
});

test('export defaults missing provenance files while retaining the saved subscription mode', { skip: !canRunSh && 'sh unavailable' }, () => {
  const out = runPacked([
    'printf "%s\\n" "# KANO_SUB_RULE_MODE=original" > "$PKG_DIR/subscription_urls.txt"',
    'copy_backup_file /nonexistent/mode sub_rule_mode.conf',
    'copy_backup_file /nonexistent/source config_source.conf',
    'grep -qx KANO_SUB_RULE_MODE=original "$PKG_DIR/sub_rule_mode.conf"',
    'test -f "$PKG_DIR/config_source.conf" && test ! -s "$PKG_DIR/config_source.conf"',
    'echo COUNT=$packed_count',
  ]);
  assert.match(out, /COUNT=2/);
});


test('fixed IPv6 SNAT mappings are copied when present, omitted when absent, and optional on restore', { skip: !canRunSh && 'sh unavailable' }, () => {
  const out = runPacked([
    'copy_backup_file /nonexistent/mappings ipv6_snat_mappings.txt',
    'test ! -e "$PKG_DIR/ipv6_snat_mappings.txt" && test "$omitted_count" = 1',
    'printf "%s\\n" "br0|aa:bb:cc:dd:ee:01|::248|R3G" > "$PKG_DIR/source"',
    'copy_backup_file "$PKG_DIR/source" ipv6_snat_mappings.txt',
    'cmp "$PKG_DIR/source" "$PKG_DIR/ipv6_snat_mappings.txt" && test "$packed_count" = 1',
  ]);
  assert.match(out, /OMITTED_OPTIONAL: ipv6_snat_mappings\.txt/);
  assert.match(out, /PACKED: ipv6_snat_mappings\.txt/);
  const vm = require('node:vm');
  const block = readSourceSection(source, 'config_package_files');
  const context = Object.fromEntries([...new Set(block.match(/CLASH_[A-Z0-9_]+/g))].map(name => [name, '/fixture/' + name]));
  context.CLASH_IPV6_SNAT_MAPPINGS_FILE = '/fixture/Policy/ipv6_snat_mappings.txt';
  const files = vm.runInNewContext(block + '\nconfigPackageBackupFiles()', context);
  assert.equal(files.find(x => x.label === 'ipv6_snat_mappings.txt').optional, true);
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'f50-mappings-restore-'));
  try {
    const restore = readSourceSection(source, 'restore_config_package');
    const functions = ['stage_restore_file', 'commit_restore_file']
      .map(name => shellFunction(restore, name)).join('\n').replaceAll('\\\\', '\\');
    const out = execFileSync('sh', ['-s'], {encoding: 'utf8', env: {...process.env, ROOT: dir}, input: `set -e
STAGE="$ROOT/stage"; ROLLBACK_DIR="$ROOT/rollback"; mkdir -p "$STAGE" "$ROLLBACK_DIR"; dst="$ROOT/ipv6_snat_mappings.txt"
printf old > "$dst"
${functions}
stage_restore_file ipv6_snat_mappings.txt "$dst" 1
commit_restore_file ipv6_snat_mappings.txt "$dst"
[ "$(cat "$dst")" = old ]
printf new > "$STAGE/ipv6_snat_mappings.txt"
stage_restore_file ipv6_snat_mappings.txt "$dst" 1
commit_restore_file ipv6_snat_mappings.txt "$dst"
[ "$(cat "$dst")" = new ] && [ "$(cat "$ROLLBACK_DIR/ipv6_snat_mappings.txt")" = old ]
`});
    assert.match(out, /PRESERVED_OPTIONAL: ipv6_snat_mappings\.txt/);
    assert.match(out, /RESTORED: ipv6_snat_mappings\.txt/);
  } finally { fs.rmSync(dir, {recursive: true, force: true}); }
});
