'use strict';

const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');
const os = require('node:os');
const assert = require('node:assert/strict');
const { spawnSync } = require('node:child_process');
const { readSourceSection } = require('../../scripts/source_sections');
const { declarations, serviceCode, shellCode, providerCode } = require('./plugin_source');
const root = path.resolve(__dirname, '../..');
const baselineRef = process.env.F50_BASELINE_REF || '6811caf1c7d1891d616fdeccc2cb2eb16d69ab69';
const baseline = spawnSync('git', ['show', `${baselineRef}:猫猫TProxy.js`], { cwd: root, encoding: 'utf8', maxBuffer: 2 * 1024 * 1024 });
assert.equal(baseline.status, 0, baseline.stderr);
const original = baseline.stdout.replace(/\r\n/g, '\n');
const source = fs.readFileSync(path.join(root, process.env.F50_PLUGIN || '猫猫TProxy.js'), 'utf8').replace(/\r\n/g, '\n');
const servicePatchMarker = vm.runInNewContext(declarations(source, 'F50_SERVICE_PATCH_VERSION f50ServicePatchMarker') + 'f50ServicePatchMarker');
const quote = value => `'${String(value).replace(/\\/g, '/').replace(/'/g, `'"'"'`)}'`;
const plain = value => JSON.parse(JSON.stringify(value));
function code(names, text = source) {
  return declarations(text, names);
}
function run(script, context = {}) {
  return vm.runInNewContext(code('buildF50GistFence buildF50YamlCommitBody') + script,
    { console, f50ServicePatchMarker: servicePatchMarker, ...context }, { timeout: 10000 });
}
function shell(input, env = {}) {
  const busybox = process.env.F50_TEST_BUSYBOX === '1';
  const result = spawnSync(busybox ? process.env.F50_BUSYBOX || 'busybox' : 'sh', busybox ? ['ash', '-s'] : ['-s'], { input, encoding: 'utf8', timeout: 30000,
    env: { ...process.env, ...env } });
  assert.ifError(result.error);
  return result;
}
function syntax(input) {
  const result = spawnSync('sh', ['-n'], { input, encoding: 'utf8' });
  assert.equal(result.status, 0, result.stderr);
}
function shellApi(text = source, extra = '', contextOverrides = {}) {
  return run(serviceCode(text) + shellCode(text)
    + code('buildF50CleanupScript buildF50FinalCheckScript buildUninstallStages', text)
    + extra + '\n({base:buildF50ShellBase,maintenance:buildF50MaintenanceFunctions, start:buildF50StartScript, inspect:buildF50InspectScript, install:buildF50InstallScript, cleanup:buildF50CleanupScript, final:buildF50FinalCheckScript, uninstall:buildUninstallStages,patch:buildF50OriginalServicePatchScript,emergency:buildF50EmergencyScript,eligibility:buildF50RecoveryEligibilityFunctions,lease:buildF50LeaseFunctions,transaction:buildF50ConfigTransactionFunctions,panelValidator:buildF50ZashboardValidationFunction})', {
      shellQuote: quote, F50_FILES_DIR: '/data/data/com.minikano.f50_sms/files',
      KANO_INSTALL_TOOLBOX_BIN: '/data/kano_tproxy_tools/bin', BOOT_FILE: '/sdcard/ufi_tools_boot.sh',
      F50_ZASHBOARD_UI_URL: 'https://github.com/Zephyruso/zashboard/releases/latest/download/dist.zip',
      removeBootLinesCmd: () => ':', removePluginOwnedArtifactsCmd: () => ':',
      ...contextOverrides,
    });
}
const subContext = {
  SUB_RULE_MODE_TEMPLATE: 'template', SUB_RULE_MODE_ORIGINAL: 'original',
  SUB_CONVERT_MODE_PROVIDER: 'provider', SUB_CONVERT_MODE_LOCAL: 'local',
  SUB_DISABLED_MARKER: '# KANO_DISABLED_SUB=', CLASH_CONFIG: '/data/clash/Proxy/config.yaml',
  CLASH_SUB_URLS: '/data/clash/Proxy/subscription_urls.txt',
  f50GistManaged: async () => null,
  f50GistExec: async () => ({ ok: false, code: 'invalid_command' }),
  isHttpUrl: value => /^https?:\/\//.test(value),
  operationStage() {}, operationFinish() {}, createToast() {}, appendTemplateFlowDebug() {},
  safeTextToHtml: String, escapeHtml: String, sanitizeSubscriptionSecrets: String,
};
function subscriptionApi(extra = '', context = {}) {
  const shell = context.runShellWithRoot || (async () => ({ success: true, content: '' }));
  return run(providerCode(source) + code(`normalizeSubRuleModeValue
      readCurrentSubRuleMode parseSubRuleModeFromText normalizeSubConvertModeValue parseSubConvertModeFromText
      subFileCmd readSavedSubConvertMode`)
    + extra, { ...subContext, shellQuote: quote,
      // 读操作在 1c71f86 后改走 hostRunShellWithRoot，沙箱补等价入口与回执解析。
      hostRunShellWithRoot: shell,
      f50ShellReply: response => ({ ...(response && typeof response === 'object' ? response : {}),
        success: response?.success !== false,
        content: typeof response?.content === 'string' ? response.content : '' }),
      ...context });
}
function temp() { return fs.mkdtempSync(path.join(os.tmpdir(), 'f50-optimization-')); }
function write(dir, relative, text) {
  const file = path.join(dir, relative);
  fs.mkdirSync(path.dirname(file), { recursive: true });
  fs.writeFileSync(file, text);
  return file;
}
module.exports = { fs, path, vm, assert, root, source, original, code, readSourceSection, run, shell, syntax, shellApi,
  subContext, subscriptionApi, plain, quote, temp, write };
