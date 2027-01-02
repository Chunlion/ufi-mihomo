'use strict';

// 「订阅与配置」「网络与诊断」的只读入口在设备读取失败时必须给出提示，
// 不能出现“点了没反应”：处理器要吞掉异常并弹出错误提示。
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');
const { declarations, assignment } = require('./plugin_source');
const source = fs.readFileSync(path.resolve(__dirname, '../..', '猫猫TProxy.js'), 'utf8');

function run(button, mocks) {
  const toasts = [];
  const sandbox = {
    [button]: { disabled: false, dataset: {} },
    createToast: (...args) => toasts.push(args),
    safeTextToHtml: (value) => String(value),
    escapeHtml: (value) => String(value),
    setButtonBusy: () => {},
    lastInstallDiagnostic: null,
    showInfoDialog: () => {},
    console: { error() {} },
    ...mocks,
  };
  vm.runInNewContext(assignment(source, button + '.onclick'), sandbox);
  return { toasts, promise: sandbox[button].onclick() };
}

const fail = (message) => async () => { throw new Error(message); };

test('状态与日志: 诊断抛错时给出提示而不是静默失败', async () => {
  const { toasts, promise } = run('showLogBtn', {
    ensureAdvanced: async () => true,
    showStatusDiagnostic: fail('status failed'),
    showLogBtn: { dataset: {}, disabled: false, textContent: '状态与日志' },
  });
  await promise;
  assert.equal(toasts.length, 1);
  assert.match(toasts[0][0], /诊断读取失败/);
  assert.match(toasts[0][0], /status failed/);
});

test('订阅 User-Agent: 权限校验抛错时给出提示', async () => {
  const { toasts, promise } = run('userAgentBtn', {
    ensureReady: fail('ready failed'),
  });
  await promise;
  assert.equal(toasts.length, 1);
  assert.match(toasts[0][0], /无法读取订阅 User-Agent/);
  assert.match(toasts[0][0], /ready failed/);
});

test('订阅 User-Agent: 读取抛错时给出提示', async () => {
  const { toasts, promise } = run('userAgentBtn', {
    ensureReady: async () => true,
    loadProviderUserAgent: fail('ua failed'),
  });
  await promise;
  assert.equal(toasts.length, 1);
  assert.match(toasts[0][0], /无法读取订阅 User-Agent/);
  assert.match(toasts[0][0], /ua failed/);
});

test('配置与规则: 读取抛错时给出提示', async () => {
  const { toasts, promise } = run('templateOverrideBtn', {
    ensureReady: async () => true,
    readRuleOverrideConfig: fail('override failed'),
    hasSavedJsOverride: async () => false,
  });
  await promise;
  assert.equal(toasts.length, 1);
  assert.match(toasts[0][0], /无法读取配置与规则/);
});

test('网络设置: 权限校验抛错时给出提示', async () => {
  const { toasts, promise } = run('policyToolsBtn', {
    ensureReady: fail('ready failed'),
  });
  await promise;
  assert.equal(toasts.length, 1);
  assert.match(toasts[0][0], /无法打开网络设置/);
});

test('配置文件: 权限校验抛错时给出提示', async () => {
  const { toasts, promise } = run('editBtn', {
    ensureReady: fail('ready failed'),
  });
  await promise;
  assert.equal(toasts.length, 1);
  assert.match(toasts[0][0], /无法打开配置文件/);
});

test('权限校验失败时不弹错误提示, 保持原有静默返回', async () => {
  const { toasts, promise } = run('policyToolsBtn', {
    ensureReady: async () => false,
  });
  await promise;
  assert.equal(toasts.length, 0);
});

for (const outcome of ['clean', 'failed', 'release_failed']) test('卸载后刷新自启状态，释放操作锁后才提示成功 / ' + outcome, async () => {
  const ok = outcome !== 'failed';
  let refreshes = 0;
  const { promise, toasts } = run('btn_disabled', {
    confirmF50OperationNotInFlight: () => true, window: { confirm: () => true },
    acquireCriticalOperation: () => ({}), markF50OperationInFlight() {}, clearF50OperationInFlight() {},
    btn_disabled: {}, templateFlowTimer: null, templateFlowMessages: [],
    performF50Uninstall: async () => ({ ok, summary: 'uninstall result' }),
    refreshBootButtonState: async () => { refreshes++; },
    invalidateBinarySnapshot() {}, invalidateStatusSnapshot() {},
    localStorage: { removeItem() {} }, document: { getElementById: () => null, querySelector: () => null },
    renderRuntimeStatus() {}, operationFinish() {}, releaseCriticalOperation: async token => {
      assert.equal(toasts.some(([, color]) => color === 'green'), false);
      if (outcome === 'release_failed') token.cancelled = true;
    },
  });
  assert.equal(await promise, outcome === 'clean');
  assert.equal(toasts.some(([, color]) => color === 'green'), outcome === 'clean');
  assert.equal(refreshes, ok ? 1 : 0);
});

for (const ok of [true, false]) test('安装后只在确认完成时重新读取自启状态 / ' + ok, async () => {
  let refreshes = 0, requests = 0;
  const code = declarations(source, 'installF50PackageAtDevicePath');
  const install = vm.runInNewContext(code + '\ninstallF50PackageAtDevicePath', {
    operationStage() {}, buildF50InspectScript: () => 'inspect', buildF50InstallScript: () => 'install',
    runShellWithRoot: async () => ++requests === 1 ? { success: true, content: 'F50_INSPECT_OK=1' }
      : { success: ok, deviceCompleted: true, deviceExitCode: ok ? 0 : 1,
        content: ok ? 'F50_INSTALL_COMPONENTS_OK=1\nF50_INSTALL_TRANSACTION_STATE=complete\nKANO_INSTALL_OK=1\nF50_INSTALL_STATUS=installed_running'
          : 'F50_INSTALL_CODE=unzip_failed' },
    refreshBootButtonState: async () => { refreshes++; },
    invalidateStatusSnapshot() {}, invalidateBinarySnapshot() {},
    f50Diagnostic: details => ({ details }), clearF50OperationInFlight() {},
    operationFinish() {}, createToast() {}, safeTextToHtml: String,
  });
  assert.equal(await install('/fixture/package.zip'), ok);
  assert.equal(refreshes, ok ? 1 : 0);
});

for (const [state, expectedText] of [
  ['direct', '已开启自启'],
  ['disabled', '开机自启'],
  ['incomplete', '自启待修复'],
  ['manager_damaged', '自启待修复'],
  ['unknown', '自启状态未知'],
]) test('自启按钮解除忙碌时保留新状态文案 / ' + state, () => {
  const button = { textContent: '处理中…', disabled: true, style: {},
    dataset: { kanoBusy: '1', rawText: state === 'direct' ? '开机自启' : '已开启自启', rawDisabled: '0' } };
  const api = vm.runInNewContext(
    declarations(source, 'applyBootButtonState setButtonBusy')
    + '\n({apply:applyBootButtonState,busy:setButtonBusy})', { boot_on: button });
  api.apply({ state });
  api.busy(button, false);
  assert.equal(button.dataset.bootState, state);
  assert.equal(button.textContent, expectedText);
  assert.equal(button.disabled, false);
});
