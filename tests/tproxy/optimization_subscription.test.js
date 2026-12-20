'use strict';

const test = require('node:test');
const { fs, path, assert, slice, run, shell, subContext, subscriptionApi, plain, quote, temp, write } = require('./optimization_harness');
const sources = [{ url: 'https://one.example/sub', name: 'Provider1' }, { url: 'https://two.example/sub', name: 'Provider2' }];
const result = (failed = false) => ({ ok: !failed, failed: failed ? 1 : 0,
  providers: sources.map(s => ({ name: s.name, ok: !failed, message: failed ? 'failed' : '', proxyCount: failed ? 0 : 2 })) });

for (const [providerOk, gistOk] of [[false, true], [true, false], [true, true]]) {
  test(`combined provider/Gist update preserves the final outcome / ${providerOk}/${gistOk}`, async () => {
    const op = { token: {}, progress: {} };
    const updates = [];
    const update = subscriptionApi(slice('function operationFinish(', 'function operationCancelled()')
      + slice('async function f50GistUpdateSources(', '// Accept pasted Raw links')
      + slice('const buildProviderUpdateResult', 'const mapWithConcurrency')
      + slice('const forceUpdateProvidersFromConfig', 'const formatSubscriptionDownloadError')
      + slice('const updateSubProviders = async', 'const readCurrentSubSources = async')
      + '(async () => { const ok = await updateSubProviders([]); operationFinish(ok); return ok; })', {
      activeCriticalOperation: op, ensureCompatBackend: async () => true,
      readConfigSource: async () => 'uploaded_config',
      readYamlObject: async () => ({ ok: true, value: { 'proxy-providers': {
        airport: { type: 'http', path: './airport.yaml' }, local: { type: 'file', path: './local.yaml' },
      } } }),
      readCurrentSubSources: async () => [], buildControllerInfo: async () => ({}), getCorePid: async () => '123',
      mapWithConcurrency: (names, limit, updateProvider) => Promise.all(names.map(updateProvider)),
      callMihomoApi: async (path, method) => {
        if (method === 'PUT') updates.push(path);
        return { success: method !== 'PUT' || providerOk, responseText: '{"proxies":[{"name":"Node"}]}' };
      },
      f50GistManaged: async () => ({ settings: { revision: 1 } }), f50ReleaseLease: async () => {},
      f50GistDispatch: async () => ({ ok: true, job: 'fixture' }),
      f50GistExec: async () => ({ ok: true, status: 'finished', result: { ok: gistOk, code: 'fixture_failure' } }),
      invalidateStatusSnapshot() {}, f50GistMessage: String,
    });
    assert.equal(await update(), providerOk && gistOk);
    assert.deepEqual(updates, ['/providers/proxies/airport']);
    assert.equal(op.finalResult.ok, providerOk && gistOk);
    assert.equal(op.finalResult.detail, !gistOk ? 'fixture_failure'
      : providerOk ? 'Gist 配置已更新，手动订阅已合并' : 'Gist 配置已更新，但节点来源更新失败');
  });
}

for (const convertMode of ['provider', 'local']) for (const saved of [true, false]) {
  test(`applying the subscription template uses the save transaction / ${convertMode} / ${saved}`, async () => {
    const calls = [], stored = [...sources, { url: 'https://disabled.example/sub', enabled: false }];
    const apply = subscriptionApi(slice('const overwriteConfigByTemplate = async', 'const readEditableLocalFile = async') + 'overwriteConfigByTemplate', {
      readConfigSource: async () => 'template.yaml',
      readSubscriptionFile: async () => ({ stored, mode: 'template', text: '# KANO_SUB_CONVERT_MODE=' + convertMode + '\n' }),
      inspectConfigNodeSource: async () => ({ ok: true, source: 'saved_subscription' }),
      hasUserTemplateYaml: async () => true, askConfirm: async () => true,
      saveSubSources: async (...args) => { calls.push(plain(args)); return saved; },
      createConfigRollbackPoint: async () => 'rollback', ensureTemplateProviders: async () => true,
      convertSubscriptionsLocally: async () => result(), writeSubEntrypoint: async () => true,
      restartClashWithConfigRollback: async () => true,
      reloadLocalSubscriptionProviders: async () => result(!saved),
      forceUpdateProvidersFromConfig: async () => result(!saved),
      providerUpdateNeedsLocalFallback: () => false, showSubscriptionUpdateSelfCheck: async () => saved,
    });
    assert.equal(await apply(), saved, 'a provider failure must not report a successful template application');
    assert.deepEqual(calls, [[stored, 'template', convertMode, { applyToCustom: true, applyTemplate: true }]]);
  });
}

test('subscription URLs retain path names and trailing query characters', () => {
  const { normalizeSubUrl, buildSubUrlsFileText, parseStoredSubSourcesFromText } = subscriptionApi('({normalizeSubUrl,buildSubUrlsFileText,parseStoredSubSourcesFromText})');
  for (const url of [
    'https://airport.example/clash/config.yaml',
    'https://asn-airport.example/subscribe',
    'https://airport.example/api/subscribe?token=abcasnxyz',
    'https://airport.example/api/subscribe?filename=geosite.dat',
    'https://airport.example/api/subscribe?token=ruleset',
    'https://airport.example/geoip-subscription',
    'https://airport.example/api/subscribe?token=fixture,',
    'https://airport.example/api/subscribe?token=fixture]',
    'https://airport.example/api/subscribe?token=fixture}',
  ]) {
    assert.equal(normalizeSubUrl(' ' + url + ' '), url);
    assert.equal(parseStoredSubSourcesFromText(buildSubUrlsFileText([{ url }]))[0].url, url);
  }
});

test('template source imports retain URLs regardless of path names', async () => {
  const read = subscriptionApi(slice('const readTemplateProviderSubSources', 'const persistSubSourcesForTemplate') + 'readTemplateProviderSubSources', {
    CLASH_DIR: '/fixture', prepareYqRuntimeCmd: () => ':',
    runShellWithRoot: async () => ({ success: true, content: 'https://airport.example/geoip-subscription\nhttps://airport.example/rules/nodes.yaml\n' }),
  });
  assert.deepEqual(plain(await read('/base.yaml', '/template.yaml')).map(s => s.url), [
    'https://airport.example/geoip-subscription', 'https://airport.example/rules/nodes.yaml',
  ]);
});

for (const mode of ['provider', 'local']) {
  for (const ready of [true, false]) {
    test(`${mode} update, runtime matches=${ready}`, async () => {
      const calls = [];
      const update = subscriptionApi(slice('const updateSubProviders = async', 'const readCurrentSubSources = async') + 'updateSubProviders', {
        ensureCompatBackend: async () => true, readConfigSource: async () => 'template.yaml',
        readYamlObject: async () => ({ ok: true, value: { 'proxy-providers': Object.fromEntries(sources.map(s => [s.name, { type: ready ? (mode === 'local' ? 'file' : 'http') : (mode === 'local' ? 'http' : 'file'), path: `./proxies/${s.name}.yaml`, ...(ready && mode === 'provider' ? { url: s.url } : {}) }])) } }),
        readCurrentSubSources: async () => sources,
        saveSubSources: async (...args) => { calls.push(['save', ...args]); return true; },
        forceUpdateProvidersFromConfig: async () => { calls.push(['http']); return result(); },
        convertSubscriptionsLocally: async () => { calls.push(['convert']); return result(); },
        reloadLocalSubscriptionProviders: async () => { calls.push(['reload']); return result(); },
        providerUpdateNeedsLocalFallback: () => false,
        showSubscriptionUpdateSelfCheck: async () => true, getCorePid: async () => '123',
      });
      assert.equal(await update(sources, 'template', mode), true);
      if (!ready) assert.equal(calls[0][3], mode, 'rebuild passes selected mode');
      else assert.deepEqual(calls.map(c => c[0]), mode === 'provider' ? ['http'] : ['convert', 'reload']);
    });
  }
}

for (const configSource of ['uploaded_config', 'subscription_original']) {
  test(configSource + ' retains its dedicated update path', async () => {
    let method;
    const update = subscriptionApi(slice('const updateSubProviders = async', 'const readCurrentSubSources = async') + 'updateSubProviders', {
      ensureCompatBackend: async () => true, readConfigSource: async () => configSource,
      readCurrentSubSources: async () => sources.slice(0, 1),
      readYamlObject: async () => ({ ok: true, value: { 'proxy-providers': { Provider1: { type: 'http' } } } }),
      forceUpdateProvidersFromConfig: async () => { method = 'refresh-custom'; return result(); },
      saveSubSources: async (...args) => { method = args[1]; return true; },
    });
    assert.equal(await update(sources.slice(0, 1), 'template', 'provider'), configSource === 'uploaded_config');
    assert.equal(method, configSource === 'uploaded_config' ? 'refresh-custom' : undefined);
  });
}

for (const failure of ['', 'download', 'stale', 'other-provider']) {
  test('uploaded local provider downloads its saved subscription / ' + (failure || 'success'), async () => {
    const calls = [], toasts = [];
    const config = { 'proxy-providers': {
      Provider1: { type: 'file', path: './proxies/Provider1.yaml' },
      Provider2: { type: 'file', path: './custom.yaml' },
      Remote: { type: 'http', url: 'https://remote.example/sub' },
    }, rules: ['MATCH,DIRECT'], dns: { enable: false } };
    const before = plain(config);
    const update = subscriptionApi(slice('const buildProviderUpdateResult', 'const mapWithConcurrency')
      + slice('const mergeLocalConversionReloadResult', 'const reloadLocalSubscriptionProviders')
      + slice('const updateSubProviders = async', 'const readCurrentSubSources = async') + 'updateSubProviders', {
      ensureCompatBackend: async () => true, readConfigSource: async () => 'uploaded_config',
      readCurrentSubSources: async () => sources,
      readYamlObject: async () => ({ ok: true, value: config }),
      convertSubscriptionsLocally: async (items, options) => {
        calls.push('download');
        assert.deepEqual(plain(items), sources.slice(0, 1));
        assert.equal(options.preserveNames, true);
        return { ok: failure !== 'download', failed: failure === 'download' ? 1 : 0,
          committed: failure !== 'download', providers: [{ name: 'Provider1', ok: failure !== 'download', proxyCount: 3, message: 'download failed' }] };
      },
      forceUpdateProvidersFromConfig: async options => {
        calls.push('load');
        assert.equal(options.config, config);
        assert.equal(options.refreshRemote, true);
        assert.equal(options.showToast, false);
        return { failed: failure === 'other-provider' ? 1 : 0, providers: [
          { name: 'Provider1', ok: true, proxyCount: failure === 'stale' ? 2 : 3 },
          { name: 'Remote', ok: failure !== 'other-provider', proxyCount: 1, message: failure === 'other-provider' ? 'HTTP 500' : '' },
        ] };
      },
      createToast: (message, color) => toasts.push({ message, color }),
      saveSubSources: async () => { throw new Error('custom configuration must stay intact'); },
    });
    assert.equal(await update([], 'template', 'local'), !failure);
    assert.deepEqual(calls, failure === 'download' ? ['download'] : ['download', 'load']);
    assert.deepEqual(config, before);
    assert.deepEqual(toasts.map(toast => toast.color), [failure ? 'red' : 'green']);
    if (failure === 'stale') assert.match(toasts[0].message, /Provider1.*3.*2/);
    if (failure === 'other-provider') assert.match(toasts[0].message, /Remote.*HTTP 500/);
  });
}

for (const observation of [
  { provider: { name: 'Provider1', ok: true, proxyCount: 2, cacheAvailable: true }, count: 2, cache: true, error: 'provider_count_mismatch' },
  { provider: { name: 'Provider1', ok: false, proxyCount: 2, cacheAvailable: true, errorType: 'provider_update_failed', message: 'update failed' }, count: 2, cache: true, error: 'provider_update_failed' },
  { provider: { name: 'Provider1', ok: false, proxyCount: null, cacheAvailable: false, errorType: 'provider_snapshot_failed', message: 'snapshot failed' }, count: null, cache: null, error: 'provider_snapshot_failed' },
  { provider: null, count: null, cache: null, error: 'provider_reload_missing' },
]) test('local refresh keeps observed cache state / ' + observation.error, () => {
  const merge = subscriptionApi(slice('const buildProviderUpdateResult', 'const mapWithConcurrency')
    + slice('const mergeLocalConversionReloadResult', 'const reloadLocalSubscriptionProviders') + 'mergeLocalConversionReloadResult');
  const merged = merge({ committed: true, providers: [{ name: 'Provider1', ok: true, proxyCount: 3 }] },
    { providers: observation.provider ? [observation.provider] : [] });
  assert.equal(merged.failed, 1);
  assert.equal(merged.committed, true);
  assert.equal(merged.providers[0].proxyCount, observation.count);
  assert.equal(merged.providers[0].cacheAvailable, observation.cache);
  assert.equal(merged.providers[0].errorType, observation.error);
});

for (const configSource of ['uploaded_config', 'template.yaml']) {
  test(configSource + ' does not promise cache preservation for an unconfirmed download', async () => {
    const toasts = [];
    const update = subscriptionApi(slice('const updateSubProviders = async', 'const readCurrentSubSources = async') + 'updateSubProviders', {
      ensureCompatBackend: async () => true, readConfigSource: async () => configSource,
      readYamlObject: async () => ({ ok: true, value: { 'proxy-providers': { Provider1: { type: 'file', path: './proxies/Provider1.yaml' } } } }),
      convertSubscriptionsLocally: async () => ({ ok: false, failed: 1, providers: [{ name: 'Provider1', ok: false, message: '无法确认订阅下载结果，请检查设备连接后重试' }] }),
      forceUpdateProvidersFromConfig: async () => { throw new Error('unconfirmed download must not reload providers'); },
      createToast: message => toasts.push(message),
    });
    assert.equal(await update(sources.slice(0, 1), 'template', 'local'), false);
    assert.equal(toasts.length, 1);
    assert.match(toasts[0], /无法确认订阅下载结果/);
    assert.doesNotMatch(toasts[0], /原节点和核心运行状态保留/);
  });
}

test('a changed subscription address rebuilds the config instead of re-downloading the old one', async () => {
  const calls = [];
  const stored = [sources[0], { ...sources[1], enabled: false }];
  const config = { 'proxy-providers': { Provider1: { type: 'http', url: 'https://old.example/sub', path: './proxies/Provider1.yaml' } } };
  const update = subscriptionApi(slice('const updateSubProviders = async', 'const readCurrentSubSources = async') + 'updateSubProviders', {
    ensureCompatBackend: async () => true, readConfigSource: async () => 'template.yaml',
    readYamlObject: async () => ({ ok: true, value: config }),
    readCurrentSubSources: async options => { assert.equal(options.includeDisabled, true); return stored; },
    saveSubSources: async (...args) => { calls.push(['save', ...plain(args)]); return true; },
    forceUpdateProvidersFromConfig: async () => { calls.push(['http']); return result(); },
    convertSubscriptionsLocally: async () => { calls.push(['convert']); return result(); },
    providerUpdateNeedsLocalFallback: () => false,
    showSubscriptionUpdateSelfCheck: async () => true, getCorePid: async () => '123',
    createToast: () => {},
  });
  assert.equal(await update(sources.slice(0, 1), 'template', 'provider'), true);
  assert.deepEqual(calls, [['save', stored, 'template', 'provider', { applyToCustom: true }]], 'address changes preserve disabled subscriptions when rebuilding');
});

test('mixed custom providers keep the local subscription name and configuration', async () => {
  const config = { 'proxy-providers': {
    Provider1: { type: 'http', url: sources[0].url },
    Provider2: { type: 'file', path: './proxies/Provider2.yaml' },
  } };
  const before = plain(config), calls = [];
  const update = subscriptionApi(slice('const buildProviderUpdateResult', 'const mapWithConcurrency')
    + slice('const mergeLocalConversionReloadResult', 'const reloadLocalSubscriptionProviders')
    + slice('const updateSubProviders = async', 'const readCurrentSubSources = async') + 'updateSubProviders', {
    ensureCompatBackend: async () => true, readConfigSource: async () => 'uploaded_config',
    readYamlObject: async () => ({ ok: true, value: config }), readCurrentSubSources: async () => sources,
    convertSubscriptionsLocally: async (items, options) => {
      calls.push('download');
      assert.deepEqual(plain(items), sources.slice(1));
      assert.equal(options.preserveNames, true);
      return { ok: true, failed: 0, providers: result().providers.slice(1) };
    },
    forceUpdateProvidersFromConfig: async options => {
      calls.push('load'); assert.equal(options.config, config); assert.equal(options.refreshRemote, true); return result();
    },
    saveSubSources: async () => { throw new Error('custom configuration must stay intact'); },
  });
  assert.equal(await update([]), true);
  assert.deepEqual(calls, ['download', 'load']);
  assert.deepEqual(config, before);
});

for (const route of ['legacy', 'empty-template', 'empty-custom']) {
  test('subscription update retains its early routing / ' + route, async () => {
    const calls = [];
    const update = subscriptionApi(slice('const updateSubProviders = async', 'const readCurrentSubSources = async') + 'updateSubProviders', {
      ensureCompatBackend: async () => true,
      readConfigSource: async () => route === 'legacy' ? 'subscription_original' : route === 'empty-template' ? 'template.yaml' : 'uploaded_config',
      readYamlObject: async () => { calls.push('config'); return { ok: true, value: { 'proxy-providers': { Remote: { type: 'http' } } } }; },
      readCurrentSubSources: async () => [],
      convertSubscriptionsLocally: async () => { throw new Error('no saved local subscription'); },
      forceUpdateProvidersFromConfig: async () => { calls.push('load'); return result(); },
    });
    assert.equal(await update([]), route === 'empty-custom');
    assert.deepEqual(calls, route === 'empty-custom' ? ['config', 'load'] : []);
  });
}

test('an unchanged managed address refreshes directly alongside custom providers', async () => {
  const calls = [];
  const config = { 'proxy-providers': {
    Provider1: { type: 'http', url: sources[0].url, path: './proxies/Provider1.yaml' },
    Alias: { type: 'http', url: sources[0].url, path: './proxies/Alias.yaml' },
    Custom: { type: 'file', path: './proxies/Custom.yaml' },
  } };
  const update = subscriptionApi(slice('const updateSubProviders = async', 'const readCurrentSubSources = async') + 'updateSubProviders', {
    ensureCompatBackend: async () => true, readConfigSource: async () => 'template.yaml',
    readYamlObject: async () => ({ ok: true, value: config }),
    readCurrentSubSources: async () => sources.slice(0, 1),
    saveSubSources: async () => { calls.push(['save']); return true; },
    forceUpdateProvidersFromConfig: async () => { calls.push(['http']); return result(); },
    convertSubscriptionsLocally: async () => { calls.push(['convert']); return result(); },
    providerUpdateNeedsLocalFallback: () => false,
    showSubscriptionUpdateSelfCheck: async () => true, getCorePid: async () => '123',
    createToast: () => {},
  });
  assert.equal(await update(sources.slice(0, 1), 'template', 'provider'), true);
  assert.deepEqual(calls, [['http']], 'matching address updates without a rebuild');
});

for (const [mode, definitions] of [
  ['provider', { Provider1: { type: 'http', url: sources[0].url }, Provider2: { type: 'http', url: sources[1].url } }],
  ['local', { Provider1: { type: 'file', path: './old.yaml' } }],
]) test(`template ${mode} update rebuilds stale provider definitions`, async () => {
  const calls = [];
  const update = subscriptionApi(slice('const updateSubProviders = async', 'const readCurrentSubSources = async') + 'updateSubProviders', {
    ensureCompatBackend: async () => true, readConfigSource: async () => 'template.yaml',
    readYamlObject: async () => ({ ok: true, value: { 'proxy-providers': definitions } }),
    readCurrentSubSources: async () => sources.slice(0, 1),
    saveSubSources: async (...args) => { calls.push(plain(args)); return true; },
    forceUpdateProvidersFromConfig: async () => { throw new Error('stale definitions must be rebuilt'); },
    convertSubscriptionsLocally: async () => { throw new Error('stale file path must be rebuilt'); },
  });
  assert.equal(await update(sources.slice(0, 1), 'template', mode), true);
  assert.deepEqual(calls, [[sources.slice(0, 1), 'template', mode, { applyToCustom: true }]]);
});

for (const [mode, definitions] of [
  ['provider', { Provider1: { type: 'http', url: sources[0].url }, Provider2: { type: 'http', url: sources[1].url } }],
  ['local', { Provider1: { type: 'file', path: './old.yaml' } }],
]) test(`template ${mode} rebuild is announced instead of replacing the config silently`, async () => {
  // 重建会覆盖配置里的节点来源定义；没有提示的话用户不知道自己手改的内容被换掉了。
  const toasts = [];
  const update = subscriptionApi(slice('const updateSubProviders = async', 'const readCurrentSubSources = async') + 'updateSubProviders', {
    ensureCompatBackend: async () => true, readConfigSource: async () => 'template.yaml',
    readYamlObject: async () => ({ ok: true, value: { 'proxy-providers': definitions } }),
    readCurrentSubSources: async () => sources.slice(0, 1),
    saveSubSources: async () => true,
    createToast: (message) => toasts.push(String(message)),
    forceUpdateProvidersFromConfig: async () => { throw new Error('stale definitions must be rebuilt'); },
    convertSubscriptionsLocally: async () => { throw new Error('stale file path must be rebuilt'); },
  });
  assert.equal(await update(sources.slice(0, 1), 'template', mode), true);
  assert.equal(toasts.length, 1, 'the rebuild tells the user what is happening');
  assert.match(toasts[0], /重建配置/);
  assert.doesNotMatch(toasts[0], /地址已变化/, 'an unchanged address must not be reported as an address change');
});

for (const configSource of ['uploaded_config', 'template.yaml', 'subscription_original']) {
  for (const mode of ['template', 'original']) test(`restored ${configSource} / ${mode} uses the subscription update path`, async () => {
    const calls = [];
    const refresh = run('let refreshSubscriptionAfterRestore;'
      + slice('refreshSubscriptionAfterRestore = async', 'const updateSubProviders = async') + 'refreshSubscriptionAfterRestore', {
      ...subContext,
      readSubscriptionFile: async () => ({ stored: sources, mode }), readSavedSubConvertMode: async () => 'local',
      normalizeSubSourceList: items => items,
      readConfigSource: async () => configSource,
      updateSubProviders: async (...args) => { calls.push(plain(args)); return true; },
      forceUpdateProvidersFromConfig: async () => { throw new Error('restore must not bypass subscription downloads'); },
    });
    await refresh();
    assert.deepEqual(calls, configSource === 'uploaded_config' ? [[[]]]
      : configSource === 'subscription_original' || mode === 'original' ? [] : [[sources, mode, 'local']]);
  });
}

test('equal node counts do not claim identical node contents', () => {
  let html;
  const show = run(slice('const buildProviderUpdateResult', 'const mapWithConcurrency')
    + slice('const deriveSubscriptionUpdateOutcome', 'const forceUpdateProvidersFromConfig')
    + slice('const showSubscriptionUpdateResultDialog', 'const showSubscriptionUpdateSelfCheck') + 'showSubscriptionUpdateResultDialog', {
    ...subContext, createRandomString: () => 'fixture', textToHtml: String,
    createFixedToast: (id, content) => { html = content; return { el: { querySelector: () => null }, close() {} }; },
    // 弹窗宽度适配在真机上按容器量算，沙箱里没有布局，直接跳过。
    fitDialogWidth: () => {}, document: {}, bindDialogKeyboard: (_el, close) => close,
  });
  show({ configValidationResult: { ok: true }, providerUpdateResult: { total: 1, success: 1, failed: 0,
    providers: [{ name: 'Provider1', ok: true, previousProxyCount: 1, proxyCount: 1, countUnchanged: true }] } });
  assert.match(html, /数量与更新前一致/);
  assert.doesNotMatch(html, /节点内容与更新前一致/);
});

test('a missing pre-update snapshot falls back to the current node count', () => {
  let html;
  const show = run(slice('const buildProviderUpdateResult', 'const mapWithConcurrency')
    + slice('const deriveSubscriptionUpdateOutcome', 'const forceUpdateProvidersFromConfig')
    + slice('const showSubscriptionUpdateResultDialog', 'const showSubscriptionUpdateSelfCheck') + 'showSubscriptionUpdateResultDialog', {
    ...subContext, createRandomString: () => 'fixture', textToHtml: String,
    createFixedToast: (id, content) => { html = content; return { el: { querySelector: () => null }, close() {} }; },
    // 弹窗宽度适配在真机上按容器量算，沙箱里没有布局，直接跳过。
    fitDialogWidth: () => {}, document: {}, bindDialogKeyboard: (_el, close) => close,
  });
  show({ configValidationResult: { ok: true }, providerUpdateResult: { total: 1, success: 1, failed: 0,
    providers: [{ name: 'Provider1', ok: true, previousProxyCount: null, proxyCount: 3, countUnchanged: false }] } });
  assert.match(html, /当前节点：3 个/);
  assert.doesNotMatch(html, /数量与更新前一致/);
});

test('a custom configuration update says the saved address is not the one in use', async () => {
  const toasts = [], calls = [];
  const config = { 'proxy-providers': { Provider1: { type: 'http', url: 'https://old.example/sub', path: './proxies/Provider1.yaml' } } };
  const update = subscriptionApi(slice('const updateSubProviders = async', 'const readCurrentSubSources = async') + 'updateSubProviders', {
    ensureCompatBackend: async () => true, readConfigSource: async () => 'uploaded_config',
    readYamlObject: async () => ({ ok: true, value: config }),
    readCurrentSubSources: async () => sources.slice(0, 1),
    forceUpdateProvidersFromConfig: async () => { calls.push('load'); return result(); },
    saveSubSources: async () => { calls.push('save'); return true; },
    createToast: (message, color) => toasts.push({ message, color }),
  });
  assert.equal(await update(sources.slice(0, 1), 'template', 'provider'), true);
  assert.deepEqual(calls, ['load'], 'the running configuration still decides which address is downloaded');
  assert.equal(toasts[0].color, 'yellow');
  assert.match(toasts[0].message, /不一致/);
  assert.match(toasts[0].message, /应用到自定义配置/);
});

test('template local refresh reports the provider and both mismatched counts', async () => {
  const toasts = [];
  const config = { 'proxy-providers': { Provider1: { type: 'file', path: './proxies/Provider1.yaml' } }, rules: ['MATCH,DIRECT'], dns: { enable: false } };
  const before = plain(config);
  const api = subscriptionApi(slice('const buildProviderUpdateResult', 'const mapWithConcurrency')
    + slice('const mergeLocalConversionReloadResult', 'const reloadLocalSubscriptionProviders')
    + slice('const updateSubProviders = async', 'const readCurrentSubSources = async') + '({ update: updateSubProviders, merge: mergeLocalConversionReloadResult })', {
    ensureCompatBackend: async () => true, readConfigSource: async () => 'template.yaml',
    readYamlObject: async () => ({ ok: true, value: config }), getCorePid: async () => '123',
    convertSubscriptionsLocally: async () => ({ ok: true, failed: 0, committed: true, providers: [{ name: 'Provider1', ok: true, proxyCount: 3 }] }),
    reloadLocalSubscriptionProviders: async (items, converted) => api.merge(converted, { providers: [{ name: 'Provider1', ok: true, proxyCount: 2 }] }),
    saveSubSources: async () => { throw new Error('ready template must not be rebuilt'); },
    createToast: (message, color) => toasts.push({ message, color }),
  });
  assert.equal(await api.update(sources.slice(0, 1), 'template', 'local'), false);
  assert.deepEqual(config, before);
  assert.equal(toasts[0].color, 'red');
  assert.match(toasts[0].message, /Provider1.*3.*2/);
});

test('refreshing a subset keeps its existing provider filename', async () => {
  let request;
  const convert = subscriptionApi(slice('const buildProviderUpdateResult', 'const mapWithConcurrency')
    + slice('const formatSubscriptionDownloadError', 'const mergeLocalConversionReloadResult') + 'convertSubscriptionsLocally', {
    validateLocalSubscriptionUrl: () => ({ ok: true }), ensureCompatBackend: async () => true,
    createRandomString: () => 'fixture', loadProviderUserAgent: async () => 'clash.meta',
    stageTextBesideTarget: async (target, text) => { request = JSON.parse(text); return { ok: true, stagePath: target }; },
    f50Command: async () => ({ success: true, content: 'F50_FETCH_RESULT=' + JSON.stringify({ ok: true, committed: true,
      providers: [{ name: 'Provider2', ok: true, proxyCount: 3 }] }) }),
    runShellWithRoot: async () => ({ success: true }),
  });
  const converted = await convert(sources.slice(1), { preserveNames: true });
  assert.deepEqual(request.sources, sources.slice(1));
  assert.equal(converted.providers[0].name, 'Provider2');
  assert.equal(converted.providers[0].ok, true);
});

test('a configuration without providers cannot report a successful subscription refresh', async () => {
  const refresh = run(slice('const buildProviderUpdateResult', 'const mapWithConcurrency')
    + slice('const forceUpdateProvidersFromConfig', 'const convertSubscriptionsLocally') + 'forceUpdateProvidersFromConfig', {
    ...subContext,
    buildControllerInfo: async () => { throw new Error('no provider to update'); },
  });
  const updated = await refresh({ config: { proxies: [{ name: 'Old' }] } });
  assert.equal(updated.failed, 1);
  assert.equal(updated.providers[0].errorType, 'provider_missing');
});

for (const status of [200, 390, 500, 'timeout']) {
  test(`Mihomo HTTP Provider API status ${status}`, async () => {
    const calls = [];
    const refresh = run(slice('const isManagedProviderEntry', 'const normalizeSubUrl')
      + slice('const forceUpdateProvidersFromConfig', 'const convertSubscriptionsLocally') + 'forceUpdateProvidersFromConfig', {
      ...subContext, buildControllerInfo: async () => ({}), getCorePid: async () => '123',
      mapWithConcurrency: async (items, limit, worker) => { assert.equal(limit, 2); return Promise.all(items.map(worker)); },
      buildProviderUpdateResult: (providers, meta) => ({ providers, failed: providers.filter(p => !p.ok).length, ...meta }),
      callMihomoApi: async (url, method, body, info, timeout) => {
        calls.push([url, method]);
        if (method === 'PUT') assert.equal(timeout, 30);
        if (status === 'timeout') return method === 'PUT'
          ? { success: false, errorType: 'timeout', statusCode: 0 }
          : { success: true, statusCode: 200, responseText: '{"proxies":[{"name":"Node"}]}' };
        return { success: status === 200, statusCode: status, responseText: status === 200 ? '{"proxies":[{"name":"Node"}]}' : `{"message":"HTTP ${status}"}` };
      },
    });
    const updated = await refresh({ config: { 'proxy-providers': { Provider1: { type: 'http', path: './proxies/Provider1.yaml' } } } });
    assert.equal(updated.failed, status === 200 ? 0 : 1);
    assert.equal(updated.via, 'http');
    // 更新前后的节点数量分别来自两次快照。
    assert.equal(calls[0][1], 'GET');
    assert.equal(calls[1][1], 'PUT');
    if (status === 200) {
      assert.equal(calls[2][1], 'GET');
      assert.equal(updated.providers[0].previousProxyCount, 1);
      assert.equal(updated.providers[0].countUnchanged, true);
    }
    if (status === 390) assert.equal(updated.providers[0].errorType, 'upstream_390');
    if (status === 'timeout') {
      assert.equal(updated.providers[0].errorType, 'update_pending');
      assert.equal(updated.providers[0].cacheAvailable, true);
    }
  });
}

function saveCase({ failAt = '', running = true, fresh = false, fallback = false, disabled = false, custom = false, legacy = false, migrateLegacy = false, ruleMode = 'template', convertMode = 'local', gistManaged = false, subscriptionOptions = null, resumeFailure = false, httpProviders = null, bootBefore, bootDuring } = {}) {
  const dir = temp();
  const constants = { CLASH_DIR: dir, CLASH_PROXY_DIR: path.join(dir, 'Proxy'), CLASH_POLICY_DIR: path.join(dir, 'Policy') };
  for (const [key, file] of Object.entries({ CLASH_CONFIG: 'Proxy/config.yaml', CLASH_SUB_URLS: 'Proxy/subscription_urls.txt',
    CLASH_SUB_RULE_MODE_FILE: 'Tools/sub_rule_mode.conf', CLASH_POLICY_OPTIONS_FILE: 'Policy/options.conf',
    CLASH_CONFIG_SOURCE_FILE: 'Tools/config_source.conf', CLASH_TEMPLATE: 'Tools/template.yaml',
    CLASH_TEMPLATE_BASE: 'Tools/template.base.yaml', CLASH_RULE_OVERRIDE_APPLIED_JSON: 'Tools/rule_override_applied.json' })) {
    constants[key] = write(dir, file, key === 'CLASH_SUB_URLS' ? '# KANO_SUB_RULE_MODE=template\n# KANO_SUB_CONVERT_MODE=' + convertMode + '\nhttps://one.example/sub Provider1\n' : 'old:' + key);
  }
  for (const s of sources) write(dir, 'Proxy/proxies/' + s.name + '.yaml', 'old cache:' + s.name);
  const preferencesFile = path.join(dir, 'Tools/subscription-settings.json');
  if (subscriptionOptions) write(dir, 'Tools/subscription-settings.json', JSON.stringify({ auto: true, intervalHours: 24 }));
  const boot = path.join(dir, 'ufi_tools_boot.sh');
  if (bootBefore !== undefined) fs.writeFileSync(boot, bootBefore);
  if (httpProviders) fs.writeFileSync(constants.CLASH_CONFIG, JSON.stringify({ 'proxy-providers': httpProviders, rules: ['MATCH,DIRECT'] }));
  if (legacy) {
    fs.writeFileSync(constants.CLASH_CONFIG_SOURCE_FILE, 'KANO_CONFIG_SOURCE=subscription_original\n');
    fs.writeFileSync(constants.CLASH_SUB_URLS, '# KANO_SUB_RULE_MODE=original\nhttps://one.example/sub Provider1\n');
  }
  const absent = fresh ? [constants.CLASH_SUB_URLS, constants.CLASH_SUB_RULE_MODE_FILE, constants.CLASH_CONFIG_SOURCE_FILE,
    ...sources.map(s => path.join(dir, 'Proxy/proxies/' + s.name + '.yaml'))] : [];
  if (fresh) {
    fs.writeFileSync(constants.CLASH_CONFIG, 'proxies: []\nrules: [MATCH,DIRECT]\n');
    for (const file of absent) fs.rmSync(file);
  }
  const before = Object.fromEntries(Object.values(constants).filter(f => fs.existsSync(f) && fs.statSync(f).isFile()).map(f => [f, fs.readFileSync(f, 'utf8')]));
  if (!fresh) for (const s of sources) before[path.join(dir, 'Proxy/proxies/' + s.name + '.yaml')] = 'old cache:' + s.name;
  let restarts = 0, configWrites = 0, gistUpdates = 0;
  const commands = [];
  let scheduleResumes = 0;
  let networkRescues = 0;
  const stored = (ruleMode === 'original' ? sources.slice(0, 1) : sources).map(s => ({ ...s, enabled: !disabled }));
  const extra = slice('function validateSubscriptionMode', 'function buildF50CleanupScript')
    + slice('const gistBootBlockCmd =', '// 策略脚本')
    + slice('const fileSnapshotHelpersCmd', 'const readSavedSubSourcesForTemplate')
    + slice('const switchHttpProviderToLocal', 'const readLegacySubscriptionSources')
    + slice('const saveSubSources = async', 'const overwriteConfigByTemplate')
    + slice('const overwriteConfigByTemplate = async', 'const readEditableLocalFile = async')
    + '({saveSubSources,switchHttpProviderToLocal,overwriteConfigByTemplate})';
  const api = subscriptionApi(extra, {
    ...constants, BOOT_FILE: boot, activeCriticalOperation: null, createRandomString: () => 'fixture',
    validateLocalSubscriptionUrl: () => ({ ok: true }),
    readCurrentSubSources: async () => stored,
    readSubscriptionFile: async () => ({ stored, mode: legacy ? 'original' : 'template' }),
    readConfigSource: async () => legacy ? 'subscription_original' : custom ? 'uploaded_config' : 'template.yaml',
    readCurrentSubRuleMode: async () => legacy ? 'original' : 'template',
    inspectConfigNodeSource: async () => ({ ok: true, source: 'saved_subscription' }),
    hasUserTemplateYaml: async () => true, askConfirm: async () => true,
    f50GistManaged: async () => gistManaged ? { settings: { revision: 1 } } : null,
    f50GistUpdateSources: async () => { gistUpdates++; return true; },
    runShellWithRoot: async script => {
      const mapped = script.replaceAll('/data/', dir.replace(/\\/g, '/') + '/')
        .replaceAll('/dev/kano_boot_write.lock', path.join(dir, 'boot-write.lock'));
      const r = shell(mapped);
      return { success: r.status === 0, content: r.stdout + r.stderr };
    },
    getCorePid: async () => running ? '123' : '',
    readYamlObject: async file => ({ ok: true, value: httpProviders ? JSON.parse(fs.readFileSync(file, 'utf8')) : {} }),
    kprBaseWriteYamlObjectAtomic: async (file, value) => { configWrites++; fs.writeFileSync(file, JSON.stringify(value)); return { ok: true }; },
    convertSubscriptionsLocally: async () => {
      if (failAt === 'download') return result(true);
      for (const s of stored.filter(s => s.enabled)) write(dir, 'Proxy/proxies/' + s.name + '.yaml', 'new cache');
      return result();
    },
    ensureTemplateProviders: async () => {
      fs.writeFileSync(constants.CLASH_TEMPLATE, 'new template');
      fs.writeFileSync(constants.CLASH_TEMPLATE_BASE, 'new template base');
      return failAt !== 'template';
    },
    writeSubEntrypoint: async (items, options) => {
      configWrites++;
      fs.writeFileSync(constants.CLASH_CONFIG, 'new config:template:' + options.convertMode);
      fs.writeFileSync(constants.CLASH_CONFIG_SOURCE_FILE, 'KANO_CONFIG_SOURCE=template.yaml\n');
      if (failAt === 'write') throw new Error('config write failed');
      return true;
    },
    f50Command: async command => { commands.push(command); return { success: failAt !== 'prepare' }; }, f50Error: String,
    restartClashOk: async () => { restarts++; return !['start', 'pause-restart'].includes(failAt) || restarts > 1; },
    reloadLocalSubscriptionProviders: async () => result(failAt === 'reload'),
    forceUpdateProvidersFromConfig: async () => failAt === 'pending'
      ? { failed: 1, providers: [{ name: 'Provider1', ok: false, errorType: 'update_pending' }] }
      : result(failAt === 'reload'),
    providerUpdateNeedsLocalFallback: () => false,
    invalidateStatusSnapshot() {}, networkRescue: async () => { networkRescues++; return true; },
    buildProviderUpdateResult: () => result(), showSubscriptionUpdateSelfCheck: async () => true,
    stageTextBesideTarget: async (target, text) => {
      const file = target.replace('/data/', dir.replace(/\\/g, '/') + '/');
      fs.writeFileSync(file, text); return { ok: true, stagePath: file };
    },
    f50GistMessage: String,
    f50GistExec: async args => {
      if (args[0] === 'start-daemon') { scheduleResumes++; return { ok: !resumeFailure, code: resumeFailure ? 'scheduler_start_unconfirmed' : '' }; }
      if (args[0] === 'subscription-save') {
        const request = JSON.parse(fs.readFileSync(args[1], 'utf8'));
        const settings = { auto: request.auto, intervalHours: request.intervalHours, rescueConfigured: !!request.rescueText };
        fs.writeFileSync(preferencesFile, JSON.stringify(settings));
        if (bootDuring !== undefined) fs.writeFileSync(boot, bootDuring);
        return { ok: true, configured: true, ...settings };
      }
      return { ok: true, configured: true, ...JSON.parse(fs.readFileSync(preferencesFile, 'utf8')) };
    },
  });
  return { dir, constants, before, absent, stored, api, commands, boot, restarts: () => restarts, configWrites: () => configWrites, gistUpdates: () => gistUpdates,
    apply: () => api.overwriteConfigByTemplate(),
    preferencesFile, scheduleResumes: () => scheduleResumes, networkRescues: () => networkRescues,
    execute: () => fallback ? api.switchHttpProviderToLocal(stored, ruleMode) : api.saveSubSources(stored, ruleMode, convertMode, { migrateLegacy, subscriptionOptions }) };
}

const fixtureBootHook = '# KANO_GIST_SYNC_BEGIN\necho fixture-scheduler\n# KANO_GIST_SYNC_END\n';
for (const previouslyEnabled of [false, true]) {
  test('failed subscription save restores the previous boot hook / ' + previouslyEnabled, async () => {
    const header = '#!/bin/sh\n', previous = 'echo original\n', unrelated = 'echo added\n';
    const c = saveCase({ failAt: 'write', subscriptionOptions: { auto: !previouslyEnabled, intervalHours: 6 },
      bootBefore: header + (previouslyEnabled ? fixtureBootHook : '') + previous,
      bootDuring: header + (previouslyEnabled ? '' : fixtureBootHook) + previous + unrelated });
    try {
      assert.equal(await c.execute(), false);
      assert.equal(fs.readFileSync(c.boot, 'utf8'), header + (previouslyEnabled ? fixtureBootHook : '') + previous + unrelated);
      assert.equal(c.scheduleResumes(), 1);
    } finally { fs.rmSync(c.dir, { recursive: true, force: true }); }
  });
}

for (const { running, clear, failAt } of [{ running: true }, { running: false }, { running: true, clear: true },
  { running: true, failAt: 'pause-restart' }]) {
  test('all managed HTTP subscriptions pause without rewriting caches / ' + JSON.stringify({ running, clear, failAt }), async () => {
    const providers = {
      Provider1: { type: 'http', url: sources[0].url, path: './proxies/Provider1.yaml', interval: 3600 },
      Alias: { type: 'http', url: sources[0].url, path: './proxies/Alias.yaml', interval: 1800 },
      Manual: { type: 'http', url: 'https://manual.example/sub', path: './proxies/Manual.yaml', interval: 7200 },
    };
    const c = saveCase({ disabled: true, running, failAt, httpProviders: providers, convertMode: 'provider' });
    if (clear) c.stored.length = 0;
    try {
      assert.equal(await c.execute(), !failAt);
      const config = JSON.parse(fs.readFileSync(c.constants.CLASH_CONFIG, 'utf8'));
      assert.deepEqual(config, { 'proxy-providers': { ...providers,
        Provider1: { ...providers.Provider1, interval: failAt ? 3600 : 0 },
        Alias: { ...providers.Alias, interval: failAt ? 1800 : 0 },
      },
        rules: ['MATCH,DIRECT'] });
      assert.equal(fs.readFileSync(path.join(c.dir, 'Proxy/proxies/Provider1.yaml'), 'utf8'), 'old cache:Provider1');
      assert.equal(c.restarts(), failAt ? 2 : running ? 1 : 0);
      assert.equal(c.networkRescues(), failAt ? 1 : 0);
      if (failAt) assert.equal(fs.readFileSync(c.constants.CLASH_SUB_URLS, 'utf8'), c.before[c.constants.CLASH_SUB_URLS]);
    } finally { fs.rmSync(c.dir, { recursive: true, force: true }); }
  });
}

test('a scheduler restore failure does not stop the restored proxy configuration', async () => {
  const c = saveCase({ failAt: 'write', resumeFailure: true, subscriptionOptions: { auto: false, intervalHours: 6 } });
  try {
    assert.equal(await c.execute(), false);
    for (const [file, text] of Object.entries(c.before)) assert.equal(fs.readFileSync(file, 'utf8'), text, file);
    assert.equal(c.scheduleResumes(), 1);
    assert.equal(c.networkRescues(), 0);
  } finally { fs.rmSync(c.dir, { recursive: true, force: true }); }
});

for (const failAt of ['download', 'template', 'write', 'reload', '']) {
  test('subscription preferences follow the configuration transaction / ' + (failAt || 'success'), async () => {
    const c = saveCase({ convertMode: 'provider', failAt, subscriptionOptions: { auto: false, intervalHours: 6, rescueText: 'fixture-node' } });
    try {
      assert.equal(await c.execute(), !failAt);
      const saved = JSON.parse(fs.readFileSync(c.preferencesFile, 'utf8'));
      assert.equal(saved.auto, failAt ? true : false);
      assert.equal(saved.intervalHours, failAt ? 24 : 6);
      assert.equal(c.scheduleResumes(), failAt ? 1 : 0);
      if (!failAt) assert.match(fs.readFileSync(c.constants.CLASH_SUB_URLS, 'utf8'), /KANO_SUB_CONVERT_MODE=local/);
    } finally { fs.rmSync(c.dir, { recursive: true, force: true }); }
  });
}

for (const convertMode of ['provider', 'local']) {
  for (const options of [{}, { failAt: 'template' }, { failAt: 'reload' }, { running: false }]) {
    test(`template application shares rollback and stopped-core behavior / ${convertMode} / ${JSON.stringify(options)}`, async () => {
      const c = saveCase({ convertMode, ...options });
      try {
        assert.equal(await c.apply(), !options.failAt);
        if (options.failAt) {
          for (const [file, text] of Object.entries(c.before)) assert.equal(fs.readFileSync(file, 'utf8'), text, file);
        }
        if (options.running === false) {
          assert.equal(c.restarts(), 0);
          assert.deepEqual(c.commands, ['prepare']);
        }
      } finally { fs.rmSync(c.dir, { recursive: true, force: true }); }
    });
  }
}

test('a pending HTTP update preserves the saved configuration without restarting for rollback', async () => {
  const c = saveCase({ convertMode: 'provider', failAt: 'pending' });
  try {
    assert.equal(await c.execute(), true);
    assert.equal(c.restarts(), 1);
    assert.equal(fs.readFileSync(c.constants.CLASH_CONFIG, 'utf8'), 'new config:template:provider');
    assert.equal(fs.readFileSync(c.constants.CLASH_SUB_URLS, 'utf8').includes(c.stored[0].url), true);
  } finally { fs.rmSync(c.dir, { recursive: true, force: true }); }
});

for (const applyTemplate of [false, true]) {
  test('Gist source merge and explicit template application remain distinct / ' + applyTemplate, async () => {
    const c = saveCase({ custom: true, gistManaged: true });
    try {
      assert.equal(await c.api.saveSubSources(c.stored, 'template', 'local', { applyToCustom: true, applyTemplate }), true);
      assert.equal(c.gistUpdates(), applyTemplate ? 0 : 1);
      assert.equal(c.configWrites(), applyTemplate ? 1 : 0);
    } finally { fs.rmSync(c.dir, { recursive: true, force: true }); }
  });
}

test('saving an enabled subscription retains its URL and ignores a disabled source', async () => {
  const c = saveCase();
  try {
    c.stored[0].url = 'https://airport.example/geoip-subscription?token=fixture,';
    c.stored[1].url = 'https://rules.example/direct.mrs';
    c.stored[1].enabled = false;
    assert.equal(await c.execute(), true);
    const saved = fs.readFileSync(c.constants.CLASH_SUB_URLS, 'utf8');
    assert.ok(saved.includes(c.stored[0].url + ' Provider1\n'));
    assert.ok(saved.includes('# KANO_DISABLED_SUB=' + c.stored[1].url + '\n'));
    assert.equal(fs.readFileSync(path.join(c.dir, 'Proxy/proxies/Provider2.yaml'), 'utf8'), 'old cache:Provider2');
  } finally { fs.rmSync(c.dir, { recursive: true, force: true }); }
});

for (const convertMode of ['provider', 'local']) {
  for (const failAt of ['', 'write', 'prepare']) {
    test(`first subscription save / ${convertMode} / ${failAt || 'success'}`, async () => {
      const c = saveCase({ fresh: true, running: false, convertMode, failAt });
      try {
        assert.equal(await c.execute(), !failAt);
        assert.equal(c.restarts(), 0, 'saving the first subscription keeps the core stopped');
        assert.deepEqual(c.commands, failAt === 'write' ? [] : ['prepare']);
        if (failAt) {
          for (const [file, text] of Object.entries(c.before)) assert.equal(fs.readFileSync(file, 'utf8'), text, file);
          for (const file of c.absent) assert.equal(fs.existsSync(file), false, file);
        } else {
          assert.match(fs.readFileSync(c.constants.CLASH_CONFIG, 'utf8'), new RegExp('new config:template:' + convertMode));
          assert.match(fs.readFileSync(c.constants.CLASH_SUB_URLS, 'utf8'), new RegExp('^# KANO_SUB_CONVERT_MODE=' + convertMode + '$', 'm'));
        }
      } finally { fs.rmSync(c.dir, { recursive: true, force: true }); }
    });
  }
}

for (const options of [{ legacy: true }, { legacy: true, migrateLegacy: true },
  { legacy: true, migrateLegacy: true, failAt: 'write' }, { legacy: true, migrateLegacy: true, failAt: 'start' }]) {
  test('legacy original migration is explicit, backed up and rollback-safe ' + JSON.stringify(options), async () => {
    const c = saveCase(options);
    try {
      assert.equal(await c.execute(), options.migrateLegacy === true && !options.failAt);
      if (!options.migrateLegacy || options.failAt) {
        for (const [file, text] of Object.entries(c.before)) assert.equal(fs.readFileSync(file, 'utf8'), text);
      }
      const backups = fs.readdirSync(c.dir).filter(name => name.startsWith('kano_subscription_save_'));
      assert.equal(backups.length, options.migrateLegacy ? 1 : 0);
      if (backups.length) {
        const backup = path.join(c.dir, backups[0]);
        assert.equal(fs.readFileSync(path.join(backup, '0'), 'utf8'), c.before[c.constants.CLASH_CONFIG]);
        assert.ok(fs.existsSync(path.join(backup, 'committed')));
      }
    } finally { fs.rmSync(c.dir, { recursive: true, force: true }); }
  });
}

test('subscription rows and both mode headers come from one file read', async () => {
  let reads = 0;
  const api = subscriptionApi(slice('const readCurrentSubSources = async', 'const saveSubSources =')
    + '({ readSubscriptionFile, readSavedSubConvertMode })', {
    runShellWithRoot: async () => {
      reads++;
      return { success: true, content: '# KANO_SUB_RULE_MODE=original\n# KANO_SUB_CONVERT_MODE=local\nhttps://one.example/sub\n' };
    },
  });
  const { stored, mode, text } = await api.readSubscriptionFile();
  assert.equal(stored.length, 1);
  assert.equal(mode, 'original');
  assert.equal(await api.readSavedSubConvertMode(text), 'local');
  assert.equal(reads, 1);
});

for (const mode of ['original', 'template']) test(`a saved ${mode} header with no URLs prevents migration from retained providers`, async () => {
  const read = subscriptionApi(slice('const readCurrentSubSources = async', 'const saveSubSources =') + 'readCurrentSubSources', {
    runShellWithRoot: async () => ({ success: true, content: `# KANO_SUB_RULE_MODE=${mode}\r\n` }),
    readConfigSource: async () => { throw new Error('header already identifies protected state'); },
    migrateLegacySubscriptionSources: async () => { throw new Error('must not migrate protected state'); },
  });
  assert.deepEqual(plain(await read()), []);
});

for (const failAt of ['', 'download', 'write', 'start', 'reload']) {
  test('HTTP 390 fallback transaction / ' + (failAt || 'success'), async () => {
    const c = saveCase({ fallback: true, failAt });
    try {
      assert.equal((await c.execute()).ok, !failAt);
      if (failAt) for (const [file, text] of Object.entries(c.before)) assert.equal(fs.readFileSync(file, 'utf8'), text, file);
      else assert.match(fs.readFileSync(c.constants.CLASH_SUB_URLS, 'utf8'), /^# KANO_SUB_CONVERT_MODE=local$/m);
      assert.equal(fs.readdirSync(c.dir).some(name => name.startsWith('kano_subscription_save')), false);
    } finally { fs.rmSync(c.dir, { recursive: true, force: true }); }
  });
}

for (const options of [{ disabled: true }, { custom: true }, { running: false }, { ruleMode: 'original' },
  { convertMode: 'provider' }, { ruleMode: 'original', convertMode: 'provider' }]) {
  test('subscription save protections ' + JSON.stringify(options), async () => {
    const c = saveCase(options);
    try {
      assert.equal(await c.execute(), options.ruleMode !== 'original');
      if (options.ruleMode === 'original') {
        assert.equal(c.configWrites(), 0);
        for (const [file, text] of Object.entries(c.before)) assert.equal(fs.readFileSync(file, 'utf8'), text);
        return;
      }
      assert.equal(c.configWrites(), options.disabled || options.custom ? 0 : 1);
      assert.match(fs.readFileSync(c.constants.CLASH_SUB_URLS, 'utf8'), new RegExp('^# KANO_SUB_CONVERT_MODE=' + (options.convertMode || 'local') + '$', 'm'));
      if (options.disabled) assert.match(fs.readFileSync(c.constants.CLASH_SUB_URLS, 'utf8'), /^# KANO_DISABLED_SUB=/m);
    } finally { fs.rmSync(c.dir, { recursive: true, force: true }); }
  });
}

test('applying an embedded template regenerates from the base before copying it to runtime', async () => {
  const calls = [];
  const apply = subscriptionApi(slice('const overwriteConfigByTemplate = async', 'const readEditableLocalFile = async') + 'overwriteConfigByTemplate', {
    readConfigSource: async () => 'template.yaml', readSubscriptionFile: async () => ({ stored: [], mode: 'template', text: '' }),
    runShellWithRoot: async () => { calls.push('copy'); return { success: true, content: '' }; },
    inspectConfigNodeSource: async () => ({ ok: true, source: 'template_embedded' }),
    hasUserTemplateYaml: async () => true,
    prepareTemplateFromBase: async (sources) => { assert.equal(sources.length, 0); calls.push('rebuild'); return true; },
    createConfigRollbackPoint: async () => 'rollback',
    CLASH_TEMPLATE: '/template', createRandomString: () => 'abcdef',
    commitStagedYaml: async () => { calls.push('commit'); return { ok: true }; },
    sanitizeConfigForTProxy: async () => true, restartClashWithConfigRollback: async () => true,
    forceUpdateProvidersFromConfig: async () => result(), showSubscriptionUpdateSelfCheck: async () => true,
  });
  assert.equal(await apply({ confirm: false }), true);
  assert.deepEqual(calls.slice(-3), ['rebuild', 'copy', 'commit']);
});

test('refresh downloads mapped custom files, excludes unmapped files, and verifies the filtered result', async () => {
  const calls = [];
  const { refresh, merge } = subscriptionApi(
    slice('const buildProviderUpdateResult', 'const deriveSubscriptionUpdateOutcome')
    + slice('const forceUpdateProvidersFromConfig', 'const formatSubscriptionDownloadError')
    + slice('const mergeLocalConversionReloadResult', 'const reloadLocalSubscriptionProviders')
    + '({ refresh: forceUpdateProvidersFromConfig, merge: mergeLocalConversionReloadResult })', {
      f50Command: async (name) => { calls.push(name); return { success: true }; },
      buildControllerInfo: async () => ({}), getCorePid: async () => '1',
      callMihomoApi: async (path, method) => { calls.push(method + ' ' + path); return { success: true, responseText: '{"proxies":[{}]}' }; },
    });
  const config = {
    'proxy-providers': {
      Remote: { type: 'file', path: './proxies/Remote.yaml', filter: 'keep' },
      Manual: { type: 'file', path: './proxies/Manual.yaml' },
    },
    'x-f50-provider-sources': { Remote: 'https://example.com/sub' },
  };
  const refreshed = await refresh({ config, refreshRemote: true });
  assert.deepEqual(calls, ['refresh-remote-providers', 'GET /providers/proxies/Remote', 'PUT /providers/proxies/Remote', 'GET /providers/proxies/Remote']);
  const converted = { providers: [{ name: 'Remote', ok: true, proxyCount: 3 }] };
  assert.equal(merge(converted, refreshed).failed, 0);
  delete config['proxy-providers'].Remote.filter;
  assert.equal(merge(converted, await refresh({ config, refreshRemote: true })).providers[0].errorType, 'provider_count_mismatch');
});
