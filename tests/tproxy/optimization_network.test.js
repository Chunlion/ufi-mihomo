'use strict';

const test = require('node:test');
const { fs, assert, slice, run, shell, shellApi, source, original, plain, quote, temp, write } = require('./optimization_harness');
const contracts=require('../gist-sync/expected-contracts.json');
const hash=value=>require('node:crypto').createHash('sha256').update(value).digest('hex');
const api = shellApi(), baseline = shellApi(original);
function privateApi(text) {
  return run(slice('const F50_ZASHBOARD_UI_URL', 'const F50_ORIGINAL_MANAGED_KEYS', text)
    // 受控键常量已从闭包提到顶层，配置整形的切片必须带上它们。
    + slice('const F50_ORIGINAL_MANAGED_KEYS', 'function buildF50EmergencyScript', text)
    + slice('function createPrivateRouteLogic()', '// SPDX-License-Identifier: AGPL-3.0-or-later', text)
    + 'createPrivateRouteLogic()');
}
const current = privateApi(source), previous = privateApi(original);
const deviceNoteHelpers = slice('const normalizeMac', 'const ensurePolicyToolsScript')
  + slice('const normalizeIpLike', 'const normalizeDomainRuleText');
const deviceNoteContext = { KPR: current, CLASH_DEVICE_NOTES_FILE: '/clash/Tools/device_notes.json',
  CLASH_POLICY_OPTIONS_FILE: '/clash/Policy/options.conf', CLASH_DEVICE_BYPASS_FILE: '/clash/Policy/device_bypass.txt',
  CLASH_DIRECT_DOMAIN_FILE: '/clash/Policy/direct_domain.list', CLASH_DIRECT_IP_FILE: '/clash/Policy/direct_ip.list',
  CLASH_PROXY_DOMAIN_FILE: '/clash/Policy/proxy_domain.list', CLASH_REJECT_DOMAIN_FILE: '/clash/Policy/reject_domain.list',
  shellQuote: quote, parsePolicyOptionsText: () => ({}) };

for (const [bypass, saved, expected] of [
  ['192.168.0.2 # old note', null, { '192.168.0.2': 'old note' }],
  ['', { '192.168.0.2': 'retained' }, { '192.168.0.2': 'retained' }],
  ['192.168.0.2 # old note', { '192.168.0.2': '' }, { '192.168.0.2': '' }],
]) test('device notes survive migration, bypass removal and clearing / ' + JSON.stringify([bypass, saved]), async () => {
  const read = run(deviceNoteHelpers + slice('const readPolicyState', 'const updateModeBadge') + 'readPolicyState', {
    ...deviceNoteContext, runShellWithRoot: async () => ({ success: true, content:
      `KANO_POLICY_deviceBypass=${bypass}\n` + (saved === null ? '' : 'KANO_POLICY_deviceNotes=' + JSON.stringify(saved)) }),
  });
  const state = await read();
  assert.deepEqual(plain(state.deviceNotes), expected);
  assert.equal(state.deviceBypass, bypass ? '192.168.0.2\n' : '');
});

test('a corrupted notes file degrades to empty instead of blocking the panel', async () => {
  const read = run(deviceNoteHelpers + slice('const readPolicyState', 'const updateModeBadge') + 'readPolicyState', {
    ...deviceNoteContext, runShellWithRoot: async () => ({ success: true, content:
      'KANO_POLICY_deviceBypass=192.168.0.2 # legacy\nKANO_POLICY_deviceNotes={"broken":' }),
  });
  const state = await read();
  assert.equal(state.deviceNotesCorrupted, true);
  assert.deepEqual(plain(state.deviceNotes), { '192.168.0.2': 'legacy' });
  assert.equal(state.deviceBypass, '192.168.0.2\n');
});

test('editing and clearing notes leave bypass membership unchanged; adding an address is explicit', async () => {
  const textarea = { value: '', disabled: false }, state = {}, saved = [];
  let answer = 'phone';
  const edit = run(deviceNoteHelpers
    + slice('const appendDeviceBypassValue', "get('#mm_policy_scan_clients').onclick")
    + slice('const editDeviceNote =', 'const appendIpRow =')
    + '({edit:editDeviceNote,add:appendDeviceBypassValue})', {
    ...deviceNoteContext, state, deviceNotes: {}, get: () => textarea, escapeHtml: String, syncNotes() {},
    askText: async () => answer, runCriticalButtonOperation: async (label, button, busy, action) => action(),
    readPolicyState: async () => ({ deviceNotes: saved.at(-1) || {} }),
    saveOverrideText: async (file, text) => { assert.equal(file, deviceNoteContext.CLASH_DEVICE_NOTES_FILE); saved.push(JSON.parse(text)); return true; },
  });
  await edit.edit('192.168.0.2', {});
  assert.equal(textarea.value, '');
  assert.equal(saved[0]['192.168.0.2'], 'phone');
  edit.add('192.168.0.2');
  assert.equal(textarea.value, '192.168.0.2\n');
  edit.add('192.168.0.2');
  assert.equal(textarea.value, '192.168.0.2\n');
  textarea.value = '';
  assert.equal(state.deviceNotes['192.168.0.2'], 'phone');
  answer = '';
  await edit.edit('192.168.0.2', {});
  assert.equal(textarea.value, '');
  assert.equal(saved.at(-1)['192.168.0.2'], '');
  answer = null;
  await edit.edit('192.168.0.2', {});
  assert.equal(saved.length, 2);
});

test('two open device editors preserve each other\'s notes and cleared values', async () => {
  let stored = {};
  const editor = answer => run(deviceNoteHelpers
    + slice('const editDeviceNote =', 'const appendIpRow =') + 'editDeviceNote', {
    ...deviceNoteContext, state: {}, deviceNotes: {}, escapeHtml: String, syncNotes() {},
    askText: async () => answer, runCriticalButtonOperation: async (label, button, busy, action) => action(),
    readPolicyState: async () => ({ deviceNotes: { ...stored } }),
    saveOverrideText: async (file, text) => { stored = JSON.parse(text); return true; },
  });
  const first = editor('phone'), second = editor('computer'), clear = editor('');
  await first('192.168.0.2', {});
  await second('192.168.0.3', {});
  assert.deepEqual(stored, { '192.168.0.2': 'phone', '192.168.0.3': 'computer' });
  await clear('192.168.0.2', {});
  await second('192.168.0.4', {});
  assert.deepEqual(stored, { '192.168.0.2': '', '192.168.0.3': 'computer', '192.168.0.4': 'computer' });
});

test('saving an old network dialog preserves newer notes and merges inline edits', async () => {
  let stored = { '192.168.0.2': '', '192.168.0.3': 'new note' };
  const elements = new Map();
  const get = id => {
    if (!elements.has(id)) elements.set(id, { value: '', checked: false, dispatchEvent() {} });
    return elements.get(id);
  };
  get('#mm_policy_device').value = '192.168.0.4 # inline note';
  const handler = slice("get('#mm_policy_save_apply').onclick", '\n  };');
  run(deviceNoteHelpers + slice('const runCriticalButtonOperation', 'let advancedAccessCache') + handler, {
    ...deviceNoteContext, F50_PORTS: { dns: 1053 }, get, state: { options: {} },
    deviceNotes: { '192.168.0.2': 'stale note' },
    readPolicyState: async () => ({ deviceNotes: { ...stored } }),
    saveOverrideText: async (file, text) => { stored = JSON.parse(text); return true; },
    acquireCriticalOperation: () => ({}), setButtonBusy() {}, releaseCriticalOperation: async () => {},
    kprSaveNetworkState: async () => {}, Event: class {}, safeTextToHtml: String,
    createToast(message) { assert.equal(message, '设备备注已单独保存'); },
  });
  await get('#mm_policy_save_apply').onclick();
  assert.deepEqual(stored, { '192.168.0.2': '', '192.168.0.3': 'new note', '192.168.0.4': 'inline note' });
});

const base = { 'proxy-groups': [{ name: 'Proxy', type: 'select', proxies: ['DIRECT'] }],
  rules: ['MATCH,Proxy'] };

test('firewall/process ownership functions are unchanged', () => {
  for (const name of ['stat', 'owned_exe', 'scan', 'same_process', 'stop_recorded', 'table_absent',
    'save', 'firewall_plan', 'ip_snapshot', 'drop_detached_tun_rules', 'disable_unsupported_ipv6_dns_hijack',
    'routes_plan', 'network_snapshot', 'execute_plan', 'clean_environment', 'artifact_paths', 'runtime_guard',
    'remove_artifacts', 'final_probe']) {
    const extract = text => slice('f50_' + name + '() {', '\n}\n', text);
    const extension=contracts.network[name];
    if(extension){assert.equal(hash(extract(baseline.maintenance())),extension.before);assert.equal(hash(extract(api.maintenance())),extension.after);}
    else assert.equal(extract(api.maintenance()), extract(baseline.maintenance()), name);
  }
});

test('long private-route policy names retain their rules without mutating the input', () => {
  const policy = 'Proxy'.repeat(40);
  const input = { 'proxy-groups': [{ name: policy, type: 'select', proxies: ['DIRECT'] }], rules: ['MATCH,DIRECT'] };
  const before = JSON.stringify(input);
  const active = current.runtime(input, { private_route_enabled: 'on', private_route_cidrs: '192.168.11.0/24', private_route_policy: policy });
  assert.equal(active.rules[0], 'IP-CIDR,192.168.11.0/24,' + policy + ',no-resolve');
  assert.equal(JSON.stringify(input), before);
  for (const invalid of ['bad,name', 'bad\nname', 'bad\x00name']) {
    assert.throws(() => current.normalize({ policy: invalid }), /不支持的字符/);
  }
});

test('deep proxy selections resolve and cycles still fail', () => {
  const proxies = { node: { type: 'Socks5' } };
  for (let i = 63; i >= 0; i--) proxies['group' + i] = { type: 'Selector', now: i === 63 ? 'node' : 'group' + (i + 1) };
  assert.equal(current.resolveSelection(proxies, 'group0'), 'node');
  proxies.group63.now = 'group0';
  assert.throws(() => current.resolveSelection(proxies, 'group0'), /cycle/);
});

test('runtime entry rejects invalid modes and config list types', () => {
  assert.throws(() => current.runtime(base, { traffic_mode: 'invalid' }), /Invalid traffic mode/);
  for (const key of ['proxies', 'proxy-groups', 'rules']) {
    assert.throws(() => current.runtime({ ...base, [key]: {} }), /must be a list/);
  }
  assert.equal(current.cidr('::ffff:192.168.1.1').family, 6);
  assert.throws(() => current.cidr('::ffff:192.168.1.999'), /Invalid IPv4/);
});

test('IPv4 / IPv6 CIDR normalization and overlap detection retain their results', () => {
  for (const cidr of ['192.168.11.17/24', '10.0.0.0/8', '172.16.0.0/12', 'fc00::/7', 'fd12:3456::1/64']) {
    const a = current.cidr(cidr), b = previous.cidr(cidr);
    assert.deepEqual(plain(a), plain(b));
  }
  for (const cidr of ['192.168.1.0/33', 'fd12::/129', 'invalid']) {
    assert.throws(() => current.cidr(cidr));
    assert.throws(() => previous.cidr(cidr));
  }
  assert.equal(current.overlaps(current.cidr('192.168.11.0/24'), current.cidr('192.168.0.0/16')), true);
  assert.equal(current.overlaps(current.cidr('fd12:3456::/64'), current.cidr('fc00::/7')), true);
  assert.equal(current.overlaps(current.cidr('10.0.0.0/8'), current.cidr('192.168.11.0/24')), false);
});

test('IPv6 private CIDR is rejected when IPv6 capture is disabled', () => {
  const options = { traffic_mode: 'tproxy', ipv6: 'off', private_route_enabled: 'on',
    private_route_cidrs: 'fd12:3456::/64', private_route_policy: 'Proxy' };
  assert.throws(() => current.runtime(base, options), /IPv6/);
  assert.throws(() => previous.runtime(base, options), /IPv6/);
});

for (const traffic_mode of ['tproxy', 'tun', 'off']) {
  for (const ipv6 of ['on', 'off']) {
    test(`private network ${traffic_mode}/${ipv6}, repeated apply and disable restore`, () => {
      const options = { traffic_mode, ipv6, private_route_enabled: 'on',
        private_route_cidrs: ipv6 === 'on' ? '192.168.11.0/24,fd12:3456::/64' : '192.168.11.0/24', private_route_policy: 'Proxy' };
      const active = current.runtime(base, options);
      assert.deepEqual(plain(active), plain(previous.runtime(base, options)));
      const again = current.runtime(active, options);
      assert.deepEqual(plain(again), plain(previous.runtime(active, options)));
      assert.equal(new Set(again.rules).size, again.rules.length);
      const disabled = { traffic_mode, ipv6, private_route_enabled: 'off' };
      assert.deepEqual(plain(current.runtime(active, disabled)), plain(previous.runtime(active, disabled)));
      assert.equal(current.runtime(active, disabled)['x-kano-private-route'], undefined);
      assert.deepEqual(plain(base.rules), ['MATCH,Proxy']);
    });
  }
}

test('user overrides survive shaping while controlled keys stay fixed', () => {
  const userConfig = {
    ...base,
    'log-level': 'debug',
    'find-process-mode': 'strict',
    'tcp-concurrent': true,
    'keep-alive-interval': 30,
    'unified-delay': false,
    port: 17890,
    'socks-port': 17891,
    'mixed-port': 17892,
    sniffer: { enable: false, 'skip-domain': ['example.test'] },
    dns: {
      nameserver: ['https://dns.example/dns-query'],
      'nameserver-policy': { 'custom.example': '1.1.1.1' },
      listen: '0.0.0.0:5353',
      ipv6: true,
    },
    tun: { enable: true, device: 'MyTun', mtu: 1400, 'route-address': ['0.0.0.0/1'] },
    ipv6: true,
    mode: 'global',
    'external-ui': 'WebUI/other',
  };
  const out = current.runtime(userConfig, { traffic_mode: 'tproxy', ipv6: 'off' });
  // 用户自由字段原样保留
  assert.equal(out['log-level'], 'debug');
  assert.equal(out['find-process-mode'], 'strict');
  assert.equal(out['tcp-concurrent'], true);
  assert.equal(out['keep-alive-interval'], 30);
  assert.equal(out['unified-delay'], false);
  assert.equal(out.port, 17890);
  assert.equal(out['mixed-port'], 17892);
  assert.equal(out.sniffer.enable, false);
  assert.deepEqual(plain(out.sniffer['skip-domain']), ['example.test']);
  assert.equal(out.dns.nameserver[0], 'https://dns.example/dns-query');
  assert.equal(out.dns['nameserver-policy']['custom.example'], '1.1.1.1');
  assert.equal(out.tun.mtu, 1400);
  assert.deepEqual(plain(out.tun['route-address']), ['0.0.0.0/1']);
  // 受控字段仍按固定 profile 下发
  // 断链键仍按固定 profile 下发
  assert.equal(out.dns.listen, '0.0.0.0:1053');
  assert.equal(out.tun.enable, false);
  // 其余键已开放自定义，保留用户值
  assert.equal(out.dns.ipv6, true);
  assert.equal(out.ipv6, true);
  assert.equal(out.mode, 'global');
  assert.equal(out['external-ui'], 'WebUI/other');
  assert.deepEqual(plain(out['x-f50-overridden']).sort(),
    ['dns.listen', 'tun.device', 'tun.enable'].sort());
});

test('invalid tun mtu and conflicting local ports are rejected', () => {
  assert.throws(() => current.runtime({ ...base, tun: { mtu: 900 } }, { traffic_mode: 'tun' }), /tun\.mtu/);
  assert.throws(() => current.runtime({ ...base, port: 7895 }, { traffic_mode: 'tproxy' }), /冲突/);
  assert.throws(() => current.runtime({ ...base, port: 18000, 'mixed-port': 18000 }, { traffic_mode: 'tproxy' }), /不能重复/);
});

test('Gist normalization reference matches the plugin for custom config fields', () => {
  const reference = require('../gist-sync/baseline-normalizer').KPR;
  const config = { ...base, mode: 'global', ipv6: true, port: 18080, 'log-level': 'debug',
    'unified-delay': false, 'external-ui': 'WebUI/custom', 'external-ui-url': 'https://example.test/ui.zip',
    dns: { 'nameserver-policy': { 'rule-set:cn_domain': ['1.1.1.1'] } },
    sniffer: { sniff: { TLS: { ports: [8443] } } },
    'rule-providers': { cn_domain: { type: 'http', behavior: 'domain', url: 'https://example.test/rules' } },
  };
  for (const traffic_mode of ['tproxy', 'tun', 'off']) {
    const options = { traffic_mode, ipv6: 'off' };
    assert.deepEqual(plain(reference.runtime(config, options)), plain(current.runtime(config, options)));
  }
});

test('operation composition includes every transitive helper and reduces shell payload', () => {
  const known = new Set([...baseline.maintenance().matchAll(/^(f50_[a-z0-9_]+)\(\) [{(]/gm)].map(m => m[1]));
  for (const operation of ['start', 'inspect', 'install', 'cleanup', 'final', 'uninstall']) {
    const script = operation === 'start' ? api.start('start') : operation === 'install' ? api.install('/data/upload.zip', 'F50_PATCH=/data/.f50-check.123456:' + '0'.repeat(64))
      : operation === 'uninstall' ? api.uninstall().map(s => s.script).join('\n') : api[operation]();
    const originalScript = operation === 'start' ? baseline.start('start') : operation === 'install' ? baseline.install('/data/upload.zip')
      : operation === 'uninstall' ? baseline.uninstall().map(s => s.script).join('\n') : baseline[operation]();
    const declared = new Set([...script.matchAll(/^(f50_[a-z0-9_]+)\(\) [{(]/gm)].map(m => m[1]));
    for (const match of script.matchAll(/\b(f50_[a-z0-9_]+)\b/g)) {
      if (known.has(match[1])) assert.ok(declared.has(match[1]), operation + ': missing ' + match[1]);
    }
    if (operation === 'install') {
      for (const request of [api.inspect(true), script]) assert.ok(Buffer.byteLength(request) < Buffer.byteLength(originalScript) - 25000, operation);
      assert.throws(() => api.install('/data/upload.zip', ''), /service_patch_failed/);
      assert.throws(() => api.install('/data/upload.zip', 'F50_PATCH=/data/other:' + 'a'.repeat(64)), /service_patch_failed/);
      assert.ok(script.indexOf('sha256sum "$F50_WORK/service.patch"') < script.indexOf('f50_patch_service "$PKG'));
    }
    else if (['inspect', 'cleanup', 'final', 'uninstall'].includes(operation)) {assert.equal(hash(originalScript),contracts.operations[operation].before);assert.equal(hash(script),contracts.operations[operation].after);}
    else assert.ok(script.includes('f50_service_patch_finish'), 'start retains the new atomic patch transaction');
  }
});

test('cleanup plans refuse foreign route-table users', () => {
  const dir = temp();
  try {
    const rules = write(dir, 'rules', '100: from all lookup 17666\n1777: from all fwmark 0x10000000/0x10000000 lookup 17666\n');
    const routes = write(dir, 'routes', 'local default dev lo table 17666 proto 242\n');
    const plan = dir + '/plan';
    const routeResult = shell(api.maintenance() + `\nf50_routes_plan -4 ${quote(rules)} ${quote(routes)} ${quote(plan)}\n`);
    assert.equal(routeResult.status, 1);
    assert.match(routeResult.stdout, /owned_route_table_still_used_by_foreign_rule/);
    assert.ok(!fs.readFileSync(plan, 'utf8').includes('aflush'));
  } finally { fs.rmSync(dir, { recursive: true, force: true }); }
});

test('firewall cleanup ignores foreign rules and fake jumps inside comments', () => {
  const dir = temp();
  try {
    const input = write(dir, 'firewall', '*mangle\n:KANO_POLICY_PRE - [0:0]\n:FOREIGN_CHAIN - [0:0]\n-A PREROUTING -m comment --comment "fake -j KANO_POLICY_PRE" -j FOREIGN_CHAIN\n-A PREROUTING -j KANO_POLICY_PRE\n-A FOREIGN_CHAIN -j ACCEPT\nCOMMIT\n');
    const plan = dir + '/plan';
    const result = shell(api.maintenance() + `\nf50_firewall_plan iptables ${quote(input)} ${quote(plan)} || exit 1\ncat ${quote(plan)}\n`);
    assert.equal(result.status, 0, result.stderr);
    assert.ok(!result.stdout.includes('FOREIGN_CHAIN'));
    assert.ok(!result.stdout.includes('fake'));
    assert.match(result.stdout, /a-D\naPREROUTING\na-j\naKANO_POLICY_PRE/);
    assert.match(result.stdout, /a-X\naKANO_POLICY_PRE/);
  } finally { fs.rmSync(dir, { recursive: true, force: true }); }
});

for (const state of ['clean', 'residual', 'unknown']) {
  test('uninstall final probe reports ' + state, () => {
    const dir = temp();
    try {
      let script = api.final();
      const at = script.indexOf('F50_WORK=$(mktemp');
      script = script.slice(0, at) + `f50_final_probe() { F50_FINAL_REMAINS=${state === 'residual' ? 1 : 0}; F50_FINAL_UNKNOWN=${state === 'unknown' ? 1 : 0}; }\n` + script.slice(at);
      const final = shell(script, { F50_ROOT: dir.replace(/\\/g, '/') + '/clash' });
      assert.equal(final.status, state === 'clean' ? 0 : 1);
      assert.match(final.stdout, new RegExp('F50_UNINSTALL_STATE=' + state));
      assert.equal(final.stdout.includes('UNINSTALL_VERIFIED'), state === 'clean');
    } finally { fs.rmSync(dir, { recursive: true, force: true }); }
  });
}

test('UI controls and event entry points retain their IDs and handler counts', () => {
  const ids = text => [...text.matchAll(/\bid=["']([^"']+)["']/g)].map(m => m[1]);
  // 新功能的控件单独列出；原有 ID 的内容和顺序必须保留。
  const addedIds = ['mm_policy_clear_install_lock', 'mm_sub_options', 'mm_subscription_auto', 'mm_subscription_interval', 'mm_subscription_status', 'mm_subscription_rescue_status', 'mm_subscription_nodes_load', 'mm_subscription_node', 'mm_subscription_nodes_status', 'mm_subscription_rescue', 'mm_subscription_rescue_clear', 'mm_sub_options_hint'];
  assert.deepEqual(ids(source).filter(id=>addedIds.includes(id)).sort(),addedIds.slice().sort());
  assert.deepEqual(ids(source).filter(id => !id.startsWith('mm_gist_') && !addedIds.includes(id)), ids(original));
  const ui=fs.readFileSync(require('node:path').resolve(__dirname,'../../gist-sync/ui-gist.js'),'utf8');
  assert.deepEqual(ids(source).filter(id=>id.startsWith('mm_gist_')),ids(ui));
  // 三个设备列表入口、安装锁清理和读取现有订阅节点。
  assert.equal((source.match(/\.onclick\s*=/g) || []).length, (original.match(/\.onclick\s*=/g) || []).length+(ui.match(/\.onclick\s*=/g)||[]).length+5);
});

for (const outcome of ['success', 'error', 'cancel']) {
  test('shared button action releases lock and restores button on ' + outcome, async () => {
    const calls = [], button = {};
    const action = run(slice('const runCriticalButtonOperation', 'let advancedAccessCache') + 'runCriticalButtonOperation', {
      acquireCriticalOperation: () => { calls.push('acquire'); return {}; },
      releaseCriticalOperation: () => calls.push('release'),
      setButtonBusy: (b, busy) => { assert.equal(b, button); calls.push(busy ? 'busy' : 'ready'); },
    });
    const promise = action('test', button, 'busy', async () => {
      if (outcome !== 'success') throw Object.assign(new Error(outcome), { name: outcome === 'cancel' ? 'OperationCancelled' : 'Error' });
      return true;
    });
    if (outcome === 'success') assert.equal(await promise, true);
    else await assert.rejects(promise, { name: outcome === 'cancel' ? 'OperationCancelled' : 'Error' });
    assert.deepEqual(calls, ['acquire', 'busy', 'ready', 'release']);
  });
}

test('network dialog validates bypass list before saving notes and retains inputs on failure', async () => {
  let noteSaves = 0, toasts = [];
  const elements = new Map();
  const get = id => {
    if (!elements.has(id)) elements.set(id, { value: '', checked: false, dispatchEvent() {} });
    return elements.get(id);
  };
  get('#mm_policy_traffic_mode').value = 'tun';
  get('#mm_policy_device').value = 'not-an-ip-or-mac';
  const handler = slice("get('#mm_policy_save_apply').onclick", '\n  };');
  run(deviceNoteHelpers + slice('const runCriticalButtonOperation', 'let advancedAccessCache') + handler, {
    ...deviceNoteContext, F50_PORTS: { dns: 1053 }, get,
    state: { options: { traffic_mode: 'tproxy', ipv6: 'off', tun_stack: 'auto', quic_block: 'off', dns_hijack: 'on', private_route_enabled: 'off', private_route_cidrs: '', private_route_policy: '' }, deviceBypass: '' },
    deviceNotes: {}, readPolicyState: async () => ({ deviceNotes: {} }),
    saveOverrideText: async () => { noteSaves++; return true; },
    acquireCriticalOperation: () => ({}), setButtonBusy() {}, releaseCriticalOperation: async () => {},
    kprSaveNetworkState: async () => false, Event: class {}, safeTextToHtml: String,
    createToast: message => toasts.push(message),
  });
  await get('#mm_policy_save_apply').onclick();
  assert.equal(noteSaves, 0);
  assert.match(toasts[0], /直连设备列表格式错误/);
  get('#mm_policy_device').value = '192.168.0.5';
  await get('#mm_policy_save_apply').onclick();
  assert.equal(noteSaves, 0, 'a network-only edit must not rewrite the notes');
  get('#mm_policy_device').value = '192.168.0.5 # workstation';
  await get('#mm_policy_save_apply').onclick();
  assert.equal(noteSaves, 1);
  assert.match(toasts.at(-1), /设备备注已单独保存/);
  assert.equal(get('#mm_policy_device').value, '192.168.0.5 # workstation');
  assert.equal(get('#mm_policy_traffic_mode').value, 'tun');
});

test('device bypass parser rejects non-bypassable special IPv6 addresses', () => {
  const parser = run(deviceNoteHelpers + 'normalizeDeviceBypassText', deviceNoteContext);
  const bad = ['::', '::1', 'fe80::1', 'ff02::1', '::ffff:192.168.0.1', '::0:ffff:c0a8:1'];
  for (const addr of bad) {
    const out = parser(addr);
    assert.equal(out.invalid.length, 1, `expected ${addr} to be rejected`);
  }
  const good = parser('2408:8444::2\n::0248');
  assert.equal(good.invalid.length, 0);
  assert.equal(good.text, '2408:8444::2\n::248\n');
});

test('neighbor scan distinguishes USB routers and Wi-Fi within the same bridge', () => {
  const parse = run(deviceNoteHelpers + slice('const isLinkLocalAddress =', 'const showPolicyStatus =') + 'readClientDevices', deviceNoteContext);
  const { devices } = plain(parse([
    'PORT br0 usb0 0x1',
    'PORT br0 wlan0 0x2',
    'FDB br0 AA:BB:CC:DD:EE:01 1',
    'FDB br0 AA:BB:CC:DD:EE:02 2',
    '192.168.0.10 dev br0 lladdr aa:bb:cc:dd:ee:01',
    '192.168.0.10 dev br0 lladdr aa:bb:cc:dd:ee:01 STALE',
    '2408:1111::3 dev br0 lladdr aa:bb:cc:dd:ee:01 router STALE',
    'fe80::1 dev br0 lladdr aa:bb:cc:dd:ee:01 router REACHABLE',
    '2408:1111::4 dev br0 lladdr aa:bb:cc:dd:ee:02 REACHABLE',
    '2408:1111::5 dev br0 lladdr aa:bb:cc:dd:ee:03 STALE',
    '192.168.0.11 dev usb0 lladdr aa:bb:cc:dd:ee:04 REACHABLE',
    '10.0.0.2 dev lo lladdr aa:bb:cc:dd:ee:05 PERMANENT',
    'fe80::2 dev KanoTun lladdr aa:bb:cc:dd:ee:06 REACHABLE',
    '2408:1111::2 dev rmnet_data0 lladdr aa:bb:cc:dd:ee:07 STALE',
  ].join('\n')));
  assert.deepEqual(devices.map(({ source, ips }) => ({ source, ips })), [
    { source: '经 USB 路由器发现（usb0）', ips: ['192.168.0.10', '2408:1111::3', 'fe80::1'] },
    { source: 'Wi-Fi 邻居（wlan0）', ips: ['2408:1111::4'] },
    { source: '接入方式未确认（br0）', ips: ['2408:1111::5'] },
    { source: 'USB 邻居（usb0）', ips: ['192.168.0.11'] },
  ]);
});

test('known SNAT aliases stay out of neighbors even when the bridge FDB entry expired', () => {
  const parse = run(deviceNoteHelpers + slice('const isLinkLocalAddress =', 'const showPolicyStatus =') + 'readClientDevices', deviceNoteContext);
  const inventory = [
    'SNAT br0|aa:bb:cc:dd:ee:01|::249|手机 IPv6',
    'PREFIX br0 2408:1111::1/64',
    'PREFIX br0 2409:2222::1/64',
  ];
  const scan = plain(parse([...inventory,
    '2409:2222::249 dev br0 lladdr aa:bb:cc:dd:ee:01 router STALE',
    '2408:1111::249 dev br0 lladdr aa:bb:cc:dd:ee:01 router STALE',
    '2408:3333::249 dev br0 lladdr aa:bb:cc:dd:ee:01 STALE',
    '2408:1111::1234 dev br0 lladdr aa:bb:cc:dd:ee:01 REACHABLE',
    '2408:1111::249 dev br1 lladdr aa:bb:cc:dd:ee:01 REACHABLE',
  ].join('\n')));
  assert.deepEqual(scan.mappings, [
    { ip: '2409:2222::249', suffix: '::249', label: '手机 IPv6' },
    { ip: '2408:1111::249', suffix: '::249', label: '手机 IPv6' },
  ]);
  assert.deepEqual(scan.devices.map(({ port, ips }) => ({ port, ips })), [
    { port: 'br0', ips: ['2408:3333::249', '2408:1111::1234'] },
    { port: 'br1', ips: ['2408:1111::249'] },
  ]);
  const differentMac = plain(parse([...inventory,
    '2408:1111::249 dev br0 lladdr aa:bb:cc:dd:ee:02 REACHABLE',
  ].join('\n')));
  assert.deepEqual(differentMac.mappings, []);
  assert.deepEqual(differentMac.devices[0].ips, ['2408:1111::249']);
});

test('ensurePolicyToolsScript ensures both compat backend and original service script', async () => {
  const calls = [];
  const fn = run(slice('const ensurePolicyToolsScript =', 'const readPolicyState =') + 'ensurePolicyToolsScript', {
    ensureCompatBackend: async () => { calls.push('compat'); return true; },
    ensureOriginalSubscriptionService: async () => { calls.push('service'); return true; },
  });
  assert.equal(await fn(), true);
  assert.deepEqual(calls, ['compat', 'service']);
});

test('kprReadConnected includes KanoTun IPv6 prefix so overlapping private CIDR is rejected', async () => {
  const readConnected = run(slice('async function kprReadConnected(', '\nasync function kprShapeRuntimeConfig(') + 'kprReadConnected', {
    F50_FIXED_PROFILES: current.profiles,
    runShellWithRoot: async () => ({
      success: true,
      content: '2: br0 inet 192.168.0.1/24\n95: KanoTun inet6 fdfe:dcba:9876::1/126\n',
    }),
  });
  const options = { traffic_mode: 'tun', ipv6: 'on', tun_stack: 'mixed', quic_block: 'off', dns_hijack: 'on', private_route_enabled: 'on', private_route_cidrs: 'fdfe:dcba:9876::/126', private_route_policy: 'PROXY' };
  const connected = await readConnected({ tun: { device: 'KanoTun', 'inet6-address': ['fdfe:dcba:9876::1/126'] } }, options);
  assert.equal(connected.some(item => item.iface === 'KanoTun' && item.cidr === 'fdfe:dcba:9876::1/126'), true);
  assert.throws(() => current.runtime({ mode: 'rule', proxies: [{ name: 'node', type: 'ss', server: '1.1.1.1', port: 443 }], 'proxy-groups': [{ name: 'PROXY', type: 'select', proxies: ['node'] }], rules: ['MATCH,PROXY'] }, options, connected, false, current.fromOptions(options)), /直连网段.*重叠/);
});

test('forbidden top-level routing/controller keys are stripped and reported in both runtime modes', () => {
  for (const preserve of [false, true]) {
    const out = current.runtime({
      proxies: [], 'proxy-groups': [], rules: ['MATCH,DIRECT'],
      'interface-name': 'rmnet0', 'routing-mark': 42,
      'external-controller-tls': '0.0.0.0:9999', 'external-controller-unix': '/tmp/clash.sock',
      'external-controller-pipe': '\\\\.\\pipe\\clash', 'external-ui-name': 'custom',
    }, { traffic_mode: 'tproxy', ipv6: 'off' }, [], preserve);
    for (const key of ['interface-name', 'routing-mark', 'external-controller-tls', 'external-controller-unix', 'external-controller-pipe', 'external-ui-name']) {
      assert.equal(out[key], undefined);
      assert.ok(out['x-f50-overridden'].includes(key), `preserve=${preserve} missing notice for ${key}`);
    }
  }
  assert.throws(() => current.runtime({ proxies: [], 'proxy-groups': [], rules: ['MATCH,DIRECT'], tun: { mtu: 900 } }, { traffic_mode: 'tun' }, [], true), /tun\.mtu/);
});
