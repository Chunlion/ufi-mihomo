'use strict';

const test = require('node:test');
const { spawnSync } = require('node:child_process');
const { Worker: NodeWorker } = require('node:worker_threads');
const { fs, path, assert, slice, run, shell, shellApi, source, plain, quote, temp, write } = require('./optimization_harness');
const api = shellApi(), yq = process.env.F50_TEST_YQ;
const shellReply = run(slice('const f50ShellReply =', 'const f50TaskTag') + 'f50ShellReply');
const productionQuote = run(slice('const shellQuote =', 'const templateFlowMessages') + 'shellQuote');

test('append overrides precede the first fallback and remain removable', () => {
  const apply = run(slice('const RULE_OVERRIDE_TYPES', 'const yamlScalar') + 'applyUiRuleOverridesToConfig');
  const first = { content: 'first.test' }, last = { content: 'last.test', position: 'append' };
  const config = { rules: [last, first, last, { ...last, content: 'end.test' }] };
  for (const tail of [[], ['MATCH,DIRECT'], [' final ,Proxy', 'MATCH,DIRECT']]) {
    const base = ['DOMAIN,old.test,REJECT', ...tail];
    const once = apply({ rules: [...base, 'DOMAIN-SUFFIX,last.test,DIRECT'] }, config);
    assert.deepEqual(plain(once.rules), ['DOMAIN-SUFFIX,first.test,DIRECT', base[0],
      'DOMAIN-SUFFIX,last.test,DIRECT', 'DOMAIN-SUFFIX,end.test,DIRECT', ...tail]);
    assert.deepEqual(plain(apply(once, config)), plain(once));
    assert.deepEqual(plain(apply(once, { ...config, enabled: false }).rules), base);
  }
});

test('shell and JS redact sensitive keys and share links', () => {
  const shared = slice('const F50_SENSITIVE_KEYS', '// 深合并');
  const sanitize = run(shared + slice('const maskSubscriptionUrl', 'const safeTextToHtml') + 'sanitizeSubscriptionSecrets', { URL });
  const redact = run(shared + slice('function buildF50RedactFunction', 'function buildF50PanelConfigCheck') + 'buildF50RedactFunction()');
  const samples = ['password="fixture with spaces"', 'uuid: fixture-value', 'private-key: fixture-value', 'auth-str=fixture-value', 'psk=fixture-value', 'access-token=fixture-value', 'Bearer fixture-value',
    ...['https', 'vmess', 'vless', 'trojan', 'ss', 'ssr', 'hy2', 'hysteria2', 'tuic'].map(scheme => `${scheme}://host.example/fixture-value`)];
  for (const sample of samples) {
    assert.ok(!sanitize(sample).includes('fixture'), sample);
    const result = shell(redact + '\nprintf \'%s\\n\' ' + quote(sample) + ' | f50_redact');
    assert.equal(result.status, 0, result.stderr);
    assert.ok(!result.stdout.includes('fixture'), sample);
  }
});

test('subscription IPv6 validation covers embedded private IPv4 and canonical spellings', () => {
  const validate = run(slice('const isPrivateOrReservedIpv4', 'const getUploadedPath') + 'validateLocalSubscriptionUrl', { URL });
  for (const host of ['::ffff:127.0.0.1', '::ffff:7f00:1', '0:0:0:0:0:ffff:c0a8:1', '64:ff9b::a00:1', '0064:ff9b::7f00:1', '64:ff9b:1::1', '2002:7f00:1::', '100::1', '::2', '0:0:0:0:0:0:0:1', 'fc00::1', 'fe80::1']) {
    assert.equal(validate(`https://[${host}]/sub`).ok, false, host);
  }
  for (const host of ['2606:4700:4700::1111', '::ffff:808:808', '64:ff9b::808:808', '2002:808:808::']) assert.equal(validate(`https://[${host}]/sub`).ok, true, host);
});

test('cleanup waits for the xtables lock and leaves route arguments unchanged', () => {
  const script = api.maintenance() + `
f50_limit() { [ "$1" -ge 7 ] || return 1; shift; "$@"; }
iptables() { [ "$1:$2:$3:$4:$5:$6" = '-w:5:-t:filter:-X:KANO_F50_INPUT' ]; }
ip() { [ "$1:$2:$3" = '-4:rule:show' ]; }
PLAN=$(mktemp)
trap 'rm -f "$PLAN"' EXIT
printf '%s\\n' '@' aiptables a-t afilter a-X aKANO_F50_INPUT '!' '@' aip a-4 arule ashow '!' > "$PLAN"
f50_execute_plan "$PLAN"
`;
  const result = shell(script);
  assert.equal(result.status, 0, result.stdout + result.stderr);
});

for (const [name, end, content] of [
  ['loadProviderUserAgent', 'const persistProviderUserAgent', 'fixture-agent'],
  ['readCurrentSubRuleMode', 'const parseSubRuleModeFromText', 'template'],
  ['readConfigSource', 'const normalizeSubConvertModeValue', 'uploaded_config'],
]) test('ordinary settings read does not acquire a device lease / ' + name, async () => {
  let calls = 0;
  const read = run('let providerUserAgentLoaded=false,currentProviderUserAgent="";\n'
    + slice('const ' + name + ' =', end) + '\n' + name, {
    shellQuote: quote, f50ShellReply: shellReply, CLASH_SUB_USER_AGENT_FILE: '/fixture/agent',
    CLASH_SUB_URLS: '/fixture/sources', CLASH_CONFIG_SOURCE_FILE: '/fixture/source',
    KANO_PROVIDER_USER_AGENT: 'default-agent', parseStoredProviderUserAgent: String, parseSubRuleModeFromText: String,
    runShellWithRoot: async () => { throw Error('read must not acquire a lease'); },
    hostRunShellWithRoot: async () => { calls++; return { success: true, content: 'host wrapper', data: { content } }; },
  });
  assert.equal(await read(), content);
  assert.equal(calls, 1);
});

for (const fault of ['stat', 'busy', 'frontend', 'release_absent', 'release_owner', 'release_cancelled', 'release_worker', 'receipt']) {
  test('writer failure releases its lock and preserves the caller trap / ' + fault, () => {
    const dir = temp(), lock = path.join(dir, 'lease'), recovery = path.join(dir, 'recovery');
    try {
      if (!['stat', 'frontend', 'release_absent'].includes(fault)) write(lock, 'owner', ['busy', 'release_owner'].includes(fault) ? 'mm_other\n' : 'mm_fixture\n');
      if (fault === 'release_cancelled' || fault === 'frontend') write(lock, 'cancelled', '1');
      if (fault === 'release_worker') write(dir, 'tasks/mm_fixture.1', 'unfinished\n');
      const command = fault.startsWith('release_') ? 'f50_lease_release mm_fixture'
        : fault === 'receipt' ? 'f50_task_result mm_fixture mm_fixture.1' : 'f50_lease_acquire mm_fixture browser';
      const result = shell(api.lease() + `
trap 'echo CALLER_TRAP' EXIT
${fault === 'stat' ? 'awk() { return 1; }' : ''}
${command}
rc=$?
[ ! -e "$F50_RECOVERY_LOCK" ] || exit 9
echo OP_RC=$rc
`, { F50_OPERATION_LOCK: lock, F50_RECOVERY_LOCK: recovery, F50_TASK_DIR: path.join(dir, 'tasks') });
      assert.equal(result.status, 0, result.stdout + result.stderr);
      assert.match(result.stdout, fault === 'release_absent' ? /OP_RC=0/ : /OP_RC=1/);
      assert.match(result.stdout, /CALLER_TRAP/);
    } finally { fs.rmSync(dir, { recursive: true, force: true }); }
  });
}

test('expired frontend lease is reclaimed; live, cancelled and ownerless leases still block', () => {
  const now = Number(String(shell('cut -d" " -f1 /proc/uptime | cut -d. -f1').stdout).trim());
  assert.ok(Number.isFinite(now) && now > 0, 'host uptime unavailable');
  // An expired frontend can be reclaimed only after device tasks have finished.
  for (const [name, owner, deadline, cancelled, expected, frontendOwner = owner] of [
    ['expired', 'mm_stale', now - 10, false, 'F50_LEASE_ACQUIRED=1'],
    ['live', 'mm_live', now + 100, false, 'F50_OPERATION_BUSY'],
    ['cancelled', 'mm_stale', now - 10, true, 'F50_OPERATION_BUSY'],
    ['no frontend record', 'rescue_fixture', null, false, 'F50_OPERATION_BUSY'],
    ['malformed deadline', 'mm_bad', 'nope', false, 'F50_OPERATION_BUSY'],
    ['frontend owner mismatch', 'mm_stale', now - 10, false, 'F50_OPERATION_BUSY', 'mm_other'],
  ]) {
    const dir = temp(), lock = path.join(dir, 'lease'), recovery = path.join(dir, 'recovery');
    try {
      write(lock, 'owner', owner + '\n');
      if (deadline !== null) write(lock, 'frontend', frontendOwner + ' ' + deadline + '\n');
      if (cancelled) write(lock, 'cancelled', '1');
      const result = shell(api.lease() + '\nf50_lease_acquire mm_fixture browser\n',
        { F50_OPERATION_LOCK: lock, F50_RECOVERY_LOCK: recovery, F50_TASK_DIR: path.join(dir, 'tasks') });
      assert.match(result.stdout + result.stderr, new RegExp(expected), name);
      if (expected === 'F50_OPERATION_BUSY') assert.equal(fs.readFileSync(path.join(lock, 'owner'), 'utf8'), owner + '\n', name);
      else assert.equal(fs.readFileSync(path.join(lock, 'owner'), 'utf8'), 'mm_fixture\n', name);
    } finally { fs.rmSync(dir, { recursive: true, force: true }); }
  }
});

test('expired frontend cannot replace the lease of a running device task', () => {
  const dir = temp(), lock = path.join(dir, 'lease');
  try {
    write(lock, 'owner', 'mm_stale\n');
    write(lock, 'frontend', 'mm_stale 1\n');
    fs.mkdirSync(path.join(dir, 'tasks'));
    const result = shell(api.lease() + `
sleep 30 &
worker=$!
trap 'kill "$worker" 2>/dev/null; wait "$worker" 2>/dev/null' EXIT
worker_start=$(awk '{sub(/^.*\\) /, ""); split($0,s," "); print s[20]}' /proc/$worker/stat)
manager_start=$(awk '{sub(/^.*\\) /, ""); split($0,s," "); print s[20]}' /proc/$$/stat)
printf 'F50_TASK_V2 mm_stale mm_stale.1 %s %s %s %s running 0\\n' "$worker" "$worker_start" "$$" "$manager_start" > "$F50_TASK_DIR/mm_stale.1"
f50_lease_acquire mm_fixture browser
echo ACQUIRE_RC=$?
kill -0 "$worker" && echo OLD_TASK_RUNNING=1
`, { F50_OPERATION_LOCK: lock, F50_RECOVERY_LOCK: path.join(dir, 'recovery'), F50_TASK_DIR: path.join(dir, 'tasks') });
    assert.match(result.stdout, /ACQUIRE_RC=1/);
    assert.match(result.stdout, /OLD_TASK_RUNNING=1/);
    assert.equal(fs.readFileSync(path.join(lock, 'owner'), 'utf8'), 'mm_stale\n');
  } finally { fs.rmSync(dir, { recursive: true, force: true }); }
});

// f50_task_dead_record 允许回收「running 且进程已确定消失」的记录：页面在任务执行途中被关掉时
// 壳进程来不及写回执，那些 worker/manager 已不存在，不回收会让租约永久 BUSY。
// 因此这里既锁 finished 的回收，也锁 running 的两种情形——进程存活必须保留租约。
test('expired frontend reclaims only finished or provably dead receipts', () => {
  const livePid = process.pid;
  const liveStart = fs.readFileSync(`/proc/${livePid}/stat`, 'utf8').replace(/^.*\)\s/, '').split(' ')[19];
  const receiptRow = (pid, start, state) => `F50_TASK_V2 mm_stale mm_stale.1 ${pid} ${start} ${pid} ${start} ${state} 0\n`;
  for (const [label, body, acquired] of [
    ['finished receipt', receiptRow(2147483647, 1, 'finished'), true],
    ['running receipt with live processes', receiptRow(livePid, liveStart, 'running'), false],
    ['running receipt whose processes are gone', receiptRow(2147483647, 1, 'running'), true],
    ['unconfirmed receipt', 'unconfirmed\n', false],
  ]) {
    const dir = temp(), lock = path.join(dir, 'lease'), receipt = path.join(dir, 'tasks/mm_stale.1');
    try {
      write(lock, 'owner', 'mm_stale\n');
      write(lock, 'frontend', 'mm_stale 1\n');
      write(dir, 'tasks/mm_stale.1', body);
      write(dir, 'tasks/mm_stale.1.output', 'task output\n');
      write(dir, 'tasks/mm_stale.1.receipt', 'partial receipt\n');
      const result = shell(api.lease() + '\nf50_lease_acquire mm_fixture browser\n', {
        F50_OPERATION_LOCK: lock, F50_RECOVERY_LOCK: path.join(dir, 'recovery'), F50_TASK_DIR: path.join(dir, 'tasks'),
      });
      assert.equal(result.status, acquired ? 0 : 1, label + ': ' + result.stdout + result.stderr);
      assert.equal(fs.existsSync(receipt), !acquired, label + ': receipt retention');
      assert.equal(fs.existsSync(receipt + '.output'), !acquired, label + ': output retention');
      assert.equal(fs.existsSync(receipt + '.receipt'), !acquired, label + ': temporary receipt retention');
      assert.equal(fs.readFileSync(path.join(lock, 'owner'), 'utf8'), acquired ? 'mm_fixture\n' : 'mm_stale\n', label + ': owner');
    } finally { fs.rmSync(dir, { recursive: true, force: true }); }
  }
});

test('lease release removes sidecars of a completed task', () => {
  const dir = temp(), lock = path.join(dir, 'lease'), tasks = path.join(dir, 'tasks');
  try {
    write(lock, 'owner', 'mm_fixture\n');
    write(tasks, 'mm_fixture.1', 'F50_TASK_V2 mm_fixture mm_fixture.1 2147483647 1 2147483647 1 finished 0\n');
    write(tasks, 'mm_fixture.1.output', 'output');
    write(tasks, 'mm_fixture.1.receipt', 'temporary receipt');
    const result = shell(api.lease() + '\nf50_lease_release mm_fixture\n', {
      F50_OPERATION_LOCK: lock, F50_RECOVERY_LOCK: path.join(dir, 'recovery'), F50_TASK_DIR: tasks,
    });
    assert.match(result.stdout, /F50_LEASE_RELEASED=1/);
    assert.equal(fs.existsSync(lock), false);
    assert.equal(fs.existsSync(tasks), false);
  } finally { fs.rmSync(dir, { recursive: true, force: true }); }
});

test('API curl keeps sensitive values off argv and preserves request bytes', async () => {
  const http = require('node:http'), { execFile } = require('node:child_process'), { promisify } = require('node:util');
  const dir = temp(), body = '{"value":"quotes \\\" 中文"}\nsecond line\t$(not-a-command)';
  let received;
  const server = http.createServer((request, response) => {
    let data = ''; request.setEncoding('utf8'); request.on('data', chunk => { data += chunk; });
    request.on('end', () => { received = { method: request.method, auth: request.headers.authorization, data }; response.end('ok'); });
  });
  await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
  try {
    const curl = write(dir, 'curl', '#!/bin/sh\nprintf "%s\\n" "$@" > "$ARGV_FILE"\nexec /usr/bin/curl "$@"\n');
    fs.chmodSync(curl, 0o755);
    const build = run(slice('const buildApiCurl =', 'const callMihomoApi =') + 'buildApiCurl', { shellQuote: productionQuote });
    const command = build('/configs', 'PUT', body, { apiBase: `http://127.0.0.1:${server.address().port}`, secret: 'fixture-"\\secret' });
    const { stdout } = await promisify(execFile)('sh', ['-c', 'CURL_BIN=' + productionQuote(curl) + '\n' + command], { env: { ...process.env, ARGV_FILE: path.join(dir, 'argv') } });
    assert.equal(stdout, 'ok');
    assert.deepEqual(received, { method: 'PUT', auth: 'Bearer fixture-"\\secret', data: body });
    assert.doesNotMatch(fs.readFileSync(path.join(dir, 'argv'), 'utf8'), /fixture-|not-a-command|Authorization/);
  } finally { server.close(); fs.rmSync(dir, { recursive: true, force: true }); }
});

test('YAML omits undefined object values and rejects nonfinite numbers', () => {
  const dump = run(slice('const yamlScalar =', '// ===== Compatibility-first YAML JSON bridge') + 'dumpConfigYaml');
  assert.equal(dump({ keep: true, omit: undefined, nested: { omit: undefined }, list: [undefined] }), 'keep: true\nnested: {}\nlist:\n  - null\n');
  for (const value of [NaN, Infinity, -Infinity]) assert.throws(() => dump({ value }), /NaN|Infinity/);
});

test('cancelled upload removes the returned file before reporting cancellation', async () => {
  const dir = temp(), uploaded = write(dir, 'uploaded.yaml', 'fixture');
  try {
    const operation = { token: { cancelled: false } };
    const upload = run(slice('const uploadFileToDevice =', '// ===== File and boot helpers') + 'uploadFileToDevice', {
      activeCriticalOperation: operation, FormData: class { append() {} }, KANO_baseURL: '', common_headers: {},
      fetch: async () => { operation.token.cancelled = true; return { ok: true, json: async () => ({ url: 'uploaded.yaml' }) }; },
      getUploadedPath: () => uploaded, shellQuote: productionQuote, operationCancelled: () => Error('cancelled'),
      hostRunShellWithRoot: async command => { const r = shell(command); return { success: r.status === 0 }; },
    });
    await assert.rejects(upload({}), /cancelled/);
    assert.equal(fs.existsSync(uploaded), false);
  } finally { fs.rmSync(dir, { recursive: true, force: true }); }
});

test('service command quotes each argument without executing path contents', async () => {
  const dir = temp();
  try {
    const service = write(dir, 'Service file', '#!/bin/sh\nprintf "%s\\n" "$@"\n');
    const command = run(slice('async function f50Command(', 'let f50PackageInput') + 'f50Command', {
      CLASH_SERVICE: service, shellQuote: productionQuote, ensureCompatBackend: async () => true,
      runShellWithRoot: async script => { const r = shell(script); return { success: r.status === 0, content: r.stdout }; },
    });
    const argument = "file'; touch " + path.join(dir, 'injected') + "; echo '";
    const result = await command('fetch-batch', 1000, [argument]);
    assert.equal(result.success, true);
    assert.equal(result.content, 'fetch-batch\n' + argument + '\n');
    assert.equal(fs.existsSync(path.join(dir, 'injected')), false);
  } finally { fs.rmSync(dir, { recursive: true, force: true }); }
});

test('editor failure removes an upload without changing the destination', async () => {
  const dir = temp(), uploaded = write(dir, 'upload.txt', 'new'), target = write(dir, 'list.txt', 'old');
  try {
    const allowed = { path: target, label: 'list.txt', allowEmpty: true };
    const save = run(slice('const writeEditableLocalFile =', 'const showEditableLocalFilesDialog =') + 'writeEditableLocalFile', {
      findEditableLocalFile: () => allowed, CLASH_CONFIG: '/config', CLASH_TEMPLATE: '/template', CLASH_TEMPLATE_BASE: '/base',
      CLASH_OVERRIDE_JS: '/override', CLASH_SUB_URLS: '/sub', CLASH_RULE_OVERRIDE_JSON: '/rules', CLASH_RULE_OVERRIDE_APPLIED_JSON: '/applied',
      uploadEditorContent: async () => uploaded, shellQuote: productionQuote, createToast() {}, escapeHtml: String, safeTextToHtml: String,
      runShellWithRoot: async () => { throw Error('cancelled'); },
      hostRunShellWithRoot: async command => { const r = shell(command); return { success: r.status === 0 }; },
    });
    assert.equal(await save(allowed, 'new'), false);
    assert.equal(fs.existsSync(uploaded), false);
    assert.equal(fs.readFileSync(target, 'utf8'), 'old');
  } finally { fs.rmSync(dir, { recursive: true, force: true }); }
});

test('backup pruning handles spaces and matching source sidecars', () => {
  const dir = temp(), config = path.join(dir, 'config.yaml');
  try {
    for (const [name, seconds] of [['old backup', 1], ['new backup', 2]]) {
      for (const suffix of ['', '.source']) { const p = write(dir, 'config.yaml.before_' + name + suffix, name); fs.utimesSync(p, seconds, seconds); }
    }
    const prune = run(slice('const pruneKanoBackupsCmd =', 'const addBootLinesCmd') + 'pruneKanoBackupsCmd', {
      shellQuote: productionQuote, CLASH_CONFIG: config, CLASH_TEMPLATE: path.join(dir, 'template'), CLASH_TEMPLATE_BASE: path.join(dir, 'base'),
    });
    assert.equal(shell(prune(1)).status, 0);
    assert.deepEqual(fs.readdirSync(dir).sort(), ['config.yaml.before_new backup', 'config.yaml.before_new backup.source']);
  } finally { fs.rmSync(dir, { recursive: true, force: true }); }
});

test('failed template validation removes the original upload', async () => {
  const dir = temp(), uploaded = write(dir, 'uploaded.yaml', 'fixture');
  try {
    const save = run(slice('const saveTemplate =', 'const showInfoDialog =') + 'saveTemplate', {
      createRandomString: () => 'fixture', readConfigSource: async () => 'template.yaml', uploadFileToDevice: async () => uploaded,
      shellQuote: productionQuote, runShellWithRoot: async () => ({ success: false, content: '0' }),
      hostRunShellWithRoot: async command => { const r = shell(command.replaceAll('/data/', dir + '/data/')); return { success: r.status === 0 }; },
      createToast() {}, textToHtml: String, sanitizeSubscriptionSecrets: String, console: { error() {} },
    });
    assert.equal(await save({}), false);
    assert.equal(fs.existsSync(uploaded), false);
  } finally { fs.rmSync(dir, { recursive: true, force: true }); }
});

test('export cleanup runs on the device after the browser handler has returned', async () => {
  const dir = temp(), backupBtn = {}, uploaded = path.join(dir, 'web', 'uploads');
  let script = '';
  try {
    const config = write(dir, 'config.yaml', 'secret: fixture\n');
    await run(slice('const runCriticalButtonOperation', 'let advancedAccessCache')
      + slice('const packageOutputValues =', 'const restoreConfigPackageFromFile =')
      + slice('backupBtn.onclick =', '\n  (async () => {') + 'backupBtn.onclick', {
      backupBtn, crypto: require('node:crypto').webcrypto, ensureReady: async () => true,
      acquireCriticalOperation: () => ({}), releaseCriticalOperation: async () => {}, setButtonBusy() {}, createToast() {}, safeTextToHtml: String,
      configPackageBackupFiles: () => [{ label: 'config.yaml', path: config }], buildDefaultOverrideJs: () => '', defaultRuleOverrideConfig: () => ({}),
      shellQuote: productionQuote, F50_FILES_DIR: path.join(dir, 'web'),
      runShellWithRoot: async value => { script = value; return { success: false }; },
    })();
    assert.ok(script);
    const sleep = write(dir, 'bin/sleep', `#!/bin/sh
printf '%s' "\${KANO_TPROXY_TASK:-}" > ${productionQuote(path.join(dir, 'owner'))}
touch ${productionQuote(path.join(dir, 'scheduled'))}
while [ ! -f ${productionQuote(path.join(dir, 'release'))} ]; do /bin/sleep 0.01; done
`);
    fs.chmodSync(sleep, 0o755);
    const result = shell(script.replaceAll('/data/kano_config_package_', dir + '/private-package_'), {
      PATH: path.dirname(sleep) + ':' + process.env.PATH, KANO_TPROXY_TASK: 'mm_fixture',
    });
    assert.equal(result.status, 0, result.stdout + result.stderr);
    const name = result.stdout.match(/^PACKAGE_NAME=(.+)$/m)[1];
    const archive = path.join(uploaded, name);
    assert.match(name, /^mm_config_package_\d+_[a-f0-9]{32}\.tar\.gz$/);
    assert.equal(fs.existsSync(archive), true);
    assert.deepEqual(fs.readdirSync(uploaded), [name]);
    for (let n = 0; !fs.existsSync(path.join(dir, 'scheduled')) && n < 200; n++) await new Promise(resolve => setTimeout(resolve, 10));
    assert.equal(fs.readFileSync(path.join(dir, 'owner'), 'utf8'), '');
    write(dir, 'release', '1');
    for (let n = 0; fs.existsSync(archive) && n < 200; n++) await new Promise(resolve => setTimeout(resolve, 10));
    assert.equal(fs.existsSync(archive), false);
  } finally { write(dir, 'release', '1'); fs.rmSync(dir, { recursive: true, force: true }); }
});

for (const name of ['../escape', '..', '/absolute', 'dir/../escape', 'dir\\escape', 'name\tbad', 'config.yaml', './config.yaml']) {
  test('configuration restore validates fallback ZIP listings before extraction / ' + name, async () => {
    const dir = temp(); let script = '';
    try {
      const restore = run(slice('const packageOutputValues =', 'const packageUploadEl =') + 'restoreConfigPackageFromFile', {
        createRandomString: () => 'fixture', configPackageBackupFiles: () => [{ label: 'config.yaml', path: path.join(dir, 'config.yaml') }],
        askConfirm: async () => true, textToHtml: String, safeTextToHtml: String, createToast() {},
        getCorePid: async () => '', buildControllerInfo: async () => ({}),
        createConfigRollbackPoint: async () => '', uploadFileToDevice: async () => path.join(dir, 'upload.zip'),
        shellQuote: productionQuote, CLASH_DIR: path.join(dir, 'clash'), CLASH_PROXY_DIR: path.join(dir, 'clash/Proxy'), CLASH_CONFIG: path.join(dir, 'config.yaml'),
        F50_DEFAULT_SECRET: '123456', OVERRIDE_JS_MAX_BYTES: 60000, prepareYqRuntimeCmd: () => '', yqExecutableCheckCmd: () => '', pruneKanoBackupsCmd: () => '',
        runShellWithRoot: async value => { script = value; return { success: false, content: 'captured' }; },
      });
      assert.equal(await restore({ name: 'backup.zip', size: 1 }), false);
      write(dir, 'upload.zip', 'fixture');
      const extracted = path.join(dir, 'extracted');
      const mock = `unzip() {
case "$1" in
 -t) return 0;; -Z1) return 1;;
 -l) printf ' 12  2026-10-19 00:00 %s\\n' ${productionQuote(name)}; return 0;;
 -q) touch ${productionQuote(extracted)}; return 9;;
esac
}\n`;
      const result = shell(mock + script.replaceAll('/data/', dir + '/data/'));
      assert.notEqual(result.status, 0);
      const safe = ['config.yaml', './config.yaml'].includes(name);
      assert.equal(fs.existsSync(extracted), safe, result.stdout + result.stderr);
      if (!safe) assert.match(result.stdout, /unsafe archive path/);
    } finally { fs.rmSync(dir, { recursive: true, force: true }); }
  });
}

test('all final operation shells parse in sh and BusyBox ash', () => {
  const scripts = [api.install('/data/upload.zip'), api.start('start'), api.start('restart'),
    api.emergency('', true), api.emergency('', true, true), api.patch("'/data/clash/Scripts/Clash.Service'"),
    api.inspect(), api.cleanup(), api.final(), ...api.uninstall().map(item => item.script)];
  for (const script of scripts) for (const [bin, args] of [['sh', ['-n']], [process.env.F50_BUSYBOX || 'busybox', ['ash', '-n']]]) {
    const result = spawnSync(bin, args, { input: script, encoding: 'utf8' });
    assert.ifError(result.error);
    assert.equal(result.status, 0, result.stderr);
  }
});

const packaged = spawnSync('tar', ['-xOf', 'tproxy-yq.zip', 'Scripts/Clash.Service'], { encoding: 'utf8' });
assert.equal(packaged.status, 0, packaged.stderr);
const service = packaged.stdout.replace(/\r\n/g, '\n');
for (const stage of ['tun', 'original', 'audit5', 'tun6', 'dns']) {
  test('Service candidate failure at ' + stage + ' preserves the complete original', () => {
    const dir = temp();
    try {
      // 固件会随发布被刷新到最新标记，这里必须按固件实际值降一级，不能写死版本号。
      const downgrade = (text, name) => text.replace(
        new RegExp(`^# ${name}=(\\d+)$`, 'm'),
        (_, current) => `# ${name}=${Number(current) - 1}`);
      let before = service;
      if (stage === 'tun') before = downgrade(before, 'KANO_TUN_RULE_CLEANUP');
      if (stage === 'original') before = downgrade(before, 'KANO_ORIGINAL_CONFIG_PRESERVATION');
      if (stage === 'audit5') before = downgrade(before, 'KANO_CURL_ABSOLUTE');
      if (stage === 'tun6') before = downgrade(before, 'KANO_TUN_IPV6_RETURN');
      if (stage === 'dns') before = downgrade(before, 'KANO_IPV6_DNS_SPLIT');
      const file = write(dir, 'Clash.Service', before);
      const fail = `awk() { for arg in "$@"; do case "$arg" in *candidate.${stage}.*.functions) echo INJECTED_STAGE=${stage} >&2; return 1;; esac; done; command awk "$@"; }\n`;
      const result = shell(fail + api.patch(quote(file)));
      assert.equal(result.status, 1, result.stdout + result.stderr);
      assert.match(result.stdout + result.stderr, new RegExp('INJECTED_STAGE=' + stage));
      assert.equal(fs.readFileSync(file, 'utf8'), before);
      assert.deepEqual(fs.readdirSync(dir), ['Clash.Service']);
    } finally { fs.rmSync(dir, { recursive: true, force: true }); }
  });
}
test('Service patch is idempotent and preserves file permissions', () => {
  const dir = temp();
  try {
    const file = write(dir, 'Clash.Service', service.replace('# KANO_TUN_RULE_CLEANUP=2', '# KANO_TUN_RULE_CLEANUP=1'));
    fs.chmodSync(file, 0o700);
    assert.equal(shell(api.patch(quote(file))).status, 0);
    const before = fs.readFileSync(file, 'utf8'), stat = fs.statSync(file);
    assert.equal(shell(api.patch(quote(file))).status, 0);
    assert.equal(fs.readFileSync(file, 'utf8'), before);
    assert.equal(fs.statSync(file).ino, stat.ino);
    if (process.platform !== 'win32') assert.equal(fs.statSync(file).mode & 0o777, 0o700);

    const dnsUpgraded = write(dir, 'Clash.Service.dns', before.replace(
      /^# KANO_IPV6_DNS_SPLIT=(\d+)$/m,
      (_, current) => `# KANO_IPV6_DNS_SPLIT=${Number(current) - 1}`
    ));
    assert.equal(shell(api.patch(quote(dnsUpgraded))).status, 0);
    const upgradedText = fs.readFileSync(dnsUpgraded, 'utf8');
    assert.equal(upgradedText.match(/f50_retry_boot_service "\$0" "\$@"/g)?.length, 1);
    assert.equal(upgradedText.match(/F50_BOOT_SKIPPED=stopped/g)?.length, 2);
  } finally { fs.rmSync(dir, { recursive: true, force: true }); }
});

test('Service version 20 migrates before restoring the selected Gist TUN stack', { skip: !process.env.F50_TEST_YQ }, () => {
  const dir = temp();
  try {
    const controlled = '["enable","device","auto-route","auto-redirect","strict-route","dns-hijack","stack"]';
    // 降到真正过期的版本号，否则 patch 会认为已是最新、不重建，被测的"迁移"根本没发生。
    const marker = (service.match(/# KANO_ORIGINAL_CONFIG_PRESERVATION=(\d+)/) || [])[1];
    const legacy = service.replace(`# KANO_ORIGINAL_CONFIG_PRESERVATION=${marker}`, '# KANO_ORIGINAL_CONFIG_PRESERVATION=20')
      .split(controlled).join(controlled.replace(',"stack"', ''));
    const file = write(dir, 'Clash.Service', legacy);
    const patch = shell(api.patch(quote(file)));
    assert.equal(patch.status, 0, patch.stdout + patch.stderr);
    const migrated = fs.readFileSync(file, 'utf8');
    assert.equal((migrated.match(/^# KANO_ORIGINAL_CONFIG_PRESERVATION=/gm) || []).length, 1);
    assert.match(migrated, /^# KANO_ORIGINAL_CONFIG_PRESERVATION=26$/m);
    assert.notEqual(migrated, legacy);
    write(dir, 'Tools/config_source.conf', 'KANO_CONFIG_SOURCE=uploaded_config\n');
    fs.symlinkSync(process.env.F50_TEST_YQ, path.join(dir, 'Tools/yq_linux_arm64'));
    write(dir, 'Proxy/config.yaml', 'x-f50-gist-sync: true\ntun: {enable: true, stack: gvisor}\n');
    const runtime = write(dir, 'runtime.yaml', 'tun: {enable: true, stack: mixed}\n');
    const core = write(dir, 'Proxy/Clash.Core', '#!/bin/sh\nexit 0\n');
    fs.chmodSync(core, 0o755);
    const helpers = slice('# KANO_ORIGINAL_CONFIG_PRESERVATION=26', '\nF50_OPERATION_LOCK=', migrated);
    const restored = shell(helpers + `\nf50_save_original_config start || exit 1
cp ${quote(runtime)} "$CLASH_ROOT/Proxy/config.yaml" || exit 1
f50_restore_original_config || exit 1
"$CLASH_ROOT/Tools/yq_linux_arm64" e '.tun.stack' "$CLASH_ROOT/Proxy/config.yaml"`, { CLASH_ROOT: dir });
    assert.equal(restored.status, 0, restored.stdout + restored.stderr);
    assert.equal(restored.stdout.trim(), 'mixed');
  } finally { fs.rmSync(dir, { recursive: true, force: true }); }
});

test('packaged Service migration installs executable DNS address validation', () => {
  const dir = temp();
  try {
    const file = write(dir, 'Clash.Service', service);
    const patched = shell(shellApi(source, '', { shellQuote: productionQuote }).patch(productionQuote(file)));
    assert.equal(patched.status, 0, patched.stdout + patched.stderr);
    const text = fs.readFileSync(file, 'utf8');
    const validator = slice('f50_dns4_address() {', 'f50_dns4_rule() {', text);
    const result = shell(validator + "\nf50_dns4_address '192.168.0.0/24' || exit 1\nif f50_dns4_address '192.168.0.0/24 -j ACCEPT'; then exit 2; fi\n");
    assert.equal(result.status, 0, result.stdout + result.stderr);
  } finally { fs.rmSync(dir, { recursive: true, force: true }); }
});

for (const [html,asset,accepted] of [
 ['<title>zashboard</title><script src="./assets/main.js"></script>','assets/main.js',true],
 ["<title>Zashboard</title><script src='/app.mjs?v=2'></script>",'app.mjs',true],
 ['<title>zashboard</title><script src="missing.js"></script>',null,false],
 ['<title>metacubexd</title><script src="main.js"></script>','main.js',false],
]) test('panel identity and referenced resource '+html,()=>{
 const dir=temp();try{
  const ui=path.join(dir,'Proxy/WebUI/zashboard');write(ui,'index.html',html);
  if(asset)write(ui,asset,'export default {};');
  const result=shell(api.panelValidator()+'\nf50_validate_zashboard '+quote(ui));
  assert.equal(result.status,accepted?0:1,result.stdout+result.stderr);
 }finally{fs.rmSync(dir,{recursive:true,force:true});}
});

function yamlCommit(context = {}, prefix = '') {
  return run(slice('const yqExecutableCheckCmd', 'const readYamlObject')
    + slice('const commitStagedYaml', 'const kprBaseWriteYamlObjectAtomic') + 'commitStagedYaml', {
      shellQuote: quote, F50_DEFAULT_SECRET: '123456', prepareYqRuntimeCmd: () => ':',
      buildF50ConfigTransactionFunctions: api.transaction, invalidateStatusSnapshot() {},
      runShellWithRoot: async script => { const result = shell(prefix + script); return { success: result.status === 0, content: result.stdout + result.stderr }; },
      ...context,
    });
}
for (const fail of [false, true]) test('template/base pair commit ' + (fail ? 'rolls back both files' : 'commits both files'), { skip: !yq }, async () => {
  const dir = temp();
  try {
    const target = write(dir, 'Tools/template.yaml', 'old: template\n'), base = write(dir, 'Tools/template.base.yaml', 'old: base\n');
    const candidate = write(dir, 'candidate.yaml', 'new: template\n'), baseCandidate = write(dir, 'candidate.base.yaml', 'new: base\n');
    write(dir, 'Tools/yq_linux_arm64', `#!/bin/sh\nexec ${quote(yq)} "$@"\n`);
    fs.chmodSync(path.join(dir, 'Tools/yq_linux_arm64'), 0o755);
    const prefix = fail ? `mv() { if [ "$3" = ${quote(base)} ] && [ "$1" = -f ] && [ "\${failed_once:-0}" = 0 ]; then failed_once=1; return 1; fi; command mv "$@"; }\n` : '';
    const commit = yamlCommit({ CLASH_DIR: dir, CLASH_CONFIG: path.join(dir, 'Proxy/config.yaml'), CLASH_CONFIG_SOURCE_FILE: path.join(dir, 'Tools/config_source.conf') }, prefix);
    const result = await commit({ targetPath: target, stagePath: candidate, baseStagePath: baseCandidate, basePath: base });
    assert.equal(result.ok, !fail, result.content);
    assert.equal(fs.readFileSync(target, 'utf8'), fail ? 'old: template\n' : 'new: template\n');
    assert.equal(fs.readFileSync(base, 'utf8'), fail ? 'old: base\n' : 'new: base\n');
    assert.ok(!fs.existsSync(target + '.kano_tx'));
  } finally { fs.rmSync(dir, { recursive: true, force: true }); }
});

for (const failure of ['', 'normalize', 'override', 'commit']) test('template regeneration candidate / ' + (failure || 'success'), async () => {
  const dir = temp();
  try {
    const template = write(dir, 'Tools/template.yaml', '{"old":"template"}'), base = write(dir, 'Tools/template.base.yaml', '{"old":"base"}');
    const config = write(dir, 'Proxy/config.yaml', 'old runtime');
    let overrideCalls = 0;
    const prepare = run(slice('const prepareTemplateFromBase', 'const applyJsOverrideToTemplate') + 'prepareTemplateFromBase', {
      CLASH_DIR: dir, CLASH_TEMPLATE: template, CLASH_TEMPLATE_BASE: base, shellQuote: quote,
      normalizeSubSourceList: items => items, createRandomString: () => 'fixture', createToast() {}, safeTextToHtml: String,
      runShellWithRoot: async script => { const r = shell(script); return { success: r.status === 0, content: r.stdout + r.stderr }; },
      ensureTemplateForF50: async (items, options) => { assert.notEqual(options.templatePath, template); return failure !== 'normalize'; },
      applyJsOverrideToTemplate: async candidate => { overrideCalls++; assert.notEqual(candidate, template); if (failure === 'override') return false; fs.writeFileSync(candidate, '{"new":"overridden"}'); return true; },
      commitStagedYaml: async options => { if (failure === 'commit') return { ok: false }; fs.renameSync(options.stagePath, options.targetPath); return { ok: true }; },
    });
    assert.equal(await prepare([]), !failure);
    assert.equal(overrideCalls, failure === 'normalize' ? 0 : 1);
    assert.equal(fs.readFileSync(template, 'utf8'), failure ? '{"old":"template"}' : '{"new":"overridden"}');
    assert.equal(fs.readFileSync(base, 'utf8'), '{"old":"base"}');
    assert.equal(fs.readFileSync(config, 'utf8'), 'old runtime');
    assert.deepEqual(fs.readdirSync(path.dirname(template)), ['template.base.yaml', 'template.yaml']);
  } finally { fs.rmSync(dir, { recursive: true, force: true }); }
});

function overrideApi() {
  const blobs = new Map(); let sequence = 0;
  class Blob { constructor(parts) { this.text = parts.join(''); } }
  class Worker {
    constructor(url) {
      this.worker = new NodeWorker(`const {parentPort}=require('node:worker_threads'); globalThis.self=globalThis; self.postMessage=value=>parentPort.postMessage(value); let receive; self.addEventListener=(type,handler)=>{receive=handler}; globalThis.WorkerGlobalScope=function(){}; Object.assign(WorkerGlobalScope.prototype,{fetch(){return 'network-open'},importScripts(){return 'network-open'},setTimeout(){return 'eval-open'},dispatchEvent(){return 'dispatch-open'},fonts:{}}); for(const name of ['FontFace','Notification','WebSocketStream'])globalThis[name]=function(){return 'network-open'}; Object.setPrototypeOf(globalThis,WorkerGlobalScope.prototype); ${blobs.get(url)}; parentPort.on('message', data=>receive({data}));`, { eval: true });
      this.worker.on('message', data => this.onmessage?.({ data }));
      this.worker.on('error', error => this.onerror?.(error));
    }
    postMessage(value) { this.worker.postMessage(value); }
    terminate() { this.worker.terminate(); }
  }
  const URL = { createObjectURL(blob) { const key = String(++sequence); blobs.set(key, blob.text); return key; }, revokeObjectURL(url) { blobs.delete(url); } };
  return run(slice('const utf8ByteLength', 'const yqExecutableCheckCmd')
    + slice('const normalizeOverrideJs', 'const readJsOverrideText')
    + slice('const runJsOverrideOnConfig', 'const prepareTemplateFromBase')
    + '({validate:validateOverrideJsSafety,apply:runJsOverrideOnConfig})', { Blob, Worker, URL, setTimeout, clearTimeout });
}
for (const code of [
  'function main(config) { config.rules = ["MATCH,DIRECT"]; return config; }',
  'module.exports = config => ({...config, rules:["MATCH,DIRECT"]});',
  'module.exports.default = config => ({...config, rules:["MATCH,DIRECT"]});',
  'exports.default = config => ({...config, rules:["MATCH,DIRECT"]});',
  'export default function main(config) { config.rules = ["MATCH,DIRECT"]; return config; }',
]) test('override Worker entry point ' + code.split('=')[0], async () => {
  const api = overrideApi();
  // module.exports.default requires a CommonJS exports object, matching desktop conventions.
  const result = await api.apply(code, { secret: '123456', rules: [] });
  assert.deepEqual(plain(result), { secret: '123456', rules: ['MATCH,DIRECT'] });
});
test('override validation blocks import, self and escaped spellings while accepting UTF-8 strings', () => {
  const api = overrideApi();
  for (const code of ['import("https://example.invalid/code.js")', 'self.fetch("x")', '\\u0073elf.fetch("x")', 'Object["\\x63onstructor"]']) assert.throws(() => api.validate(code), /被禁止/);
  assert.equal(api.validate('function main(config) { config.name="\\u4e2d"; return config; }').includes('\\u4e2d'), true);
});
test('override validation leaves rules and comments alone while still blocking execution escapes', () => {
  const api = overrideApi();
  // 浏览器/网络能力由 Worker 运行时置 undefined，静态层再拦这些词只会误伤规则里的 .top 域名和注释。
  for (const code of [
    'function main(config) { config.rules = ["DOMAIN-SUFFIX,my.top,DIRECT"]; return config; }',
    'function main(config) { config.rules = ["DOMAIN-SUFFIX,parent.example.com,DIRECT"]; return config; }',
    '// document / fetch / Worker 只在 Worker 运行时封锁，注释不应影响保存\nfunction main(config) { return config; }',
  ]) api.validate(code);
  for (const code of ['function main(c){ return WebAssembly; }', 'function main(c){ return eval("1"); }',
    'function main(c){ return (()=>{}).constructor("return 1")(); }']) {
    assert.throws(() => api.validate(code), /被禁止/);
  }
});
test('export default arrow and object forms reach the override entry point', async () => {
  assert.deepEqual(plain(await overrideApi().apply('export default (config) => ({...config, rules:["MATCH,DIRECT"]});', { rules: [] })),
    { rules: ['MATCH,DIRECT'] });
  assert.deepEqual(plain(await overrideApi().apply('export default { main: (config) => ({...config, rules:["MATCH,DIRECT"]}) };', { rules: [] })),
    { rules: ['MATCH,DIRECT'] });
});
test('override never receives or replaces the controller secret', async () => {
  const config = { secret: 'fixture-private', rules: [] };
  const result = await overrideApi().apply('function main(config) { config.rules = [String(config.secret)]; config.secret = "changed"; return config; }', config);
  assert.deepEqual(plain(result), { secret: 'fixture-private', rules: ['undefined'] });
  assert.deepEqual(config, { secret: 'fixture-private', rules: [] });
  const withoutSecret = await overrideApi().apply('function main(config) { config.secret = "changed"; return config; }', {});
  assert.equal(Object.hasOwn(withoutSecret, 'secret'), false);
});
test('computed Worker prototype APIs cannot restore network or string execution', async () => {
  const result = await overrideApi().apply('function main(config) { const p=WorkerGlobalScope["pro"+"totype"]; config.rules=[typeof p["fe"+"tch"],typeof p["im"+"portScripts"],typeof p["set"+"Timeout"],typeof p["dispatch"+"Event"],typeof p.fonts,typeof FontFace,typeof Notification,typeof WebSocketStream,String(typeof onmessage === "function")]; return config; }', {});
  assert.deepEqual(plain(result.rules), [...Array(8).fill('undefined'), 'false']);
});
for (const code of ['function main() { throw new Error("override failure"); }', 'function main() { return []; }', 'function main() { return {rules:"bad"}; }']) test('override rejects invalid result / ' + code, async () => {
  await assert.rejects(overrideApi().apply(code, {}));
});
for (const expression of ['function() {}', 'async function() {}', 'function*() {}', 'async function*() {}']) {
  test('override blocks computed dynamic constructors / ' + expression, async () => {
    const code = `function main(config) { const f = ${expression}; return f["con"+"structor"]("return this")(); }`;
    await assert.rejects(overrideApi().apply(code), /not a function/);
  });
}

function recoveryCase({ receipt = true, active = false, reused = false, foreign = false, background = false, backgroundComm = 'curl', transaction = false, legacy = false, reclaim = false, output = false, pendingReceipt = '', snapshot = false, preempt = false, unrelated = false } = {}) {
  const dir = temp(), proc = path.join(dir, 'proc'), root = path.join(dir, 'clash'), lease = path.join(dir, 'lease'), tasks = path.join(dir, 'tasks');
  fs.mkdirSync(proc); fs.mkdirSync(root);
  write(dir, 'lease/owner', 'mm_fixture\n'); write(dir, 'lease/frontend', 'mm_fixture 0\n');
  const record = legacy ? '111\n' : `F50_TASK_V2 ${foreign ? 'mm_foreign' : 'mm_fixture'} mm_fixture.1 111 21 222 22 ${receipt ? 'finished' : 'running'} 0\n`;
  write(dir, 'tasks/mm_fixture.1', record);
  if (output) write(dir, 'tasks/mm_fixture.1.output', 'partial output\n');
  if (pendingReceipt) write(dir, 'tasks/mm_fixture.1.receipt', pendingReceipt === 'complete' ? record.replace('running', 'finished') : 'F50_TASK_V2');
  if (active || reused) {
    write(proc, '111/stat', `111 (sh) S ${Array(18).fill('0').join(' ')} ${reused ? 99 : 21}\n`);
    write(proc, '111/comm', 'sh\n'); write(proc, '111/environ', reused ? 'OTHER=foreign\0' : 'KANO_TPROXY_TASK=mm_fixture\0');
  }
  if (transaction) write(root, 'Tools/template.yaml.kano_tx/ready', '');
  if (snapshot) write(dir, 'kano_subscription_save_fixture/0', 'backup');
  if (unrelated) write(proc, '444/comm', 'system_server\n');
  if (background) {
    write(proc, '333/stat', `333 (curl) S ${Array(18).fill('0').join(' ')} 31\n`);
    write(proc, '333/comm', backgroundComm + '\n'); write(proc, '333/environ', 'KANO_TPROXY_TASK=mm_fixture\0');
  }
  const result = shell(api.maintenance('cleanup') + api.eligibility() + `\nemergency_locked=${reclaim ? 1 : 0}\nf50_recovery_eligible`, {
    F50_ROOT: root, F50_PROC: proc, F50_OPERATION_LOCK: lease, F50_TASK_DIR: tasks, F50_RECOVERY_PREEMPT: preempt ? '1' : '0',
  });
  return { dir, tasks, record, result };
}
for (const [options, eligible, state] of [
  [{}, true, 'quiescent_lease'], [{ reclaim: true }, true, 'quiescent_lease'],
  [{ active: true }, false, 'active_task'], [{ reused: true }, true, 'quiescent_lease'],
  [{ receipt: false }, false, 'task_receipt_missing'], [{ foreign: true }, false, 'task_owner_mismatch'],
  [{ transaction: true }, false, 'config_transaction_unresolved'], [{ legacy: true }, false, 'stale_task_record'],
  [{ background: true }, false, 'unreceipted_active_task'],
  [{ output: true, reclaim: true }, true, 'quiescent_lease'],
  [{ output: true, receipt: false }, false, 'task_receipt_missing'],
  [{ pendingReceipt: 'complete', receipt: false, preempt: true, reclaim: true }, true, 'quiescent_lease'],
  [{ pendingReceipt: 'partial', receipt: false, preempt: true, reclaim: true }, true, 'quiescent_lease'],
  [{ pendingReceipt: 'partial', receipt: false, active: true, reclaim: true }, false, 'active_task'],
  [{ snapshot: true }, false, 'config_transaction_unresolved'],
  [{ snapshot: true, receipt: false, preempt: true, reclaim: true }, true, 'quiescent_lease'],
  [{ unrelated: true }, true, 'quiescent_lease'],
  [{ background: true, backgroundComm: 'cp' }, false, 'unreceipted_active_task'],
]) test('recovery registry / ' + JSON.stringify(options), () => {
  const c = recoveryCase(options);
  try {
    assert.equal(c.result.status, eligible ? 0 : 1, c.result.stdout + c.result.stderr);
    assert.match(c.result.stdout, new RegExp('F50_RECOVERY_STATE=' + state));
    if (options.reclaim && eligible) assert.ok(!fs.existsSync(c.tasks));
    else assert.equal(fs.readFileSync(path.join(c.tasks, 'mm_fixture.1'), 'utf8'), c.record);
    if (options.snapshot) assert.equal(fs.readFileSync(path.join(c.dir, 'kano_subscription_save_fixture/0'), 'utf8'), 'backup');
  } finally { fs.rmSync(c.dir, { recursive: true, force: true }); }
});

test('manual recovery releases the network and retains interrupted subscription backups', () => {
  const dir = temp(), proc = path.join(dir, 'proc'), root = path.join(dir, 'clash'), lease = path.join(dir, 'lease'), tasks = path.join(dir, 'tasks');
  try {
    fs.mkdirSync(proc);
    write(dir, 'lease/owner', 'mm_old\n'); write(dir, 'lease/frontend', 'mm_old 0\n');
    write(tasks, 'mm_old.1', 'F50_TASK_V2 mm_old mm_old.1 111 21 222 22 running 0\n');
    const backup = write(dir, 'kano_subscription_save_fixture/0', 'old configuration');
    const script = api.emergency().replace('\nF50_RESUME_TAG=', '\nf50_scan() { : > "$1"; }\nf50_clean_environment() { echo F50_NETWORK_RELEASED=1; return 0; }\nF50_RESUME_TAG=');
    const result = shell('mkdir "$F50_PROC/$$"; ln -s /proc/$$/stat "$F50_PROC/$$/stat"\n' + script, {
      F50_ROOT: root, F50_PROC: proc, F50_OPERATION_LOCK: lease, F50_TASK_DIR: tasks, F50_RECOVERY_LOCK: path.join(dir, 'recovery'),
    });
    assert.equal(result.status, 0, result.stdout + result.stderr);
    assert.match(result.stdout, /^F50_NETWORK_RELEASED=1$/m); assert.match(result.stdout, /^RECOVERY_VERIFIED$/m);
    assert.match(result.stdout, /^F50_RECOVERY_BACKUP=/m);
    assert.equal(fs.readFileSync(backup, 'utf8'), 'old configuration');
    assert.ok(!fs.existsSync(tasks)); assert.ok(!fs.existsSync(lease));
  } finally { fs.rmSync(dir, { recursive: true, force: true }); }
});

for (const [abi, outcome] of [['arm64-v8a', 'restored'], ['armeabi-v7a', 'restored'], ['other', 'restored'], ['arm64-v8a', 'failed'], ['arm64-v8a', 'unrestored'], ['arm64-v8a', 'missing']]) {
  test('manual recovery restores native network journals / ' + abi + '/' + outcome, () => {
    const dir = temp(), root = path.join(dir, 'clash'), proc = path.join(dir, 'proc'), lease = path.join(dir, 'lease');
    const journals = ['rp-filter.json', 'legacy-policy.json', 'download.transaction.json'];
    try {
      fs.mkdirSync(proc);
      for (const journal of journals) write(root, 'Policy/' + journal, 'saved network settings');
      const serviceMarker = path.join(dir, 'service-ran');
      write(root, 'Scripts/Clash.Service', '#!/bin/sh\ntouch ' + productionQuote(serviceMarker) + '\nexit 99\n');
      if (outcome !== 'missing') {
        const name = abi === 'arm64-v8a' ? 'clashctl_arm64' : abi === 'armeabi-v7a' ? 'clashctl_armv7' : 'clashctl';
        const binary = write(root, 'Scripts/' + name, `#!/bin/sh
[ "$1" = recover ] && [ -f "$F50_OPERATION_LOCK/cancelled" ] && [ -s "$F50_RECOVERY_LOCK/owner" ] || exit 98
${outcome === 'restored' ? 'rm -f "$CLASH_ROOT/Policy/rp-filter.json" "$CLASH_ROOT/Policy/legacy-policy.json" "$CLASH_ROOT/Policy/download.transaction.json"' : outcome === 'unrestored' ? 'exit 0' : 'exit 7'}
`);
        fs.chmodSync(binary, 0o755);
      }
      const overrides = `
getprop() { echo ${productionQuote(abi)}; }
uname() { echo x86_64; }
f50_scan() { : > "$1"; }
f50_network_snapshot() { mkdir -p "$1"; : > "$1/plan"; }
f50_save() { return 1; }
f50_ip_snapshot() { return 1; }
`;
      const script = shellApi(source, '', { shellQuote: productionQuote }).emergency().replace('\nF50_RESUME_TAG=', overrides + '\nF50_RESUME_TAG=');
      const result = shell('mkdir "$F50_PROC/$$"; ln -s /proc/$$/stat "$F50_PROC/$$/stat"\n' + script, {
        F50_ROOT: root, F50_PROC: proc, F50_OPERATION_LOCK: lease, F50_TASK_DIR: path.join(dir, 'tasks'), F50_RECOVERY_LOCK: path.join(dir, 'recovery'),
      });
      assert.equal(result.status, outcome === 'restored' ? 0 : 1, result.stdout + result.stderr);
      assert.equal(/^RECOVERY_VERIFIED$/m.test(result.stdout), outcome === 'restored');
      assert.equal(fs.existsSync(lease), outcome !== 'restored');
      assert.ok(!fs.existsSync(serviceMarker));
      for (const journal of journals) assert.equal(fs.existsSync(path.join(root, 'Policy', journal)), outcome !== 'restored');
      if (outcome !== 'restored') assert.match(result.stdout, /F50_CLEAN_ERROR=journal_restore_incomplete/);
    } finally { fs.rmSync(dir, { recursive: true, force: true }); }
  });
}

for (const installer of ['exited', 'running', 'unknown_entry']) test('manual recovery releases only an exited installer lock / ' + installer, () => {
  const dir = temp(), root = path.join(dir, 'clash'), proc = path.join(dir, 'proc'), lock = path.join(dir, 'clash.install.lock.d');
  try {
    fs.mkdirSync(proc); write(lock, 'pid', '333\n');
    if (installer === 'running') fs.mkdirSync(path.join(proc, '333'));
    if (installer === 'unknown_entry') write(lock, 'foreign', 'keep');
    const env = { F50_ROOT: root, F50_PROC: proc, F50_OPERATION_LOCK: path.join(dir, 'lease'), F50_TASK_DIR: path.join(dir, 'tasks'), F50_RECOVERY_LOCK: path.join(dir, 'recovery') };
    const precheck = shell(api.maintenance('cleanup') + api.eligibility() + '\nF50_RECOVERY_PREEMPT=1 f50_recovery_eligible', env);
    assert.equal(precheck.status, installer === 'exited' ? 0 : 1, precheck.stdout + precheck.stderr);
    // 残留（安装进程已退出）会被判定时直接回收，真实在跑或目录形态异常的才保留。
    assert.equal(fs.existsSync(lock), installer !== 'exited');
    const script = api.emergency().replace('\nF50_RESUME_TAG=', '\nf50_scan() { : > "$1"; }\nf50_clean_environment() { return 0; }\nF50_RESUME_TAG=');
    const result = shell('mkdir "$F50_PROC/$$"; ln -s /proc/$$/stat "$F50_PROC/$$/stat"\n' + script, env);
    assert.equal(result.status, installer === 'exited' ? 0 : 1, result.stdout + result.stderr);
    assert.equal(fs.existsSync(lock), installer !== 'exited');
    assert.equal(/^RECOVERY_VERIFIED$/m.test(result.stdout), installer === 'exited');
  } finally { fs.rmSync(dir, { recursive: true, force: true }); }
});

// 安装锁残留（缺 pid、pid 被重启复用）会让恢复和重装永久失效，必须自动回收；
// 只有「pid 存活且启动时间与锁文件记录一致」才算真实安装事务。
for (const [label, seed, eligible] of [
  ['missing pid file', () => {}, true],
  ['reused pid', (lock, proc) => {
    write(lock, 'pid', '333 31\n');
    write(proc, '333/stat', `333 (clash) S ${Array(18).fill('0').join(' ')} 99\n`);
  }, true],
  ['matching pid', (lock, proc) => {
    write(lock, 'pid', '333 31\n');
    write(proc, '333/stat', `333 (clash) S ${Array(18).fill('0').join(' ')} 31\n`);
  }, false],
]) test('installer lock residue is reclaimed unless the recorded process still matches / ' + label, () => {
  const dir = temp(), root = path.join(dir, 'clash'), proc = path.join(dir, 'proc'), lock = path.join(dir, 'clash.install.lock.d');
  try {
    fs.mkdirSync(proc); fs.mkdirSync(lock, { recursive: true });
    seed(lock, proc);
    const env = { F50_ROOT: root, F50_PROC: proc, F50_OPERATION_LOCK: path.join(dir, 'lease'), F50_TASK_DIR: path.join(dir, 'tasks'), F50_RECOVERY_LOCK: path.join(dir, 'recovery') };
    const precheck = shell(api.maintenance('cleanup') + api.eligibility() + '\nF50_RECOVERY_PREEMPT=1 f50_recovery_eligible', env);
    assert.equal(precheck.status, eligible ? 0 : 1, precheck.stdout + precheck.stderr);
    assert.equal(fs.existsSync(lock), !eligible, 'lock directory');
    if (eligible) assert.doesNotMatch(precheck.stdout, /F50_INSTALL_LOCK_REASON=/);
    else assert.match(precheck.stdout, /F50_INSTALL_LOCK_REASON=installer_running\nF50_INSTALL_LOCK_PID=333/);
  } finally { fs.rmSync(dir, { recursive: true, force: true }); }
});

for (const preempt of [false, true]) for (const owner of ['worker', 'manager']) test('recovery preserves an initializing installer lock / ' + preempt + '/' + owner, () => {
  const dir = temp(), proc = path.join(dir, 'proc'), lock = path.join(dir, 'clash.install.lock.d');
  try {
    fs.mkdirSync(proc); fs.mkdirSync(lock);
    write(dir, 'lease/owner', 'mm_install\n'); write(dir, 'lease/frontend', 'mm_install 0\n');
    write(dir, 'tasks/mm_install.1', 'F50_TASK_V2 mm_install mm_install.1 111 21 222 22 running 0\n');
    const pid = owner === 'worker' ? 111 : 222, start = owner === 'worker' ? 21 : 22;
    write(proc, pid + '/stat', `${pid} (sh) S ${Array(18).fill('0').join(' ')} ${start}\n`);
    const result = shell(api.maintenance('cleanup') + api.eligibility() + '\nf50_recovery_eligible', {
      F50_ROOT: path.join(dir, 'clash'), F50_PROC: proc, F50_OPERATION_LOCK: path.join(dir, 'lease'),
      F50_TASK_DIR: path.join(dir, 'tasks'), F50_RECOVERY_PREEMPT: preempt ? '1' : '0',
    });
    assert.equal(result.status, 1, result.stdout + result.stderr);
    assert.match(result.stdout, /F50_INSTALL_LOCK_REASON=installer_running/);
    assert.ok(fs.existsSync(lock));
    const resultWrite = shell('printf "%s\\n" "111 21" > ' + quote(path.join(lock, 'pid')));
    assert.equal(resultWrite.status, 0, 'installer must still be able to finish initializing its lock');
  } finally { fs.rmSync(dir, { recursive: true, force: true }); }
});

for (const owner of ['exited', 'running', 'legacy', 'initializing', 'self']) test('manual install lock cleanup handles extra files without deleting active locks / ' + owner, () => {
  const dir = temp(), proc = path.join(dir, 'proc'), lock = path.join(dir, 'clash.install.lock.d');
  try {
    fs.mkdirSync(proc); write(lock, 'extra', 'residue');
    if (owner !== 'initializing' && owner !== 'self') write(lock, 'pid', owner === 'legacy' ? '333\n' : '333 31\n');
    if (owner === 'running' || owner === 'legacy') write(proc, '333/stat', `333 (sh) S ${Array(18).fill('0').join(' ')} 31\n`);
    if (owner === 'initializing') {
      write(dir, 'tasks/mm_install.1', 'F50_TASK_V2 mm_install mm_install.1 333 31 444 41 running 0\n');
      write(proc, '333/stat', `333 (sh) S ${Array(18).fill('0').join(' ')} 31\n`);
    }
    const handler = slice("get('#mm_policy_clear_install_lock').onclick", 'const panel = el.querySelector');
    const command = handler.slice(handler.indexOf('lock="$F50_DATA'), handler.indexOf('`, 10000)'));
    const selfRecord = owner === 'self' ? 'mkdir -p "$F50_TASK_DIR"; printf "F50_TASK_V2 mm_clear mm_clear.1 %s 1 444 41 running 0\\n" "$$" > "$F50_TASK_DIR/mm_clear.1"\n' : '';
    const result = shell(api.maintenance('cleanup') + selfRecord + command, {
      F50_ROOT: path.join(dir, 'clash'), F50_PROC: proc, F50_TASK_DIR: path.join(dir, 'tasks'),
    });
    const cleared = owner === 'exited' || owner === 'self';
    assert.equal(result.status, cleared ? 0 : 1, result.stdout + result.stderr);
    assert.equal(fs.existsSync(lock), !cleared);
    if (cleared) assert.match(result.stdout, /F50_INSTALL_LOCK_RECLAIMED/);
    else assert.equal(fs.readFileSync(path.join(lock, 'extra'), 'utf8'), 'residue');
    if (owner === 'running' || owner === 'legacy') assert.ok(fs.existsSync(path.join(lock, 'pid')));
  } finally { fs.rmSync(dir, { recursive: true, force: true }); }
});

for (const owned of [false, true]) test('recovery scan identifies orphaned file writers by task ownership / ' + owned, () => {
  const dir = temp(), proc = path.join(dir, 'proc');
  try {
    write(proc, '333/comm', 'cp\n');
    write(proc, '333/stat', `333 (cp) S ${Array(18).fill('0').join(' ')} 31\n`);
    write(proc, '333/environ', owned ? 'KANO_TPROXY_TASK=mm_fixture\0' : 'OTHER=foreign\0');
    fs.symlinkSync('/usr/bin/cp', path.join(proc, '333/exe'));
    const result = shell(api.maintenance('cleanup') + '\nf50_scan "$F50_DATA/pids" && cat "$F50_DATA/pids"', { F50_ROOT: path.join(dir, 'clash'), F50_PROC: proc });
    assert.equal(result.status, 0, result.stdout + result.stderr);
    assert.equal(result.stdout.trim(), owned ? '333 31 worker' : '');
  } finally { fs.rmSync(dir, { recursive: true, force: true }); }
});

for (const outcome of ['idle', 'active', 'retry_busy', 'recovery_timeout', 'owned_busy', 'normal']) {
  test('uninstall busy lease recovery / ' + outcome, async () => {
    const op = { token: { id: 'uninstall' }, requests: 0, leaseOwned: outcome === 'owned_busy' };
    const stages = [], recovery = [];
    const sandbox = {
      activeCriticalOperation: op, deviceTaskUncertain: false, lastInstallDiagnostic: null, f50ShellReply: shellReply,
      cleanupF50UploadedPackage: async () => {},
      operationStage() {}, operationCancelled: () => Object.assign(new Error('cancelled'), { name: 'OperationCancelled' }),
      f50UnknownCompletion: (operation, cause) => {
        operation.uncertain = true;
        operation.token.cancelled = true;
        return Object.assign(new Error(String(cause)), { name: 'OperationCancelled' });
      },
      buildUninstallStages: () => ['stop', 'boot', 'delete'].map(title => ({ title, script: title, timeout: 60000 })),
      buildF50EmergencyScript: (tag, requireIdle, releaseIdleOnly) => {
        assert.equal(tag, ''); assert.equal(requireIdle, true); assert.equal(releaseIdleOnly, true); return 'RECOVER_IDLE';
      },
      buildF50FinalCheckScript: () => 'FINAL_CHECK',
      f50Diagnostic: detail => ({ details: detail }),
      f50UninstallVerdict: response => ({ ok: response.content === 'clean', code: response.content, detail: response.content }),
      runShellWithRoot: async script => {
        stages.push(script);
        if (stages.length === 1 && outcome !== 'normal') {
          op.leasePromise = Promise.resolve(false);
          return { success: false, content: 'F50_OPERATION_BUSY' };
        }
        if (stages.length === 2 && outcome !== 'normal') assert.equal(op.leasePromise, null);
        return outcome === 'retry_busy' ? { success: false, content: 'F50_OPERATION_BUSY' } : { success: true, content: 'done' };
      },
      hostRunShellWithRoot: async script => {
        if (script === 'FINAL_CHECK') return { success: true, content: stages.includes('delete') ? 'clean' : 'residual' };
        assert.equal(script, 'RECOVER_IDLE'); recovery.push(script);
        if (outcome === 'recovery_timeout') throw new Error('transport timeout');
        return outcome === 'active' ? { success: false, content: 'F50_RECOVERY_STATE=active_task' }
          : { success: true, content: 'F50_LEASE_RELEASED=1' };
      },
    };
    const uninstall = run(slice('async function performF50Uninstall()', 'async function f50Command') + 'performF50Uninstall', sandbox);
    if (outcome === 'recovery_timeout') {
      await assert.rejects(uninstall(), { name: 'OperationCancelled' });
      assert.equal(op.uncertain, true);
    } else {
      const result = await uninstall();
      assert.equal(result.ok, ['idle', 'normal'].includes(outcome));
      if (!result.ok) assert.match(result.summary, /卸载失败.*操作锁/);
      if (outcome === 'active') assert.match(result.details, /F50_RECOVERY_STATE=active_task/);
    }
    assert.deepEqual(stages, outcome === 'normal' ? ['stop', 'boot', 'delete']
      : outcome === 'idle' ? ['stop', 'stop', 'boot', 'delete']
      : outcome === 'retry_busy' ? ['stop', 'stop'] : ['stop']);
    assert.equal(recovery.length, ['normal', 'owned_busy'].includes(outcome) ? 0 : 1);
  });
}

for (const outcome of ['completed', 'cancelled_before', 'cancelled_during', 'missing_receipt', 'timeout', 'other_page_busy', 'recovery_busy', 'unsafe_path', 'released_before_acquire', 'response_lost', 'response_truncated', 'failed_response_lost', 'heartbeat_lost', 'acquire_lost', 'host_footer', 'nested_reply', 'string_reply', 'wrong_receipt']) {
  test('browser task ownership and receipt / ' + outcome, async () => {
    const op = { token: { id: 'fixture', cancelled: outcome === 'cancelled_before' }, requests: 0 };
    let calls = 0, payloads = 0, lookups = 0, heartbeat;
    const wrap = reply => outcome === 'nested_reply' ? { success: reply.success, content: 'command echo', data: { result: reply.content } }
      : outcome === 'string_reply' ? reply.content : reply;
    const sandbox = {
      activeCriticalOperation: op, taskCommandSequence: 0, KANO_INSTALL_TOOLBOX_BIN: '/data/kano_tproxy_tools/bin',
      buildF50LeaseFunctions: api.lease, shellQuote: quote, setInterval: fn => { heartbeat = fn; return 1; }, clearInterval() {},
      operationCancelled: () => Object.assign(new Error('cancelled'), { name: 'OperationCancelled' }),
      f50Diagnostic: () => ({}), createToast() {}, safeTextToHtml: String, syncCriticalOperationStatus() {},
      hostRunShellWithRoot: async command => {
        calls++;
        if (command.includes('\nf50_lease_acquire ')) {
          if (outcome === 'acquire_lost') throw Error('Load failed');
          if (outcome === 'recovery_busy') return { success: false, content: 'F50_OPERATION_RECOVERY_BUSY' };
          if (outcome === 'unsafe_path') return { success: false, content: 'F50_OPERATION_UNSAFE_PATH' };
          if (outcome === 'released_before_acquire') return { success: false, content: 'acquire_fixture_failure' };
          return wrap({ success: true, content: outcome === 'other_page_busy' ? 'F50_OPERATION_BUSY' : 'F50_LEASE_ACQUIRED=1' });
        }
        if (command.includes('\nf50_lease_status ')) return { success: true, content: outcome === 'released_before_acquire' ? 'F50_LEASE_RELEASED=1' : 'F50_LEASE_OWNED=1' };
        if (command.includes('\nf50_frontend_touch ')) throw Error('signal is aborted without reason');
        if (command.includes('\nf50_task_result ')) {
          lookups++;
          return { success: true, content: ['response_lost', 'response_truncated', 'failed_response_lost'].includes(outcome)
            ? 'payload\nF50_TASK_FINISHED=mm_fixture.1:' + (outcome === 'failed_response_lost' ? '7' : '0') + '\n'
            : 'F50_TASK_RESULT_UNCONFIRMED' };
        }
        payloads++;
        assert.ok(command.includes('F50_TASK_V2'));
        assert.ok(command.includes('kano_manager_start=$writer_start'));
        assert.ok(command.includes('finished %s'));
        if (outcome === 'timeout') throw new Error('transport timeout');
        if (['response_lost', 'failed_response_lost'].includes(outcome)) throw Error('Load failed');
        if (outcome === 'response_truncated') return { success: false, content: 'payload' };
        if (outcome === 'heartbeat_lost') { heartbeat(); await op.heartbeatPending; assert.match(op.heartbeatError, /signal is aborted/); assert.ok(!op.uncertain); }
        if (outcome === 'cancelled_during') op.token.cancelled = true;
        return wrap({ success: true, content: outcome === 'missing_receipt' ? 'payload' : outcome === 'wrong_receipt' ? 'payload\nF50_TASK_FINISHED=mm_other.1:0\n'
          : outcome === 'host_footer' ? 'payload\nF50_TASK_FINISHED=mm_fixture.1:0 \t\r\nhost: completed\n' : 'payload\nF50_TASK_FINISHED=mm_fixture.1:0\n' });
      },
    };
    const execute = run(slice('let transientShellOperation', 'const shellQuote') + 'runShellWithRoot', sandbox);
    if (['completed', 'response_lost', 'response_truncated', 'failed_response_lost', 'heartbeat_lost', 'acquire_lost', 'host_footer', 'nested_reply', 'string_reply'].includes(outcome)) {
      const result = await execute('printf payload');
      assert.equal(result.deviceCompleted, true);
      assert.equal(result.deviceExitCode, outcome === 'failed_response_lost' ? 7 : 0);
      assert.equal(result.success, outcome !== 'failed_response_lost');
      assert.equal(result.content, 'payload');
      assert.equal(op.uncertain, undefined);
      assert.equal(op.heartbeatError, '');
    } else if (['other_page_busy', 'recovery_busy', 'unsafe_path', 'released_before_acquire'].includes(outcome)) {
      const result = await execute('printf payload');
      assert.equal(result.success, false);
      assert.equal(result.deviceCompleted, false);
      assert.equal(result.content, outcome === 'other_page_busy' ? 'F50_OPERATION_BUSY' : outcome === 'recovery_busy' ? 'F50_OPERATION_RECOVERY_BUSY' : outcome === 'unsafe_path' ? 'F50_OPERATION_UNSAFE_PATH' : 'acquire_fixture_failure');
      assert.equal(op.uncertain, undefined);
      assert.equal((await execute('printf payload again')).content, result.content);
      assert.equal(calls, outcome === 'released_before_acquire' ? 2 : 1);
      assert.equal(payloads, 0);
    } else await assert.rejects(execute('printf payload'), { name: 'OperationCancelled' });
    assert.equal(op.requests, 0);
    if (['missing_receipt', 'timeout', 'wrong_receipt'].includes(outcome)) assert.equal(op.uncertain, true);
    if (outcome === 'cancelled_before') assert.equal(calls, 0);
    assert.equal(lookups, ['missing_receipt', 'timeout', 'response_lost', 'response_truncated', 'failed_response_lost', 'wrong_receipt'].includes(outcome) ? 1 : 0);
    assert.equal(payloads, ['cancelled_before', 'other_page_busy', 'recovery_busy', 'unsafe_path', 'released_before_acquire'].includes(outcome) ? 0 : 1);
  });
}

for (const outcome of ['clean', 'busy', 'delete_failed', 'probe_failed']) test('uninstall after an interrupted package upload / ' + outcome, async () => {
  const dir = temp();
  try {
    const uploaded = write(dir, 'uploads/old package.zip', 'partial');
    const other = write(dir, 'uploads/other.zip', 'keep');
    const storage = new Map([['kano_f50_uploaded_package', uploaded]]);
    const uninstall = run(slice('const F50_UPLOAD_MARK =', 'async function offerCachedArchive')
      + slice('function f50UninstallVerdict(', 'async function f50Command') + 'performF50Uninstall', {
      F50_FILES_DIR: dir, shellQuote: productionQuote, f50ShellReply: shellReply,
      localStorage: { getItem: key => storage.get(key), removeItem: key => storage.delete(key) },
      activeCriticalOperation: null, deviceTaskUncertain: false, operationStage() {}, f50Diagnostic: details => ({ details }),
      buildUninstallStages: () => [{ title: 'remove', script: 'remove' }], buildF50FinalCheckScript: () => 'FINAL',
      runShellWithRoot: async script => {
        if (script === 'remove') return outcome === 'busy' ? { success:false, content:'F50_OPERATION_BUSY' } : { success:true };
        assert.equal(script, 'rm -f ' + productionQuote(uploaded));
        return { success: outcome !== 'delete_failed' && shell(script).status === 0 };
      },
      hostRunShellWithRoot: async () => ({ data: { success: outcome !== 'probe_failed', result: 'F50_UNINSTALL_STATE=clean\nUNINSTALL_VERIFIED' } }),
    });
    const result = await uninstall();
    assert.equal(result.ok, outcome === 'clean', result.details);
    if (outcome === 'delete_failed') assert.match(result.details, /F50_REMAINS=uploaded_package/);
    if (outcome === 'probe_failed') assert.equal(result.code, 'unknown');
    const retained = outcome === 'busy' || outcome === 'delete_failed';
    assert.equal(fs.existsSync(uploaded), retained);
    assert.equal(storage.has('kano_f50_uploaded_package'), retained);
    assert.equal(fs.readFileSync(other, 'utf8'), 'keep');
  } finally { fs.rmSync(dir, { recursive: true, force: true }); }
});

for (const failure of ['stop', 'stop_throw', 'boot']) test('uninstall stops after a failed stage / ' + failure, async () => {
  const stages = [];
  const sandbox = {
    deviceTaskUncertain: false, operationStage() {}, f50Diagnostic: detail => ({ details: detail }), f50ShellReply: shellReply,
    buildUninstallStages: () => ['stop', 'boot', 'delete'].map(title => ({ title, script: title })),
    buildF50FinalCheckScript: () => 'FINAL', f50UninstallVerdict: () => ({ ok: false, code: 'residual', detail: 'F50_REMAINS=path:fixture' }),
    hostRunShellWithRoot: async script => { assert.equal(script, 'FINAL'); return { success: true, content: 'residual' }; },
    runShellWithRoot: async script => {
      stages.push(script);
      if (failure === 'stop_throw') throw Error('cleanup failed');
      return { success: script !== failure, content: script === failure ? 'F50_CLEAN_ERROR=fixture_failure' : 'done' };
    },
  };
  const uninstall = run(slice('async function performF50Uninstall()', 'async function f50Command') + 'performF50Uninstall', sandbox);
  const result = await uninstall();
  assert.equal(result.ok, false); assert.match(result.summary, new RegExp('卸载失败：' + (failure === 'boot' ? 'boot' : 'stop') + '失败'));
  assert.deepEqual(stages, failure === 'boot' ? ['stop', 'boot'] : ['stop']);
});

for (const idle of [false, true]) test('uninstall recovers a prior failed operation before running stages / ' + idle, async () => {
  const op = { token: { id: 'uninstall' }, requests: 0 }, stages = [];
  const sandbox = {
    activeCriticalOperation: op, deviceTaskUncertain: true, operationStage() {}, f50ShellReply: shellReply,
    cleanupF50UploadedPackage: async () => {},
    buildUninstallStages: () => ['stop', 'boot', 'delete'].map(title => ({ title, script: title })),
    buildF50EmergencyScript: () => 'RECLAIM', buildF50FinalCheckScript: () => 'FINAL',
    f50Diagnostic: details => ({ details }), f50UninstallVerdict: () => ({ ok: true, code: 'clean', detail: 'UNINSTALL_VERIFIED' }),
    runShellWithRoot: async command => { assert.equal(handlers.uncertain(), false); stages.push(command); return { success: true, content: 'done' }; },
    hostRunShellWithRoot: async command => ({ success: command === 'FINAL' || idle, content: command === 'FINAL' ? 'UNINSTALL_VERIFIED' : idle ? 'F50_LEASE_RELEASED=1' : 'F50_RECOVERY_ELIGIBLE=0' }),
  };
  const handlers = run(slice('async function performF50Uninstall()', 'async function f50Command') + '({uninstall:performF50Uninstall,uncertain:()=>deviceTaskUncertain})', sandbox);
  const result = await handlers.uninstall();
  assert.equal(result.ok, idle); assert.equal(handlers.uncertain(), !idle);
  assert.deepEqual(stages, idle ? ['stop', 'boot', 'delete'] : []);
  if (!idle) assert.equal(result.code, 'operation_busy');
});

for (const forUninstall of [false, true]) for (const outcome of ['idle', 'active_worker', 'active_frontend', 'active_installer', 'unknown_install_entry', 'foreign_receipt', 'pending_config_transaction', 'unfinished_receipt']) {
  test((forUninstall ? 'uninstall' : 'installation') + ' reclaims only idle abandoned leases / ' + outcome, () => {
    const dir = temp(), proc = path.join(dir, 'proc'), root = path.join(dir, 'clash'), lease = path.join(dir, 'lease'), tasks = path.join(dir, 'tasks');
    try {
      fs.mkdirSync(proc);
      write(dir, 'lease/owner', 'mm_old\n');
      write(dir, 'lease/frontend', `mm_old ${outcome === 'active_frontend' ? '2147483647' : '0'}\n`);
      write(tasks, 'mm_old.1', `F50_TASK_V2 ${outcome === 'foreign_receipt' ? 'mm_foreign' : 'mm_old'} mm_old.1 111 21 222 22 ${forUninstall || outcome === 'unfinished_receipt' ? 'running' : 'finished'} 0\n`);
      write(tasks, 'mm_old.1.output', 'partial output');
      const backup = write(dir, 'kano_subscription_save_fixture/0', 'backup');
      if (!forUninstall) write(dir, 'kano_subscription_save_fixture/committed', '');
      write(dir, 'clash.install.lock.d/pid', '333\n');
      if (outcome === 'unknown_install_entry') write(dir, 'clash.install.lock.d/foreign', 'keep');
      if (outcome === 'active_installer') fs.mkdirSync(path.join(proc, '333'));
      if (outcome === 'active_worker') write(proc, '111/stat', `111 (sh) S ${Array(18).fill('0').join(' ')} 21\n`);
      if (outcome === 'pending_config_transaction') write(root, 'Proxy/config.yaml.kano_tx/config', 'original config');
      const result = shell(`mkdir "$F50_PROC/$$"; ln -s /proc/$$/stat "$F50_PROC/$$/stat"\n` + api.emergency('', true, true, forUninstall), {
        F50_ROOT: root, F50_PROC: proc, F50_OPERATION_LOCK: lease, F50_TASK_DIR: tasks, F50_RECOVERY_LOCK: path.join(dir, 'recovery'),
      });
      const reclaimed = outcome === 'idle' || (forUninstall && ['pending_config_transaction', 'unfinished_receipt'].includes(outcome));
      assert.equal(result.status, reclaimed ? 0 : 1, result.stdout + result.stderr);
      if (reclaimed) {
        assert.match(result.stdout, /^F50_LEASE_RELEASED=1$/m);
        assert.ok(!fs.existsSync(lease)); assert.ok(!fs.existsSync(tasks));
      } else {
        assert.match(result.stdout, /^F50_RECOVERY_ELIGIBLE=0$/m);
        assert.equal(fs.readFileSync(path.join(lease, 'owner'), 'utf8'), 'mm_old\n');
        assert.ok(fs.existsSync(path.join(tasks, 'mm_old.1')));
      }
      assert.equal(fs.readFileSync(backup, 'utf8'), 'backup');
      // 只有真实在跑的安装（pid 存活）或无法判断的目录形态才保留锁，其余残留都会被回收。
      const keepsLock = ['active_installer', 'unknown_install_entry'].includes(outcome);
      assert.equal(fs.existsSync(path.join(dir, 'clash.install.lock.d/pid')), keepsLock, outcome + ' lock retention');
    } finally { fs.rmSync(dir, { recursive: true, force: true }); }
  });
}

test('uninstall final probe detects an interrupted export without an installed core', () => {
  const dir = temp(), proc = path.join(dir, 'proc'), work = path.join(dir, '.f50-verify.fixture');
  try {
    fs.mkdirSync(proc); fs.mkdirSync(work);
    const exported = write(dir, 'kano_config_package_123_fixture/config.yaml', 'interrupted export');
    const result = shell(api.maintenance('final') + `
F50_WORK=${quote(work)}
f50_scan() { : > "$1"; }
f50_network_snapshot() { mkdir -p "$1"; : > "$1/links"; }
f50_final_probe
echo FINAL_REMAINS=$F50_FINAL_REMAINS
`, { F50_ROOT: path.join(dir, 'clash'), F50_PROC: proc, F50_BOOT: path.join(dir, 'boot.sh') });
    assert.equal(result.status, 0, result.stdout + result.stderr);
    assert.ok(result.stdout.includes('F50_REMAINS=path:' + path.dirname(exported)));
    assert.match(result.stdout, /^FINAL_REMAINS=1$/m);
    assert.equal(fs.readFileSync(exported, 'utf8'), 'interrupted export');
  } finally { fs.rmSync(dir, { recursive: true, force: true }); }
});

for (const obstacle of ['', 'process', 'network', 'journal', 'installer']) test('uninstall removes abandoned backups only after runtime cleanup / ' + (obstacle || 'clean'), () => {
  const dir = temp(), root = path.join(dir, 'clash'), proc = path.join(dir, 'proc'), work = path.join(dir, '.f50-delete.fixture');
  try {
    fs.mkdirSync(proc); fs.mkdirSync(work);
    const config = write(root, 'Proxy/config.yaml', 'fixture configuration');
    const backup = write(dir, 'clash.rollback.install.fixture/Proxy/config.yaml', 'old configuration');
    const tx = write(dir, 'kano_subscription_save_fixture/0', 'subscription backup');
    const networkTx = write(dir, 'kano_network_save_fixture/0', 'network backup');
    const exported = write(dir, 'kano_config_package_123_fixture/config.yaml', 'interrupted export');
    write(root, 'Tools/template.yaml.kano_tx/ready', '');
    write(dir, '.f50-install.fixture/install.journal', 'incomplete');
    write(dir, 'kano_yq_runtime/yq', 'component');
    const foreign = write(dir, 'other-plugin/keep', 'foreign');
    const foreignPackage = write(dir, 'kano_config_package_custom/keep', 'foreign');
    if (obstacle === 'journal') write(root, 'Policy/rp-filter.json', 'unrestored network state');
    if (obstacle === 'installer') { write(dir, 'clash.install.lock.d/pid', '333\n'); fs.mkdirSync(path.join(proc, '333')); }
    const script = api.maintenance('remove').replaceAll('/dev/kano_gist_sync', path.join(dir, 'gist-runtime')) + `
F50_WORK=${quote(work)}
f50_scan() { ${obstacle === 'process' ? 'echo "111 21 core"' : ':'} > "$1"; }
f50_network_snapshot() { mkdir -p "$1"; ${obstacle === 'network' ? 'echo owned_rule' : ':'} > "$1/plan"; }
f50_runtime_guard && f50_remove_artifacts
`;
    const result = shell(script, { F50_ROOT: root, F50_PROC: proc });
    assert.equal(result.status, obstacle ? 1 : 0, result.stdout + result.stderr);
    for (const file of [config, backup, tx, networkTx, exported]) assert.equal(fs.existsSync(file), !!obstacle);
    assert.equal(fs.readFileSync(foreign, 'utf8'), 'foreign');
    assert.equal(fs.readFileSync(foreignPackage, 'utf8'), 'foreign');
    if (obstacle) assert.match(result.stdout, /F50_DELETE_BLOCKED=/);
  } finally { fs.rmSync(dir, { recursive: true, force: true }); }
});

test('uninstall artifact cleanup preserves its own task registry', () => {
  const dir = temp(), data = path.join(dir, 'data'), dev = path.join(dir, 'dev');
  try {
    const receipt = write(dev, 'kano_tproxy_tasks/mm_fixture.1', 'running task');
    const log = write(data, 'kano_clash_start.log', 'old log');
    write(dev, 'kano_boot_write.lock/pid', '2147483647\n');
    const removePluginOwnedArtifactsCmd = run(slice('const removePluginOwnedArtifactsCmd =', 'const networkRescue =') + 'removePluginOwnedArtifactsCmd');
    const script = shellApi(source, '', { removePluginOwnedArtifactsCmd }).uninstall()[2].script
      .replaceAll('/dev/', dev + '/')
      .replace('f50_runtime_guard || exit 1', 'f50_runtime_guard() { return 0; }\nf50_runtime_guard || exit 1');
    const result = shell(script, { F50_ROOT: path.join(data, 'clash') });
    assert.equal(result.status, 0, result.stdout + result.stderr);
    assert.equal(fs.readFileSync(receipt, 'utf8'), 'running task');
    assert.ok(!fs.existsSync(log)); assert.ok(!fs.existsSync(path.join(dev, 'kano_boot_write.lock')));
  } finally { fs.rmSync(dir, { recursive: true, force: true }); }
});

test('boot autostart probe ignores lines that are only commented leftovers', () => {
  const mark = run(slice('const F50_BOOT_MARK_AWK', 'function f50TunStack') + 'F50_BOOT_MARK_AWK');
  const dir = temp();
  try {
    const commented = write(dir, 'commented.sh', '# 曾使用 /data/clash/Scripts/Clash.Service start\n  # /data/f50_boot_fix/clash_boot.sh >/dev/null 2>&1 &\n');
    const active = write(dir, 'active.sh', 'sh /data/clash/Scripts/Clash.Service boot\n');
    assert.notEqual(shell(`awk '${mark}' ${productionQuote(commented)}`).status, 0);
    assert.equal(shell(`awk '${mark}' ${productionQuote(active)}`).status, 0);
  } finally { fs.rmSync(dir, { recursive: true, force: true }); }
});

// Service 补丁破损时 recover 走不通，但原生控制器还能收尾 journal；否则卸载会被
// journal_restore_incomplete 挡住。原生二进制缺失时必须仍然拒绝删除。
for (const service of ['broken', 'missing', 'empty', 'skipped']) for (const native of ['present', 'missing']) test('cleanup falls back to the native controller when the Service cannot recover / ' + service + '/' + native, () => {
  const dir = temp(), root = path.join(dir, 'clash'), proc = path.join(dir, 'proc');
  try {
    fs.mkdirSync(proc);
    const journal = write(root, 'Policy/rp-filter.json', 'saved network settings');
    if (service !== 'missing') write(root, 'Scripts/Clash.Service', service === 'empty' ? '' : '#!/bin/sh\nexit 99\n');
    if (native === 'present') {
      const binary = write(root, 'Scripts/clashctl_arm64', '#!/bin/sh\n[ "$1" = recover ] && rm -f "$CLASH_ROOT/Policy/rp-filter.json"\n');
      fs.chmodSync(binary, 0o755);
    }
    const stub = `f50_inspect() { F50_OLD_FOUND=1; }
getprop() { echo arm64-v8a; }
uname() { echo aarch64; }
f50_scan() { : > "$1"; }
f50_network_snapshot() { mkdir -p "$1"; return 0; }
f50_inspect || exit 1`;
    const result = shell(api.cleanup().replace('f50_inspect || exit 1', stub), { F50_ROOT: root, F50_PROC: proc, F50_SKIP_NATIVE_RECOVERY: service === 'skipped' ? '1' : '0' });
    if (native === 'present' && service !== 'skipped') {
      assert.equal(result.status, 0, result.stdout + result.stderr);
      assert.match(result.stdout, /^F50_NATIVE_RECOVERY_RC=0$/m);
      assert.ok(!fs.existsSync(journal));
      assert.match(result.stdout, /^F50_CLEAN_OK=1$/m);
    } else {
      assert.equal(result.status, 1, result.stdout + result.stderr);
      assert.ok(fs.existsSync(journal));
      assert.match(result.stdout, /F50_CLEAN_ERROR=journal_restore_incomplete/);
      if (service === 'skipped') assert.doesNotMatch(result.stdout, /F50_NATIVE_RECOVERY_RC=/);
    }
  } finally { fs.rmSync(dir, { recursive: true, force: true }); }
});

for (const installer of ['exited', 'running', 'unknown_entry']) test('uninstall cleanup releases only an exited installer lock / ' + installer, () => {
  const dir = temp(), proc = path.join(dir, 'proc'), lock = path.join(dir, 'clash.install.lock.d');
  try {
    fs.mkdirSync(proc); write(lock, 'pid', '333\n');
    if (installer === 'running') fs.mkdirSync(path.join(proc, '333'));
    if (installer === 'unknown_entry') write(lock, 'foreign', 'keep');
    const script = api.uninstall()[0].script.replace('f50_inspect || exit 1', 'f50_inspect() { F50_OLD_FOUND=0; }\nf50_inspect || exit 1');
    const result = shell(script, { F50_ROOT: path.join(dir, 'clash'), F50_PROC: proc });
    // 卸载随后会删掉整个目录：只有 pid 存活（无法排除真实安装）才阻塞，
    // 目录里带陌生文件的残留降级为告警并连带清掉。
    const blocked = installer === 'running';
    assert.equal(result.status, blocked ? 1 : 0, result.stdout + result.stderr);
    assert.equal(fs.existsSync(lock), blocked);
    if (installer === 'unknown_entry') assert.match(result.stdout, /F50_CLEAN_WARNING=stale_install_lock/);
  } finally { fs.rmSync(dir, { recursive: true, force: true }); }
});

test('uninstall cleanup handles interrupted Gist and YAML transactions before native network recovery', () => {
  const dir = temp(), root = path.join(dir, 'clash'), proc = path.join(dir, 'proc');
  try {
    fs.mkdirSync(proc);
    write(root, 'Tools/gist-sync/activation/id', 'fixture-activation\n');
    const config = write(root, 'Proxy/config.yaml', 'new config');
    write(root, 'Proxy/config.yaml.kano_tx/format', 'F50_CONFIG_TX_V1\n');
    write(root, 'Proxy/config.yaml.kano_tx/ready', ''); write(root, 'Proxy/config.yaml.kano_tx/config.had', '');
    write(root, 'Proxy/config.yaml.kano_tx/config', 'old config');
    const journal = write(root, 'Policy/rp-filter.json', 'saved network parameters');
    write(root, 'Scripts/Clash.Service', `#!/bin/sh
[ "$1" = recover ] && [ "$KANO_GIST_TRANSACTION" = fixture-activation ] && [ ! -d "$CLASH_ROOT/Proxy/config.yaml.kano_tx" ] || exit 1
rm -f "$CLASH_ROOT/Policy/rp-filter.json"
echo NATIVE_RECOVERY_DONE
`);
    const script = api.uninstall()[0].script.replace('f50_inspect || exit 1', 'f50_inspect() { F50_OLD_FOUND=1; }\nf50_network_snapshot() { mkdir -p "$1"; : > "$1/plan"; }\nf50_inspect || exit 1');
    const result = shell(script, { F50_ROOT: root, F50_PROC: proc });
    assert.equal(result.status, 0, result.stdout + result.stderr);
    assert.match(result.stdout, /^F50_RECOVER_RC=0$/m); assert.ok(!fs.existsSync(journal));
    assert.equal(fs.readFileSync(config, 'utf8'), 'old config');
    assert.ok(fs.existsSync(path.join(root, 'Tools/gist-sync/activation/id')));
  } finally { fs.rmSync(dir, { recursive: true, force: true }); }
});

for (const mode of ['normal', 'uninstall', 'malformed']) test('boot cleanup preserves other plugins without requiring a working Gist binary / ' + mode, () => {
  const dir = temp(), boot = path.join(dir, 'boot.sh'), data = path.join(dir, 'data');
  try {
    const text = '#!/bin/sh\necho before\n# KANO_GIST_SYNC_BEGIN\n[ ! -x /data/clash/Scripts/Clash.GistSync ] || sh /data/clash/Scripts/Clash.GistSync boot\n'
      + (mode === 'malformed' ? '' : '# KANO_GIST_SYNC_END\n') + 'echo after\n';
    fs.writeFileSync(boot, text);
    const marker = path.join(dir, 'binary-ran');
    const binary = write(data, 'clash/Tools/kano-gist-sync', '#!/bin/sh\ntouch ' + quote(marker) + '\nexit 126\n'); fs.chmodSync(binary, 0o755);
    const names = ['BOOT_ASYNC_LINE', 'BOOT_CLEANUP_LINE', 'LEGACY_BOOT_SERVICE_LINE', 'BOOT_SERVICE_LINE', 'LEGACY_BOOT_FIX_WRAPPER_LINE', 'LEGACY_BOOT_INOTIFY_LINE', 'BOOT_INOTIFY_LINE', 'LEGACY_BOOT_POLICY_TOOLS_LINE', 'BOOT_POLICY_TOOLS_LINE', 'LEGACY_BOOT_MAC_BYPASS_LINE'];
    const constants = Object.fromEntries(names.map(name => [name, 'unused ' + name]));
    const editor = run(slice('const removeBootLinesCmd =', '// 策略脚本') + 'removeBootLinesCmd', { ...constants, BOOT_FILE: boot, shellQuote: quote });
    const script = (mode === 'normal' ? editor() : shellApi(source, '', { BOOT_FILE: boot, removeBootLinesCmd: editor }).uninstall()[1].script)
      .replaceAll('/dev/kano_boot_write.lock', path.join(dir, 'boot.lock')).replaceAll('/data/', data + '/');
    const result = shell(script);
    assert.equal(result.status, mode === 'malformed' ? 1 : 0, result.stdout + result.stderr);
    const after = fs.readFileSync(boot, 'utf8');
    if (mode === 'uninstall') assert.equal(after, '#!/bin/sh\necho before\necho after\n');
    else assert.equal(after, text);
    assert.ok(!fs.existsSync(marker));
  } finally { fs.rmSync(dir, { recursive: true, force: true }); }
});

for (const outcome of ['released_response_lost', 'still_owned', 'release_unknown', 'recovered', 'recovered_during_release']) {
  test('browser lease release reconciliation / ' + outcome, async () => {
    const op = { token: { id: 'fixture' }, leaseOwned: true, recovered: outcome === 'recovered' };
    let releases = 0, checks = 0;
    const sandbox = {
      buildF50LeaseFunctions: api.lease, shellQuote: quote, clearInterval() {}, syncCriticalOperationStatus() {},
      operationCancelled: () => Object.assign(new Error('cancelled'), { name: 'OperationCancelled' }),
      f50Diagnostic: () => ({}), createToast() {}, safeTextToHtml: String,
      hostRunShellWithRoot: async command => {
        if (command.includes('\nf50_lease_release ')) {
          if (outcome === 'recovered_during_release') op.recovered = true;
          if (++releases === 1) throw Error('Load failed');
          return { success: true, content: 'F50_LEASE_RELEASED=1' };
        }
        assert.ok(command.includes('\nf50_lease_status ')); checks++;
        if (['release_unknown', 'recovered_during_release'].includes(outcome)) throw Error('Load failed');
        return { success: true, content: outcome === 'still_owned' ? 'F50_LEASE_OWNED=1' : 'F50_LEASE_RELEASED=1' };
      },
    };
    const handlers = run(slice('let transientShellOperation', 'const shellQuote') + '({release:f50ReleaseLease,unknown:f50UnknownCompletion,state:()=>deviceTaskUncertain})', sandbox);
    await handlers.release(op);
    assert.equal(handlers.state(), outcome === 'release_unknown');
    if (outcome.startsWith('recovered')) {
      handlers.unknown(op, 'late failed response');
      assert.equal(handlers.state(), false);
    } else assert.equal(op.leaseOwned, outcome === 'release_unknown');
    assert.equal(releases, outcome === 'recovered' ? 0 : outcome === 'still_owned' ? 2 : 1);
    assert.equal(checks, outcome === 'recovered' ? 0 : 1);
  });
}

for (const [responseLost, exitCode, format] of [[false, 0], [true, 0], [false, 7], [true, 7], [true, 0, 'nested'], [true, 0, 'string']]) test('device task receipt retains output until lease release / ' + responseLost + '/' + exitCode + '/' + (format || 'direct'), async () => {
  const dir = temp(), tasks = path.join(dir, 'tasks'), lease = path.join(dir, 'lease');
  const env = { F50_OPERATION_LOCK: lease, F50_TASK_DIR: tasks, F50_RECOVERY_LOCK: path.join(dir, 'recovery') };
  const op = { token: { id: 'fixture' }, requests: 0 };
  let businessCalls = 0;
  try {
    const sandbox = {
      activeCriticalOperation: op, taskCommandSequence: 0, KANO_INSTALL_TOOLBOX_BIN: path.join(dir, 'bin'),
      buildF50LeaseFunctions: api.lease, shellQuote: run(slice('const shellQuote =', 'const templateFlowMessages') + 'shellQuote'), setInterval: () => 1, clearInterval() {},
      operationCancelled: () => Object.assign(new Error('cancelled'), { name: 'OperationCancelled' }),
      f50Diagnostic: () => ({}), createToast() {}, safeTextToHtml: String, syncCriticalOperationStatus() {},
      hostRunShellWithRoot: async command => {
        const result = shell(command, env);
        if (command.includes('\nenv KANO_TPROXY_TASK=')) {
          businessCalls++;
          if (responseLost) throw Error('Load failed');
        }
        return format === 'nested' ? { success: result.status === 0, content: 'command echo', data: { content: result.stdout } }
          : format === 'string' ? result.stdout : { success: result.status === 0, content: result.stdout };
      },
    };
    const handlers = run(slice('let transientShellOperation', 'const shellQuote') + '({execute:runShellWithRoot,release:f50ReleaseLease})', sandbox);
    const result = await handlers.execute("printf 'first\\nsecond'; printf 'error\\n' >&2; exit " + exitCode);
    assert.equal(result.deviceCompleted, true); assert.equal(result.deviceExitCode, exitCode);
    assert.equal(result.success, exitCode === 0); assert.equal(result.content, 'first\nseconderror\n');
    const receipt = path.join(tasks, 'mm_fixture.1');
    assert.match(fs.readFileSync(receipt, 'utf8'), new RegExp('finished ' + exitCode + '\nfirst\nseconderror\n$'));
    assert.equal(businessCalls, 1);
    await handlers.release(op);
    assert.equal(op.leaseOwned, false);
    assert.equal(fs.existsSync(tasks), false); assert.equal(fs.existsSync(lease), false);
  } finally { fs.rmSync(dir, { recursive: true, force: true }); }
});

for (const uninstall of [false, true]) test('pending Gist activation blocks ordinary writes but permits explicit uninstall / ' + uninstall, async () => {
  const dir = temp(), root = path.join(dir, 'clash');
  const env = { F50_OPERATION_LOCK: path.join(dir, 'lease'), F50_TASK_DIR: path.join(dir, 'tasks'), F50_RECOVERY_LOCK: path.join(dir, 'recovery') };
  const op = { token: { id: 'fixture' }, requests: 0, uninstall };
  try {
    const activation = write(root, 'Tools/gist-sync/activation/id', 'fixture-activation\n');
    const sandbox = {
      activeCriticalOperation: op, taskCommandSequence: 0, KANO_INSTALL_TOOLBOX_BIN: path.join(dir, 'bin'),
      buildF50LeaseFunctions: api.lease, shellQuote: run(slice('const shellQuote =', 'const templateFlowMessages') + 'shellQuote'),
      setInterval: () => 1, clearInterval() {}, syncCriticalOperationStatus() {},
      operationCancelled: () => Object.assign(new Error('cancelled'), { name: 'OperationCancelled' }),
      f50Diagnostic: () => ({}), createToast() {}, safeTextToHtml: String,
      hostRunShellWithRoot: async command => {
        const result = shell(command.replaceAll('/data/clash', root), env);
        return { success: result.status === 0, content: result.stdout };
      },
    };
    const handlers = run(slice('let transientShellOperation', 'const shellQuote') + '({execute:runShellWithRoot,release:f50ReleaseLease})', sandbox);
    const result = await handlers.execute('echo BODY_RAN');
    assert.equal(result.success, uninstall); assert.equal(result.deviceCompleted, true);
    assert.match(result.content, uninstall ? /BODY_RAN/ : /F50_ERROR=gist_transaction_pending/);
    assert.equal(fs.readFileSync(activation, 'utf8'), 'fixture-activation\n');
    await handlers.release(op); assert.equal(op.leaseOwned, false);
  } finally { fs.rmSync(dir, { recursive: true, force: true }); }
});

for (const invalid of ['running', 'foreign_owner', 'invalid_identity']) test('browser lease preserves unfinished or invalid receipts / ' + invalid, () => {
  const dir = temp(), lease = path.join(dir, 'lease'), tasks = path.join(dir, 'tasks');
  try {
    write(dir, 'lease/owner', 'mm_fixture\n');
    const record = `F50_TASK_V2 ${invalid === 'foreign_owner' ? 'mm_other' : 'mm_fixture'} mm_fixture.1 ${invalid === 'invalid_identity' ? 'bad' : '111'} 21 222 22 ${invalid === 'running' ? 'running' : 'finished'} 0\n`;
    const receipt = write(tasks, 'mm_fixture.1', record);
    const result = shell(api.lease() + '\nf50_lease_release mm_fixture', {
      F50_OPERATION_LOCK: lease, F50_TASK_DIR: tasks, F50_RECOVERY_LOCK: path.join(dir, 'recovery'),
    });
    assert.equal(result.status, 1); assert.match(result.stdout, /F50_OPERATION_WORKER_REMAINS/);
    assert.equal(fs.readFileSync(receipt, 'utf8'), record);
    assert.equal(fs.readFileSync(path.join(lease, 'owner'), 'utf8'), 'mm_fixture\n');
  } finally { fs.rmSync(dir, { recursive: true, force: true }); }
});

for (const active of [false, true]) test('recovery registry / old rescue owner ' + active, () => {
  const dir = temp(), proc = path.join(dir, 'proc'), lease = path.join(dir, 'lease');
  try {
    fs.mkdirSync(proc);
    write(dir, 'lease/owner', 'rescue_111\n'); write(dir, 'lease/cancelled', 'recovery\n');
    if (active) fs.mkdirSync(path.join(proc, '111'));
    const result = shell(api.maintenance('cleanup') + api.eligibility() + '\nF50_RECOVERY_PREEMPT=1 f50_recovery_eligible', {
      F50_ROOT: path.join(dir, 'clash'), F50_PROC: proc, F50_OPERATION_LOCK: lease, F50_TASK_DIR: path.join(dir, 'tasks'),
    });
    assert.equal(result.status, active ? 1 : 0, result.stdout + result.stderr);
    assert.match(result.stdout, new RegExp('F50_RECOVERY_STATE=' + (active ? 'active_recovery' : 'quiescent_lease')));
    assert.equal(fs.readFileSync(path.join(lease, 'owner'), 'utf8'), 'rescue_111\n');
  } finally { fs.rmSync(dir, { recursive: true, force: true }); }
});

for (const outcome of ['precheck_lost', 'precheck_blocked', 'response_lost', 'partial', 'config_restore_failed', 'backup_retained', 'recovered']) {
  test('network recovery reports confirmed state / ' + outcome, async () => {
    const op = { token: { id: 'fixture' }, leaseOwned: true }, toasts = [], titles = [];
    let calls = 0;
    const sandbox = {
      activeCriticalOperation: op, recoveryInProgress: false,
      buildF50ShellBase: () => '', buildF50ProcessHelpers: () => '', buildF50RecoveryEligibilityFunctions: () => '',
      buildF50EmergencyScript: () => 'RECOVER', clearInterval() {},
      createOperationProgress: () => ({ stage() {}, finish() {} }),
      f50Diagnostic: details => ({ details }), createToast: text => toasts.push(text), safeTextToHtml: String,
      sanitizeSubscriptionSecrets: String, showInfoDialog: (id, title) => titles.push(title),
      invalidateStatusSnapshot() {}, invalidateBinarySnapshot() {}, syncCriticalOperationStatus() {},
      renderRuntimeStatus() {}, document: { querySelector: () => null },
      operationCancelled: () => Object.assign(new Error('cancelled'), { name: 'OperationCancelled' }),
      hostRunShellWithRoot: async () => {
        if (++calls === 1) return { success: outcome !== 'precheck_lost', content: outcome === 'precheck_lost' ? 'signal is aborted without reason'
          : outcome === 'precheck_blocked' ? 'F50_RECOVERY_STATE=active_recovery\nF50_RECOVERY_ELIGIBLE=0' : 'F50_RECOVERY_ELIGIBLE=1' };
        return { success: ['recovered', 'backup_retained'].includes(outcome), content: outcome === 'recovered' ? 'RECOVERY_VERIFIED'
          : outcome === 'backup_retained' ? 'F50_RECOVERY_BACKUP=/fixture/backup\nRECOVERY_VERIFIED'
          : outcome === 'config_restore_failed' ? 'F50_NETWORK_RELEASED=1\nF50_RECOVERY_CONFIG_FAILED=1\nF50_RECOVERY_PARTIAL=1'
          : outcome === 'partial' ? 'F50_RECOVERY_PARTIAL=1' : 'Load failed' };
      },
    };
    const handlers = run(slice('let transientShellOperation', 'const shellQuote')
      + slice('const networkRescue =', 'const startClashServiceClean =')
      + '({rescue:networkRescue,unknown:f50UnknownCompletion,state:()=>deviceTaskUncertain})', sandbox);
    assert.equal(await handlers.rescue({ preempt: true }), ['recovered', 'backup_retained'].includes(outcome));
    assert.equal(calls, outcome.startsWith('precheck') ? 1 : 2);
    if (['recovered', 'backup_retained'].includes(outcome)) {
      assert.equal(op.recovered, true); assert.equal(op.leaseOwned, false);
      handlers.unknown(op, 'late response'); assert.equal(handlers.state(), false);
    } else {
      assert.ok(!op.recovered);
      assert.match(toasts[0], outcome === 'config_restore_failed' ? /网络接管已释放，但配置恢复失败/ : /恢复失败/);
      assert.ok(!toasts.join('\n').includes('待确认'));
      assert.ok(!toasts.join('\n').includes('仍有残留'));
      if (outcome === 'response_lost') assert.deepEqual(titles, ['恢复失败']);
    }
  });
}

test('saveTemplate commits paired templates via commitStagedYaml with backup:false on preparation', async () => {
  const calls = [];
  const save = run(slice('const saveTemplate =', 'const showInfoDialog =') + 'saveTemplate', {
    CLASH_DIR: '/data/clash', CLASH_TEMPLATE: '/data/clash/Tools/template.yaml', CLASH_TEMPLATE_BASE: '/data/clash/Tools/template.base.yaml',
    CLASH_SUB_URLS: '/data/clash/Proxy/subscription_urls.txt', SUB_RULE_MODE_TEMPLATE: 'template',
    createRandomString: () => 'fixture', readConfigSource: async () => 'template.yaml',
    uploadFileToDevice: async () => '/tmp/upload.yaml',
    shellQuote: productionQuote,
    runShellWithRoot: async script => {
      if (script.includes('echo 1 || echo 0')) return { success: true, content: '1' };
      if (script.includes('TEMPLATE_STAGED')) return { success: true, content: 'TEMPLATE_STAGED' };
      if (script.includes('TEMPLATE_YAML_OK')) return { success: true, content: 'TEMPLATE_YAML_OK' };
      return { success: true, content: '' };
    },
    hostRunShellWithRoot: async () => ({ success: true }),
    prepareYqRuntimeCmd: () => ':', yqExecutableCheckCmd: () => ':', pruneKanoBackupsCmd: () => 'true',
    readSavedSubSourcesForTemplate: async () => [], readTemplateProviderSubSources: async () => [],
    prepareTemplateFromBase: async (_sources, opts) => { calls.push(['prepare', opts.backup]); return true; },
    hasUserTemplateYaml: async () => true,
    commitStagedYaml: async opts => { calls.push(['commit', opts.targetPath, opts.basePath, opts.backup]); return { ok: true, content: '' }; },
    createToast() {}, textToHtml: String, sanitizeSubscriptionSecrets: String, console: { error() {} },
  });
  assert.equal(await save({}), true);
  assert.deepEqual(calls, [
    ['prepare', false],
    ['commit', '/data/clash/Tools/template.yaml', '/data/clash/Tools/template.base.yaml', true],
  ]);
});

test('writeEditableLocalFile rejects symlink targets and invalidates status snapshot on save', async () => {
  const dir = temp(), target = path.join(dir, 'options.conf'), link = path.join(dir, 'link.conf'), uploaded = write(dir, 'up.conf', 'a=1\n');
  let invalidated = 0;
  try {
    fs.writeFileSync(target, 'old=1\n');
    fs.symlinkSync(target, link);
    const save = run(slice('const writeEditableLocalFile =', 'const showEditableLocalFilesDialog =') + 'writeEditableLocalFile', {
      findEditableLocalFile: p => ({ path: p, label: path.basename(p), allowEmpty: true }),
      CLASH_CONFIG: '/config', CLASH_TEMPLATE: '/template', CLASH_TEMPLATE_BASE: '/base',
      CLASH_OVERRIDE_JS: '/override', CLASH_SUB_URLS: '/sub', CLASH_RULE_OVERRIDE_JSON: '/rules', CLASH_RULE_OVERRIDE_APPLIED_JSON: '/applied',
      uploadEditorContent: async () => uploaded, shellQuote: productionQuote, createToast() {}, escapeHtml: String, safeTextToHtml: String,
      invalidateStatusSnapshot: () => { invalidated++; },
      runShellWithRoot: async cmd => { const r = shell(cmd); return { success: r.status === 0, content: r.stdout + r.stderr }; },
      hostRunShellWithRoot: async cmd => { const r = shell(cmd); return { success: r.status === 0 }; },
    });
    assert.equal(await save({ path: link, label: 'link.conf', allowEmpty: true }, 'a=1\n'), false);
    assert.equal(invalidated, 0);
    const up2 = write(dir, 'up2.conf', 'a=2\n');
    const saveOk = run(slice('const writeEditableLocalFile =', 'const showEditableLocalFilesDialog =') + 'writeEditableLocalFile', {
      findEditableLocalFile: p => ({ path: p, label: path.basename(p), allowEmpty: true }),
      CLASH_CONFIG: '/config', CLASH_TEMPLATE: '/template', CLASH_TEMPLATE_BASE: '/base',
      CLASH_OVERRIDE_JS: '/override', CLASH_SUB_URLS: '/sub', CLASH_RULE_OVERRIDE_JSON: '/rules', CLASH_RULE_OVERRIDE_APPLIED_JSON: '/applied',
      uploadEditorContent: async () => up2, shellQuote: productionQuote, createToast() {}, escapeHtml: String, safeTextToHtml: String,
      invalidateStatusSnapshot: () => { invalidated++; },
      runShellWithRoot: async cmd => { const r = shell(cmd); return { success: r.status === 0, content: r.stdout + r.stderr }; },
      hostRunShellWithRoot: async cmd => { const r = shell(cmd); return { success: r.status === 0 }; },
    });
    assert.equal(await saveOk({ path: target, label: 'options.conf', allowEmpty: true }, 'a=2\n'), true);
    assert.equal(invalidated, 1);
    assert.equal(fs.readFileSync(target, 'utf8'), 'a=2\n');
  } finally { fs.rmSync(dir, { recursive: true, force: true }); }
});

test('editing the generated template commits only that file', async () => {
  const commits = [];
  const save = run(slice('const writeEditableLocalFile =', 'const showEditableLocalFilesDialog =') + 'writeEditableLocalFile', {
    findEditableLocalFile: path => ({ path, label: 'template.yaml', allowEmpty: false }),
    CLASH_CONFIG: '/config', CLASH_TEMPLATE: '/template', CLASH_TEMPLATE_BASE: '/base',
    createToast() {}, safeTextToHtml: String,
    stageTextBesideTarget: async (path, content) => {
      assert.equal(path, '/template');
      assert.equal(content, 'rules: []');
      return { ok: true, stagePath: '/stage' };
    },
    commitStagedYaml: async args => { commits.push(plain(args)); return { ok: true }; },
  });
  assert.equal(await save({ path: '/template' }, 'rules: []'), true);
  assert.deepEqual(commits, [{ targetPath: '/template', stagePath: '/stage', label: 'template.yaml' }]);
});

test('override readers distinguish empty files, invalid JSON and failed reads', async () => {
  let reply = { success: true, content: '' };
  const read = run(slice('const readRuleOverrideConfig', 'const saveOverrideText')
    + slice('const readJsOverrideText', 'const saveJsOverrideText')
    + '({ rules:readRuleOverrideConfig, js:readJsOverrideText })', {
      runShellWithRoot: async () => reply, shellQuote: quote, CLASH_RULE_OVERRIDE_JSON: '/rules', CLASH_OVERRIDE_JS: '/override',
      defaultRuleOverrideConfig: () => ({ rules: [] }), isPlainYamlObject: value => value && typeof value === 'object' && !Array.isArray(value),
    });
  assert.equal(await read.js(), '');
  assert.deepEqual(await read.rules(), { rules: [] });
  reply = { success: true, content: '[' };
  await assert.rejects(read.rules(), /图形规则文件无效/);
  reply = { success: false, content: 'read failed' };
  await assert.rejects(read.rules(), /无法读取图形规则/);
  await assert.rejects(read.js(), /无法读取 JS 覆写/);
});

test('UTF-8 override limit preserves Chinese scripts that were valid under the prior editor limit', () => {
  const validate = run(slice('const utf8ByteLength', 'const yqExecutableCheckCmd')
    + slice('const normalizeOverrideJs', 'const readJsOverrideText') + 'validateOverrideJsSafety');
  const code = '// ' + '字'.repeat(19000);
  assert.ok(Buffer.byteLength(code, 'utf8') > 20000);
  assert.equal(validate(code), code);
  assert.throws(() => validate('// ' + '字'.repeat(20000)), /60,000 字节/);
});

test('IPv6 bypass suffixes wait for a LAN /64 instead of using an uplink', () => {
  const dir = temp();
  const previous = '192.0.2.10\n2001:db8:1::248 # kano-v6-suffix\n';
  const bypass = write(dir, 'Policy/device_bypass.txt', previous);
  write(dir, 'Policy/ipv6_bypass_suffixes.txt', '::248\n');
  const helpers = run(slice('function buildF50Ipv6DnsCompatFunctions', 'function buildF50InspectHelpers')
    + 'buildF50Ipv6DnsCompatFunctions()', { F50_ROOT_FALLBACK: dir });
  try {
    const sysNet = path.join(dir, 'sys/net');
    fs.mkdirSync(path.join(sysNet, 'br1/bridge'), { recursive: true });
    const fixture = helpers.replace('/sys/class/net/*/bridge', quote(sysNet) + '/*/bridge');
    const cmd = (lan) => fixture + '\n' + [
      'ip() { case "$*" in "-6 -o addr show dev br0 scope global") ' +
        (lan ? 'echo "7: br0 inet6 2001:db8:2::1/56 scope global"' : ':') + ';;',
      '"-6 -o addr show dev rmnet0 scope global"|"-6 -o addr show scope global") ' +
        'echo "8: rmnet0 inet6 2001:db8:3::1/64 scope global";; esac; }',
      'f50_expand_ipv6_bypass_suffixes ' + quote(dir),
    ].join('\n');
    for (const lan of [false, true]) {
      fs.writeFileSync(bypass, previous);
      const result = shell(cmd(lan));
      assert.equal(result.status, 0, result.stderr);
      assert.match(result.stdout, /ipv6_bypass_prefix_unavailable/);
      assert.equal(fs.readFileSync(bypass, 'utf8'), '192.0.2.10\n');
    }
  } finally { fs.rmSync(dir, { recursive: true, force: true }); }
});

test('config-package cleanup removes neighbor stages even if commit never started', async () => {
  const dir = temp(), target = write(dir, 'config.yaml', 'original'), input = write(dir, 'upload.zip', 'archive');
  let script = '';
  const restore = run(slice('const packageOutputValues =', 'const packageUploadEl =')
    + 'restoreConfigPackageFromFile', {
    createRandomString: () => 'fixture',
    configPackageBackupFiles: () => [{ label: 'config.yaml', path: target }],
    CLASH_CONFIG: target, CLASH_DIR: dir, CLASH_PROXY_DIR: dir, F50_DEFAULT_SECRET: 'fixture',
    askConfirm: async () => true, textToHtml: String, safeTextToHtml: String, escapeHtml: String, createToast() {},
    getCorePid: async () => '', createConfigRollbackPoint: async () => 'old', uploadFileToDevice: async () => input,
    shellQuote: quote, prepareYqRuntimeCmd: () => '', yqExecutableCheckCmd: () => '', pruneKanoBackupsCmd: () => '',
    OVERRIDE_JS_MAX_BYTES: 60000,
    runShellWithRoot: async (command) => { script = command; return { success: false, content: '' }; },
    hostRunShellWithRoot: async () => ({ success: true }),
  });
  try {
    assert.equal(await restore({ name: 'config.zip', size: 10 }), false);
    const start = script.indexOf('        cleanup_restore_transaction()');
    const end = script.indexOf('        trap cleanup_restore_transaction EXIT', start);
    assert.ok(start >= 0 && end > start);
    const result = shell([
      'STAGE=' + quote(path.join(dir, 'stage')),
      'SRC=' + quote(input),
      'ROLLBACK_DIR=' + quote(path.join(dir, 'rollback')),
      'COMMIT_STARTED=0',
      'COMMIT_DONE=0',
      script.slice(start, end),
      'trap cleanup_restore_transaction EXIT',
      'touch ' + quote(target) + '.kano_restore.$$',
      'exit 1',
    ].join('\n'));
    assert.equal(result.status, 1, result.stderr);
    assert.deepEqual(fs.readdirSync(dir), ['config.yaml']);
    assert.equal(fs.readFileSync(target, 'utf8'), 'original');
  } finally { fs.rmSync(dir, { recursive: true, force: true }); }
});
