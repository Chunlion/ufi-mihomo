'use strict';

const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');
const test = require('node:test');
const assert = require('node:assert/strict');
const { declarations } = require('./plugin_source');
const { readSourceSection, readDelimitedRange } = require('../../scripts/source_sections');
const source = fs.readFileSync(path.resolve(__dirname, '../..', '猫猫TProxy.js'), 'utf8');
const constants = declarations(source, 'CLASH_PACKAGE_URL CLASH_PACKAGE_PRIMARY_URL CLASH_PACKAGE_REPO_URL');
const downloadArchiveSource = readSourceSection(source, 'download_archive');

function downloader(responses, logs = []) {
  // Keep fixture mirrors independent of the live distribution URL.
  const mirrors = ['https://gitee.com/womye/123/releases/download/v1/tproxy-yq.zip','https://gitcode.com/Cuty/tp-yq/releases/download/v1/tproxy-yq.zip','https://github.com/Chunlion/ufi-mihomo/releases/latest/download/tproxy-yq.zip'];
  let index = 0;
  const fixtureConstants = constants.replace(/= [^;]*;/g, () => "= " + JSON.stringify(mirrors[index++]) + ";");
  const calls = [], reads = [], op = { token: { id: 'fixture' } };
  let currentLog, now = 0;
  const download = vm.runInNewContext(fixtureConstants + '\n' + downloadArchiveSource + '\ndownloadCoreArchive', {
    DOWNLOAD_ZIP: '/data/package.zip', DOWNLOAD_LOG: '/data/package.log', DOWNLOAD_SOURCE_FILE: '/data/package.source',
    shellQuote: value => `'${value}'`, operationStage() {}, getCurlBinCmd: () => '', dataSpaceGuardCmd: () => '',
    activeCriticalOperation: op, f50ShellReply: value => value,
    Date: { now: () => now }, setTimeout: (resolve, delay) => { now += delay; resolve(); },
    operationCancelled: () => Object.assign(Error('cancelled'), { name: 'OperationCancelled' }),
    f50UnknownCompletion: operation => { operation.uncertain = true; return Object.assign(Error('unconfirmed'), { name: 'OperationCancelled' }); },
    runShellWithRoot: async (script, timeout) => {
      calls.push(script);
      assert.ok(responses.length, 'unexpected download attempt');
      const result = responses.shift();
      if (result.deviceCompleted === false) return result;
      assert.equal(timeout, 10000);
      if (/^ARCHIVE_(?:READY=downloaded|DOWNLOAD_FAILED=|VERIFY_FAILED=|DOWNLOAD_STARTED=)/.test(result.content)) {
        currentLog = { success: true, content: result.content === 'ARCHIVE_DOWNLOAD_STARTED=1' ? ''
          : result.content + (result.success ? '' : '\nARCHIVE_WORKER_FAILED=1') };
        return { success: true, content: 'ARCHIVE_DOWNLOAD_STARTED=1' };
      }
      return result;
    },
    hostRunShellWithRoot: async (script, timeout) => {
      reads.push(script); assert.equal(timeout, 5000); assert.match(script, /^tail -n 100 /);
      return logs.length ? logs.shift() : currentLog;
    },
  });
  return { download, calls, reads, op, elapsed: () => now };
}

test('GitCode package succeeds without contacting other mirrors', async () => {
  const { download, calls } = downloader([{ success: true, content: 'ARCHIVE_READY=downloaded' }]);
  const result = await download();
  assert.equal(result.ok, true);
  assert.equal(result.source, 'https://gitcode.com/Cuty/tp-yq/releases/download/v1/tproxy-yq.zip');
  assert.equal(calls.length, 1);
  assert.match(calls[0], /unzip -t "\$NEW"/);
  assert.match(calls[0], /mv -f "\$NEW" "\$ZIP"/);
});

for (const content of ['Load failed', 'ARCHIVE_VERIFY_FAILED=zip']) {
  test(`GitCode failure (${content}) falls back to Gitee`, async () => {
    const { download, calls } = downloader([
      { success: false, content },
      { success: true, content: 'ARCHIVE_READY=downloaded' },
    ]);
    const result = await download();
    assert.equal(result.ok, true);
    assert.match(calls[0], /https:\/\/gitcode\.com\//);
    assert.equal(result.source, 'https://gitee.com/womye/123/releases/download/v1/tproxy-yq.zip');
    assert.equal(calls.length, 2);
  });
}

test('GitCode and Gitee failures fall back to GitHub', async () => {
  const { download, calls } = downloader([
    { success: false, content: 'ARCHIVE_DOWNLOAD_FAILED=28' },
    { success: false, content: 'ARCHIVE_VERIFY_FAILED=zip' },
    { success: true, content: 'ARCHIVE_READY=downloaded' },
  ]);
  const result = await download();
  assert.equal(result.ok, true);
  assert.match(calls[1], /https:\/\/gitee\.com\//);
  assert.equal(result.source, 'https://github.com/Chunlion/ufi-mihomo/releases/latest/download/tproxy-yq.zip');
  assert.equal(calls.length, 3);
});

test('all download failures retain diagnostics and report failure', async () => {
  const { download, calls } = downloader([
    { success: false, content: 'ARCHIVE_DOWNLOAD_FAILED=28' },
    { success: false, content: 'Load failed' },
    { success: false, content: 'ARCHIVE_DOWNLOAD_FAILED=22\nHTTP 500' },
  ]);
  const result = await download();
  assert.equal(result.ok, false);
  assert.equal(result.stage, 'download');
  assert.equal(calls.length, 3);
  assert.match(result.content, /ARCHIVE_DOWNLOAD_FAILED=28/);
  assert.match(result.content, /Load failed/);
  assert.match(result.content, /HTTP 500/);
});

test('background downloads tolerate a failed log read without restarting the worker', async () => {
  const { download, calls, reads } = downloader([{ success: true, content: 'ARCHIVE_READY=downloaded' }], [
    { success: true, content: 'downloading' }, { success: false, content: 'Load failed' },
  ]);
  assert.equal((await download()).ok, true);
  assert.equal(calls.length, 1);
  assert.equal(reads.length, 3);
  assert.doesNotMatch(calls[0], /--max-time/);
  assert.match(calls[0], /--speed-limit 1 --speed-time 90/);
  assert.match(calls[0], /< \/dev\/null &/);
});

test('unconfirmed background download retains the lease and never tries another source', async () => {
  const { download, calls, op, elapsed } = downloader([{ success: true, content: 'ARCHIVE_DOWNLOAD_STARTED=1' }]);
  await assert.rejects(download(), { name: 'OperationCancelled' });
  assert.equal(op.uncertain, true);
  assert.equal(calls.length, 1);
  assert.equal(elapsed(), 900000);
});

test('a slow transfer with progress outlives the idle window', async () => {
  const logs = Array.from({length: 400}, (_, i) => ({success:true, content:'ARCHIVE_PROGRESS=' + (i + 1)}));
  const { download, calls, elapsed } = downloader([{success:true, content:'ARCHIVE_READY=downloaded'}], logs);
  assert.equal((await download()).ok, true);
  assert.ok(elapsed() > 900000);
  assert.equal(calls.length, 1);
});

// Real curl + local responses exercise Range semantics without touching a distribution mirror.
for (const mode of ['resume', 'changed', 'no-validator', 'bad-zip', 'server-busy']) {
  test('interrupted archive transfer / ' + mode, async () => {
    const http = require('node:http');
    const { execFile } = require('node:child_process');
    const run = require('node:util').promisify(execFile);
    const dir = fs.mkdtempSync(path.join(require('node:os').tmpdir(), 'f50-http-'));
    const bytes = Buffer.from('UEsDBBQAAAAAAJm4U13uQOUFBwAAAAcAAAALAAAAZml4dHVyZS50eHRmaXh0dXJlUEsBAhQAFAAAAAAAmbhTXe5A5QUHAAAABwAAAAsAAAAAAAAAAAAAAIABAAAAAGZpeHR1cmUudHh0UEsFBgAAAAABAAEAOQAAADAAAAAAAA==', 'base64');
    const requests = [];
    const server = http.createServer((req, res) => {
      requests.push([req.headers.range, req.headers['if-range']]);
      res.setHeader('Connection', 'close');
      if (mode !== 'no-validator') res.setHeader('ETag', mode === 'changed' && requests.length > 1 ? '"v2"' : '"v1"');
      if (requests.length === 1) {
        res.setHeader('Content-Length', bytes.length);
        return res.end(bytes.subarray(0, 40));
      }
      if (mode === 'server-busy' && requests.length === 2) { res.writeHead(503); return res.end(); }
      if ((mode === 'resume' || mode === 'server-busy') && req.headers.range) {
        res.writeHead(206, { 'Content-Range': 'bytes 40-' + (bytes.length - 1) + '/' + bytes.length });
        return res.end(bytes.subarray(40));
      }
      res.end(mode === 'bad-zip' ? 'not a zip' : bytes);
    });
    try {
      await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
      const {download, calls} = downloader([{success: true, content:'ARCHIVE_READY=downloaded'}]);
      await download();
      const worker = calls[0].replaceAll('/data/', './').replaceAll('https://gitcode.com/', 'http://127.0.0.1:' + server.address().port + '/');
      const script = 'CURL_BIN=curl\nsleep() { :; }\n' + worker + '\nwait\n';
      fs.writeFileSync(path.join(dir, 'package.zip'), 'previous');
      await run('sh', ['-c', script], { cwd: dir, timeout: 20000, env: {...process.env, NO_PROXY: '127.0.0.1', no_proxy: '127.0.0.1'} });
      const log = fs.readFileSync(path.join(dir, 'package.log'), 'utf8');
      assert.match(log, /ARCHIVE_DOWNLOAD_FAILED=18/);
      assert.deepEqual(requests[1], mode === 'no-validator' ? [undefined, undefined] : ['bytes=40-', '"v1"'], log);
      if (mode === 'server-busy') assert.deepEqual(requests[2], requests[1]);
      if (mode === 'changed') assert.deepEqual(requests[2], [undefined, undefined], log);
      assert.match(log, mode === 'bad-zip' ? /ARCHIVE_VERIFY_FAILED=zip/ : /ARCHIVE_READY=downloaded/);
      assert.deepEqual(fs.readFileSync(path.join(dir, 'package.zip')), mode === 'bad-zip' ? Buffer.from('previous') : bytes);
    } finally {
      server.close();
      fs.rmSync(dir, {recursive:true, force:true});
    }
  });
}

for (const valid of [true, false]) test('device background worker verifies ZIP before replacement / ' + valid, async () => {
  const { execFile } = require('node:child_process'), { promisify } = require('node:util');
  const dir = fs.mkdtempSync(path.join(require('node:os').tmpdir(), 'f50-download-'));
  const quote = value => "'" + value.replace(/\\/g, '/').replace(/'/g, "'\"'\"'") + "'";
  const archive = Buffer.from('UEsDBBQAAAAAAJm4U13uQOUFBwAAAAcAAAALAAAAZml4dHVyZS50eHRmaXh0dXJlUEsBAhQAFAAAAAAAmbhTXe5A5QUHAAAABwAAAAsAAAAAAAAAAAAAAIABAAAAAGZpeHR1cmUudHh0UEsFBgAAAAABAAEAOQAAADAAAAAAAA==', 'base64');
  const zip = path.join(dir, 'package.zip'), log = path.join(dir, 'download.log');
  const fixture = path.join(dir, 'fixture.zip'), curl = path.join(dir, 'curl');
  let launches = 0, reads = 0;
  try {
    fs.writeFileSync(fixture, valid ? archive : 'invalid zip');
    fs.writeFileSync(zip, 'previous package');
    fs.writeFileSync(log, 'ARCHIVE_READY=downloaded\n');
    fs.writeFileSync(curl, '#!/bin/sh\nwhile [ "$1" != -o ]; do shift; done\nshift\nsleep 0.1\ncp ' + quote(fixture) + ' "$1"\n', { mode: 0o700 });
    const execute = async (script, timeout) => {
      try { const r = await promisify(execFile)('sh', ['-c', script], { timeout }); return { success: true, content: r.stdout + r.stderr }; }
      catch (e) { return { success: false, content: (e.stdout || '') + (e.stderr || '') }; }
    };
    const download = vm.runInNewContext(constants + '\n' + downloadArchiveSource + '\ndownloadCoreArchive', {
      DOWNLOAD_ZIP: zip, DOWNLOAD_LOG: log, DOWNLOAD_SOURCE_FILE: path.join(dir, 'source'),
      shellQuote: quote, operationStage() {}, getCurlBinCmd: () => 'CURL_BIN=' + quote(curl),
      dataSpaceGuardCmd: () => '',
      activeCriticalOperation: { token: {} }, f50ShellReply: value => value, setTimeout,
      f50UnknownCompletion: () => Error('worker completion unconfirmed'),
      runShellWithRoot: async (script, timeout) => { launches++; return execute(script, timeout); },
      hostRunShellWithRoot: async (script, timeout) => { reads++; return execute(script, timeout); },
    });
    const result = await download();
    assert.equal(result.ok, valid);
    assert.equal(launches, valid ? 1 : 3);
    assert.ok(reads > launches);
    assert.deepEqual(fs.readFileSync(zip), valid ? archive : Buffer.from('previous package'));
    assert.equal(fs.readdirSync(dir).some(name => name.includes('.new.')), false);
    if (!valid) assert.match(result.content, /ARCHIVE_VERIFY_FAILED=zip/);
  } finally { fs.rmSync(dir, { recursive: true, force: true }); }
});

for (const content of ['F50_OPERATION_BUSY', 'F50_OPERATION_UNSAFE_PATH']) {
  test(`lease failure stops package requests / ${content}`, async () => {
    const { download, calls } = downloader([{ success: false, content, deviceCompleted: false }]);
    const result = await download();
    assert.equal(result.ok, false);
    assert.equal(result.stage, 'lease');
    assert.equal(result.content, content);
    assert.equal(calls.length, 1);
  });
}

function installers(overrides = {}, realEntry = false) {
  const input = { files: [new Blob([new Uint8Array([0x50, 0x4b, 3, 4])])], click() {} }, calls = [];
  const storage = new Map();
  const prior = { ok: false, summary: 'previous install', details: 'F50_INSTALL_WARNING=uploaded_package_cleanup_failed' };
  const api = vm.runInNewContext('let lastInstallDiagnostic = prior, f50PackageInput = null;\n'
    + declarations(source, `F50_OPERATION_MARK F50_OPERATION_MARK_TTL markF50OperationInFlight
      clearF50OperationInFlight readF50OperationInFlight activeUiConfirm confirmWithDialog
      confirmF50OperationNotInFlight`)
    + (realEntry ? declarations(source, 'acquireCriticalOperation releaseCriticalOperation runCriticalOperation') : '')
    + declarations(source, 'recoverF50IdleLease')
    + declarations(source, `ensureF50InstallLease F50_UPLOAD_MARK cleanupF50UploadedPackage offerCachedArchive
      installF50PackageFromNetwork chooseF50Package`)
    + '\n({network:installF50PackageFromNetwork,choose:chooseF50Package,diagnostic:()=>lastInstallDiagnostic,run:runCriticalOperation,state:()=>deviceTaskUncertain,operation:()=>activeCriticalOperation})', {
    prior, document: { createElement: () => input, body: { appendChild() {} } },
    localStorage: { getItem: key => storage.get(key), setItem: (key, value) => storage.set(key, value), removeItem: key => storage.delete(key) },
    window: { confirm: () => true }, F50_COMPAT_VERSION: 'fixture', F50_FILES_DIR: '/fixture',
    DOWNLOAD_ZIP: '/fixture/package.zip', DOWNLOAD_LOG: '/fixture/package.log', DOWNLOAD_SOURCE_FILE: '/fixture/package.source',
    deviceTaskUncertain: false,
    transientShellOperation: null, recoveryInProgress: false,
    createOperationProgress: () => ({ finish() {} }), createRandomString: () => 'fixture',
    invalidateStatusSnapshot() {}, syncCriticalOperationStatus() {}, f50ReleaseLease: async () => {},
    sanitizeSubscriptionSecrets: String, escapeHtml: String,
    runCriticalOperation: async (_, action) => action(), operationStage() {}, operationFinish() {},
    f50Diagnostic: content => ({ ok: false, summary: String(content), details: String(content) }),
    safeTextToHtml: String, shellQuote: JSON.stringify, createToast() {},
    activeCriticalOperation: { token: { id: 'fixture' } }, f50ShellReply: value => value,
    buildF50EmergencyScript: () => 'RECOVER_IDLE',
    hostRunShellWithRoot: async () => ({ success: false, content: 'F50_RECOVERY_STATE=active_frontend\nF50_RECOVERY_ELIGIBLE=0' }),
    operationCancelled: () => Object.assign(Error('cancelled'), { name: 'OperationCancelled' }),
    f50UnknownCompletion: (op, cause) => {
      op.uncertain = true;
      return Object.assign(Error(cause), { name: 'OperationCancelled' });
    },
    runShellWithRoot: async script => { calls.push(script); return { success: true }; },
    uploadFileToDevice: async () => { calls.push('upload'); return '/fixture/uploads/upload.zip'; },
    installF50PackageAtDevicePath: async () => { calls.push('install'); return true; },
    ...overrides,
  });
  return { api, input, calls, prior, storage };
}

test('cached component bundle accepts a nested compact manifest', async () => {
  const { execFileSync } = require('node:child_process');
  const dir = fs.mkdtempSync(path.join(require('node:os').tmpdir(), 'f50-cache-'));
  const zip = path.join(dir, 'package.zip');
  try {
    if (process.platform === 'win32') {
      const tools = path.join(dir, 'release bundle/Tools');
      fs.mkdirSync(tools, { recursive: true });
      fs.writeFileSync(path.join(tools, 'components.json'), '{"plugin":"fixture","controller":"fixture"}');
      fs.writeFileSync(path.join(tools, 'mihomo.version'), 'fixture-core');
      execFileSync(path.join(process.env.SystemRoot, 'System32/tar.exe'), ['-a', '-cf', zip, '-C', dir, 'release bundle']);
    } else execFileSync('python3', ['-c', `import sys, zipfile
with zipfile.ZipFile(sys.argv[1], 'w') as archive:
    archive.writestr('release bundle/Tools/components.json', '{"plugin":"fixture","controller":"fixture"}')
    archive.writestr('release bundle/Tools/mihomo.version', 'fixture-core')`, zip]);
    let prompt;
  const offer = vm.runInNewContext(readSourceSection(source, 'cached_archive') + '\nofferCachedArchive', {
      DOWNLOAD_ZIP: zip.replace(/\\/g, '/'), F50_COMPAT_VERSION: 'fixture', shellQuote: JSON.stringify,
      window: { confirm: message => { prompt = message; return true; } },
      runShellWithRoot: async script => ({ content: execFileSync('sh', ['-c', script], { encoding: 'utf8' }) }),
    });
    assert.equal(await offer(), true);
    assert.match(prompt, /fixture-core/);
    assert.equal(fs.existsSync(zip), true);
  } finally { fs.rmSync(dir, { recursive: true, force: true }); }
});

test('only a clean first installation may defer activation after losing connectivity', () => {
  const { shellApi, shell } = require('./optimization_harness');
  const generated = shellApi().install('/data/fixture.zip');
  const activate = readDelimitedRange(generated, 'if [ "$HAD_OLD:$OLD_LATCH:$OLD_RUNNING"', '[ "$status" = installed_running ] ||', 'installation shell');
  const dir = fs.mkdtempSync(path.join(require('node:os').tmpdir(), 'f50-offline-'));
  try {
    fs.mkdirSync(path.join(dir, 'Policy'));
    for (const [old, failCheck, cause, expected] of [
      [0, '', 'no such host', 0], [1, '', 'no such host', 1], [0, 'verify-clean', 'i/o timeout', 1],
      [0, 'verify-stopped', 'network is unreachable', 1], [0, '', 'invalid config', 1],
    ]) {
      const latch = path.join(dir,'Policy/stopped');
      fs.rmSync(latch, {force:true});
      const result = shell(`
F50_ROOT='${dir.replace(/\\/g, '/')}'
HAD_OLD=${old}; F50_OLD_FOUND=${old}; OLD_LATCH=0; OLD_RUNNING=${old}; NEEDS_CONFIG=ready
f50_start_service() { F50_START_CODE=service_failed; F50_START_DETAIL='${cause}'; return 1; }
f50_limit() { echo "$4" >> "$F50_ROOT/checks"; [ "$4" != "${failCheck}" ]; }
f50_install_fail() { echo failed; return 1; }
${activate}
echo "$status"
`);
      assert.equal(result.status, expected, result.stdout + result.stderr);
      assert.equal(fs.existsSync(latch), expected === 0);
      if (expected === 0) {
        assert.match(result.stdout, /installed_waiting_network/);
        assert.equal(fs.readFileSync(path.join(dir,'checks'),'utf8'), 'verify-stopped\nverify-clean\n');
      }
    }
  } finally { fs.rmSync(dir, {recursive:true, force:true}); }
});

test('failed installation keeps the verified ZIP available for an offline retry', async () => {
  const { api, calls } = installers({
    downloadCoreArchive: async () => ({ ok: true }), installF50PackageAtDevicePath: async () => false,
  });
  assert.equal(await api.network(), false);
  assert.equal(calls.some(cmd => cmd.startsWith('rm -f') && cmd.includes('package.zip')), false);
});

test('online package failure replaces the previous installation diagnostic', async () => {
  const { api, prior, storage } = installers({ downloadCoreArchive: async () => ({ ok: false, stage: 'download', content: 'ARCHIVE_DOWNLOAD_FAILED=22' }) });
  assert.equal(await api.network(), false);
  assert.notEqual(api.diagnostic(), prior);
  assert.equal(api.diagnostic().details, 'ARCHIVE_DOWNLOAD_FAILED=22');
  assert.equal(storage.has('kano_f50_operation_inflight'), false);
});

for (const entry of ['online', 'upload']) for (const idle of [false, true]) {
  test(`installation recovers only an idle writer mutex / ${entry} / ${idle}`, async () => {
    let attempts = 0, recoveries = 0, downloads = 0, uploads = 0;
    const { api, input } = installers({
      runShellWithRoot: async script => script === ':'
        ? { success: ++attempts > 1, content: 'F50_OPERATION_RECOVERY_BUSY' } : { success: true },
      hostRunShellWithRoot: async script => {
        assert.equal(script, 'RECOVER_IDLE'); recoveries++;
        return { success: idle, content: idle ? 'F50_LEASE_RELEASED=1' : 'F50_CLEAN_ERROR=recovery_busy' };
      },
      downloadCoreArchive: async () => { downloads++; return { ok: true }; },
      uploadFileToDevice: async () => { uploads++; return '/fixture/uploads/upload.zip'; },
    });
    if (entry === 'online') assert.equal(await api.network(), idle);
    else { await api.choose(); await input.onchange(); }
    assert.equal(recoveries, 1);
    assert.equal(attempts, idle ? 2 : 1);
    assert.equal(downloads, entry === 'online' && idle ? 1 : 0);
    assert.equal(uploads, entry === 'upload' && idle ? 1 : 0);
  });
}

for (const entry of ['online', 'upload']) for (const outcome of ['idle', 'active_task', 'unknown_owner', 'transport_lost']) {
  test(`uncertain device state through real installation entry / ${entry} / ${outcome}`, async () => {
    let recoveries = 0, downloads = 0, uploads = 0, probes = 0;
    const { api, input } = installers({
      activeCriticalOperation: null, deviceTaskUncertain: true,
      buildF50EmergencyScript: (tag, requireIdle, releaseOnly, forUninstall) => {
        assert.equal(tag, ''); assert.equal(requireIdle, true); assert.equal(releaseOnly, true); assert.equal(forUninstall, false);
        return 'RECOVER_IDLE';
      },
      hostRunShellWithRoot: async script => {
        assert.equal(script, 'RECOVER_IDLE'); recoveries++;
        assert.equal(api.operation().uninstall, false);
        if (outcome === 'transport_lost') throw Error('transport_fixture_failure');
        return outcome === 'idle' ? { success: true, content: 'F50_LEASE_RELEASED=1' }
          : { success: false, content: 'F50_RECOVERY_STATE=' + outcome + '\nF50_RECOVERY_ELIGIBLE=0' };
      },
      runShellWithRoot: async () => { assert.equal(api.state(), false); probes++; return { success: true }; },
      downloadCoreArchive: async () => { downloads++; return { ok: true }; },
      uploadFileToDevice: async () => { uploads++; return '/fixture/uploads/upload.zip'; },
      DOWNLOAD_ZIP: '/fixture/package.zip', DOWNLOAD_LOG: '/fixture/package.log', DOWNLOAD_SOURCE_FILE: '/fixture/package.source',
    }, true);
    if (entry === 'online') assert.equal(await api.network(), outcome === 'idle');
    else { await api.choose(); await input.onchange(); }
    assert.equal(recoveries, 1);
    assert.equal(downloads, entry === 'online' && outcome === 'idle' ? 1 : 0);
    assert.equal(uploads, entry === 'upload' && outcome === 'idle' ? 1 : 0);
    assert.equal(probes, outcome === 'idle' ? (entry === 'online' ? 3 : 2) : 0);
    assert.equal(api.state(), outcome !== 'idle');
    assert.equal(api.operation(), null);
    if (['active_task', 'unknown_owner'].includes(outcome)) assert.match(api.diagnostic().details, new RegExp('F50_RECOVERY_STATE=' + outcome));
  });
}

test('uncertain device state still blocks ordinary critical operations', async () => {
  let actions = 0;
  const { api } = installers({ activeCriticalOperation: null, deviceTaskUncertain: true }, true);
  assert.equal(await api.run('ordinary operation', async () => { actions++; }), false);
  assert.equal(actions, 0);
  assert.equal(api.state(), true);
});

test('busy device prevents package upload and cleanup', async () => {
  const { api, input, calls } = installers({ runShellWithRoot: async () => ({ success: false, content: 'F50_OPERATION_BUSY', deviceCompleted: false }) });
  await api.choose();
  await input.onchange();
  assert.deepEqual(calls, []);
  assert.match(api.diagnostic().details, /^F50_OPERATION_BUSY\nF50_RECOVERY_STATE=active_frontend/);
});

test('package upload and cleanup run after the device lease is acquired', async () => {
  const { api, input, calls } = installers();
  await api.choose();
  await input.onchange();
  assert.deepEqual(calls, [':', 'upload', 'install', 'rm -f "/fixture/uploads/upload.zip"']);
});

test('failed upload replaces the previous diagnostic without deleting an unrelated file', async () => {
  const { api, input, calls } = installers({ uploadFileToDevice: async () => { throw Error('upload_fixture_failure'); } });
  await api.choose();
  await input.onchange();
  assert.deepEqual(calls, [':']);
  assert.equal(api.diagnostic().details, 'upload_fixture_failure');
});

test('cleanup failure retains the original installation error', async () => {
  const { api, input } = installers({
    runShellWithRoot: async script => ({ success: script === ':' }),
    installF50PackageAtDevicePath: async () => { throw Error('install_fixture_failure'); },
  });
  await api.choose();
  await input.onchange();
  assert.equal(api.diagnostic().details, 'install_fixture_failure\nF50_INSTALL_WARNING=uploaded_package_cleanup_failed');
});

for (const bytes of ['<html>download failed</html>', '', 'PK', 'PK\u0005\u0006']) {
  test('invalid local package is rejected before upload / ' + JSON.stringify(bytes), async () => {
    const results = [];
    const { api, input, calls } = installers({ operationFinish: (ok, message) => results.push({ ok, message }) });
    input.files = [new Blob([bytes])];
    await api.choose();
    await input.onchange();
    assert.deepEqual(calls, []);
    assert.equal(results[0].ok, false);
    assert.match(results[0].message, /不是 ZIP 组件包/);
    assert.equal(api.diagnostic().details, results[0].message);
  });
}

test('local header check reads only four bytes and handles unreadable files', async () => {
  let slices = 0;
  const { api, input, calls } = installers();
  input.files = [{ slice(start, end) {
    assert.equal(start, 0); assert.equal(end, 4); slices++;
    return { arrayBuffer: async () => { throw Error('file_unreadable'); } };
  } }];
  await api.choose(); await input.onchange();
  assert.equal(slices, 1);
  assert.deepEqual(calls, []);
});

for (const entry of ['online', 'upload']) {
  test('a new page cleans only the recorded upload after acquiring its lease / ' + entry, async () => {
    const storage = new Map([['kano_f50_uploaded_package', '/fixture/uploads/old upload.zip']]);
    const { api, input, calls } = installers({
      localStorage: { getItem: key => storage.get(key), setItem: (key, value) => storage.set(key, value), removeItem: key => storage.delete(key) },
      downloadCoreArchive: async () => ({ ok: true }),
    });
    if (entry === 'online') await api.network();
    else { await api.choose(); await input.onchange(); }
    assert.deepEqual(calls.slice(0, 2), [':', 'rm -f "/fixture/uploads/old upload.zip"']);
    assert.equal(storage.has('kano_f50_uploaded_package'), false);
    assert.equal(calls.some(script => script.includes('rm -f') && script.includes('*')), false);
  });
}

test('uploaded path is recorded before installation; failed cleanup survives a new page', async () => {
  const storage = new Map();
  const localStorage = { getItem: key => storage.get(key), setItem: (key, value) => storage.set(key, value), removeItem: key => storage.delete(key) };
  const first = installers({ localStorage,
    runShellWithRoot: async script => ({ success: script === ':' }),
    installF50PackageAtDevicePath: async path => {
      assert.equal(storage.get('kano_f50_uploaded_package'), path);
      return false;
    },
  });
  await first.api.choose(); await first.input.onchange();
  assert.equal(storage.get('kano_f50_uploaded_package'), '/fixture/uploads/upload.zip');
  const second = installers({ localStorage });
  await second.api.choose(); await second.input.onchange();
  assert.deepEqual(second.calls.slice(0, 3), [':', 'rm -f "/fixture/uploads/upload.zip"', 'upload']);
  assert.equal(storage.has('kano_f50_uploaded_package'), false);
});

test('busy device retains recorded upload and never deletes it', async () => {
  const { api, input, calls, storage } = installers({ runShellWithRoot: async () => ({ success: false, content: 'F50_OPERATION_BUSY' }) });
  storage.set('kano_f50_uploaded_package', '/fixture/uploads/old.zip');
  await api.choose(); await input.onchange();
  assert.deepEqual(calls, []);
  assert.equal(storage.get('kano_f50_uploaded_package'), '/fixture/uploads/old.zip');
});

for (const entry of ['online', 'upload']) test('failed stale upload cleanup blocks installation / ' + entry, async () => {
  const { api, input, calls, storage } = installers({ runShellWithRoot: async script => ({ success: script === ':' }) });
  storage.set('kano_f50_uploaded_package', '/fixture/uploads/old.zip');
  if (entry === 'online') assert.equal(await api.network(), false);
  else { await api.choose(); await input.onchange(); }
  assert.deepEqual(calls, []);
  assert.equal(storage.get('kano_f50_uploaded_package'), '/fixture/uploads/old.zip');
  assert.match(api.diagnostic().details, /uploaded_package_cleanup_failed/);
});

for (const path of ['/data/clash/Proxy/config.yaml', '/fixture/uploads/../config.yaml', '/fixture/settings.zip']) {
  test('invalid cleanup record cannot delete outside the upload directory / ' + path, async () => {
    const { api, input, calls, storage } = installers();
    storage.set('kano_f50_uploaded_package', path);
    await api.choose(); await input.onchange();
    assert.equal(calls.includes('rm -f ' + JSON.stringify(path)), false);
  });
}

for (const reuse of [true, false]) test('verified cache is offered only by the installation entry / reuse=' + reuse, async () => {
  let downloads = 0, prompts = 0;
  const { api, calls } = installers({
    runShellWithRoot: async script => {
      calls.push(script);
      return { success: true, content: script.includes('CACHE_CORE_VERSION=') ? 'CACHE_OK=1\nCACHE_CORE_VERSION=v1\nCACHE_BYTES=67000000' : '' };
    },
    window: { confirm: () => { prompts++; return reuse; } },
    downloadCoreArchive: async () => { downloads++; return { ok: true }; },
  });
  assert.equal(await api.network(), true);
  assert.equal(prompts, 1);
  assert.equal(downloads, reuse ? 0 : 1);
  assert.match(calls[1], /unzip -t/);
  assert.doesNotMatch(calls[1], /sha256sum/);
});

for (const entry of ['online', 'upload']) {
  for (const outcome of ['idle', 'active', 'retry_busy', 'transport_lost']) {
    test(`installation lease recovery / ${entry} / ${outcome}`, async () => {
      const op = { token: { id: 'fixture' }, leasePromise: Promise.resolve(false) };
      let attempts = 0, recoveries = 0, downloads = 0, uploads = 0;
      const { api, input } = installers({
        activeCriticalOperation: op,
        runShellWithRoot: async script => {
          if (script !== ':') return { success: true };
          if (++attempts > 1) assert.equal(op.leasePromise, null);
          return { success: attempts > 1 && outcome === 'idle', content: 'F50_OPERATION_BUSY', deviceCompleted: false };
        },
        buildF50EmergencyScript: (tag, requireIdle, releaseOnly, forUninstall) => {
          assert.equal(tag, ''); assert.equal(requireIdle, true); assert.equal(releaseOnly, true); assert.equal(forUninstall, false);
          return 'RECOVER_IDLE';
        },
        hostRunShellWithRoot: async script => {
          assert.equal(script, 'RECOVER_IDLE'); recoveries++;
          if (outcome === 'transport_lost') throw Error('transport_fixture_failure');
          return outcome === 'active' ? { success: false, content: 'F50_RECOVERY_STATE=active_task\nF50_RECOVERY_ELIGIBLE=0' }
            : { success: true, content: 'F50_LEASE_RELEASED=1' };
        },
        downloadCoreArchive: async () => { downloads++; return { ok: true }; },
        DOWNLOAD_ZIP: '/fixture/package.zip', DOWNLOAD_LOG: '/fixture/package.log', DOWNLOAD_SOURCE_FILE: '/fixture/package.source',
        uploadFileToDevice: async () => { uploads++; return '/fixture/uploads/upload.zip'; },
      });
      let action;
      if (entry === 'online') action = api.network();
      else { await api.choose(); action = input.onchange(); }
      if (outcome === 'transport_lost') {
        if (entry === 'online') await assert.rejects(action, { name: 'OperationCancelled' });
        else await action;
        assert.equal(op.uncertain, true);
      } else await action;
      assert.equal(recoveries, 1);
      assert.equal(attempts, ['idle', 'retry_busy'].includes(outcome) ? 2 : 1);
      assert.equal(downloads, entry === 'online' && outcome === 'idle' ? 1 : 0);
      assert.equal(uploads, entry === 'upload' && outcome === 'idle' ? 1 : 0);
      if (outcome === 'active') assert.match(api.diagnostic().details, /F50_RECOVERY_STATE=active_task/);
    });
  }
}

for (const cause of ['busy', 'upload_failed']) {
  test('chooseF50Package does not leave stale in-flight mark on ' + cause, async () => {
    const storage = new Map();
    const localStorage = { getItem: k => storage.get(k) ?? null, setItem: (k, v) => storage.set(k, v), removeItem: k => storage.delete(k) };
    const { api, input } = installers({
      localStorage,
      runShellWithRoot: async () => cause === 'busy'
        ? { success: false, content: 'F50_OPERATION_BUSY' }
        : { success: true },
      uploadFileToDevice: async () => { throw new Error('upload_aborted'); },
    });
    await api.choose();
    await input.onchange();
    assert.equal(storage.has('kano_f50_operation_inflight'), false);
  });
}
