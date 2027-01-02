'use strict';

const assert = require('node:assert/strict');
const { execFileSync, spawnSync } = require('node:child_process');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const test = require('node:test');
const { declarations } = require('./plugin_source');

const root = path.resolve(__dirname, '../..');
const unpack = name => execFileSync('tar', ['-xOf', path.join(root, 'tproxy-yq.zip'), name]);

test('component builders select declarations after module and arrow reordering', t => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'f50-build-'));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  for (const file of ['src/plugin', 'gist-sync/plugin-gist.js', 'gist-sync/ui-gist.js', 'gist-sync/Clash.GistSync',
    'scripts/build_plugin.js', 'scripts/source_sections.js', 'scripts/sync_gist_plugin.js',
    'scripts/refresh_package_service.js', 'tests/tproxy/plugin_source.js']) {
    fs.cpSync(path.join(root, file), path.join(dir, file), { recursive: true });
  }
  fs.mkdirSync(path.join(dir, 'gist-sync/native'));
  fs.writeFileSync(path.join(dir, 'service.in'), unpack('Scripts/Clash.Service'));
  const build = () => {
    const options = { cwd: dir, env: { ...process.env, NODE_PATH: path.join(root, 'node_modules') } };
    execFileSync(process.execPath, ['scripts/sync_gist_plugin.js'], options);
    execFileSync(process.execPath, ['scripts/refresh_package_service.js', 'service.in', 'service.out'], options);
    return ['build/gist-sync/clash/Scripts/Clash.ConfigCommit', 'gist-sync/native/profiles.json', 'service.out']
      .map(file => fs.readFileSync(path.join(dir, file)));
  };
  const baseline = build();
  const index = path.join(dir, 'src/plugin/index.js');
  const source = fs.readFileSync(index, 'utf8');
  const moved = source.replace(/@include shell\/(tun6|ipv6-dns)\.js/g,
    (_, name) => '@include shell/' + (name === 'tun6' ? 'ipv6-dns' : 'tun6') + '.js');
  assert.notEqual(moved, source);
  fs.writeFileSync(index, moved);
  for (const [file, name] of [['shell/boot.js', 'prepareYqRuntimeCmd'], ['core/yaml.js', 'yqExecutableCheckCmd']]) {
    const target = path.join(dir, 'src/plugin', file);
    const code = fs.readFileSync(target, 'utf8').replace(/\r\n/g, '\n');
    const statement = declarations(code, name).trimEnd();
    assert.ok(code.includes(statement));
    fs.writeFileSync(target, code.replace(statement, '') + '\n' + statement + '\n');
  }
  const reordered = build();
  for (const [i, label] of ['ConfigCommit', 'profiles', 'Service'].entries()) {
    assert.ok(reordered[i].equals(baseline[i]), label + ' changed after reordering');
  }
});

test('packaged helper resolves its sibling by absolute path, relative path and bare PATH name', t => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'f50 path '));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  const tools = path.join(dir, 'my tools');
  fs.mkdirSync(tools);
  const entry = path.join(tools, 'kano-f50-helper');
  fs.writeFileSync(entry, unpack('Tools/kano-f50-helper'), { mode: 0o755 });
  const binary = path.join(tools, 'kano-gist-sync');
  fs.copyFileSync(path.join(root, 'build/gist-sync/bin/kano-gist-sync-linux-amd64'), binary);
  fs.chmodSync(binary, 0o755);
  const env = { ...process.env, PATH: tools + path.delimiter + process.env.PATH };
  // Sourcing via PATH keeps $0 bare even when the host shell normally expands it.
  for (const args of [[entry], [path.relative(dir, entry)], ['-c', '. "$0"', 'kano-f50-helper']]) {
    const result = spawnSync('sh', [...args, 'version'], { cwd: dir, env, encoding: 'utf8' });
    assert.equal(result.status, 0, result.stderr);
    assert.ok(JSON.parse(result.stdout).commands.includes('convert-subscription'));
  }
});

test('assembled plugin evaluates its outer IIFE without TDZ or module-order ReferenceError', () => {
  const vm = require('node:vm');
  const source = fs.readFileSync(path.join(root, '猫猫TProxy.js'), 'utf8');
  const noopEl = () => ({
    style: {}, dataset: {}, classList: { add() {}, remove() {}, toggle() {} },
    addEventListener() {}, appendChild() {}, querySelector: () => null, querySelectorAll: () => [],
    remove() {}, setAttribute() {},
  });
  const ctx = {
    console, setTimeout: () => 1, clearTimeout() {}, setInterval: () => 1, clearInterval() {},
    localStorage: { getItem: () => null, setItem() {}, removeItem() {} },
    sessionStorage: { getItem: () => null, setItem() {}, removeItem() {} },
    window: { location: { hostname: '192.168.0.1', origin: 'http://192.168.0.1:2333', protocol: 'http:' }, addEventListener() {}, removeEventListener() {}, open() { return { location: { replace() {} }, close() {} }; } },
    document: { createElement: noopEl, querySelector: () => null, querySelectorAll: () => [], body: noopEl(), head: noopEl(), addEventListener() {}, hidden: false },
    location: { hostname: '192.168.0.1', origin: 'http://192.168.0.1:2333', protocol: 'http:' },
    navigator: { userAgent: 'test', clipboard: { writeText: async () => {} } },
    createToast() {}, runShellWithRoot: async () => ({ success: true, content: '' }),
    URL, URLSearchParams, AbortController, Blob, FileReader: function () {},
    fetch: async () => ({ ok: true, status: 200, text: async () => '{}' }),
  };
  ctx.globalThis = ctx;
  ctx.window.document = ctx.document;
  vm.runInNewContext(source, ctx, { filename: '猫猫TProxy.js' });
});
