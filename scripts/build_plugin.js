'use strict';

const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');

const sourceDir = path.resolve(__dirname, '../src/plugin');
const target = path.resolve(__dirname, '../猫猫TProxy.js');
const read = file => fs.readFileSync(path.join(sourceDir, file), 'utf8').replace(/\r\n/g, '\n');

function assemble() {
  // A file can have several non-adjacent positions in the original IIFE.
  const fragments = new Map();
  const loaded = new Set();
  const source = read('index.js').replace(/^ *\/\/ @include (.+)\n/gm, (_, ref) => {
    const [file] = ref.split('#');
    if (!loaded.has(file)) {
      const parts = read(file).split(/^\/\/ @part ([\w-]+)\n/gm);
      if (parts.length === 1) fragments.set(file, parts[0]);
      else if (parts[0]) throw new Error('Unassigned source before first @part in ' + file);
      for (let i = 1; i < parts.length; i += 2) {
        const key = file + '#' + parts[i];
        if (fragments.has(key)) throw new Error('Duplicate plugin part: ' + key);
        fragments.set(key, parts[i + 1]);
      }
      loaded.add(file);
    }
    const body = fragments.get(ref);
    if (!body) throw new Error('Missing or repeated plugin include: ' + ref);
    fragments.delete(ref);
    return body;
  });
  if (fragments.size) throw new Error('Unused plugin parts: ' + [...fragments.keys()].join(', '));
  if (source.includes('// @include ')) throw new Error('Unresolved plugin include');
  new vm.Script(source, { filename: target });
  return source;
}

function buildPlugin(check = false) {
  const source = assemble();
  const changed = !fs.existsSync(target) || !fs.readFileSync(target).equals(Buffer.from(source));
  if (changed && check) throw new Error('猫猫TProxy.js is stale. Run node scripts/build_plugin.js');
  if (changed) fs.writeFileSync(target, source);
  console.log('猫猫TProxy.js ' + Buffer.byteLength(source) + ' bytes ' + (changed ? 'built' : 'up to date'));
  return source;
}

if (require.main === module) buildPlugin(process.argv.includes('--check'));
module.exports = { buildPlugin };
