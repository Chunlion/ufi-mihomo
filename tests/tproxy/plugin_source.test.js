'use strict';

const assert = require('node:assert/strict');
const test = require('node:test');
const vm = require('node:vm');
const { declarations, assignment, profileCode } = require('./plugin_source');

test('VM selects declarations independently of comments, whitespace and unrelated statements', () => {
  const source = `
    // const value = 0;
    (() => {
      function result () { return \`value = \${value} }\`; }
      const unrelated = "function result() {}";
      throw new Error('plugin bootstrap must not run');
      const /* moved */ value = 42;
    })();
  `;
  const code = declarations(source, 'value result');
  assert.equal(vm.runInNewContext(code + 'result()'), 'value = 42 }');
  assert.doesNotMatch(code, /unrelated/);
});

test('VM extracts the complete handler even with nested braces and selector lookalikes', () => {
  const source = `
    get("#other").onclick = () => 0;
    get( "#save" ).onclick = () => { const object = { text: "}" }; return object.text; };
    throw new Error('unrelated initialization');
  `;
  const button = {};
  vm.runInNewContext(assignment(source, '#save.onclick'), { get: () => button });
  assert.equal(button.onclick(), '}');
});

test('VM reports missing or ambiguous symbols and missing profile sentinels', () => {
  assert.throws(() => declarations('// const x = 0;', 'x'), /Missing plugin statement: x/);
  assert.throws(() => declarations('{ let x; } { let x; }', 'x'), /Ambiguous plugin statement: x/);
  assert.throws(() => assignment('button.onclick = null;', 'other.onclick'), /Missing plugin statement: other.onclick/);
  assert.throws(() => profileCode('const F50_COMPAT_VERSION = 1;'), /Missing source section start sentinel: core_profile/);
});
