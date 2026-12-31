'use strict';

// Select complete statements, never text bounded by a neighbouring declaration.
// Keep the original text (including template literals) for the VM and its fixtures.
const acorn = require('acorn');
const { readSourceSection } = require('../../scripts/source_sections');
const cache = new Map();

function walk(node, visit) {
  if (!node || typeof node !== 'object') return;
  if (node.type && visit(node) === false) return;
  for (const child of Object.values(node)) walk(child, visit);
}

function index(source) {
  if (cache.has(source)) return cache.get(source);
  const names = new Map(), expressions = [], loops = [];
  function record(name, node) {
    if (!names.has(name)) names.set(name, []);
    names.get(name).push(node);
  }
  walk(acorn.parse(source, { ecmaVersion: 'latest' }), node => {
    if (node.type === 'FunctionDeclaration') record(node.id.name, node);
    if (node.type === 'VariableDeclaration') {
      for (const { id } of node.declarations) if (id.type === 'Identifier') record(id.name, node);
    }
    if (node.type === 'ExpressionStatement') expressions.push(node);
    if (node.type === 'ForOfStatement') loops.push(node);
  });
  const result = { names, expressions, loops, legacy: names.has('F50_ORIGINAL_TUN_KEYS') };
  cache.set(source, result);
  return result;
}

function unique(nodes, label) {
  if (!nodes?.length) throw new Error('Missing plugin statement: ' + label);
  if (nodes.length !== 1) throw new Error('Ambiguous plugin statement: ' + label);
  return nodes[0];
}

function render(source, nodes) {
  return [...new Set(nodes)].map(node => source.slice(node.start, node.end) + '\n').join('');
}

function declarations(source, names) {
  const bindings = index(source).names;
  return render(source, names.trim().split(/\s+/).map(name => unique(bindings.get(name), name)));
}

function target(node) {
  if (node.type === 'Identifier') return node.name;
  if (node.type === 'CallExpression' && node.callee.name === 'get') return node.arguments[0].value;
  if (node.type === 'MemberExpression') return target(node.object) + '.' + node.property.name;
}

function assignment(source, name) {
  const matches = index(source).expressions.filter(({ expression: expr }) =>
    expr.type === 'AssignmentExpression' && expr.operator === '=' && target(expr.left) === name);
  return render(source, [unique(matches, name)]);
}

function forEachUsing(source, name) {
  const matches = index(source).expressions.filter(({ expression: expr }) => {
    if (expr.type !== 'CallExpression' || expr.callee.property?.name !== 'forEach') return false;
    let used = false;
    walk(expr, node => { if (node.type === 'Identifier' && node.name === name) used = true; });
    return used;
  });
  return render(source, [unique(matches, name)]);
}

function profileInitializers(source) {
  const loops = index(source).loops;
  return render(source, ['PROFILE_DELTA', 'F50_FIXED_PROFILES'].map(name =>
    unique(loops.filter(node => node.right.arguments?.[0]?.name === name), name + ' initialization')));
}

// The historical comparison fixture predates section markers and controlled keys.
function profileCode(source) {
  if (!index(source).legacy) {
    return readSourceSection(source, 'core_profile') + declarations(source, 'F50_COMPAT_VERSION');
  }
  return declarations(source, `F50_ZASHBOARD_UI_URL F50_PORTS F50_MIPS_MIN_VERSION f50TunStack
    F50_DEFAULT_SECRET f50IsPlainObject f50DeepClone f50DeepMerge PROFILE_BASE PROFILE_DELTA
    F50_FIXED_PROFILES F50_COMPAT_VERSION`) + profileInitializers(source);
}

function controlledCode(source) {
  return declarations(source, 'F50_ORIGINAL_MANAGED_KEYS F50_ORIGINAL_DNS_KEYS') +
    declarations(source, index(source).legacy ? 'F50_ORIGINAL_TUN_KEYS' :
      `CONTROLLED_TOP_KEYS CONTROLLED_DNS_KEYS CONTROLLED_TUN_KEYS F50_FORBIDDEN_TOP_KEYS
       F50_RESTORE_EXCLUDED_KEYS buildF50ConfigTxRecoverLoop`);
}

function serviceCode(source) {
  const { legacy } = index(source);
  return profileCode(source) + controlledCode(source)
    + declarations(source, `buildF50EmergencyScript buildF50RecoveryEligibilityFunctions buildF50LeaseFunctions
        buildF50ServiceLeaseGate buildF50ConfigTransactionFunctions f50AssertSafeJsonNumbers f50HealthLayers
        F50_TRUSTED_SERVICE_HASHES buildF50RedactFunction buildF50PanelConfigCheck F50_HTTP_CONTROLLER_PATCHES
        buildF50HttpSubscriptionPatchScript buildF50OriginalConfigFunctions buildF50CurlLocator
        buildF50ServiceCurlPatchScript buildF50OriginalServicePatchScript ensureOriginalSubscriptionService`)
    + (legacy ? '' : declarations(source, 'buildF50GistFence buildF50YamlCommitBody F50_HTTP_CONTROLLER_PATCHED_HASH'));
}

function maintenanceCode(source) {
  return declarations(source, `buildF50ZashboardValidationFunction buildF50MaintenanceFunctions buildF50ShellBase
    buildF50ProcessHelpers buildF50NetworkHelpers buildF50NetworkCompatHelpers buildF50Tun6CompatFunctions
    buildF50Ipv6DnsCompatFunctions buildF50InspectHelpers buildF50CleanupHelpers buildF50ArtifactHelpers
    buildF50InstallHelpers buildF50RemovalHelpers buildF50FinalProbeHelpers buildF50PanelHelpers buildF50StartHelpers`)
    + (index(source).legacy ? '' : declarations(source, 'buildF50TableProbe buildF50NatProbe'));
}

function shellCode(source) {
  // The installation fixtures override these two commands in the VM.
  return declarations(source, 'rotateClashLogCmd dataSpaceGuardCmd').replace(/^const\b/gm, 'let')
    + declarations(source, `buildF50StartScript f50UninstallVerdict
    performF50Uninstall f50Command f50PackageInput buildF50InspectScript buildF50InstallScript`)
    + maintenanceCode(source)
    + (index(source).legacy ? '' : declarations(source, 'recoverF50IdleLease'));
}

function providerCode(source) {
  return declarations(source, `providerNameFor subscriptionPreferences loadSubscriptionPreferences
    readExistingSubscriptionNodes isManagedProviderEntry normalizeSubUrl normalizeStoredSubSourceList
    enabledSubSources normalizeSubSourceList buildSubUrlsFileText providerNamesForTemplate parseStoredSubSourcesFromText`);
}

function yamlCode(source) {
  return declarations(source, `yamlScalar yamlKey isPlainYamlObject TEMPLATE_ARRAY_KEYS TEMPLATE_MAPPING_KEYS
    assertTemplateShapeForWrite dumpYamlValue dumpConfigYaml YAML_BRIDGE_VERSION YAML_BRIDGE_MAX_BYTES
    GENERATED_TEMPLATE_MARKER cloneJsonValue assertYamlRootMap utf8ByteLength`);
}

function yamlReaderCode(source) {
  return declarations(source, 'yqExecutableCheckCmd yqMergeAnchorFlag yqMergeAnchorFlagCmd readYamlObject');
}

function managedCode(source) {
  return declarations(source, `buildManagedProxyProviders buildManagedRuleProviders buildManagedFallbackRules
    applyManagedDashboardFields applyRequiredF50Fields normalizeManagedProxyGroups MANAGED_RULE_SET_PATTERN
    removeLegacyManagedRulePrefix applyManagedRules validateManagedConfigObject normalizeManagedTemplateObject`);
}

// Embedded shell functions close at the same indentation as their declaration.
function shellFunction(text, name) {
  const pattern = new RegExp('^([ \\t]*)' + name + '\\(\\)\\s*\\{[\\s\\S]*?^\\1\\}', 'gm');
  return unique(text.match(pattern), name);
}

module.exports = {
  declarations, assignment, forEachUsing, profileInitializers, profileCode, controlledCode, serviceCode, maintenanceCode,
  shellCode, providerCode, yamlCode, yamlReaderCode, managedCode, shellFunction,
};
