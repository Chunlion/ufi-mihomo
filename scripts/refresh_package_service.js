'use strict';
// Maintenance helper: bring Scripts/Clash.Service inside tproxy-yq.zip back in sync
// with the text the installer emits. Only the regions the installer rewrites are
// touched (panel guard, preservation, TUN and DNS/IPv6 compatibility blocks); every other
// block stays byte identical. Idempotent.
//
//   tar -xOf tproxy-yq.zip Scripts/Clash.Service > /tmp/svc.service
//   node scripts/refresh_package_service.js /tmp/svc.service
//   python3 scripts/refresh_package_service.py /tmp/svc.service
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');
const { declarations } = require('../tests/tproxy/plugin_source');
const root = path.resolve(__dirname, '..');
const source = fs.readFileSync(path.join(root, '猫猫TProxy.js'), 'utf8');
if (!process.argv[2]) throw new Error('usage: node scripts/refresh_package_service.js <service file> [output]');
const input = process.argv[2];
const output = process.argv[3] || input;
const packaged = fs.readFileSync(input, 'utf8').replace(/\r\n/g, '\n');
const configApi = vm.runInNewContext(declarations(source, `
  F50_SERVICE_PATCH_VERSION f50ServicePatchMarker F50_SENSITIVE_KEYS F50_DEFAULT_SECRET
  F50_MIPS_MIN_VERSION F50_ROOT_FALLBACK F50_ZASHBOARD_UI_URL F50_PANEL_DIR_REL F50_PORTS
  F50_ORIGINAL_MANAGED_KEYS F50_ORIGINAL_DNS_KEYS CONTROLLED_TOP_KEYS CONTROLLED_DNS_KEYS
  CONTROLLED_TUN_KEYS F50_FORBIDDEN_TOP_KEYS F50_RESTORE_EXCLUDED_KEYS
  shellQuote buildF50LeaseFunctions buildF50ServiceLeaseGate buildF50RedactFunction
  buildF50OriginalConfigFunctions buildF50PanelConfigCheck buildF50ZashboardValidationFunction
  buildF50CurlLocator buildF50PanelHelpers buildF50TableProbe buildF50Ipv6DnsCompatFunctions buildF50Tun6CompatFunctions
`) + `
  ({
    functions: buildF50OriginalConfigFunctions, panelCheck: buildF50PanelConfigCheck,
    panelHelpers: buildF50PanelHelpers, dnsCompat: buildF50Ipv6DnsCompatFunctions, tunCompat: buildF50Tun6CompatFunctions,
  })
`);
const functions = configApi.functions();
function shellQuote(value) { return `'${value.replace(/'/g, `'"'"'`)}'`; }
// The panel guard check line, as inserted by the awk patch (shellQuote of the expression).
const guardLine = '  if "$yq" eval -e ' + shellQuote(configApi.panelCheck()) + ' "$cfg" >/dev/null 2>&1; then';
// The panel repair line: same text the awk patch prints, taken from the shell branch.
const expression = configApi.panelHelpers().match(/\| (\(select\(strenv\(F50_CONFIG_SOURCE\).*?= true\)\)\)\))' 8/);
if (!expression) throw new Error('panel repair expression not found');
const panelLine = '    ' + expression[1] + ' |';
const guardPattern = /^  if "\$yq" eval -e '.*' "\$cfg" >\/dev\/null 2>&1; then$/m;
if (!guardPattern.test(packaged)) throw new Error('packaged panel guard check line was not found');
if (!/^    \(select\(strenv\(F50_CONFIG_SOURCE\).*\n/m.test(packaged)) throw new Error('packaged panel repair line was not found');
let next = packaged.replace(guardPattern, guardLine)
  .replace(/^    \(select\(strenv\(F50_CONFIG_SOURCE\).*\n/m, panelLine + '\n');
const start = next.indexOf('# KANO_ORIGINAL_CONFIG_PRESERVATION=');
const end = next.indexOf('f50_check_mips_version() {', start);
if (start < 0 || end <= start) throw new Error('preservation block not found');
next = next.slice(0, start) + functions + next.slice(end);
const dnsPattern = /^f50_disable_unsupported_ipv6_dns_hijack\(\) \{[\s\S]*?^# KANO_IPV6_DNS_SPLIT=\d+$/m;
if (!dnsPattern.test(next)) throw new Error('packaged IPv6 compatibility block not found');
next = next.replace(dnsPattern, () => configApi.dnsCompat().replace(/^ +/gm, '').trimEnd());
const tunPattern = /^f50_check_mips_version\(\) \{[\s\S]*?^# KANO_TUN_IPV6_RETURN=\d+$/m;
if (!tunPattern.test(next)) throw new Error('packaged TUN compatibility block not found');
next = next.replace(tunPattern, () => configApi.tunCompat().trimEnd());
const save = 'f50_save_original_config "$action" || exit 1';
const fallback = 'f50_prepare_cached_providers "$action" || exit 1';
if (!next.includes('\n' + save + '\n')) throw new Error('original config save gate not found');
if (!next.includes('\n' + fallback + '\n')) next = next.replace('\n' + save + '\n', '\n' + save + '\n' + fallback + '\n');
fs.writeFileSync(output, next);
console.log(JSON.stringify({
  bytes: next.length, previous: packaged.length,
  guardLine, panelLine, marker: functions.match(/# KANO_ORIGINAL_CONFIG_PRESERVATION=\d+/)[0],
}, null, 2));
