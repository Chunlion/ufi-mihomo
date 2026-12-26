'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const vm = require('node:vm');
const { spawnSync } = require('node:child_process');
const root = path.resolve(__dirname, '../..');
const source = fs.readFileSync(path.join(root, '猫猫TProxy.js'), 'utf8').replace(/\r\n/g, '\n');
const quote = value => `'${value.replace(/\\/g, '/').replace(/'/g, `'"'"'`)}'`;
const helpers = vm.runInNewContext(source.slice(source.indexOf('function buildF50Ipv6DnsCompatFunctions()'), source.indexOf('function buildF50InspectHelpers()')) + '\nbuildF50Ipv6DnsCompatFunctions()', { F50_ROOT_FALLBACK: source.match(/const F50_ROOT_FALLBACK = '([^']+)';/)[1] });
function fixture({ mode = 'tproxy', capability = 'missing', backendRc = 0, restoreRc = 0, missingRule = false, privateRoute = false, pending = false } = {}) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'f50-dns6-'));
  const bin = path.join(dir, 'bin');
  fs.mkdirSync(bin);
  fs.mkdirSync(path.join(dir, 'Policy'));
  const options = `traffic_mode=${mode}\nipv6=on\ndns_hijack=on\ndns_port=1053\nprivate_route_enabled=${privateRoute ? 'on' : 'off'}\nprivate_route_cidrs=192.168.11.0/24 fd00::/64\n`;
  fs.writeFileSync(path.join(dir, 'Policy/options.conf'), pending ? options.replace('dns_hijack=on', 'dns_hijack=off') : options);
  if (pending) fs.writeFileSync(path.join(dir, 'Policy/options.conf.ipv6_dns'), options);
  fs.writeFileSync(path.join(dir, 'Policy/device_bypass.txt'), '192.168.0.248\r\n192.168.1.0/24\r\n00:11:22:33:44:55\r\nfd00::1\r\n');
  function executable(name, code) { const file = path.join(bin, name); fs.writeFileSync(file, '#!/bin/sh\n' + code); fs.chmodSync(file, 0o755); }
  executable('ip6tables', capability === 'available' ? 'exit 0\n' : `echo '${capability === 'missing' ? 'Table does not exist' : 'xtables lock is busy'}' >&2\nexit 3\n`);
  executable('backend', `grep '^dns_hijack=' "$CLASH_ROOT/Policy/options.conf" > "$CLASH_ROOT/observed"\nexit ${backendRc}\n`);
  executable('iptables', `case "$*" in
    '-w 5 -t mangle -S PREROUTING') echo '-A PREROUTING -i br0 -j KANO_F50_PRE';;
    '-w 5 -t nat -S') echo '-A PREROUTING -i br0 -p udp --dport 53 -j KANO_F50_DNS -m comment --comment f50';;
    '-w 5 -t nat -C '*) exit ${missingRule ? 1 : 0};;
    *) exit 9;;
  esac\n`);
  executable('iptables-restore', `cat > "$CLASH_ROOT/plan"\nexit ${restoreRc}\n`);
  const invoke = (action, ready = true) => spawnSync('sh', ['-s'], { encoding: 'utf8', input: `${helpers}\nexport CLASH_ROOT=${quote(dir)} PATH=${quote(bin)}:"$PATH"\nbinary=${quote(path.join(bin, 'backend'))}\nf50_dns_ready() { return ${ready ? 0 : 1}; }\nf50_run_controller ${action}\n`, timeout: 10000 });
  return { dir, options, invoke, read: name => fs.readFileSync(path.join(dir, name), 'utf8'), close: () => fs.rmSync(dir, { recursive: true, force: true }) };
}
test('DNS waits for both protocols and retains the user setting for automatic retry', () => {
  for (const capability of ['missing', 'available']) {
    const f = fixture({ capability });
    try {
      const first = f.invoke('start', false);
      assert.equal(first.status, 0, first.stderr);
      assert.match(first.stdout, /F50_WARNING=dns_hijack_pending/);
      assert.equal(f.read('observed').trim(), 'dns_hijack=off');
      assert.equal(f.read('Policy/options.conf'), f.options);
      assert.equal(fs.existsSync(path.join(f.dir, 'plan')), false);
      const next = f.invoke('policy apply');
      assert.equal(next.status, 0, next.stderr);
      assert.equal(fs.existsSync(path.join(f.dir, 'Policy/.dns-pending')), false);
      if (capability === 'available') assert.equal(f.read('observed').trim(), 'dns_hijack=on');
      else assert.match(f.read('plan'), /-p tcp --dport 53 -j REDIRECT --to-ports 1053/);
    } finally { f.close(); }
  }
});

function runDnsShell(body) {
  const result = spawnSync('sh',['-s'], { input:helpers + '\n' + body, encoding:'utf8', timeout:12000 });
  assert.equal(result.status, 0, result.stdout + result.stderr);
  return result.stdout.trim();
}

test('DNS checks wire IDs, TCP framing, REFUSED, timeout and UDP truncation', () => {
  const output = runDnsShell(String.raw`
timeout() { shift; "$@"; }
nc() {
  request=$(od -An -tx1 | tr -d ' \n')
  if [ "$1" != -u ]; then
    case "$request" in 001f*) request=$(echo "$request" | cut -c5-);; *) return 1;; esac
    printf '\000\057'
  fi
  [ "$request" = 4635010000010000000000000377777705626169647503636f6d0000010001 ] || return 1
  case "$answer" in
    timeout) return 1 ;;
    refused) printf '\106\065\201\205' ;;
    truncated) printf '\106\065\203\200' ;;
    bad) printf '\106\066\201\200' ;;
    *) printf '\106\065\201\200' ;;
  esac
  printf '\000\001\000\001\000\000\000\000\003www\005baidu\003com\000\000\001\000\001\300\014\000\001\000\001\000\000\000\020\000\004\001\002\003\004'
}
f50_dns_query udp 1053
f50_dns_query tcp 1053
answer=refused; f50_dns_query tcp 1053
answer=bad; f50_dns_query udp 1053
answer=truncated; f50_dns_query udp 1053
answer=timeout; f50_dns_query udp 1053
`);
  assert.equal(output, 'ok\nok\nrcode_5\ninvalid\ntruncated\nno_reply');
});

test('DNS socket ownership covers IPv6 wildcard sockets, foreign processes and one protocol missing', () => {
  const f = fixture();
  try {
    fs.mkdirSync(path.join(f.dir, 'net'));
    const output = runDnsShell(`
F50_PROC=${quote(f.dir)}
ls() { echo 'a socket:[45]'; echo 'b socket:[46]'; }
echo '0: 00000000:041D 0 07 a b c d e 45' > "$F50_PROC/net/udp"
: > "$F50_PROC/net/tcp"
f50_dns_sockets 123 1053
echo '1: 00000000000000000000000000000000:041D 0 0A a b c d e 46' > "$F50_PROC/net/tcp6"
f50_dns_sockets 123 1053
echo '2: 00000000:041D 0 0A a b c d e 47' > "$F50_PROC/net/tcp"
f50_dns_sockets 123 1053
`);
    assert.equal(output, 'missing\nready\nconflict');
  } finally { f.close(); }
});

test('DNS rule audit detects a missing TCP jump and warns on an earlier redirect without changing rules', () => {
  const output = runDnsShell(`
iptables() {
  [ "$*" = '-w 1 -t nat -S' ] || return 1
  if [ "$scenario" = early ]; then echo '-A PREROUTING -p tcp --dport 53 -j REDIRECT --to-ports 5555'; fi
  echo '-A PREROUTING -i br0 -p udp --dport 53 -j KANO_F50_DNS'
  if [ "$scenario" != lost ]; then echo '-A PREROUTING -i br0 -p tcp --dport 53 -j KANO_F50_DNS'; fi
  echo '-A KANO_F50_DNS -s 192.0.2.1 -p tcp --dport 53 -j ACCEPT'
  for proto in udp tcp; do echo "-A KANO_F50_DNS -p $proto --dport 53 -j REDIRECT --to-ports 1053"; done
}
f50_dns_rules_state 1053
scenario=lost; f50_dns_rules_state 1053
scenario=early; f50_dns_rules_state 1053
`);
  assert.equal(output, 'ready\npartial\norder');
});

test('one watcher debounces WAN changes, limits restarts and rechecks the owner and stop latch under lease', () => {
  const f = fixture();
  try {
    const out = runDnsShell(`
CLASH_ROOT=${quote(f.dir)}
echo 123 > "$CLASH_ROOT/Policy/.ipv6-watch"
f50_boot_network() { echo "$link"; }
f50_watch_reason() { echo "$reason"; }
sh() { echo "$2"; }
date() { echo "$clock"; }
retry_after=0; reset_at=0; restarts=0; last_fault=
reason=core; clock=100; link=
f50_watch_tick
link='wan 4 a'; f50_watch_tick
link='wan 4 b'; f50_watch_tick
for clock in 101 102 103 240 241 400 401 560 561; do f50_watch_tick; done
f50_watch_repair watch-repair 456 core && exit 1
reason=dns; f50_watch_repair watch-repair 123 core && exit 2
f50_dns_ready() { return 1; }
f50_watch_repair watch-repair 123 dns && exit 3
reason=policy; f50_watch_repair watch-repair 123 policy || exit 4
touch "$CLASH_ROOT/Policy/stopped"
if f50_watch_repair watch-repair 123 policy; then exit 5; fi
`);
    assert.equal(out, 'watch-repair\nwatch-repair\nwatch-repair\npolicy');
  } finally { f.close(); }
});

test('IPv6 rule deletion triggers a three-second recheck with shared cooldown', () => {
  const f = fixture();
  try {
    const watch = helpers.slice(helpers.indexOf('if [ "$1" = watch-ipv6 ]'), helpers.indexOf('f50_retry_boot_service() ('));
    for (const scenario of ['persistent', 'transient', 'wan_change']) {
      const output = runDnsShell(`
CLASH_ROOT=${quote(f.dir)}
set -- watch-ipv6
scenario=${scenario}
f50_watch_owner() { [ -z "$started" ] || return 1; started=1; }
f50_watch_check() { phase=deleted; }
f50_boot_network() { echo "wan 6 rmnet$network"; }
f50_watch_reason() { if [ "$phase" = deleted ]; then echo ipv6-policy; fi; }
date() { echo 100; }
sleep() {
  if [ "$1" = 3 ] && [ "$phase" = deleted ]; then
    echo recheck
    if [ "$scenario" = transient ]; then phase=restored; fi
    if [ "$scenario" = wan_change ]; then network=1; fi
  fi
}
sh() { echo "$2 $4"; }
timeout() {
  [ "$*" = '45 ip -6 monitor address rule' ] || exit 1
  echo 'Deleted 1776: from all iif lo lookup 17667'
  if [ "$scenario" = persistent ]; then echo 'Deleted 1777: from all fwmark 0x10000000/0x10000000 lookup 17666'; fi
}
${watch}
`);
      assert.equal(output, scenario === 'persistent' ? 'recheck\nwatch-repair ipv6-policy' : 'recheck');
    }
  } finally { f.close(); }
});

test('watch detects IPv6-only policy and DNS failures without treating absent NAT or WAN as a fault', () => {
  const f = fixture();
  try {
    const result = runDnsShell(`
CLASH_ROOT=${quote(f.dir)}
opt="$CLASH_ROOT/Policy/options.conf"
f50_core_pid() { echo 123; }
f50_dns_sockets() { echo ready; }
f50_boot_network() { printf '%s\\n' "$wan"; }
wan='wan 4 rmnet0\nwan 6 rmnet0 fe80::1'
iptables() {
  case "$*" in
    *mangle*) echo '-A PREROUTING -i br0 -j KANO_F50_PRE';;
    *nat*) printf '%s\\n' '-A PREROUTING -p udp --dport 53 -j KANO_F50_DNS' '-A PREROUTING -p tcp --dport 53 -j KANO_F50_DNS' '-A KANO_F50_DNS -p udp --dport 53 -j REDIRECT --to-ports 1053' '-A KANO_F50_DNS -p tcp --dport 53 -j REDIRECT --to-ports 1053';;
  esac
}
ip6tables() {
  echo probe >> "$CLASH_ROOT/v6-probes"
  case "$*" in
    *mangle*) [ "$fault" != unreadable ] || return 1; [ "$fault" = jump ] || echo '-A PREROUTING -i br0 -j KANO_F50_PRE';;
    *nat*) case "$nat" in missing|unreadable) echo 'Table does not exist' >&2; return 1;; partial) echo '-A PREROUTING -p udp --dport 53 -j KANO_F50_DNS';; absent) :;; *) iptables "$@";; esac;;
  esac
}
ip() {
  case "$*" in
    '-6 rule show')
      iif=lo
      if grep -qx 'traffic_mode=tun' "$opt"; then iif=KanoTun; fi
      case "$fault" in
        missing_return_rule) :;;
        wrong_table) echo "1776: from all iif $iif lookup 17666";;
        wrong_interface) echo '1776: from all iif br0 lookup 17667';;
        detached) echo "1776: from all iif $iif [detached] lookup 17667";;
        *) printf '1776:\\tfrom all iif %s lookup 17667 proto static\\n' "$iif";;
      esac
      case "$fault" in
        mark) :;;
        rule_read) return 1;;
        space) echo '1777: from all fwmark 0x10000000/0x10000000 lookup 17666';;
        decimal) printf '1777:\\tfrom all fwmark 268435456/268435456 lookup 17666 proto static\\n';;
        wrong_mark) printf '1777:\\tfrom all fwmark 0x10000000/0x20000000 lookup 17666\\n';;
        *) printf '1777:\\tfrom all fwmark 0x10000000/0x10000000 lookup 17666\\n';;
      esac;;
    '-6 route show table all')
      [ "$fault" != route_read ] || return 1
      if [ "$fault" != route ]; then
        if grep -qx 'traffic_mode=tun' "$opt"; then
          echo 'default dev KanoTun table 17666 proto 242'
          case "$fault" in
            return|no_prefix) :;;
            stale) echo 'fdfe:dcba:9999::/126 dev KanoTun table 17667 proto 242';;
            *) echo 'fdfe:dcba:9876::/126 dev KanoTun table 17667 proto 242';;
          esac
          [ "$fault" != multi_ready ] || echo 'fd00:2::/126 dev KanoTun table 17667 proto 242'
        else echo 'local default dev lo table 17666 proto 242 metric 1024'; fi
      fi;;
    '-6 -o addr show scope global')
      case "$fault" in
        addr_read) return 1;;
        no_prefix) :;;
        *) echo '12: KanoTun inet6 fdfe:dcba:9876::1/126 scope global';;
      esac
      case "$fault" in multi_*) echo '12: KanoTun inet6 fd00:2::1/126 scope global';; esac;;
    '-6 route show table 17667 exact fdfe:dcba:9876::1/126')
      case "$fault" in
        exact_read) return 1;;
        stale) :;;
        *) echo 'fdfe:dcba:9876::/126 dev KanoTun proto 242';;
      esac;;
    '-6 route show table 17667 exact fd00:2::1/126')
      case "$fault" in
        multi_read) return 1;;
        multi_ready) echo 'fd00:2::/126 dev KanoTun proto 242';;
      esac;;
    *) return 1;;
  esac
}
check() { observed=$(f50_watch_reason "$wan"); [ "$observed" = "$1" ] || { echo "expected $1, got $observed"; exit 1; }; }
nat=missing; fault=none; check ''
for fault in jump mark wrong_mark route missing_return_rule wrong_table wrong_interface; do check ipv6-policy; done
for fault in unreadable route_read rule_read space decimal; do check ''; done
fault=none; nat=unreadable; check ''
nat=absent; check ipv6-dns
nat=partial; check ipv6-dns
nat=healthy; check ''
# No IPv6 uplink and IPv6 disabled both avoid even probing ip6tables.
rm -f "$CLASH_ROOT/v6-probes"; wan='wan 4 rmnet0'; fault=jump; check ''; [ ! -e "$CLASH_ROOT/v6-probes" ] || exit 2
wan='wan 6 rmnet0 fe80::1'; sed -i 's/ipv6=on/ipv6=off/' "$opt"; check ''; [ ! -e "$CLASH_ROOT/v6-probes" ] || exit 3
sed -i 's/ipv6=off/ipv6=on/;s/traffic_mode=tproxy/traffic_mode=tun/' "$opt"
printf 'tun_stack=system\\n' >> "$opt"
for stack in system mixed; do
  sed -i "s/^tun_stack=.*/tun_stack=$stack/" "$opt"
  for fault in none multi_ready addr_read exact_read multi_read no_prefix; do check ''; done
  for fault in route return stale multi_missing missing_return_rule wrong_table wrong_interface detached; do check ipv6-policy; done
done
fault=return
sed -i 's/tun_stack=mixed/tun_stack=mips/' "$opt"; check ''
# Repair rechecks the owner and live fault; both IPv6 fault types apply policy, never restart.
echo 123 > "$CLASH_ROOT/Policy/.ipv6-watch"
f50_watch_reason() { echo "$reason"; }
f50_dns_ready() { return 0; }
sh() { [ "$2:$3" = policy:apply ] || exit 9; echo "$2:$3"; }
reason=ipv6-policy; f50_watch_repair watch-repair 123 ipv6-policy || exit 4
reason=ipv6-dns; f50_watch_repair watch-repair 123 ipv6-dns || exit 5
if f50_watch_repair watch-repair 456 ipv6-dns || f50_watch_repair watch-repair 123 ipv6-policy; then exit 6; fi
touch "$CLASH_ROOT/Policy/stopped"; if f50_watch_repair watch-repair 123 ipv6-dns; then exit 7; fi
`);
    assert.equal(result, 'policy:apply\npolicy:apply');
  } finally { f.close(); }
});

test('IPv6 suffix reconciliation ignores reordered prefixes and rotated addresses in the same /64', () => {
  const f = fixture();
  try {
    fs.writeFileSync(path.join(f.dir,'Policy/ipv6_bypass_suffixes.txt'), '::248\n::249\n');
    const out = runDnsShell(`
CLASH_ROOT=${quote(f.dir)}
f50_ipv6_lan_addresses() { printf '%s\\n' "$prefixes"; }
prefixes='2001:db8:2::1\n2001:db8:1::1\n2001:db8:2::2'
f50_expand_ipv6_bypass_suffixes "$CLASH_ROOT" || exit 1
cp "$CLASH_ROOT/Policy/device_bypass.txt" "$CLASH_ROOT/before"
prefixes='2001:db8:1::999\n2001:db8:2::4'
f50_expand_ipv6_bypass_suffixes "$CLASH_ROOT" check || exit 2
cmp "$CLASH_ROOT/before" "$CLASH_ROOT/Policy/device_bypass.txt" || exit 3
# A real new prefix persists through debounce despite IID changes.
f50_watch_current() { return 0; }
prefixes='2001:db8:3::1\n2001:db8:2::4'
sleep() { prefixes='2001:db8:2::5\n2001:db8:3::999'; }
sh() { [ "$2:$3" = policy:apply ] || return 1; echo apply; f50_expand_ipv6_bypass_suffixes "$CLASH_ROOT"; }
f50_watch_check || exit 4
f50_watch_check || exit 5
`);
    assert.equal(out, 'F50_IPV6_SUFFIX_SYNCED=1\napply\nF50_IPV6_SUFFIX_SYNCED=1');
    assert.match(f.read('Policy/device_bypass.txt'), /^2001:db8:3::248 # kano-v6-suffix$/m);
    assert.doesNotMatch(f.read('Policy/device_bypass.txt'), /2001:db8:1::248/);
  } finally { f.close(); }
});

test('missing IPv6 NAT retains the saved flag and applies only owned IPv4 DNS rules', () => {
  const f = fixture();
  try {
    const result = f.invoke('start');
    assert.equal(result.status, 0, result.stderr);
    assert.equal(f.read('observed').trim(), 'dns_hijack=off');
    assert.equal(f.read('Policy/options.conf'), f.options);
    const plan = f.read('plan');
    assert.match(plan, /^\*nat\n:KANO_F50_DNS/m);
    assert.match(plan, /-s 192\.168\.0\.248.*ACCEPT/);
    assert.match(plan, /--mac-source 00:11:22:33:44:55/);
    assert.match(plan, /-s 192\.168\.1\.0\/24/);
    assert.doesNotMatch(plan, /fd00|flush|\*-mangle/);
    assert.match(plan, /-D PREROUTING.*KANO_F50_DNS -m comment --comment f50/);
    assert.match(result.stdout, /F50_IPV4_DNS_VERIFIED=1/);
    assert.equal(fs.existsSync(path.join(f.dir, 'Policy/options.conf.ipv6_dns')), false);
  } finally { f.close(); }
});
test('TUN keeps private-target DNS exemptions and pauses the device bypass list', () => {
  const f = fixture({ mode: 'tun', privateRoute: true });
  try {
    const result = f.invoke('policy apply');
    assert.equal(result.status, 0, result.stderr);
    assert.match(f.read('plan'), /-d 192\.168\.11\.0\/24 -j ACCEPT/);
    assert.doesNotMatch(f.read('plan'), /-s 192\.168\.0\.248|fd00/);
  } finally { f.close(); }
});

for (const address of ['192.168.0.1 -j ACCEPT', '256.1.2.3', '1.2.3.4/33', '1.2.3.4/24/0', '1.2.3.4\t-j\tACCEPT']) {
  for (const mode of ['tproxy', 'tun']) test(`DNS rejects malformed ${mode} address before restore / ${address}`, () => {
    const f = fixture({ mode, privateRoute: true });
    try {
      if (mode === 'tproxy') fs.writeFileSync(path.join(f.dir, 'Policy/device_bypass.txt'), address + '\n');
      else fs.writeFileSync(path.join(f.dir, 'Policy/options.conf'), f.options.replace('192.168.11.0/24 fd00::/64', address));
      const before = f.read('Policy/options.conf'), result = f.invoke('start');
      assert.notEqual(result.status, 0);
      assert.match(result.stdout, /F50_ERROR=invalid_dns_/);
      assert.equal(fs.existsSync(path.join(f.dir, 'plan')), false);
      assert.equal(f.read('Policy/options.conf'), before);
    } finally { f.close(); }
  });
}
for (const capability of ['available', 'transient']) test(`${capability} IPv6 NAT follows the existing controller path`, () => {
  const f = fixture({ capability });
  try {
    assert.equal(f.invoke('start').status, 0);
    assert.equal(f.read('observed').trim(), 'dns_hijack=on');
    assert.equal(fs.existsSync(path.join(f.dir, 'plan')), false);
  } finally { f.close(); }
});
for (const spec of [{ backendRc: 23 }, { restoreRc: 7 }, { missingRule: true }]) test(`failure restores preferences and is reported: ${JSON.stringify(spec)}`, () => {
  const f = fixture(spec);
  try {
    const result = f.invoke('start');
    assert.notEqual(result.status, 0);
    if (spec.backendRc) assert.equal(result.status, spec.backendRc);
    assert.equal(f.read('Policy/options.conf'), f.options);
    assert.equal(fs.existsSync(path.join(f.dir, 'Policy/options.conf.ipv6_dns')), false);
  } finally { f.close(); }
});
test('boot recovers an interrupted options transaction before invoking the controller', () => {
  const f = fixture({ pending: true });
  try { assert.equal(f.invoke('boot').status, 0); assert.equal(f.read('Policy/options.conf'), f.options); }
  finally { f.close(); }
});
test('policy verification checks IPv4 rules without rebuilding them', () => {
  const f = fixture();
  try { assert.equal(f.invoke('policy verify').status, 0); assert.equal(fs.existsSync(path.join(f.dir, 'plan')), false); }
  finally { f.close(); }
});
test('the settings probe preserves the requested DNS preference', async () => {
  const toasts = [];
  const normalize = vm.runInNewContext(source.slice(source.indexOf('async function normalizeIpv6DnsCapability('), source.indexOf('const policyTransactionFiles')) + '\nnormalizeIpv6DnsCapability', { buildF50NatProbe: () => 'probe', runShellWithRoot: async () => ({ success: true, content: 'F50_IPV6_NAT=0' }), createToast: (text, color) => toasts.push([text, color]) });
  const state = { options: { ipv6: 'on', dns_hijack: 'on' } };
  await normalize(state);
  // 探测只提示不修改：DNS 偏好必须原样保留，并弹一次说明。
  assert.equal(state.options.dns_hijack, 'on');
  assert.equal(toasts.length, 1);
});
const tunHelpers = vm.runInNewContext(source.match(/const F50_MIPS_MIN_VERSION = '[^']+';/)[0] + '\n' + source.match(/const F50_ROOT_FALLBACK = '[^']+';/)[0] + '\n' + source.slice(source.indexOf('function buildF50Tun6CompatFunctions()'), source.indexOf('function buildF50Ipv6DnsCompatFunctions()')) + '\nbuildF50Tun6CompatFunctions()');
function tunFixture(coreRc = 0, version = 'Mihomo Meta v1.19.32 android arm64', stack = 'auto') {
  const f = fixture({ mode: 'tun' });
  fs.mkdirSync(path.join(f.dir, 'Proxy'));
  fs.mkdirSync(path.join(f.dir, 'Tools'));
  fs.appendFileSync(path.join(f.dir, 'Policy/options.conf'), `tun_stack=${stack}\n`);
  fs.writeFileSync(path.join(f.dir, 'Proxy/config.yaml'), 'stack: mixed\n');
  fs.writeFileSync(path.join(f.dir, 'Tools/yq_linux_arm64'), `#!/bin/sh\ncase "$*" in\n  *'.tun.enable == true'*) exit 0;;\n  *'.tun.stack == strenv(F50_TUN_STACK)'*) exit 1;;\n  *) printf 'stack: %s\\n' "$F50_TUN_STACK";;\nesac\n`);
  fs.writeFileSync(path.join(f.dir, 'Proxy/Clash.Core'), `#!/bin/sh\nif [ "$1" = -v ]; then echo '${version}'; exit 0; fi\nexit ${coreRc}\n`);
  for (const file of ['Tools/yq_linux_arm64', 'Proxy/Clash.Core']) fs.chmodSync(path.join(f.dir, file), 0o755);
  f.tunInvoke = tail => spawnSync('sh', ['-s'], { encoding: 'utf8', input: `${helpers}\n${tunHelpers}\nexport CLASH_ROOT=${quote(f.dir)}\n${tail}\n` });
  return f;
}
test('TUN6 validates the candidate and requests reload before rebuilding routing', () => {
  const f = tunFixture();
  try {
    const result = f.tunInvoke('f50_run_controller() { echo "CONTROLLER=$*"; }\nf50_check_tun_stack restart && f50_prepare_tun_stack restart && echo "RELOAD=$F50_CONFIG_RELOAD_REQUIRED" && f50_finish_tun_stack');
    assert.equal(result.status, 0, result.stderr);
    assert.equal(f.read('Proxy/config.yaml'), 'stack: mips\n');
    assert.match(result.stdout, /RELOAD=1\nCONTROLLER=policy apply\nCONTROLLER=policy verify/);
    assert.equal(f.read('Policy/options.conf'), f.options + 'tun_stack=auto\n');
  } finally { f.close(); }
});
test('TUN6 rejects an invalid candidate without replacing the configuration', () => {
  const f = tunFixture(9);
  try {
    const result = f.tunInvoke('f50_check_tun_stack boot && f50_prepare_tun_stack boot');
    assert.notEqual(result.status, 0);
    assert.equal(f.read('Proxy/config.yaml'), 'stack: mixed\n');
    assert.match(result.stdout, /F50_ERROR=tun_stack_prepare_failed/);
    assert.equal(fs.readdirSync(path.join(f.dir, 'Proxy')).some(file => file.includes('.tun6.')), false);
  } finally { f.close(); }
});
test('TUN6 does not report readiness when rebuilt routing verification fails', () => {
  const f = tunFixture();
  try {
    const result = f.tunInvoke('f50_run_controller() { [ "$2" != verify ]; }\nf50_check_tun_stack boot && f50_finish_tun_stack');
    assert.notEqual(result.status, 0);
    assert.doesNotMatch(result.stdout, /F50_TUN_STACK_READY/);
  } finally { f.close(); }
});
const tunRouteMock = `ip() {
  printf '%s\\n' "$*" >> "$CLASH_ROOT/ip-calls"
  case "$*" in
    '-6 -o addr show scope global')
      printf '%s\\n' '95: KanoTun inet6 fdfe:dcba:9876::1/126 scope global' '95: KanoTun inet6 fe80::1/64 scope link';;
    '-6 route replace fdfe:dcba:9876::1/126 dev KanoTun table 17667 proto 242')
      [ "\${ROUTE_FAIL:-0}" = 0 ] || return 7
      echo 'fdfe:dcba:9876::/126 dev KanoTun proto 242 metric 1024' > "$CLASH_ROOT/return-route";;
    '-6 route show table 17667 exact fdfe:dcba:9876::1/126')
      [ ! -r "$CLASH_ROOT/return-route" ] || cat "$CLASH_ROOT/return-route";;
    *) return 9;;
  esac
}`;
for (const stack of ['system', 'mixed']) test(`${stack} restores the IPv6 TUN return route after startup and policy apply`, () => {
  const f = tunFixture(0, 'v1.19.32', stack);
  try {
    const result = f.tunInvoke(`${tunRouteMock}\nf50_run_controller() { echo "CONTROLLER=$*"; }\nf50_check_tun_stack restart && f50_finish_tun_stack && f50_prepare_tun_stack policy apply && f50_prepare_tun_stack policy verify`);
    assert.equal(result.status, 0, result.stdout + result.stderr);
    assert.match(result.stdout, new RegExp(`F50_TUN_STACK_READY=${stack}`));
    assert.equal(f.read('ip-calls').split('\n').filter(line => line.includes(' route replace ')).length, 2);
    assert.doesNotMatch(f.read('ip-calls'), /replace fe80|rule |flush|table 2022/);
    assert.equal(f.read('Policy/options.conf'), f.options + `tun_stack=${stack}\n`);
  } finally { f.close(); }
});
test('IPv6 TUN route verification detects a missing route without repairing it', () => {
  const f = tunFixture(0, 'v1.19.32', 'system');
  try {
    const result = f.tunInvoke(`${tunRouteMock}\nf50_prepare_tun_stack policy verify`);
    assert.notEqual(result.status, 0);
    assert.match(result.stdout, /F50_ERROR=tun6_return_route_missing/);
    assert.doesNotMatch(f.read('ip-calls'), /replace/);
  } finally { f.close(); }
});
test('IPv6 TUN route failures prevent readiness', () => {
  const f = tunFixture(0, 'v1.19.32', 'mixed');
  try {
    const result = f.tunInvoke(`${tunRouteMock}\nROUTE_FAIL=1\nf50_run_controller() { return 0; }\nf50_check_tun_stack restart && f50_finish_tun_stack`);
    assert.notEqual(result.status, 0);
    assert.match(result.stdout, /F50_ERROR=tun6_return_route_failed/);
    assert.doesNotMatch(result.stdout, /F50_TUN_STACK_READY/);
  } finally { f.close(); }
});
test('IPv6 TUN route repair rejects an absent TUN address', () => {
  const f = tunFixture(0, 'v1.19.32', 'system');
  try {
    const result = f.tunInvoke('ip() { return 0; }\nf50_prepare_tun_stack policy apply');
    assert.notEqual(result.status, 0);
    assert.match(result.stdout, /F50_ERROR=tun6_address_missing/);
  } finally { f.close(); }
});
test('IPv6 TUN return-route repair leaves other stacks and modes unchanged', () => {
  for (const [mode, ipv6, stack] of [['tun', 'on', 'mips'], ['tun', 'on', 'gvisor'], ['tun', 'off', 'system'], ['tproxy', 'on', 'mixed']]) {
    const f = tunFixture(0, 'v1.19.32', stack);
    try {
      fs.writeFileSync(path.join(f.dir, 'Policy/options.conf'), `traffic_mode=${mode}\nipv6=${ipv6}\ntun_stack=${stack}\n`);
      const result = f.tunInvoke(`${tunRouteMock}\nf50_prepare_tun_stack policy apply`);
      assert.equal(result.status, 0, result.stderr);
      assert.equal(fs.existsSync(path.join(f.dir, 'ip-calls')), false);
    } finally { f.close(); }
  }
});
for (const [version, supported] of [['v1.19.30', false], ['v1.19.31', true], ['v1.19.32', true], ['v1.20.0', true], ['v1.9.99', false], ['Alpha-unknown', false]]) test(`mips version gate: ${version}`, () => {
  const f = tunFixture(0, 'Mihomo Meta ' + version, 'mips');
  try {
    const result = f.tunInvoke('f50_check_tun_stack restart && f50_prepare_tun_stack restart');
    assert.equal(result.status === 0, supported, result.stdout + result.stderr);
    assert.equal(f.read('Proxy/config.yaml'), supported ? 'stack: mips\n' : 'stack: mixed\n');
    if (!supported) assert.match(result.stdout, /F50_ERROR=mips_requires/);
  } finally { f.close(); }
});
for (const stack of ['mixed', 'system', 'gvisor']) test(`explicit ${stack} survives the legacy controller profile`, () => {
  const f = tunFixture(0, 'v1.19.32', stack);
  try {
    const result = f.tunInvoke('f50_check_tun_stack restart && f50_prepare_tun_stack restart');
    assert.equal(result.status, 0, result.stderr);
    assert.equal(f.read('Proxy/config.yaml'), `stack: ${stack}\n`);
  } finally { f.close(); }
});
test('settings reject unsupported mips before any saved-state operation', async () => {
  let probes = 0;
  const verify = vm.runInNewContext(source.slice(source.indexOf('const F50_MIPS_MIN_VERSION'), source.indexOf('const F50_DEFAULT_SECRET')) + '\n' + source.slice(source.indexOf('async function verifyF50TunStack('), source.indexOf('const policyTransactionFiles')) + '\nverifyF50TunStack', {
    buildF50Tun6CompatFunctions: () => tunHelpers,
    runShellWithRoot: async () => { probes++; return { success: true, content: 'F50_ERROR=mips_requires_mihomo_1.19.31' }; },
  });
  await verify({ traffic_mode: 'tun', ipv6: 'on', tun_stack: 'auto' });
  assert.equal(probes, 1);
  await assert.rejects(verify({ traffic_mode: 'tun', tun_stack: 'mips' }), /v1\.19\.31/);
  assert.equal(probes, 2);
  const save = source.slice(source.indexOf('async function kprSaveNetworkState('), source.indexOf('async function kprSaveNetworkState(') + 6500);
  assert.ok(save.indexOf('await kprShapeRuntimeConfig') < save.indexOf('saved = true'));
  const shape = source.slice(source.indexOf('async function kprShapeRuntimeConfig('), source.indexOf('async function writeYamlObjectAtomic('));
  assert.ok(shape.indexOf('await verifyF50TunStack(options)') < shape.indexOf('ensureOriginalSubscriptionService()'));
});
for (const [version, ipv6, expected] of [['v1.19.32', 'on', 'mips'], ['v1.19.32', 'off', 'mips'], ['v1.19.30', 'on', 'gvisor'], ['v1.19.30', 'off', 'mixed'], ['Alpha-unknown', 'on', 'gvisor']]) test(`automatic ${version} IPv6=${ipv6} selects ${expected}`, () => {
  const f = tunFixture(0, 'Mihomo Meta ' + version);
  try {
    const options = f.read('Policy/options.conf').replace('ipv6=on', 'ipv6=' + ipv6);
    fs.writeFileSync(path.join(f.dir, 'Policy/options.conf'), options);
    const result = f.tunInvoke('f50_check_tun_stack restart && f50_prepare_tun_stack restart');
    assert.equal(result.status, 0, result.stdout + result.stderr);
    assert.equal(f.read('Proxy/config.yaml'), `stack: ${expected}\n`);
    assert.equal(f.read('Policy/options.conf'), options);
    assert.doesNotMatch(result.stdout, /F50_ERROR=/);
    if (expected !== 'mips') assert.match(result.stdout, new RegExp(`F50_TUN_AUTO_FALLBACK=${expected}`));
  } finally { f.close(); }
});
test('automatic mode stops when executing the core version probe fails', () => {
  const f = tunFixture();
  try {
    fs.writeFileSync(path.join(f.dir, 'Proxy/Clash.Core'), '#!/bin/sh\nexit 5\n');
    const result = f.tunInvoke('f50_check_tun_stack restart && f50_prepare_tun_stack restart');
    assert.equal(result.status, 2);
    assert.match(result.stdout, /mips_core_version_unavailable/);
    assert.equal(f.read('Proxy/config.yaml'), 'stack: mixed\n');
  } finally { f.close(); }
});
test('automatic settings resolve mips without changing the saved preference', async () => {
  let probes = 0;
  const verify = vm.runInNewContext(source.slice(source.indexOf('const F50_MIPS_MIN_VERSION'), source.indexOf('const F50_DEFAULT_SECRET')) + '\n' + source.slice(source.indexOf('async function verifyF50TunStack('), source.indexOf('const policyTransactionFiles')) + '\nverifyF50TunStack', {
    buildF50Tun6CompatFunctions: () => tunHelpers,
    runShellWithRoot: async () => { probes++; return { success: true, content: 'F50_MIPS_VERSION_OK=1' }; },
  });
  const options = { traffic_mode: 'tun', ipv6: 'on', tun_stack: 'auto' };
  assert.equal(await verify(options), 'mips');
  assert.equal(options.tun_stack, 'auto');
  assert.equal(await verify({ ...options, tun_stack: 'gvisor' }), 'gvisor');
  assert.equal(probes, 1);
});
test('settings do not treat a failed version read as an old kernel', async () => {
  const verify = vm.runInNewContext(source.slice(source.indexOf('const F50_MIPS_MIN_VERSION'), source.indexOf('const F50_DEFAULT_SECRET')) + '\n' + source.slice(source.indexOf('async function verifyF50TunStack('), source.indexOf('const policyTransactionFiles')) + '\nverifyF50TunStack', {
    buildF50Tun6CompatFunctions: () => tunHelpers,
    runShellWithRoot: async () => ({ success: true, content: 'F50_ERROR=mips_core_version_unavailable' }),
  });
  await assert.rejects(verify({ traffic_mode: 'tun', tun_stack: 'auto' }), /无法检查/);
});

test('f50_expand_ipv6_bypass_suffixes expands suffixes against current br0 /64 prefix and updates on rotation', () => {
  const f = fixture();
  try {
    fs.writeFileSync(path.join(f.dir, 'bin/ip'), `#!/bin/sh
echo "36: br0 inet6 $TEST_PREFIX/64 scope global"
`);
    fs.chmodSync(path.join(f.dir, 'bin/ip'), 0o755);
    fs.writeFileSync(path.join(f.dir, 'Policy/ipv6_bypass_suffixes.txt'), '::0248\r\n::6:1\n::1:2:3:4\n::1\n');
    const runWithPrefix = prefix => spawnSync('sh', ['-s'], {
      encoding: 'utf8',
      env: { ...process.env, TEST_PREFIX: prefix, CLASH_ROOT: f.dir, PATH: `${path.join(f.dir, 'bin')}:${process.env.PATH}` },
      input: `${helpers}\nf50_expand_ipv6_bypass_suffixes ${quote(f.dir)}\n`,
      timeout: 10000,
    });
    const first = runWithPrefix('2408:8444:b591:2430::6c');
    assert.equal(first.status, 0, first.stderr);
    assert.match(first.stdout, /F50_IPV6_SUFFIX_SYNCED=1/);
    const bypass1 = f.read('Policy/device_bypass.txt');
    assert.match(bypass1, /^192\.168\.0\.248$/m);
    assert.match(bypass1, /^2408:8444:b591:2430::248 # kano-v6-suffix$/m);
    assert.match(bypass1, /^2408:8444:b591:2430::6:1 # kano-v6-suffix$/m);
    assert.match(bypass1, /^2408:8444:b591:2430:1:2:3:4 # kano-v6-suffix$/m);
    assert.doesNotMatch(bypass1, /::1 # kano-v6-suffix/);

    // Prefix rotation replaces old # kano-v6-suffix entries while preserving manual lines
    const second = runWithPrefix('2409:8a00::1');
    assert.equal(second.status, 0, second.stderr);
    const bypass2 = f.read('Policy/device_bypass.txt');
    assert.match(bypass2, /^192\.168\.0\.248$/m);
    assert.doesNotMatch(bypass2, /2408:8444:b591:2430::248/);
    assert.match(bypass2, /^2409:8a00::248 # kano-v6-suffix$/m);
    assert.match(bypass2, /^2409:8a00::6:1 # kano-v6-suffix$/m);
    assert.match(bypass2, /^2409:8a00::1:2:3:4 # kano-v6-suffix$/m);

    const unavailable = runWithPrefix('');
    assert.equal(unavailable.status, 0, unavailable.stderr);
    assert.match(unavailable.stdout, /F50_WARNING=ipv6_bypass_prefix_unavailable/);
    assert.equal(f.read('Policy/device_bypass.txt'), bypass2.split('\n').filter(line => !line.endsWith('# kano-v6-suffix')).join('\n'));
    assert.match(f.read('Policy/ipv6_bypass_suffixes.txt'), /::0248/);

    const resumed = runWithPrefix('2409:8a00::1');
    assert.equal(resumed.status, 0, resumed.stderr);
    assert.equal(f.read('Policy/device_bypass.txt'), bypass2);

    // Clearing suffixes removes generated lines without touching manual entries
    fs.writeFileSync(path.join(f.dir, 'Policy/ipv6_bypass_suffixes.txt'), '');
    const third = runWithPrefix('2409:8a00::1');
    assert.equal(third.status, 0, third.stderr);
    const bypass3 = f.read('Policy/device_bypass.txt');
    assert.match(bypass3, /^192\.168\.0\.248$/m);
    assert.doesNotMatch(bypass3, /kano-v6-suffix/);
  } finally { f.close(); }
});


test('IPv6 watcher reconciles a late prefix once, preserves failed probes and respects stop', () => {
  const f = fixture();
  try {
    const policy = path.join(f.dir, 'Policy');
    fs.writeFileSync(path.join(policy,'ipv6_bypass_suffixes.txt'), '::248\n');
    fs.writeFileSync(path.join(policy,'.ipv6-watch'), '123\n');
    const script = helpers + `
export CLASH_ROOT=${quote(f.dir)} F50_V6_WATCHER=123
pidof() { echo 456; }
readlink() { echo "$CLASH_ROOT/Proxy/Clash.Core"; }
sleep() { :; }
ip() {
  [ "$prefix" != failed ] || return 1
  [ -z "$prefix" ] || echo "1: br0 inet6 $prefix/64 scope global"
}
sh() {
  [ "$2:$3" = policy:apply ] || exit 9
  echo apply >> "$CLASH_ROOT/actions"
  f50_expand_ipv6_bypass_suffixes "$CLASH_ROOT"
}
prefix=
f50_watch_check || exit 1
prefix=2001:db8:1::1
f50_watch_check || exit 2
f50_watch_check || exit 3
prefix=failed
f50_watch_check || exit 4
grep -q '2001:db8:1::248' "$CLASH_ROOT/Policy/device_bypass.txt" || exit 5
prefix=2001:db8:2::1
f50_watch_check || exit 6
touch "$CLASH_ROOT/Policy/stopped"
prefix=2001:db8:3::1
if f50_watch_check; then exit 7; fi
`;
    const result = spawnSync('sh',['-s'], { input:script, encoding:'utf8', timeout:15000 });
    assert.equal(result.status, 0, result.stdout + result.stderr);
    assert.equal(f.read('actions'), 'apply\napply\n');
    assert.match(f.read('Policy/device_bypass.txt'), /2001:db8:2::248/);
    assert.doesNotMatch(f.read('Policy/device_bypass.txt'), /2001:db8:[13]::248/);
  } finally { f.close(); }
});

test('watcher restores the applied list when policy apply fails and rejects obsolete workers', () => {
  const f = fixture({ capability:'available', backendRc:23 });
  try {
    const policy = path.join(f.dir,'Policy');
    const old = '192.0.2.1\n2001:db8:1::248 # kano-v6-suffix\n';
    fs.writeFileSync(path.join(policy,'device_bypass.txt'), old);
    fs.writeFileSync(path.join(policy,'ipv6_bypass_suffixes.txt'), '::248\n');
    fs.writeFileSync(path.join(policy,'.ipv6-watch'), '123\n');
    const script = helpers + `
export CLASH_ROOT=${quote(f.dir)} F50_V6_WATCHER=123
binary=${quote(path.join(f.dir,'bin/backend'))}
pidof() { echo 456; }
readlink() { echo "$CLASH_ROOT/Proxy/Clash.Core"; }
ip6tables() { return 0; }
ip() { echo '1: br0 inet6 2001:db8:2::1/64 scope global'; }
if f50_run_controller policy apply; then exit 1; fi
[ -f "$CLASH_ROOT/observed" ] || exit 2
rm -f "$CLASH_ROOT/observed"
F50_V6_WATCHER=789
if f50_run_controller policy apply; then exit 3; fi
`;
    const result = spawnSync('sh',['-s'], { input:script, encoding:'utf8', timeout:15000 });
    assert.equal(result.status, 0, result.stdout + result.stderr);
    assert.equal(fs.existsSync(path.join(f.dir,'observed')),false);
    assert.equal(f.read('Policy/device_bypass.txt'),old);
  } finally { f.close(); }
});

test('failed IPv6 probe preserves the list on apply and NAT permissions do not cause downgrade', () => {
  const f = fixture();
  try {
    const original = '192.0.2.1\n2001:db8:1::248 # kano-v6-suffix\n';
    fs.writeFileSync(path.join(f.dir,'Policy/device_bypass.txt'), original);
    fs.writeFileSync(path.join(f.dir,'Policy/ipv6_bypass_suffixes.txt'), '::248\n');
    const result = spawnSync('sh',['-s'], { encoding:'utf8', input:helpers + `
ip() { return 2; }
ip6tables() { echo "ip6tables: can't initialize ip6tables table 'nat': Permission denied" >&2; return 3; }
if f50_ipv6_nat_unavailable; then exit 1; fi
f50_expand_ipv6_bypass_suffixes ${quote(f.dir)}
` });
    assert.equal(result.status, 0, result.stderr);
    assert.match(result.stdout, /ipv6_bypass_probe_failed/);
    assert.equal(f.read('Policy/device_bypass.txt'), original);
  } finally { f.close(); }
});

test('boot retries only recoverable failures and stops when the user latches stop during the delay', () => {
  const f = fixture();
  try {
    const service = path.join(f.dir, 'service');
    const countFile = path.join(f.dir, 'attempts');
    const binDir = path.join(f.dir, 'bin');
    const latch = path.join(f.dir, 'Policy/stopped');
    fs.writeFileSync(service, `#!/bin/sh
[ "$F50_BOOT_RETRY_ACTIVE" = 1 ] || exit 99
n=$(($(cat ${quote(countFile)} 2>/dev/null || echo 0) + 1))
echo "$n" > ${quote(countFile)}
case "$FAIL_MODE" in
  fatal)
    echo F50_ERROR=original_config_invalid
    echo 'F50_CONFIG_TEST_DETAIL=proxy group: timeout not found'
    exit 1;;
  release_unverified)
    echo 'F50_ERROR=provider: i/o timeout'
    echo F50_ERROR=operation_release_unverified
    exit 1;;
  exhausted|stop) echo 'F50_ERROR=provider: i/o timeout'; exit 1;;
  finalize) echo F50_CORE_STARTED=1; echo 'curl: (7) Failed to connect'; echo F50_ERROR=panel_config_reload_failed:http_000:curl_7; exit 1;;
  transient) [ "$n" -ge 3 ] || { echo 'F50_ERROR=provider: i/o timeout'; exit 1; };;
  case_insensitive)
    if [ "$n" -eq 1 ]; then echo 'Network is unreachable'; exit 1; fi
    if [ "$n" -eq 2 ]; then echo 'context deadline exceeded'; exit 1; fi
    if [ "$n" -eq 3 ]; then echo 'Could not resolve host: example.com'; exit 1; fi ;;
esac
echo "BOOT_SUCCESS_ATTEMPT=$n"
`);
    fs.writeFileSync(path.join(binDir, 'sleep'), `#!/bin/sh
[ "$FAIL_MODE" != stop ] || touch ${quote(latch)}
`, { mode: 0o755 });
    const boot = mode => spawnSync('sh', ['-s'], {
      input: `${helpers}\nexport CLASH_ROOT=${quote(f.dir)} PATH=${quote(binDir)}:"$PATH" F50_BOOT_WAIT_MAX=0 F50_BOOT_RETRY_DELAY=0 F50_BOOT_MAX_ATTEMPTS=4 FAIL_MODE=${mode}\nf50_retry_boot_service ${quote(service)} boot\n`,
      encoding: 'utf8', timeout: 10000,
    });
    for (const { mode, status, attempts, output } of [
      { mode: 'finalize', status: 1, attempts: 1, output: /panel_config_reload_failed/ },
      { mode: 'transient', status: 0, attempts: 3, output: /BOOT_SUCCESS_ATTEMPT=3/ },
      { mode: 'case_insensitive', status: 0, attempts: 4, output: /BOOT_SUCCESS_ATTEMPT=4/ },
      { mode: 'fatal', status: 1, attempts: 1, output: /F50_ERROR=original_config_invalid/ },
      { mode: 'release_unverified', status: 1, attempts: 1, output: /F50_ERROR=operation_release_unverified/ },
      { mode: 'exhausted', status: 1, attempts: 4, output: /F50_ERROR=provider/ },
      { mode: 'stop', status: 0, attempts: 1, output: /F50_BOOT_SKIPPED=stopped/ },
    ]) {
      fs.rmSync(countFile, { force: true });
      const result = boot(mode);
      assert.equal(result.status, status, result.stdout + result.stderr);
      assert.match(result.stdout, output);
      assert.equal(Number(fs.readFileSync(countFile, 'utf8')), attempts);
      if (mode === 'fatal') assert.doesNotMatch(result.stdout, /boot_retry_/);
      const summary = f.read('kano_policy_boot.log');
      if (mode === 'transient') assert.match(summary, /retry=1[\s\S]*retry=2[\s\S]*result=0/);
      if (mode === 'finalize') assert.match(summary, /attempt=1 .*stage=finalize rc=1\nresult=1/);
      assert.doesNotMatch(summary, /provider|curl|timeout|http:|https:/);
    }
    fs.rmSync(countFile);
    assert.match(boot('transient').stdout, /F50_BOOT_SKIPPED=stopped/);
    assert.ok(!fs.existsSync(countFile));
  } finally { f.close(); }
});

test('boot retries a clean rollback after topology changes and preserves real stops', () => {
  const f = fixture();
  try {
    const latch = path.join(f.dir, 'Policy/stopped');
    const actions = path.join(f.dir, 'actions');
    const network = path.join(f.dir, 'network');
    const service = path.join(f.dir, 'service');
    fs.writeFileSync(path.join(f.dir, 'bin/ip'), String.raw`#!/bin/sh
case "$*" in
  '-o addr show') cat "$CLASH_ROOT/network";;
  '-4 route show table all') echo 'default dev sipa_eth0 table sipa_eth0';;
esac
`, { mode: 0o755 });
    fs.writeFileSync(path.join(f.dir, 'bin/backend'), `#!/bin/sh
printf '%s\\n' "$1" >> "$CLASH_ROOT/actions"
case "$1" in
  boot)
    if [ "$BOOT_CASE" = drift ] && grep -q '^36:' "$CLASH_ROOT/network"; then exit 0; fi
    printf '%s\\n' 'explicit start required' > "$CLASH_ROOT/Policy/stopped"
    [ "$BOOT_CASE" = stable ] || echo '36: br0 inet 192.168.0.1/24 scope global br0' > "$CLASH_ROOT/network"
    [ "$BOOT_CASE" != recovery ] || { mkdir -p "$CLASH_ROOT/lease"; touch "$CLASH_ROOT/lease/cancelled"; }
    echo 'F50_ERROR=controller policy check failed'
    exit 1;;
  verify-stopped) exit 0;;
  verify-clean) [ "$BOOT_CASE" != dirty ]; exit $?;;
esac
exit 2
`);
    fs.writeFileSync(service, `#!/bin/sh
${helpers}
binary="$CLASH_ROOT/bin/backend"
action=$1
if [ "$action" = boot ] && [ -f "$CLASH_ROOT/Policy/stopped" ]; then echo F50_BOOT_SKIPPED=stopped; exit 0; fi
f50_run_controller "$@"
`);
    for (const [mode, status, expected, keepLatch] of [
      ['drift', 0, 'boot\nverify-stopped\nverify-clean\nboot\n', false],
      ['stable', 1, 'boot\nverify-stopped\nverify-clean\n', false],
      ['dirty', 1, 'boot\nverify-stopped\nverify-clean\n', true],
      ['recovery', 1, 'boot\nverify-stopped\nverify-clean\n', true],
      ['stopped', 0, '', true],
    ]) {
      fs.writeFileSync(actions, '');
      fs.writeFileSync(network, '12: sipa_eth0 inet 10.1.1.2/32 scope global sipa_eth0\n');
      fs.rmSync(latch, { force: true });
      if (mode === 'stopped') fs.writeFileSync(latch, 'explicit start required\n');
      const boot = spawnSync('sh', ['-s'], {
        encoding: 'utf8', timeout: 10000,
        input: `${helpers}\nexport CLASH_ROOT=${quote(f.dir)} PATH=${quote(path.join(f.dir, 'bin'))}:"$PATH" F50_OPERATION_LOCK=${quote(path.join(f.dir, 'lease'))} F50_BOOT_WAIT_MAX=0 F50_BOOT_RETRY_DELAY=0 F50_BOOT_MAX_ATTEMPTS=2 BOOT_CASE=${mode}\nf50_retry_boot_service ${quote(service)} boot\n`,
      });
      assert.equal(boot.status, status, mode + ': ' + boot.stdout + boot.stderr);
      assert.equal(f.read('actions'), expected);
      assert.equal(f.read('Policy/options.conf'), f.options);
      assert.equal(fs.existsSync(latch), keepLatch);
      if (mode === 'drift') assert.match(boot.stdout, /^F50_WARNING=boot_retry_1$/m);
      if (status === 1) assert.match(boot.stdout, /^F50_ERROR=controller policy check failed$/m);
    }
  } finally { f.close(); }
});

test('IPv6 bypass suffix expansion skips deprecated/tentative, supports multiple prefixes, and falls back to a single bridge', () => {
  const f = fixture();
  try {
    fs.mkdirSync(path.join(f.dir, 'sys/net/usb0'), { recursive: true });
    fs.mkdirSync(path.join(f.dir, 'sys/net/br1/bridge'), { recursive: true });
    fs.writeFileSync(path.join(f.dir, 'Policy/ipv6_bypass_suffixes.txt'), '::0248\n');
    fs.writeFileSync(path.join(f.dir, 'Policy/device_bypass.txt'), '');
    fs.writeFileSync(path.join(f.dir, 'bin/ip'), `#!/bin/sh
case "$TEST_CASE" in
  multi)
    echo "36: br0 inet6 2408:1111:2222:3333::1/64 scope global deprecated"
    echo "36: br0 inet6 2408:4444:5555:6666::1/64 scope global tentative"
    echo "36: br0 inet6 2408:aaaa:bbbb:cccc::1/64 scope global"
    echo "36: br0 inet6 2409:dddd:eeee:ffff::1/64 scope global"
    ;;
  bridge)
    waits=0
    [ ! -f "$CLASH_ROOT/boot-waits" ] || waits=$(wc -l < "$CLASH_ROOT/boot-waits")
    case "$*" in
      '-o addr show'|'-6 -o addr show dev br1 scope global')
        [ ! -f "$CLASH_ROOT/boot-waits" ] || [ "$waits" -ge 2 ] || exit 0
        echo '37: br1 inet6 2408:9999:8888:7777::1/64 scope global';;
      '-4 route show table all') echo 'default dev dummy0';;
      '-6 route show table all')
        [ "$waits" -eq 0 ] || echo "default via fe80::2 dev rmnet0 expires $((120 - waits))sec";;
    esac
    ;;
esac
`);
    fs.chmodSync(path.join(f.dir, 'bin/ip'), 0o755);
    const expand = 'f50_expand_ipv6_bypass_suffixes ' + quote(f.dir);
    const run = (testCase, snippet, command = expand) => spawnSync('sh', ['-s'], {
      encoding: 'utf8',
      env: { ...process.env, TEST_CASE: testCase, CLASH_ROOT: f.dir, PATH: `${path.join(f.dir, 'bin')}:${process.env.PATH}` },
      input: `${snippet}\n${command}\n`,
      timeout: 10000,
    });
    const multi = run('multi', helpers);
    assert.equal(multi.status, 0, multi.stderr);
    const bypassMulti = f.read('Policy/device_bypass.txt');
    assert.doesNotMatch(bypassMulti, /2408:1111:2222:3333|2408:4444:5555:6666/);
    assert.match(bypassMulti, /^2408:aaaa:bbbb:cccc::248 # kano-v6-suffix$/m);
    assert.match(bypassMulti, /^2409:dddd:eeee:ffff::248 # kano-v6-suffix$/m);

    const patchedHelpers = helpers.replace('/sys/class/net/*/bridge', `${f.dir.replace(/\\/g, '/')}/sys/net/*/bridge`);
    const bridge = run('bridge', patchedHelpers);
    assert.equal(bridge.status, 0, bridge.stderr);
    const bypassBridge = f.read('Policy/device_bypass.txt');
    assert.match(bypassBridge, /^2408:9999:8888:7777::248 # kano-v6-suffix$/m);

    fs.writeFileSync(path.join(f.dir, 'boot-waits'), '');
    fs.writeFileSync(path.join(f.dir, 'bin/sleep'), '#!/bin/sh\necho waited >> "$CLASH_ROOT/boot-waits"\n', { mode: 0o755 });
    const service = path.join(f.dir, 'service');
    fs.writeFileSync(service, '#!/bin/sh\necho BOOT_STARTED\n');
    const boot = run('bridge', patchedHelpers, 'F50_BOOT_WAIT_MAX=12 f50_retry_boot_service ' + quote(service) + ' boot');
    assert.equal(boot.status, 0, boot.stderr);
    assert.match(boot.stdout, /^BOOT_STARTED$/m);
    assert.equal(f.read('boot-waits'), 'waited\n'.repeat(3), 'wait for the real WAN and two matching snapshots with a LAN prefix');
  } finally { f.close(); }
});

test('IPv6 TUN return-route repair waits for KanoTun to appear and ignores other interfaces', () => {
  const f = tunFixture(0, 'v1.19.32', 'system');
  try {
    const countFile = path.join(f.dir, 'addr-polls');
    fs.writeFileSync(path.join(f.dir, 'bin/sleep'), '#!/bin/sh\nexit 0\n', { mode: 0o755 });
    const delayedIp = `ip() {
  printf '%s\\n' "$*" >> "$CLASH_ROOT/ip-calls"
  case "$*" in
    '-6 -o addr show scope global')
      n=$(($(cat ${quote(countFile)} 2>/dev/null || echo 0) + 1))
      echo "$n" > ${quote(countFile)}
      printf '%s\\n' '12: br0 inet6 fd00::1/64 scope global'
      if [ "$n" -ge 2 ]; then printf '%s\\n' '95: KanoTun inet6 fdfe:dcba:9876::1/126 scope global'; fi;;
    '-6 route replace fdfe:dcba:9876::1/126 dev KanoTun table 17667 proto 242')
      echo 'fdfe:dcba:9876::/126 dev KanoTun proto 242 metric 1024' > "$CLASH_ROOT/return-route";;
    *) return 9;;
  esac
}`;
    const result = spawnSync('sh', ['-s'], {
      encoding: 'utf8',
      env: { ...process.env, CLASH_ROOT: f.dir, PATH: `${path.join(f.dir, 'bin')}:${process.env.PATH}` },
      input: `${helpers}\n${tunHelpers}\n${delayedIp}\nf50_prepare_tun_stack policy apply\n`,
      timeout: 10000,
    });
    assert.equal(result.status, 0, result.stdout + result.stderr);
    assert.equal(Number(fs.readFileSync(countFile, 'utf8')), 2);
    assert.match(f.read('ip-calls'), /route replace fdfe:dcba:9876::1\/126/);
    assert.doesNotMatch(f.read('ip-calls'), /route replace fd00::1\/64/);
  } finally { f.close(); }
});

test('f50_table_absent recognizes ip6tables initialization and missing module errors', () => {
  const netHelpers = vm.runInNewContext(
    source.slice(source.indexOf('function buildF50TableProbe()'), source.indexOf('function buildF50InspectHelpers()')) + '\nbuildF50TableProbe()',
    { F50_PORTS: { tproxy: 7892, mixed: 7890, dns: 1053 } }
  );
  for (const [errText, expectedStatus] of [
    ["can't initialize ip6tables table `nat': Table does not exist", 0],
    ['ip6tables: No such file or directory', 0],
    ['ip6tables: Protocol not supported', 0],
    ["can't initialize ip6tables table 'nat': Permission denied", 1],
    ['timeout: failed to run ip6tables: No such file or directory', 1],
    ['xtables lock is busy', 1],
  ]) {
    const result = spawnSync('sh', ['-s'], {
      encoding: 'utf8',
      input: `${netHelpers}\nf50_table_absent ${quote(errText)}\n`,
      timeout: 10000,
    });
    assert.equal(result.status, expectedStatus, errText + ': ' + result.stderr);
  }
});

test('syncConfigIpv6Preference toggles fallback IPv6 default-nameservers safely', () => {
  const fn = vm.runInNewContext(
    source.slice(source.indexOf('function syncConfigIpv6Preference('), source.indexOf('\nasync function kprSaveNetworkState(')) + '\nsyncConfigIpv6Preference',
    { f50IsPlainObject: value => Boolean(value && typeof value === 'object' && !Array.isArray(value)) }
  );
  const cfg = { ipv6: false, dns: { ipv6: false, 'default-nameserver': ['223.5.5.5', '119.29.29.29'] } };
  fn(cfg, { ipv6: 'on' }, { force: true });
  assert.deepEqual(Array.from(cfg.dns['default-nameserver']), ['223.5.5.5', '119.29.29.29', '2400:3200::1', '2402:4e00::']);
  fn(cfg, { ipv6: 'off' }, { force: true });
  assert.deepEqual(Array.from(cfg.dns['default-nameserver']), ['223.5.5.5', '119.29.29.29']);
});
