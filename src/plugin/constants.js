// @f50-section:start core_profile
const F50_ZASHBOARD_UI_URL = 'https://github.com/Zephyruso/zashboard/releases/latest/download/dist.zip';
const F50_PORTS = {http:7890, socks:7891, mixed:7892, tproxy:7895, dns:1053, controller:7788};
const F50_MIPS_MIN_VERSION = '1.19.31';
const F50_SERVICE_PATCH_VERSION = Object.freeze({
  KANO_TUN_RULE_CLEANUP: 2,
  KANO_ORIGINAL_CONFIG_PRESERVATION: 27,
  KANO_CURL_ABSOLUTE: 1,
  KANO_TUN_STACK_COMPAT: 1,
  KANO_TUN_AUTO_MIPS: 1,
  KANO_TUN_IPV6_RETURN: 5,
  KANO_IPV6_SUFFIX_LAN_ONLY: 2,
  KANO_IPV6_DNS_SPLIT: 19,
  KANO_PANEL_WRITE_GUARD: 2,
});
const F50_SERVICE_FEATURE_MIN_VERSION = Object.freeze({ KANO_IPV6_DNS_SPLIT_DIAGNOSTIC: 15 });
const f50ServicePatchMarker = name => `# ${name}=${F50_SERVICE_PATCH_VERSION[name]}`;
// 以下生成脚本共享的清单/表达式统一在此维护，改一处即全量生效。
const F50_PROTECTED_JOURNALS = 'download.transaction.json rp-filter.json legacy-policy.json';
const F50_MANAGED_COMMS = 'Clash.Core|Clash|clash|mihomo|clashctl*|kano-f50*|kano-gist-sync|Clash.*|mosdns*|yq_linux*|age|sh|ash|bash|dash|mksh|toybox|busybox|timeout|inotifyd|curl|wget|unzip|tar|gzip|xz|cp|mv|rm|awk|sed|tee|dd|base64';
const F50_ROOT_FALLBACK = '${CLASH_ROOT:-${F50_ROOT:-/data/clash}}';
const F50_PANEL_DIR_REL = 'WebUI/zashboard';
// Proxy/ 下属于用户数据的条目：显式保留清单与通配排除共用，新增文件只改这里。
const F50_PROXY_USER_DATA = ['config.yaml', 'subscription_urls.txt', 'cache.db', 'rules', 'rule-providers', 'proxies', 'mac_bypass.txt', 'Policy'];
// 注释行（# 曾使用 ...）不代表自启仍然存在，先跳过再匹配路径。
const F50_BOOT_MARK_AWK = '/^[ \\t]*#/{next} /\\/data\\/clash\\/Scripts\\/Clash\\.|\\/data\\/f50_boot_fix\\/clash_boot\\.sh/{f=1} END{exit !f}';
function f50TunStack(options = {}) {
  const stack = options.tun_stack || 'auto';
  if (!['auto', 'mixed', 'gvisor', 'system', 'mips'].includes(stack)) throw new Error('TUN 协议栈无效');
  return stack === 'auto' ? (options.ipv6 === 'on' ? 'gvisor' : 'mixed') : stack;
}
const F50_DEFAULT_SECRET = '123456';
const F50_SENSITIVE_KEYS = 'secret|password|passwd|token|authorization|access[-_]?key|access[-_]?token|uuid|private[-_]key|auth[-_]str|psk';
// 深合并：plain object 递归合并，数组直接整体替换；返回全新对象，不修改入参。
function f50IsPlainObject(v) { return !!v && typeof v === "object" && !Array.isArray(v); }
function f50DeepClone(v) {
  if (Array.isArray(v)) return v.map(f50DeepClone);
  if (f50IsPlainObject(v)) { const o = {}; for (const k of Object.keys(v)) Object.defineProperty(o, k, {value:f50DeepClone(v[k]),enumerable:true,writable:true,configurable:true}); return o; }
  return v;
}
function f50DeepMerge(base, delta) {
  if (Array.isArray(delta)) return f50DeepClone(delta);
  if (f50IsPlainObject(delta)) {
    const out = {};
    if (f50IsPlainObject(base)) for (const k of Object.keys(base)) Object.defineProperty(out, k, {value:f50DeepClone(base[k]),enumerable:true,writable:true,configurable:true});
    for (const k of Object.keys(delta)) {
      const bv = f50IsPlainObject(base) ? base[k] : undefined;
      Object.defineProperty(out, k, {value:(f50IsPlainObject(bv) && f50IsPlainObject(delta[k])) ? f50DeepMerge(bv, delta[k]) : f50DeepClone(delta[k]),enumerable:true,writable:true,configurable:true});
    }
    return out;
  }
  return f50DeepClone(delta);
}
const PROFILE_BASE = {"allow-lan":true,"dns":{"default-nameserver":["223.5.5.5","119.29.29.29"],"direct-nameserver":["https://dns.alidns.com/dns-query","https://doh.pub/dns-query"],"direct-nameserver-follow-policy":true,"enable":true,"enhanced-mode":"redir-host","nameserver":["https://1.1.1.1/dns-query#RULES","https://8.8.8.8/dns-query#RULES"],"nameserver-policy":{"+.lan":["223.5.5.5","119.29.29.29"],"+.local":["223.5.5.5","119.29.29.29"]},"prefer-h3":false,"proxy-server-nameserver":["https://dns.alidns.com/dns-query","https://doh.pub/dns-query"],"respect-rules":false,"use-hosts":true,"use-system-hosts":false},"external-controller":`0.0.0.0:${F50_PORTS.controller}`,"external-ui":F50_PANEL_DIR_REL,"find-process-mode":"off","geo-auto-update":false,"geodata-loader":"memconservative","geodata-mode":true,"log-level":"info","mixed-port":F50_PORTS.mixed,"mode":"rule","port":F50_PORTS.http,"profile":{"store-fake-ip":false,"store-selected":true},"redir-port":0,"sniffer":{"enable":true,"force-dns-mapping":true,"override-destination":true,"parse-pure-ip":true,"skip-domain":["Mijia Cloud","dlg.io.mi.com"],"skip-dst-address":["0.0.0.0/8","10.0.0.0/8","100.64.0.0/10","127.0.0.0/8","169.254.0.0/16","172.16.0.0/12","192.168.0.0/16","::1/128","fc00::/7","fe80::/10"],"sniff":{"HTTP":{"override-destination":true,"ports":[80,"8080-8880"]},"QUIC":{"override-destination":true,"ports":[443,8443]},"TLS":{"override-destination":true,"ports":[443,8443]}}},"socks-port":F50_PORTS.socks,"secret":F50_DEFAULT_SECRET};
const PROFILE_DELTA = {
  "tproxy4": {"bind-address":"0.0.0.0","dns":{"ipv6":false,"listen":`0.0.0.0:${F50_PORTS.dns}`},"ipv6":false,"tproxy-port":F50_PORTS.tproxy,"tun":{"enable":false}},
  "tproxy6": {"bind-address":"*","dns":{"ipv6":true,"listen":`[::]:${F50_PORTS.dns}`},"ipv6":true,"tproxy-port":F50_PORTS.tproxy,"tun":{"enable":false}},
  "tun4": {"bind-address":"0.0.0.0","dns":{"ipv6":false,"listen":`0.0.0.0:${F50_PORTS.dns}`},"ipv6":false,"tproxy-port":0,"tun":{"auto-detect-interface":true,"auto-redirect":false,"auto-route":false,"device":"KanoTun","dns-hijack":[],"enable":true,"mtu":1500,"stack":"mixed","strict-route":false}},
  "tun6": {"bind-address":"*","dns":{"ipv6":true,"listen":`[::]:${F50_PORTS.dns}`},"ipv6":true,"tproxy-port":0,"tun":{"auto-detect-interface":true,"auto-redirect":false,"auto-route":false,"device":"KanoTun","dns-hijack":[],"enable":true,"inet6-address":["fdfe:dcba:9876::1/126"],"mtu":1500,"stack":"gvisor","strict-route":false}},
  "off4": {"bind-address":"0.0.0.0","dns":{"ipv6":false,"listen":`0.0.0.0:${F50_PORTS.dns}`},"ipv6":false,"tproxy-port":0,"tun":{"enable":false}},
  "off6": {"bind-address":"*","dns":{"ipv6":true,"listen":`[::]:${F50_PORTS.dns}`},"ipv6":true,"tproxy-port":0,"tun":{"enable":false}},
};
const F50_FIXED_PROFILES = {};
for (const name of Object.keys(PROFILE_DELTA)) F50_FIXED_PROFILES[name] = f50DeepMerge(PROFILE_BASE, PROFILE_DELTA[name]);
for (const profile of Object.values(F50_FIXED_PROFILES)) {
  profile['external-ui-url'] = F50_ZASHBOARD_UI_URL;
  profile['unified-delay'] = true;
}
// Controller protocol and wrapper contract; independent of the plugin release version.
// @f50-section:end core_profile
const F50_COMPAT_VERSION = '8.0.0-compat.2.3';
const F50_ORIGINAL_MANAGED_KEYS = ['bind-address', 'allow-lan', 'external-controller', 'tproxy-port'];
const F50_ORIGINAL_DNS_KEYS = ['enable', 'listen'];
// 只保留删掉就断链的键：iptables 的 TPROXY/DNS 劫持端口、面板 API 端口、LAN 可达性。
// 其余（mode/ipv6/端口/external-ui/dns 解析参数/sniffer/profile）全部可由用户自定义。
const CONTROLLED_TOP_KEYS = F50_ORIGINAL_MANAGED_KEYS;
const CONTROLLED_DNS_KEYS = F50_ORIGINAL_DNS_KEYS;
const CONTROLLED_TUN_KEYS = ['enable', 'device', 'auto-route', 'auto-redirect', 'strict-route', 'dns-hijack', 'stack'];
const F50_FORBIDDEN_TOP_KEYS = ['external-controller-tls', 'external-controller-unix', 'external-controller-pipe', 'external-ui-name', 'interface-name', 'routing-mark'];
// Service 恢复用户配置时不能反向覆盖的部分：受控键、插件元信息、以及由订阅/模板生成的节点、规则与来源。
const F50_RESTORE_EXCLUDED_KEYS = [...new Set([
  ...CONTROLLED_TOP_KEYS,
  ...F50_FORBIDDEN_TOP_KEYS,
  'secret', 'x-f50-profile', 'x-f50-gist-sync',
  'x-f50-provider-sources', 'x-kano-private-route',
  'proxies', 'proxy-groups', 'rules', 'proxy-providers', 'rule-providers',
  'dns', 'tun', 'sniffer', 'profile',
])];
