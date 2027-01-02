  // KPR: dual-stack private routing; disabled until explicitly enabled.
// SPDX-License-Identifier: AGPL-3.0-or-later
// CIDR arithmetic uses bit strings so IPv6 never passes through a JS Number.
// @f50-section:start private_route_logic
function createPrivateRouteLogic() {
  'use strict';
  const PRIVATE = ['10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16', 'fc00::/7'];
  const META = 'x-kano-private-route';
  const own = (o, k) => Object.prototype.hasOwnProperty.call(o, k);
  const clone = (v) => JSON.parse(JSON.stringify(v));
  const equal = (a, b) => JSON.stringify(a) === JSON.stringify(b);
  function address(bits, family) {
    if (family === 4) return bits.match(/.{8}/g).map((b) => parseInt(b, 2)).join('.');
    const groups = bits.match(/.{16}/g).map((b) => parseInt(b, 2).toString(16));
    let best = -1, length = 1;
    for (let i = 0; i < 8;) {
      if (groups[i] !== '0') { i++; continue; }
      let j = i; while (j < 8 && groups[j] === '0') j++;
      if (j - i > length) { best = i; length = j - i; }
      i = j;
    }
    return best < 0 ? groups.join(':') : groups.slice(0, best).join(':') + '::' + groups.slice(best + length).join(':');
  }
  function cidr(value) {
    const text = String(value == null ? '' : value).trim();
    const parts = text.split('/');
    if (!parts[0] || parts.length > 2 || (parts.length === 2 && !/^(0|[1-9]\d{0,2})$/.test(parts[1]))) throw new Error('Invalid IP/CIDR: ' + text);
    let raw = parts[0], family = raw.includes(':') ? 6 : 4, bits;
    if (family === 4) {
      const octets = raw.split('.');
      if (octets.length !== 4 || octets.some((s) => !/^(0|[1-9]\d{0,2})$/.test(s) || Number(s) > 255)) throw new Error('Invalid IPv4: ' + text);
      bits = octets.map((s) => Number(s).toString(2).padStart(8, '0')).join('');
    } else {
      if (raw.includes('.')) {
        const pos = raw.lastIndexOf(':');
        const v4 = cidr(raw.slice(pos + 1));
        raw = raw.slice(0, pos + 1) + [v4.bits.slice(0, 16), v4.bits.slice(16)].map((b) => parseInt(b, 2).toString(16)).join(':');
      }
      if (!/^[0-9a-f:]+$/i.test(raw) || raw.split('::').length > 2) throw new Error('Invalid IPv6: ' + text);
      const halves = raw.split('::');
      const left = halves[0] ? halves[0].split(':') : [];
      const right = halves.length === 2 && halves[1] ? halves[1].split(':') : [];
      if ([...left, ...right].some((s) => !/^[0-9a-f]{1,4}$/i.test(s)) ||
          (halves.length === 1 ? left.length !== 8 : left.length + right.length >= 8)) throw new Error('Invalid IPv6: ' + text);
      bits = [...left, ...Array(8 - left.length - right.length).fill('0'), ...right]
        .map((s) => parseInt(s, 16).toString(2).padStart(16, '0')).join('');
    }
    const width = family === 4 ? 32 : 128;
    const prefix = parts.length === 2 ? Number(parts[1]) : width;
    if (prefix > width) throw new Error('Invalid prefix: ' + text);
    bits = bits.slice(0, prefix).padEnd(width, '0');
    return { family, prefix, bits, text: address(bits, family) + '/' + prefix };
  }
  const contains = (a, b) => a.family === b.family && a.prefix <= b.prefix && a.bits.slice(0, a.prefix) === b.bits.slice(0, a.prefix);
  const overlaps = (a, b) => contains(a, b) || contains(b, a);
  function compact(values) {
    const nets = values.map((v) => typeof v === 'string' ? cidr(v) : v)
      .sort((a, b) => a.family - b.family || a.prefix - b.prefix || a.bits.localeCompare(b.bits));
    const result = [];
    for (const n of nets) if (!result.some((p) => contains(p, n))) result.push(n);
    return result.sort((a, b) => a.family - b.family || a.bits.localeCompare(b.bits) || a.prefix - b.prefix).map((n) => n.text);
  }
  function subtractOne(base, cut) {
    if (!overlaps(base, cut)) return [base.text];
    if (contains(cut, base)) return [];
    return ['0', '1'].flatMap((bit) => {
      const bits = (base.bits.slice(0, base.prefix) + bit).padEnd(base.bits.length, '0');
      return subtractOne(cidr(address(bits, base.family) + '/' + (base.prefix + 1)), cut);
    });
  }
  function subtract(bases, exceptions) {
    let result = compact(bases);
    for (const target of exceptions.map(cidr)) {
      result = result.flatMap((base) => subtractOne(cidr(base), target));
      if (result.length > 4096) throw new Error('CIDR expansion exceeds 4096 entries');
    }
    return compact(result);
  }
  function normalize(input = {}) {
    const enabled = input.enabled === true || input.enabled === 'on';
    const raw = Array.isArray(input.cidrs) ? input.cidrs : String(input.cidrs || '').replace(/#[^\n]*/g, '').split(/[\s,;]+/);
    const values = raw.map((v) => String(v).trim()).filter(Boolean);
    if (values.length > 64) throw new Error('私网网段最多可配置 64 个');
    const cidrs = compact(values);
    for (const n of cidrs) if (!PRIVATE.some((p) => contains(cidr(p), cidr(n)))) {
      throw new Error('仅支持 IPv4 私网网段（RFC1918）或 IPv6 ULA 网段（fc00::/7）：' + n);
    }
    const policy = String(input.policy || '').trim();
    if (/[,\r\n\x00-\x1f\x7f]/.test(policy)) throw new Error('代理组名称包含不支持的字符');
    if (enabled && (!cidrs.length || !policy)) throw new Error('启用前请填写目标网段并选择代理出站');
    if (enabled && ['DIRECT', 'REJECT', 'REJECT-DROP', 'PASS', 'COMPATIBLE', 'GLOBAL'].includes(policy.toUpperCase())) throw new Error('不能选择内置策略：' + policy);
    return { enabled, cidrs, policy };
  }
  function fromOptions(o = {}) {
    return normalize({ enabled: o.private_route_enabled, cidrs: o.private_route_cidrs || '', policy: o.private_route_policy || '' });
  }
  function checkConnected(state, connected) {
    for (const t of state.cidrs.map(cidr)) for (const item of connected) {
      const local = cidr(typeof item === 'string' ? item : item.cidr);
      if (overlaps(t, local)) throw new Error('远端网段 ' + t.text + ' 与 F50 直连网段 ' + local.text + ' 重叠');
    }
  }
  function strip(config) {
    const out = clone(config), meta = out[META];
    if (!meta || ![1, 2].includes(meta.version)) return out;
    const rules = Array.isArray(out.rules) ? out.rules.slice() : [];
    const inserted = Array.isArray(meta.rules) ? meta.rules : [];
    if (inserted.every((r, i) => rules[i] === r)) rules.splice(0, inserted.length);
    else for (const r of inserted) { const i = rules.indexOf(r); if (i >= 0) rules.splice(i, 1); }
    if (rules.length || meta.rulesPresent !== false) out.rules = rules; else delete out.rules;
    for (const [key, saved] of Object.entries(meta.tun || {})) {
      if (!out.tun || !equal(out.tun[key], saved.applied)) continue;
      if (saved.present) out.tun[key] = clone(saved.before); else delete out.tun[key];
    }
    if (out.tun && !Object.keys(out.tun).length && meta.tunPresent === false) delete out.tun;
    delete out[META];
    return out;
  }
  function list(tun, key) {
    if (tun[key] == null) return [];
    if (!Array.isArray(tun[key]) || tun[key].some((v) => typeof v !== 'string')) throw new Error('tun.' + key + ' must be a string array');
    return tun[key];
  }
  function transform(out, state, mode, connected) {
    checkConnected(state, connected);
    if (String(out.mode || 'rule').toLowerCase() !== 'rule') throw new Error('私网定向代理仅在 Mihomo 规则模式下可用');
    if (state.cidrs.some((n) => cidr(n).family === 6) && out.ipv6 !== true) throw new Error('目标网段包含 IPv6；请先启用 IPv6 接管');
    const groups = out['proxy-groups'] || [], proxies = out.proxies || [];
    const target = [...groups, ...proxies].find((p) => p && p.name === state.policy);
    if (!target) throw new Error('配置中不存在该出站：' + state.policy);
    if (['direct', 'reject', 'reject-drop', 'pass'].includes(String(target.type || '').toLowerCase())) throw new Error('所选出站不是代理类型');
    const meta = { version: 2, mode, cidrs: state.cidrs, policy: state.policy, rules: [], tun: {}, rulesPresent: own(out, 'rules'), tunPresent: own(out, 'tun') };
    const rule = (n, policy) => (cidr(n).family === 4 ? 'IP-CIDR,' : 'IP-CIDR6,') + n + ',' + policy + ',no-resolve';
    meta.rules = [...state.cidrs.map((n) => rule(n, state.policy)), ...PRIVATE.filter((n) => !state.cidrs.includes(n)).map((n) => rule(n, 'DIRECT'))];
    out.rules = [...meta.rules, ...(out.rules || [])];
    if (mode === 'tun') {
      if (out.tun != null && (typeof out.tun !== 'object' || Array.isArray(out.tun))) throw new Error('tun must be an object');
      const tun = out.tun || (out.tun = {});
      const set = (key, value) => {
        meta.tun[key] = { present: own(tun, key), ...(own(tun, key) ? { before: clone(tun[key]) } : {}), applied: clone(value) };
        tun[key] = value;
      };
      const excluded = [...PRIVATE, ...list(tun, 'route-exclude-address'),
        ...list(tun, 'inet4-route-exclude-address'), ...list(tun, 'inet6-route-exclude-address')];
      set('route-exclude-address', subtract(excluded, state.cidrs));
      for (const key of ['inet4-route-exclude-address', 'inet6-route-exclude-address']) if (own(tun, key)) set(key, []);
      const included = [...list(tun, 'route-address'), ...list(tun, 'inet4-route-address'), ...list(tun, 'inet6-route-address')];
      if (included.length) {
        set('route-address', compact([...included, ...state.cidrs]));
        for (const key of ['inet4-route-address', 'inet6-route-address']) if (own(tun, key)) set(key, []);
      }
      set('dns-hijack', []);
    }
    out[META] = meta;
    return out;
  }
  const mergePlain = (base, delta) => {
    return { ...clone(base || {}), ...clone(delta || {}) };
  };
  // dns/tun 按子键合并：受控子键取 profile，其余保留用户值；用户未写的键仍由 profile 补齐。
  function mergeDnsValue(profileDns, userDns) {
    if (!userDns || typeof userDns !== 'object' || Array.isArray(userDns)) return clone(profileDns);
    const merged = mergePlain(profileDns, userDns);
    for (const key of CONTROLLED_DNS_KEYS) merged[key] = clone(profileDns[key]);
    return merged;
  }
  function normalizeTunMtu(tun) {
    if (!own(tun, 'mtu')) return;
    const mtu = Number(tun.mtu);
    if (!Number.isInteger(mtu) || mtu < 1280 || mtu > 65535) throw new Error('tun.mtu 需为 1280~65535 的整数');
    tun.mtu = mtu;
  }
  function mergeTunValue(profileTun, userTun) {
    if (!userTun || typeof userTun !== 'object' || Array.isArray(userTun)) return clone(profileTun);
    const merged = mergePlain(profileTun, userTun);
    for (const key of CONTROLLED_TUN_KEYS) {
      if (own(profileTun, key)) merged[key] = clone(profileTun[key]);
      else delete merged[key];
    }
    normalizeTunMtu(merged);
    return merged;
  }
  // 用户只写了一个端口时，插件补齐的另外两个默认监听器若撞车就关掉，并记入 overridden 让面板可见。
  // 判断基准取 profile 默认值而不是当前值：上一轮已经写成 0 的键要能继续得到同一条记录，否则整形不幂等。
  function checkLocalPorts(out, profile, source, overridden) {
    const keys = ['port', 'socks-port', 'mixed-port'];
    for (const key of keys) {
      if (own(source, key) && Number(source[key]) !== 0) continue;
      const clash = keys.some(other => other !== key && own(source, other)
        && Number(source[other]) > 0 && Number(source[other]) === Number(profile[key]));
      if (!clash) continue;
      out[key] = 0;
      overridden.push(key + ' 与已指定的监听端口冲突，已关闭');
    }
    const ports = keys
      .map((key) => Number(out[key])).filter((port) => Number.isInteger(port) && port > 0);
    const reserved = new Set([
      Number(profile['tproxy-port']) || 0,
      Number(String((profile.dns || {}).listen || '').split(':').pop()) || 0,
      Number(String(profile['external-controller'] || '').split(':').pop()) || 0,
    ].filter(Boolean));
    if (new Set(ports).size !== ports.length) throw new Error('port、socks-port、mixed-port 不能重复');
    for (const port of ports) {
      if (reserved.has(port)) throw new Error('本地代理端口与受管端口冲突：' + port);
    }
  }

  function runtime(config, options = {}, connected = [], preserveConfig = false, feature = fromOptions(options)) {
  const source = strip(config);
  for (const key of ['dns', 'tun', 'sniffer', 'profile']) {
    if (source[key] != null && !f50IsPlainObject(source[key])) throw new Error(key + ' must be a mapping');
  }
  const mode = options.traffic_mode || 'tproxy';
  if (!['tproxy', 'tun', 'off'].includes(mode)) throw new Error('Invalid traffic mode');
  const profile = F50_FIXED_PROFILES[mode + (options.ipv6 === 'on' ? '6' : '4')];
    const out = clone(preserveConfig ? source : profile);
    // 被强制纠正的用户设置，供界面提示；Mihomo 忽略 x- 前缀键。
    const overridden = [];
    if (preserveConfig) {
      for (const key of F50_ORIGINAL_MANAGED_KEYS) out[key] = clone(profile[key]);
      out.dns = clone(source.dns || profile.dns);
      out.tun = mergePlain(profile.tun, source.tun);
      if (!f50IsPlainObject(out.dns) || !f50IsPlainObject(out.tun)) throw new Error('dns and tun must be mappings');
      for (const key of F50_ORIGINAL_DNS_KEYS) out.dns[key] = clone(profile.dns[key]);
      for (const key of CONTROLLED_TUN_KEYS) {
        if (own(profile.tun, key)) out.tun[key] = clone(profile.tun[key]);
        else delete out.tun[key];
      }
      normalizeTunMtu(out.tun);
      for (const key of F50_FORBIDDEN_TOP_KEYS) delete out[key];
    } else {
      // 固定 profile 打底，用户显式写入的非受控键全部保留；
      // 缺失的键仍由 profile 补齐，因此默认行为与之前一致。
      for (const key of Object.keys(source)) {
        if (key === META) continue;
        if (key === 'dns') { out.dns = mergeDnsValue(out.dns, source.dns); continue; }
        if (key === 'tun') { out.tun = mergeTunValue(out.tun, source.tun); continue; }
        if (key === 'sniffer' || key === 'profile') { out[key] = source[key] === null ? null : mergePlain(out[key], source[key]); continue; }
        if (CONTROLLED_TOP_KEYS.includes(key) || F50_FORBIDDEN_TOP_KEYS.includes(key)) continue;
        Object.defineProperty(out, key, { value: clone(source[key]), enumerable: true, writable: true, configurable: true });
      }
      checkLocalPorts(out, profile, source, overridden);
    }
  if (mode === 'tun') out.tun.stack = f50TunStack(options);
  // IPv6 关闭时不能保留 TUN 的 v6 地址：preserve 模式下它与"用户手填"无法区分，
  // 但值可能来自上一轮 tun6 由固定 profile 写入，留着会和已撤销的 ip6tables 接管不一致。
  if (mode === 'tun' && options.ipv6 !== 'on' && f50IsPlainObject(out.tun) && own(out.tun, 'inet6-address')) {
    delete out.tun['inet6-address'];
    overridden.push('tun.inet6-address（IPv6 已关闭）');
  }
  if (out.proxies != null && !Array.isArray(out.proxies)) throw new Error('proxies must be a list');
  if (!own(out,'proxies')) out.proxies = [];
  if (out['proxy-groups'] != null && !Array.isArray(out['proxy-groups'])) throw new Error('proxy-groups must be a list');
  if (!own(out,'proxy-groups')) out['proxy-groups'] = [];
  if (out.rules != null && !Array.isArray(out.rules)) throw new Error('rules must be a list');
  if (!own(out,'rules')) out.rules = ['MATCH,DIRECT'];
  for (const key of ['proxies','proxy-groups']) for(const node of out[key] || []) {
    if(node && typeof node==='object'){delete node['interface-name'];delete node['routing-mark'];}
  }
  for(const key of ['proxy-providers','rule-providers']) for(const provider of Object.values(out[key]||{})) {
    if(provider && typeof provider==='object'){
      if(provider.override){delete provider.override['interface-name'];delete provider.override['routing-mark'];}
      if(!preserveConfig && key==='rule-providers' && provider.type==='http' && !String(provider.proxy ?? '').trim())provider.proxy='DIRECT';
    }
  }
  for (const name of ['cn_domain', 'private_domain', 'add_direct_domain']) {
    if (!preserveConfig && out['rule-providers']?.[name]?.behavior === 'domain') {
      out.dns['nameserver-policy'] = out.dns['nameserver-policy'] || {};
      // 用户自建的同名策略优先，这里只补缺失项。
      if (!own(out.dns['nameserver-policy'], 'rule-set:' + name)) {
        out.dns['nameserver-policy']['rule-set:' + name] = ['https://dns.alidns.com/dns-query', 'https://doh.pub/dns-query'];
      }
    }
  }
  out['x-f50-profile'] = F50_COMPAT_VERSION;
  for (const key of CONTROLLED_TOP_KEYS) {
    if (own(source, key) && !equal(source[key], out[key])) overridden.push(key);
  }
  for (const key of CONTROLLED_DNS_KEYS) {
    if (own(source.dns || {}, key) && !equal(source.dns[key], out.dns[key])) overridden.push('dns.' + key);
  }
  for (const key of CONTROLLED_TUN_KEYS) {
    if (own(source.tun || {}, key) && !equal(source.tun[key], (out.tun || {})[key])) overridden.push('tun.' + key);
  }
  for (const key of F50_FORBIDDEN_TOP_KEYS) {
    if (own(source, key)) overridden.push(key);
  }
  if (overridden.length) out['x-f50-overridden'] = overridden;
  // 没有纠正项时必须清掉旧标记，否则上一轮的值会一直留在配置里让面板误报。
  else if (own(out, 'x-f50-overridden')) delete out['x-f50-overridden'];
  // Kernel routing belongs to clashctl; TUN still needs its matching route exclusions.
  if (!feature.enabled || mode === 'off') return out;
  return transform(out, feature, mode, connected);
}
  function resolveSelection(proxies, name) {
    const visited = new Set();
    let current = name;
    while (true) {
      if (visited.has(current)) throw new Error('Proxy group cycle: ' + current);
      visited.add(current);
      if (['DIRECT', 'REJECT', 'REJECT-DROP', 'PASS', 'COMPATIBLE'].includes(String(current).toUpperCase())) throw new Error('代理组当前指向 ' + current);
      const value = proxies[current];
      if (!value) throw new Error('核心未加载该出站：' + current);
      if (value.now) { current = value.now; continue; }
      if (['direct', 'reject', 'reject-drop', 'pass', 'compatible'].includes(String(value.type || '').toLowerCase())) throw new Error('所选出站为直连或拒绝类型，无法用于代理');
      if (Array.isArray(value.all) || /^(selector|select|urltest|fallback|loadbalance|relay)$/i.test(String(value.type || '').replace(/[-_]/g, ''))) throw new Error('请选择固定节点，或选择可确认当前出站的手动选择组');
      return current;
    }
  }
  return { PRIVATE, META, cidr, address, compact, contains, overlaps, subtract, normalize, fromOptions, checkConnected, strip, transform, runtime, resolveSelection };
}
// SPDX-License-Identifier: AGPL-3.0-or-later


// @f50-section:end private_route_logic
// SPDX-License-Identifier: AGPL-3.0-or-later
// Embedded inside the original plugin closure; no new runtime dependency.
const KPR = createPrivateRouteLogic();

function readF50TproxyPortCmd() { return `printf \"tproxy_port=${F50_PORTS.tproxy}\\ndns_port=${F50_PORTS.dns}\\n\"`; }

async function kprReadOptions() {
  const result = await runShellWithRoot('if [ -f ' + shellQuote(CLASH_POLICY_OPTIONS_FILE) + ' ]; then cat ' + shellQuote(CLASH_POLICY_OPTIONS_FILE) + ' || exit 1; fi\n' + readF50TproxyPortCmd(), 10000);
  if (!result.success) {
    if (/^F50_OPERATION_(?:BUSY|RECOVERY_BUSY)$/m.test(String(result.content || ''))) {
      throw new Error('设备正忙：已有其他页面或操作正在占用设备锁，请稍后重试；配置未修改');
    }
    throw new Error('无法读取网络设置；配置未修改');
  }
  return parsePolicyOptionsText(String(result.content || ''));
}

// @f50-section:start kpr_read_connected
async function kprReadConnected(config = {}, options = {}) {
  const v6 = options.ipv6 === 'on';
  const result = await runShellWithRoot('ip -o -4 addr show' + (v6 ? ' && ip -o -6 addr show' : ''), 10000);
  if (!result.success) throw new Error('无法检查 F50 直连网段；配置未修改');
  const tun = String(config.tun && config.tun.device || 'KanoTun');
  const addresses = String(result.content || '').split('\n').map((line) => {
    const match = line.match(/^\s*\d+:\s+(\S+)\s+inet6?\s+(\S+)/);
    return match ? { iface: match[1].split('@')[0], cidr: match[2] } : null;
  }).filter((item) => item && item.iface !== tun && !/^(Mihomo|Meta|utun\d*|tun\d*)$/i.test(item.iface));
  if (!addresses.length) throw new Error('未读取到网络接口');
  if (options.traffic_mode === 'tun' && v6) {
    const tunV6 = Array.isArray(config.tun && config.tun['inet6-address']) && config.tun['inet6-address'].length
      ? config.tun['inet6-address']
      : (F50_FIXED_PROFILES.tun6?.tun?.['inet6-address'] || []);
    for (const cidr of tunV6) if (typeof cidr === 'string' && cidr.trim()) addresses.push({ iface: tun, cidr: cidr.trim() });
  }
  return addresses;
}

// @f50-section:end kpr_read_connected
// @f50-section:start kpr_shape
async function kprShapeRuntimeConfig(value, options = null, configSource = null) {
  options = options || await kprReadOptions();
  const stack = await verifyF50TunStack(options);
  const preserveConfig = (configSource === null ? await readConfigSource() : configSource) === 'subscription_original';
  if (!(await ensureOriginalSubscriptionService())) throw new Error('配置处理组件更新失败；配置未修改');
  const feature = KPR.fromOptions(options);
  const connected = feature.enabled && options.traffic_mode !== 'off' ? await kprReadConnected(value, options) : [];
  return KPR.runtime(value, options.traffic_mode === 'tun' ? { ...options, tun_stack: stack } : options, connected, preserveConfig, feature);
}

async function writeYamlObjectAtomic(yamlPath, objectValue, options = {}) {
  try {
    const value = yamlPath === CLASH_CONFIG ? await kprShapeRuntimeConfig(objectValue, options.runtimeOptions, options.configSource ?? null) : objectValue;
    return await kprBaseWriteYamlObjectAtomic(yamlPath, value, options);
  } catch (error) {
    return { ok: false, content: String(error && error.message || error), shell: null };
  }
}

// @f50-section:end kpr_shape
async function kprVerifySelection(options) {
  const feature = KPR.fromOptions(options);
  if (!feature.enabled || options.traffic_mode === 'off') return '';
  const live = await callMihomoApi('/configs', 'GET', null, null, 5);
  if (!live.success || String(JSON.parse(live.responseText || '{}').mode).toLowerCase() !== 'rule') throw new Error('私网定向代理要求核心实际运行在规则模式');
  const response = await callMihomoApi('/proxies', 'GET', null, null, 8);
    if (!response.success) throw new Error('无法读取代理组的实际出站');
  const payload = JSON.parse(response.responseText || '{}');
  return KPR.resolveSelection(payload.proxies || {}, feature.policy);
}

// 影响 config.yaml 与接管规则的字段；新增 options 字段必须在这里登记，
// 否则改了设置不会触发配置重建，表现为「设置不生效」。
const NETWORK_RUNTIME_FIELDS = ['traffic_mode', 'transparent', 'ipv6', 'tun_stack', 'dns_hijack', 'dns_port', 'private_route_enabled', 'private_route_cidrs', 'private_route_policy', 'tproxy_port'];
const NETWORK_EXTRA_FIELDS = ['quic_block', 'proxy_group'];
const NETWORK_LIST_FIELDS = ['deviceBypass', 'directDomain', 'directIp', 'proxyDomain', 'rejectDomain'];

function networkStateKey(state, { runtimeOnly = false } = {}) {
  const options = state.options || {};
  const keys = runtimeOnly ? NETWORK_RUNTIME_FIELDS : [...NETWORK_RUNTIME_FIELDS, ...NETWORK_EXTRA_FIELDS];
  const values = keys.map((key) => String(options[key] == null ? (key === 'tun_stack' ? 'auto' : '') : options[key]).trim());
  if (!runtimeOnly) for (const key of NETWORK_LIST_FIELDS) values.push(String(state[key] || '').trim());
  return JSON.stringify(values);
}

// @f50-section:start ipv6_state
async function normalizeIpv6DnsCapability(state) {
  if (!state?.options || state.options.traffic_mode === 'off' || state.options.ipv6 !== 'on' || state.options.dns_hijack !== 'on') return false;
  const probe = await runShellWithRoot(buildF50NatProbe(), 7000);
  if (!probe?.success || !/^F50_IPV6_NAT=0$/m.test(String(probe.content || ''))) return false;
  createToast('当前内核不支持 IPv6 NAT；已保留 IPv4 DNS 劫持，IPv6 接管仍保持开启。', 'yellow', 10000);
  return true;
}
async function verifyF50TunStack(options) {
  const stack = f50TunStack(options);
  const automatic = !options.tun_stack || options.tun_stack === 'auto';
  if (options.traffic_mode !== 'tun' || (!automatic && stack !== 'mips')) return stack;
  // 探针结果与内核版本强相关，不做跨调用缓存：换了内核后旧结果会让 stack 判断失真。
  const result = await runShellWithRoot(buildF50Tun6CompatFunctions() + '\nf50_check_mips_version', 5000);
  if (!result?.success) throw new Error('无法检查 Mihomo 版本；配置未修改。');
  if (/^F50_MIPS_VERSION_OK=1$/m.test(String(result.content || ''))) return 'mips';
  if (!/^F50_ERROR=mips_requires_mihomo_/m.test(String(result.content || ''))) throw new Error('无法检查 Mihomo 版本；配置未修改。');
  if (automatic) return stack;
  throw new Error(`mips 协议栈需要 Mihomo v${F50_MIPS_MIN_VERSION} 或以上；当前内核版本未通过检查。`);
}

// @f50-section:end ipv6_state
const policyTransactionFiles = () => [
  CLASH_DEVICE_BYPASS_FILE,
  CLASH_IPV6_BYPASS_SUFFIXES_FILE,
  CLASH_MAC_BYPASS_FILE,
  BOOT_FILE,
  CLASH_DIRECT_DOMAIN_FILE,
  CLASH_DIRECT_IP_FILE,
  CLASH_PROXY_DOMAIN_FILE,
  CLASH_REJECT_DOMAIN_FILE,
  CLASH_SAFE_DIRECT_DOMAIN_FILE,
  CLASH_SAFE_DIRECT_IP_FILE,
  CLASH_SAFE_PROXY_DOMAIN_FILE,
  CLASH_SAFE_REJECT_DOMAIN_FILE,
  CLASH_POLICY_OPTIONS_FILE,
  CLASH_SUB_RULE_MODE_FILE,
];

// @f50-section:start ipv6_preference
function syncConfigIpv6Preference(config, options = {}, { force = false } = {}) {
  if (!config || typeof config !== 'object' || Array.isArray(config)) return config;
  const wantIpv6 = options.ipv6 === 'on';
  if (force) {
    config.ipv6 = wantIpv6;
    if (config.dns == null || f50IsPlainObject(config.dns)) {
      config.dns = config.dns || {};
      config.dns.ipv6 = wantIpv6;
      const dns4 = ['223.5.5.5', '119.29.29.29'];
      const dns6 = ['2400:3200::1', '2402:4e00::'];
      const cur = Array.isArray(config.dns['default-nameserver']) ? config.dns['default-nameserver'] : null;
      if (wantIpv6 && cur && cur.length === 2 && cur[0] === dns4[0] && cur[1] === dns4[1]) {
        config.dns['default-nameserver'] = [...dns4, ...dns6];
      } else if (!wantIpv6 && cur && cur.length === 4 && cur[0] === dns4[0] && cur[1] === dns4[1] && cur[2] === dns6[0] && cur[3] === dns6[1]) {
        config.dns['default-nameserver'] = [...dns4];
      }
    }
  }
  if (options.traffic_mode === 'tun' && wantIpv6 && f50IsPlainObject(config.tun)) {
    if (!Array.isArray(config.tun['inet6-address']) || !config.tun['inet6-address'].length) {
      delete config.tun['inet6-address'];
    }
  }
  return config;
}

// @f50-section:end ipv6_preference
// @f50-section:start kpr_save_network
async function kprSaveNetworkState(previous, next) {
  let backup = '', policySnapshot = '', snapshotCommitted = false, snapshotRestored = false, saved = false, restartAttempted = false, wasRunning = false, configChanged = false;
  const applyNetwork = () => configChanged
    ? restartClashOk({ skipCheck: true })
    : reapplyPolicyRulesSilent({ ensureScript: false });
  try {
    operationStage('检查模式和网络设置', 0, 4);
    next = { ...next, options: { ...next.options } };
    const feature = KPR.fromOptions(next.options);
    next.options.private_route_enabled = feature.enabled ? 'on' : 'off';
    next.options.private_route_cidrs = feature.cidrs.join(' ');
    next.options.private_route_policy = feature.policy;
    next.options.transparent = next.options.traffic_mode === 'tproxy' ? 'on' : 'off';
    await normalizeIpv6DnsCapability(next);
    if (networkStateKey(previous) === networkStateKey(next)) {
      operationFinish(true, '网络设置未变更');
      if (activeCriticalOperation) activeCriticalOperation.finalToast = ['网络设置未变更', 'green'];
      else createToast('网络设置未变更', 'green');
      return true;
    }
    configChanged = networkStateKey(previous, { runtimeOnly: true }) !== networkStateKey(next, { runtimeOnly: true });
    const devices = normalizeDeviceBypassText(next.deviceBypass || '');
    if (devices.invalid.length) throw new Error('直连设备列表格式错误：' + devices.invalid.join('; '));
    // Preserve the list; PolicyTools disables its effect outside TProxy.
    next.deviceBypass = devices.text;
    const source = await readYamlObject(CLASH_CONFIG, 'config.yaml');
    if (!source.ok) throw new Error(source.message || '无法读取运行配置（config.yaml）');
    const sourceOrigin = typeof readConfigSource === 'function' ? await readConfigSource().catch(() => '') : '';
    const ipv6Toggled = (previous?.options?.ipv6 === 'on') !== (next.options.ipv6 === 'on');
    const configInput = syncConfigIpv6Preference(cloneJsonValue(source.value), next.options, {
      force: ipv6Toggled || (!['uploaded_config', 'subscription_original'].includes(sourceOrigin)),
    });
    const prepared = await kprShapeRuntimeConfig(configInput, next.options);
    wasRunning = !!(await getCorePid());
    if (wasRunning) await kprVerifySelection(next.options);
    if (configChanged) {
      backup = await createConfigRollbackPoint('network');
      if (!backup) throw new Error('无法创建 config.yaml 回滚点；操作已中止');
    }
    policySnapshot = `/data/kano_network_save_${Date.now()}_${createRandomString(6)}`;
    const snapshot = await runShellWithRoot(`set -e
umask 077
for old_tx in /data/kano_network_save_*; do
  [ -d "$old_tx" ] && [ ! -L "$old_tx" ] && [ -f "$old_tx/committed" ] && rm -rf "$old_tx" 2>/dev/null || true
done
TX=${shellQuote(policySnapshot)}
mkdir "$TX"
${fileSnapshotHelpersCmd(policyTransactionFiles())}
echo NETWORK_SNAPSHOT_READY`, 20000);
    if (!snapshot.success || !/^NETWORK_SNAPSHOT_READY$/m.test(String(snapshot.content || ''))) throw new Error('网络设置快照创建失败；新设置未保存');
    operationStage('写入设置与运行配置', 1, 4);
    saved = true;
    if (!(await kprBaseSavePolicyState(next, devices))) throw new Error('网络设置未保存');
    if (configChanged) {
      const written = await kprBaseWriteYamlObjectAtomic(CLASH_CONFIG, prepared, { label: 'config.yaml', backup: false });
      if (!written.ok) throw new Error(written.content || 'config.yaml 写入失败');
    }
    if (wasRunning) {
      operationStage('同步内核模式与接管规则', 2, 4);
      restartAttempted = true;
      if (!(await applyNetwork())) throw new Error('新设置未通过运行检查');
      await kprVerifySelection(next.options);
    }
    operationStage('确认模式已生效', 3, 4);
    const committed = await runShellWithRoot('touch ' + shellQuote(policySnapshot + '/committed'), 5000);
    if (!committed.success) throw new Error('无法确认网络设置已提交');
    invalidateStatusSnapshot();
    snapshotCommitted = true;
    Object.assign(previous, JSON.parse(JSON.stringify(next)));
    if (wasRunning) {
      try { await refreshDashboardAfterModeChange(); } catch (_) {}
    }
    if (next.options.traffic_mode === 'tun' && devices.text.trim()) createToast('TUN 模式已暂停直连设备生效，名单保留；切回 TProxy 后自动恢复', 'yellow', 8000);
    const message = wasRunning ? '网络设置已保存并应用' : '网络设置已保存；核心保持停止';
    operationFinish(true, message);
    const successToast = [message, 'green', 8000];
    if (activeCriticalOperation) activeCriticalOperation.finalToast = successToast;
    else createToast(...successToast);
    return true;
  } catch (error) {
    if (error.name === 'OperationCancelled' || activeCriticalOperation?.token.cancelled) return false;
    operationStage('应用失败，正在恢复原设置');
    let recovered = !saved;
    if (saved) {
      let restoredSettings = false, restoredConfig = !backup;
      try {
        const rollback = await runShellWithRoot(`set -e
TX=${shellQuote(policySnapshot)}
${fileSnapshotHelpersCmd(policyTransactionFiles(), 'restore')}
echo NETWORK_SETTINGS_RESTORED`, 20000);
        restoredSettings = !!rollback.success && /^NETWORK_SETTINGS_RESTORED$/m.test(String(rollback.content || ''));
      } catch (_) {}
      try { if (backup) restoredConfig = await restoreConfigRollbackPoint(backup, '网络设置', { showToast: false }); } catch (_) {}
      recovered = restoredSettings && restoredConfig;
      if (recovered && wasRunning && restartAttempted) {
        try { recovered = await applyNetwork(); } catch (_) { recovered = false; }
      }
      if (recovered) {
        snapshotRestored = true;
        await runShellWithRoot('touch ' + shellQuote(policySnapshot + '/committed'), 5000).catch(() => {});
      } else {
        try { await networkRescue({ showOutput: false }); } catch (_) {}
      }
    }
    operationFinish(false, recovered ? '应用失败，已恢复原设置' : '应用失败，且回滚未完成');
    createToast(safeTextToHtml(error.message || String(error)) + '<br>' +
      (recovered ? (saved ? '已恢复原设置与配置' : '新设置未应用') : '回滚失败；已尝试停止核心并清理规则，详见“状态与日志”'), recovered ? 'yellow' : 'red', 14000);
    return false;
  } finally {
    if (policySnapshot && (snapshotCommitted || snapshotRestored || !saved) && !(activeCriticalOperation && activeCriticalOperation.token.cancelled)) {
      try {
        const cleaned = await runShellWithRoot('rm -rf ' + shellQuote(policySnapshot), 10000);
        if (!cleaned.success) createToast('网络设置临时快照清理失败（不影响已保存的设置）：' + escapeHtml(policySnapshot), 'yellow', 10000);
      } catch (_) {}
    }
  }
}
// @f50-section:end kpr_save_network
