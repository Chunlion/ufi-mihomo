  const normalizeMac = (value = '') => {
    const text = String(value || '').replace(/#.*$/g, '').trim();
    if (!/^(?:[0-9a-f]{12}|(?:[0-9a-f]{2}:){5}[0-9a-f]{2}|(?:[0-9a-f]{2}-){5}[0-9a-f]{2}|(?:[0-9a-f]{4}\.){2}[0-9a-f]{4})$/i.test(text)) return '';
    const compact = text.replace(/[:.-]/g, '').toUpperCase();
    if (compact === '000000000000' || (parseInt(compact.slice(0, 2), 16) & 1)) return '';
    return compact.match(/.{2}/g).join(':');
  };







  const ensurePolicyToolsScript = async () => (await ensureCompatBackend()) && (await ensureOriginalSubscriptionService());

  const parsePolicyOptionsText = (text='')=>{
 const options={traffic_mode:'',transparent:'on',ipv6:'off',tun_stack:'auto',quic_block:'off',dns_hijack:'on',dns_port:String(F50_PORTS.dns),tproxy_port:String(F50_PORTS.tproxy),proxy_group:'Proxy'};
 for(const line of String(text).split(/\r?\n/)){const m=line.match(/^([A-Za-z0-9_]+)=(.*)$/);if(m)options[m[1]]=m[2]}
 if(!['tproxy','tun','off'].includes(options.traffic_mode))options.traffic_mode=options.transparent==='off'?'off':'tproxy';
 options.dns_port=String(F50_PORTS.dns);options.tproxy_port=String(F50_PORTS.tproxy);return options;
};

  const readPolicyState = async (run = runShellWithRoot) => {
    const res = await run(`
        set -e
        emit_policy_file() {
          name="$1"
          path="$2"
          [ -f "$path" ] || return 0
          if command -v timeout >/dev/null 2>&1; then
            timeout 5s awk -v prefix="KANO_POLICY_\${name}=" '{print prefix $0}' "$path"
          else
            awk -v prefix="KANO_POLICY_\${name}=" '{print prefix $0}' "$path"
          fi
        }
        emit_policy_file options ${shellQuote(CLASH_POLICY_OPTIONS_FILE)}
        emit_policy_file deviceBypass ${shellQuote(CLASH_DEVICE_BYPASS_FILE)}
        ${typeof CLASH_IPV6_BYPASS_SUFFIXES_FILE === 'string' && CLASH_IPV6_BYPASS_SUFFIXES_FILE ? `emit_policy_file ipv6Suffixes ${shellQuote(CLASH_IPV6_BYPASS_SUFFIXES_FILE)}` : ''}
        emit_policy_file deviceNotes ${shellQuote(CLASH_DEVICE_NOTES_FILE)}
        emit_policy_file directDomain ${shellQuote(CLASH_DIRECT_DOMAIN_FILE)}
        emit_policy_file directIp ${shellQuote(CLASH_DIRECT_IP_FILE)}
        emit_policy_file proxyDomain ${shellQuote(CLASH_PROXY_DOMAIN_FILE)}
        emit_policy_file rejectDomain ${shellQuote(CLASH_REJECT_DOMAIN_FILE)}
        `);
    if (!res.success) {
      if (/^F50_OPERATION_(?:BUSY|RECOVERY_BUSY)$/m.test(String(res.content || ''))) {
        throw new Error('设备正忙：已有其他页面或操作正在占用设备锁，请稍后重试；配置未修改');
      }
      throw new Error('无法读取网络设置；配置未修改');
    }
    const sections = {
      options: [],
      deviceBypass: [],
      ipv6Suffixes: [],
      deviceNotes: [],
      directDomain: [],
      directIp: [],
      proxyDomain: [],
      rejectDomain: [],
    };
    String(res.content || '').split('\n').forEach((line) => {
      const match = line.match(/^KANO_POLICY_(options|deviceBypass|ipv6Suffixes|deviceNotes|directDomain|directIp|proxyDomain|rejectDomain)=(.*)$/);
      if (match) sections[match[1]].push(match[2]);
    });
    const deviceBypass = sections.deviceBypass.join('\n');
    const isAutoExpandedSuffix = (line) => /#\s*kano-v6-suffix\s*$/i.test(String(line || ''));
    const staticDeviceLines = deviceBypass.split('\n').filter((line) => !isAutoExpandedSuffix(line));
    const deviceRows = [];
    const deviceRowKeys = new Set();
    for (const line of [...staticDeviceLines, ...sections.ipv6Suffixes]) {
      const addr = parseDeviceBypassLine(line).normalized;
      if (!addr) continue;
      const key = addr.toUpperCase();
      if (deviceRowKeys.has(key)) continue;
      deviceRowKeys.add(key);
      deviceRows.push(addr);
    }
    const notesText = sections.deviceNotes.join('\n').trim();
    // 备注文件损坏不能让整个网络设置面板打不开：回退为空表，保存时按新内容覆盖即可自愈。
    let savedNotes = {};
    let deviceNotesCorrupted = false;
    if (notesText) {
      try {
        savedNotes = JSON.parse(notesText);
      } catch (_) {
        savedNotes = {};
        deviceNotesCorrupted = true;
      }
      if (!savedNotes || typeof savedNotes !== 'object' || Array.isArray(savedNotes)) {
        savedNotes = {};
        deviceNotesCorrupted = true;
      }
    }
    const deviceNotes = { ...Object.fromEntries(readDeviceBypassNotes(staticDeviceLines.join('\n'))), ...savedNotes };
    return {
      options: parsePolicyOptionsText(sections.options.join('\n')),
      deviceBypass: deviceRows.join('\n') + (deviceRows.length ? '\n' : ''),
      deviceNotes,
      deviceNotesCorrupted,
      directDomain: sections.directDomain.join('\n'),
      directIp: sections.directIp.join('\n'),
      proxyDomain: sections.proxyDomain.join('\n'),
      rejectDomain: sections.rejectDomain.join('\n'),
    };
  };

  const updateModeBadge = (mode) => {
    const badge = document.querySelector('#mm_mode_badge');
    if (badge) badge.textContent = mode == 'tun' ? 'TUN' : (mode == 'off' ? 'Off' : 'TProxy');
  };

  const refreshModeBadge = async () => {
    try { updateModeBadge((await readStatusSnapshot()).trafficMode); }
    catch (error) { console.error('mode status unavailable', error); }
  };

  const normalizeIpLike = (value = '') => {
    const item = String(value || '').trim();
    try {
      const { text } = KPR.cidr(item);
      return item.includes('/') ? text : text.split('/')[0];
    } catch (_) { return ''; }
  };

  const normalizeIpv6SuffixLike = (value = '') => {
    const item = String(value || '').trim();
    if (!item.startsWith('::') || item.includes('/')) return '';
    const rest = item.slice(2);
    if (!rest || rest.includes('::')) return '';
    const rawGroups = rest.split(':');
    if (rawGroups.length < 1 || rawGroups.length > 4) return '';
    if (rawGroups.some((group) => !/^[0-9a-fA-F]{1,4}$/.test(group))) return '';
    const groups = rawGroups.map((group) => group.toLowerCase().replace(/^0+/, '') || '0');
    while (groups.length > 1 && groups[0] === '0') groups.shift();
    if (groups[0] === 'ffff' && groups.length >= 2) return '';
    if (groups.every((group) => group === '0') || (groups.length === 1 && groups[0] === '1')) return '';
    return '::' + groups.join(':');
  };

  const extractIpv6SuffixCandidate = (value = '') => {
    const item = String(value || '').trim().split('/')[0];
    if (!item || !item.includes(':')) return '';
    try {
      const parsed = KPR.cidr(item);
      if (parsed.family !== 6) return '';
      const groups = [];
      for (let i = 64; i < 128; i += 16) {
        groups.push(parseInt(parsed.bits.slice(i, i + 16), 2).toString(16));
      }
      while (groups.length > 1 && groups[0] === '0') groups.shift();
      if (groups.every((group) => group === '0') || (groups.length === 1 && groups[0] === '1')) return '';
      return '::' + groups.join(':');
    } catch (_) { return ''; }
  };

  const isBypassableIpv6Address = (value = '') => {
    const clean = String(value || '').trim().split('/')[0].toLowerCase();
    if (!clean || !clean.includes(':')) return false;
    if (clean === '::' || clean === '::1') return false;
    if (/^(?:fe[89ab][0-9a-f]|ff[0-9a-f]{2}):/.test(clean)) return false;
    if (/^::ffff:/.test(clean)) return false;
    return true;
  };
  // 旧版名单行内的备注在保存时迁入独立文件，地址是否绕过与备注分开维护。
  const deviceNoteText = (note = '') => String(note).replace(/[#\r\n]+/g, ' ').trim();
  const parseDeviceBypassLine = (line = '') => {
    const text = String(line);
    const commentAt = text.indexOf('#');
    const address = (commentAt >= 0 ? text.slice(0, commentAt) : text).trim();
    const note = commentAt >= 0 ? deviceNoteText(text.slice(commentAt + 1)) : '';
    let normalized = normalizeMac(address) || normalizeIpv6SuffixLike(address);
    if (address && !normalized) {
      const ip = normalizeIpLike(address);
      if (!ip.includes(':') || isBypassableIpv6Address(ip)) normalized = ip;
    }
    return { address, note, normalized };
  };
  const readDeviceBypassNotes = (value = '') => {
    const notes = new Map();
    String(value || '').split('\n').forEach((line) => {
      const parsed = parseDeviceBypassLine(line);
      if (parsed.normalized && parsed.note) notes.set(parsed.normalized.toUpperCase(), parsed.note);
    });
    return notes;
  };
  const normalizeDeviceBypassText = (value = '') => {
    const invalid = [], rows = new Set();
    String(value || '').split('\n').forEach((line, index) => {
      const { address, normalized } = parseDeviceBypassLine(line);
      if (!address) return;
      if (!normalized || /\s/.test(address)) invalid.push(`${index + 1}: ${address}`);
      else rows.add(normalized);
    });
    return { text: [...rows].map((row) => row + '\n').join(''), invalid };
  };
  const saveDeviceNotes = (notes = {}) =>
    saveOverrideText(CLASH_DEVICE_NOTES_FILE, JSON.stringify(notes, null, 2) + '\n', '设备备注');

  const normalizeDomainRuleText = (raw) => {
    const domain = raw.replace(/^\+\./, '').replace(/^\./, '').toLowerCase();
    return domain && `DOMAIN-SUFFIX,${domain}`;
  };

  const normalizeIpRuleText = (raw) => {
    const ip = normalizeIpLike(raw);
    if (!ip) return '';
    const v6 = ip.includes(':');
    const target = ip.includes('/') ? ip : ip + (v6 ? '/128' : '/32');
    return `${v6 ? 'IP-CIDR6' : 'IP-CIDR'},${target},no-resolve`;
  };

  const normalizePolicyRules = (value, normalize) => {
    const rules = new Set();
    for (const line of String(value || '').split('\n')) {
      const raw = line.trim();
      if (!raw || raw.startsWith('#')) continue;
      const rule = raw.includes(',') ? raw.replace(/\s+/g, '') : normalize(raw);
      if (rule) rules.add(rule + '\n');
    }
    return [...rules].join('');
  };

  const kprBaseSavePolicyState = async (state, normalizedDevice = normalizeDeviceBypassText(state.deviceBypass)) => {
    if (!state.options || !['tproxy', 'tun', 'off'].includes(state.options.traffic_mode) || !['auto', 'mixed', 'gvisor', 'system', 'mips'].includes(state.options.tun_stack || 'auto')) {
      createToast('流量模式或 TUN 协议栈无效', 'red', 8000);
      return false;
    }
    if (normalizedDevice.invalid.length > 0) {
      createToast(`直连设备列表格式错误：<br>${textToHtml(normalizedDevice.invalid.slice(0, 8).join('\n'))}`, 'red', 8000);
      return false;
    }
    const { traffic_mode: trafficMode } = state.options;
    let staticDeviceText = '', suffixBypassText = '', macMirrorText = '';
    for (const line of normalizedDevice.text.split('\n')) {
      if (!line) continue;
      if (normalizeIpv6SuffixLike(line)) suffixBypassText += line + '\n';
      else staticDeviceText += line + '\n';
      if (trafficMode === 'tproxy' && normalizeMac(line)) macMirrorText += line + '\n';
    }
    const proxyGroup = String(state.options.proxy_group || 'Proxy').replace(/[\r\n]/g, '').trim() || 'Proxy';
    const subRuleMode = await readCurrentSubRuleMode();
    const optionsText = [
      `traffic_mode=${trafficMode}`,
      `transparent=${trafficMode === 'tproxy' ? 'on' : 'off'}`,
      `ipv6=${state.options.ipv6 == 'on' ? 'on' : 'off'}`,
      `tun_stack=${state.options.tun_stack || 'auto'}`,
      `quic_block=${state.options.quic_block == 'on' ? 'on' : 'off'}`,
      `dns_hijack=${state.options.dns_hijack === 'on' ? 'on' : 'off'}`,
      `dns_port=${F50_PORTS.dns}`,
      `proxy_group=${proxyGroup}`,
      `private_route_enabled=${state.options.private_route_enabled || "off"}`,
      `private_route_cidrs=${state.options.private_route_cidrs || ""}`,
      `private_route_policy=${state.options.private_route_policy || ""}`,
      `KANO_SUB_RULE_MODE=${subRuleMode}`,
      '',
    ].join('\n');
    const writePolicy = (path, text) => `write_policy_file ${shellQuote(path)} 600 ${shellQuote(text)}`;
    const writeDomains = (path, text) => writePolicy(path, normalizePolicyRules(text, normalizeDomainRuleText));
    if (!(await ensurePolicyToolsScript({ syncStorage: false }))) return false;
    const bootEnabled = await checkIsBootUp();
    const res = await runShellWithRoot(`
        set -e
        ${fileTransactionHelpersCmd('kano_policy_save', policyTransactionFiles(), 'POLICY')}
        mkdir -p ${shellQuote(CLASH_POLICY_DIR)} ${shellQuote(CLASH_DIR + '/Tools')} ${shellQuote(CLASH_PROXY_DIR)}
        write_policy_file() {
          target="$1"
          mode="$2"
          value="$3"
          staged="$target.kano_new.$$"
          rm -f "$staged" 2>/dev/null || true
          printf '%s' "$value" > "$staged" || return 1
          chmod "$mode" "$staged" 2>/dev/null || true
          mv -f "$staged" "$target" || return 1
        }
        ${writePolicy(CLASH_DEVICE_BYPASS_FILE, staticDeviceText)}
        ${writePolicy(CLASH_IPV6_BYPASS_SUFFIXES_FILE, suffixBypassText)}
        ${writePolicy(CLASH_MAC_BYPASS_FILE, macMirrorText)}
        if [ -f ${shellQuote(BOOT_FILE)} ]; then
          BOOT_TMP=${shellQuote(`${BOOT_FILE}.kano`)}.$$
          awk -v line=${shellQuote(LEGACY_BOOT_MAC_BYPASS_LINE)} '$0 != line { print }' ${shellQuote(BOOT_FILE)} > "$BOOT_TMP" &&
            mv "$BOOT_TMP" ${shellQuote(BOOT_FILE)}
          rm -f "$BOOT_TMP" 2>/dev/null || true
        fi
        ${writeDomains(CLASH_DIRECT_DOMAIN_FILE, state.directDomain)}
        ${writePolicy(CLASH_DIRECT_IP_FILE, normalizePolicyRules(state.directIp, normalizeIpRuleText))}
        ${writeDomains(CLASH_PROXY_DOMAIN_FILE, state.proxyDomain)}
        ${writeDomains(CLASH_REJECT_DOMAIN_FILE, state.rejectDomain)}
        ${syncSafePolicyFilesCmd()}
        ${writePolicy(CLASH_POLICY_OPTIONS_FILE, optionsText)}
        ${writePolicy(CLASH_SUB_RULE_MODE_FILE, `KANO_SUB_RULE_MODE=${subRuleMode}\n`)}
        ${bootEnabled ? addBootLinesCmd() : ''}
        echo POLICY_STATE_COMMITTED
        touch "$TX/committed"
        trap - EXIT
        rm -rf "$TX" 2>/dev/null || true
        echo POLICY_STATE_SAVED
        `, 60 * 1000);
    const policyOutput = String(res.content || '');
    const committed = policyOutput.includes('POLICY_STATE_COMMITTED');
    if (committed) invalidateBinarySnapshot();
    if (!committed || !res.success || !policyOutput.includes('POLICY_STATE_SAVED')) {
      createToast(`策略配置保存失败<br>${safeTextToHtml(policyOutput)}`, 'red', 8000);
      return false;
    }
    if (!activeCriticalOperation) createToast('策略配置已保存', 'green');
    return true;
  };

  const applyPolicyToolsRules = async ({ ensureScript = true } = {}) => {
    if (ensureScript && !(await ensurePolicyToolsScript())) return false;
    if (!(await getCorePid())) {
      createToast('规则脚本已更新；核心未运行，接管规则未下发', 'yellow', 7000);
      return false;
    }
    const res = await runShellWithRoot(`${shellQuote(CLASH_POLICY_SCRIPT)} apply`);
    if (!res.success || !String(res.content || '').includes('POLICY_APPLY_OK')) {
      createToast(`策略规则应用失败<br>${safeTextToHtml(res.content || '')}`, 'red', 9000);
      return false;
    }
    createToast('策略规则已应用并生效', 'green', 7000);
    return true;
  };

  const reapplyPolicyRulesSilent = async ({ ensureScript = true } = {}) => {
    if (ensureScript && !(await ensurePolicyToolsScript())) return false;
    const config = await readYamlObject(CLASH_CONFIG, 'config.yaml');
    const mode = config.ok
      ? await callMihomoApi('/configs', 'PATCH', { mode: String(config.value.mode || 'rule').toLowerCase() })
      : { success: false, message: config.message };
    const res = mode.success
      ? await runShellWithRoot(`${shellQuote(CLASH_POLICY_SCRIPT)} apply 2>&1`)
      : { success: false, content: mode.message || mode.responseText };
    const ok = !!res.success && String(res.content || '').includes('POLICY_APPLY_OK');
    if (!ok) {
      const detail = sanitizeSubscriptionSecrets(String(res.content || '策略脚本未返回成功结果')).slice(-1800);
      const message = `网络策略应用失败：${detail}`;
      if (activeCriticalOperation) activeCriticalOperation.failure = message;
      createToast(safeTextToHtml(message), 'red', 12000);
    }
    return ok;
  };



  const readClientListText = async () => {
    const res = await runShellWithRoot(`
        mappings=${shellQuote(CLASH_IPV6_SNAT_MAPPINGS_FILE)}
        if [ -f "$mappings" ]; then sed 's/^/SNAT /' "$mappings" || exit 1; fi
        for bridge_dir in /sys/class/net/*/brif; do
          [ -d "$bridge_dir" ] || continue
          bridge="\${bridge_dir%/brif}"; bridge="\${bridge##*/}"
          for port_path in "$bridge_dir"/*; do
            [ -r "$port_path/port_no" ] || continue
            read -r port_no < "$port_path/port_no"
            printf 'PORT %s %s %s\\n' "$bridge" "\${port_path##*/}" "$port_no"
          done
          od -An -v -tu1 "\${bridge_dir%/brif}/brforward" 2>/dev/null | awk -v bridge="$bridge" '
            NF == 16 && $8 == 0 {
              printf "FDB %s %02X:%02X:%02X:%02X:%02X:%02X %d\\n", bridge, $1, $2, $3, $4, $5, $6, $7 + 256*$13
            }'
        done
        awk 'NR>1 && $3!="0x0" && $4!="00:00:00:00:00:00" {print $1, "dev", $6, "lladdr", $4}' /proc/net/arp 2>/dev/null
        ip -4 neigh show 2>/dev/null || exit 1
        if [ -f /proc/net/if_inet6 ]; then
          if [ -f "$mappings" ]; then
            addresses=$(ip -6 -o addr show scope global) || exit 1
            printf '%s\\n' "$addresses" | awk '$3=="inet6" && $4~/\\/64$/ {print "PREFIX", $2, $4}'
          fi
          ip -6 neigh show 2>/dev/null || exit 1
        fi
        `, 8000);
    if (!res.success) throw new Error('无法读取网络邻居');
    return String(res.content || '');
  };

  const isLinkLocalAddress = (ip) => /^fe[89ab][0-9a-f]:/i.test(String(ip || '')) || ip === '::1';
  const readClientDevices = (text) => {
    const devices = new Map(), bridgePorts = new Map(), macPorts = new Map();
    const snat = new Map(), prefixes = new Set(), mappings = new Map();
    for (const line of String(text || '').split('\n')) {
      if (line.startsWith('SNAT ')) {
        const [iface, rawMac, rawSuffix, label] = line.slice(5).split('|').map(value => value.trim());
        const mac = normalizeMac(rawMac), suffix = normalizeIpv6SuffixLike(rawSuffix);
        if (iface && mac && suffix && label) snat.set(iface + ' ' + mac + ' ' + suffix, label);
        continue;
      }
      const parts = line.trim().split(/\s+/);
      const [kind, bridge, name, portNo] = parts;
      if (kind === 'PREFIX') {
        prefixes.add(bridge + ' ' + KPR.cidr(name).bits.slice(0, 64));
        continue;
      }
      if (kind === 'PORT') {
        bridgePorts.set(bridge + ' ' + Number(portNo), name);
        continue;
      }
      if (kind === 'FDB') {
        macPorts.set(bridge + ' ' + normalizeMac(name), Number(portNo));
        continue;
      }
      const devAt = parts.indexOf('dev'), macAt = parts.indexOf('lladdr');
      if (devAt < 0 || macAt < 0 || parts.includes('FAILED') || parts.includes('INCOMPLETE')) continue;
      const iface = parts[devAt + 1];
      if (/^(?:lo|KanoTun|tun\d*|utun\d*|rmnet.*|ccmni.*|seth.*|dummy.*)$/i.test(iface)) continue;
      const ip = normalizeIpLike(kind);
      const mac = normalizeMac(parts[macAt + 1]);
      if (!ip || !mac) continue;
      if (snat.size && ip.includes(':') && !isLinkLocalAddress(ip)) {
        const suffix = extractIpv6SuffixCandidate(ip);
        const label = snat.get(iface + ' ' + mac + ' ' + suffix);
        // 邻居缓存可能比网桥转发表保留更久，按核验过的网桥、对端 MAC 和本地前缀识别。
        if (label && prefixes.has(iface + ' ' + KPR.cidr(ip).bits.slice(0, 64))) {
          mappings.set(ip, { ip, suffix, label });
          continue;
        }
      }
      const port = bridgePorts.get(iface + ' ' + macPorts.get(iface + ' ' + mac)) || iface;
      // 同一个路由器 MAC 可能代答多个邻居地址。
      const key = mac + ' ' + port;
      if (!devices.has(key)) devices.set(key, { mac, ips: [], port, router: false });
      const device = devices.get(key);
      if (!device.ips.includes(ip)) device.ips.push(ip);
      device.router ||= parts.includes('router');
    }
    for (const device of devices.values()) {
      // IPv4 在前、全局 IPv6 居中、链路本地最后：一眼能看到可路由地址。
      device.ips.sort((a, b) => isLinkLocalAddress(a) - isLinkLocalAddress(b));
      device.linkLocal = device.ips.filter(isLinkLocalAddress).length;
      device.routable = device.ips.length - device.linkLocal;
      const usb = /^(?:usb|rndis|ncm|ecm)\d*$/i.test(device.port);
      const wifi = /^(?:wlan|ap)\d+$/i.test(device.port);
      const label = usb ? (device.router ? '经 USB 路由器发现' : 'USB 邻居') : wifi ? 'Wi-Fi 邻居' : '接入方式未确认';
      device.source = label + '（' + device.port + '）';
    }
    return {
      devices: Array.from(devices.values()).sort((a, b) => a.mac.localeCompare(b.mac)),
      mappings: Array.from(mappings.values()).sort((a, b) => a.suffix.localeCompare(b.suffix)),
    };
  };
