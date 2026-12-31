// @part mode
  function validateSubscriptionMode(sources, mode) {
    if (normalizeSubRuleModeValue(mode) !== SUB_RULE_MODE_TEMPLATE) {
      throw new Error('订阅原配置模式已停用；请迁移到本地模板，原配置不会自动覆盖');
    }
    const stored = normalizeStoredSubSourceList(sources);
    return { stored, enabled: enabledSubSources(stored) };
  }



// @f50-section:end kpr_save_network
// @part user-agent
  let currentProviderUserAgent = KANO_PROVIDER_USER_AGENT;
  let providerUserAgentLoaded = false;

  const normalizeProviderUserAgent = (value = '') => {
    const normalized = String(value || '').trim();
    if (!normalized) return '';
    if (/[\x00-\x1f\x7f]/.test(normalized)) throw new Error('User-Agent 不能包含控制字符');
    if (normalized.length > 512) throw new Error('User-Agent 不能超过 512 个字符');
    return normalized;
  };

  const parseStoredProviderUserAgent = (value = '') => {
    let normalized = String(value || '').replace(/\r/g, '').split('\n')[0].trim();
    const legacyMatch = normalized.match(/^KANO_SUB_USER_AGENT\s*=\s*(.*)$/);
    if (legacyMatch) normalized = legacyMatch[1].trim();
    if (
      normalized.length >= 2 &&
      ((normalized.startsWith("'") && normalized.endsWith("'")) ||
        (normalized.startsWith('"') && normalized.endsWith('"')))
    ) {
      normalized = normalized.slice(1, -1).trim();
    }
    return normalizeProviderUserAgent(normalized);
  };

  const loadProviderUserAgent = async ({ fresh = false } = {}) => {
    if (!fresh && providerUserAgentLoaded) return currentProviderUserAgent;
    const res = await hostRunShellWithRoot.call(globalThis, `
        if [ -f ${shellQuote(CLASH_SUB_USER_AGENT_FILE)} ]; then
          sed -n '1p' ${shellQuote(CLASH_SUB_USER_AGENT_FILE)}
        fi
        `, 10 * 1000).then(f50ShellReply);
    if (!res.success) throw new Error('读取订阅 User-Agent 失败，未继续更新');
    try {
      currentProviderUserAgent =
        parseStoredProviderUserAgent(res.content || '') ||
        KANO_PROVIDER_USER_AGENT;
    } catch {
      currentProviderUserAgent = KANO_PROVIDER_USER_AGENT;
    }
    providerUserAgentLoaded = true;
    return currentProviderUserAgent;
  };

  const persistProviderUserAgent = async (value = '') => {
    let customValue = '';
    try {
      customValue = normalizeProviderUserAgent(value);
    } catch (e) {
      return { ok: false, value: currentProviderUserAgent, message: e.message || String(e) };
    }
    const res = await runShellWithRoot(`
        set -e
        TARGET=${shellQuote(CLASH_SUB_USER_AGENT_FILE)}
        mkdir -p ${shellQuote(`${CLASH_DIR}/Tools`)}
        if [ -z ${shellQuote(customValue)} ]; then
          rm -f "$TARGET"
        else
          NEW="$TARGET.kano_new.$$"
          trap 'rm -f "$NEW" 2>/dev/null || true' EXIT
          printf '%s\\n' ${shellQuote(customValue)} > "$NEW"
          chmod 600 "$NEW"
          mv -f "$NEW" "$TARGET"
          trap - EXIT
          stored="$(sed -n '1p' "$TARGET" 2>/dev/null | tr -d '\\r')"
          [ "$stored" = ${shellQuote(customValue)} ] || { echo "USER_AGENT_WRITE_VERIFY_FAILED"; exit 1; }
        fi
        echo USER_AGENT_SAVED
        `, 15 * 1000);
    if (!res.success) {
      return { ok: false, value: currentProviderUserAgent, message: res.content || '写入失败' };
    }
    currentProviderUserAgent = customValue || KANO_PROVIDER_USER_AGENT;
    providerUserAgentLoaded = true;
    return { ok: true, value: currentProviderUserAgent, custom: !!customValue, message: '' };
  };
// @part sources
  const providerNameFor = (index = 0) => `Provider${index + 1}`;
  let subscriptionPreferences = null;

  const loadSubscriptionPreferences = async () => {
    const settings = await f50GistExec(['subscription-status']);
    if (!settings.ok) {
      if (['invalid_command', 'components_missing'].includes(settings.code)) { subscriptionPreferences = null; return null; }
      throw Error(f50GistMessage(settings.code));
    }
    subscriptionPreferences = settings;
    return settings;
  };

  const readExistingSubscriptionNodes = async () => {
    const config = await readYamlObject(CLASH_CONFIG, 'config.yaml');
    if (!config.ok) throw Error('无法读取现有配置中的节点');
    const available = [];
    const append = (provider, nodes) => {
      for (const node of Array.isArray(nodes) ? nodes : []) {
        if (node?.name && node.type && node.server && !node['dialer-proxy']) available.push({ provider, node });
      }
    };
    append('配置内节点', config.value.proxies);
    for (const [name, provider] of Object.entries(config.value['proxy-providers'] || {})) {
      let nodes = provider.payload;
      // Mihomo stores an HTTP provider without an explicit path under proxies/<URL MD5>.
      const path = provider.path || (provider.type === 'http' && provider.url && typeof CryptoJS !== 'undefined' ? 'proxies/' + CryptoJS.MD5(provider.url).toString() : '');
      if (provider.type !== 'inline' && path) {
        const cached = await readYamlObject(path.startsWith('/') ? path : `${CLASH_DIR}/Proxy/${path.replace(/^\.\//, '')}`, '订阅节点缓存');
        if (cached.ok) nodes = cached.value.proxies;
      }
      append(name, nodes);
    }
    return available;
  };

  // 受管订阅槽位：名字与缓存路径必须成对匹配，手工 provider 不能混进订阅更新/模式判定。
  const isManagedProviderEntry = (name = '', provider = null) =>
    /^Provider[1-9]\d*$/.test(name) && !!provider && provider.path === `./proxies/${name}.yaml`;

  const normalizeSubUrl = (value = '') =>
    String(value).trim();

  const normalizeStoredSubSourceList = (sources = []) => {
    const rows = [];
    const seen = new Set();
    (sources || []).forEach((source) => {
      const url = normalizeSubUrl(typeof source === 'string' ? source : source?.url || '');
      if (!url || seen.has(url)) return;
      seen.add(url);
      rows.push({ url, name: providerNameFor(rows.length), enabled: source?.enabled !== false });
    });
    return rows;
  };

  const enabledSubSources = (stored) => stored.filter((source) => source.enabled)
    .map(({ url }, index) => ({ url, name: providerNameFor(index) }));
  const normalizeSubSourceList = (sources) => enabledSubSources(normalizeStoredSubSourceList(sources));

  const buildSubUrlsFileText = (
    sources = [],
    mode = SUB_RULE_MODE_TEMPLATE,
    convertMode = SUB_CONVERT_MODE_PROVIDER,
  ) => {
    const storedSources = normalizeStoredSubSourceList(sources);
    const cleanMode = normalizeSubRuleModeValue(mode);
    const cleanConvertMode = normalizeSubConvertModeValue(convertMode);
    let activeIndex = 0;
    return [
      `# KANO_SUB_RULE_MODE=${cleanMode}`,
      `# KANO_SUB_CONVERT_MODE=${cleanConvertMode}`,
      ...storedSources.map((source) => source.enabled
        ? `${source.url} ${providerNameFor(activeIndex++)}`
        : `${SUB_DISABLED_MARKER}${source.url}`),
    ].join('\n') + '\n';
  };

  const providerNamesForTemplate = (sources) => normalizeSubSourceList(sources).map((source) => source.name);

  const parseStoredSubSourcesFromText = (content = '') => {
    const sources = [];
    for (const raw of String(content || '').split('\n')) {
      const line = raw.trim();
      const disabled = line.startsWith(SUB_DISABLED_MARKER);
      if (!line || (line.startsWith('#') && !disabled)) continue;
      const entry = disabled ? line.slice(SUB_DISABLED_MARKER.length).trim() : line;
      const [url] = entry.split(/\s+/, 1);
      if (isHttpUrl(url)) sources.push({ url, enabled: !disabled });
    }
    return normalizeStoredSubSourceList(sources);
  };

  const normalizeSubRuleModeValue = (value = '') =>
    String(value || '').trim().toLowerCase() == 'original'
      ? 'original' : SUB_RULE_MODE_TEMPLATE;
  const readCurrentSubRuleMode = async () => {
    const res = await hostRunShellWithRoot.call(globalThis, `
      if [ -f ${shellQuote(CLASH_SUB_URLS)} ]; then
        sed -n '/^# KANO_SUB_RULE_MODE=/p' ${shellQuote(CLASH_SUB_URLS)} | head -n 1
      fi
    `, 10 * 1000).then(f50ShellReply);
    if (!res.success) throw new Error('读取订阅模式失败，未修改配置');
    return parseSubRuleModeFromText(res.content || '');
  };

  const parseSubRuleModeFromText = (content = '') => {
    const match = String(content || '').match(/^# KANO_SUB_RULE_MODE=(\S+)\s*$/m);
    return normalizeSubRuleModeValue(match ? match[1] : '');
  };

  const readConfigSource = async () => {
    const res = await hostRunShellWithRoot.call(globalThis, `
      if [ -f ${shellQuote(CLASH_CONFIG_SOURCE_FILE)} ]; then
        sed -n 's/^KANO_CONFIG_SOURCE=//p' ${shellQuote(CLASH_CONFIG_SOURCE_FILE)} | head -n 1
      fi
    `, 10 * 1000).then(f50ShellReply);
    if (!res.success) throw new Error('读取配置来源失败，未修改配置');
    return String(res.content || '').trim();
  };
  const normalizeSubConvertModeValue = (value = '') =>
    String(value || '').trim().toLowerCase() === SUB_CONVERT_MODE_LOCAL
      ? SUB_CONVERT_MODE_LOCAL : SUB_CONVERT_MODE_PROVIDER;

  const parseSubConvertModeFromText = (content = '') => {
    const match = String(content || '').match(/^# KANO_SUB_CONVERT_MODE=(\S+)\s*$/m);
    return normalizeSubConvertModeValue(match ? match[1] : '');
  };

  const subFileCmd = (reader = 'timeout 5s cat') => `
    if [ -f ${shellQuote(CLASH_SUB_URLS)} ]; then ${reader} ${shellQuote(CLASH_SUB_URLS)} || exit 1; fi
    if [ -s ${shellQuote(CLASH_CONFIG)} ]; then printf '\\nKANO_CONFIG_PRESENT=1\\n'; fi`;

  const readSavedSubConvertMode = async (text) => {
    if (text === undefined) {
      const res = await hostRunShellWithRoot.call(globalThis, subFileCmd('cat'), 10000).then(f50ShellReply);
      if (!res.success) throw new Error('读取订阅转换模式失败，未修改配置');
      text = String(res.content || '');
    }
    const match = text.match(/^# KANO_SUB_CONVERT_MODE=(provider|local)\s*$/im);
    if (match) return normalizeSubConvertModeValue(match[1]);
    if (!/^KANO_CONFIG_PRESENT=1$/m.test(text)) return SUB_CONVERT_MODE_PROVIDER;
    const read = await readYamlObject(CLASH_CONFIG, 'config.yaml');
    if (!read.ok) throw new Error(read.message || '读取历史订阅模式失败，未修改配置');
    const types = Object.entries(read.value['proxy-providers'] || {})
      .filter(([name, provider]) => isManagedProviderEntry(name, provider))
      .map(([, provider]) => provider.type);
    return types.length > 0 && types.every((type) => type === 'file')
      ? SUB_CONVERT_MODE_LOCAL : SUB_CONVERT_MODE_PROVIDER;
  };
