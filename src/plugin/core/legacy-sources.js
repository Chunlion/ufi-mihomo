    const parseLegacySubConfig = (content = '') => {
      const first = String(content).split('\n').map((line) => line.trim()).find((line) => line && !line.startsWith('#'));
      const urls = first ? first.split(/\s+/) : [];
      return urls.every(isHttpUrl) ? urls.map((url, index) => ({ url, name: providerNameFor(index) })) : [];
    };

    const parseLegacySubUrlsFromText = (content = '') => {
      const urls = String(content || '').match(/https?:\/\/[^\s"'<>]+/g) || [];
      return normalizeSubSourceList(urls);
    };


    const clearSubSourceFile = async ({ alreadySaved = false, quiet = false } = {}) => {
      const saved = alreadySaved || await persistSubSourceState(
        [],
        await readCurrentSubRuleMode(),
        await readSavedSubConvertMode(),
        { allowEmpty: true },
      );
      if (saved) {
        await runShellWithRoot(`
          rm -f ${shellQuote(KANO_SUBSCRIPTION_RAW)} ${shellQuote(KANO_SUBSCRIPTION_YAML)} ${shellQuote(KANO_SUBSCRIPTION_MODE_CHECK)} 2>/dev/null || true
          `);
        if (!quiet) createToast('订阅源已清空，现有节点和规则已保留', 'green');
        await refreshRuleModeStatus();
      } else {
        createToast('清空订阅源失败；订阅源未改动', 'red');
      }
      return saved;
    };

    const ensureTemplateProviders = async (sources, options = {}) => {
      // Interval settings only tune the generated providers; an unreadable settings file must not
      // stop template generation, which the subscription dialog reports separately.
      try { await loadSubscriptionPreferences(); } catch (_) {}
      const cleanSources = normalizeSubSourceList(sources);
      appendTemplateFlowDebug(`enter ensureTemplateProviders sources=${cleanSources.length} forceTemplate=${options && options.forceTemplate ? '1' : '0'}`);
      const { forceTemplate = false } = options;
      if (!forceTemplate && !(await hasUserTemplateYaml())) return true;
      if (!(await prepareTemplateFromBase(cleanSources))) {
        appendTemplateFlowDebug('ensureTemplateProviders failed at prepareTemplateFromBase');
        return false;
      }
      return true;
    };

    const writeSubEntrypoint = async (
      sources,
      { backup = true, convertMode = SUB_CONVERT_MODE_PROVIDER } = {},
    ) => {
      const cleanSources = normalizeSubSourceList(sources);
      appendTemplateFlowDebug(`enter writeSubEntrypoint sources=${cleanSources.length}`);
      if (cleanSources.length == 0) return false;
      const ok = await writeRuntimeConfigFromTemplate(cleanSources, {
        backup,
        showToast: false,
        forceTemplate: true,
        localProviderFiles: normalizeSubConvertModeValue(convertMode) == SUB_CONVERT_MODE_LOCAL,
      });
      appendTemplateFlowDebug(`leave writeSubEntrypoint ok=${ok ? '1' : '0'}`);
      return ok;
    };

    const providerUpdateNeedsLocalFallback = (providerResult = {}) =>
      Array.isArray(providerResult && providerResult.providers) && providerResult.providers.some((item) => {
        if (!item || item.ok) return false;
        if (item.errorType == 'upstream_390') return true;
        return /(?:HTTP|status(?: code)?)\s*[:=]?\s*390\b/i.test(`${item.message || ''}\n${item.rawMessage || ''}`);
      });

    const switchHttpProviderToLocal = async (
      cleanSources,
      cleanMode = SUB_RULE_MODE_TEMPLATE,
      { reason = 'HTTP 390', opener } = {},
    ) => {
      const sources = normalizeSubSourceList(cleanSources);
      if (sources.length == 0) return { ok: false, conversion: buildProviderUpdateResult([]) };
      createToast(`HTTP Provider 更新失败（${escapeHtml(reason)}）；正在改用设备本地下载与转换…`, 'yellow', 10000);
      appendTemplateFlowDebug(`provider_auto_local_fallback enter reason=${reason} sources=${sources.length}`);
      const storedSources = await readCurrentSubSources({ includeDisabled: true });
      const stored = storedSources.length > 0 ? storedSources : sources;
      let conversion = buildProviderUpdateResult([]);
      // Reuse the subscription transaction: it snapshots settings, config, caches and runtime state.
      const ok = await saveSubSources(stored, cleanMode, SUB_CONVERT_MODE_LOCAL, {
        applyToCustom: true,
        onProviderUpdate: (result) => { conversion = result; },
      });
      if (ok) {
        appendTemplateFlowDebug('provider_auto_local_fallback success convert=local');
        createToast('已自动切换为设备本地转换，节点恢复可用', 'green', 10000);
        await showSubscriptionUpdateSelfCheck(sources, cleanMode, conversion, null, SUB_CONVERT_MODE_LOCAL, opener);
      }
      return { ok, conversion };
    };

    const readLegacySubscriptionSources = async () => {
      const res = await runShellWithRoot(`
        set +e
        CONFIG=${shellQuote(CLASH_CONFIG)}
        SUB_YAML=${shellQuote(KANO_SUBSCRIPTION_YAML)}
        RAW=${shellQuote(KANO_SUBSCRIPTION_RAW)}
        SOURCE_FILE=${shellQuote(CLASH_CONFIG_SOURCE_FILE)}
        YQ=${shellQuote(`${CLASH_DIR}/Tools/yq_linux_arm64`)}
        ${prepareYqRuntimeCmd()}
        config_source="$(grep -m 1 '^KANO_CONFIG_SOURCE=' "$SOURCE_FILE" 2>/dev/null | sed 's/^KANO_CONFIG_SOURCE=//' | tr -d '\\r')"
        [ -n "$config_source" ] || config_source="unknown"
        echo "LEGACY_CONFIG_SOURCE=$config_source"
        [ "$config_source" = "subscription_yaml" ] && echo "LEGACY_DETECTED=1"
        for FILE in "$CONFIG" "$SUB_YAML" "$RAW"; do
          [ -s "$FILE" ] || continue
          echo "LEGACY_FILE=$FILE"
          if [ "$FILE" = "$SUB_YAML" ] || [ "$FILE" = "$RAW" ]; then
            echo "LEGACY_DETECTED=1"
          fi
          first_line="$(sed -n '1p' "$FILE" 2>/dev/null | tr -d '\\r' | sed 's/^[[:space:]]*//')"
          if echo "$first_line" | grep -Eq '^https?://'; then
            echo "LEGACY_ENTRYPOINT_BEGIN"
            sed -n '1,2p' "$FILE" 2>/dev/null
            echo "LEGACY_ENTRYPOINT_END"
            echo "LEGACY_DETECTED=1"
          fi
          if [ -x "$YQ" ]; then
            "$YQ" e -r '[(."proxy-providers" // {})[] | (.url // "")] | .[]' "$FILE" 2>/dev/null |
              grep -E '^https?://' |
              sed 's/^/LEGACY_PROVIDER_URL=/'
          fi
        done
        `, 15 * 1000);
      const content = String(res.content || '');
      const providerSources = content
        .split('\n')
        .filter((line) => line.startsWith('LEGACY_PROVIDER_URL='))
        .map((line) => line.replace(/^LEGACY_PROVIDER_URL=/, ''));
      const entrypointBlocks = [];
      let inEntrypoint = false;
      let currentBlock = [];
      content.split('\n').forEach((line) => {
        if (line == 'LEGACY_ENTRYPOINT_BEGIN') {
          inEntrypoint = true;
          currentBlock = [];
          return;
        }
        if (line == 'LEGACY_ENTRYPOINT_END') {
          inEntrypoint = false;
          entrypointBlocks.push(currentBlock.join('\n'));
          currentBlock = [];
          return;
        }
        if (inEntrypoint) currentBlock.push(line);
      });
      const entrypointSources = entrypointBlocks.flatMap((block) => parseLegacySubConfig(block));
      const fallbackSources = entrypointBlocks.flatMap((block) => parseLegacySubUrlsFromText(block));
      const providerSourcesClean = normalizeSubSourceList(providerSources);
      const entrypointSourcesClean = normalizeSubSourceList(entrypointSources);
      const fallbackSourcesClean = normalizeSubSourceList(fallbackSources);
      const sources = providerSourcesClean.length > 0
        ? providerSourcesClean
        : (entrypointSourcesClean.length > 0 ? entrypointSourcesClean : fallbackSourcesClean);
      return {
        legacyDetected: /(^|\n)LEGACY_DETECTED=1(\n|$)/.test(content),
        sources,
        content,
      };
    };

    const migrateLegacySubscriptionSources = async ({ showToast = true } = {}) => {
      const legacy = await readLegacySubscriptionSources();
      const cleanSources = normalizeSubSourceList(legacy.sources || []);
      if (cleanSources.length == 0) {
        if (legacy.legacyDetected && showToast) {
          createToast('检测到旧直通模式残留，但未找到可迁移的订阅链接；请重新保存订阅链接。', 'yellow', 9000);
        }
        return [];
      }
      if (!(await persistSubSourceState(cleanSources, SUB_RULE_MODE_TEMPLATE))) {
        if (showToast) createToast('旧直通模式迁移失败：订阅链接写入失败', 'red', 9000);
        return [];
      }
      appendTemplateFlowDebug(`legacy subscription migrated sources=${cleanSources.length}`);
      if (showToast) {
        createToast(`已迁移旧直通模式：${cleanSources.length} 个订阅链接已写入 subscription_urls.txt`, 'yellow', 8000);
      }
      return cleanSources;
    };

    const inspectConfigNodeSource = async (
      sources,
      { requireSavedSubscription = false } = {},
    ) => {
      const cleanSources = normalizeSubSourceList(sources);
      if (cleanSources.length > 0) {
        return {
          ok: true,
          source: 'saved_subscription',
          sources: cleanSources,
          message: `已检测到 ${cleanSources.length} 个已保存订阅链接。`,
        };
      }

      const nodeCheck = await inspectTemplateNodeSources();
      if (nodeCheck.hasNodes) {
        if (requireSavedSubscription) {
          return {
            ok: true,
            source: 'template_embedded',
            sources: [],
            nodeCheck,
            requiresTemplateRebuild: true,
            message: '未保存订阅链接；将使用 template.yaml 内嵌节点或带 URL 的 proxy-providers 生成 config.yaml',
          };
        }
        return {
          ok: true,
          source: 'template_embedded',
          sources: [],
          nodeCheck,
          message: 'template.yaml 包含内嵌节点或带 URL 的 proxy-providers。',
        };
      }

      const detail = nodeCheck.status == 'missing'
        ? 'template.yaml 不存在。'
        : nodeCheck.status == 'invalid'
          ? `template.yaml 解析失败<br>${safeTextToHtml(nodeCheck.content || '')}`
          : 'template.yaml 未包含 proxies 节点或带 URL 的 proxy-providers';
      return {
        ok: false,
        source: 'none',
        sources: [],
        nodeCheck,
        message: `没有可用节点来源：未保存订阅链接，${detail}<br>请先点“订阅设置”添加并保存订阅，或在“配置与规则”中上传包含节点的 template.yaml`,
      };
    };

    const inspectSubscriptionRuntimeConfig = async (sources = [], mode = SUB_RULE_MODE_TEMPLATE, convertMode = SUB_CONVERT_MODE_PROVIDER) => {
  const cleanSources = normalizeSubSourceList(sources), cleanMode = normalizeSubRuleModeValue(mode);
  const cleanConvertMode = normalizeSubConvertModeValue(convertMode);
  const [read, meta, ua] = await Promise.all([
    readYamlObject(CLASH_CONFIG, 'config.yaml'),
    runShellWithRoot(`
      [ ! -r ${shellQuote(CLASH_SUB_URLS)} ] || sed -n -e 's/^# KANO_SUB_RULE_MODE=/mode=/p' -e 's/^# KANO_SUB_CONVERT_MODE=/convert=/p' ${shellQuote(CLASH_SUB_URLS)}
      [ ! -r ${shellQuote(CLASH_CONFIG_SOURCE_FILE)} ] || sed -n 's/^KANO_CONFIG_SOURCE=/source=/p' ${shellQuote(CLASH_CONFIG_SOURCE_FILE)}
      echo SUBSCRIPTION_META_READ
    `, 8000),
    loadProviderUserAgent(),
  ]);
  const data = parseKeyValueOutput(meta.content || ''), config = read.ok ? read.value : {};
  const readable = !!read.ok && !!meta.success && String(meta.content || '').includes('SUBSCRIPTION_META_READ');
  const providers = isPlainYamlObject(config['proxy-providers']) ? config['proxy-providers'] : {};
  const issues = [];
  if (!read.ok) issues.push(read.message || '无法读取运行配置');
  if (!meta.success || !String(meta.content || '').includes('SUBSCRIPTION_META_READ')) issues.push('无法读取订阅标记');
  const modeLineOk = data.mode === cleanMode, convertModeOk = data.convert === cleanConvertMode;
  const managedProviders = Object.entries(providers).filter(([name, provider]) => isManagedProviderEntry(name, provider));
  const providerCount = managedProviders.length;
  const providerUrlCount = managedProviders.filter(([, provider]) => /^https?:\/\//.test(String(provider.url || ''))).length;
  const rulesCount = Array.isArray(config.rules) ? config.rules.length : 0;
  const proxyGroupsCount = Array.isArray(config['proxy-groups']) ? config['proxy-groups'].length : 0;
  let missingUrls = 0, providerShapeErrors = 0;
  if (!modeLineOk) issues.push('配置来源标记不一致');
  if (!convertModeOk) issues.push('节点处理方式标记不一致');
  {
    const local = cleanConvertMode === SUB_CONVERT_MODE_LOCAL;
    for (const source of cleanSources) {
      const p = providers[source.name] || {};
      if (p.type !== (local ? 'file' : 'http') || p.path !== './proxies/' + source.name + '.yaml') providerShapeErrors++;
      if (!local) {
        if (p.url !== source.url) missingUrls++;
        if (!p.header || !Array.isArray(p.header['User-Agent']) || p.header['User-Agent'][0] !== (ua || currentProviderUserAgent)) providerShapeErrors++;
      }
    }
    if (providerCount !== cleanSources.length || providerUrlCount !== (local ? 0 : cleanSources.length)) issues.push('节点来源数量不一致');
    if (missingUrls || providerShapeErrors) issues.push('订阅 URL、类型、路径或 User-Agent 不一致');
    if (!rulesCount || !proxyGroupsCount) issues.push('规则或策略组为空');
    if (cleanSources.length && data.source !== 'template.yaml') issues.push('当前配置不是由本地模板生成');
  }
  return { ok: !issues.length, readable, config: read.ok ? config : null, status: !readable ? 'read_failed' : issues.length ? 'invalid' : 'ok', providerCount, providerUrlCount,
    rulesCount, proxyGroupsCount, missingUrls, providerShapeErrors, modeLineOk, convertModeOk,
    convertMode: cleanConvertMode, configSource: data.source || 'unknown', issues, content: '' };
}
;

    const mergeProviderUpdateResults = (previousResult, retryResult) => {
      const merged = new Map();
      ((previousResult && previousResult.providers) || []).forEach((item) => merged.set(item.name, item));
      ((retryResult && retryResult.providers) || []).forEach((item) => merged.set(item.name, item));
      return buildProviderUpdateResult([...merged.values()], {
        controllerInfo: retryResult && retryResult.controllerInfo || previousResult && previousResult.controllerInfo || null,
        corePid: retryResult && Object.prototype.hasOwnProperty.call(retryResult, 'corePid')
          ? retryResult.corePid
          : previousResult && previousResult.corePid || '',
        apiStatusCode: retryResult && retryResult.apiStatusCode || previousResult && previousResult.apiStatusCode || 0,
      });
    };
