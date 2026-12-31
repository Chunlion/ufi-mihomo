    const updateSubProviders = async (sources, mode = SUB_RULE_MODE_TEMPLATE, convertMode = SUB_CONVERT_MODE_PROVIDER, opener) => {
  if (!(await ensureCompatBackend())) return false;
  const configSource = await readConfigSource();
  // 自定义配置（含 Gist 托管）先更新机场链接，再同步 Gist 链接内容，两类来源在同一次更新里刷新；
  // Gist 同步只在这个分支触发一次，不会与「Gist 加密同步」菜单的“同步”按钮叠加成重复下载。
  const cleanMode = normalizeSubRuleModeValue(mode);
  const cleanConvertMode = normalizeSubConvertModeValue(convertMode);
  const cleanSources = normalizeSubSourceList(sources);
  if (cleanMode === 'original' || configSource === 'subscription_original') {
    createToast('旧订阅原配置已保留；请先在订阅设置中迁移到本地模板，再更新', 'yellow', 8000);
    return false;
  }
  const customConfig = configSource === 'uploaded_config';
  if (!customConfig && !cleanSources.length) { createToast('没有已启用的订阅', 'red'); return false; }
  const read = await readYamlObject(CLASH_CONFIG, 'config.yaml');
  if (!read.ok) { createToast(safeTextToHtml(read.message || '无法读取配置'), 'red'); return false; }
  const definitions = read.value['proxy-providers'] || {};
  if (customConfig) {
    const storedSources = cleanSources.length ? cleanSources : normalizeSubSourceList(await readCurrentSubSources());
    // 自定义配置仍以配置内的地址为准；更换地址需要显式应用订阅设置。
    const addressDrift = storedSources.filter((source) => {
      const def = definitions[source.name];
      return def && def.type === 'http' && String(def.url || '') !== source.url;
    });
    if (addressDrift.length) {
      createToast(`订阅设置中的地址与当前自定义配置不一致（${safeTextToHtml(addressDrift.map((source) => source.name).join('、'))}）；本次仍按配置内的地址更新。<br>如需改用新地址，请在订阅设置中勾选“应用到自定义配置”后重新保存。`, 'yellow', 12000);
    }
    const localSources = storedSources.filter(source =>
      definitions[source.name]?.type === 'file' && definitions[source.name]?.path === `./proxies/${source.name}.yaml`);
    const converted = localSources.length ? await convertSubscriptionsLocally(localSources, { preserveNames: true }) : null;
    const conversionFailed = converted && (converted.failed || !converted.ok);
    if (conversionFailed) {
      const message = (converted.providers || []).find(provider => !provider.ok)?.message || '订阅下载失败';
      createToast(safeTextToHtml(message), 'red', 10000);
    }
    const hasProviders = Object.keys(definitions).length > 0;
    const refreshed = !conversionFailed && hasProviders ? await forceUpdateProvidersFromConfig({showToast:!converted,config:read.value,refreshRemote:true}) : null;
    const loaded = converted && !conversionFailed ? mergeLocalConversionReloadResult(converted, refreshed) : null;
    const ok = !conversionFailed && (!refreshed || refreshed.failed === 0) && (!loaded || loaded.failed === 0);
    if (converted && !conversionFailed) {
      const failedProvider = (loaded.providers || []).find(provider => !provider.ok) || (refreshed.providers || []).find(provider => !provider.ok);
      const message = failedProvider ? `${failedProvider.name}：${failedProvider.message || '节点来源更新失败'}` : '节点已下载，但核心节点加载检查失败';
      createToast(ok ? '节点已更新' : safeTextToHtml(message), ok ? 'green' : 'red', 8000);
    }
    // 机场链接先刷新，再同步 Gist 链接内容：两类来源在同一次更新里一起刷新；
    // 机场链接先做完，Gist 不可达时也不会白跑一趟。
    let gist = null;
    try { gist = await f50GistManaged(); }
    catch (error) { createToast(safeTextToHtml(error.message || String(error)), 'red', 10000); return false; }
    if (!gist) return hasProviders && ok;
    const synced = await f50GistUpdateSources(gist);
    if (synced && !ok) {
      const message = 'Gist 配置已更新，但节点来源更新失败';
      operationFinish(false, message);
      createToast(message, 'yellow', 8000);
    }
    return synced && ok;
  }
  const expectedType = cleanConvertMode === SUB_CONVERT_MODE_LOCAL ? 'file' : 'http';
  const managedNames = Object.keys(definitions).filter(name => isManagedProviderEntry(name, definitions[name]));
  const modeReady = managedNames.length === cleanSources.length && cleanSources.every(s =>
    managedNames.includes(s.name) && definitions[s.name].type === expectedType);
  const addressChanged = modeReady && expectedType === 'http' && cleanSources.some(source =>
    String(definitions[source.name].url || '') !== source.url);
  if (!modeReady || addressChanged) {
    // 数量/类型/路径不就绪时同样会重建：不提示的话，用户不知道自己手改的节点来源被覆盖了。
    createToast(addressChanged ? '订阅地址已变化；正在按新地址重建配置…' : '当前配置的节点来源与订阅设置不一致；正在按订阅设置重建配置…', 'yellow', 6000);
    return saveSubSources(await readCurrentSubSources({includeDisabled:true}), cleanMode, cleanConvertMode, {applyToCustom:true});
  }
  if (cleanConvertMode === SUB_CONVERT_MODE_PROVIDER) {
    const updated = await forceUpdateProvidersFromConfig({ showToast: false, config: read.value });
    if (providerUpdateNeedsLocalFallback(updated)) {
      return (await switchHttpProviderToLocal(cleanSources, cleanMode, { reason: 'HTTP 390', opener })).ok;
    }
    return showSubscriptionUpdateSelfCheck(cleanSources, cleanMode, updated, null, cleanConvertMode, opener);
  }
  // Download first. A failed request never enters the restart/rollback path.
  const converted = await convertSubscriptionsLocally(cleanSources);
  if (converted.failed || !converted.ok) {
    const message = (converted.providers || []).find(p => !p.ok)?.message || '订阅下载失败';
    operationFinish(false, message); createToast(safeTextToHtml(message), 'red', 10000); return false;
  }
  if (!(await getCorePid())) { operationFinish(true, '节点已保存；核心保持停止'); return true; }
  const applied = await reloadLocalSubscriptionProviders(cleanSources, converted);
  const ok = applied.failed === 0;
  operationFinish(ok, ok ? '节点已更新；核心未重启' : '节点已下载，但本地加载失败');
  const failedProvider = (applied.providers || []).find(provider => !provider.ok);
  const message = failedProvider ? `${failedProvider.name}：${failedProvider.message || '节点来源更新失败'}` : '节点已下载，但核心节点加载检查失败';
  createToast(ok ? '节点已更新' : safeTextToHtml(message), ok ? 'green':'red', 8000);
  return ok;
}
;

    const readCurrentSubSources = async ({ includeDisabled = false } = {}) => {
      const { stored } = await readSubscriptionFile();
      return includeDisabled ? stored : normalizeSubSourceList(stored);
    };

    const readSubscriptionFile = async (configSource) => {
      const source = await runShellWithRoot(subFileCmd());
      if (!source.success) {
        createToast(`无法读取订阅源；旧配置迁移未执行。<br>${safeTextToHtml(source.content || '')}`, 'red', 9000);
        appendTemplateFlowDebug('readCurrentSubSources failed before legacy migration');
        throw new Error('无法读取订阅列表；更新已停止');
      }
      const text = String(source.content || '');
      const stored = parseStoredSubSourcesFromText(text);
      const mode = parseSubRuleModeFromText(text);
      if (stored.length || mode === 'original' || /^# KANO_SUB_RULE_MODE=template[ \t]*\r?$/m.test(text)
        || ['subscription_original', 'uploaded_config'].includes(configSource ?? await readConfigSource())) {
        return { stored, mode, text };
      }
      // 迁移会改写文件，后续按新文件判定转换模式。
      return { stored: await migrateSubConfig(), mode };
    };

    const migrateSubConfig = async () => {
      const res = await runShellWithRoot(`
        if [ -f ${shellQuote(CLASH_CONFIG)} ]; then timeout 5s cat ${shellQuote(CLASH_CONFIG)}; fi
        `);
      if (!res.success || !res.content) return migrateLegacySubscriptionSources();
      const legacySources = parseLegacySubConfig(res.content);
      if (legacySources.length > 0) {
        if (!(await persistSubSourceState(legacySources, SUB_RULE_MODE_TEMPLATE, await readSavedSubConvertMode()))) {
          createToast('旧版订阅入口迁移失败；未使用未保存的订阅源。', 'red', 9000);
          appendTemplateFlowDebug(`legacy entrypoint persist failed sources=${legacySources.length}`);
          return [];
        }
        createToast('旧版订阅入口已迁移', 'yellow', 6500);
        appendTemplateFlowDebug(`legacy entrypoint migrated sources=${legacySources.length}`);
        return legacySources;
      }
      return await migrateLegacySubscriptionSources({ showToast: true });
    };

    const saveSubSources = async (sources, mode = SUB_RULE_MODE_TEMPLATE, convertMode = SUB_CONVERT_MODE_PROVIDER, { applyToCustom = false, applyTemplate = false, migrateLegacy = false, onProviderUpdate = null, subscriptionOptions = null } = {}) => {
  const cleanMode = normalizeSubRuleModeValue(mode);
  let cleanConvertMode = normalizeSubConvertModeValue(convertMode);
  let storedSources, cleanSources;
  try { ({ stored: storedSources, enabled: cleanSources } = validateSubscriptionMode(sources, cleanMode)); }
  catch (error) { operationFinish(false, error.message); createToast(safeTextToHtml(error.message), 'red', 9000); return false; }
  if (storedSources.some((source) => !isHttpUrl(source.url))) {
    operationFinish(false, '请输入有效的订阅链接');
    return false;
  }
  const invalidSubSource = cleanSources
    .map((source) => ({ source, check: validateLocalSubscriptionUrl(source.url) }))
    .find((item) => !item.check.ok);
  if (invalidSubSource) {
    const invalidMessage = invalidSubSource.check.message || '订阅地址无效';
    operationFinish(false, invalidMessage);
    createToast(safeTextToHtml(invalidMessage), 'red', 9000);
    return false;
  }
  operationStage('检查订阅和配置来源', 0, 5);
  const configSource = await readConfigSource();
  if (configSource === 'uploaded_config' && !applyTemplate) {
    const gist = await f50GistManaged();
    if (gist) return await f50GistUpdateSources(gist, storedSources);
  }
  const pauseHttpProviders = configSource === 'template.yaml' && !cleanSources.length;
  if (!storedSources.length && !subscriptionOptions && !pauseHttpProviders) { operationFinish(false, '请输入有效的订阅链接'); return false; }
  const legacyMigration = configSource === 'subscription_original' || await readCurrentSubRuleMode() === 'original';
  if (legacyMigration && (!migrateLegacy || !cleanSources.length)) {
    createToast('旧订阅原配置已保留；请启用订阅并确认迁移到本地模板', 'yellow', 8000);
    return false;
  }
  const settingsOnly = (!applyToCustom && configSource === 'uploaded_config') || !cleanSources.length;
  if (settingsOnly && !subscriptionOptions && !pauseHttpProviders) {
    const saved = await persistSubSourceState(storedSources, cleanMode, cleanConvertMode);
    operationFinish(saved, saved ? '订阅设置已保存；当前运行配置未更改' : '订阅设置保存失败');
    return saved;
  }
  const tx = `/data/kano_subscription_save_${Date.now()}_${createRandomString(6)}`;
  const bootSnapshot = tx + '/gist-boot';
  const paths = [CLASH_CONFIG, CLASH_SUB_URLS, CLASH_SUB_RULE_MODE_FILE, CLASH_POLICY_OPTIONS_FILE,
    CLASH_CONFIG_SOURCE_FILE, CLASH_TEMPLATE, CLASH_TEMPLATE_BASE, CLASH_RULE_OVERRIDE_APPLIED_JSON,
    ...(subscriptionOptions ? [CLASH_DIR + '/Tools/subscription-settings.json'] : []),
    ...cleanSources.map((source) => `${CLASH_PROXY_DIR}/proxies/${source.name}.yaml`)];
  const snapshot = await runShellWithRoot(`set -e
umask 077
TX=${shellQuote(tx)}
mkdir -p "$TX"
${fileSnapshotHelpersCmd(paths)}
${subscriptionOptions ? `BOOT_SOURCE=${shellQuote(BOOT_FILE)}
[ ! -L "$BOOT_SOURCE" ] || exit 1
[ -f "$BOOT_SOURCE" ] || BOOT_SOURCE=/dev/null
${gistBootBlockCmd()} > "$TX/gist-boot"` : ''}
echo SUBSCRIPTION_TRANSACTION_READY`, 20000);
  if (!snapshot.success || !String(snapshot.content || '').includes('SUBSCRIPTION_TRANSACTION_READY')) {
    operationFinish(false, '无法创建 config.yaml 回滚点；订阅未更改');
    return false;
  }
  let runtimeAttempted = false, wasRunning = false, restored = false, committed = false;
  let subscriptionOptionsAttempted = false, bootRestoreFailed = false, scheduleRestoreFailed = false;
  try {
    wasRunning = !!(await getCorePid());
    if (subscriptionOptions) {
      const staged = await stageTextBesideTarget(tx + '/options.json', JSON.stringify(subscriptionOptions), 'subscription options');
      if (!staged.ok) throw Error('订阅设置暂存失败');
      try {
        subscriptionOptionsAttempted = true;
        const saved = await f50GistExec(['subscription-save', staged.stagePath], 90000, '', runShellWithRoot);
        if (!saved.ok) throw Error(f50GistMessage(saved.code));
        subscriptionPreferences = saved;
        if (saved.rescueConfigured) cleanConvertMode = SUB_CONVERT_MODE_LOCAL;
      } finally { await runShellWithRoot('rm -f ' + shellQuote(staged.stagePath), 5000); }
    }
    if (!(await persistSubSourceState(storedSources, cleanMode, cleanConvertMode, { allowEmpty: !!subscriptionOptions || pauseHttpProviders }))) throw new Error('订阅设置保存失败');
    if (settingsOnly) {
      if (pauseHttpProviders) {
        const config = await readYamlObject(CLASH_CONFIG, 'config.yaml');
        if (!config.ok) throw Error(config.message || '无法读取运行配置');
        const entries = Object.entries(config.value['proxy-providers'] || {});
        const managedUrls = new Set(entries.filter(([name, provider]) =>
          isManagedProviderEntry(name, provider) && provider.type === 'http' && provider.url).map(([, provider]) => provider.url));
        const providers = entries.filter(([name, provider]) => provider?.type === 'http' && provider.interval !== 0
          && (isManagedProviderEntry(name, provider) || managedUrls.has(provider.url)));
        if (providers.length) {
          for (const [, provider] of providers) provider.interval = 0;
          const written = await kprBaseWriteYamlObjectAtomic(CLASH_CONFIG, config.value, { label: 'config.yaml', backup: false });
          if (!written.ok) throw Error(written.content || '暂停 HTTP Provider 定时刷新失败');
          if (wasRunning) {
            // Mihomo can leave the old provider timer running after a hot reload.
            operationStage('重启核心以暂停定时刷新');
            runtimeAttempted = true;
            if (!(await restartClashOk({ skipCheck: true }))) throw Error('暂停 HTTP Provider 定时刷新后启动失败');
          }
        }
      }
      committed = true;
      const message = pauseHttpProviders ? '订阅设置已保存；定时刷新已暂停，现有节点和规则已保留' : '订阅设置已保存；当前运行配置未更改';
      operationFinish(true, message);
      createToast(message, 'green');
      return true;
    }
    operationStage('根据本地模板生成配置', 1, 5);
    let conversion = null;
    if (cleanConvertMode === SUB_CONVERT_MODE_LOCAL) {
      conversion = await convertSubscriptionsLocally(cleanSources);
      if (onProviderUpdate) onProviderUpdate(conversion);
      if (conversion.failed > 0) throw new Error((conversion.providers || []).find((item) => !item.ok)?.message || '本地订阅转换失败');
    }
    if (!(await ensureTemplateProviders(cleanSources, { forceTemplate: true }))
      || !(await writeSubEntrypoint(cleanSources, { backup: false, convertMode: cleanConvertMode }))) {
      throw new Error('订阅配置生成失败');
    }
    operationStage('停止并启动已校验的新配置', 2, 5);
    if (!wasRunning) { const prepared=await f50Command('prepare',120000); if(!prepared.success)throw new Error(f50Error(prepared.content)); committed=true; invalidateStatusSnapshot(); operationFinish(true,'配置已保存；核心保持停止'); createToast('订阅已保存；核心未启动','green'); return true; }
    runtimeAttempted = true;
    if (!(await restartClashOk({ skipCheck: true }))) throw new Error('新配置未通过运行检查');
    operationStage('更新并确认节点来源', 3, 5);
    const providers = cleanConvertMode === SUB_CONVERT_MODE_LOCAL
      ? await reloadLocalSubscriptionProviders(cleanSources, conversion)
      : await forceUpdateProvidersFromConfig({ showToast: false });
    if (onProviderUpdate) onProviderUpdate(providers);
    if (cleanConvertMode === SUB_CONVERT_MODE_PROVIDER && providerUpdateNeedsLocalFallback(providers)) {
      const fallback = await switchHttpProviderToLocal(cleanSources, cleanMode, { reason: 'HTTP 390' });
      if (!fallback.ok) throw new Error('节点更新与本地转换回退均失败');
    } else if (providers.failed > 0) {
      const failures = (providers.providers || []).filter((item) => !item.ok);
      if (failures.length && failures.every((item) => item.errorType === 'update_pending')) {
        committed = true;
        invalidateStatusSnapshot();
        operationFinish(true, '配置已保存；节点更新仍待确认');
        createToast('配置已保存；节点更新仍待确认，请稍后重新检查', 'yellow', 9000);
        return true;
      }
      const failed = (providers.providers || []).find((item) => !item.ok);
      throw new Error(failed && failed.message || '节点来源更新失败');
    }
    committed = true;
    invalidateStatusSnapshot();
    const message = '已按本地模板更新订阅配置';
    operationFinish(true, message);
    createToast(message, 'green', 7000);
    return true;
  } catch (error) {
    if (error.name === 'OperationCancelled' || (activeCriticalOperation && activeCriticalOperation.token.cancelled)) return false;
    const firstFailure = sanitizeSubscriptionSecrets(activeCriticalOperation && activeCriticalOperation.failure || error.message || String(error));
    createToast(safeTextToHtml(firstFailure) + '<br>正在恢复原配置', 'red', 10000);
    operationStage('更新失败，正在恢复原配置');
    // Stop a timed-out provider update before restoring cache files it could still replace.
    let stopped = true;
    try { if (runtimeAttempted) stopped = await networkRescue({ showOutput: false }); } catch (_) { stopped = false; }
    if (!stopped) {
      operationFinish(false, '回滚失败：核心停止检查未通过；未重启核心，也未覆盖节点缓存');
      createToast('回滚已停止，备份保留于 ' + escapeHtml(tx), 'red', 15000);
      return false;
    }
    try {
    const rollback = await runShellWithRoot(`set -e
TX=${shellQuote(tx)}
${fileSnapshotHelpersCmd(paths, 'restore')}
echo SUBSCRIPTION_TRANSACTION_RESTORED`, 30000);
    restored = !!rollback.success && String(rollback.content || '').includes('SUBSCRIPTION_TRANSACTION_RESTORED');
    invalidateStatusSnapshot();
    if (restored && subscriptionOptionsAttempted) {
      bootRestoreFailed = true;
      try {
        const boot = await runShellWithRoot(removeBootLinesCmd({ restoreGistFrom: bootSnapshot }), 10000);
        bootRestoreFailed = !boot.success;
      } catch (_) {}
      try {
        await loadSubscriptionPreferences();
        const resumed = await f50GistExec(['start-daemon'], 10000, '', runShellWithRoot);
        scheduleRestoreFailed = !resumed.ok;
      } catch (_) { subscriptionPreferences = null; scheduleRestoreFailed = true; }
    }
    if (restored && runtimeAttempted && wasRunning) restored = await restartClashOk({ skipCheck: true });
    } catch (_) { restored = false; }
    if (!restored) await networkRescue({ showOutput: false });
    const message = firstFailure + (bootRestoreFailed ? '；开机调度未恢复，备份保留于 ' + tx : '')
      + (scheduleRestoreFailed ? '；当前自动更新调度未恢复，请重新保存订阅设置' : '');
    operationFinish(false, message + (restored ? '；已恢复原订阅与配置' : '；恢复失败'));
    createToast(safeTextToHtml(message) + '<br>' + (restored ? '已恢复原订阅与配置' : '回滚失败，备份保留于 ' + escapeHtml(tx)), 'red', 12000);
    return false;
  } finally {
    if (legacyMigration) {
      if (committed || (restored && !bootRestoreFailed)) await runShellWithRoot('touch ' + shellQuote(tx + '/committed'), 10000);
      createToast('迁移备份保留于 ' + escapeHtml(tx), 'yellow', 12000);
    }
    if (!legacyMigration && (committed || (restored && !bootRestoreFailed)) && !(activeCriticalOperation && activeCriticalOperation.token.cancelled)) {
      try { await runShellWithRoot('rm -rf ' + shellQuote(tx), 10000); } catch (_) {}
    }
  }
};

    const overwriteConfigByTemplate = async ({ confirm = true, opener } = {}) => {
      const configSource = await readConfigSource();
      if (!confirm && ['uploaded_config', 'subscription_original'].includes(configSource)) {
        createToast('当前配置已保留；如需改用模板，请在“配置与规则”中点击“应用模板”', 'yellow', 8000);
        return false;
      }
      const { stored: storedSources, mode: currentMode, text } = await readSubscriptionFile(configSource);
      const sources = normalizeSubSourceList(storedSources);
      const currentConvertMode = await readSavedSubConvertMode(text);
      if (currentMode == 'original' || configSource == 'subscription_original') {
        if (!confirm) {
          createToast('旧订阅原配置已保留；请先迁移到本地模板', 'yellow', 8000);
          return false;
        }
        if (!sources.length) { createToast('请先添加并启用订阅，再迁移到本地模板', 'yellow', 8000); return false; }
        const accepted = await askConfirm('mm_original_to_template', '迁移到本地模板？', '旧配置与来源文件会备份；规则和策略组改由本地模板提供，失败时恢复旧状态。', '迁移并应用', '取消', opener);
        if (!accepted) return false;
        return await saveSubSources(storedSources, SUB_RULE_MODE_TEMPLATE, currentConvertMode, { applyToCustom: true, migrateLegacy: true });
      }
      appendTemplateFlowDebug(`enter overwriteConfigByTemplate mode=${currentMode} convert=${currentConvertMode} sources=${sources.length}`);
      const sourceCheck = await inspectConfigNodeSource(sources);
      appendTemplateFlowDebug(`overwriteConfigByTemplate sourceCheck ok=${sourceCheck.ok ? '1' : '0'} source=${sourceCheck.source || ''} status=${sourceCheck.status || ''}`);
      if (!sourceCheck.ok) {
        createToast(sourceCheck.message, 'red', 10000);
        return false;
      }
      const hasTemplate = await hasUserTemplateYaml();
      const body = sourceCheck.source == 'saved_subscription'
        ? `将按 ${sources.length} 个已保存订阅与${hasTemplate ? '当前' : '默认'}模板重建运行配置。`
        : '将使用 template.yaml 中的节点或订阅重建运行配置';
      if (confirm) {
        const confirmed = await askConfirm(
          'mm_template_overwrite_confirm',
          '应用配置模板？',
          `${body}<br>校验或启动失败时会恢复旧配置。`,
          '开始应用',
          '取消',
          opener,
        );
        if (!confirmed) return false;
      }

      if (sourceCheck.source == 'saved_subscription') {
        createToast(hasTemplate
          ? '正在按配置模板生成 config.yaml…'
          : '正在按默认 F50 模板生成 config.yaml…', 'yellow');
        return await saveSubSources(storedSources, currentMode, currentConvertMode, { applyToCustom: true, applyTemplate: true });
      }

      if (!(await prepareTemplateFromBase(sources))) return false;
      const rollbackPath = await createConfigRollbackPoint('template_rebuild_embedded');
      if (rollbackPath === null) {
        createToast('无法创建 config.yaml 回滚点；模板未应用。', 'red', 9000);
        return false;
      }
      const stagePath = CLASH_CONFIG + '.kano_template_' + Date.now() + '_' + createRandomString(6);
      const staged = await runShellWithRoot('umask 077; cp ' + shellQuote(CLASH_TEMPLATE) + ' ' + shellQuote(stagePath), 15000);
      const committed = staged.success ? await commitStagedYaml({targetPath: CLASH_CONFIG, stagePath,
        label: 'config.yaml', backup: true, backupTag: 'template_embedded', configSource: 'template.yaml'}) : {ok:false, content:staged.content};
      const res = {success:committed.ok, content:committed.content};
      if (!res.success) {
        createToast(`模板覆写失败<br>${safeTextToHtml(res.content || '')}`, 'red', 8000);
        await restoreConfigRollbackPoint(rollbackPath, '应用配置模板');
        return false;
      }
      createToast('模板已写入；正在检查配置并重启核心…', 'yellow', 6500);
      if (!(await sanitizeConfigForTProxy({ showToast: false, errorToast: false }))) {
        const restored = await restoreConfigRollbackPoint(rollbackPath, '模板覆写', { showToast: false });
        createToast(
          restored ? '模板配置整理失败；已恢复上一份 config.yaml' : '模板配置整理失败，且 config.yaml 回滚失败',
          restored ? 'yellow' : 'red',
          10000,
        );
        return false;
      }
      const restarted = await restartClashWithConfigRollback(rollbackPath, '模板覆写后重启');
      if (restarted) {
        if (currentMode != SUB_RULE_MODE_TEMPLATE && !(await persistSubSourceState(
          storedSources, SUB_RULE_MODE_TEMPLATE, currentConvertMode, { allowEmpty: true },
        ))) {
          const restored = await restoreConfigRollbackPoint(rollbackPath, '保存模板模式');
          if (restored) await restartClashWithConfigRollback(rollbackPath, '恢复原配置');
          return false;
        }
        const providerUpdate = currentConvertMode == SUB_CONVERT_MODE_LOCAL
          ? buildProviderUpdateResult([])
          : await forceUpdateProvidersFromConfig({ showToast: false });
        await showSubscriptionUpdateSelfCheck([], SUB_RULE_MODE_TEMPLATE, providerUpdate, null, currentConvertMode, opener);
      }
      return restarted;
    };
