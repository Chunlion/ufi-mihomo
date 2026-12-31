    const showSubscriptionUpdateResultDialog = ({
      sources,
      mode,
      convertMode,
      configValidationResult,
      providerUpdateResult,
      configSummary,
      controllerText,
      issueText,
      diagnosticSummary,
      repairable,
      opener,
    }) => {
      const outcome = deriveSubscriptionUpdateOutcome(configValidationResult, providerUpdateResult);
      const {
        providerResult,
        providerNotRun,
        providerOk,
        failedProviders,
        allOk,
        title,
        color,
        summary,
      } = outcome;
      createToast(summary, color, 7000);

      const providerRows = providerResult.total > 0
        ? providerResult.providers.map((item) => {
          const cacheText = item.ok
            ? (Number.isInteger(item.proxyCount)
              ? (Number.isInteger(item.previousProxyCount)
                ? `更新前 ${item.previousProxyCount} 个 → 当前 ${item.proxyCount} 个${item.countUnchanged ? '（数量与更新前一致）' : ''}`
                : `当前节点：${item.proxyCount} 个`)
              : '节点缓存：已更新')
            : item.cacheAvailable
              ? (Number.isInteger(item.proxyCount)
                ? `本次更新失败；继续使用缓存的 ${item.proxyCount} 个节点`
                : '本次更新失败；继续使用原节点缓存')
              : item.proxyCount === 0
                ? '本次更新失败；当前节点缓存为空'
                : '本次更新失败；无法读取节点缓存状态';
          const technical = item.rawMessage
            ? `<details style="margin-top:6px;"><summary>展开技术详情</summary><pre style="margin:6px 0 0;white-space:pre-wrap;overflow-wrap:anywhere;word-break:break-word;">${escapeHtml(sanitizeSubscriptionSecrets(item.rawMessage).slice(0, 1200))}</pre></details>`
            : '';
          return `<div style="padding:9px 10px;border:1px solid rgba(148,163,184,.25);border-radius:9px;overflow-wrap:anywhere;word-break:break-word;">
            <b>${escapeHtml(item.name)}</b><br>
            状态：${item.ok ? '成功' : String(item.errorType || '').startsWith('not_run_') ? '未执行' : '失败'}<br>
            尝试次数：${item.attempts}<br>
            ${item.ok ? '' : `原因：${escapeHtml(item.message)}<br>`}
            ${item.urlMasked ? `服务器：${escapeHtml(item.urlMasked)}<br>` : ''}
            ${escapeHtml(cacheText)}<br>代理连通性：未测试
            ${technical}
          </div>`;
        }).join('')
        : '<div style="opacity:.78;">当前配置没有需要更新的节点来源。</div>';
      const id = `mm_provider_update_result_${createRandomString(6)}`;
      const retryId = `${id}_retry`;
      const repairId = `${id}_repair`;
      const closeId = `${id}_close`;
      const actionCount = 1 + (repairable ? 1 : 0) + (failedProviders.length > 0 ? 1 : 0);
      const { el, close: closeToast } = createFixedToast(
        id,
        `<div style="pointer-events:all;width:auto;max-width:760px;overflow-wrap:anywhere;word-break:break-word;">
          <div class="title" style="margin:0">${escapeHtml(title)}</div>
          <div style="margin-top:10px;max-height:68vh;overflow-y:auto;overflow-x:hidden;padding-right:3px;font-size:.64rem;line-height:1.62;">
            <div style="padding:9px 10px;border:1px solid rgba(148,163,184,.25);border-radius:9px;margin-bottom:9px;">
              <b>配置检查：${configValidationResult.ok ? '通过' : '未通过'}</b><br>
              ${textToHtml(configSummary)}<br>${escapeHtml(controllerText)}
              ${issueText ? `<details style="margin-top:6px;"><summary>问题详情</summary><pre style="white-space:pre-wrap;overflow-wrap:anywhere;word-break:break-word;">${escapeHtml(sanitizeSubscriptionSecrets(issueText || diagnosticSummary))}</pre></details>` : ''}
            </div>
            <div style="margin-bottom:7px;"><b>节点来源更新：${providerResult.success}/${providerResult.total}</b></div>
            <div style="display:flex;flex-direction:column;gap:8px;">${providerRows}</div>
          </div>
          <div class="kano-dialog-actions kano-actions-${actionCount}" style="--kano-action-count:${actionCount};margin-top:12px;">
            ${repairable ? `<button style="font-size:.64rem" id="${repairId}">应用模板修复</button>` : ''}
            ${failedProviders.length > 0 ? `<button style="font-size:.64rem;background:var(--dark-btn-color-active)" id="${retryId}">${providerNotRun ? '启动核心并重试节点来源' : '重新更新失败项'}</button>` : ''}
            <button style="font-size:.64rem" id="${closeId}">关闭</button>
          </div>
        </div>`,
      );
      fitDialogWidth(el, el.firstElementChild);
      const retryBtn = el.querySelector(`#${retryId}`);
      const repairBtn = el.querySelector(`#${repairId}`);
      const closeBtn = el.querySelector(`#${closeId}`);
      const close = bindDialogKeyboard(el, closeToast, opener ?? document.activeElement, closeBtn);
      const safeClose = () => {
        if (retryBtn) retryBtn.onclick = null;
        if (repairBtn) repairBtn.onclick = null;
        if (closeBtn) closeBtn.onclick = null;
        close();
      };
      if (closeBtn) closeBtn.onclick = safeClose;
      if (repairBtn) {
        repairBtn.onclick = async () => {
          if (!(await ensureReady())) return;
          return runCriticalButtonOperation('修复订阅配置', repairBtn, '修复中…', async () => {
            await overwriteConfigByTemplate({ confirm: false });
            safeClose();
          });
        };
      }
      if (retryBtn) {
        retryBtn.onclick = async () => {
          if (!(await ensureReady())) return;
          return runCriticalButtonOperation('重新更新失败节点来源', retryBtn, '重试中…', async () => {
            if (providerNotRun && !(await restartClashOk())) return;
            const retryResult = await forceUpdateProvidersFromConfig({
              showToast: false,
              providerNames: failedProviders.map((item) => item.name),
            });
            const mergedResult = mergeProviderUpdateResults(providerResult, retryResult);
            safeClose();
            await showSubscriptionUpdateSelfCheck(sources, mode, mergedResult, null, convertMode, opener);
          });
        };
      }
      return { allOk, providerOk, configOk: outcome.configOk, color };
    };

    const showSubscriptionUpdateSelfCheck = async (
      sources = [],
      mode = SUB_RULE_MODE_TEMPLATE,
      providerUpdateResult = null,
      configCheckResult = null,
      convertMode = SUB_CONVERT_MODE_PROVIDER,
      opener,
    ) => {
      const cleanMode = normalizeSubRuleModeValue(mode);
      const cleanConvertMode = normalizeSubConvertModeValue(convertMode);
      const controllerInfo = providerUpdateResult && providerUpdateResult.controllerInfo;
      const corePid = providerUpdateResult
        && Object.prototype.hasOwnProperty.call(providerUpdateResult, 'corePid')
        ? providerUpdateResult.corePid
        : null;
      const controllerCheckPromise = controllerInfo
        ? callMihomoApi('/version', 'GET', null, controllerInfo, 8, { corePid })
        : buildControllerInfo().then((info) => callMihomoApi('/version', 'GET', null, info, 8, { corePid }));
      const configCheckPromise = configCheckResult
        ? Promise.resolve(configCheckResult)
        : inspectSubscriptionRuntimeConfig(sources, cleanMode, cleanConvertMode);
      const [controllerCheck, configCheck] = await Promise.all([controllerCheckPromise, configCheckPromise]);
      const configSummary = `当前规则来源：template 规则\n订阅转换：${cleanConvertMode == SUB_CONVERT_MODE_LOCAL ? '设备本地转换' : 'Mihomo HTTP Provider'}\n当前 config 来源：${configCheck.configSource || 'unknown'}\nproxy-providers 数量：${configCheck.providerCount}\n有效订阅 URL 数量：${configCheck.providerUrlCount}\nproxy-groups 数量：${configCheck.proxyGroupsCount}\nrules 数量：${configCheck.rulesCount}\n模式标记：${configCheck.modeLineOk && configCheck.convertModeOk ? '正确' : '错误'}`;
      const controllerOk = !!controllerCheck.success;
      const issues = (configCheck.issues || []).slice();
      const issueText = issues.join('\n');
      const diagnosticText = String(configCheck.content || '')
        .split('\n')
        .map((line) => line.trim())
        .filter((line) => line && !/^(RUNTIME_CONFIG_CHECK|expected_count|provider_count|provider_url_count|rules_count|proxy_groups_count|missing_urls|mode_line|mode_line_ok|config_source)=/.test(line))
        .slice(0, 12)
        .join('\n');
      const diagnosticSummary = diagnosticText || `RUNTIME_CONFIG_CHECK=${configCheck.status || 'unknown'}`;
      const controllerText = controllerCheck.success
        ? `控制 API：可访问（HTTP ${controllerCheck.statusCode}）`
        : `控制 API：${controllerCheck.message || '不可访问'}${controllerCheck.statusCode ? `（HTTP ${controllerCheck.statusCode}）` : ''}`;
      const configValidationResult = {
        ...configCheck,
        ok: configCheck.ok,
        controllerOk,
        controllerStatusCode: controllerCheck.statusCode || 0,
        controllerErrorType: controllerCheck.errorType || '',
      };
      const expectedSourceCount = normalizeSubSourceList(sources).length;
      const expectedProviderUrlCount = cleanConvertMode == SUB_CONVERT_MODE_LOCAL ? 0 : expectedSourceCount;
      const repairable = cleanMode == SUB_RULE_MODE_TEMPLATE && !configCheck.ok && configCheck.readable && (
        configCheck.missingUrls > 0 ||
        configCheck.providerCount != expectedSourceCount ||
        configCheck.providerUrlCount != expectedProviderUrlCount ||
        configCheck.providerShapeErrors > 0 ||
        configCheck.rulesCount <= 0 ||
        configCheck.proxyGroupsCount <= 0 ||
        !configCheck.modeLineOk ||
        !configCheck.convertModeOk
      );
      const outcome = showSubscriptionUpdateResultDialog({
        sources,
        mode: cleanMode,
        convertMode: cleanConvertMode,
        configValidationResult,
        providerUpdateResult,
        configSummary,
        controllerText,
        issueText,
        diagnosticSummary,
        repairable,
        opener,
      });
      await isMMRunning({ corePid: controllerCheck.corePid, apiOk: controllerCheck.success });
      return outcome.allOk;
    };

    refreshSubscriptionAfterRestore = async () => {
      const configSource = await readConfigSource();
      if (configSource == 'uploaded_config') {
        // 自定义配置只按配置本身刷新：规则模式与转换模式都不参与，也不应被旧订阅标记挡住，
        // 所以这里刻意不传 mode/convertMode，沿用 updateSubProviders 的默认值。
        await updateSubProviders([]);
        return;
      }
      const { stored, mode, text } = await readSubscriptionFile(configSource);
      const sources = normalizeSubSourceList(stored);
      const convertMode = await readSavedSubConvertMode(text);
      if (configSource == 'subscription_original' || mode == 'original') {
        createToast('旧订阅原配置已保留；请先在订阅设置中迁移到本地模板，再更新', 'yellow', 8000);
        return;
      }
      await updateSubProviders(sources, mode, convertMode);
    };
