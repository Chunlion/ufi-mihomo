// @part commands
  const setButtonBusy = (button, busy, busyText = '') => {
    if (!button) return;
    if (busy) {
      if (button.dataset.kanoBusy !== '1') {
        button.dataset.rawText = button.textContent || '';
        button.dataset.rawDisabled = button.disabled ? '1' : '0';
      }
      button.dataset.kanoBusy = '1';
      button.disabled = true;
      if (busyText) button.textContent = busyText;
    } else if (button.dataset.kanoBusy === '1') {
      button.disabled = button.dataset.rawDisabled === '1';
      button.textContent = button.dataset.rawText;
      delete button.dataset.rawText;
      delete button.dataset.rawDisabled;
      delete button.dataset.kanoBusy;
    }
  };

  let activeCriticalOperation = null;
  let refreshSubscriptionAfterRestore = null;
  const syncCriticalOperationStatus = () => {
    const statusEl = document.querySelector('#mm_task_status');
    if (!statusEl) return;
    const label = activeCriticalOperation && activeCriticalOperation.label
      ? activeCriticalOperation.label
      : '';
    statusEl.dataset.state = deviceTaskUncertain ? 'failed' : label ? 'running' : 'idle';
    statusEl.textContent = deviceTaskUncertain ? '任务：失败' : label ? `任务：${label}` : '任务：空闲';
  };
  const acquireCriticalOperation = (label = '关键操作', token = null, allowUninstallRecovery = false, allowInstallRecovery = false) => {
    if ((deviceTaskUncertain && !allowUninstallRecovery && !allowInstallRecovery) || transientShellOperation) {
      createToast(deviceTaskUncertain ? '上次操作失败；请先执行“恢复网络”后重试' : '设备读取尚未结束；请稍后重试', 'yellow');
      return null;
    }
    if (recoveryInProgress) {
      createToast('网络恢复正在执行，请等待完成', 'yellow');
      return null;
    }
    if (activeCriticalOperation) {
      if (token && activeCriticalOperation.token === token) return token;
      createToast(`“${escapeHtml(activeCriticalOperation.label)}”正在执行；请等待完成后再试。`, 'yellow', 5000);
      return null;
    }
    const operationToken = token || { id: `${Date.now()}_${createRandomString(6)}` };
    activeCriticalOperation = { label: String(label || '关键操作'), token: operationToken, progress: createOperationProgress(label), uninstall: allowUninstallRecovery };
    invalidateStatusSnapshot();
    syncCriticalOperationStatus();
    return operationToken;
  };

  const releaseCriticalOperation = async (token) => {
    const op = activeCriticalOperation;
    if (!op || op.token !== token) return;
    op.closing = true;
    if (op.requests) await new Promise(resolve => { op.drained = resolve; });
    await f50ReleaseLease(op);
    if (activeCriticalOperation === op) {
      if (op.progress && !token.cancelled) {
        const final = op.finalResult || { ok: null, detail: '' };
        op.progress.finish(final.ok, final.detail);
        if (final.ok !== false && op.finalToast) createToast(...op.finalToast);
      }
      activeCriticalOperation = null;
      invalidateStatusSnapshot();
      syncCriticalOperationStatus();
    }
  };

  const runCriticalOperation = async (label, action, token = null, allowInstallRecovery = false) => {
    const reentrant = !!(token && activeCriticalOperation && activeCriticalOperation.token === token);
    const operationToken = acquireCriticalOperation(label, token, false, allowInstallRecovery);
    if (!operationToken) return false;
    const ownsLock = !reentrant;
    let result = false;
    try {
      result = await action(operationToken);
      if (ownsLock) operationFinish(typeof result === 'boolean' ? result : null);
    } catch (error) {
      if (ownsLock) operationFinish(false, sanitizeSubscriptionSecrets(error.message || String(error)));
      if (error.name !== 'OperationCancelled') throw error;
      result = false;
    } finally {
      if (ownsLock) await releaseCriticalOperation(operationToken);
    }
    return operationToken.cancelled ? false : result;
  };

  const runCriticalButtonOperation = async (label, button, busyText, action) => {
    const token = acquireCriticalOperation(label);
    if (!token) return;
    let result;
    try {
      setButtonBusy(button, true, busyText);
      result = await action();
    } finally {
      try { setButtonBusy(button, false); }
      finally { await releaseCriticalOperation(token); }
    }
    return token.cancelled ? false : result;
  };

  let advancedAccessCache = null;
  let advancedAccessCacheExpiresAt = 0;
  let advancedAccessLoadPromise = null;

  const checkAdvanceFunc = async ({ fresh = false } = {}) => {
    const now = Date.now();
    if (!fresh && advancedAccessCache !== null && advancedAccessCacheExpiresAt > now) {
      return advancedAccessCache;
    }
    if (!fresh && advancedAccessLoadPromise) return advancedAccessLoadPromise;
    const loadPromise = (async () => {
      try {
        const res = await hostRunShellWithRoot.call(globalThis, 'whoami', 5000);
        return !!(res.success && String(res.content || '').includes('root'));
      } catch (e) {
        console.error(e);
        return false;
      }
    })();
    if (!fresh) advancedAccessLoadPromise = loadPromise;
    try {
      const allowed = await loadPromise;
      advancedAccessCache = allowed;
      advancedAccessCacheExpiresAt = Date.now() + (allowed
        ? ADVANCED_ACCESS_CACHE_TTL
        : ADVANCED_ACCESS_FAILURE_CACHE_TTL);
      return allowed;
    } finally {
      if (advancedAccessLoadPromise == loadPromise) advancedAccessLoadPromise = null;
    }
  };

  // ===== Subscription helpers =====

  const ensureAdvanced = async () => {
    if (await checkAdvanceFunc()) return true;
    createToast('未开启高级功能；无法执行此操作', 'red');
    return false;
  };
// @part install
  const createActionButton = (label, ...classes) => {
    const button = document.createElement('button');
    button.classList.add('btn', ...classes);
    button.textContent = label;
    return button;
  };

  const btn_enabled = createActionButton('在线安装/更新');
  btn_enabled.onclick = async () => {
    setButtonBusy(btn_enabled, true, '安装中…');
    try { return await installF50PackageFromNetwork(); }
    finally { setButtonBusy(btn_enabled, false); }
  };
  const localPackageBtn = createActionButton('导入组件包');
  localPackageBtn.onclick = chooseF50Package;
  // 上个页面没跑完就消失了，设备端可能还在装：先给个提示，别让人以为是没装过。
  const pendingOperation = readF50OperationInFlight();
  if (pendingOperation) {
    createToast(`上次${escapeHtml(pendingOperation.label)}（${new Date(pendingOperation.at).toLocaleTimeString()} 开始）可能仍在设备上执行；请先在“状态与日志”确认设备空闲，再开始新的操作。`, 'yellow', 12000);
  }
  const btn_disabled = createActionButton('卸载插件', 'kano-danger');

btn_disabled.onclick = async () => {
  if (!(await confirmF50OperationNotInFlight(btn_disabled))) return;
  // 卸载会 rm -rf /data/clash，含订阅链接与 Gist 私钥，误触无法挽回：先要一次明确确认。
  const uninstallPlain = '卸载将删除 /data/clash 下的全部组件、运行配置、订阅链接和 Gist 私钥，无法撤销。\n\n卸载后需要重新导入组件包并重新配置订阅。确认继续？';
  const uninstallConfirmed = typeof askConfirm === 'function'
    ? await askConfirm(
        'mm_uninstall_confirm',
        '确认卸载猫猫插件？',
        '卸载将删除 <code>/data/clash</code> 下的全部组件、运行配置、订阅链接和 Gist 私钥，无法撤销。<br><br>卸载后需要重新导入组件包并重新配置订阅。',
        '确认卸载',
        '取消',
        btn_disabled,
        { danger: true },
      )
    : window.confirm(uninstallPlain);
  if (!uninstallConfirmed) return;
  const operationToken = acquireCriticalOperation('卸载猫猫', null, true);
  if (!operationToken) return;
  markF50OperationInFlight('卸载');
  setButtonBusy(btn_disabled, true, '卸载中\u2026');
  pluginArtifactsRemoved = true;
  let result;
  try {
    if (templateFlowTimer !== null) clearTimeout(templateFlowTimer);
    templateFlowTimer = null;
    templateFlowMessages.length = 0;
    result = await performF50Uninstall();
    if (result.ok) {
      clearF50OperationInFlight();
      runtimePreflightCache = null; runtimePreflightLoadPromise = null; f50BackendReady = false;
      invalidateBinarySnapshot(); invalidateStatusSnapshot();
      try { localStorage.removeItem('kano_mm_web_panel_visible'); localStorage.removeItem('#collapse_mm'); } catch (_) {}
      const frame = document.getElementById('mm_iframe'); if (frame) frame.src = 'about:blank';
      renderRuntimeStatus('stopped', '猫猫 - 未安装', document.querySelector('#running_mm'));
      const ruleStatus = document.querySelector('#mm_rule_mode_status'); if (ruleStatus) ruleStatus.textContent = '猫猫组件已删除';
      if (refreshBootButtonState) await refreshBootButtonState();
    } else {
      pluginArtifactsRemoved = false;
      if (result.code !== 'operation_busy') clearF50OperationInFlight();
    }
    operationFinish(result.ok, result.summary);
  } catch (error) {
    pluginArtifactsRemoved = false;
    // 用户主动取消不是失败；卸载中途取消时组件状态未知，仍需提示去“状态与日志”确认。
    if (error?.name === 'OperationCancelled') {
      lastInstallDiagnostic = f50Diagnostic(error?.message || '卸载已取消');
      operationFinish(false, '卸载已取消');
      createToast('卸载已取消；若已开始停止核心，请在“状态与日志”确认当前状态', 'yellow', 10000);
      return false;
    }
    lastInstallDiagnostic = f50Diagnostic(error?.message || String(error));
    operationFinish(false, lastInstallDiagnostic.summary);
    createToast(safeTextToHtml(lastInstallDiagnostic.summary), 'red', 12000);
    return false;
  } finally {
    await releaseCriticalOperation(operationToken);
    setButtonBusy(btn_disabled, false);
  }
  if (operationToken.cancelled) return false;
  createToast(safeTextToHtml(result.summary), result.ok ? 'green' : 'red', result.ok ? 5000 : 12000);
  return result.ok;
};
// @part service
  const restartClash = async ({ skipCheck = false } = {}) => {
  if (!skipCheck && !(await ensureReady())) return f50StartResult({success:false,content:'F50_START_CODE=backend_not_ready'});
  operationStage('验证固定配置并启动核心');
  const result = await startClashServiceClean({stopFirst:true});
  invalidateStatusSnapshot(); invalidateBinarySnapshot(); runtimePreflightCache = null; runtimePreflightLoadPromise = null;
  if (!result.ok) {
    lastInstallDiagnostic = {...f50Diagnostic(result.detail), ok:false, code:result.code};
    operationFinish(false, result.summary);
    createToast(safeTextToHtml(result.summary), 'red', 12000);
    return result;
  }
  const refresh = await Promise.allSettled([
    buildControllerInfo({fresh:true}), isMMRunning(),
    refreshDashboardAfterModeChange(),
  ]);
  result.warnings = refresh.filter(item => item.status === 'rejected').map(item => f50Diagnostic(item.reason?.message || String(item.reason)).summary);
  createToast(result.summary, result.panelFailed ? 'yellow' : 'green');
  return result;
};
  const restartClashOk = async options => (await restartClash(options)).ok;

  const coreButtonAction = (button, busyText, action) => {
    const label = button.textContent;
    return async () => {
      await runCriticalOperation(label, async () => {
        setButtonBusy(button, true, busyText);
        try { return await action(); }
        finally { setButtonBusy(button, false); }
      });
    };
  };
  const btn_restart = createActionButton('重启核心');
  btn_restart.onclick = coreButtonAction(btn_restart, '重启中…', restartClashOk);
  const stopBtn = createActionButton('停止核心');
  stopBtn.onclick = coreButtonAction(stopBtn, '停止中…', () => networkRescue({ showOutput: false }));

  const createImportInput = (accept, label, action, maxBytes) => {
    const input = document.createElement('input');
    input.type = 'file';
    input.accept = accept;
    input.onchange = async (event) => {
      const opener = document.activeElement;
      try {
        const file = event?.target?.files?.[0];
        if (!file || !(await ensureReady())) return;
        if (maxBytes && file.size > maxBytes) {
          createToast('模板文件大小不能超过 2 MB', 'red');
          return;
        }
        await runCriticalOperation(label, () => action(file, opener));
      } finally {
        input.value = '';
      }
    };
    return input;
  };
  const uploadEl = createImportInput('.yaml,.yml,text/yaml,text/plain', '上传模板', saveTemplate, 2 * 1024 * 1024);
