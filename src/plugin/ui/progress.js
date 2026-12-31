  // Progress advances only at completed checkpoints; a moving bar is not a device heartbeat.
  let operationProgress = null;
  let recoveryInProgress = false;
  let pluginArtifactsRemoved = false;
  let taskCommandSequence = 0;
  let statusSnapshotCache = null;
  let statusSnapshotPromise = null;
  let statusSnapshotGeneration = 0;
  let zashboardPanelUrl = '';
  let panelLoadPromise = null;

  function shouldShowOperationProgress(label = '') {
    return /^(?:安装核心|安装猫猫|卸载猫猫|卸载核心|恢复网络|更新订阅|保存更新订阅|重新更新失败节点来源|修复订阅配置|保存网络与私网设置|重启核心|停止核心|修复代理配置|修复策略规则|应用模板|应用图形规则|应用 JS 覆写|检查并启动猫猫|导入转换组件|安装或更新转换组件|导入配置包|导出配置包|上传模板|清理缓存|保存 config\.yaml)$/.test(String(label));
  }

  function createOperationProgress(label, { enabled = shouldShowOperationProgress(label), delayMs = 800 } = {}) {
    if (operationProgress) operationProgress.dispose();
    const element = document.createElement('section');
    element.id = 'mm_operation_progress';
    element.setAttribute('aria-label', '任务进度');
    element.innerHTML = '<div class="mm-op-head"><span class="mm-op-title"></span><button type="button" aria-label="收起">&#8722;</button></div>' +
      '<div class="mm-op-body"><div class="mm-op-phase" role="status" aria-live="polite"></div>' +
      '<div class="mm-op-track" role="progressbar" aria-label="任务进度"><div class="mm-op-fill"></div></div>' +
      '<div class="mm-op-foot"><span class="mm-op-count"></span><span class="mm-op-time"></span></div></div>';
    const get = (selector) => element.querySelector(selector);
    setText(get('.mm-op-title'), label);
    let started = 0, terminal = false, disposed = false, shown = false, suspended = false;
    let pending = 0, timer = null, revealTimer = null, closeTimer = null, collapsed = false;
    const tick = () => {
      if (disposed || !started) return;
      const seconds = Math.floor((Date.now() - started) / 1000);
      setText(get('.mm-op-time'), Math.floor(seconds / 60) + ':' + String(seconds % 60).padStart(2, '0'));
    };
    const reveal = () => {
      revealTimer = null;
      if (!enabled || terminal || disposed || suspended) return;
      if (!document.getElementById('mm_operation_progress_style')) {
        const style = document.createElement('style');
        style.id = 'mm_operation_progress_style';
        style.textContent = `
#mm_operation_progress{position:fixed;left:50%;top:50%;transform:translate(-50%,-50%);width:min(310px,calc(100vw - 32px));z-index:2147483646;box-sizing:border-box;background:#172131f5;color:#edf2fa;border:1px solid #3b4b63;border-radius:14px;padding:14px 16px;box-shadow:0 14px 48px #0006;font:13px/1.5 "Microsoft YaHei","PingFang SC",system-ui,sans-serif;backdrop-filter:blur(12px)}
#mm_operation_progress[data-collapsed=true]{left:auto;top:auto;right:16px;bottom:16px;transform:none}
#mm_operation_progress .mm-op-head{display:flex;align-items:center;justify-content:space-between;gap:10px;font-weight:600}
#mm_operation_progress button{border:0;background:transparent;color:#b9c7d9;padding:0 4px;border-radius:5px;cursor:pointer;font:18px/1.2 system-ui}
#mm_operation_progress .mm-op-title,#mm_operation_progress .mm-op-phase{overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
#mm_operation_progress .mm-op-phase{margin:8px 0 10px;color:#c2cee0;font-size:12px}
#mm_operation_progress[data-result=failed] .mm-op-phase{white-space:normal;overflow-wrap:anywhere;max-height:30vh;overflow:auto}
#mm_operation_progress .mm-op-track{height:5px;border-radius:6px;background:#ffffff16;overflow:hidden}
#mm_operation_progress .mm-op-fill{height:100%;width:0;border-radius:6px;background:linear-gradient(90deg,#69b7ef,#81d7bf);transition:width .2s ease}
#mm_operation_progress[data-pending=true] .mm-op-fill{width:30%!important;animation:mm_op_wait 1.6s ease-in-out infinite}
#mm_operation_progress[data-result=failed] .mm-op-fill{background:#ec8189;animation:none}
#mm_operation_progress[data-result=done] .mm-op-fill{background:#81d7a4;animation:none}
#mm_operation_progress .mm-op-foot{display:flex;justify-content:space-between;gap:8px;color:#9caec6;font-size:11px;margin-top:6px}
#mm_operation_progress[data-report]{width:min(404px,calc(100vw - 24px));max-height:calc(100dvh - 32px);overflow:auto;background:#172131;padding:12px 20px 18px;box-shadow:0 0 0 100vmax #080f1bd9}
#mm_operation_progress[data-report] .mm-op-title{color:#ffa7ad;font-size:17px}
#mm_operation_progress[data-report] button{width:44px;height:44px;margin-right:-12px;font-size:24px}
#mm_operation_progress[data-report] button:focus-visible{outline:2px solid #81d7bf}
#mm_operation_progress[data-report] .mm-op-phase{font-size:16px;line-height:1.55;max-height:none;margin:4px 0 14px;color:inherit}
#mm_operation_progress[data-report] .mm-op-track{display:none}
#mm_operation_progress[data-report] .mm-op-foot{border-top:1px solid #3b4b63;padding-top:12px;font-size:12px;color:#c2cee0;flex-wrap:wrap}
#mm_operation_progress[data-report] .mm-op-count{font:13px/1.5 monospace;overflow-wrap:anywhere}
#mm_operation_progress[data-report] .mm-op-phase small{display:block;color:#aebed5;font-size:13px;margin:12px 0 2px}
#mm_operation_progress[data-report] .mm-op-phase strong{display:block;font-size:18px}
@keyframes mm_op_wait{0%{transform:translateX(-100%)}100%{transform:translateX(440%)}}
@media(prefers-reduced-motion:reduce){#mm_operation_progress .mm-op-fill{animation:none!important;transition:none}}
`;
        (document.head || document.body).appendChild(style);
      }
      if (!shown) { document.body.appendChild(element); shown = true; }
      element.hidden = false;
      tick();
    };
    const arm = () => {
      if (!enabled || terminal || disposed || suspended) return;
      if (!started) { started = Date.now(); timer = setInterval(tick, 1000); }
      if (!shown && revealTimer === null) revealTimer = setTimeout(reveal, delayMs);
    };
    const progress = {
      element,
      get visible() { return shown && !disposed && !suspended; },
      stage(text, completed = null, total = null) {
        if (terminal || disposed) return;
        const safe = sanitizeSubscriptionSecrets(String(text || ''));
        setText(get('.mm-op-phase'), safe);
        get('.mm-op-phase').title = safe;
        const known = Number.isFinite(completed) && Number.isFinite(total) && total > 0;
        element.dataset.pending = known ? 'false' : 'true';
        element.setAttribute('aria-busy', 'true');
        if (known) {
          const percent = Math.max(0, Math.min(99, Math.floor(completed / total * 100)));
          get('.mm-op-fill').style.width = percent + '%';
          get('.mm-op-track').setAttribute('aria-valuenow', String(percent));
          setText(get('.mm-op-count'), Math.min(completed, total) + '/' + total);
        } else {
          get('.mm-op-track').removeAttribute('aria-valuenow');
          setText(get('.mm-op-count'), '');
        }
        arm(); tick();
      },
      request(delta) { pending = Math.max(0, pending + delta); if (delta > 0) arm(); tick(); },
      pause(value) {
        suspended = !!value;
        if (suspended) { clearTimeout(revealTimer); revealTimer = null; element.hidden = true; }
        else if (shown && !disposed) element.hidden = false;
        else if (pending) arm();
      },
      finish(ok, message) {
        // Final lease errors may downgrade a body success, never the reverse.
        if (disposed || (terminal && (ok !== false || element.dataset.result === 'failed'))) return;
        const report = label === '安装核心' && ok === false && message && lastInstallDiagnostic
          ? f50InstallReport(lastInstallDiagnostic, get('.mm-op-phase').textContent) : null;
        if (report) { suspended = false; reveal(); }
        terminal = true;
        clearInterval(timer); clearTimeout(revealTimer); clearTimeout(closeTimer); revealTimer = null;
        if (!shown) {
          if (ok === false && message) createToast(safeTextToHtml(message), 'red', 7000);
          return;
        }
        collapsed = false; element.dataset.collapsed = 'false'; get('.mm-op-body').hidden = false;
        element.dataset.pending = 'false';
        element.dataset.result = ok === true ? 'done' : ok === false ? 'failed' : 'ended';
        element.setAttribute('aria-busy', 'false');
        const safe = report ? report.stage : sanitizeSubscriptionSecrets(message || (ok === true ? '操作已完成' : ok === false ? '操作失败；请查看错误详情' : '操作已结束，结果未确认'));
        setText(get('.mm-op-phase'), safe); get('.mm-op-phase').title = safe;
        if (ok === true) { get('.mm-op-fill').style.width = '100%'; get('.mm-op-track').setAttribute('aria-valuenow', '100'); }
        else get('.mm-op-track').removeAttribute('aria-valuenow');
        setText(get('.mm-op-count'), ok === true ? '100%' : '');
        setText(get('button'), '\u00d7');
        get('button').setAttribute('aria-label', '关闭');
        tick();
        if (report) {
          element.dataset.report = 'install';
          element.setAttribute('aria-label', '猫猫 TProxy 安装未完成');
          setText(get('.mm-op-title'), '猫猫 TProxy · 安装未完成');
          const body = get('.mm-op-phase');
          body.innerHTML = '<strong></strong><small>失败原因</small><span></span><small>处理办法</small><div></div>';
          setText(body.querySelector('strong'), report.stage);
          setText(body.querySelector('span'), report.reason);
          setText(body.querySelector('div'), report.action);
          if (report.state) { const state = document.createElement('small'); state.textContent = report.state; body.appendChild(state); }
          setText(get('.mm-op-count'), report.reference);
          setText(get('.mm-op-time'), '可截图反馈');
          get('button').focus();
        }
        if (ok !== false) closeTimer = setTimeout(() => progress.dispose(), 1600);
      },
      dispose() { disposed = true; clearInterval(timer); clearTimeout(revealTimer); clearTimeout(closeTimer); element.remove(); },
    };
    get('button').onclick = () => {
      if (terminal) progress.dispose();
      else {
        collapsed = !collapsed;
        element.dataset.collapsed = String(collapsed);
        get('.mm-op-body').hidden = collapsed;
        setText(get('button'), collapsed ? '+' : '\u2212');
        get('button').setAttribute('aria-label', collapsed ? '展开' : '收起');
      }
    };
    element.dataset.pending = 'true';
    setText(get('.mm-op-phase'), '处理中…');
    operationProgress = progress;
    return progress;
  }

  function operationStage(label, completed = null, total = null) {
    const op = activeCriticalOperation;
    if (op && !op.token.cancelled && op.progress) op.progress.stage(label, completed, total);
  }
  function operationFinish(ok, detail = '') {
    const op = activeCriticalOperation;
    if (op && !op.token.cancelled && op.progress) {
      // 保留内部详情，但后续失败仍须覆盖成功。
      if (op.finalResult && (op.finalResult.ok === false || ok !== false)) return;
      op.finalResult = { ok, detail };
    }
  }
  function operationCancelled() {
    const error = new Error('已被“恢复网络”中止，不再继续安装或重启');
    error.name = 'OperationCancelled';
    return error;
  }
  function invalidateStatusSnapshot() {
    statusSnapshotGeneration++;
    statusSnapshotCache = null;
    statusSnapshotPromise = null;
    zashboardPanelUrl = '';
    panelLoadPromise = null;
  }

  // One read-only device request supplies the status widgets and controller metadata.


  function buildStatusSnapshotCommand() {
  return `set +e
if [ -r ${CLASH_SERVICE} ]; then
  if command -v timeout >/dev/null 2>&1; then snapshot=$(timeout 6 sh ${CLASH_SERVICE} snapshot 2>&1)
  else snapshot=$(sh ${CLASH_SERVICE} snapshot 2>&1); fi
  rc=$?
  if [ "$rc" = 0 ] && printf '%s\\n' "$snapshot" | grep -q '^F50_SNAPSHOT='; then
    printf '%s\\nF50_SNAPSHOT_RC=%s\\n' "$snapshot" "$rc"
    exit 0
  fi
  printf 'F50_SNAPSHOT_BACKEND_RC=%s\\n' "$rc"
fi
${buildOwnedCoreFunctions()}
printf 'F50_SNAPSHOT_FALLBACK=1\\nF50_CORE_PID=%s\\n' "$(find_runtime_pid)"
if [ -d ${CLASH_DIR} ]; then echo F50_INSTALL_STATE=damaged; else echo F50_INSTALL_STATE=missing; fi
exit 0`;
}
  async function readStatusSnapshot({fresh=false, generationRetries=0} = {}) {
    if (!fresh && statusSnapshotCache && statusSnapshotCache.expires > Date.now()) return statusSnapshotCache.value;
    if (statusSnapshotPromise) return statusSnapshotPromise;
    const generation = statusSnapshotGeneration;
    const pending = (async () => {
      // Read probes are not cancellable workers of an install/recovery operation.
      const r = await hostRunShellWithRoot.call(globalThis, buildStatusSnapshotCommand(), 8000);
      const text = String(r?.content || '');
      const line = text.split(/\r?\n/).find(s => s.startsWith('F50_SNAPSHOT='));
      let value;
      if (line) {
        value = JSON.parse(line.slice('F50_SNAPSHOT='.length));
        if (typeof value.corePid !== 'string' || typeof value.apiOk !== 'boolean') throw new Error('Invalid runtime snapshot');
      } else if (r?.success && text.includes('F50_SNAPSHOT_FALLBACK=1')) {
        const fields = parseKeyValueOutput(text);
        value = {corePid: fields.F50_CORE_PID || '', apiOk: false, processReadStatus: 'ok',
          configReadStatus: fields.F50_INSTALL_STATE === 'missing' ? 'missing' : 'unavailable',
          installState: fields.F50_INSTALL_STATE, trafficMode: 'unknown',
          configError: '运行组件缺失', apiError: '无法读取面板连接配置'};
      } else {
        throw new Error(f50Error(text));
      }
      return value;
    })();
    statusSnapshotPromise = pending;
    try {
      const value = await pending;
      if (generation !== statusSnapshotGeneration) {
        if (statusSnapshotPromise === pending) statusSnapshotPromise = null;
        if (generationRetries >= 1) throw new Error('状态快照在读取期间持续变化');
        return readStatusSnapshot({fresh:true, generationRetries: generationRetries + 1});
      }
      statusSnapshotCache = {value, expires: Date.now()+2000};
      return value;
    } finally { if (statusSnapshotPromise === pending) statusSnapshotPromise = null; }
  }
