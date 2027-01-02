  let ruleModeStatusRequestId = 0;
  const refreshRuleModeStatus = async () => {
    if (!document.querySelector('#mm_rule_mode_status')) return null;
    const requestId = ++ruleModeStatusRequestId;
    const status = await readStatusSnapshot();
    if (requestId != ruleModeStatusRequestId) return status;
    const el = document.querySelector('#mm_rule_mode_status');
    if (!el) return status;
    const configLabel = status.configReadStatus == 'missing'
      ? '运行配置未找到'
      : status.configReadStatus == 'invalid'
        ? '运行配置解析失败'
        : status.configReadStatus === 'unavailable' ? '未能解析配置' : '运行配置已加载';
    const parts = [
      status.configSource == 'uploaded_config' ? '自定义配置' : status.mode == 'original' || status.configSource == 'subscription_original' ? '旧订阅原配置（待迁移）' : '模板规则',
      configLabel,
      status.failedStage ? `失败阶段：${status.failedStage}` : '',
    ].filter(Boolean);
    setText(el, parts.join(' · '));
    return status;
  };


  const waitForLanHost = async (tries = 20) => {
    for (let i = 0; i < tries; i++) {
      const data = typeof UFI_DATA !== 'undefined' ? UFI_DATA : window.UFI_DATA;
      if (data && data.lan_ipaddr) return data.lan_ipaddr;
      const host = (window.location && window.location.hostname) || '';
      if (/^\d+\.\d+\.\d+\.\d+$/.test(host) || host.startsWith('[')) return host;
      await wait(100);
    }
    return (window.location && window.location.hostname) || '127.0.0.1';
  };

  const buildPanelUrl = async () => {
    if (panelLoadPromise) return panelLoadPromise;
    zashboardPanelUrl = '';
    const generation = statusSnapshotGeneration;
    const loadPromise = (async () => {
      const guard = await ensureZashboardPanelReady();
      if (!guard.ok) throw new Error(guard.message || 'Zashboard 校验失败');
      if (guard.repaired) createToast('面板配置或文件已自动修复', 'yellow', 7000);
      const hostPromise = waitForLanHost();
      try {
        const [host, info] = await Promise.all([hostPromise, buildControllerInfo()]);
        const url = `http://${host}:${info.port || F50_PORTS.controller}/ui/?_f50=${Date.now()}#/`;
        if (panelLoadPromise === loadPromise && generation === statusSnapshotGeneration && !info.usingFallbackController) zashboardPanelUrl = url;
        return url;
      } catch (e) {
        console.error(e);
        const host = await hostPromise;
        return `http://${host}:${F50_PORTS.controller}/ui/?_f50=${Date.now()}#/`;
      }
    })();
    panelLoadPromise = loadPromise;
    try {
      return await loadPromise;
    } finally {
      if (panelLoadPromise === loadPromise) panelLoadPromise = null;
    }
  };

  let currentRuntimeUiState = { state: 'unknown', text: '猫猫' };
  const updateRuntimeGuidance = () => {
    const { state, text } = currentRuntimeUiState;
    const isMissing = state === 'stopped' && /未安装/.test(String(text || ''));
    const bar = document.querySelector('#IFRAME_KANO .kano-mm-quick-bar');
    if (bar) {
      const msgEl = bar.querySelector('.kano-mm-quick-text');
      const actionBtn = bar.querySelector('.kano-mm-quick-primary');
      const secondaryBtn = bar.querySelector('.kano-mm-quick-secondary');
      if (state === 'healthy') {
        bar.hidden = true;
      } else if (isMissing) {
        bar.hidden = false;
        setText(msgEl, '尚未安装猫猫核心组件：请联网安装或导入本地组件包。');
        if (actionBtn) { actionBtn.textContent = '联网安装核心'; actionBtn.dataset.quickAction = 'install_or_start'; actionBtn.hidden = false; }
        if (secondaryBtn) { secondaryBtn.textContent = '导入本地组件包'; secondaryBtn.dataset.quickAction = 'local_package'; secondaryBtn.hidden = false; }
      } else if (state === 'stopped') {
        bar.hidden = false;
        setText(msgEl, '核心当前未运行：点击启动即可接管网络并启用面板。');
        if (actionBtn) { actionBtn.textContent = '启动猫猫'; actionBtn.dataset.quickAction = 'install_or_start'; actionBtn.hidden = false; }
        if (secondaryBtn) { secondaryBtn.textContent = '订阅设置'; secondaryBtn.dataset.quickAction = 'sub'; secondaryBtn.hidden = false; }
      } else if (state === 'error') {
        bar.hidden = false;
        setText(msgEl, '核心进程存在但控制 API 未通：建议先检查运行日志或面板连接配置。');
        if (actionBtn) { actionBtn.textContent = '查看状态与日志'; actionBtn.dataset.quickAction = 'logs'; actionBtn.hidden = false; }
        if (secondaryBtn) { secondaryBtn.textContent = '面板连接'; secondaryBtn.dataset.quickAction = 'controller'; secondaryBtn.hidden = false; }
      } else {
        bar.hidden = true;
      }
    }
    const wrap = document.querySelector('#mm_web_panel_wrap');
    if (wrap) {
      const emptyBox = wrap.querySelector('.kano-mm-web-empty');
      const emptyTitle = wrap.querySelector('.kano-mm-web-empty-title');
      const emptyDesc = wrap.querySelector('.kano-mm-web-empty-desc');
      const emptyBtn = wrap.querySelector('.kano-mm-web-empty-btn');
      const iframe = document.querySelector('#mm_iframe');
      const hasLiveSrc = !!(iframe && iframe.getAttribute('src') && iframe.getAttribute('src') !== 'about:blank');
      if (emptyBox) {
        if (state === 'healthy' && hasLiveSrc) {
          emptyBox.hidden = true;
        } else if (!hasLiveSrc || state === 'stopped' || state === 'error') {
          emptyBox.hidden = false;
          if (isMissing) {
            setText(emptyTitle, '组件尚未安装');
            setText(emptyDesc, '请先安装猫猫组件包；安装完成后将自动加载内置 Web 面板。');
            if (emptyBtn) { emptyBtn.textContent = '联网安装核心'; emptyBtn.dataset.quickAction = 'install_or_start'; emptyBtn.hidden = false; }
          } else if (state === 'stopped') {
            setText(emptyTitle, '核心未运行');
            setText(emptyDesc, '当前核心处于停止状态，启动后可在此查看节点与实时连接。');
            if (emptyBtn) { emptyBtn.textContent = '启动猫猫'; emptyBtn.dataset.quickAction = 'install_or_start'; emptyBtn.hidden = false; }
          } else if (state === 'error') {
            setText(emptyTitle, '控制 API 暂不可用');
            setText(emptyDesc, '核心已启动但控制接口未响应，可打开“状态与日志”或检查“面板连接”。');
            if (emptyBtn) { emptyBtn.textContent = '查看状态与日志'; emptyBtn.dataset.quickAction = 'logs'; emptyBtn.hidden = false; }
          } else {
            setText(emptyTitle, 'Web 面板尚未加载');
            setText(emptyDesc, '点击上方或右上角“刷新面板”尝试加载控制界面。');
            if (emptyBtn) { emptyBtn.textContent = '加载面板'; emptyBtn.dataset.quickAction = 'refresh_panel'; emptyBtn.hidden = false; }
          }
        }
      }
    }
  };

  function renderRuntimeStatus(state, text, label = document.querySelector('#running_mm')) {
    currentRuntimeUiState = { state, text };
    if (typeof updateRuntimeGuidance === 'function') updateRuntimeGuidance();
    if (!label) return;
    resetChildren(label);
    const dot = document.createElement('span');
    dot.className = 'mm-status-dot';
    dot.setAttribute('aria-hidden', 'true');
    const color = { healthy: '#38c878', stopped: '#ef646a', error: '#ef646a', checking: '#e6b652', unknown: '#8b96a6' }[state] || '#8b96a6';
    Object.assign(dot.style, { display: 'inline-block', flex: '0 0 10px', width: '10px', height: '10px', borderRadius: '50%', backgroundColor: color, boxShadow: '0 0 0 3px ' + color + '20' });
    const caption = document.createElement('span');
    caption.className = 'mm-status-text'; caption.textContent = text;
    Object.assign(label.style, { display: 'inline-flex', alignItems: 'center', gap: '8px' });
    label.dataset.state = state;
    label.setAttribute('aria-label', text);
    label.appendChild(dot); label.appendChild(caption);
  }

  let runningStatusRequestId = 0;
  const isMMRunning = async (runtimeSnapshot = null) => {
    const requestId = ++runningStatusRequestId;
    const label = document.querySelector('#running_mm');
    try {
      const snapshot = runtimeSnapshot && Object.prototype.hasOwnProperty.call(runtimeSnapshot, 'corePid')
        ? runtimeSnapshot : await readStatusSnapshot();
      const pid = String(snapshot.corePid || '');
      if (requestId !== runningStatusRequestId) return !!pid;
      if (snapshot.processReadStatus === 'unavailable') {
        renderRuntimeStatus('unknown', '猫猫 - 进程状态无法读取', label);
        return false;
      }
      if (!pid && snapshot.installState === 'missing') {
        renderRuntimeStatus('stopped', '猫猫 - 未安装', label);
        return false;
      }
      renderRuntimeStatus(pid ? 'checking' : 'stopped', pid ? '猫猫 - 检查 API' : '猫猫 - 已停止', label);
      // Badges are supplementary: they must not delay the API indicator.
      Promise.allSettled([refreshRuleModeStatus(), refreshModeBadge()]);
      let apiOk = snapshot.apiOk === true;
      if (pid && typeof snapshot.apiOk !== 'boolean') {
        const info = snapshot.externalController !== undefined ? { ...normalizeController(snapshot.externalController || `127.0.0.1:${F50_PORTS.controller}`), secret: snapshot.secret || '', secretSet: !!snapshot.secret } : null;
        const version = await callMihomoApi('/version', 'GET', null, info, 3, { corePid: pid });
        apiOk = !!version.success;
      }
      if (requestId === runningStatusRequestId) renderRuntimeStatus(apiOk ? 'healthy' : pid ? 'error' : 'stopped',
        apiOk ? '猫猫 - API 正常' : pid ? '猫猫 - API 未通' : '猫猫 - 已停止', label);
      return !!pid;
    } catch (error) {
      if (requestId === runningStatusRequestId) renderRuntimeStatus('unknown', '猫猫 - 状态无法读取', label);
      return false;
    }
  };
