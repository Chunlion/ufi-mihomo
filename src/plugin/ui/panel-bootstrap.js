    let waitTimes = 0;
    while (!document.querySelector('.functions-container') && waitTimes < 100) {
      await wait(100);
      waitTimes++;
    }
    const mmContainer = document.querySelector('.functions-container');
    if (!mmContainer) {
      createToast('猫猫入口初始化失败：未找到 F50 页面容器。', 'red');
      return;
    }
    const oldPanel = document.querySelector('#IFRAME_KANO');
    if (oldPanel) oldPanel.remove();
    const oldStyle = document.querySelector('#kano_mm_style');
    if (oldStyle) oldStyle.remove();
    const style = document.createElement('style');
    style.id = 'kano_mm_style';
    style.textContent = `
      #IFRAME_KANO{width:100%;margin-top:12px;}
      #IFRAME_KANO *{box-sizing:border-box;}
      #IFRAME_KANO .kano-mm-title{display:flex;align-items:center;justify-content:space-between;gap:10px;margin:8px 0;padding:8px 10px;border-radius:14px;background:linear-gradient(135deg,rgba(15,23,42,.72),rgba(30,41,59,.38));border:1px solid rgba(148,163,184,.20);}
      #IFRAME_KANO .kano-mm-title-left{display:flex;align-items:center;gap:8px;min-width:0;}
      #IFRAME_KANO .kano-mm-badge{font-size:clamp(11px,.64rem,13px);padding:3px 8px;border-radius:999px;background:rgba(59,130,246,.16);border:1px solid rgba(147,197,253,.28);color:#bfdbfe;white-space:nowrap;}
      #IFRAME_KANO .kano-mm-box{padding:10px;border:1px solid rgba(148,163,184,.18);border-radius:16px;background:rgba(15,23,42,.36);}
      #IFRAME_KANO .kano-mm-overview{display:grid;grid-template-columns:minmax(0,1fr) auto;gap:8px;margin-bottom:10px;align-items:stretch;}
      #IFRAME_KANO .kano-mm-status{font-size:clamp(12px,.66rem,14px);line-height:1.55;margin:0;padding:7px 10px;border:1px solid rgba(96,165,250,.22);border-radius:12px;background:rgba(15,23,42,.46);color:#bfdbfe;}
      #IFRAME_KANO .kano-mm-task-status{display:flex;align-items:center;justify-content:center;min-width:96px;padding:7px 10px;border:1px solid rgba(148,163,184,.22);border-radius:12px;background:rgba(15,23,42,.46);color:#cbd5e1;font-size:clamp(12px,.66rem,14px);line-height:1.55;white-space:nowrap;}
      #IFRAME_KANO .kano-mm-task-status[data-state="running"]{border-color:rgba(251,191,36,.34);background:rgba(120,53,15,.28);color:#fde68a;}
      #IFRAME_KANO .kano-mm-quick-bar{display:flex;align-items:center;justify-content:space-between;flex-wrap:wrap;gap:8px;margin-bottom:10px;padding:8px 10px;border-radius:12px;border:1px solid rgba(251,191,36,.32);background:rgba(120,53,15,.22);color:#fde68a;font-size:clamp(12px,.66rem,14px);line-height:1.5;}
      #IFRAME_KANO .kano-mm-quick-bar[hidden]{display:none;}
      #IFRAME_KANO .kano-mm-quick-actions{display:flex;gap:6px;flex-wrap:wrap;}
      #IFRAME_KANO .kano-mm-quick-actions button{min-height:30px;font-size:clamp(12px,.64rem,13.5px);padding:4px 10px;}
      #mm_action_box{margin-bottom:10px;display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:8px;align-items:start;}
      #IFRAME_KANO .kano-action-group{min-width:0;border:1px solid rgba(148,163,184,.18);border-radius:14px;background:rgba(15,23,42,.44);overflow:hidden;}
      #IFRAME_KANO .kano-action-group>summary{cursor:pointer;list-style:none;min-height:34px;padding:7px 10px;font-size:clamp(12px,.68rem,14.5px);font-weight:800;letter-spacing:.01em;color:#dbeafe;background:rgba(30,41,59,.55);display:flex;align-items:center;justify-content:space-between;gap:8px;}
      #IFRAME_KANO .kano-action-group>summary::after{content:'+';font-size:.82rem;opacity:.72;}
      #IFRAME_KANO .kano-action-group[open]>summary::after{content:'-';}
      #IFRAME_KANO .kano-action-group[open]>summary{background:rgba(37,99,235,.20);border-bottom:1px solid rgba(96,165,250,.18);color:#eff6ff;}
      #IFRAME_KANO .kano-action-group>summary::-webkit-details-marker{display:none;}
      #IFRAME_KANO .kano-action-inner{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:6px;padding:7px;}
      #IFRAME_KANO .kano-action-inner.kano-action-inner-odd>button:last-child{grid-column:1/-1;}
      #IFRAME_KANO .kano-action-inner button{display:flex;align-items:center;justify-content:center;width:100%;min-width:0;min-height:34px;line-height:1.25;text-align:center;font-size:clamp(12px,.66rem,14px);}
      #IFRAME_KANO button,.kano-dialog button{border:1px solid rgba(148,163,184,.25);border-radius:9px;padding:5px 10px;background:linear-gradient(180deg,rgba(51,65,85,.94),rgba(30,41,59,.94));color:#e5edf7;box-shadow:0 1px 0 rgba(255,255,255,.06) inset;cursor:pointer;}
      #IFRAME_KANO button:hover,.kano-dialog button:hover{filter:brightness(1.08);}
      #IFRAME_KANO button:disabled,.kano-dialog button:disabled{opacity:.55;filter:grayscale(.35);cursor:not-allowed;}
      #IFRAME_KANO button:focus-visible,#IFRAME_KANO summary:focus-visible,.kano-dialog button:focus-visible,.kano-dialog summary:focus-visible{outline:2px solid #60a5fa;outline-offset:2px;}
      #IFRAME_KANO .kano-danger,.kano-dialog .kano-danger{background:linear-gradient(180deg,rgba(153,27,27,.95),rgba(80,14,14,.95));border-color:rgba(252,165,165,.40);color:#fee2e2;}
      #IFRAME_KANO .kano-primary,.kano-dialog .kano-primary{background:linear-gradient(180deg,rgba(37,99,235,.95),rgba(30,64,175,.95));border-color:rgba(147,197,253,.35);color:#eff6ff;}
      #IFRAME_KANO .kano-mm-web-panel{border:1px solid rgba(148,163,184,.18);border-radius:16px;background:rgba(15,23,42,.38);overflow:hidden;}
      #IFRAME_KANO .kano-mm-web-head{display:flex;align-items:center;justify-content:space-between;flex-wrap:wrap;gap:8px;padding:8px 10px;font-size:clamp(12px,.64rem,13.5px);color:#cbd5e1;border-bottom:1px solid rgba(148,163,184,.14);}
      #IFRAME_KANO .kano-mm-web-tools{display:flex;align-items:center;gap:6px;flex-wrap:wrap;}
      #IFRAME_KANO .kano-mm-web-tools button{min-height:26px;padding:3px 8px;font-size:clamp(11px,.6rem,12.5px);}
      #IFRAME_KANO .kano-mm-web-body{position:relative;}
      #IFRAME_KANO .kano-mm-web-empty{position:absolute;inset:0;display:flex;flex-direction:column;align-items:center;justify-content:center;gap:8px;padding:20px;text-align:center;background:rgba(15,23,42,.92);color:#cbd5e1;}
      #IFRAME_KANO .kano-mm-web-empty[hidden]{display:none;}
      #IFRAME_KANO .kano-mm-web-empty-title{font-size:clamp(14px,.78rem,16px);font-weight:700;color:#eff6ff;}
      #IFRAME_KANO .kano-mm-web-empty-desc{max-width:420px;font-size:clamp(12px,.66rem,14px);line-height:1.6;opacity:.82;}
      #IFRAME_KANO #mm_iframe{border:none;padding:0;margin:0;width:100%;height:70vh;min-height:420px;max-height:720px;display:block;background:#0f172a;}
      .kano-dialog-actions{display:flex;justify-content:flex-end;align-items:center;gap:8px;flex-wrap:wrap;width:auto;margin-left:auto;}
      .kano-dialog-actions>button{flex:0 0 auto;width:auto;min-width:68px;min-height:32px;padding:5px 12px;font-size:clamp(12px,.68rem,14px);}
      .kano-dialog{container-type:inline-size;min-width:0;max-height:calc(100vh - 96px);max-height:calc(100dvh - 96px);overflow:auto;}
      .kano-dialog input[type=text],.kano-dialog input[type=url],.kano-dialog input[type=password],.kano-dialog select,.kano-dialog textarea{box-sizing:border-box;border:1px solid rgba(148,163,184,.35);border-radius:9px;background:#111827;color:#dbeafe;}
      .kano-dialog input:focus-visible,.kano-dialog select:focus-visible,.kano-dialog textarea:focus-visible{outline:2px solid #60a5fa;outline-offset:2px;}
      @container (max-width:600px){.kano-dialog-actions.kano-actions-4{display:grid;grid-template-columns:repeat(2,max-content);}}
      .kano-log-actions{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:7px;max-width:440px;margin-left:auto;}
      .kano-log-actions>button{width:100%;min-width:0;min-height:30px;padding:5px 8px;}
      .kano-dialog-menu{display:grid;gap:9px;margin-top:12px;}
      .kano-dialog-menu-section{padding:9px;border:1px solid rgba(148,163,184,.20);border-radius:10px;background:rgba(15,23,42,.28);}
      .kano-dialog-menu-title{margin-bottom:7px;font-size:clamp(12px,.66rem,14px);font-weight:800;color:#bfdbfe;}
      .kano-dialog-menu-grid{display:grid;grid-template-columns:repeat(var(--kano-menu-cols,2),minmax(0,1fr));gap:7px;}
      .kano-dialog-menu-grid>button{width:100%;min-width:0;min-height:34px;padding:5px 8px;font-size:clamp(12px,.66rem,14px);}
      .kano-yaml-editor:focus{border-color:rgba(96,165,250,.75)!important;box-shadow:0 0 0 2px rgba(59,130,246,.22);}
      @media (max-width:1100px){#mm_action_box{grid-template-columns:repeat(2,minmax(0,1fr));}}
      @media (max-width:600px){#mm_action_box{grid-template-columns:1fr;}#IFRAME_KANO .kano-mm-overview{grid-template-columns:1fr;}#IFRAME_KANO .kano-mm-task-status{justify-content:flex-start;}#IFRAME_KANO #mm_iframe{min-height:360px;height:65vh;}.kano-dialog-actions.kano-actions-4{display:grid;grid-template-columns:repeat(2,max-content);}.kano-log-actions{grid-template-columns:repeat(2,minmax(0,1fr));max-width:260px;}}
      @media (max-width:420px){#IFRAME_KANO .kano-action-inner{grid-template-columns:1fr;}}
    `;
    document.head.appendChild(style);

    mmContainer.insertAdjacentHTML(
      'afterend',
      `
<div id="IFRAME_KANO" class="kano-mm-root">
    <div class="title kano-mm-title">
        <div class="kano-mm-title-left"><strong id="running_mm">猫猫</strong><span class="kano-mm-badge" id="mm_mode_badge">TProxy</span></div>
        <div style="display:inline-block;" id="collapse_mm_btn"></div>
    </div>
    <div class="collapse" id="collapse_mm" data-name="close" style="height:0px;overflow:hidden;">
        <div class="collapse_box kano-mm-box">
            <div class="kano-mm-overview">
              <div id="mm_rule_mode_status" class="kano-mm-status">配置状态：读取中\u2026</div>
              <div id="mm_task_status" class="kano-mm-task-status" data-state="idle" aria-live="polite">任务：空闲</div>
            </div>
            <div class="kano-mm-quick-bar" hidden>
              <span class="kano-mm-quick-text"></span>
              <div class="kano-mm-quick-actions">
                <button type="button" class="kano-primary kano-mm-quick-primary"></button>
                <button type="button" class="kano-mm-quick-secondary"></button>
              </div>
            </div>
            <div id="mm_action_box"></div>
            <div id="mm_web_panel_wrap" class="kano-mm-web-panel">
              <div class="kano-mm-web-head">
                <span>内嵌 Web 面板</span>
                <div class="kano-mm-web-tools">
                  <button type="button" data-panel-tool="refresh">刷新</button>
                  <button type="button" data-panel-tool="open">新窗口</button>
                  <button type="button" data-panel-tool="controller">连接设置</button>
                </div>
              </div>
              <div class="kano-mm-web-body">
                <iframe id="mm_iframe" src="about:blank"></iframe>
                <div class="kano-mm-web-empty">
                  <div class="kano-mm-web-empty-title">Web 面板尚未加载</div>
                  <div class="kano-mm-web-empty-desc">启动核心或点击“刷新”加载控制面板。</div>
                  <button type="button" class="kano-primary kano-mm-web-empty-btn">加载面板</button>
                </div>
              </div>
            </div>
        </div>
    </div>
</div>
`,
    );
    syncCriticalOperationStatus();

    refreshDashboardAfterModeChange = async () => {
      if (isWebPanelVisible()) await refreshPanel({ forceReload: true });
    };
    const WEB_VISIBLE_KEY = 'kano_mm_web_panel_visible';
    const isWebPanelVisible = () => localStorage.getItem(WEB_VISIBLE_KEY) != 'hidden';
    let webPanelToggleBtn = null;
    let panelLoadRequestId = 0;
    const setWebPanelVisible = async (visible, { load = true } = {}) => {
      const wrap = document.querySelector('#mm_web_panel_wrap');
      const iframe = document.querySelector('#mm_iframe');
      if (!wrap || !iframe) return;
      localStorage.setItem(WEB_VISIBLE_KEY, visible ? 'visible' : 'hidden');
      wrap.style.display = visible ? '' : 'none';
      if (webPanelToggleBtn) {
        webPanelToggleBtn.textContent = visible ? '隐藏面板' : '显示面板';
        webPanelToggleBtn.classList.toggle('kano-primary', visible);
      }
      if (visible && load && localStorage.getItem('#collapse_mm') == 'open') {
        await refreshPanel({ forceReload: false });
      }
      if (!visible) {
        panelLoadRequestId++;
        iframe.src = 'about:blank';
        updateRuntimeGuidance();
      }
    };
    const refreshPanel = async ({ forceShow = false, forceReload = true } = {}) => {
      if (forceShow) await setWebPanelVisible(true, { load: false });
      if (!isWebPanelVisible()) {
        createToast('面板已隐藏；请点击“显示面板”重新打开。', 'yellow', 4500);
        return;
      }
      const iframe = document.querySelector('#mm_iframe');
      if (!iframe) return;
      const currentSrc = iframe.getAttribute('src');
      if (!forceReload && currentSrc && currentSrc != 'about:blank') return;
      const requestId = ++panelLoadRequestId;
      const url = await buildPanelUrl();
      if (requestId == panelLoadRequestId && isWebPanelVisible()
          && localStorage.getItem('#collapse_mm') == 'open'
          && document.querySelector('#mm_iframe') == iframe) {
        iframe.src = url;
        const emptyBox = document.querySelector('#mm_web_panel_wrap .kano-mm-web-empty');
        if (emptyBox) emptyBox.hidden = true;
      }
    };

    const refresh = createActionButton('刷新面板');
    refresh.onclick = async () => refreshPanel();

    webPanelToggleBtn = createActionButton(isWebPanelVisible() ? '隐藏面板' : '显示面板');
    webPanelToggleBtn.onclick = async () => {
      await setWebPanelVisible(!isWebPanelVisible(), { load: true });
    };

    const open = createActionButton('打开新窗口');
    open.onclick = async () => {
      const url = zashboardPanelUrl;
      const panelWindow = window.open(url || 'about:blank', '_blank');
      if (!panelWindow) {
        createToast('浏览器阻止了新窗口；请允许本页面打开弹窗后重试。', 'yellow', 7000);
        return;
      }
      try {
        panelWindow.opener = null;
        if (!url) {
          let generation, panelUrl, attempts = 0;
          do {
            generation = statusSnapshotGeneration;
            panelUrl = zashboardPanelUrl || await buildPanelUrl();
          } while (generation !== statusSnapshotGeneration && ++attempts < 5);
          panelWindow.location.replace(panelUrl);
        }
      } catch (error) {
        panelWindow.close();
        createToast(`面板打开失败<br>${safeTextToHtml(error.message || String(error))}`, 'red', 8000);
      }
    };

  // @f50-section:end export_config_package
    const controllerSettingsBtn = createActionButton('面板连接');
    controllerSettingsBtn.onclick = async () => {
      if (!(await ensureAdvanced())) return;
      await showControllerSettingsDialog({
        opener: controllerSettingsBtn,
        afterSave: async () => {
          if (isWebPanelVisible()) await refreshPanel();
          await isMMRunning();
        },
      });
    };
