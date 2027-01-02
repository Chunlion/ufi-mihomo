    const mmBox = document.querySelector('#mm_action_box');

    const appendActionGroup = (title, buttons, openGroup = false) => {
      const visibleButtons = buttons.filter(Boolean);
      const details = document.createElement('details');
      details.className = 'kano-action-group';
      const storageKey = 'kano_mm_group:' + title;
      try {
        const saved = localStorage.getItem(storageKey);
        details.open = saved === null ? openGroup : saved === 'open';
      } catch (_) { details.open = openGroup; }
      details.addEventListener('toggle', () => {
        try { localStorage.setItem(storageKey, details.open ? 'open' : 'closed'); } catch (_) {}
      });
      const summary = document.createElement('summary');
      summary.textContent = title;
      const inner = document.createElement('div');
      inner.className = 'kano-action-inner';
      if (visibleButtons.length % 2 == 1) inner.classList.add('kano-action-inner-odd');
      visibleButtons.forEach((button) => {
        if (!button.type) button.type = 'button';
        inner.appendChild(button);
      });
      details.appendChild(summary);
      details.appendChild(inner);
      mmBox.appendChild(details);
      return details;
    };

    const hasSavedGroupState = (() => {
      try {
        return ['核心与面板', '订阅与配置', '网络与诊断', '组件与维护'].some((name) => localStorage.getItem('kano_mm_group:' + name) !== null);
      } catch (_) { return false; }
    })();
    appendActionGroup('核心与面板', [quickRunBtn, btn_restart, stopBtn, boot_on, webPanelToggleBtn, refresh, open, controllerSettingsBtn], !hasSavedGroupState);
    appendActionGroup('订阅与配置', [subBtn, updateSubBtn, userAgentBtn, templateOverrideBtn, editBtn, backupBtn, gistSyncBtn], false);
    appendActionGroup('网络与诊断', [policyToolsBtn, rescueBtn, showLogBtn], false);
    appendActionGroup('组件与维护', [btn_enabled, localPackageBtn, clearCacheBtn, btn_disabled], false);

    const runQuickAction = (action) => {
      if (action === 'install_or_start') return quickRunBtn.click();
      if (action === 'local_package') return localPackageBtn.click();
      if (action === 'sub') return subBtn.click();
      if (action === 'logs') return showLogBtn.click();
      if (action === 'controller') return controllerSettingsBtn.click();
      if (action === 'open') return open.click();
      if (action === 'refresh' || action === 'refresh_panel') return refresh.click();
    };
    Array.from(document.querySelectorAll('#IFRAME_KANO [data-quick-action], #IFRAME_KANO [data-panel-tool], #IFRAME_KANO .kano-mm-quick-primary, #IFRAME_KANO .kano-mm-quick-secondary, #IFRAME_KANO .kano-mm-web-empty-btn')).forEach((btn) => {
      btn.addEventListener('click', () => {
        runQuickAction(btn.dataset.panelTool || btn.dataset.quickAction);
      });
    });
    updateRuntimeGuidance();

    let colTimer = null;
    let colTimer1 = null;
    collapseGen('#collapse_mm_btn', '#collapse_mm', '#collapse_mm', (e) => {
      colTimer && clearTimeout(colTimer);
      colTimer1 && clearTimeout(colTimer1);
      if (e == 'open') {
        colTimer1 = setTimeout(() => {
          if (isWebPanelVisible()) {
            refreshPanel({ forceReload: false }).catch((e) => console.error('猫猫面板加载失败', e));
          }
        }, 300);
      } else {
        panelLoadRequestId++;
        colTimer = setTimeout(() => {
          const iframe = document.getElementById('mm_iframe');
          if (iframe) iframe.src = 'about:blank';
          updateRuntimeGuidance();
        }, 30 * 1000);
      }
    });
    (async () => {
      try {
        await setWebPanelVisible(isWebPanelVisible(), { load: false });
        if (localStorage.getItem('#collapse_mm') == 'open' && isWebPanelVisible()) {
          refreshPanel({ forceReload: false }).catch((e) => console.error('猫猫面板加载失败', e));
        }
        // 先完成首屏渲染，再异步读取运行状态；不自动写防火墙、不迁移自启、不下载 Go helper。
        setTimeout(() => {
          isMMRunning().catch((e) => console.error('猫猫运行状态无法读取', e));
        }, 0);
      } catch (e) {
        console.error('猫猫 TProxy 后台初始化失败', e);
      }
    })();
