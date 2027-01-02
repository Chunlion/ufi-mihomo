    const boot_on = createActionButton('开机自启');
    boot_on.id = 'clash_boot_on';
    boot_on.style.background = '';
    const applyBootButtonState = (state) => {
      const status = state && state.state || 'disabled';
      boot_on.dataset.bootState = status;
      boot_on.style.background = status == 'disabled' || status == 'unknown' ? '' : 'var(--dark-btn-color-active)';
      // 按钮文字必须反映真实状态：只改背景色会让用户看不出自启到底开没开。
      boot_on.textContent = status == 'direct' || status == 'managed' ? '已开启自启'
        : status == 'incomplete' || status == 'manager_damaged' ? '自启待修复'
        : status == 'unknown' ? '自启状态未知'
        : '开机自启';
      if (boot_on.dataset.kanoBusy === '1') boot_on.dataset.rawText = boot_on.textContent;
      boot_on.title = state && state.message || '';
    };
    boot_on.addEventListener('click', async () => {
      if (!(await ensureReady({ readOnly: true }))) return;
      return runCriticalButtonOperation('修改开机自启', boot_on, '处理中…', async () => {
        const before = await inspectBootIntegration();
        if (before.state == 'unknown') {
          applyBootButtonState(before);
          createToast(`检测到未识别的开机自启状态（${escapeHtml(before.rawState || 'unknown')}），已跳过修改以免误覆盖`, 'yellow', 8000);
          return;
        }
        const disable = before.enabled && before.state != 'incomplete' && before.state != 'manager_damaged';
        if (!disable && (!(await ensureServiceWrapper()).success || !(await ensurePolicyToolsScript()))) {
          createToast('自启组件修复失败；请重试', 'red');
          return;
        }
        const result = await runShellWithRoot(disable ? removeBootLinesCmd() : addBootLinesCmd());
        if (!result.success) {
          createToast(`开机自启设置修改失败<br>${safeTextToHtml(result.content || '')}`, 'red', 8000);
          return;
        }
        const after = await inspectBootIntegration();
        applyBootButtonState(after);
        const color = after.state == 'direct' || after.state == 'disabled' ? 'green' : 'yellow';
        createToast(
          after.state == 'disabled'
            ? '开机自启已关闭'
            : `${escapeHtml(after.message)}<br>已启用 UFI-TOOLS 原生 ufi_tools_boot.sh 启动。`,
          color,
          8000,
        );
      });
    });

    refreshBootButtonState = () => inspectBootIntegration(typeof probeShell === 'function' ? probeShell : runShellWithRoot)
      .then(applyBootButtonState)
      .catch((error) => console.error('[KANO] 开机自启状态检查失败:', error));
    refreshBootButtonState();

    const showLogBtn = createActionButton('状态与日志');
    showLogBtn.onclick = async () => {
      if (lastInstallDiagnostic && !lastInstallDiagnostic.ok) {
        lastInstallDiagnostic.viewed = true;
      }
      if (!(await ensureAdvanced())) return;
      setButtonBusy(showLogBtn, true, '读取中…');
      try {
        await showStatusDiagnostic(showLogBtn);
      } catch (error) {
        createToast(`诊断读取失败<br>${safeTextToHtml(error && error.message ? error.message : error)}`, 'red', 10000);
      } finally {
        setButtonBusy(showLogBtn, false);
      }
    };

    const userAgentBtn = createActionButton('订阅 User-Agent');
    userAgentBtn.onclick = async () => {
      let currentValue;
      try {
        if (!(await ensureReady({ readOnly: true }))) return;
        currentValue = await loadProviderUserAgent({ fresh: true });
      } catch (error) {
        createToast(`无法读取订阅 User-Agent<br>${safeTextToHtml(error && error.message ? error.message : error)}`, 'red', 9000);
        return;
      }
      const storedCustom = currentValue == KANO_PROVIDER_USER_AGENT ? '' : currentValue;
      const { el, close: closeToast } = createFixedToast(
        'mm_provider_user_agent',
        `
          <div style="pointer-events:all;width:auto;max-width:760px;">
            <div class="title" style="margin:0">订阅 User-Agent</div>
            <div style="margin:14px 0 8px;font-size:.62rem;line-height:1.55;opacity:.82;">
              设置订阅请求使用的 User-Agent；留空使用默认值 ${escapeHtml(KANO_PROVIDER_USER_AGENT)}，下次更新生效。
            </div>
            <input id="mm_provider_user_agent_input" type="text" maxlength="512" spellcheck="false"
              placeholder="${escapeHtml(KANO_PROVIDER_USER_AGENT)}"
              value="${escapeHtml(storedCustom)}"
              style="width:100%;padding:10px;">
            <div class="kano-dialog-actions kano-actions-2" style="--kano-action-count:2;margin-top:12px;">
              <button id="mm_provider_user_agent_save" style="font-size:.64rem">保存</button>
              <button id="mm_provider_user_agent_close" style="font-size:.64rem">关闭</button>
            </div>
          </div>
        `,
      );
      fitDialogWidth(el, el.firstElementChild);
      const input = el.querySelector('#mm_provider_user_agent_input');
      const saveBtn = el.querySelector('#mm_provider_user_agent_save');
      const closeBtn = el.querySelector('#mm_provider_user_agent_close');
      const close = bindDialogKeyboard(el, closeToast, userAgentBtn, closeBtn, input);
      closeBtn.onclick = close;
      saveBtn.onclick = async () => {
        return runCriticalButtonOperation('保存订阅 User-Agent', saveBtn, '保存中…', async () => {
          const result = await persistProviderUserAgent(input.value);
          if (!result.ok) {
            createToast(`订阅 User-Agent 保存失败<br>${safeTextToHtml(result.message || '')}`, 'red', 8000);
            return;
          }
          createToast(
            result.custom
              ? '订阅 User-Agent 已保存，下次更新时生效'
              : `已恢复默认 User-Agent：${escapeHtml(KANO_PROVIDER_USER_AGENT)}`,
            'green',
            6000,
          );
          close();
        });
      };
    };

    const rescueBtn = createActionButton('恢复网络', 'kano-danger');
    rescueBtn.onclick = async () => {
      if (!(await ensureAdvanced())) return;
      const confirmed = await askConfirm(
        'mm_network_rescue_confirm',
        '执行断网恢复？',
        '将停止核心并清理插件创建的 KANO_* iptables 规则，用于恢复规则残留导致的断网。',
        '执行恢复',
        '取消',
        rescueBtn,
      );
      if (!confirmed) return;

      setButtonBusy(rescueBtn, true, '恢复中\u2026');
      try {
        await networkRescue({ showOutput: true, preempt: true, opener: rescueBtn });
      } finally {
        setButtonBusy(rescueBtn, false);

      }
    };

    const clearCacheBtn = createActionButton('清理缓存');
    clearCacheBtn.onclick = async () => {
      if (!(await ensureAdvanced())) return;
      const confirmed = await askConfirm(
        'mm_clear_cache_confirm',
        '清理 mihomo 缓存？',
        '会通过 Mihomo API 刷新 DNS / Fake-IP 缓存，并清理 provider 临时文件、空缓存和下载残留；不会删除有效节点缓存、config.yaml、template.yaml、订阅链接或覆写文件。',
        '清理缓存',
        '取消',
        clearCacheBtn,
      );
      if (!confirmed) return;
      return runCriticalButtonOperation('清理缓存', clearCacheBtn, '清理中\u2026', async () => {
        const runtimeResults = await flushMihomoRuntimeCaches();
        const res = await runDangerousShellWithRoot(`
          set +e
          RECOVERY_ARCHIVE=${shellQuote(DOWNLOAD_ZIP)}
          RECOVERY_ARCHIVE_STATUS=missing
          if [ -s "$RECOVERY_ARCHIVE" ]; then
            UNZIP_BIN=""
            for candidate in ${shellQuote(`${KANO_INSTALL_TOOLBOX_BIN}/unzip`)} "$(command -v unzip 2>/dev/null)"; do
              [ -n "$candidate" ] && [ -x "$candidate" ] || continue
              UNZIP_BIN="$candidate"
              break
            done
            if [ -n "$UNZIP_BIN" ] && "$UNZIP_BIN" -t "$RECOVERY_ARCHIVE" >/dev/null 2>&1; then
              RECOVERY_ARCHIVE_STATUS=retained
            else
              rm -f "$RECOVERY_ARCHIVE" 2>/dev/null || true
              RECOVERY_ARCHIVE_STATUS=removed_invalid
            fi
          fi
          rm -f ${shellQuote(DOWNLOAD_LOG)} 2>/dev/null || true
          rm -f /data/kano_mihomo_api_*.out /data/kano_mihomo_api_*.err /data/kano_yaml_after_override.yaml /data/kano_ui_rules_*.txt /data/kano_ui_rules_patch.yaml /data/kano_subscription_config.raw /data/kano_subscription_config.yaml /data/kano_subscription_mode_check.out 2>/dev/null || true
          rm -f ${shellQuote(CLASH_PROXY_DIR)}/proxies/*.tmp ${shellQuote(CLASH_PROXY_DIR)}/proxies/*.bak 2>/dev/null || true
          for EMPTY_CACHE in ${shellQuote(CLASH_PROXY_DIR)}/proxies/*.yaml; do
            [ -f "$EMPTY_CACHE" ] && [ ! -s "$EMPTY_CACHE" ] && rm -f "$EMPTY_CACHE" 2>/dev/null || true
          done
          echo "RECOVERY_ARCHIVE_STATUS=$RECOVERY_ARCHIVE_STATUS"
          echo "CACHE_CLEAN_DONE"
        `, 20 * 1000, 'clear_cache');
        const runtimeLines = runtimeResults.map((item) => {
          if (item.success) return `${item.label}：已刷新`;
          if (item.errorType == 'core_not_running') return `${item.label}：已跳过（核心未运行）`;
          if (item.statusCode == 404 || item.statusCode == 405) return `${item.label}：当前内核不支持此操作`;
          return `${item.label}：${item.message || '刷新失败'}`;
        });
        const runtimeOk = runtimeResults.every((item) =>
          item.success || item.errorType == 'core_not_running' || item.statusCode == 404 || item.statusCode == 405);
        const allOk = res.success && runtimeOk;
        const archiveStatus = (String(res.content || '').match(/(?:^|\n)RECOVERY_ARCHIVE_STATUS=([^\n]+)/) || [])[1] || 'unknown';
        const archiveLine = archiveStatus == 'retained'
          ? '离线自愈包：已保留'
          : archiveStatus == 'removed_invalid'
            ? '离线自愈包：损坏文件已清理'
            : '离线自愈包：当前不存在';
        createToast(
          `${allOk ? '缓存已清理' : '缓存部分清理完成'}<br>${textToHtml([...runtimeLines, archiveLine, res.success ? '临时文件：已清理' : '临时文件：清理失败'].join('\n'))}`,
          allOk ? 'green' : 'yellow',
          8000,
        );
      });
    };
