    // 订阅链接功能
    const importSub = async (opener = document.activeElement) => {
      operationStage('读取已保存的订阅');
      // A settings read failure must not block link editing; only the options section stays locked.
      let preferences = null, preferencesError = '';
      try { preferences = await loadSubscriptionPreferences(); }
      catch (error) { preferencesError = error && error.message ? error.message : ''; }
      const configSource = await readConfigSource();
      const { stored: currentSources, mode: currentRuleMode, text } = await readSubscriptionFile(configSource);
      const currentConvertMode = await readSavedSubConvertMode(text);
      const gist = configSource === 'uploaded_config' ? await f50GistManaged() : null;
      let gistOverview = '';
      if (gist) {
        const read = await readYamlObject(CLASH_CONFIG, 'config.yaml');
        if (!read.ok) throw Error(read.message || '无法读取配置');
        const config = read.value, manual = new Set(config['x-f50-gist-manual-providers'] || []);
        const providers = Object.entries(config['proxy-providers'] || {}).filter(([name])=>!manual.has(name)).map(([name,p])=>{
          const source = config['x-f50-provider-sources']?.[name];
          return [name,{...p,url:p.url || (typeof source === 'string' ? source : source?.url)}];
        });
        const nodes = (config.proxies || []).map(p=>p.name).filter(Boolean);
        gistOverview = `<details style="font-size:.64rem;overflow-wrap:anywhere"><summary>Gist：${providers.length} 个订阅 · ${nodes.length} 个节点</summary>${providers.map(([name,p])=>`<div>${safeTextToHtml(name)}${p.url?' · '+safeTextToHtml(p.url):''}</div>`).join('')}<div>${safeTextToHtml(nodes.join('、'))}</div></details>`;
      }
      const { el, close: closeToast } = createFixedToast(
        'mm_sub_input_toast',
        `
            <div style="pointer-events:all;width:auto;max-width:760px;">
                <div class="title" style="margin:0">订阅设置</div>
                <div style="margin:14px 0;display:flex;flex-direction:column;gap:10px;">
                    ${gistOverview}
                    <div id="mm_sub_rows" style="display:flex;flex-direction:column;gap:8px;"></div>
                    <div class="kano-dialog-actions kano-actions-2" style="--kano-action-count:2;">
                      <button style="font-size:.64rem" id="mm_sub_add_btn">添加订阅</button>
                      <button style="font-size:.64rem" id="mm_sub_clear_btn">清空订阅</button>
                    </div>
                    <label style="display:${gist ? 'none' : 'flex'};align-items:center;gap:8px;font-size:.64rem;">
                      <span>配置来源</span>
                      <select id="mm_sub_rule_mode" style="flex:1;min-width:0;padding:8px;border-radius:8px;background:#111827;color:#dbeafe;">
                        <option value="${SUB_RULE_MODE_TEMPLATE}">使用本地模板</option>
                      </select>
                    </label>
                    ${!gist && configSource == 'uploaded_config' ? '<label style="font-size:.64rem;"><input type="checkbox" id="mm_sub_replace_custom"> 使用本地模板重建当前自定义配置（不勾选则只保存订阅设置）</label>' : ''}
                    <div id="mm_sub_mode_hint" role="status" style="font-size:.64rem;line-height:1.6;color:#a6c8ee"></div>
                    <label id="mm_sub_convert_label" style="display:${gist ? 'none' : 'flex'};align-items:center;gap:8px;font-size:.64rem;">
                      <span>节点处理</span>
                      <select id="mm_sub_convert_mode" style="flex:1;min-width:0;padding:8px;border-radius:8px;background:#111827;color:#dbeafe;">
                        <option value="${SUB_CONVERT_MODE_PROVIDER}">HTTP Provider（默认，失败时自动本地转换）</option>
                        <option value="${SUB_CONVERT_MODE_LOCAL}">设备本地转换（支持分享链接）</option>
                      </select>
                    </label>
                    ${gist ? '' : `<fieldset id="mm_sub_options" style="border:0;padding:0;margin:0;min-width:0;">
                      <details style="margin:8px 0;font-size:.64rem;">
                        <summary>自动更新</summary>
                        <div style="display:flex;align-items:center;gap:12px;margin:10px 0;flex-wrap:wrap;">
                          <label><input id="mm_subscription_auto" type="checkbox"> 自动更新订阅</label>
                          <label>每 <select id="mm_subscription_interval" style="color-scheme:dark;background:#111827;color:#fff;padding:6px;border-radius:6px;">
                            ${[1,6,12,24].map(hours => `<option value="${hours}">${hours} 小时</option>`).join('')}
                          </select>更新</label>
                        </div>
                        <div style="opacity:.78;line-height:1.55;">后台任务只更新设备本地转换的订阅，HTTP Provider 由核心按间隔更新。核心停止时暂停后台更新，不会自动启动核心。</div>
                        <div id="mm_subscription_status" role="status" style="margin-top:6px;opacity:.78;"></div>
                      </details>
                      <details style="margin:8px 0;font-size:.64rem;">
                        <summary>备用节点</summary>
                        <div id="mm_subscription_rescue_status" style="margin:10px 0 6px;"></div>
                        <button id="mm_subscription_nodes_load" type="button" style="font-size:.64rem;margin-bottom:8px;">读取现有订阅节点</button>
                        <select id="mm_subscription_node" aria-label="从现有订阅选择备用节点" style="box-sizing:border-box;width:100%;min-width:0;max-width:100%;padding:8px;margin-bottom:6px;border-radius:8px;background:#111827;color:#dbeafe;">
                          <option value="">手动填写或保留已保存节点</option>
                        </select>
                        <div id="mm_subscription_nodes_status" role="status" style="margin-bottom:8px;opacity:.78;line-height:1.55;">可从已缓存的订阅节点中选择一个，保存为独立备用副本。</div>
                        <textarea id="mm_subscription_rescue" rows="4" spellcheck="false" autocomplete="off" aria-label="备用节点 YAML 或分享链接" placeholder="单个节点 YAML 或分享链接；留空保留已保存节点" style="box-sizing:border-box;width:100%;padding:8px;background:#111827;color:#dbeafe;border:1px solid #64748b;border-radius:8px;"></textarea>
                        <label style="display:block;margin:8px 0;"><input id="mm_subscription_rescue_clear" type="checkbox"> 删除已保存的备用节点</label>
                        <div style="opacity:.78;line-height:1.55;">启用后使用设备本地转换，直连失败时通过备用节点下载。</div>
                      </details>
                    </fieldset>
                    <div id="mm_sub_options_hint" style="font-size:.62rem;opacity:.78;"></div>`}
                    <div style="font-size:clamp(12px,.64rem,14px);opacity:.82;line-height:1.55;padding:8px 10px;border:1px solid rgba(148,163,184,.22);border-radius:10px;background:rgba(15,23,42,.35);">${gist ? '手动链接会随每次 Gist 同步自动合并；相同链接不重复添加。' : '每框一条订阅链接（支持一次性粘贴多行自动分拆）。可用 ↑/↓ 调整顺序，禁用后保留链接，但不参与生成或更新。'}</div>
                    <div style="display:${gist ? 'none' : 'block'};font-size:clamp(11.5px,.62rem,13px);opacity:.76;line-height:1.5;">本地转换仍需联网下载订阅，数据不经过第三方转换站。</div>
                </div>
                <div class="kano-dialog-actions kano-actions-2" style="--kano-action-count:2;">
                    <button type="button" style="font-size:clamp(12px,.66rem,14px)" id="mm_sub_submit_btn">保存并更新</button>
                    <button type="button" style="font-size:clamp(12px,.66rem,14px)" id="mm_sub_close_btn">关闭</button>
                </div>
            </div>
        `,
      );

      fitDialogWidth(el, el.firstElementChild);
      const rowsEl = el.querySelector('#mm_sub_rows');
      const addBtn = el.querySelector('#mm_sub_add_btn');
      const clearBtn = el.querySelector('#mm_sub_clear_btn');
      const submitBtn = el.querySelector('#mm_sub_submit_btn');
      const convertModeSelect = el.querySelector('#mm_sub_convert_mode');
      convertModeSelect.value = currentConvertMode;
      let preferredConvertMode = currentConvertMode;
      convertModeSelect.onchange = () => { preferredConvertMode = convertModeSelect.value; };
      const optionsEl = el.querySelector('#mm_sub_options');
      const option = name => el.querySelector('#mm_subscription_' + name);
      let rescueCandidates = [];
      if (optionsEl) {
        option('auto').checked = preferences?.configured ? preferences.auto : currentConvertMode === SUB_CONVERT_MODE_PROVIDER;
        option('interval').value = String(preferences?.intervalHours || 24);
        option('rescue_status').textContent = preferences?.rescueConfigured ? '已保存备用节点' : '未设置备用节点';
        const state = preferences?.state;
        option('status').textContent = state?.checkedAt && !state.checkedAt.startsWith('0001-')
          ? '最近检查：' + new Date(state.checkedAt).toLocaleString() + (state.code ? ' · ' + f50GistMessage(state.code) : ' · 更新已完成') : '';
        const syncOptions = () => {
          const customUnchanged = configSource === 'uploaded_config' && !el.querySelector('#mm_sub_replace_custom')?.checked;
          optionsEl.disabled = !preferences || customUnchanged;
          setText(el.querySelector('#mm_sub_options_hint'), !preferences
            ? (preferencesError || '请先更新组件，再设置自动更新和备用节点。')
            : customUnchanged ? '当前为自定义配置；勾选“使用本地模板重建当前自定义配置”后可设置自动更新和备用节点。' : '');
          const rescue = !optionsEl.disabled && (option('node').value || option('rescue').value.trim() || (preferences.rescueConfigured && !option('rescue_clear').checked));
          convertModeSelect.disabled = !!rescue;
          convertModeSelect.value = rescue ? SUB_CONVERT_MODE_LOCAL : preferredConvertMode;
        };
        option('rescue').oninput = () => {
          option('node').value = '';
          if (option('rescue').value.trim()) option('rescue_clear').checked = false;
          syncOptions();
        };
        option('node').onchange = () => {
          if (option('node').value) {
            option('rescue').value = '';
            option('rescue_clear').checked = false;
          }
          syncOptions();
        };
        option('nodes_load').onclick = async () => {
          setButtonBusy(option('nodes_load'), true, '读取中…');
          try {
            rescueCandidates = await readExistingSubscriptionNodes();
            resetChildren(option('node'));
            option('node').add(new Option('手动填写或保留已保存节点', ''));
            rescueCandidates.forEach((item, index) => option('node').add(new Option(item.provider + ' · ' + item.node.name, String(index + 1))));
            option('nodes_status').textContent = rescueCandidates.length
              ? '可选 ' + rescueCandidates.length + ' 个节点；订阅更新后如需更换备用，请重新选择并保存。'
              : '没有可用的节点缓存，请先更新订阅，或粘贴单个节点。';
            syncOptions();
          } catch (_) { option('nodes_status').textContent = '读取现有节点失败，请检查配置或更新订阅后重试。'; }
          finally { setButtonBusy(option('nodes_load'), false, '读取现有订阅节点'); }
        };
        option('rescue_clear').onchange = () => {
          if (option('rescue_clear').checked) {
            option('node').value = '';
            option('rescue').value = '';
          }
          syncOptions();
        };
        const replaceCustom = el.querySelector('#mm_sub_replace_custom');
        if (replaceCustom) replaceCustom.onchange = syncOptions;
        syncOptions();
      }
      const ruleModeSelect = el.querySelector('#mm_sub_rule_mode');
      ruleModeSelect.value = SUB_RULE_MODE_TEMPLATE;
      const syncRuleMode = () => {
        const note = el.querySelector('#mm_sub_mode_hint');
        setText(note, gist ? '追加到 Gist 配置' : currentRuleMode === 'original' || configSource === 'subscription_original'
          ? '旧订阅原配置已保留；保存并更新时需确认迁移，旧文件会备份'
          : '使用插件本地模板的规则和策略组');
      };

      const subRows = () => Array.from(rowsEl.querySelectorAll('.mm_sub_row'));
      const syncRowNumbers = () => {
        subRows().forEach((row, idx, rows) => {
          const input = row.querySelector('.mm_sub_url_input');
          input.placeholder = `订阅链接 ${idx + 1}`;
          input.setAttribute('aria-label', input.placeholder);
          row.querySelector('.mm_sub_up_btn').disabled = idx === 0;
          row.querySelector('.mm_sub_down_btn').disabled = idx === rows.length - 1;
        });
      };

      const addSubRow = (source = {}) => {
        const row = document.createElement('div');
        row.className = 'mm_sub_row';
        row.dataset.enabled = source.enabled === false ? 'false' : 'true';
        row.style.display = 'flex';
        row.style.flexWrap = 'wrap';
        row.style.gap = '6px';
        row.style.alignItems = 'center';
        const input = document.createElement('input');
        input.className = 'mm_sub_url_input';
        input.type = 'url';
        input.inputMode = 'url';
        input.autocapitalize = 'off';
        input.spellcheck = false;
        input.style.flex = '1 1 200px';
        input.style.minWidth = '0';
        input.style.padding = '9px 10px';
        input.value = source.url || '';
        input.addEventListener('paste', (event) => {
          const raw = event.clipboardData && event.clipboardData.getData('text');
          if (!raw || !/\r?\n/.test(raw)) return;
          const parts = raw.split(/\r?\n/).map((item) => item.trim()).filter(Boolean);
          if (parts.length <= 1) return;
          event.preventDefault();
          input.value = parts[0];
          let lastInput = input;
          for (let i = 1; i < parts.length; i++) {
            lastInput = addSubRow({ url: parts[i], enabled: true });
          }
          syncRowNumbers();
          if (lastInput && typeof lastInput.focus === 'function') lastInput.focus({ preventScroll: true });
        });
        const controls = document.createElement('div');
        controls.style.cssText = 'display:flex;gap:5px;flex:0 0 auto;align-items:center;';
        const addControl = (name, text, width = 48) => {
          const button = document.createElement('button');
          button.type = 'button';
          button.className = `mm_sub_${name}_btn`;
          button.textContent = text;
          button.style.cssText = `font-size:clamp(12px,.64rem,13.5px);padding:6px 8px;min-width:${width}px;`;
          controls.appendChild(button);
          return button;
        };
        for (const [name, arrow, title] of [['up', '↑', '上移'], ['down', '↓', '下移']]) {
          const button = addControl(name, arrow, 30);
          button.title = title;
          button.setAttribute('aria-label', title + '订阅');
          button.addEventListener('click', () => {
            const up = name === 'up';
            const neighbor = up ? row.previousElementSibling : row.nextElementSibling;
            if (!neighbor) return;
            if (up) rowsEl.insertBefore(row, neighbor);
            else rowsEl.insertBefore(neighbor, row);
            syncRowNumbers();
          });
        }
        const toggleBtn = addControl('toggle', '');
        const syncToggleState = () => {
          const enabled = row.dataset.enabled != 'false';
          toggleBtn.textContent = enabled ? '禁用' : '启用';
          toggleBtn.setAttribute('aria-pressed', enabled ? 'false' : 'true');
          input.style.opacity = enabled ? '1' : '.55';
          input.style.borderStyle = enabled ? 'solid' : 'dashed';
        };
        toggleBtn.onclick = () => {
          row.dataset.enabled = row.dataset.enabled == 'false' ? 'true' : 'false';
          syncToggleState();
        };
        const removeBtn = addControl('remove', '删除');
        removeBtn.onclick = () => {
          if (rowsEl.children.length <= 1) {
            input.value = '';
            row.dataset.enabled = 'true';
            syncToggleState();
            return;
          }
          row.remove();
          syncRowNumbers();
        };
        row.appendChild(input);
        row.appendChild(controls);
        rowsEl.appendChild(row);
        syncToggleState();
        return input;
      };

      (currentSources.length ? currentSources : [{}]).forEach(addSubRow);
      syncRowNumbers();
      syncRuleMode();
      addBtn.onclick = () => {
        const input = addSubRow();
        syncRowNumbers();
        input.focus?.({ preventScroll: true });
      };
      clearBtn.onclick = async () => {
        const confirmed = await askConfirm(
          'mm_sub_clear_confirm',
          '清空当前编辑内容？',
          '仅清空当前窗口的输入；点击“保存并更新”才会清空已保存的订阅源，直接关闭不会修改设备。',
          '清空',
          '取消',
          clearBtn,
        );
        if (!confirmed) return;
        resetChildren(rowsEl);
        addSubRow();
        syncRowNumbers();
      };

      const readRows = () => subRows().map((row) => ({
        url: row.querySelector('.mm_sub_url_input').value.trim(),
        enabled: row.dataset.enabled != 'false',
      }));
      const snapshotSubSources = () => JSON.stringify(readRows().filter((item) => item.url));
      const snapshotSubOptions = () => JSON.stringify([
        preferredConvertMode, ruleModeSelect.value, !!el.querySelector('#mm_sub_replace_custom')?.checked,
        option('auto')?.checked, option('interval')?.value, option('rescue')?.value.trim(),
        option('node')?.value, option('rescue_clear')?.checked,
      ]);
      const initialSubSnapshot = snapshotSubSources(), initialOptions = snapshotSubOptions();
      const isSubDirty = () => snapshotSubSources() !== initialSubSnapshot || snapshotSubOptions() !== initialOptions;

      const closeBtn = el.querySelector('#mm_sub_close_btn');
      const closeSubDialog = bindDialogKeyboard(el, closeToast, opener, closeBtn, rowsEl.querySelector('.mm_sub_url_input'));
      closeBtn.onclick = createDirtyCloseGuard(closeSubDialog, isSubDirty, closeBtn);
      submitBtn.onclick = () => runCriticalButtonOperation('保存并更新订阅', submitBtn, '处理中…', async () => {
        const sources = readRows();
        const hasSubscriptionUrl = sources.some((source) => source.url);
        try {
          createToast('正在处理订阅…', 'yellow');
          if (!hasSubscriptionUrl && !gist && (!optionsEl || optionsEl.disabled)
            && (configSource !== 'template.yaml' || currentRuleMode === 'original')) {
            const success = await clearSubSourceFile();
            if (success) closeSubDialog();
            return;
          }
          const success = await saveSubSources(
            sources,
            ruleModeSelect.value,
            convertModeSelect.value,
            { applyToCustom: !!el.querySelector('#mm_sub_replace_custom')?.checked,
              subscriptionOptions: optionsEl && !optionsEl.disabled ? {
                auto: option('auto').checked, intervalHours: Number(option('interval').value),
                rescueText: option('node').value ? JSON.stringify(rescueCandidates[Number(option('node').value) - 1].node) : option('rescue').value.trim(),
                clearRescue: option('rescue_clear').checked,
              } : null,
              // Nothing to migrate while clearing; the legacy guard stays quiet then.
              migrateLegacy: hasSubscriptionUrl
                && (currentRuleMode === 'original' || configSource === 'subscription_original')
                && await askConfirm('mm_sub_migrate_legacy', '迁移到本地模板？', '旧配置及来源文件会备份；校验或启动失败时恢复旧状态。', '迁移并更新', '取消', submitBtn) },
          );

          if (success) {
            // Invalid options must not clear the saved sources or legacy files.
            if (!hasSubscriptionUrl && !gist && !(await clearSubSourceFile({ alreadySaved: true, quiet: true }))) return;
            closeSubDialog();
          }
        } catch (e) {
          if (e?.name === 'OperationCancelled') return;
          operationFinish(false, e.message || String(e));
          createToast(`处理订阅失败<br>${safeTextToHtml(e && e.message ? e.message : e)}`, 'red');
        }
      });
    };

    // 创建订阅链接按钮
    const subBtn = createActionButton('订阅设置');
    subBtn.onclick = async () => {
  return runCriticalOperation('读取订阅设置', async () => {
    if (!(await ensureReady({ readOnly: true }))) return false;
    await importSub(subBtn);
    return true;
  });
};

    const updateSubBtn = createActionButton('更新订阅');
    updateSubBtn.onclick = async () => runCriticalButtonOperation('更新订阅', updateSubBtn, '更新中…', async () => {
      try {
        operationStage('检查订阅');
        if (!(await ensureReady({ readOnly: true }))) return;
        const configSource = await readConfigSource();
        if (configSource === 'uploaded_config') {
          // 空来源走 updateSubProviders 的早退路径，内部不会 operationFinish，由这里收尾。
          operationFinish(await updateSubProviders([], undefined, undefined, updateSubBtn));
          return;
        }
        const { stored: storedSources, mode: ruleMode, text } = await readSubscriptionFile(configSource);
        const { enabled: sources } = validateSubscriptionMode(storedSources, ruleMode);
        const convertMode = await readSavedSubConvertMode(text);
        if (storedSources.length > 0 && sources.length == 0) {
          createToast('所有订阅链接均已禁用；请先启用至少一个订阅。', 'yellow', 7000);
          return;
        }
        if (sources.length == 0) {
          const sourceCheck = await inspectConfigNodeSource(sources, { requireSavedSubscription: true });
          if (!sourceCheck.ok) {
            createToast(sourceCheck.message, 'red', 10000);
            return;
          }
        }
        createToast('正在检查订阅并选择更新方式…', 'yellow');
        // 早退路径由外层兜底收尾；内部已带详情的收尾优先（operationFinish 首写为准）。
        operationFinish(await updateSubProviders(sources, ruleMode, convertMode, updateSubBtn));
      } catch (error) {
        if (error?.name === 'OperationCancelled') return;
        operationFinish(false, error.message || String(error));
        createToast(safeTextToHtml(error.message || String(error)), 'red', 10000);
      }
    });
