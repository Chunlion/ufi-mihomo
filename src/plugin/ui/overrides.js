    const applySavedOverrides = async () => {
      createToast('正在重建配置并应用自定义规则…', 'yellow');
      return await overwriteConfigByTemplate({ confirm: false });
    };

    const buildConfigSourceOverrideBanner = (configSource) => {
      if (configSource !== 'uploaded_config' && configSource !== 'subscription_original') return '';
      const label = configSource === 'uploaded_config' ? '自定义配置' : '旧订阅原配置';
      return `<div style="margin:0 0 10px;padding:8px 10px;border:1px solid rgba(251,191,36,.35);border-radius:10px;background:rgba(120,53,15,.18);color:#fde68a;font-size:clamp(11.5px,.62rem,13.5px);line-height:1.55;">当前运行配置来自「${label}」；点击“保存并应用”不会覆盖当前配置，请先切换为模板后再应用。</div>`;
    };

    const showRuleOverrideDialog = async (opener) => {
      const [savedConfig, runtimeConfig, configSource] = await Promise.all([
        readRuleOverrideConfig(),
        readYamlObject(CLASH_CONFIG, 'config.yaml'),
        readConfigSource(),
      ]);
      let config = normalizeRuleOverrideConfig(savedConfig);
      const policyNames = runtimeConfig.ok && Array.isArray(runtimeConfig.value['proxy-groups'])
        ? runtimeConfig.value['proxy-groups']
          .map((group) => String(group && group.name || '').trim())
          .filter(Boolean)
        : [];
      const policyOptions = [...new Set(['DIRECT', 'REJECT', ...policyNames])];
      const typeOptionsHtml = [...RULE_OVERRIDE_TYPES]
        .map((type) => `<option value="${type}">${type}</option>`)
        .join('');
      const policyOptionsHtml = policyOptions
        .map((name) => `<option value="${escapeHtml(name)}">${escapeHtml(name)}</option>`)
        .join('');
      const { el, close: closeToast } = createFixedToast(
        'mm_rule_override_toast',
        `
          <div style="pointer-events:all;width:auto;max-width:960px;">
            <div class="title" style="margin:0">图形规则</div>
            <div style="margin:10px 0;font-size:clamp(12px,.64rem,14px);line-height:1.65;opacity:.82;">
              用于少量自定义规则。应用时会重建并校验配置，失败自动回滚。
            </div>
            ${buildConfigSourceOverrideBanner(configSource)}
            <label style="display:flex;gap:8px;align-items:center;margin-bottom:10px;font-size:.66rem;">
              <input id="mm_rule_override_enabled" type="checkbox" /> 启用图形规则
            </label>
            <div style="display:grid;grid-template-columns:repeat(auto-fit,minmax(138px,1fr));gap:8px;align-items:center;">
              <select id="mm_rule_override_type" style="min-width:0;background:#0f172a;padding:8px;font-size:.62rem;">${typeOptionsHtml}</select>
              <input id="mm_rule_override_content" type="text" autocomplete="off" placeholder="规则内容，如 apple.com / CN / 443" style="min-width:0;background:#0f172a;padding:8px;font-size:.62rem;" />
              <select id="mm_rule_override_policy" aria-label="规则策略" style="min-width:0;background:#0f172a;padding:8px;font-size:.62rem;">${policyOptionsHtml}</select>
              <select id="mm_rule_override_position" style="min-width:0;background:#0f172a;padding:8px;font-size:.62rem;">
                <option value="prepend">前置</option>
                <option value="append">后置</option>
              </select>
              <label style="display:flex;gap:5px;align-items:center;font-size:.62rem;white-space:nowrap;"><input id="mm_rule_override_no_resolve" type="checkbox" /> no-resolve</label>
              <button style="font-size:.62rem" id="mm_rule_override_add_btn">添加规则</button>
            </div>
            <div id="mm_rule_override_list" style="margin-top:12px;max-height:42vh;overflow:auto;border:1px solid rgba(148,163,184,.18);border-radius:12px;padding:8px;background:rgba(15,23,42,.32);"></div>
            <div class="kano-dialog-actions kano-actions-4" style="--kano-action-count:4;margin-top:10px;">
              <button style="font-size:.64rem" id="mm_rule_override_save_btn">保存</button>
              <button style="font-size:.64rem" id="mm_rule_override_apply_btn">保存并应用</button>
              <button style="font-size:.64rem" id="mm_rule_override_clear_btn">清空</button>
              <button style="font-size:.64rem" id="mm_rule_override_close_btn">关闭</button>
            </div>
          </div>
        `,
      );
      fitDialogWidth(el, el.firstElementChild, 960);
      const enabledInput = el.querySelector('#mm_rule_override_enabled');
      const typeInput = el.querySelector('#mm_rule_override_type');
      const contentInput = el.querySelector('#mm_rule_override_content');
      const policyInput = el.querySelector('#mm_rule_override_policy');
      const positionInput = el.querySelector('#mm_rule_override_position');
      const noResolveInput = el.querySelector('#mm_rule_override_no_resolve');
      const listEl = el.querySelector('#mm_rule_override_list');
      const addBtn = el.querySelector('#mm_rule_override_add_btn');
      const saveBtn = el.querySelector('#mm_rule_override_save_btn');
      const applyBtn = el.querySelector('#mm_rule_override_apply_btn');
      const clearBtn = el.querySelector('#mm_rule_override_clear_btn');
      enabledInput.checked = config.enabled !== false;
      const closeBtn = el.querySelector('#mm_rule_override_close_btn');
      const close = bindDialogKeyboard(el, closeToast, opener, closeBtn, typeInput);
      const syncConfig = () => {
        config.enabled = enabledInput.checked;
        config = normalizeRuleOverrideConfig(config);
        return config;
      };
      let savedRuleSnapshot = JSON.stringify(syncConfig());
      closeBtn.onclick = createDirtyCloseGuard(close, () => JSON.stringify(syncConfig()) !== savedRuleSnapshot || !!contentInput.value.trim(), closeBtn);

      const renderRules = () => {
        syncConfig();
        resetChildren(listEl);
        if (config.rules.length == 0) {
          const empty = document.createElement('div');
          empty.style.cssText = 'opacity:.65;font-size:.64rem;line-height:1.7;padding:4px;';
          empty.textContent = '暂无图形规则';
          listEl.appendChild(empty);
          return;
        }
        config.rules.forEach((rule, index) => {
          const row = document.createElement('div');
          row.style.cssText = 'display:grid;grid-template-columns:minmax(0,1fr) auto;gap:8px;align-items:center;padding:8px;border-bottom:1px solid rgba(255,255,255,.1);';
          const textWrap = document.createElement('div');
          textWrap.style.minWidth = '0';
          const ruleText = document.createElement('div');
          ruleText.style.cssText = 'font-family:Consolas,Monaco,monospace;font-size:.64rem;white-space:nowrap;overflow:hidden;text-overflow:ellipsis;';
          ruleText.textContent = formatRuleOverrideRule(rule);
          const meta = document.createElement('div');
          meta.style.cssText = 'font-size:.56rem;opacity:.62;margin-top:2px;';
          meta.textContent = rule.position == 'append' ? '后置' : '前置';
          textWrap.appendChild(ruleText);
          textWrap.appendChild(meta);
          const actions = document.createElement('div');
          actions.style.cssText = 'display:flex;gap:5px;flex-wrap:wrap;justify-content:flex-end;';
          [['up', '上移'], ['down', '下移'], ['delete', '删除']].forEach(([action, label]) => {
            const button = document.createElement('button');
            button.style.cssText = 'font-size:.56rem;padding:4px 7px;';
            button.dataset.ruleAction = action;
            button.dataset.ruleIndex = String(index);
            button.textContent = label;
            button.onclick = () => {
              const ruleIndex = Number(button.dataset.ruleIndex);
              if (action == 'delete') config.rules.splice(ruleIndex, 1);
              if (action == 'up' && ruleIndex > 0) {
                const item = config.rules.splice(ruleIndex, 1)[0];
                config.rules.splice(ruleIndex - 1, 0, item);
              }
              if (action == 'down' && ruleIndex < config.rules.length - 1) {
                const item = config.rules.splice(ruleIndex, 1)[0];
                config.rules.splice(ruleIndex + 1, 0, item);
              }
              renderRules();
            };
            actions.appendChild(button);
          });
          row.appendChild(textWrap);
          row.appendChild(actions);
          listEl.appendChild(row);
        });
      };

      addBtn.onclick = () => {
        const rule = normalizeRuleOverrideRule({
          type: typeInput.value,
          content: contentInput.value,
          policy: policyInput.value,
          position: positionInput.value,
          noResolve: noResolveInput.checked,
        });
        if (!rule) {
          createToast('请填写完整的规则类型、规则内容与策略', 'yellow', 5000);
          return;
        }
        if (rule.content.includes(',')) {
          createToast('复杂规则请使用 JS 覆写；图形规则内容不能包含英文逗号', 'yellow', 6000);
          return;
        }
        const key = `${rule.position}|${formatRuleOverrideRule(rule)}`;
        if (config.rules.some((item) => `${item.position}|${formatRuleOverrideRule(item)}` == key)) {
          createToast('该规则已存在', 'yellow', 4000);
          return;
        }
        syncConfig();
        config.rules.push(rule);
        contentInput.value = '';
        renderRules();
      };
      clearBtn.onclick = async () => {
        if (config.rules.length && !(await askConfirm('mm_rule_clear_confirm', '清空全部图形规则？', `将清空列表中的 ${config.rules.length} 条规则（点击“保存”前不会改动设备文件）。`, '清空', '取消', clearBtn))) return;
        config.rules = [];
        renderRules();
      };
      const saveCurrent = async () => {
        const snapshot = syncConfig();
        const ok = await saveRuleOverrideConfig(snapshot);
        if (ok) savedRuleSnapshot = JSON.stringify(snapshot);
        return ok;
      };
      saveBtn.onclick = async () => {
        return runCriticalButtonOperation('保存图形规则', saveBtn, '保存中…', async () => {
          if (await saveCurrent()) createToast('图形规则已保存', 'green');
        });
      };
      applyBtn.onclick = async () => {
        return runCriticalButtonOperation('应用图形规则', applyBtn, '应用中…', async () => {
          if (!(await saveCurrent())) return;
          if (await applySavedOverrides()) close();
        });
      };
      renderRules();
    };

    const showJsOverrideDialog = async (opener) => {
      const [current, configSource] = await Promise.all([
        readJsOverrideText(),
        readConfigSource(),
      ]);
      const { el, close: closeToast } = createFixedToast(
        'mm_js_override_toast',
        `
          <div style="pointer-events:all;width:auto;max-width:960px;">
            <div class="title" style="margin:0">JS 覆写</div>
            <div style="margin:10px 0;font-size:clamp(12px,.64rem,14px);line-height:1.65;opacity:.82;">
              定义 <code>main(config)</code> 处理复杂规则；清空并保存可停用。仅运行信任的代码，Worker 隔离不等于安全沙箱。
            </div>
            ${buildConfigSourceOverrideBanner(configSource)}
            <textarea id="mm_js_override_text" spellcheck="false" autocapitalize="off" style="width:100%;height:430px;max-height:60vh;border:1px solid rgba(96,165,250,.35);border-radius:12px;background:#111827;color:#E5E7EB;caret-color:#60A5FA;box-sizing:border-box;font-family:Consolas,Monaco,monospace,'Microsoft YaHei';font-size:clamp(12px,.66rem,14px);line-height:1.5;padding:12px;outline:none;"></textarea>
            <div class="kano-dialog-actions kano-actions-4" style="--kano-action-count:4;margin-top:10px;">
              <button type="button" style="font-size:clamp(12px,.66rem,14px)" id="mm_js_override_save_btn">保存</button>
              <button type="button" style="font-size:clamp(12px,.66rem,14px)" id="mm_js_override_apply_btn">保存并应用</button>
              <button type="button" style="font-size:clamp(12px,.66rem,14px)" id="mm_js_override_example_btn">恢复示例</button>
              <button type="button" style="font-size:clamp(12px,.66rem,14px)" id="mm_js_override_close_btn">关闭</button>
            </div>
          </div>
        `,
      );
      fitDialogWidth(el, el.firstElementChild, 960);
      const textarea = el.querySelector('#mm_js_override_text');
      const saveBtn = el.querySelector('#mm_js_override_save_btn');
      const applyBtn = el.querySelector('#mm_js_override_apply_btn');
      bindTextareaTabIndent(textarea);
      textarea.value = current;
      let savedJsText = current;
      const closeBtn = el.querySelector('#mm_js_override_close_btn');
      const close = bindDialogKeyboard(el, closeToast, opener, closeBtn, textarea);
      closeBtn.onclick = createDirtyCloseGuard(close, () => textarea.value !== savedJsText, closeBtn);
      el.querySelector('#mm_js_override_example_btn').onclick = () => {
        textarea.value = buildDefaultOverrideJs();
      };
      saveBtn.onclick = async () => {
        return runCriticalButtonOperation('保存 JS 覆写', saveBtn, '保存中…', async () => {
          const text = textarea.value;
          if (await saveJsOverrideText(text)) {
            savedJsText = text;
            createToast('JS 覆写已保存', 'green');
          }
        });
      };
      applyBtn.onclick = async () => {
        return runCriticalButtonOperation('应用 JS 覆写', applyBtn, '应用中…', async () => {
          const text = textarea.value;
          if (!(await saveJsOverrideText(text))) return;
          savedJsText = text;
          if (await applySavedOverrides()) close();
        });
      };
    };

    const showAirportDnsDialog = async (opener) => {
      const [read, runtime, configSource] = await Promise.all([
        readAirportDnsTemplate(),
        readYamlObject(CLASH_CONFIG, 'config.yaml'),
        typeof readConfigSource === 'function' ? readConfigSource().catch(() => '') : Promise.resolve(''),
      ]);
      if (!read.ok) { createToast(safeTextToHtml(read.message), 'red', 8000); return; }
      const policy = new Map(Object.entries(read.value.dns && read.value.dns['proxy-server-nameserver-policy'] || {}));
      const currentPolicy = runtime.ok && runtime.value.dns && runtime.value.dns['proxy-server-nameserver-policy'] || {};
      let editingDomain = null;
      const sourceBannerHtml = typeof buildConfigSourceOverrideBanner === 'function' ? buildConfigSourceOverrideBanner(configSource) : '';
      const { el, close: closeToast } = createFixedToast('mm_airport_dns_dialog', `
        <div style="pointer-events:all;width:auto;max-width:760px;">
          <div class="title" style="margin:0">节点 DNS 策略</div>
          <div style="margin:10px 0;font-size:clamp(12px,.64rem,14px);line-height:1.7;opacity:.85;">用于解析代理节点域名。填写服务商提供的 DNS；节点地址是 IP 时无需配置。可点击“保存并应用”立即重建生效，订阅更新会保留。</div>
          ${sourceBannerHtml}
          <div class="mm-dns-edit-banner" hidden style="display:flex;align-items:center;justify-content:space-between;gap:8px;margin-bottom:8px;padding:7px 10px;border:1px solid rgba(96,165,250,.35);border-radius:9px;background:rgba(37,99,235,.14);color:#dbeafe;font-size:clamp(12px,.64rem,13.5px);">
            <span class="mm-dns-edit-label"></span>
            <button type="button" class="mm-dns-cancel-edit" style="padding:3px 8px;min-height:24px;font-size:clamp(11px,.6rem,12.5px);">取消编辑</button>
          </div>
          <div style="display:grid;grid-template-columns:repeat(auto-fit,minmax(min(100%,220px),1fr));gap:10px;">
            <label style="font-size:clamp(12px,.64rem,14px);">节点域名（每行一个）<textarea id="mm_airport_dns_domains" rows="4" style="width:100%;box-sizing:border-box;" placeholder="node.example.com&#10;+.example.net"></textarea></label>
            <label style="font-size:clamp(12px,.64rem,14px);">DNS 地址（每行一个）<textarea id="mm_airport_dns_servers" rows="4" style="width:100%;box-sizing:border-box;" placeholder="dns.example.com:1066&#10;https://dns.example.com/dns-query"></textarea></label>
          </div>
          <div class="kano-dialog-actions kano-actions-1" style="--kano-action-count:1;margin-top:8px;"><button type="button" id="mm_airport_dns_add">添加 / 更新</button></div>
          <div style="margin-top:10px;font-size:clamp(12px,.64rem,14px);">当前配置${runtime.ok ? `已识别 ${Object.keys(currentPolicy).length} 条节点 DNS 策略` : '无法读取'}</div>
          <textarea id="mm_airport_dns_yaml" rows="5" style="width:100%;box-sizing:border-box;margin-top:8px;" placeholder="粘贴 proxy-server-nameserver-policy 配置，支持 YAML 锚点和别名"></textarea>
          <div class="kano-dialog-actions kano-actions-3" style="--kano-action-count:3;margin-top:8px;">
            <button type="button" id="mm_airport_dns_current" ${runtime.ok ? '' : 'disabled'}>导入当前配置</button>
            <button type="button" id="mm_airport_dns_import">导入粘贴内容</button>
            <button type="button" id="mm_airport_dns_copy">复制 DNS 策略</button>
          </div>
          <div id="mm_airport_dns_list" style="margin-top:10px;max-height:35vh;overflow:auto;"></div>
          <div class="kano-dialog-actions kano-actions-3" style="--kano-action-count:3;margin-top:12px;">
            <button type="button" id="mm_airport_dns_save">保存</button><button type="button" class="mm-airport-dns-apply kano-primary">保存并应用</button><button type="button" id="mm_airport_dns_close">关闭</button>
          </div>
        </div>
      `);
      fitDialogWidth(el, el.firstElementChild);
      const domains = el.querySelector('#mm_airport_dns_domains');
      const servers = el.querySelector('#mm_airport_dns_servers');
      const yaml = el.querySelector('#mm_airport_dns_yaml');
      const list = el.querySelector('#mm_airport_dns_list');
      const editBanner = el.querySelector('.mm-dns-edit-banner');
      const editBannerLabel = el.querySelector('.mm-dns-edit-label');
      const cancelEditBtn = el.querySelector('.mm-dns-cancel-edit');
      const applyBtn = el.querySelector('.mm-airport-dns-apply');
      if (typeof bindTextareaTabIndent === 'function') bindTextareaTabIndent(yaml);
      let savedDnsSnapshot = JSON.stringify([...policy.entries()]);
      const syncEditBanner = () => {
        if (!editBanner) return;
        if (editingDomain) {
          editBanner.hidden = false;
          editBanner.style.display = 'flex';
          if (editBannerLabel) editBannerLabel.textContent = `正在编辑域名：${editingDomain}`;
        } else {
          editBanner.hidden = true;
          editBanner.style.display = 'none';
          if (editBannerLabel) editBannerLabel.textContent = '';
        }
      };
      const render = () => {
        syncEditBanner();
        resetChildren(list);
        if (!policy.size) { list.textContent = '暂无节点 DNS 策略'; return; }
        for (const [domain, value] of policy) {
          const addresses = Array.isArray(value) ? value : [value];
          const row = document.createElement('div');
          const isEditing = editingDomain === domain;
          row.style.cssText = 'display:grid;grid-template-columns:minmax(0,1fr) auto auto;gap:8px;align-items:center;padding:8px;border-bottom:1px solid rgba(255,255,255,.1);' + (isEditing ? 'background:rgba(37,99,235,.16);border-radius:8px;' : '');
          const text = document.createElement('div');
          text.style.cssText = 'font-size:clamp(12px,.64rem,14px);overflow-wrap:anywhere;';
          text.textContent = `${domain} → ${addresses.join('，')}`;
          const edit = document.createElement('button');
          edit.type = 'button';
          edit.textContent = isEditing ? '编辑中' : '编辑';
          edit.onclick = () => {
            editingDomain = domain;
            domains.value = domain;
            servers.value = addresses.join('\n');
            render();
            if (typeof domains.focus === 'function') domains.focus({ preventScroll: true });
          };
          const remove = document.createElement('button');
          remove.type = 'button';
          remove.textContent = '删除';
          remove.onclick = () => {
            policy.delete(domain);
            if (editingDomain === domain) {
              editingDomain = null;
              domains.value = ''; servers.value = '';
            }
            render();
          };
          row.append(text, edit, remove);
          list.appendChild(row);
        }
      };
      if (cancelEditBtn && typeof cancelEditBtn.addEventListener === 'function') {
        cancelEditBtn.addEventListener('click', () => {
          editingDomain = null;
          domains.value = '';
          servers.value = '';
          render();
        });
      }
      const addEntry = () => {
        try {
          const names = domains.value.split(/\r?\n/).map((name) => name.trim()).filter(Boolean);
          const addresses = servers.value.split(/\r?\n/).map((address) => address.trim()).filter(Boolean);
          if (!names.length) throw new Error('请填写节点域名');
          const next = updateAirportDnsTemplate({}, Object.fromEntries(names.map((name) => [name, addresses])));
          if (editingDomain && !names.includes(editingDomain)) policy.delete(editingDomain);
          for (const [name, value] of Object.entries(next.dns['proxy-server-nameserver-policy'])) policy.set(name, value);
          editingDomain = null;
          domains.value = ''; servers.value = '';
          render();
          return true;
        } catch (error) { createToast(safeTextToHtml(error.message), 'red', 7000); return false; }
      };
      el.querySelector('#mm_airport_dns_add').onclick = addEntry;
      const importPolicy = (value) => {
        for (const [name, addresses] of Object.entries(extractAirportDnsPolicy(value))) policy.set(name, addresses);
        render();
      };
      el.querySelector('#mm_airport_dns_current').onclick = () => {
        try { importPolicy(currentPolicy); }
        catch (error) { createToast(safeTextToHtml(error.message), 'yellow', 6000); }
      };
      const importBtn = el.querySelector('#mm_airport_dns_import');
      importBtn.onclick = () => runCriticalButtonOperation('导入节点 DNS 策略', importBtn, '导入中…', async () => {
        try { importPolicy(await parseAirportDnsText(yaml.value)); }
        catch (error) { createToast(safeTextToHtml(error.message), 'red', 7000); }
      });
      el.querySelector('#mm_airport_dns_copy').onclick = async () => {
        yaml.value = dumpConfigYaml({ 'proxy-server-nameserver-policy': Object.fromEntries(policy) });
        try {
          if (navigator.clipboard && window.isSecureContext) await navigator.clipboard.writeText(yaml.value);
          else { yaml.focus(); yaml.select(); if (!document.execCommand('copy')) throw new Error(); }
          createToast('节点 DNS 策略已复制到剪贴板', 'green', 5000);
        } catch (_) { yaml.focus(); yaml.select(); createToast('已选中配置；请手动复制', 'yellow', 5000); }
      };
      const persistAirportDns = async () => {
        if ((domains.value.trim() || servers.value.trim()) && !addEntry()) return false;
        const ok = await saveAirportDnsPolicy(Object.fromEntries(policy));
        if (ok) savedDnsSnapshot = JSON.stringify([...policy.entries()]);
        return ok;
      };
      const save = el.querySelector('#mm_airport_dns_save');
      save.onclick = () => runCriticalButtonOperation('保存节点 DNS 策略', save, '保存中…', async () => {
        if (await persistAirportDns()) createToast('节点 DNS 策略已保存；点击“保存并应用”或“应用模板”生效', 'green', 7000);
      });
      if (applyBtn && typeof applyBtn.addEventListener === 'function') {
        applyBtn.addEventListener('click', () => runCriticalButtonOperation('应用节点 DNS 策略', applyBtn, '应用中…', async () => {
          if (!(await persistAirportDns())) return;
          if (await applySavedOverrides()) close();
        }));
      }
      const closeBtn = el.querySelector('#mm_airport_dns_close');
      const close = bindDialogKeyboard(el, closeToast, opener, closeBtn, domains);
      closeBtn.onclick = typeof createDirtyCloseGuard === 'function'
        ? createDirtyCloseGuard(
            close,
            () => JSON.stringify([...policy.entries()]) !== savedDnsSnapshot || !!domains.value.trim() || !!servers.value.trim(),
            closeBtn,
          )
        : close;
      render();
    };

    const templateOverrideBtn = createActionButton('配置与规则');
    templateOverrideBtn.onclick = async () => {
      let ruleOverride, jsOverrideSaved;
      try {
        if (!(await ensureReady({ readOnly: true }))) return;
        [ruleOverride, jsOverrideSaved] = await Promise.all([
          readRuleOverrideConfig(),
          hasSavedJsOverride(),
        ]);
      } catch (error) {
        createToast(`无法读取配置与规则<br>${safeTextToHtml(error && error.message ? error.message : error)}`, 'red', 9000);
        return;
      }
      const activeRuleCount = ruleOverride.enabled === false ? 0 : ruleOverride.rules.length;
      const { el, close: closeToast } = createFixedToast(
        'mm_template_override_center',
        `
          <div style="pointer-events:all;width:90vw;max-width:760px;">
            <div class="title" style="margin:0">配置与规则</div>
            <div style="margin:10px 0;padding:9px 10px;border:1px solid rgba(148,163,184,.24);border-radius:8px;font-size:.61rem;line-height:1.6;">
              图形规则 ${activeRuleCount} 条 · JS 覆写 ${jsOverrideSaved ? '已启用' : '未启用'}
            </div>
            <div class="kano-dialog-menu">
              <div class="kano-dialog-menu-section">
                <div class="kano-dialog-menu-title">规则与 DNS</div>
                <div class="kano-dialog-menu-grid" style="--kano-menu-cols:3;">
                  <button id="mm_template_rules_btn">图形规则</button>
                  <button id="mm_template_js_btn">JS 覆写</button>
                  <button id="mm_template_airport_dns_btn">节点 DNS 策略</button>
                </div>
              </div>
              <div class="kano-dialog-menu-section">
                <div class="kano-dialog-menu-title">配置文件</div>
                <div class="kano-dialog-menu-grid" style="--kano-menu-cols:3;">
                  <button id="mm_template_upload_btn">上传模板</button>
                  <button id="mm_template_restore_package_btn">导入配置包</button>
                  <button id="mm_template_rebuild_btn">应用模板</button>
                </div>
              </div>
            </div>
            <div class="kano-dialog-actions kano-actions-1" style="--kano-action-count:1;margin-top:12px;">
              <button style="font-size:.64rem" id="mm_template_close_btn">关闭</button>
            </div>
          </div>
        `,
      );
      fitDialogWidth(el, el.firstElementChild, 760);
      const rulesBtn = el.querySelector('#mm_template_rules_btn');
      const jsBtn = el.querySelector('#mm_template_js_btn');
      const airportDnsBtn = el.querySelector('#mm_template_airport_dns_btn');
      const uploadTemplateBtn = el.querySelector('#mm_template_upload_btn');
      const restorePackageBtn = el.querySelector('#mm_template_restore_package_btn');
      const rebuildBtn = el.querySelector('#mm_template_rebuild_btn');
      const closeBtn = el.querySelector('#mm_template_close_btn');
      const close = bindDialogKeyboard(el, closeToast, templateOverrideBtn, closeBtn, rulesBtn);
      closeBtn.onclick = close;
      uploadTemplateBtn.onclick = () => { close(); uploadEl.click(); };
      restorePackageBtn.onclick = () => { close(); packageUploadEl.click(); };
      rulesBtn.onclick = async () => {
        close();
        try { await showRuleOverrideDialog(templateOverrideBtn); }
        catch (error) { createToast(safeTextToHtml(error.message || error), 'red', 9000); }
      };
      jsBtn.onclick = async () => {
        close();
        try { await showJsOverrideDialog(templateOverrideBtn); }
        catch (error) { createToast(safeTextToHtml(error.message || error), 'red', 9000); }
      };
      airportDnsBtn.onclick = async () => {
        close();
        await showAirportDnsDialog(templateOverrideBtn);
      };
      rebuildBtn.onclick = async () => {
        return runCriticalButtonOperation('应用模板', rebuildBtn, '应用中\u2026', async () => {
          await overwriteConfigByTemplate({ opener: rebuildBtn });
        });
      };
    };

    const policyToolsBtn = createActionButton('网络设置');
    policyToolsBtn.onclick = async () => {
      try {
        if (!(await ensureReady({ readOnly: true }))) return;
        await showPolicyToolsDialog({ initialTab: 'network', opener: policyToolsBtn });
      } catch (error) {
        createToast(`无法打开网络设置<br>${safeTextToHtml(error && error.message ? error.message : error)}`, 'red', 9000);
      }
    };

    const quickRunBtn = createActionButton('安装/启动');
    quickRunBtn.onclick = async () => {
      if (!(await ensureAdvanced())) return false;
      setButtonBusy(quickRunBtn, true, '处理中…');
      try {
        let installed = false;
        try {
          const r = await probeShell(`test -s ${CLASH_SERVICE} && test -x ${shellQuote(`${CLASH_DIR}/Scripts/clashctl_arm64`)}`, 4000);
          installed = !!r.success;
        } catch (_) {
          installed = false;
        }
        if (!installed) return await installF50PackageFromNetwork();
        return await runCriticalOperation('检查并启动猫猫', async () => await restartClashOk({ skipCheck: true }));
      } finally {
        setButtonBusy(quickRunBtn, false);
      }
    };
