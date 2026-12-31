  const showPolicyStatus = async (opener) => {
    const exists = await runShellWithRoot(`[ -x ${shellQuote(CLASH_POLICY_SCRIPT)} ] && echo 1 || echo 0`, 10 * 1000);
    if (String(exists.content || '').trim() != '1') {
      createToast('网络规则脚本不存在；请在“检查修复”中点“重建网络规则”。', 'yellow', 7000);
      return;
    }
    const res = await runShellWithRoot(`${shellQuote(CLASH_POLICY_SCRIPT)} status`);
    showInfoDialog('mm_policy_status', '网络与规则状态', `<pre style="white-space:pre-wrap;overflow-wrap:anywhere;background:rgba(0,0,0,.78);color:#0f0;padding:10px;max-height:420px;overflow:auto;">${escapeHtml(res.content || '暂无状态')}</pre>`, opener);
  };

  const showPolicyToolsDialog = async ({ initialTab = 'network', opener = document.activeElement } = {}) => {
    let state;
    try {
      state = await readPolicyState(typeof probeShell === 'function' ? probeShell : runShellWithRoot);
    } catch (error) {
      createToast(safeTextToHtml(error.message || String(error)), 'red', 10000);
      return;
    }
    if (state.deviceNotesCorrupted) createToast('设备备注文件已损坏，本次按空备注显示；重新保存后会自动修复', 'yellow', 12000);
    const { el, close: closeToast } = createFixedToast(
      'mm_policy_tools_toast',
      `
        <style>
          #kano_policy_shell{pointer-events:all;min-width:0;width:auto;max-width:960px;box-sizing:border-box;}
          #kano_policy_shell *{box-sizing:border-box;}
          #kano_policy_shell .kp-head{display:flex;align-items:flex-start;justify-content:space-between;gap:12px;margin-bottom:10px;}
          #kano_policy_shell .kp-title{font-size:clamp(15px,.84rem,18px);font-weight:800;line-height:1.2;}
          #kano_policy_shell .kp-body{display:grid;grid-template-columns:170px minmax(0,1fr);gap:12px;height:min(62vh,560px);min-height:0;}
          #kano_policy_shell .kp-nav{border:1px solid rgba(255,255,255,.12);border-radius:14px;padding:8px;background:rgba(255,255,255,.045);height:max-content;}
          #kano_policy_shell .kp-tab{width:100%;text-align:left;border:1px solid transparent;border-radius:10px;padding:10px 11px;margin-bottom:6px;background:transparent;color:inherit;font-size:clamp(12px,.68rem,14px);line-height:1.25;}
          #kano_policy_shell .kp-tab:last-child{margin-bottom:0;}
          #kano_policy_shell .kp-tab.kp-active{background:var(--dark-btn-color-active);border-color:rgba(255,255,255,.18);color:#fff;}
          #kano_policy_shell .kp-main{max-width:100%;min-width:0;min-height:0;overflow:auto;padding-right:4px;}
          #kano_policy_shell .kp-panel{display:none;}
          #kano_policy_shell .kp-panel.kp-show{display:block;}
          #kano_policy_shell .kp-card{min-width:0;overflow-wrap:anywhere;border:1px solid rgba(255,255,255,.12);border-radius:14px;padding:13px;background:rgba(255,255,255,.045);margin-bottom:10px;}
          #kano_policy_shell .kp-card-title{font-size:clamp(13px,.74rem,16px);font-weight:800;margin-bottom:8px;}
          #kano_policy_shell .kp-desc{font-size:clamp(12px,.64rem,14px);line-height:1.6;opacity:.78;margin:6px 0 10px;}
          #kano_policy_shell .kp-row{display:grid;grid-template-columns:140px minmax(0,1fr);gap:10px;align-items:center;padding:8px 0;border-top:1px solid rgba(255,255,255,.08);font-size:clamp(12px,.66rem,14px);transition:opacity .15s ease;}
          #kano_policy_shell .kp-row.kp-row-disabled{opacity:.48;}
          #kano_policy_shell .kp-row:first-of-type{border-top:none;}
          #kano_policy_shell .kp-label{opacity:.88;font-weight:700;}
          #kano_policy_shell input,#kano_policy_shell select,#kano_policy_shell textarea{min-width:0;max-width:100%;box-sizing:border-box;border:1px solid rgba(255,255,255,.16);border-radius:10px;background:rgba(0,0,0,.45);color:inherit;outline:none;}
          #kano_policy_shell select,#kano_policy_shell input{padding:8px;}
          #kano_policy_shell textarea{width:100%;min-height:130px;padding:10px;font-family:monospace;line-height:1.45;resize:vertical;}
          #kano_policy_shell .kp-actions{display:flex;gap:8px;flex-wrap:wrap;align-items:center;}
          #kano_policy_shell .kp-actions button,#kano_policy_shell .kp-footer button{font-size:clamp(12px,.66rem,14px);border-radius:9px;padding:8px 10px;}
          #kano_policy_shell .kp-grid2{display:grid;grid-template-columns:1fr 1fr;gap:10px;}
          #kano_policy_shell .kp-mini{font-size:clamp(11px,.6rem,13px);line-height:1.45;opacity:.72;margin-top:6px;}
          #kano_policy_shell .kp-scope-note{margin:8px 0 10px;padding:8px 10px;border:1px solid rgba(96,165,250,.25);border-radius:9px;background:rgba(30,64,175,.12);font-size:clamp(11.5px,.62rem,13.5px);line-height:1.55;}
          #kano_policy_shell .kp-scope-note.kp-warning{border-color:rgba(251,191,36,.35);background:rgba(120,53,15,.18);color:#fde68a;}
          #kano_policy_shell .kp-maintain-item{display:grid;grid-template-columns:170px 1fr;gap:10px;align-items:center;padding:10px 0;border-top:1px solid rgba(255,255,255,.08);}
          #kano_policy_shell .kp-maintain-item:first-of-type{border-top:none;}
          #kano_policy_shell .kp-maintain-item button{width:100%;}
          #kano_policy_shell .kp-maintain-item span{font-size:clamp(11.5px,.62rem,13.5px);line-height:1.55;opacity:.76;}
          #kano_policy_shell .kp-footer{margin-top:12px;display:flex;justify-content:flex-end;align-items:center;}
          #kano_policy_shell .kp-footer-right{display:flex;justify-content:flex-end;gap:8px;flex-wrap:wrap;}
          #kano_policy_shell .kp-footer-right button{width:auto;min-width:72px;min-height:32px;padding:5px 12px;}
          #kano_policy_shell .kp-client{min-width:0;border:1px solid rgba(255,255,255,.10);border-radius:10px;padding:8px;margin-top:6px;background:rgba(0,0,0,.18);font-size:clamp(11.5px,.62rem,13.5px);}
          #kano_policy_shell .kp-client-head{display:flex;align-items:center;flex-wrap:wrap;gap:6px 8px;min-width:0;}
          #kano_policy_shell .kp-client-mac{flex:1 1 auto;min-width:0;font-family:monospace;font-weight:700;overflow-wrap:anywhere;}
          #kano_policy_shell .kp-client-tag{flex:0 0 auto;font-size:clamp(11px,.58rem,12.5px);opacity:.68;white-space:nowrap;}
          #kano_policy_shell .kp-client-head button{flex:0 0 auto;width:auto;min-height:0;font-size:clamp(11px,.58rem,12.5px);line-height:1.2;padding:4px 8px;white-space:nowrap;}
          #kano_policy_shell .kp-scan-summary{font-size:clamp(11px,.58rem,12.5px);line-height:1.5;opacity:.72;margin-top:8px;}
          #kano_policy_shell .kp-ip-list{display:grid;gap:3px;margin-top:7px;padding-top:7px;border-top:1px dashed rgba(255,255,255,.10);}
          #kano_policy_shell .kp-ip{display:flex;align-items:center;gap:8px;min-width:0;}
          #kano_policy_shell .kp-ip-addr{flex:1 1 auto;min-width:0;font-family:monospace;overflow-wrap:anywhere;word-break:break-all;}
          #kano_policy_shell .kp-ip-note,#kano_policy_shell .kp-client-note{flex:0 1 auto;min-width:0;max-width:44%;color:#93c5fd;opacity:.85;overflow-wrap:anywhere;}
          #kano_policy_shell .kp-ip>button{flex:0 0 auto;width:auto;min-height:0;font-size:clamp(11px,.58rem,12.5px);line-height:1.2;padding:3px 7px;white-space:nowrap;}
          #kano_policy_shell .kp-ip.kp-link-local>span{opacity:.55;}
          #kano_policy_shell .kp-link-local-toggle{width:100%;margin-top:6px;min-height:0;font-size:clamp(11px,.58rem,12.5px);line-height:1.2;padding:3px 7px;text-align:center;opacity:.82;}
          #kano_policy_shell code{font-size:clamp(11px,.6rem,13px);opacity:.9;}
          #kano_policy_shell button:focus-visible,#kano_policy_shell input:focus-visible,#kano_policy_shell select:focus-visible,#kano_policy_shell textarea:focus-visible{outline:2px solid #60a5fa;outline-offset:2px;}
          @container (max-width:720px){#kano_policy_shell .kp-body{grid-template-columns:1fr;grid-template-rows:auto minmax(0,1fr);height:min(65vh,640px);}#kano_policy_shell .kp-nav{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:6px;}#kano_policy_shell .kp-tab{margin-bottom:0;text-align:center;}#kano_policy_shell .kp-row,#kano_policy_shell .kp-maintain-item{grid-template-columns:1fr;}#kano_policy_shell .kp-grid2{grid-template-columns:1fr;}}
        </style>
        <div id="kano_policy_shell">
          <div class="kp-head">
            <div>
              <div class="kp-title">网络设置</div>
            </div>
          </div>

          <div class="kp-body">
            <div class="kp-nav">
              <button type="button" class="kp-tab" data-policy-tab="network">流量模式</button>
              <button type="button" class="kp-tab" data-policy-tab="device">直连设备</button>
              <button type="button" class="kp-tab" data-policy-tab="private">私网定向代理</button>
              <button type="button" class="kp-tab" data-policy-tab="maintain">检查修复</button>
            </div>

            <div class="kp-main">
              <section class="kp-panel" data-policy-panel="network">
                <div class="kp-card">
                  <div class="kp-card-title">流量模式</div>
                  <div class="kp-desc">TProxy 接管下游设备流量；TUN 由 Mihomo 创建接口，控制器建立路由。</div>
                  <div class="kp-row">
                    <div class="kp-label">接管模式</div>
                    <select id="mm_policy_traffic_mode"><option value="tproxy">TProxy：接管 F50 转发流量</option><option value="tun">TUN：独立接口与路由</option><option value="off">关闭：核心运行，流量不接管</option></select>
                  </div>
                  <div class="kp-row">
                    <div class="kp-label">IPv6</div>
                    <label><input id="mm_policy_ipv6" type="checkbox"> 启用 IPv6 接管规则</label>
                  </div>
                  <div class="kp-row">
                    <div class="kp-label">TUN 协议栈</div>
                    <div><select id="mm_policy_tun_stack"><option value="auto">自动：优先 mips，旧内核回退</option><option value="mixed">mixed</option><option value="gvisor">gVisor</option><option value="system">system</option><option value="mips">mips</option></select><div class="kp-mini">Mihomo v${F50_MIPS_MIN_VERSION} 或以上优先 mips；旧内核 IPv4 用 mixed，双栈用 gVisor。手动选择保留。</div></div>
                  </div>
                  <div class="kp-row">
                    <div class="kp-label">QUIC</div>
                    <label><input id="mm_policy_quic" type="checkbox"> 拦截下游 UDP/443（直连设备、私网定向代理除外）</label>
                  </div>
                  <div class="kp-row">
                    <div class="kp-label">DNS 劫持</div>
                    <div>
                      <label><input id="mm_policy_dns" type="checkbox"> 劫持 53 到 Mihomo DNS 端口 <input id="mm_policy_dns_port" readonly title="固定 DNS 端口" style="width:82px;margin-left:6px;" value="${F50_PORTS.dns}"></label>
                      <div class="kp-mini kp-ipv6-dns-hint" hidden style="color:#fde68a;"></div>
                    </div>
                  </div>
                </div>
              </section>

              <section class="kp-panel" data-policy-panel="device">
                <div class="kp-card">
                  <div class="kp-card-title">直连设备</div>
                  <div class="kp-desc">列表中的 IP、网段或 MAC 不经过代理。备注独立保存，不改变名单。</div>
                  <div id="mm_policy_device_scope" class="kp-scope-note" role="status"></div>
                  <textarea id="mm_policy_device" spellcheck="false" placeholder="192.168.0.50 # 客厅电视&#10;::248 # 动态补全 IPv6 前缀&#10;AA:BB:CC:DD:EE:FF # 我的手机"></textarea>
                  <div class="kp-mini kp-suffix-preview" hidden></div>
                  <div class="kp-actions" style="margin-top:9px;">
                    <button type="button" id="mm_policy_scan_clients">扫描邻居</button>
                  </div>
                  <div id="mm_policy_clients" class="kp-mini" aria-live="polite"></div>
                </div>
              </section>

              <section class="kp-panel" data-policy-panel="private"></section>

              <section class="kp-panel" data-policy-panel="maintain">
                <div class="kp-card">
                  <div class="kp-card-title">检查修复</div>
                  <div class="kp-desc">仅在核心启动异常、切换模式后失效或网络规则未生效时使用。</div>
                  <div class="kp-maintain-item">
                    <button type="button" id="mm_policy_fix_runtime_config">修复运行配置</button>
                    <span>校正 TProxy、TUN、IPv6 和 DNS 所需配置，然后重启核心；不会删除订阅或模板配置。</span>
                  </div>
                  <div class="kp-maintain-item">
                    <button type="button" id="mm_policy_repair">重建网络规则</button>
                    <span>重写策略脚本并重建 KANO_* iptables/ip6tables 链；不修改 config.yaml。</span>
                  </div>
                  <div class="kp-maintain-item">
                    <button type="button" id="mm_policy_status_btn">查看规则状态</button>
                    <span>显示实际使用的 iptables 后端、直连设备列表和当前规则链，不会改动配置。</span>
                  </div>
                  <div class="kp-maintain-item">
                    <button type="button" id="mm_policy_clear_install_lock">清理安装锁</button>
                    <span>仅在“恢复网络”提示安装事务未结束、且确认没有安装或更新在进行时使用；只删除 /data/clash.install.lock.d，不卸载组件、不改配置。</span>
                  </div>
                </div>
              </section>
            </div>
          </div>

          <div class="kp-footer">
            <div class="kp-footer-right">
              <button type="button" id="mm_policy_save_apply">保存并应用</button>
              <button type="button" id="mm_policy_close">关闭</button>
            </div>
          </div>
        </div>
      `,
    );

    const get = (id) => el.querySelector(id);
    fitDialogWidth(el, el.querySelector('#kano_policy_shell'), 960);
    const activatePolicyTab = (name) => {
      Array.from(el.querySelectorAll('[data-policy-tab]')).forEach((btn) => {
        const active = btn.dataset.policyTab == name;
        btn.classList.toggle('kp-active', active);
      });
      Array.from(el.querySelectorAll('[data-policy-panel]')).forEach((panel) => {
        const active = panel.dataset.policyPanel == name;
        panel.classList.toggle('kp-show', active);
      });
    };
    Array.from(el.querySelectorAll('[data-policy-tab]')).forEach((btn) => {
      btn.onclick = () => activatePolicyTab(btn.dataset.policyTab || 'network');
    });
    activatePolicyTab(['network', 'device', 'private', 'maintain'].includes(initialTab) ? initialTab : 'network');

    get('#mm_policy_traffic_mode').value = state.options.traffic_mode || 'tproxy';
    get('#mm_policy_ipv6').checked = state.options.ipv6 == 'on';
    get('#mm_policy_tun_stack').value = state.options.tun_stack || 'auto';
    get('#mm_policy_quic').checked = state.options.quic_block == 'on';
    get('#mm_policy_dns').checked = state.options.dns_hijack == 'on';
    get('#mm_policy_dns_port').value = state.options.dns_port || String(F50_PORTS.dns);
    get('#mm_policy_device').value = state.deviceBypass || '';
    let deviceNotes = { ...state.deviceNotes };
    let ipv6NatCapable = null;
    const syncIpv6DnsHint = () => {
      const hintEl = el.querySelector('.kp-ipv6-dns-hint');
      if (!hintEl) return;
      const mode = get('#mm_policy_traffic_mode').value;
      const showHint = ipv6NatCapable === false && mode !== 'off' && get('#mm_policy_ipv6').checked && get('#mm_policy_dns').checked;
      hintEl.hidden = !showHint;
      if (showHint) hintEl.textContent = '当前内核不支持 IPv6 NAT：仅劫持 IPv4 DNS（53 端口）；若下游收到运营商原生 IPv6 DNS，请关闭路由器 LAN IPv6 DNS 下发以防分流泄漏。';
    };
    const updateDeviceBypassScope = () => {
      const mode = get('#mm_policy_traffic_mode').value;
      const note = get('#mm_policy_device_scope');
      const disabled = mode !== 'tproxy';
      const captureOff = mode === 'off';
      get('#mm_policy_tun_stack').disabled = mode !== 'tun';
      get('#mm_policy_ipv6').disabled = captureOff;
      get('#mm_policy_quic').disabled = captureOff;
      get('#mm_policy_dns').disabled = captureOff;
      get('#mm_policy_dns_port').disabled = captureOff;
      for (const selector of ['#mm_policy_tun_stack', '#mm_policy_ipv6', '#mm_policy_quic', '#mm_policy_dns']) {
        const input = get(selector);
        const row = input && input.closest && input.closest('.kp-row');
        if (row) row.classList.toggle('kp-row-disabled', !!input.disabled);
      }
      get('#mm_policy_device').disabled = disabled;
      get('#mm_policy_scan_clients').disabled = disabled;
      if (disabled) get('#mm_policy_clients').innerHTML = '';
      note.classList.toggle('kp-warning', disabled);
      setText(note, mode === 'tun'
        ? 'TUN 使用固定路由接管，直连设备已暂停生效；名单保留，切回 TProxy 后自动恢复。'
        : mode === 'off' ? '流量接管已关闭（IPv6、QUIC、DNS 劫持与直连设备均暂停生效，原有配置保持不变）。'
        : '名单优先于私网代理；IP 只匹配该地址，MAC 匹配其全部 IP。支持写 IPv6 后缀（如 ::248），保存/启动/应用规则时按当前 br0 的 /64 前缀自动补全。不要将下级路由器 MAC 当作单台设备。');
      syncIpv6DnsHint();
    };
    const syncSuffixPreview = () => {
      const previewEl = typeof el !== 'undefined' && el && el.querySelector ? el.querySelector('.kp-suffix-preview') : null;
      if (!previewEl) return;
      const suffixes = String(get('#mm_policy_device').value || '').split('\n')
        .map((line) => normalizeIpv6SuffixLike(parseDeviceBypassLine(line).address))
        .filter(Boolean);
      const unique = [...new Set(suffixes)];
      previewEl.hidden = unique.length === 0;
      if (unique.length) {
        previewEl.textContent = `动态 IPv6 后缀（生效时按当前 br0 前缀自动补全）：${unique.join('、')}`;
      }
    };
    get('#mm_policy_device').addEventListener('input', syncSuffixPreview);
    get('#mm_policy_traffic_mode').addEventListener('change', updateDeviceBypassScope);
    get('#mm_policy_ipv6').addEventListener('change', syncIpv6DnsHint);
    get('#mm_policy_dns').addEventListener('change', syncIpv6DnsHint);
    updateDeviceBypassScope();
    syncSuffixPreview();
    probeShell(buildF50NatProbe(), 7000)
      .then((res) => {
        const out = String(res?.content || '').trim();
        if (out === 'F50_IPV6_NAT=1') ipv6NatCapable = true;
        else if (out === 'F50_IPV6_NAT=0') ipv6NatCapable = false;
        syncIpv6DnsHint();
      })
      .catch(() => {});

    const closeBtn = get('#mm_policy_close');
    closeBtn.onclick = bindDialogKeyboard(el, closeToast, opener, closeBtn, get('[data-policy-tab].kp-active'));
    const appendDeviceBypassValue = (value = '') => {
      const item = String(value || '').trim();
      if (!item || get('#mm_policy_device').disabled) return;
      const textarea = get('#mm_policy_device');
      const rows = String(textarea.value || '').split('\n').map((row) => row.trim()).filter(Boolean);
      const key = item.toUpperCase();
      if (rows.some((row) => {
        const parsed = parseDeviceBypassLine(row);
        return parsed.normalized && parsed.normalized.toUpperCase() === key;
      })) return;
      textarea.value = [...rows, item].join('\n') + '\n';
      if (typeof syncSuffixPreview === 'function') syncSuffixPreview();
    };
    get('#mm_policy_scan_clients').onclick = async () => {
      const scanBtn = get('#mm_policy_scan_clients');
      const box = get('#mm_policy_clients');
      setButtonBusy(scanBtn, true, '扫描中…');
      setText(box, '扫描中…');
      try {
        const text = await readClientListText();
        if (get('#mm_policy_traffic_mode').value !== 'tproxy') return;
        const { devices, mappings } = readClientDevices(text);
        resetChildren(box);
        if (!devices.length && !mappings.length) {
          setText(box, '未扫描到网络邻居。设备产生流量后可能出现在列表中。');
          return;
        }
        const syncNotes = () => {
          Array.from(box.querySelectorAll('[data-note-for]')).forEach((node) => {
            const note = deviceNotes[node.dataset.noteFor] || '';
            node.textContent = note ? `# ${note}` : '';
            node.hidden = !note;
          });
        };
        const editDeviceNote = async (address, button) => {
          const key = address.toUpperCase();
          const current = deviceNotes[key] || '';
          const value = await askText('mm_device_note', '设备备注',
            `<div style="font-family:monospace">${escapeHtml(address)}</div><div style="opacity:.72;margin-top:4px">备注立即保存，不改变绕过名单。</div>`,
            current, button);
          if (value === null) return;
          await runCriticalButtonOperation('保存设备备注', button, '保存中…', async () => {
            const nextNotes = { ...(await readPolicyState()).deviceNotes };
            nextNotes[key] = deviceNoteText(value);
            if (!(await saveDeviceNotes(nextNotes))) return false;
            state.deviceNotes = deviceNotes = nextNotes;
            syncNotes();
            return true;
          });
        };
        const append = (parent, tag, className, text = '') => {
          const node = document.createElement(tag);
          node.className = className;
          node.textContent = text;
          parent.appendChild(node);
          return node;
        };
        const appendNote = (parent, address, className) => {
          append(parent, 'span', className).dataset.noteFor = address.toUpperCase();
        };
        const appendIpRow = (list, ip, linkLocal = false, label = '') => {
          const row = append(list, 'div', linkLocal ? 'kp-ip kp-link-local' : 'kp-ip');
          if (label) append(row, 'span', 'kp-client-tag', label);
          append(row, 'span', 'kp-ip-addr', ip);
          appendNote(row, ip, 'kp-ip-note');
          const noteBtn = append(row, 'button', 'kp-note-btn', '备注');
          noteBtn.onclick = () => editDeviceNote(ip, noteBtn);
          if (linkLocal) return;
          const addIp = append(row, 'button', 'add_ip', '添加 IP');
          addIp.dataset.ip = ip;
          addIp.onclick = () => appendDeviceBypassValue(ip);
          const suffix = ip.includes(':') && !/^f[cd]/i.test(ip) && extractIpv6SuffixCandidate(ip);
          if (suffix) {
            const button = append(row, 'button', 'add_suffix', '按后缀');
            button.type = 'button';
            button.title = `按固定后缀 ${suffix} 绕过，前缀变化时自动补全`;
            button.addEventListener('click', () => appendDeviceBypassValue(suffix));
          }
        };
        if (mappings.length) {
          const section = append(box, 'section', 'kp-client kp-snat-mappings');
          const title = append(section, 'div', 'kp-card-title', '固定 IPv6 SNAT 映射');
          section.setAttribute('aria-label', title.textContent);
          append(section, 'p', 'kp-mini', '这些是路由器的对外地址。终端在线状态以路由器的接入列表为准。');
          const list = append(section, 'div', 'kp-ip-list');
          mappings.forEach(({ ip, label }) => appendIpRow(list, ip, false, label));
        }
        if (!devices.length) {
          syncNotes();
          return;
        }
        const summary = append(box, 'div', 'kp-scan-summary');
        const totalIps = devices.reduce((sum, device) => sum + device.ips.length, 0);
        const linkLocalIps = devices.reduce((sum, device) => sum + device.linkLocal, 0);
        summary.textContent = `找到 ${totalIps} 个邻居地址。列表可能包含离线缓存。`
          + (linkLocalIps ? ` ${linkLocalIps} 个链路本地地址已折叠。` : '');
        devices.forEach((device) => {
          const row = append(box, 'div', 'kp-client');
          const head = append(row, 'div', 'kp-client-head');
          append(head, 'span', 'kp-client-mac', device.mac);
          appendNote(head, device.mac, 'kp-client-note');
          append(head, 'span', 'kp-client-tag', device.source);
          append(head, 'span', 'kp-client-tag', device.linkLocal
            ? `${device.routable} 可用 · ${device.linkLocal} 链路本地` : `${device.ips.length} 个地址`);
          const noteBtn = append(head, 'button', 'kp-note-btn', '备注');
          noteBtn.onclick = () => editDeviceNote(device.mac, noteBtn);
          const addMac = append(head, 'button', 'add_mac', '添加 MAC');
          addMac.title = '将包含此 MAC 的全部 IPv4/IPv6 地址；若为下级路由器，可能代表多台设备';
          addMac.onclick = async () => {
            const value = device.mac;
            if (!value || get('#mm_policy_device').disabled) return;
            const yes = await askConfirm('mm_mac_scope', '按 MAC 添加直连设备？', '将包含此 MAC 的全部 IP；若为下级路由器，可能代表多台终端。', undefined, undefined, addMac);
            if (yes) appendDeviceBypassValue(value);
          };
          const list = append(row, 'div', 'kp-ip-list');
          const linkLocalRows = [];
          device.ips.forEach((ip) => {
            if (isLinkLocalAddress(ip)) linkLocalRows.push(ip);
            else appendIpRow(list, ip);
          });
          if (linkLocalRows.length) {
            const label = `显示 ${linkLocalRows.length} 个链路本地地址`;
            const toggle = append(row, 'button', 'kp-link-local-toggle', label);
            let expanded = false;
            toggle.onclick = () => {
              expanded = !expanded;
              Array.from(list.querySelectorAll('.kp-ip.kp-link-local')).forEach((node) => node.remove());
              if (expanded) linkLocalRows.forEach((ip) => appendIpRow(list, ip, true));
              toggle.textContent = expanded ? '收起链路本地地址' : label;
            };
          }
        });
        syncNotes();
      } catch (error) {
        setText(box, error.message || String(error));
      } finally {
        setButtonBusy(scanBtn, false);
        updateDeviceBypassScope();
      }
    };

    get('#mm_policy_fix_runtime_config').onclick = async () => {
      const btn = get('#mm_policy_fix_runtime_config');
      return runCriticalButtonOperation('修复代理配置', btn, '修复中\u2026', async () => {
        await restartClashOk({ skipCheck: true });
      });
    };

    get('#mm_policy_repair').onclick = async () => {
      const btn = get('#mm_policy_repair');
      return runCriticalButtonOperation('修复策略规则', btn, '应用中…', async () => {
        if (await ensurePolicyToolsScript()) await applyPolicyToolsRules({ ensureScript: false });
      });
    };
    get('#mm_policy_status_btn').onclick = async () => {
      const btn = get('#mm_policy_status_btn');
      setButtonBusy(btn, true, '读取中…');
      try {
        await showPolicyStatus(btn);
      } finally {
        setButtonBusy(btn, false);
      }
    };
    // 安装锁残留会同时挡住恢复和重装，之前只能靠 root shell 手删，这里给一个受控入口。
    get('#mm_policy_clear_install_lock').onclick = async () => {
      const btn = get('#mm_policy_clear_install_lock');
      const yes = await askConfirm('mm_clear_install_lock', '清理安装锁？',
        '只在确认没有安装或更新正在进行时执行。会删除 /data/clash.install.lock.d，已安装的组件与配置不受影响。', undefined, undefined, btn);
      if (!yes) return;
      setButtonBusy(btn, true, '清理中…');
      try {
        const res = await runShellWithRoot(buildF50ShellBase() + buildF50ProcessHelpers() + `
lock="$F50_DATA/clash.install.lock.d"
if [ ! -e "$lock" ] && [ ! -L "$lock" ]; then echo F50_INSTALL_LOCK_ABSENT; exit 0; fi
if f50_install_lock_idle clear; then echo F50_INSTALL_LOCK_RECLAIMED; exit 0; fi
# 真在跑的安装不能被这里抢掉，否则会与并发安装互相覆盖。
[ "$f50_install_lock_reason" = installer_running ] && { echo F50_INSTALL_LOCK_RUNNING; exit 1; }
exit 1`, 10000);
        const out = String(res.content || '');
        const reason = (out.match(/^F50_INSTALL_LOCK_REASON=(.+)$/m) || [])[1] || '';
        if (/^F50_INSTALL_LOCK_(CLEARED|RECLAIMED|ABSENT)$/m.test(out)) {
          createToast(/ABSENT/.test(out) ? '没有找到安装锁，无需清理' : '安装锁已清理，可以重新尝试恢复网络', 'green', 8000);
        } else if (/^F50_INSTALL_LOCK_RUNNING$/m.test(out)) {
          createToast('安装或更新仍在进行，请等它结束后重试', 'yellow', 10000);
        } else {
          createToast(`清理安装锁失败：${reason ? f50InstallLockSummary(reason, '') : '无法读取设备返回'}`, 'red', 10000);
        }
      } finally {
        setButtonBusy(btn, false);
      }
    };
    const panel = el.querySelector('[data-policy-panel="private"]');
    const card = document.createElement('div');
    card.className = 'kp-card';
    card.innerHTML = '<div class="kp-card-title">私网定向代理</div>' +
      '<div class="kp-desc">仅将指定的目标私网交给所选代理组，其他私网仍保持直连。支持下游设备访问远端 IPv4/IPv6 TCP、UDP 服务；ping 不经过代理，不能用于验证。</div>' +
      '<div class="kp-row"><label class="kp-label" for="kpr_enabled">定向代理</label><label><input id="kpr_enabled" type="checkbox"> 代理以下网段</label></div>' +
      '<div class="kp-row"><label class="kp-label" for="kpr_cidrs">目标私网</label><textarea id="kpr_cidrs" spellcheck="false" placeholder="192.168.11.0/24&#10;fd11:22:33::/64" style="min-height:78px"></textarea></div>' +
      '<div class="kp-row"><label class="kp-label" for="kpr_policy">代理组</label><select id="kpr_policy"></select></div>' +
      '<div class="kp-mini">每行填写一个 IPv4 私网或 IPv6 ULA 网段（fc00::/7）。IPv6 网段需先启用上方的 IPv6 接管。目标网段不能与本地局域网重叠；例如，填写 192.168.11.0/24 不会代理 192.168.10.0/24。请将所选代理组切换到能够访问目标私网的节点。</div>' +
      '<div class="kp-mini">TUN 模式下，目标私网的 DNS/53 流量保持原目标，不使用 Mihomo 全局 dns-hijack。普通 DNS 接管请启用上方的“DNS 劫持”。TUN 模式仍不支持“直连设备”绕过。</div>' +
      '<div class="kp-actions" style="margin-top:10px"><button id="kpr_status" type="button">检查定向规则</button></div>';
    panel.appendChild(card);
    const feature = KPR.fromOptions(state.options);
    get('#kpr_enabled').checked = feature.enabled;
    // 空值留空：placeholder 已给出示例，注入示例网段会被当作真实数据保存。
    get('#kpr_cidrs').value = feature.cidrs.join('\n');
    const config = await readYamlObject(CLASH_CONFIG, 'config.yaml');
    const names = config.ok ? [...(config.value['proxy-groups'] || []), ...(config.value.proxies || [])]
      .filter((p) => p && p.name && !['direct', 'reject'].includes(String(p.type || '').toLowerCase())).map((p) => p.name) : [];
    const available = [...new Set(['', ...names, ...(feature.policy ? [feature.policy] : [])])];
    for (const name of available) {
      const option = document.createElement('option');
      option.value = name;
      option.textContent = name || '请选择代理组';
      get('#kpr_policy').appendChild(option);
    }
    get('#kpr_policy').value = feature.policy || (names.includes('家宽') ? '家宽' : '');
    get('#kpr_status').onclick = async () => {
      const statusButton = get('#kpr_status');
      setButtonBusy(statusButton, true, '检查中…');
      try {
        const response = await runShellWithRoot('if [ -x ' + shellQuote(CLASH_POLICY_SCRIPT) + ' ]; then ' + shellQuote(CLASH_POLICY_SCRIPT) + ' private-status; else echo PRIVATE_ROUTE_SCRIPT_MISSING; fi', 15000);
        let liveStatus;
        try {
          const savedOptions = await kprReadOptions();
          const leaf = await kprVerifySelection(savedOptions);
          liveStatus = leaf ? '实际出站：' + leaf : '私网定向代理未启用';
        } catch (error) { liveStatus = '运行检查失败：' + (error.message || String(error)); }
        showInfoDialog('kpr_status_dialog', '私网定向代理检查', '<pre style="white-space:pre-wrap;overflow-wrap:anywhere">' + escapeHtml(liveStatus + '\n' + (response.content || '无输出')) + '</pre><p>规则存在不代表远端服务可达；请从下游设备访问实际 TCP/UDP 服务验证。</p>', statusButton);
      } finally {
        setButtonBusy(statusButton, false);
      }
    };
    get('#mm_policy_save_apply').onclick = () => runCriticalButtonOperation('保存网络与私网设置', get('#mm_policy_save_apply'), '应用中…', async () => {
      try {
        const selected = KPR.normalize({ enabled: get('#kpr_enabled').checked, cidrs: get('#kpr_cidrs').value, policy: get('#kpr_policy').value });
        const bypassCheck = normalizeDeviceBypassText(get('#mm_policy_device').value);
        if (bypassCheck.invalid.length) throw new Error('直连设备列表格式错误：' + bypassCheck.invalid.join('; '));
        const currentNotes = (await readPolicyState()).deviceNotes;
        const nextNotes = { ...currentNotes, ...Object.fromEntries(readDeviceBypassNotes(get('#mm_policy_device').value)) };
        if (JSON.stringify(currentNotes) !== JSON.stringify(nextNotes)) {
          if (!(await saveDeviceNotes(nextNotes))) return;
          createToast('设备备注已单独保存', 'green');
        }
        state.deviceNotes = deviceNotes = nextNotes;
        const next = { ...state, options: { ...state.options,
          traffic_mode: get('#mm_policy_traffic_mode').value,
          ipv6: get('#mm_policy_ipv6').checked ? 'on' : 'off',
          tun_stack: get('#mm_policy_tun_stack').value,
          quic_block: get('#mm_policy_quic').checked ? 'on' : 'off',
          dns_hijack: get('#mm_policy_dns').checked ? 'on' : 'off',
          dns_port: String(F50_PORTS.dns),
          private_route_enabled: selected.enabled ? 'on' : 'off',
          private_route_cidrs: selected.cidrs.join(' '),
          private_route_policy: selected.policy,
        }, deviceBypass: get('#mm_policy_device').value };
        if (await kprSaveNetworkState(state, next)) {
          get('#mm_policy_traffic_mode').value = state.options.traffic_mode;
          get('#mm_policy_ipv6').checked = state.options.ipv6 === 'on';
          get('#mm_policy_tun_stack').value = state.options.tun_stack || 'auto';
          get('#mm_policy_quic').checked = state.options.quic_block === 'on';
          get('#mm_policy_dns').checked = state.options.dns_hijack === 'on';
          get('#mm_policy_dns_port').value = String(F50_PORTS.dns);
          get('#mm_policy_device').value = state.deviceBypass || '';
          get('#kpr_enabled').checked = state.options.private_route_enabled === 'on';
          get('#kpr_cidrs').value = String(state.options.private_route_cidrs || '').trim().split(/\s+/).filter(Boolean).join('\n');
          get('#kpr_policy').value = state.options.private_route_policy || '';
          get('#mm_policy_traffic_mode').dispatchEvent(new Event('change'));
        }
      } catch (error) {
        createToast(safeTextToHtml(error.message || String(error)), 'red', 10000);
      }
    });
  };
