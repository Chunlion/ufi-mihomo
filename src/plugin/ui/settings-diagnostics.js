  const showInfoDialog = (id, title, bodyHtml, opener = document.activeElement) => {
    const closeId = `close_${id}_${createRandomString(4)}`;
    const { el, close: closeToast } = createFixedToast(
      `${id}_${createRandomString(4)}`,
      `<div style="pointer-events:all;width:auto;max-width:760px;min-width:0;overflow-wrap:anywhere;">
        <div class="title" style="margin:0">${escapeHtml(title)}</div>
        <div class="kano-info-body" style="margin-top:10px;font-size:.66rem;line-height:1.65;max-height:70vh;overflow:auto;min-width:0;overflow-wrap:anywhere;">${bodyHtml}</div>
        <div class="kano-dialog-actions kano-actions-1" style="--kano-action-count:1;margin-top:12px;">
          <button style="font-size:.64rem" id="${closeId}">关闭</button>
        </div>
      </div>`,
    );
    fitDialogWidth(el, el.firstElementChild, 760);
    const closeBtn = el.querySelector(`#${closeId}`);
    const close = bindDialogKeyboard(el, closeToast, opener, closeBtn);
    closeBtn.onclick = close;
    return { el, close };
  };

  const showControllerSettingsDialog = async ({ afterSave = null, opener = document.activeElement } = {}) => {
    const info = await buildControllerInfo();
    const id = `kano_controller_settings_${createRandomString(4)}`;
    const controllerId = `${id}_controller`;
    const secretId = `${id}_secret`;
    const secretToggleId = `${id}_secret_toggle`;
    const statusId = `${id}_status`;
    const checkId = `${id}_check`;
    const saveId = `${id}_save`;
    const closeId = `${id}_close`;
    const sourceRows = [
      info.usingFallbackSecret
        ? '访问密钥：配置中未设置'
        : '访问密钥：已读取配置',
    ].join('<br>');
    const { el, close: closeToast } = createFixedToast(
      id,
      `<div style="pointer-events:all;width:auto;max-width:760px;">
        <div class="title" style="margin:0">面板连接</div>
        <div style="margin-top:10px;font-size:.66rem;line-height:1.65;">
          <div id="${statusId}" style="margin-bottom:10px;padding:8px;border:1px solid rgba(148,163,184,.25);border-radius:10px;background:rgba(15,23,42,.45);">${sourceRows}</div>
          <label style="display:block;margin-bottom:8px;">
            <span style="display:block;margin-bottom:4px;">控制地址（固定）</span>
            <input id="${controllerId}" type="text" readonly style="width:100%;background:#0f172a;padding:8px;font-size:.66rem;" />
          </label>
          <div style="display:block;margin-bottom:8px;">
            <span style="display:block;margin-bottom:4px;">访问密钥</span>
            <div style="display:flex;gap:8px;align-items:center;">
              <input id="${secretId}" type="password" autocomplete="off" style="flex:1;min-width:0;background:#0f172a;padding:8px;font-size:.66rem;" />
              <button id="${secretToggleId}" type="button" aria-controls="${secretId}" aria-pressed="false" title="显示密码" style="flex:0 0 auto;font-size:.64rem;white-space:nowrap;">显示</button>
            </div>
          </div>
        </div>
        <div class="kano-dialog-actions kano-actions-3" style="--kano-action-count:3;margin-top:12px;">
          <button style="font-size:.64rem" id="${checkId}">测试</button>
          <button style="font-size:.64rem;background:var(--dark-btn-color-active)" id="${saveId}">保存</button>
          <button style="font-size:.64rem" id="${closeId}">关闭</button>
        </div>
      </div>`,
    );
    fitDialogWidth(el, el.firstElementChild);
    const controllerInput = el.querySelector(`#${controllerId}`);
    const secretInput = el.querySelector(`#${secretId}`);
    const secretToggleBtn = el.querySelector(`#${secretToggleId}`);
    const statusEl = el.querySelector(`#${statusId}`);
    const checkBtn = el.querySelector(`#${checkId}`);
    const saveBtn = el.querySelector(`#${saveId}`);
    const closeBtn = el.querySelector(`#${closeId}`);
    if (!controllerInput || !secretInput || !secretToggleBtn || !statusEl || !checkBtn || !saveBtn || !closeBtn) {
      closeToast();
      return;
    }
    controllerInput.value = `0.0.0.0:${F50_PORTS.controller}`;
    secretInput.value = info.secret;
    closeBtn.onclick = bindDialogKeyboard(el, closeToast, opener, closeBtn, controllerInput);
    secretToggleBtn.onclick = () => {
      const show = secretInput.type === 'password';
      secretInput.type = show ? 'text' : 'password';
      secretToggleBtn.textContent = show ? '隐藏' : '显示';
      secretToggleBtn.title = show ? '隐藏密码' : '显示密码';
      secretToggleBtn.setAttribute('aria-pressed', show ? 'true' : 'false');
    };

    const setStatus = (message, color = '') => {
      statusEl.innerHTML = textToHtml(message);
      statusEl.style.color = color || '';
    };

    checkBtn.onclick = async () => {
      const checked = validateControllerSettings(controllerInput.value, secretInput.value);
      if (!checked.ok) {
        setStatus(checked.message, '#fecaca');
        return;
      }
      setButtonBusy(checkBtn, true, '检查中\u2026');
      try {
        const res = await callMihomoApi('/version', 'GET', null, checked.info);
        setStatus(
          res.success
            ? `连接正常：HTTP ${res.statusCode}`
            : `连接失败：HTTP ${res.statusCode || '无'}\n${res.responseText || ''}`.trim(),
          res.success ? '#bbf7d0' : '#fecaca',
        );
      } finally {
        setButtonBusy(checkBtn, false);
      }
    };

    saveBtn.onclick = async () => {
      return runCriticalButtonOperation('保存面板连接', saveBtn, '保存中\u2026', async () => {
        const res = await saveControllerSettings(secretInput.value);
        if (!res.ok) {
          setStatus(res.message || '保存失败', '#fecaca');
          return;
        }
        const checkText = res.connectivity && res.connectivity.success
          ? `连接正常：HTTP ${res.connectivity.statusCode}`
          : `连接失败：HTTP ${(res.connectivity && res.connectivity.statusCode) || '无'}`;
        setStatus(`已保存\n${checkText}`, res.connectivity && res.connectivity.success ? '#bbf7d0' : '#fde68a');
        createToast(res.connectivity && res.connectivity.success ? 'Web 面板连接已保存' : 'Web 面板连接已保存，但连接测试失败', res.connectivity && res.connectivity.success ? 'green' : 'yellow', 6000);
        if (afterSave) await afterSave();
      });
    };
  };

  // 诊断窗口先出、日志先填：设备慢或 API 不通时，不该让人盯着空屏等整套探测。
  const showStatusDiagnostic = async (opener) => {
    const { el } = showInfoDialog(
      'mm_status_diagnostic',
      '运行日志与诊断',
      `<div class="kano-dialog-actions kano-actions-2" style="--kano-action-count:2;margin:0 0 10px;">
        <button type="button" class="kano-diag-refresh-btn">刷新诊断</button>
        <button type="button" class="kano-diag-copy-btn">复制诊断</button>
      </div>
      <div class="kano-diag-summary">正在读取设备状态…</div>
      <details class="kano-diag-more" style="margin-top:10px;"><summary>详细信息</summary><div class="kano-diag-detail">正在读取…</div></details>
      <div class="kano-diag-install"></div>
      <div style="margin-top:12px;font-weight:700;">启动输出 + 运行日志</div>
      <pre class="kano-diag-log" style="white-space:pre-wrap;overflow-wrap:anywhere;background:rgba(0,0,0,.78);color:#0f0;padding:10px;max-height:320px;overflow:auto;">正在读取日志…</pre>`,
      opener,
    );
    const refreshBtn = el.querySelector('.kano-diag-refresh-btn');
    const copyBtn = el.querySelector('.kano-diag-copy-btn');
    const summaryEl = el.querySelector('.kano-diag-summary');
    const detailEl = el.querySelector('.kano-diag-detail');
    const installEl = el.querySelector('.kano-diag-install');
    const logEl = el.querySelector('.kano-diag-log');
    if (installEl && lastInstallDiagnostic) {
      installEl.innerHTML = '<details' + (lastInstallDiagnostic.ok === false ? ' open' : '') + '><summary>最近一次安装/清理详情</summary><pre style="white-space:pre-wrap;overflow-wrap:anywhere">' + escapeHtml(lastInstallDiagnostic.details) + '</pre></details>';
    }
    let diagnosticGeneration = 0;
    const runProbes = async () => {
      const generation = ++diagnosticGeneration;
      const degraded = [];
      const settle = (label, promise, fallback) => Promise.resolve(promise).catch((error) => {
        degraded.push(`${label}：${sanitizeSubscriptionSecrets(error && error.message ? error.message : String(error))}`);
        return fallback;
      });
      if (generation > 1) {
        if (summaryEl) summaryEl.textContent = '正在重新读取设备状态…';
        if (detailEl) detailEl.textContent = '正在读取…';
        if (logEl) logEl.textContent = '正在读取日志…';
      }
      // 日志单独一路，不参与诊断聚合：谁先回来谁先显示。
      probeShell(`
        START_LOG=${shellQuote('/data/kano_clash_start.log')}
        RUN_LOG=${shellQuote(LOG_FILE)}
        if [ -s /data/kano_policy_boot.log ]; then
          echo "[最近一次自启]"
          tail -n 20 /data/kano_policy_boot.log | grep -E '^(attempt|retry|result)='
        fi
        echo "[Clash.Service 启动输出]"
        if [ -f "$START_LOG" ]; then tail -n 100 "$START_LOG" 2>/dev/null || echo "（无法读取启动日志）"; else echo "（暂无启动输出）"; fi
        echo
        echo "[Clash 内核运行日志]"
        if [ -f "$RUN_LOG" ]; then tail -n 100 "$RUN_LOG" 2>/dev/null || echo "（无法读取内核日志）"; else echo "（暂无内核日志）"; fi
        `).then((res) => {
        if (generation !== diagnosticGeneration) return;
        if (logEl) logEl.textContent = sanitizeSubscriptionSecrets(String(res?.content || '').trim() || '暂无日志');
      }).catch((error) => {
        if (generation !== diagnosticGeneration) return;
        if (logEl) logEl.textContent = '日志读取失败：' + sanitizeSubscriptionSecrets(error && error.message ? error.message : String(error));
      });
      const controllerInfoPromise = buildControllerInfo();
      const pidPromise = getCorePid();
      const runtimeStatePromise = settle('运行状态', checkInstallState({ fresh: true, run: probeShell }), { state: 'unknown', message: '读取失败' });
      const bootStatePromise = inspectBootIntegration(probeShell);
      const configPromise = readBinarySnapshot({ run: probeShell }).catch(() => null).then(async (snapshot) => {
        if (snapshot) return snapshot;
        const res = await probeShell(`
          if [ -f ${shellQuote(CLASH_CONFIG)} ]; then
            echo "exists=1"
            echo "size=$(wc -c < ${shellQuote(CLASH_CONFIG)} 2>/dev/null)"
          fi`);
        const output = String(res.content || '');
        return { configExists: /^exists=1$/m.test(output), configSize: Number(output.match(/^size=\s*(\d+)/m)?.[1] || 0) };
      });
      const processPromise = pidPromise.then((pid) => probeShell(`
        PID=${shellQuote(String(pid || ''))}
        CORE=${shellQuote(CLASH_CORE)}
        echo "PID=$PID"
        if [ -n "$PID" ] && [ -r "/proc/$PID/cmdline" ]; then
          cmdline="$(tr '\\0' ' ' < "/proc/$PID/cmdline" 2>/dev/null)"
          comm="$(cat "/proc/$PID/comm" 2>/dev/null | tr -d '\\r\\n')"
          exe="$(readlink "/proc/$PID/exe" 2>/dev/null)"
          echo "COMM=$comm"
          echo "EXE=$exe"
          echo "CMDLINE=$cmdline"
          case " $cmdline " in *" -t "*|*" --test "*) echo "PROCESS_KIND=config_test" ;; *) echo "PROCESS_KIND=runtime" ;; esac
        else
          echo "COMM="
          echo "EXE="
          echo "CMDLINE="
          echo "PROCESS_KIND=none"
        fi
        listen=0
        if command -v ss >/dev/null 2>&1; then
          ss -lnt 2>/dev/null | grep -Eq '(^|[.:])${F50_PORTS.controller}[[:space:]]' && listen=1
        elif command -v netstat >/dev/null 2>&1; then
          netstat -lnt 2>/dev/null | grep -Eq '(^|[.:])${F50_PORTS.controller}[[:space:]]' && listen=1
        else
          awk '$2 ~ /:${F50_PORTS.controller.toString(16).toUpperCase()}$/ && $4 == "0A" {found=1} END {exit found ? 0 : 1}' /proc/net/tcp /proc/net/tcp6 2>/dev/null && listen=1
        fi
        echo "PORT_CONTROLLER=$listen"
        if [ -s "$CORE" ]; then
          core_size="$(wc -c < "$CORE" 2>/dev/null | tr -d ' ')"
          magic=""
          command -v od >/dev/null 2>&1 && magic="$(od -An -t x1 -N 4 "$CORE" 2>/dev/null | tr -d ' \\n')"
          echo "CORE_SIZE=\${core_size:-0}"
          [ "$magic" = "7f454c46" ] && echo "CORE_ELF=1" || echo "CORE_ELF=0"
        else
          echo "CORE_SIZE=0"
          echo "CORE_ELF=0"
        fi
        (${buildF50NatProbe()}) | sed 's/^F50_//'
        service="\${CORE%/Proxy/*}/Scripts/Clash.Service"
        service_dns_split_version=$(sed -n 's/^#[[:space:]]*KANO_IPV6_DNS_SPLIT=\\([0-9][0-9]*\\)$/\\1/p' "$service" 2>/dev/null | head -n 1)
        if [ -n "$PID" ] && [ -n "$service_dns_split_version" ] && [ "$service_dns_split_version" -ge ${F50_SERVICE_FEATURE_MIN_VERSION.KANO_IPV6_DNS_SPLIT_DIAGNOSTIC} ] 2>/dev/null; then
          sh "$service" dns-check 2>/dev/null || :
        fi
        CFG_FILE=${shellQuote(CLASH_CONFIG)}
        if [ -r "$CFG_FILE" ]; then
          cfg_v6=$(sed -n 's/^ipv6:[[:space:]]*//p' "$CFG_FILE" 2>/dev/null | head -n 1 | sed 's/[[:space:]]*#.*//' | tr -d '\\r ')
          cfg_listen=$(awk '/^dns:/{d=1;next} d&&/^[^[:space:]]/{d=0} d&&/^[[:space:]]+listen:/{gsub(/["\\047\\r ]/,"",$2);print $2;exit}' "$CFG_FILE" 2>/dev/null)
          echo "CONFIG_IPV6=$cfg_v6"
          echo "CONFIG_DNS_LISTEN=$cfg_listen"
        fi
        OPT_FILE=${shellQuote(typeof CLASH_POLICY_OPTIONS_FILE === 'string' ? CLASH_POLICY_OPTIONS_FILE : String(CLASH_CONFIG || '/data/clash/Proxy/config.yaml').replace(/\/Proxy\/[^/]+$/, '/Policy/options.conf'))}
        opt_mode=$(sed -n 's/^traffic_mode=//p' "$OPT_FILE" 2>/dev/null | head -n 1 | tr -d '\\r ')
        opt_v6=$(sed -n 's/^ipv6=//p' "$OPT_FILE" 2>/dev/null | head -n 1 | tr -d '\\r ')
        opt_stack=$(sed -n 's/^tun_stack=//p' "$OPT_FILE" 2>/dev/null | head -n 1 | tr -d '\\r ')
        if [ "$opt_mode" != tun ] || [ "$opt_v6" != on ] || { [ "$opt_stack" != mixed ] && [ "$opt_stack" != system ]; }; then
          echo "TUN6_STATE=not_required"
        elif ip -6 -o addr show dev KanoTun scope global 2>/dev/null | grep -q 'inet6 '; then
          if ip -6 route show table 17667 2>/dev/null | grep -qE 'dev KanoTun.*proto 242'; then
            echo "TUN6_STATE=ready"
          else
            echo "TUN6_STATE=missing_route"
          fi
        else
          echo "TUN6_STATE=no_addr"
        fi
        `, 13 * 1000));
      // 遍历 /proc 找遗留测试进程最慢，单独一路，回来后再补进详细信息。
      const stalePromise = settle('遗留测试进程', pidPromise.then((pid) => (pid ? probeShell(`
        CORE=${shellQuote(CLASH_CORE)}
        stale=""
        for p in /proc/[0-9]*; do
          [ -r "$p/cmdline" ] || continue
          # 先按 comm 内建读数粗筛，只对候选进程 fork readlink/tr：全量 fork 在慢设备上会拖过超时。
          IFS= read -r name < "$p/comm" 2>/dev/null || continue
          case "$name" in Clash.Core|mihomo) ;; *) continue ;; esac
          exe="$(readlink "$p/exe" 2>/dev/null)"
          case "$exe" in "$CORE"|*/Clash.Core|*/mihomo) ;; *) continue ;; esac
          c="$(tr '\\0' ' ' < "$p/cmdline" 2>/dev/null)"
          case " $c " in
            *" -t "*|*" --test "*) n="\${p##*/}"; stale="\${stale:+$stale,}$n" ;;
          esac
        done
        echo "STALE_TEST_PIDS=$stale"
        `, 15 * 1000) : Promise.resolve({ success: true, content: 'STALE_TEST_PIDS=' }))).then((res) => {
        if (!res?.success) throw new Error(res?.content || '读取失败');
        return res;
      }), { success: false, content: '' });
      const noCore = { success: false, statusCode: 0, message: '核心未运行' };
      const versionPromise = Promise.all([controllerInfoPromise, pidPromise, runtimeStatePromise]).then(([info, pid, runtime]) => {
        // 核心没跑就不发请求，避免白等超时；预检刚测过 /version 时直接复用。
        if (!pid) return noCore;
        if (runtime && runtime.api && typeof runtime.api.success === 'boolean') return runtime.api;
        return callMihomoApi('/version', 'GET', null, info, 8, { corePid: pid });
      });
      const connectionsPromise = Promise.all([controllerInfoPromise, pidPromise]).then(([info, pid]) =>
        pid ? callMihomoApi('/connections', 'GET', null, info, 5, { corePid: pid }) : noCore);
      // 节点来源与面板探测不再等第一轮：它们只依赖控制地址和 pid。
      const providerPromise = Promise.all([controllerInfoPromise, pidPromise]).then(([info, pid]) =>
        pid ? callMihomoApi('/providers/proxies', 'GET', null, info, 5, { corePid: pid }) : noCore);
      const panelPromise = Promise.resolve().then(() =>
        probeShell(buildF50ShellBase() + buildF50PanelHelpers() + '\nf50_verify_zashboard_endpoint', 12000));
      const [
        runtimeState,
        bootState,
        pid,
        controllerInfo,
        policyState,
        { configExists, configSize },
        processRes,
        versionRes,
        connectionsRes,
        providerHealth,
        panelHealth,
      ] = await Promise.all([
        runtimeStatePromise,
        settle('开机自启', bootStatePromise, { state: 'unknown', message: '读取失败' }),
        settle('核心进程', pidPromise, ''),
        settle('控制地址', controllerInfoPromise, {
          raw: '', apiBase: '未读取', externalController: '', secretSet: false, usingFallbackController: false,
        }),
        settle('网络设置', readPolicyState(probeShell), { options: {} }),
        settle('配置文件', configPromise, { configExists: false, configSize: 0 }),
        settle('核心进程详情', processPromise, { success: false, content: '' }),
        settle('控制 API', versionPromise, { success: false, statusCode: 0, message: '未读取' }),
        settle('活动连接', connectionsPromise, { success: false, responseText: '' }),
        settle('节点来源', providerPromise, { success: false }),
        settle('Zashboard', panelPromise, { success: false, content: '' }),
      ]);
      if (generation !== diagnosticGeneration) return;
      const proc = parseKeyValueOutput(processRes.content || '');
      let connectionStatus = pid
        ? (connectionsRes.success ? '已连接' : '无法读取')
        : '核心未运行';
      if (connectionsRes.success) {
        try {
          const connectionData = JSON.parse(connectionsRes.responseText || '{}');
          connectionStatus = `${Array.isArray(connectionData.connections) ? connectionData.connections.length : 0} 个`;
        } catch {
          connectionStatus = '响应格式不受支持';
        }
      }
      const health = f50HealthLayers({ pid, api: versionRes, panel: panelHealth, provider: providerHealth });
      // 主表只给结论，逐字段明细收进折叠区：默认 9 行，不再平铺 23 行。
      const runStateLabels = {
        healthy: '运行正常', installed_stopped: '已安装未运行', running_api_unavailable: '运行中但 API 不可用',
        not_installed: '未安装', damaged: '文件缺失或不可执行',
      };
      const bootLabels = { disabled: '未配置', direct: '原生自启', managed: '托管自启', manager_damaged: '自启配置损坏', incomplete: '自启不完整', unknown: '状态未知' };
      const modeLabel = !policyState.options.traffic_mode
        ? '模式未读取'
        : (policyState.options.traffic_mode == 'tun' ? 'TUN' : (policyState.options.traffic_mode == 'off' ? '接管已关闭' : 'TProxy'));
      const ipv6Label = !policyState.options.ipv6 ? 'IPv6 未读取' : (policyState.options.ipv6 == 'on' ? 'IPv6 开' : 'IPv6 关');
      const configLabel = configExists ? `config.yaml ${(Number(configSize) / 1024).toFixed(1)} KB` : 'config.yaml 缺失';
      const coreLabel = !pid ? '未运行' : (proc.PROCESS_KIND == 'config_test' ? '仅配置测试进程' : '运行中');
      const apiLabel = !pid ? '核心未运行' : (versionRes.success ? `正常（HTTP ${versionRes.statusCode}）` : (versionRes.message || '不可用'));
      const renderRows = (list) => list.map(([key, value]) =>
        `<div style="display:grid;grid-template-columns:minmax(96px,34%) 1fr;gap:8px;padding:6px 0;border-bottom:1px solid rgba(255,255,255,.12);">
          <strong>${escapeHtml(key)}</strong><span style="word-break:break-all;">${escapeHtml(value)}</span>
        </div>`).join('');
      const paint = () => {
        // 异常项集中到「总览」一行，正常时逐行比对没有意义。
        const problems = [];
        if (!pid) problems.push('核心未运行');
        else {
          if (proc.PROCESS_KIND == 'config_test') problems.push('核心未真正运行');
          if (proc.PORT_CONTROLLER != '1') problems.push(F50_PORTS.controller + ' 未监听');
          if (!versionRes.success) problems.push('控制 API 不可用');
          if (proc.CORE_ELF != '1') problems.push('Core 文件不可识别');
        }
        if (proc.STALE_TEST_PIDS) problems.push(`遗留测试进程 ${proc.STALE_TEST_PIDS}`);
        if (!configExists) problems.push('config.yaml 缺失');
        if (runtimeState.state != 'healthy') problems.push(`运行状态 ${runStateLabels[runtimeState.state] || runtimeState.state}`);
        if (!/可访问/.test(String(health.panel || ''))) problems.push('面板不可访问');
        // 复用 f50HealthLayers 的解析结论：请求成功但格式错误/部分来源读不到时，总览同样要报出来。
        const providerProblems = Array.isArray(health.providerProblems)
          ? health.providerProblems
          : (providerHealth.success ? [] : ['节点来源读取失败']);
        for (const item of providerProblems) problems.push(item);
        if (degraded.length) problems.push(`${degraded.length} 项读取失败`);
        const configIpv6Val = String(proc.CONFIG_IPV6 || '').toLowerCase();
        if (policyState.options.ipv6 == 'on' && configIpv6Val == 'false') {
          problems.push('IPv6 开关已开但 config.yaml 为 ipv6:false');
        }
        const dnsEnabled = policyState.options.dns_hijack == 'on' && policyState.options.traffic_mode != 'off';
        const dnsLabel = value => ({
          ok: '正常', no_reply: '无响应', invalid: '报文异常', truncated: '响应截断', empty: '无记录',
          rcode_2: '解析失败', rcode_5: '拒绝', ready: '正常', conflict: '其他进程占用',
          missing: '监听不完整', order: '前置规则可能拦截', partial: '规则不完整', absent: '未接管',
          unknown: '无法确认', untested: '缺少探测工具',
        })[value] || value || '未检测';
        if (dnsEnabled && pid) {
          if (['conflict', 'missing'].includes(proc.DNS_SOCKET)) problems.push('DNS ' + dnsLabel(proc.DNS_SOCKET));
          if (['absent', 'partial', 'order'].includes(proc.DNS_RULES)) problems.push('IPv4 DNS ' + dnsLabel(proc.DNS_RULES));
          for (const protocol of ['UDP', 'TCP']) {
            const result = proc['DNS_' + protocol];
            if (result && !['ok', 'untested'].includes(result)) problems.push('DNS ' + protocol + ' ' + dnsLabel(result));
          }
        }
        const ipv6NatText = proc.IPV6_NAT == '1' ? '支持' : (proc.IPV6_NAT == '0' ? '不支持（仅劫持 IPv4 DNS）' : '未读取');
        const configIpv6Summary = configIpv6Val ? `config ipv6:${configIpv6Val}` : '';
        const ipv6NatDowngraded = policyState.options.ipv6 == 'on' && dnsEnabled && proc.IPV6_NAT == '0';
        const rows = [
          ['总览', problems.length ? `需注意：${problems.join('；')}` : '正常'],
          ['安装与启动', `${runStateLabels[runtimeState.state] || runtimeState.state} · 自启 ${bootLabels[bootState.state] || bootState.state}`],
          ['核心进程', `${coreLabel}${pid ? ` · PID ${pid}` : ''} · ${proc.PORT_CONTROLLER == '1' ? F50_PORTS.controller + ' 已监听' : F50_PORTS.controller + ' 未监听'}`],
          ['控制 API', apiLabel],
          ['运行配置', `${modeLabel} · ${ipv6Label}${configIpv6Summary ? ` (${configIpv6Summary})` : ''} · ${configLabel}`],
          ['Web 面板', health.panel],
          ['节点来源', health.providers],
          ['活动连接', connectionStatus],
          ['DNS 解析', proc.DNS_PORT ? `本机 ${proc.DNS_PORT} · 监听 ${dnsLabel(proc.DNS_SOCKET)} · UDP ${dnsLabel(proc.DNS_UDP)} · TCP ${dnsLabel(proc.DNS_TCP)}` : '未检测'],
          ...(ipv6NatDowngraded ? [['IPv6 DNS', '内核缺 IPv6 NAT：仅劫持 IPv4 DNS，原生 IPv6 DNS 不会重定向']] : []),
          ['未实测', `${health.unverified || '数据面接管、代理连通性'}（进程与 API 状态不能替代）`],
          ...(degraded.length ? [['读取降级', degraded.join('；')]] : []),
        ];
        const detailRows = [
          ['控制地址', `${controllerInfo.externalController}${controllerInfo.usingFallbackController ? '（默认值）' : '（已读取配置）'}`],
          ['API 地址', controllerInfo.apiBase],
          ['访问密钥', controllerInfo.secretSet ? '已配置' : '未设置'],
          ['IPv4 DNS 接管', dnsEnabled ? dnsLabel(proc.DNS_RULES) : '已关闭'],
          ['DNS 检测范围', '本机查询 www.baidu.com 的 A 记录，可能命中缓存。规则检查不代表下游设备的 53 端口实测结果。'],
          ['IPv6 诊断', `NAT ${ipv6NatText} · ${configIpv6Summary || 'config ipv6 未读取'} · dns.listen ${proc.CONFIG_DNS_LISTEN || '未读取'} · TUN6 ${proc.TUN6_STATE || '未读取'}`],
          ['核心命令行', proc.CMDLINE || '无'],
          ['进程类型', proc.PROCESS_KIND == 'runtime' ? '真实运行核心' : (proc.PROCESS_KIND == 'config_test' ? '配置测试进程（不计为运行）' : '无')],
          ['遗留测试进程', proc.STALE_TEST_FAILED ? '读取失败' : (proc.STALE_TEST_PIDS || '无')],
          ['Core 文件', `${proc.CORE_SIZE || 0} bytes${proc.CORE_ELF == '1' ? '，ELF' : '，非ELF/不可识别'}`],
          ['预检信息', runtimeState.message || '无'],
          ['开机自启', `${bootState.state}${bootState.state == 'unknown' && bootState.rawState ? ` (${bootState.rawState})` : ''}${bootState.message ? `：${bootState.message}` : ''}`],
        ];
        if (summaryEl) summaryEl.innerHTML = renderRows(rows);
        if (detailEl) detailEl.innerHTML = renderRows(detailRows);
      };
      paint();
      // 遗留测试进程慢一步回来，补进明细并刷新总览。
      const staleRes = await stalePromise;
      if (generation !== diagnosticGeneration) return;
      proc.STALE_TEST_PIDS = parseKeyValueOutput(staleRes.content || '').STALE_TEST_PIDS || '';
      proc.STALE_TEST_FAILED = !staleRes.success;
      paint();
    };
    if (refreshBtn && typeof refreshBtn.addEventListener === 'function') {
      refreshBtn.addEventListener('click', async () => {
        if (typeof setButtonBusy === 'function') setButtonBusy(refreshBtn, true, '刷新中…');
        try { await runProbes(); } finally {
          if (typeof setButtonBusy === 'function') setButtonBusy(refreshBtn, false);
        }
      });
    }
    if (copyBtn && typeof copyBtn.addEventListener === 'function') {
      copyBtn.addEventListener('click', async () => {
        const text = [
          '=== 状态总览 ===',
          summaryEl ? summaryEl.textContent.trim() : '',
          '=== 详细信息 ===',
          detailEl ? detailEl.textContent.trim() : '',
          installEl && installEl.textContent ? '=== 最近安装/清理 ===\n' + installEl.textContent.trim() : '',
          '=== 运行日志 ===',
          logEl ? logEl.textContent.trim() : '',
        ].filter(Boolean).join('\n\n');
        try {
          if (navigator?.clipboard?.writeText && window.isSecureContext) {
            await navigator.clipboard.writeText(text);
          } else {
            const tmp = document.createElement('textarea');
            tmp.value = text;
            tmp.style.cssText = 'position:fixed;left:-9999px;opacity:0;';
            document.body.appendChild(tmp);
            tmp.select();
            const ok = document.execCommand('copy');
            tmp.remove();
            if (!ok) throw new Error('copy failed');
          }
          createToast('诊断信息已复制到剪贴板', 'green', 4000);
        } catch (_) {
          createToast('自动复制受限，请手动选中复制日志内容', 'yellow', 5000);
        }
      });
    }
    await runProbes();
  };
