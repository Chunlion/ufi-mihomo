  const parseKeyValueOutput = (content = '') => {
    const values = {};
    String(content || '').split(/\r?\n/).forEach((line) => {
      const separator = line.indexOf('=');
      if (separator <= 0) return;
      values[line.slice(0, separator).trim()] = line.slice(separator + 1).trim();
    });
    return values;
  };


  const ensureServiceWrapper = async () => { const ok=await ensureCompatBackend(); return {success:ok,content:ok?'F50_CONTROLLER='+F50_COMPAT_VERSION:'F50_BACKEND_REQUIRED'}; };

  const parseRuntimePreflightResult = (result = {}) => {
    const values = parseKeyValueOutput(result.content || '');
    const state = ['not_installed', 'damaged', 'installed_stopped', 'running_api_unavailable', 'healthy']
      .includes(values.PREFLIGHT_STATE)
      ? values.PREFLIGHT_STATE
      : 'damaged';
    return {
      state,
      corePid: values.CORE_PID || '',
      message: values.MESSAGE || '',
    };
  };

  const classifyMihomoApiError = ({ corePid = '', curlStatus = 0, statusCode = 0, responseText = '' } = {}) => {
    if (!String(corePid || '').trim()) return { errorType: 'core_not_running', message: '核心未运行' };
    if (statusCode == 401 || statusCode == 403) return { errorType: 'auth_failed', message: `控制 API 鉴权失败（HTTP ${statusCode}）` };
    if (Number(curlStatus) == 7) return { errorType: 'connection_refused', message: '控制 API 拒绝连接' };
    if (Number(curlStatus) == 28) return { errorType: 'timeout', message: '控制 API 连接超时' };
    if (statusCode >= 400) return { errorType: 'http_error', message: `控制 API 返回 HTTP ${statusCode}` };
    const lower = String(responseText || '').toLowerCase();
    if (lower.includes('connection refused')) return { errorType: 'connection_refused', message: '控制 API 拒绝连接' };
    if (lower.includes('timed out') || lower.includes('timeout')) return { errorType: 'timeout', message: '控制 API 连接超时' };
    return { errorType: 'unavailable', message: '控制 API 不可用' };
  };

  const deriveRuntimeState = (preflight = {}, apiResult = null) => {
    if (preflight.state == 'not_installed' || preflight.state == 'damaged') return preflight.state;
    if (!preflight.corePid) return 'installed_stopped';
    return apiResult && apiResult.success ? 'healthy' : 'running_api_unavailable';
  };

  const runtimePreflight = async ({ freshController = true, run = runShellWithRoot } = {}) => {
    // Basic preflight must stay non-invasive. In particular, never run `Clash.Core -t`
    // from page/status refresh: on some F50 builds a slow config-test process can outlive
    // the UFI root-shell request and then be mistaken for the real proxy core.
    const shellResult = await run(`
      set +e
      SERVICE=${shellQuote(CLASH_SERVICE)}
      CORE=${shellQuote(CLASH_CORE)}
      CONFIG=${shellQuote(CLASH_CONFIG)}
      [ -e "$SERVICE" ] || {
        echo "PREFLIGHT_STATE=not_installed"
        echo "CORE_PID="
        echo "MESSAGE=未找到 Clash.Service"
        exit 0
      }
      if [ ! -x "$CORE" ] || [ ! -s "$CONFIG" ]; then
        echo "PREFLIGHT_STATE=damaged"
        echo "CORE_PID="
        echo "MESSAGE=Core 缺失或无执行权限，或配置文件缺失"
        exit 0
      fi

      ${buildOwnedCoreFunctions()}
      pid="$(find_runtime_pid)"
      state=installed_stopped
      [ -z "$pid" ] || state=running_api_unavailable
      echo "PREFLIGHT_STATE=$state"
      echo "CORE_PID=$pid"
      echo "MESSAGE=基础文件已就绪；未执行配置有效性测试"
      exit 0
    `, 15 * 1000);
    const preflight = parseRuntimePreflightResult(shellResult);
    if (preflight.state != 'running_api_unavailable') return preflight;
    const controllerInfo = await buildControllerInfo({ fresh: freshController });
    const api = await callMihomoApi('/version', 'GET', null, controllerInfo, 3, { corePid: preflight.corePid });
    return { ...preflight, state: deriveRuntimeState(preflight, api), api };
  };

  const parseBootIntegrationResult = (result = {}) => {
    const values = parseKeyValueOutput(result.content || '');
    const rawState = String(values.BOOT_STATE || '').trim();
    const state = ['disabled', 'direct', 'managed', 'manager_damaged', 'incomplete'].includes(rawState)
      ? rawState
      : 'unknown';
    return {
      state,
      rawState,
      enabled: state != 'disabled' && state != 'unknown',
      managerVersion: values.MANAGER_VERSION || '',
      formatCurrent: values.BOOT_FORMAT_CURRENT == '1',
      message: values.BOOT_MESSAGE || (state == 'unknown' && rawState ? `检测到未识别的自启状态：${rawState}` : ''),
      content: String(result.content || ''),
    };
  };

  const inspectBootIntegration = async (run = runShellWithRoot) => {
    const result = await run(`
      BOOT=${shellQuote(BOOT_FILE)}
      if [ ! -f "$BOOT" ]; then
        echo "BOOT_STATE=disabled"
        echo "BOOT_MESSAGE=猫猫未写入开机启动命令"
        exit 0
      fi
      if grep -qxF ${shellQuote(BOOT_ASYNC_LINE)} "$BOOT"; then
        if sh -n "$BOOT" && [ -x ${shellQuote(CLASH_SERVICE)} ] &&
            grep -qxF ${shellQuote(`# KANO_SERVICE_WRAPPER_VERSION=${CLASH_SERVICE_WRAPPER_VERSION}`)} ${shellQuote(CLASH_SERVICE)} &&
            sh -n ${shellQuote(CLASH_SERVICE)} && [ -x ${shellQuote(CLASH_POLICY_SCRIPT)} ] &&
            [ -r ${shellQuote(`${CLASH_DIR}/Scripts/Clash.Inotify`)} ]; then
          echo "BOOT_STATE=direct"
          echo "BOOT_FORMAT_CURRENT=1"
          echo "BOOT_MESSAGE=原生后台自启；启动结果见日志 kano_policy_boot.log"
        else
          echo "BOOT_STATE=incomplete"
          echo "BOOT_MESSAGE=自启组件缺失或脚本校验失败，请修复"
        fi
        exit 0
      fi
      if grep -qxF ${shellQuote(BOOT_SERVICE_LINE)} "$BOOT"; then
        if ! grep -qxF ${shellQuote(BOOT_POLICY_TOOLS_LINE)} "$BOOT" ||
            ! { grep -qxF ${shellQuote(BOOT_INOTIFY_LINE)} "$BOOT" || grep -qxF ${shellQuote(LEGACY_BOOT_INOTIFY_LINE)} "$BOOT"; }; then
          echo "BOOT_STATE=incomplete"
          echo "BOOT_MESSAGE=旧版自启项不完整，请修复"
          exit 0
        fi
        echo "BOOT_STATE=direct"
        echo "BOOT_MESSAGE=UFI 原生开机启动（Clash.Service start）"
        exit 0
      fi
      if grep -qxF ${shellQuote(LEGACY_BOOT_SERVICE_LINE)} "$BOOT" || grep -qxF ${shellQuote(LEGACY_BOOT_FIX_WRAPPER_LINE)} "$BOOT"; then
        echo "BOOT_STATE=managed"
        echo "BOOT_MESSAGE=检测到旧版接管式自启；下次重新开启自启时会自动恢复为 UFI 原生方式"
        exit 0
      fi
      echo "BOOT_STATE=disabled"
      echo "BOOT_MESSAGE=猫猫未写入开机启动命令"
    `, 10 * 1000);
    if (!result.success || !/(^|\n)BOOT_STATE=/.test(String(result.content || ''))) {
      throw new Error('无法读取开机自启状态；请重试');
    }
    return parseBootIntegrationResult(result);
  };


  // @f50-section:start download_archive
  const downloadCoreArchive = async () => {
    // Keep the device download independent of the host request window.
    const sources = [CLASH_PACKAGE_PRIMARY_URL, CLASH_PACKAGE_URL, CLASH_PACKAGE_REPO_URL].filter(Boolean);
    const errors = [];
    for (const packageUrl of sources) {
      const mirror = sources.indexOf(packageUrl) + 1;
      const part = DOWNLOAD_ZIP + '.new.mirror' + mirror;
      const stage = '下载并校验组件包：来源 ' + mirror + '/' + sources.length;
      operationStage(stage);
      const result = await runShellWithRoot(`
        set +e
        ZIP=${shellQuote(DOWNLOAD_ZIP)}
        LOG=${shellQuote(DOWNLOAD_LOG)}
        ${getCurlBinCmd()}
        command -v unzip >/dev/null 2>&1 || { echo "ARCHIVE_VERIFY_FAILED=unzip_missing"; exit 1; }
        ${dataSpaceGuardCmd('echo "ARCHIVE_SPACE_LOW=$kano_data_avail_kb"; exit 1')}
        printf 'TRY_PACKAGE_URL=%s\\n' ${shellQuote(packageUrl)} > "$LOG" || exit 1
        (
        umask 077
        NEW=${shellQuote(part)}
        url=${shellQuote(packageUrl)}
        trap 'worker_rc=$?; rm -f "$NEW.headers"; if [ "$worker_rc" -ne 0 ]; then echo "ARCHIVE_WORKER_FAILED=$worker_rc"; fi' EXIT
        trap '' HUP
        # 只续传同源且有校验标识的文件。重定向时只读取最终响应头。
        for attempt in 1 2 3 4; do
          set --
          if [ -s "$NEW" ] && [ "$(sed -n '1p' "$NEW.resume" 2>/dev/null)" = "$url" ]; then
            validator=$(sed -n '2p' "$NEW.resume")
            [ -z "$validator" ] || set -- -C - -H "If-Range: $validator"
          fi
          if [ "$#" = 0 ]; then rm -f "$NEW" "$NEW.resume" || exit 1; fi
          echo "ARCHIVE_ATTEMPT=$attempt"
          "$CURL_BIN" -fsSL --connect-timeout 30 --speed-limit 1 --speed-time 90 --retry 0 \
            -D "$NEW.headers" "$@" "$url" -o "$NEW"
          download_rc=$?
          if [ "$download_rc" = 0 ]; then
            if [ -s "$NEW" ] && unzip -t "$NEW" >/dev/null 2>&1; then break; fi
            rm -f "$NEW" "$NEW.resume"
            [ "$#" != 0 ] && [ "$attempt" != 4 ] && continue
            echo ARCHIVE_VERIFY_FAILED=zip; exit 1
          fi
          echo "ARCHIVE_DOWNLOAD_FAILED=$download_rc"
          case "$download_rc" in
            33|36) rm -f "$NEW" "$NEW.resume" ;;
            22) status=$(awk '/^HTTP\\//{code=$2} END{print code}' "$NEW.headers")
                case "$status" in
                  416) [ "$#" != 0 ] || exit 1; rm -f "$NEW" "$NEW.resume" ;;
                  408|429|5??) : ;;
                  *) exit 1 ;;
                esac ;;
            5|6|7|16|18|28|35|52|55|56|92)
              if [ -s "$NEW" ] && [ "$#" = 0 ]; then
                validator=$(tr -d '\\r' < "$NEW.headers" | awk '
                  /^HTTP\\// {etag=modified=""}
                  tolower($1)=="etag:" && $2~/^".*"$/ {etag=$2}
                  tolower($1)=="last-modified:" {sub(/^[^ ]+ +/,"");modified=$0}
                  END {print etag!=""?etag:modified}')
                if [ -n "$validator" ]; then printf '%s\\n%s\\n' "$url" "$validator" > "$NEW.resume"
                else rm -f "$NEW"; fi
              fi ;;
            *) exit 1 ;;
          esac
          [ "$attempt" != 4 ] || exit 1
          sleep $((attempt * 4))
        done
        size=$(wc -c < "$NEW") || exit 1
        # v7.3.4 FINAL: do not reject an otherwise valid ZIP by exact internal path names here.
        # Package-root/component discovery happens after extraction, where nested/case-varied layouts can be normalized.
        mv -f "$NEW" "$ZIP" || exit 1
        # source 文件仅供人工排查（无程序读取方）；写失败不应作废已下载并通过校验的包。
        printf '%s\n' ${shellQuote(packageUrl)} > ${shellQuote(DOWNLOAD_SOURCE_FILE)} || true
        chmod 600 ${shellQuote(DOWNLOAD_SOURCE_FILE)} 2>/dev/null || true
        printf 'ARCHIVE_SOURCE=%s\\n' ${shellQuote(packageUrl)}
        echo "ARCHIVE_BYTES=$size"
        rm -f "$NEW.headers" "$NEW.resume" 2>/dev/null || true
        trap - EXIT
        echo "ARCHIVE_READY=downloaded"
        ) >>"$LOG" 2>&1 < /dev/null &
        echo "ARCHIVE_DOWNLOAD_STARTED=1"
      `, 10 * 1000);
      let content = String(result.content || '');
      if (result.deviceCompleted === false) return { ok: false, stage: 'lease', source: '', message: content, content };
      if (result.success && /^ARCHIVE_DOWNLOAD_STARTED=1$/m.test(content)) {
        let deadline = Date.now() + 900000, lastBytes = 0;
        let finished = false;
        while (Date.now() < deadline) {
          if (activeCriticalOperation?.token.cancelled) throw operationCancelled();
          const log = await hostRunShellWithRoot.call(globalThis, 'tail -n 100 ' + shellQuote(DOWNLOAD_LOG) +
            ' || exit 1; part=' + shellQuote(part) + '; if [ -f "$part" ]; then echo "ARCHIVE_PROGRESS=$(wc -c < "$part")"; fi', 5000)
            .then(f50ShellReply).catch(error => ({ success: false, content: error?.message || String(error) }));
          content = String(log.content || '');
          if (log.success && /^ARCHIVE_READY=downloaded$/m.test(content)) {
            return { ok: true, stage: 'ready', source: packageUrl, message: '', content };
          }
          if (log.success && /^ARCHIVE_WORKER_FAILED=/m.test(content)) { finished = true; break; }
          const bytes = Number(content.match(/^ARCHIVE_PROGRESS=\s*(\d+)$/m)?.[1] || 0);
          if (log.success && bytes && bytes !== lastBytes) {
            lastBytes = bytes;
            deadline = Date.now() + 900000;
            operationStage(stage + '，已下载 ' + (bytes / 1048576).toFixed(1) + ' MB');
          }
          // 64MB 级下载每秒轮询只增加 root 往返；2.5 秒粒度足够及时看到完成或失败。
          await new Promise(resolve => setTimeout(resolve, 2500));
        }
        // An unconfirmed worker must retain its lease and block installation.
        if (!finished) throw f50UnknownCompletion(activeCriticalOperation, content);
      }
      errors.push(`[${packageUrl}]\n${content || 'download failed'}`);
    }
    const content = errors.join('\n---\n');
    return {
      ok: false,
      stage: /ARCHIVE_DOWNLOAD_FAILED/.test(content) ? 'download' : 'archive_verify',
      source: '',
      message: '所有组件包下载源均下载或校验失败',
      content,
    };
  };




  // @f50-section:end download_archive
  // 检测是否开机自启
  const checkIsBootUp = async () => {
    const state = await inspectBootIntegration();
    return state.enabled;
  };

  let runtimePreflightCache = null;
  let runtimePreflightCacheExpiresAt = 0;
  let runtimePreflightLoadPromise = null;
  const checkInstallState = async ({ fresh = false, run = runShellWithRoot } = {}) => {
    if (!fresh && runtimePreflightCache && runtimePreflightCacheExpiresAt > Date.now()) {
      return runtimePreflightCache;
    }
    if (!fresh && runtimePreflightLoadPromise) return runtimePreflightLoadPromise;
    const loadPromise = runtimePreflight({ run });
    runtimePreflightLoadPromise = loadPromise;
    try {
      const state = await loadPromise;
      if (runtimePreflightLoadPromise == loadPromise) {
        runtimePreflightCache = state;
        runtimePreflightCacheExpiresAt = Date.now() + 1500;
      }
      return state;
    } finally {
      if (runtimePreflightLoadPromise == loadPromise) runtimePreflightLoadPromise = null;
    }
  };

  // 监测是否已经安装过了

  const ensureInstalled = async () => await ensureCompatBackend();

  const ensureReady = async (options = {}) =>
    (await ensureAdvanced()) && (options.readOnly === true || (await ensureInstalled()));
