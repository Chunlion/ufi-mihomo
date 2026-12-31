  const normalizeController = (value = '') => {
    let controller = String(value || '').trim() || `127.0.0.1:${F50_PORTS.controller}`;
    controller = controller.replace(/^['"]|['"]$/g, '').replace(/\/+$/g, '');
    if (controller.startsWith(':')) controller = `127.0.0.1${controller}`;
    if (!/^https?:\/\//i.test(controller)) controller = `http://${controller}`;
    try {
      const url = new URL(controller);
      if (
        ['0.0.0.0', '::', '[::]', 'localhost'].includes(url.hostname)
      ) {
        url.hostname = '127.0.0.1';
      }
      url.pathname = url.pathname.replace(/\/+$/g, '');
      return {
        raw: String(value || '').trim(),
        apiBase: url.toString().replace(/\/+$/g, ''),
        port: url.port || (url.protocol == 'https:' ? '443' : '80'),
      };
    } catch {
      return {
        raw: String(value || '').trim(),
        apiBase: `http://127.0.0.1:${F50_PORTS.controller}`,
        port: String(F50_PORTS.controller),
      };
    }
  };

  const buildControllerInfo = async ({ fresh = false } = {}) => {
    const data = await readStatusSnapshot({ fresh });
    const controller = data.externalController || `127.0.0.1:${F50_PORTS.controller}`;
    return { ...normalizeController(controller), externalController: controller, secret: data.secret || '', secretSet: !!data.secret,
      usingFallbackController: !data.externalController, usingFallbackSecret: !data.secret, configSource: data.externalController ? 'config' : 'controller_fallback' };
  };

  const invalidateControllerInfo = () => {
    invalidateStatusSnapshot();
  };


  const validateControllerSettings = (controller = '', secret = '') => {
    const rawController = String(controller || '').trim().replace(/\/+$/g, '');
    const rawSecret = String(secret || '').trim();
    if (!rawController) {
      return { ok: false, message: 'external-controller 不能为空' };
    }
    if (!rawSecret) {
      return { ok: false, message: 'secret 不能为空' };
    }
    if (/[\r\n]/.test(rawController) || /[\r\n]/.test(rawSecret)) {
      return { ok: false, message: 'external-controller 和 secret 不能包含换行' };
    }
    let parsed = null;
    try {
      const probe = rawController.startsWith(':')
        ? `http://127.0.0.1${rawController}`
        : (/^https?:\/\//i.test(rawController) ? rawController : `http://${rawController}`);
      parsed = new URL(probe);
    } catch {
      return { ok: false, message: 'external-controller 格式不正确' };
    }
    if (!parsed.port) {
      return { ok: false, message: 'external-controller 必须包含端口' };
    }
    if (parsed.pathname && parsed.pathname != '/') {
      return { ok: false, message: 'external-controller 不要填写路径' };
    }
    const controllerForConfig = /^https?:\/\//i.test(rawController)
      ? parsed.host
      : rawController;
    const normalized = normalizeController(controllerForConfig);
    if (!normalized || !normalized.port || Number(normalized.port) < 1 || Number(normalized.port) > 65535) {
      return { ok: false, message: 'external-controller 端口不正确' };
    }
    return {
      ok: true,
      controller: controllerForConfig,
      secret: rawSecret,
      info: {
        ...normalized,
        externalController: controllerForConfig,
        secret: rawSecret,
        secretSet: true,
        usingFallbackController: false,
        usingFallbackSecret: false,
        configSource: 'real',
      },
    };
  };

  const saveControllerSettings = async (secret = '') => {
    const checked = validateControllerSettings(`0.0.0.0:${F50_PORTS.controller}`, secret);
    if (!checked.ok) return checked;

    const oldInfo = await buildControllerInfo();
    const rollbackPath = await createConfigRollbackPoint('controller_settings');
    if (rollbackPath === null) {
      return { ...checked, ok: false, message: '无法创建 config.yaml 回滚点；设置未保存' };
    }
    const configRead = await readYamlObject(CLASH_CONFIG, 'config.yaml');
    if (!configRead.ok) {
      return { ...checked, ok: false, message: configRead.message || 'config.yaml 无法读取' };
    }

    const configObject = cloneJsonValue(configRead.value);
    configObject['external-controller'] = checked.controller;
    configObject.secret = checked.secret;

    let templateObject = null;
    let templateGenerated = false;
    const templateExistsRes = await runShellWithRoot(`[ -s ${shellQuote(CLASH_TEMPLATE)} ] && echo 1 || echo 0`, 10 * 1000);
    const templateExists = String(templateExistsRes.content || '').trim() == '1';
    if (templateExists) {
      const templateRead = await readYamlObject(CLASH_TEMPLATE, 'template.yaml', { generatedMarker: true });
      if (!templateRead.ok) {
        return { ...checked, ok: false, message: templateRead.message || 'template.yaml 无法读取' };
      }
      templateObject = cloneJsonValue(templateRead.value);
      templateObject['external-controller'] = checked.controller;
      templateObject.secret = checked.secret;
      templateGenerated = templateRead.generated;
    }

    let templateWrite = null;
    const restoreTemplateWrite = async () => {
      if (!templateWrite || templateWrite.unchanged) return true;
      if (!templateWrite.backupPath) return false;
      const restored = await runShellWithRoot(`
        set -e
        BACKUP=${shellQuote(templateWrite.backupPath)}
        TARGET=${shellQuote(CLASH_TEMPLATE)}
        RESTORE="$TARGET.kano_restore.$$"
        trap 'rm -f "$RESTORE" 2>/dev/null || true' EXIT
        [ -s "$BACKUP" ] || exit 1
        cp "$BACKUP" "$RESTORE"
        chmod 600 "$RESTORE"
        mv -f "$RESTORE" "$TARGET"
        trap - EXIT
        echo TEMPLATE_ROLLBACK_RESTORED
      `, 20 * 1000);
      return restored.success && String(restored.content || '').includes('TEMPLATE_ROLLBACK_RESTORED');
    };
    if (templateObject) {
      templateWrite = await writeYamlObjectAtomic(CLASH_TEMPLATE, templateObject, {
        label: 'template.yaml',
        marker: templateGenerated ? GENERATED_TEMPLATE_MARKER : '',
        backup: true,
        backupTag: 'controller',
      });
      if (!templateWrite.ok) {
        return {
          ...checked,
          ok: false,
          message: `保存 template.yaml 控制 API 设置失败\n${templateWrite.content || ''}`.trim(),
        };
      }
    }

    const configWrite = await writeYamlObjectAtomic(CLASH_CONFIG, configObject, {
      label: 'config.yaml',
      backup: true,
      backupTag: 'controller',
      preserveSecret: false,
    });
    if (!configWrite.ok) {
      const templateRestored = await restoreTemplateWrite();
      const configRestored = rollbackPath
        ? await restoreConfigRollbackPoint(rollbackPath, '控制 API 设置', { showToast: false })
        : false;
      return {
        ...checked,
        ok: false,
        message: sanitizeSubscriptionSecrets([
          '保存 config.yaml 控制 API 设置失败',
          configRestored && templateRestored ? '已恢复原配置' : '原配置回滚失败',
          configWrite.content || '',
        ].filter(Boolean).join('\n')),
      };
    }

    const res = {
      success: true,
      content: [
        'CONTROLLER_SETTINGS_SAVED',
        `TEMPLATE_CONTROLLER_BACKUP=${templateWrite ? templateWrite.backupPath || '' : ''}`,
        configWrite.content || '',
      ].filter(Boolean).join('\n'),
    };

    const reloadRes = await reloadConfigHot(oldInfo);
    const checkRes = reloadRes.success
      ? await callMihomoApi('/version', 'GET', null, checked.info, 8, { corePid: reloadRes.corePid })
      : { success: false, statusCode: 0, responseText: 'reload failed' };
    if (!reloadRes.success || !checkRes.success) {
      const configRestored = rollbackPath
        ? await restoreConfigRollbackPoint(rollbackPath, '控制 API 设置', { showToast: false })
        : false;
      const templateRestored = await restoreTemplateWrite();
      const rollbackReload = configRestored ? await reloadConfigHot(oldInfo) : { success: false };
      const runtimeRecovered = rollbackReload.success || (configRestored && await restartClashOk({ skipCheck: true }));
      const rollbackSummary = configRestored && templateRestored
        ? (runtimeRecovered ? '已恢复原配置，核心运行正常' : '已恢复原配置，但核心未能恢复运行')
        : '原配置回滚失败';
      return {
        ...checked,
        ok: false,
        saved: false,
        shell: res,
        reload: reloadRes,
        connectivity: checkRes,
        message: sanitizeSubscriptionSecrets(`新控制 API 设置无法生效；${rollbackSummary}\n${reloadRes.responseText || checkRes.responseText || ''}`.trim()),
      };
    }
    invalidateBinarySnapshot();
    invalidateControllerInfo();
    return {
      ...checked,
      saved: true,
      shell: res,
      reload: reloadRes,
      connectivity: checkRes,
    };
  };

  const buildApiCurl = (
    urlPath = '/',
    method = 'GET',
    body = null,
    controllerInfo = null,
    outputFile = null,
    requestTimeout = 8,
  ) => {
    const info = controllerInfo || normalizeController();
    const path = String(urlPath || '/').startsWith('/')
      ? String(urlPath || '/')
      : `/${urlPath}`;
    const url = `${info.apiBase}${path}`;
    const bodyText = body == null ? null : typeof body === 'string' ? body : JSON.stringify(body);
    if (body != null && typeof bodyText !== 'string') throw new TypeError('Invalid API JSON body');
    const configValue = value => '"' + String(value).replace(/\\/g, '\\\\').replace(/"/g, '\\"').replace(/\r/g, '\\r').replace(/\n/g, '\\n').replace(/\t/g, '\\t') + '"';
    const curlConfig = [
      `url = ${configValue(url)}`,
      `request = ${configValue(String(method || 'GET').toUpperCase())}`,
      ...(info.secretSet || info.secret ? [`header = ${configValue(`Authorization: Bearer ${info.secret}`)}`] : []),
      ...(bodyText == null ? [] : [`header = "Content-Type: application/json"`, `data-binary = ${configValue(bodyText)}`]),
    ].join('\n') + '\n';
    const outputArg = outputFile
      ? `-o ${shellQuote(outputFile)} -w ${shellQuote('%{http_code}')}`
      : '';
    return `printf '%s' ${shellQuote(curlConfig)} | ` + [
      '"$CURL_BIN"',
      '-sS',
      "--noproxy '*' --connect-timeout 2",
      `-m ${Math.max(1, Number(requestTimeout) || 8)}`,
      outputArg,
      '-K -',
    ].filter(Boolean).join(' ');
  };

  const callMihomoApi = async (
    urlPath = '/',
    method = 'GET',
    body = null,
    controllerInfo = null,
    requestTimeout = 8,
    { corePid = null } = {},
  ) => {
    const detectedCorePid = corePid == null ? await getCorePid() : String(corePid || '');
    const info = controllerInfo || await buildControllerInfo();
    if (!detectedCorePid) {
      const classified = classifyMihomoApiError({ corePid: '' });
      return {
        success: false,
        statusCode: 0,
        curlStatus: 0,
        responseText: '',
        controllerInfo: info,
        corePid: '',
        ...classified,
      };
    }
    const suffix = `${Date.now()}_${createRandomString(6)}`;
    const outFile = `/data/kano_mihomo_api_${suffix}.out`;
    const errFile = `/data/kano_mihomo_api_${suffix}.err`;
    const curlCmd = buildApiCurl(urlPath, method, body, info, outFile, requestTimeout);
    const execute = method === 'GET' && body == null
      ? (script, timeout) => hostRunShellWithRoot.call(globalThis, script, timeout)
      : runShellWithRoot;
    const res = await execute(`
        umask 077
        trap ${shellQuote('rm -f ' + shellQuote(outFile) + ' ' + shellQuote(errFile))} EXIT
        ${getCurlBinCmd()}
        HTTP_CODE="$(${curlCmd} 2>${shellQuote(errFile)})"
        CURL_STATUS=$?
        if [ -f ${shellQuote(outFile)} ]; then
          cat ${shellQuote(outFile)}
        fi
        if [ -s ${shellQuote(errFile)} ]; then
          echo
          cat ${shellQuote(errFile)}
        fi
        echo
        echo "__HTTP_CODE:\${HTTP_CODE:-000}__"
        echo "__CURL_STATUS:\${CURL_STATUS:-1}__"
        if [ "$CURL_STATUS" -eq 0 ] && [ "$HTTP_CODE" -ge 200 ] && [ "$HTTP_CODE" -lt 300 ]; then
          exit 0
        fi
        exit 1
        `, (Math.max(1, Number(requestTimeout) || 8) + 8) * 1000);
    const raw = String(res.content || '');
    const codeMatch = raw.match(/__HTTP_CODE:(\d{3})__/);
    const curlMatch = raw.match(/__CURL_STATUS:(\d+)__/);
    const statusCode = codeMatch ? Number(codeMatch[1]) : 0;
    const curlStatus = curlMatch ? Number(curlMatch[1]) : 1;
    const responseText = raw
      .replace(/\n?__HTTP_CODE:\d{3}__\s*/, '')
      .replace(/\n?__CURL_STATUS:\d+__\s*$/, '')
      .trim();
    const success = !!(res.success && curlStatus == 0 && statusCode >= 200 && statusCode < 300);
    const classified = success
      ? { errorType: '', message: `控制 API 正常（HTTP ${statusCode}）` }
      : classifyMihomoApiError({
        corePid: detectedCorePid,
        curlStatus,
        statusCode,
        responseText,
      });
    return {
      ...res,
      success,
      statusCode,
      curlStatus,
      responseText,
      controllerInfo: info,
      corePid: detectedCorePid,
      ...classified,
    };
  };

  const flushMihomoRuntimeCaches = async () => {
    const [controllerInfo, corePid] = await Promise.all([
      buildControllerInfo(),
      getCorePid(),
    ]);
    const targets = [
      { label: 'DNS', path: '/cache/dns/flush' },
      { label: 'Fake-IP', path: '/cache/fakeip/flush' },
    ];
    const responses = await Promise.all(
      targets.map(async (target) => {
        try {
          return await callMihomoApi(target.path, 'POST', null, controllerInfo, 5, { corePid });
        } catch (e) {
          return {
            success: false,
            statusCode: 0,
            responseText: e && e.message ? e.message : String(e || ''),
          };
        }
      }),
    );
    return targets.map((target, index) => ({
      ...target,
      success: !!responses[index].success,
      statusCode: responses[index].statusCode || 0,
      errorType: responses[index].errorType || '',
      message: sanitizeSubscriptionSecrets(
        responses[index].message || responses[index].responseText || responses[index].content || '',
      ),
    }));
  };

  const reloadConfigHot = async (controllerInfo = null, configPath = CLASH_CONFIG) =>
    callMihomoApi(
      '/configs?force=true',
      'PUT',
      JSON.stringify({ path: configPath }),
      controllerInfo,
      25,
    );

  const inspectZashboardDisk = async () => {
    const res = await runShellWithRoot(`
      ${buildF50ZashboardValidationFunction()}
      f50_validate_zashboard ${shellQuote(`${CLASH_PROXY_DIR}/WebUI/zashboard`)}
    `, 15 * 1000);
    return {
      ok: !!(res.success && String(res.content || '').includes('F50_PANEL_VALIDATED=1')),
      content: String(res.content || ''),
    };
  };

  const probeZashboardGuard = async () => {
    const res = await hostRunShellWithRoot.call(globalThis, `
      ${buildF50ZashboardValidationFunction()}
      CFG=${shellQuote(CLASH_CONFIG)}
      YQ=${shellQuote(`${CLASH_DIR}/Tools/yq_linux_arm64`)}
      [ -s "$CFG" ] && [ -x "$YQ" ] || exit 1
      export F50_CONFIG_SOURCE=$(sed -n 's/^KANO_CONFIG_SOURCE=//p' ${shellQuote(CLASH_CONFIG_SOURCE_FILE)} 2>/dev/null | head -n 1)
      "$YQ" e -e 'has("external-ui") and has("external-ui-url") and (has("external-ui-name") | not) and (has("unified-delay") or strenv(F50_CONFIG_SOURCE) == "subscription_original")' "$CFG" >/dev/null 2>&1 || exit 1
      if "$YQ" e -e '."external-ui" == ${JSON.stringify(ZASHBOARD_UI_DIR)} and ."external-ui-url" == ${JSON.stringify(ZASHBOARD_UI_URL)}' "$CFG" >/dev/null 2>&1; then
        f50_validate_zashboard ${shellQuote(`${CLASH_PROXY_DIR}/WebUI/zashboard`)} >/dev/null 2>&1 || exit 1
      fi
      echo F50_ZASHBOARD_GUARD_OK=1
      echo "F50_UNIFIED_DELAY=$(\"$YQ\" e -r '.\"unified-delay\" // false' \"$CFG\")"
    `, 8 * 1000);
    if (!res.success || !String(res.content || '').includes('F50_ZASHBOARD_GUARD_OK=1')) return false;
    const corePid = await getCorePid();
    if (!corePid) return true;
    const runtime = await callMihomoApi('/configs', 'GET', null, null, 5, { corePid });
    if (!runtime.success) return false;
    try {
      return JSON.parse(runtime.responseText || '{}')['unified-delay']
        === /^F50_UNIFIED_DELAY=true$/m.test(String(res.content || ''));
    } catch (_) { return false; }
  };

  let zashboardGuardPromise = null;
  const ensureZashboardPanelReady = async () => {
    if (zashboardGuardPromise) return zashboardGuardPromise;
    zashboardGuardPromise = (async () => {
      if (await probeZashboardGuard()) return { ok: true, repaired: false };

      const read = await readYamlObject(CLASH_CONFIG, 'config.yaml');
      if (!read.ok) return { ok: false, message: read.message || 'config.yaml 无法读取' };

      const config = cloneJsonValue(read.value);
      const configChanged = applyManagedDashboardFields(config, { preserveConfig: await readConfigSource() === 'subscription_original' });
      const info = await buildControllerInfo();
      const corePid = await getCorePid();
      if (configChanged) {
        const write = await writeYamlObjectAtomic(CLASH_CONFIG, config, {
          label: 'config.yaml',
          backup: true,
          backupTag: 'zashboard_guard',
        });
        if (!write.ok) return { ok: false, message: write.content || 'Zashboard 配置写入失败' };
      }
      if (corePid) {
        const reload = await reloadConfigHot(info);
        if (!reload.success) return { ok: false, message: reload.message || reload.responseText || 'Zashboard 配置热加载失败' };
      }

      if (config['external-ui'] !== ZASHBOARD_UI_DIR || config['external-ui-url'] !== ZASHBOARD_UI_URL) {
        return { ok: true, repaired: configChanged };
      }
      let disk = await inspectZashboardDisk();
      if (disk.ok) return { ok: true, repaired: configChanged };
      if (!corePid) return { ok: false, message: 'Zashboard 文件身份异常，核心未运行，无法在线修复' };

      const upgraded = await callMihomoApi('/upgrade/ui', 'POST', null, info, 60, { corePid });
      if (!upgraded.success) {
        return { ok: false, message: upgraded.message || upgraded.responseText || 'Zashboard 在线修复失败' };
      }
      disk = await inspectZashboardDisk();
      if (!disk.ok) return { ok: false, message: '面板更新结果不是 Zashboard，已阻止加载' };
      return { ok: true, repaired: true };
    })();
    try {
      return await zashboardGuardPromise;
    } finally {
      zashboardGuardPromise = null;
    }
  };
