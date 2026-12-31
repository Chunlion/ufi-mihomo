  const buildProviderUpdateResult = (providers = [], metadata = {}) => {
    const results = Array.isArray(providers) ? providers : [];
    const success = results.filter((item) => item.ok).length;
    const total = results.length;
    return { ...metadata, total, success, failed: total - success, providers: results };
  };

  const mapWithConcurrency = async (items = [], limit = 2, worker = async (item) => item) => {
    const source = Array.from(items);
    const results = new Array(source.length);
    let cursor = 0, failure = null;
    const runNext = async () => {
      while (!failure && cursor < source.length) {
        const index = cursor++;
        try { results[index] = await worker(source[index], index); }
        catch (error) { if (!failure) failure = { error }; }
      }
    };
    const count = Number.isFinite(Number(limit)) ? Math.max(1, Math.floor(Number(limit))) : 1;
    await Promise.all(Array.from({ length: Math.min(source.length, count) }, runNext));
    if (failure) throw failure.error;
    return results;
  };

  const deriveSubscriptionUpdateOutcome = (
    configValidationResult = {},
    providerUpdateResult = null,
  ) => {
    const providerResult = providerUpdateResult || buildProviderUpdateResult([]);
    const providerNotRun = !!providerResult.notRunReason;
    const providerExpected = Number(configValidationResult.providerCount || 0) > 0;
    const providerOk = providerResult.total > 0
      ? providerResult.failed == 0
      : !providerExpected;
    const failedProviders = providerResult.providers.filter((item) => !item.ok);
    const confirmedNoCache = failedProviders.length > 0 && failedProviders.every((item) => item.proxyCount === 0);
    const noUsableProvider = providerResult.total > 0 && providerResult.success == 0 && failedProviders.every(
      (item) => item.proxyCount === 0 || item.errorType == 'provider_missing',
    );
    const configOk = !!configValidationResult.ok;
    const allOk = configOk && providerOk;
    const title = !configOk
      ? '订阅配置检查未通过'
      : providerNotRun
        ? '订阅配置正常，节点来源未更新'
        : allOk
          ? '订阅更新成功'
          : providerResult.success > 0
            ? '订阅配置正常，部分节点来源更新失败'
            : '订阅配置正常，节点来源更新失败';
    const color = !configOk || (!providerNotRun && (confirmedNoCache || noUsableProvider))
      ? 'red'
      : allOk
        ? 'green'
        : 'yellow';
    const summary = !configOk
      ? '订阅配置检查未通过；详见下方检查结果。'
      : providerNotRun
        ? `配置检查通过；节点来源未更新（${providerResult.notRunReason || '未执行更新'}）。`
        : allOk
          ? `订阅更新成功：已更新 ${providerResult.success}/${providerResult.total} 个节点来源`
          : `配置检查通过；已更新 ${providerResult.success}/${providerResult.total} 个节点来源`;
    return {
      providerResult,
      providerNotRun,
      providerExpected,
      providerOk,
      failedProviders,
      confirmedNoCache,
      noUsableProvider,
      configOk,
      allOk,
      title,
      color,
      summary,
    };
  };

  const forceUpdateProvidersFromConfig = async ({showToast=false,providerNames=null,config=null,refreshRemote=false}={}) => {
  const read = config ? {ok:true,value:config} : await readYamlObject(CLASH_CONFIG,'config.yaml');
  if (!read.ok) return buildProviderUpdateResult([{name:'config.yaml',ok:false,proxyCount:null,errorType:'config_read_failed',message:read.message || 'config read failed'}]);
  const defs = read.value['proxy-providers'] || {};
  // 自定义配置的 HTTP 订阅可以使用任意名称和缓存路径。
  const remoteSources = read.value['x-f50-provider-sources'] || {};
  const names = Object.keys(defs).filter(name =>
    (isManagedProviderEntry(name, defs[name]) || (refreshRemote &&
      (defs[name]?.type === 'http' || (defs[name]?.type === 'file' && Object.prototype.hasOwnProperty.call(remoteSources, name) && remoteSources[name])))) &&
    (!providerNames || providerNames.includes(name)));
  if (!names.length) return buildProviderUpdateResult([{name:'config.yaml',ok:false,proxyCount:null,errorType:'provider_missing',message:'当前配置没有可更新的节点来源'}]);
  if (refreshRemote && names.some(name => Object.prototype.hasOwnProperty.call(remoteSources, name) && remoteSources[name])) {
    const refreshed=await f50Command('refresh-remote-providers',100000);
    if (!refreshed.success) return buildProviderUpdateResult(names.map(name=>({name,ok:false,proxyCount:null,errorType:'remote_refresh_failed',message:f50Error(refreshed.content)})));
  }
  const info=await buildControllerInfo({fresh:true}),pid=await getCorePid();
  const results=await mapWithConcurrency(names,2,async name=>{
    if (!pid) return {type:'proxy-provider',name,ok:false,attempts:0,proxyCount:null,cacheAvailable:false,errorType:'not_run_core_stopped',message:'核心未运行',connectivity:'unverified'};
    const path='/providers/proxies/'+encodeURIComponent(name);
    // 前后快照仅比较节点数量，不能据此判断节点内容是否变化。
    const before=await callMihomoApi(path,'GET',null,info,5,{corePid:pid});
    let previousCount=null;
    if (before.success) {
      try { const value=JSON.parse(before.responseText || ''); if (Array.isArray(value.proxies)) previousCount=value.proxies.length; }
      catch (_) {}
    }
    const updated=await callMihomoApi(path,'PUT',null,info,defs[name]?.type==='http'?30:5,{corePid:pid});
    // An update error says nothing about the still-loaded cache. Observe it independently.
    const snap=await callMihomoApi(path,'GET',null,info,5,{corePid:pid});
    let count=null,parseFailed=false;
    if (snap.success) {
      try { const value=JSON.parse(snap.responseText || ''); if (!Array.isArray(value.proxies)) throw Error('missing proxies'); count=value.proxies.length; }
      catch (_) { parseFailed=true; }
    }
    const ok=updated.success===true && snap.success===true && count>0;
    const failure=!updated.success ? updated : snap;
    const rawMessage=sanitizeSubscriptionSecrets(failure.responseText || failure.message || failure.content || '');
    const http=defs[name]?.type==='http';
    const upstream390=http && (updated.statusCode===390 || /(?:HTTP|status(?: code)?)\s*[:=]?\s*390\b/i.test(rawMessage));
    const pending=http && !updated.success && updated.errorType==='timeout';
    const errorType=ok ? '' : pending ? 'update_pending' : upstream390 ? 'upstream_390' : !updated.success ? (updated.statusCode===404 ? 'provider_missing' : updated.errorType || 'provider_update_failed')
      : !snap.success ? snap.errorType || 'provider_snapshot_failed' : parseFailed ? 'provider_parse_failed' : 'provider_empty';
    return {type:'proxy-provider',name,ok,attempts:1,proxyCount:count,previousProxyCount:previousCount,
       filtersNodes: Boolean(defs[name]?.filter || defs[name]?.['exclude-filter'] || defs[name]?.['exclude-type']),
      countUnchanged:previousCount!==null && count===previousCount,
      cacheAvailable:count>0,
      updateSucceeded:updated.success===true,loadObserved:snap.success===true && !parseFailed,connectivity:'unverified',
      statusCode:updated.statusCode || 0,snapshotStatusCode:snap.statusCode || 0,errorType,rawMessage,
      message:ok ? '' : pending ? '节点来源更新仍待确认，请稍后重新检查' : rawMessage || (count===0 ? '节点来源已响应，但未返回可用节点' : '无法读取节点加载状态')};
  });
  const result=buildProviderUpdateResult(results,{controllerInfo:info,corePid:pid,
    notRunReason:!pid && names.length ? '核心未运行' : '',via:names.some(name=>defs[name]?.type==='http')?'http':'file'});
  if (showToast) createToast(result.failed?'部分节点来源更新失败':'节点已加载；代理连通性未测试',result.failed?'yellow':'green');
  return result;
};



  const formatSubscriptionDownloadError = (provider = {}, detail = '') => {
    const status = Number(provider.statusCode || 0);
    const reason = String(provider.message || detail || '');
    if (status === 401 || status === 403) return `订阅服务器拒绝访问（HTTP ${status}）；请检查链接是否有效或已到期`;
    if (status === 404) return '订阅链接不存在（HTTP 404）；请检查下载地址';
    if (status >= 300 && status < 400) return `订阅返回重定向（HTTP ${status}）；请使用最终下载链接`;
    if (status >= 500) return `订阅服务器暂时不可用（HTTP ${status}）；请稍后重试`;
    if (/certificate|x509|tls handshake/i.test(reason)) return '订阅服务器的 HTTPS 校验失败；请检查证书与设备时间';
    if (/timeout|timed out|deadline exceeded/i.test(reason)) return '订阅下载超时；请检查网络或稍后重试';
    if (/resolve|no such host|dns/i.test(reason)) return '订阅服务器域名解析失败；请检查网络与 DNS';
    if (/yaml|json|parse|html|empty|no proxies|unsupported|no nodes/i.test(reason)) return '订阅返回内容无法识别；请检查是否为有效的节点订阅或完整 Mihomo 配置';
    return '订阅下载或解析失败；请检查链接与返回格式';
  };

  const convertSubscriptionsLocally = async (sources = [], { preserveNames = false } = {}) => {
  const clean = preserveNames ? sources : normalizeSubSourceList(sources);
  if (!clean.length) return buildProviderUpdateResult([]);
  const subUrlChecks = clean.map((source) => ({ source, check: validateLocalSubscriptionUrl(source.url) }));
  if (subUrlChecks.some((item) => !item.check.ok)) {
    return buildProviderUpdateResult(subUrlChecks.map(({ source, check }) => ({
      type: 'proxy-provider',
      name: source.name,
      ok: false,
      attempts: 1,
      message: check.ok ? '订阅地址校验未通过；本地转换已停止' : (check.message || '订阅地址无效'),
      errorType: 'invalid_subscription_url',
    })));
  }
  if (!(await ensureCompatBackend())) return buildProviderUpdateResult(clean.map(s => ({type:'proxy-provider',name:s.name,ok:false,attempts:1,proxyCount:null,statusCode:0,message:'订阅下载组件未就绪；请先修复组件',errorType:'local_components_missing',rawMessage:'',cacheAvailable:null})), {ok:false,via:'local',committed:false,message:'订阅下载组件未就绪；请先修复组件'});
  const path = '/data/kano_compat_fetch_' + Date.now() + '_' + createRandomString(6) + '.json';
  const staged = await stageTextBesideTarget(path, JSON.stringify({ sources: clean.map(s => ({name:s.name,url:s.url})), userAgent: await loadProviderUserAgent() }), 'subscription request');
  if (!staged.ok) return buildProviderUpdateResult(clean.map(s => ({type:'proxy-provider',name:s.name,ok:false,attempts:1,proxyCount:null,statusCode:0,message:'订阅下载请求暂存失败；请检查设备连接与可用空间',errorType:'local_stage_failed',rawMessage:'',cacheAvailable:null})), {ok:false,via:'local',committed:false,message:'订阅下载请求暂存失败；请检查设备连接与可用空间'});
  let r;
  try {
    operationStage('下载并验证订阅');
    const settings = await loadSubscriptionPreferences();
    if (settings?.rescueConfigured) {
      const reply = await f50GistExec(['subscription-fetch', staged.stagePath], 300000, '', runShellWithRoot);
      if (!reply.ok) throw Object.assign(Error(f50GistMessage(reply.code)), { name: 'SubscriptionDownloadError' });
      // The user should know the backup node carried the download; direct access is the problem to fix.
      if (reply.rescued && reply.committed) createToast('直连下载失败；已通过备用节点更新订阅', 'yellow', 9000);
      r = { success: true, content: 'F50_FETCH_RESULT=' + JSON.stringify(reply) };
    } else r = await f50Command('fetch-batch', 100000, [staged.stagePath]);
    const line = String(r.content || '').split(/\r?\n/).find(s => s.startsWith('F50_FETCH_RESULT='));
    let data = null;
    try { if (line) data = JSON.parse(line.slice('F50_FETCH_RESULT='.length)); } catch (_) {}
    const committed = !!r.success && data && data.ok === true && data.committed === true;
    const results = clean.map(s => {
      const found = data && Array.isArray(data.providers) && data.providers.find(p => p.name === s.name);
      return {type:'proxy-provider',name:s.name,ok:!!(committed && found && found.ok),attempts:1,
        proxyCount:found ? found.proxyCount : null,statusCode:found ? found.statusCode : 0,
        message:committed ? '' : formatSubscriptionDownloadError(found || {}, r.content),errorType:committed ? '' : 'local_download_failed',
        rawMessage:'',cacheAvailable:null};
    });
    return buildProviderUpdateResult(results, {ok:!!committed,via:'local',committed:!!committed, message:committed ? '' : (results.find(provider => !provider.ok)?.message || formatSubscriptionDownloadError({}, r.content))});
  } catch (error) {
    const message = error?.name === 'SubscriptionDownloadError' ? error.message : '订阅下载失败：无法确认下载结果；请检查设备连接后重试';
    return buildProviderUpdateResult(clean.map(source => ({ type: 'proxy-provider', name: source.name, ok: false, attempts: 1,
      statusCode: 0, message, errorType: 'local_download_failed' })), { ok: false, via: 'local', committed: false, message });
  } finally {
    await runShellWithRoot('rm -f ' + shellQuote(staged.stagePath), 5000).catch(() => {});
  }
};

  const mergeLocalConversionReloadResult = (conversionResult = {}, reloadResult = {}) => {
    const reloadByName = new Map(((reloadResult && reloadResult.providers) || [])
      .map((item) => [item.name, item]));
    const providers = ((conversionResult && conversionResult.providers) || []).map((converted) => {
      if (!converted.ok) return converted;
      const reloaded = reloadByName.get(converted.name);
      if (!reloaded) {
        return {
          ...converted,
          ok: false,
          attempts: 0,
          errorType: 'provider_reload_missing',
          message: '本地转换已提交，但核心未返回节点来源刷新结果',
          proxyCount: null,
          cacheAvailable: null,
        };
      }
      const proxyCount = Number.isInteger(reloaded.proxyCount)
        ? reloaded.proxyCount
        : null;
      const emptyProvider = reloaded.ok && proxyCount === 0;
      const countMismatch = reloaded.ok && !reloaded.filtersNodes && Number.isInteger(converted.proxyCount) && reloaded.proxyCount !== converted.proxyCount;
      const ok = reloaded.ok && !emptyProvider && !countMismatch;
      return {
        ...converted,
        ...reloaded,
        ok,
        errorType: ok ? '' : (emptyProvider ? 'empty_provider' : countMismatch ? 'provider_count_mismatch' : reloaded.errorType),
        message: ok ? '' : (emptyProvider ? '节点来源已刷新，但未返回可用节点' : countMismatch ? (proxyCount === null ? `订阅已下载 ${converted.proxyCount} 个节点，但无法读取核心节点数量` : `订阅已下载 ${converted.proxyCount} 个节点，核心加载 ${proxyCount} 个，数量不一致`) : reloaded.message),
        proxyCount,
        cacheAvailable: proxyCount === null ? null : proxyCount > 0,
        format: converted.format,
        via: 'local+mihomo',
      };
    });
    return buildProviderUpdateResult(providers, {
      controllerInfo: reloadResult && reloadResult.controllerInfo || null,
      corePid: reloadResult && reloadResult.corePid || '',
      apiStatusCode: reloadResult && reloadResult.apiStatusCode || 0,
      apiErrorType: reloadResult && reloadResult.apiErrorType || '',
      notRunReason: reloadResult && reloadResult.notRunReason || '',
      runtimeState: reloadResult && reloadResult.runtimeState || '',
      via: 'local+mihomo',
      committed: !!(conversionResult && conversionResult.committed),
    });
  };

  const reloadLocalSubscriptionProviders = async (sources = [], conversionResult = null) => {
    const conversion = conversionResult || buildProviderUpdateResult([]);
    if (conversion.failed > 0 || conversion.total == 0) return conversion;
    const runtimeReload = await forceUpdateProvidersFromConfig({
      showToast: false,
      providerNames: normalizeSubSourceList(sources).map((source) => source.name),
    });
    return mergeLocalConversionReloadResult(conversion, runtimeReload);
  };
