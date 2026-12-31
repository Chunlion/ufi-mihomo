// @part health
function f50AssertSafeJsonNumbers(value) {
  if (typeof value === 'number' && (!Number.isFinite(value) || Number.isInteger(value) && !Number.isSafeInteger(value))) throw new Error('YAML number exceeds safe JSON precision; use a quoted string');
  if (Array.isArray(value)) value.forEach(f50AssertSafeJsonNumbers);
  else if (value && typeof value === 'object') Object.values(value).forEach(f50AssertSafeJsonNumbers);
}

function f50HealthLayers({pid='',api={},panel={},provider={}}={}) {
  let providers='无法读取节点来源状态';
  // 总览不能只看请求是否成功：解析失败与部分来源读不到同样是异常，需要一并汇总。
  let providerProblems=['节点来源读取失败'];
  if (provider.success) {
    try {
      const value=JSON.parse(provider.responseText || '');
      if (!value.providers || typeof value.providers!=='object') throw Error('invalid provider snapshot');
      const entries=Object.values(value.providers);
      const known=entries.filter(item=>Array.isArray(item?.proxies));
      if (known.length===entries.length) {
        providers=`${entries.length} 个来源，${known.reduce((n,item)=>n+item.proxies.length,0)} 个已加载节点`;
        providerProblems=[];
      } else {
        providers='部分节点来源状态无法读取';
        providerProblems=[`${entries.length-known.length} 个节点来源状态无法读取`];
      }
    } catch (_) { providers='响应格式不正确'; providerProblems=['节点来源响应格式不正确']; }
  }
  return {core:pid?'进程存在':'未检测到核心进程',
    api:api.success?'可访问':'访问失败',
    panel:panel.success && /F50_PANEL_HTTP_STATUS=200/.test(panel.content || '')?'可访问':'访问失败',providers,
    providerProblems,
    // 数据面接管与代理连通性无法从进程/API 状态推出，合并成一行说明，不再各占一行。
    unverified:'数据面接管、代理连通性'};
}
// @part diagnostics
let f50BackendReady = false;
async function ensureCompatBackend() {
  if (f50BackendReady) return true;
  const r = await runShellWithRoot(`set -e
${buildF50HttpSubscriptionPatchScript()} || exit 1
sh /data/clash/Scripts/Clash.Service version`, 15000);
  f50BackendReady = !!r.success && /^F50_CONTROLLER=\S+/m.test(String(r.content || ''));
  if (!f50BackendReady) createToast(/controller_http_patch_/.test(String(r.content || '')) ? 'HTTP 订阅兼容修复失败；请改用配套组件包重试。' : '组件尚未就绪；请先点击“在线安装/更新”或“导入组件包”。', 'red', 9000);
  return f50BackendReady;
}

let lastInstallDiagnostic = null;
// @f50-section:start diagnostic_block
const F50_DIAGNOSTIC_LABELS = {
  gist_components_missing: '当前组件包不含 Gist 同步组件；请导入随附的 RC4 完整组件包。原组件未替换。',
  gist_manifest_mismatch: 'Gist 组件清单版本不匹配；请重新获取配套完整组件包。',
  gist_component_hash_mismatch: 'Gist 组件缺失或校验失败；请重新获取完整组件包。',
  gist_runtime_probe_failed: 'Gist 程序无法在设备上执行；请检查 ARM64 架构与组件版本是否配套。',
  gist_age_runtime_probe_failed: '完整组件中的 age 无法执行或版本不匹配；请重新导入配套完整组件包。',
  gist_permission_failed: '安装失败：无法设置 Gist 组件的执行权限。',
  gist_script_invalid: '安装失败：Gist 组件脚本校验未通过。',
  gist_backup_cleanup_failed: '组件已安装，但旧同步数据副本清理失败；请按原恢复流程处理，不要重复提交任务。',
  gist_transient_cleanup_failed: '同步临时数据清理失败；原组件未被替换。',
  zip_missing_or_empty: '组件包不存在或内容为空；请重新上传。',
  backup_already_exists: '安装备份目录已存在；请先在“状态与日志”确认上次安装结果。',
  backup_rename_failed: '无法备份现有组件目录；安装已停止。',
  controller_http_patch_failed: '控制器 HTTP 订阅兼容修复失败；请重新获取配套组件包。',
  data_size_unknown: '无法读取现有组件大小；请检查设备存储状态后重试。',
  data_space_unknown: '无法读取设备可用空间；请检查设备存储状态后重试。',
  executable_permission_failed: '无法设置组件执行权限；请检查设备存储权限。',
  gist_preserve_failed: '无法保留原 Gist 同步数据；安装已停止。',
  invalid_package_root: '组件包目录结构无效；请重新获取配套组件包。',
  lock_write_failed: '无法写入安装任务记录；请检查设备存储权限与空间。',
  package_directory_failed: '无法创建组件目录；请检查设备存储权限与空间。',
  patch_merge_failed: '增量组件合并失败；请检查可用空间或改用完整组件包。',
  stage_create_failed: '无法创建安装临时目录；请检查设备存储权限与空间。',
  stale_latch_remove_failed: '无法清理旧停止标记；安装已停止。',
  stopped_latch_failed: '无法保存组件停止状态；安装已停止。',
  target_changed_during_install: '安装期间组件目录发生变化；请确认没有其他安装任务后重试。',
  target_symlink: '组件目录是符号链接；请检查 /data/clash 的实际位置。',
  template_missing: '组件包缺少配置模板；请重新获取完整组件包。',
  template_not_yaml_map: '组件包配置模板格式错误；请重新获取完整组件包。',
  unexpected_panel_payload: '组件包包含不支持的面板；请重新获取配套组件包。',
  user_data_symlink: '用户数据包含符号链接，无法安全保留；安装已停止。',
  uploaded_package_cleanup_failed: '临时上传文件删除失败；请确认设备空闲后重新安装，系统会再次清理。',
  archive_size_unknown: '安装失败：无法读取 ZIP 解压后的大小。',
  data_space_insufficient_for_archive: '存储空间不足，无法完成解压与回滚；组件未被替换。',
  controller_interface_incompatible: '控制器缺少所需命令接口；当前操作无法继续。',
  config_transaction_pending: '操作失败：配置事务尚未收尾；请先执行“恢复网络”后重试。',
  install_transaction_pending: '启动失败：上次安装事务尚未结束；请先执行“恢复网络”后重试，事务日志已保留。',
  data_space_low: '安装未执行：设备 /data 可用空间不足 50 MB；请清理空间后重试。',
  mips_core_version_unavailable: '无法读取 Mihomo 版本；请确认核心文件存在且可执行。',
  tun_policy_apply_failed: 'TUN 已启动，但网络接管规则应用失败；请执行“恢复网络”后重试。',
  tun_policy_verify_failed: 'TUN 已启动，但接管规则校验未通过；请执行“恢复网络”后重试。',
  tun_return_route_apply_failed: 'TUN 已启动，但 IPv6 回程路由写入失败；IPv6 出站可能不可用。',
  tun_return_route_verify_failed: 'TUN 已启动，但 IPv6 回程路由校验未通过；IPv6 出站可能不可用。',
  tun6_address_query_failed: '无法读取 KanoTun 的 IPv6 地址；请确认 TUN 接口已创建且 IPv6 已开启。',
  tun6_address_parse_failed: 'KanoTun 的 IPv6 地址无法解析；请检查接口地址是否异常。',
  tun6_route_query_failed: '无法查询 IPv6 路由表；请检查设备 ip 命令与权限。',
  unzip_missing: '安装未执行：设备缺少解压程序。',
  archive_list_failed: '无法读取 ZIP 目录；请重新上传有效的组件包。',
  unsafe_archive_path: '组件包包含越界路径，已拒绝解压。',
  archive_symlink: '组件包包含符号链接；安装已停止，现有组件未替换。',
  unzip_failed: '组件包解压失败或超时；旧组件尚未替换。',
  missing_controller: '组件包缺少控制器；旧组件尚未替换。',
  missing_core: '全新安装需要包含 Mihomo 内核的组件包；当前组件包不含内核。',
  controller_not_executable: '控制器无法执行；请检查设备架构与执行权限。',
  core_not_executable: 'Mihomo 内核无法执行；请检查设备架构与执行权限。',
  yaml_parser_not_executable: '配置解析组件（yq）无法执行；请检查设备架构与执行权限。',
  secret_write_failed: '控制密钥写入失败；原配置未被替换。',
  secret_ensure_failed: '控制密钥补全失败；核心未启动。',
  panel_config_write_failed: 'Zashboard 配置写入失败；核心未启动。',
  service_script_invalid: 'Clash.Service 存在 Shell 语法错误；旧组件尚未替换。',
  service_script_failed: 'Clash.Service 无法调用控制器；旧组件尚未替换。',
  controller_protocol_mismatch: '控制器与当前页面的接口版本不兼容；请使用配套的 JS 与组件包。',
  service_protocol_mismatch: '服务脚本与控制器版本不配套；请使用同一套组件包。',
  panel_candidate_rejected: '组件包中的面板不是有效的 Zashboard；已保留原面板。',
  panel_postcheck_failed: 'Zashboard 替换后校验未通过；已回滚本次安装。',
  missing_service_wrapper: '组件包缺少启动包装器 Clash.Service；安装已停止。',
  service_patch_failed: '启动组件更新失败；请重新安装组件包。',
  invalid_subscription: '订阅地址未配置或无效；请填写不含账号信息的 HTTP 或 HTTPS 订阅地址。',
  invalid_config: '用户配置格式错误；请修正 YAML/JSON 后重试，原配置未被覆盖。',
  configuration_missing: '组件包不含初始配置；原安装未改动。',
  old_environment_inspection_failed: '旧运行环境检查失败；安装已停止。',
  old_environment_cleanup_failed: '旧运行环境清理失败；安装已停止，现有组件未替换。',
  finalization_failed: '安装事务收尾失败；请查看“状态与日志”确认最终状态。',
  installation_busy: '另一个安装事务仍在进行；本次安装未执行，现有安装未改动。',
  preserve_user_data_failed: '未能保留用户配置；安装已取消。',
  commit_failed: '组件目录替换失败；请查看回滚结果。',
  network_apply_failed: '网络接管规则应用失败；请查看具体的防火墙或路由错误。',
  service_finalize_failed: '核心已启动，但 Service 收尾失败；请查看面板重载诊断。',
  service_failed: '服务脚本执行失败；请查看“状态与日志”。',
  unsupported_proxy_type: '当前 Mihomo 核心不支持配置中的节点类型。',
  start_timeout: '启动失败：等待核心启动超时；请查看“状态与日志”。',
  activation_unverified: '启动失败：服务未返回启动结果。',
  activation_failed: '新组件启动失败；请查看后端返回的具体原因。',
  interrupted: '安装失败：任务已中断。',
  transaction_interrupted: '安装失败：安装事务被中断；请查看“状态与日志”。',
  config_probe_failed: '配置读取超时或解析组件执行失败；用户配置未被覆盖。',
  process_respawned: '停止核心后仍检测到猫猫进程；安装已停止。',
  process_table_unreadable: '无法读取进程表；后续操作已停止。',
  journal_restore_incomplete: '网络参数或配置事务恢复失败；安装已停止。',
  network_rules_remain: '猫猫网络规则仍有残留；安装已停止。',
  owned_route_table_still_used_by_foreign_rule: '猫猫路由表仍被其他规则引用；未删除共享路由。',
};
const F50_CURL_ERRORS = { 6: '域名解析失败', 7: '无法连接下载服务器', 22: '下载服务器返回错误状态', 28: '下载超时', 35: 'SSL 握手失败', 47: '重定向次数过多', 56: '接收下载数据中断', 60: '下载服务器 SSL 证书无效' };
function f50Diagnostic(content, fallback = '操作失败') {
  const safe = sanitizeSubscriptionSecrets(String(content || ''))
    .replace(/(?:https?|ss|ssr|vmess|vless|trojan|tuic|hysteria2?):\/\/[^\s"'<>]+/gi, '[URL_REDACTED]')
    .split(/\r?\n/).map(line => /["']?(?:password|passwd|secret|token|authorization|access_token)["']?\s*[:=]/i.test(line) ? '[SENSITIVE_ERROR_REDACTED]' : line).join('\n');
  const lines = safe.split(/\r?\n/);
  const get = key => { const row = lines.find(s => s.startsWith(key + '=')); return row ? row.slice(key.length + 1).trim() : ''; };
  const code = get('F50_INSTALL_CODE') || get('F50_START_CODE') || get('F50_CLEAN_ERROR') || get('KANO_INSTALL_ERROR');
  const backend = get('F50_INSTALL_CAUSE') || get('F50_ERROR');
  const unsupportedProxyType = code === 'service_failed' && /^provider .+: node validation failed:/.test(backend)
    && /\bproxy \d+: unsupport(?:ed)? proxy type:/.test(safe);
  const cleanup = get('F50_CLEAN_ERROR');
  const cause = backend || cleanup || code;
  const labels = F50_DIAGNOSTIC_LABELS;
  let summary = labels[code] || labels[cause] || cause || lines.find(line => line.trim()) || fallback;
  if (/^F50_OPERATION_BUSY$/m.test(safe)) summary = '设备操作锁被上次未完成的操作占用；已自动尝试恢复未成功，请稍后重试或执行“恢复网络”。';
  if (/^F50_OPERATION_RECOVERY_BUSY$/m.test(safe)) summary = '设备任务记录锁被占用；请稍后重试，持续占用时执行“恢复网络”。';
  const downloadFailure = safe.match(/^ARCHIVE_DOWNLOAD_FAILED=(\d+)$/m);
  if (downloadFailure) {
    summary = '组件包下载失败：' + (F50_CURL_ERRORS[Number(downloadFailure[1])] || ('curl 退出码 ' + downloadFailure[1])) + '；已依次尝试全部下载源，详见下方日志。';
  }
  if (code === 'old_environment_cleanup_failed' && cleanup) summary += ' ' + (labels[cleanup] || cleanup);
  if (!downloadFailure && !code && /timeout|timed out|超时/i.test(safe)) summary = '操作失败：设备命令超时；请查看“状态与日志”。';
  if (/subscription URL must (?:be HTTPS without userinfo|use HTTP\(S\), no userinfo)|empty provider URL/i.test(cause)) summary = labels.invalid_subscription;
  else if (cause === 'original_config_invalid') {
    const detail = lines.find(line => /^F50_CONFIG_TEST_DETAIL=.*(?:level=["']?(?:error|fatal)|parse config|yaml:)/i.test(line)) || lines.find(line => line.startsWith('F50_CONFIG_TEST_DETAIL='));
    summary = '用户配置恢复后未通过核心校验' + (detail ? '：' + detail.slice('F50_CONFIG_TEST_DETAIL='.length).trim() : '；详见下方校验详情。');
  }
  else if (/CONFIG_TEST_FAILED|configuration is not a YAML mapping|yq parse failed|rules must be a list/i.test(cause)) summary = '配置校验未通过；请检查配置格式与策略引用。';
  else if (/policy|iptables|ip6tables|route|downstream|network|TUN|listener/i.test(cause) && code === 'activation_failed') summary = '网络接管规则应用失败：' + cause;
  else if (unsupportedProxyType) summary = labels.unsupported_proxy_type;
  else if (['activation_failed','service_failed','network_apply_failed'].includes(code) && backend) summary = '启动失败：' + backend;
  const serviceRc = (lines.filter(line => line.startsWith('START_SERVICE_RC=')).pop() || '').slice('START_SERVICE_RC='.length).trim();
  if (!backend && (serviceRc === '124' || serviceRc === '137')) summary = '启动失败：等待核心启动超时；请查看“状态与日志”。';
  const rollback = get('F50_ROLLBACK');
  if (rollback && !['restored', 'restored_stopped'].includes(rollback)) summary += '；回滚失败：' + rollback;
  else if (rollback === 'restored') summary += '；已恢复安装前状态。';
  const componentsInstalled = get('F50_INSTALL_COMPONENTS_OK') === '1';
  const transactionState = get('F50_INSTALL_TRANSACTION_STATE') || 'unknown';
  if (componentsInstalled && transactionState !== 'complete') {
    const installed = get('F50_INSTALL_STATUS') === 'installed_running'
      ? '组件已安装并启动' : '组件已安装，核心保持停止';
    const warning = lines.filter(line => /^F50_INSTALL_WARNING=(?!previous_components_retained$)/.test(line)).pop() || '';
    const reason = warning.slice('F50_INSTALL_WARNING='.length) || code || transactionState;
    summary = installed + '；事务收尾失败（' + reason + '），组件未回滚。';
  }
  const keyLines = lines.filter(line => /^(F50_(?:INSTALL_[A-Z_]+|CONFIG_STATE|BACKUP_LEFT|ERROR|START_(?:CODE|OK)|ROLLBACK|RECOVERY_[A-Z_]+)|KANO_INSTALL_OK|START_SERVICE_RC|START_STATE)=/.test(line));
  const details = safe.length <= 6000 ? safe : keyLines.slice(0, 12).join('\n').slice(0, 2500) + '\n[OUTPUT_TRUNCATED]\n' + safe.slice(-3500);
  return {code, summary: summary.slice(0, 280), details, serviceRc, rollback, componentsInstalled, transactionState,
    ...(unsupportedProxyType ? {unsupportedProxyType: true} : {}), ok: false};
}
function f50Error(content) { return f50Diagnostic(content).summary; }

// 反馈截图只使用固定文案、已知错误码和数值，原始设备输出留在“状态与日志”。
function f50InstallReport(diagnostic, phase) {
  const {details = '', componentsInstalled, rollback, serviceRc} = diagnostic;
  let code = Object.hasOwn(F50_DIAGNOSTIC_LABELS, diagnostic.code) ? diagnostic.code : '';
  const archiveError = [...details.matchAll(/^ARCHIVE_(?:DOWNLOAD_FAILED|VERIFY_FAILED)=(\d{1,3}|unzip_missing|zip)$/gm)].pop()?.[1];
  const curl = /^\d+$/.test(archiveError) ? archiveError : '';
  const space = details.match(/^F50_SPACE_KB=available:(\d+) required:(\d+)$/m);
  const http = details.match(/^HTTP (\d{3})$/m)?.[1];
  const busy = details.match(/^F50_OPERATION_(?:RECOVERY_)?BUSY$/m)?.[0];
  const cleanup = details.match(/^F50_CLEAN_ERROR=(ip6?tables_(?:missing|snapshot_failed|(?:nat|mangle|filter)_unreadable)|route_snapshot_failed|journal_restore_incomplete|network_rules_remain|process_table_unreadable|process_respawned|tun_ownership_unverified|owned_route_table_still_used_by_foreign_rule)$/m)?.[1];
  if (/^ARCHIVE_SPACE_LOW=/m.test(details)) code = 'data_space_low';
  if (archiveError === 'unzip_missing') code = 'unzip_missing';
  if (archiveError === 'zip') code = 'archive_list_failed';
  let stage = '执行安装', reason = F50_DIAGNOSTIC_LABELS[code]?.split('；')[0], action = '打开“状态与日志”查看最近一次安装详情，确认设备空闲后重试。';
  if (/^F50_ERROR=device_completion_unknown$/m.test(details)) {
    stage = '确认设备执行结果'; code = 'device_completion_unknown';
    reason = '页面没有收到执行回执，设备可能仍在安装。';
    action = '先重新连接 F50，查看“状态与日志”。确认任务已结束后再执行“恢复网络”。';
  } else if (/^F50_ERROR=gist_transaction_pending$/m.test(details)) {
    stage = '检查同步任务'; code = 'gist_transaction_pending';
    reason = '上次 Gist 同步尚未完成。'; action = '先在 Gist 加密同步中确认上次同步结果，完成恢复后再安装。';
  } else if (busy || code === 'installation_busy' || code === 'install_transaction_pending') {
    stage = '获取安装锁'; code = busy || code;
    reason = '设备上仍有任务或上次安装留下的操作锁。';
    action = '等待其他页面的任务结束。确认没有安装或更新在运行后，点“恢复网络”再重试。';
  } else if (code.startsWith('data_space_') || /No space left on device/i.test(details)) {
    stage = '检查存储空间';
    if (space) reason = '设备 /data 可用 ' + Math.floor(space[1]/1024) + ' MiB，本次安装需要 ' + Math.ceil(space[2]/1024) + ' MiB。';
    else if (/No space left on device/i.test(details)) { code = 'data_space_low'; reason = '设备写入文件时空间不足。'; }
    action = code === 'data_space_unknown' ? '检查 /data 是否正常挂载，确认管理页有读取权限。' : '清理设备上的无用文件，腾出足够空间后重试。无需删除订阅配置。';
  } else if (code === 'uploaded_package_cleanup_failed') {
    stage = '清理上次上传的组件包'; action = '确认其他安装已结束，检查 UFI 上传目录的写入权限后重试。';
  } else if (phase === '上传组件包' && !code) {
    stage = phase; code = http ? 'HTTP ' + http : 'upload_failed';
    reason = http === '413' ? '上传的组件包超过了服务端大小限制。' : http ? '设备拒绝了上传请求。' : '未收到有效的上传结果。';
    action = http === '413' ? '改用“在线安装/更新”。' : '重新连接 F50 管理页后再上传，或改用“在线安装/更新”。';
  } else if (phase === '检查本地组件包') {
    stage = phase; code = details.includes('不是 ZIP') ? 'invalid_zip' : 'file_unreadable';
    reason = code === 'invalid_zip' ? '所选文件不是有效的 ZIP 组件包。' : '浏览器无法读取所选文件。';
    action = '将完整组件包下载到本机，直接选择 ZIP 文件，不要解压。';
  } else if (/^(archive_|zip_|unzip_|unsafe_archive|invalid_package_root)/.test(code)) {
    stage = code === 'unzip_failed' ? '解压组件包' : '校验组件包';
    action = code === 'unzip_missing' ? '先在设备上恢复 unzip 工具，再重新安装。' : '重新下载完整 ZIP 包，用“导入组件包”安装，避免复用原缓存。';
  } else if (/^F50_ERROR=curl_executable_unavailable$/m.test(details) && !code) {
    stage = '准备下载组件包'; code = 'curl_executable_unavailable';
    reason = '设备上没有可用的 curl 下载工具。'; action = '在手机或电脑上下载完整 ZIP 包，再点“导入组件包”。';
  } else if (curl || (/^下载组件包|^下载并校验组件包/.test(phase) && !code)) {
    stage = '下载组件包'; code = curl ? 'curl ' + curl : 'download_failed';
    reason = curl ? (F50_CURL_ERRORS[curl] || '下载请求未完成') + '，未能获取完整组件包。' : '设备未能下载完整组件包。';
    action = '检查 F50 的' + (curl === '6' ? ' DNS 和联网状态' : '联网状态和系统时间') + '，也可以手动下载 ZIP 后点“导入组件包”。';
  } else if (cleanup || /^old_environment_|^process_|^network_rules_remain|^journal_restore/.test(code)) {
    stage = code === 'old_environment_cleanup_failed' ? '停止旧服务并恢复网络' : '检查旧运行环境';
    if (cleanup) {
      code = cleanup;
      reason = F50_DIAGNOSTIC_LABELS[cleanup]?.split('；')[0] || (cleanup.startsWith('ip') ? '无法读取设备防火墙规则。' : cleanup === 'tun_ownership_unverified' ? '无法确认 KanoTun 接口归属。' : '无法读取设备路由表。');
    }
    action = '检查管理页的 root 权限，执行“恢复网络”。确认旧服务停止后再安装。';
  } else if (componentsInstalled || code === 'finalization_failed') {
    stage = '安装收尾'; code = details.match(/^F50_INSTALL_WARNING=(lock_cleanup_failed|staging_cleanup_failed)$/m)?.[1] || code || 'finalization_failed';
    reason = code === 'lock_cleanup_failed' ? '安装锁未能删除。' : code === 'staging_cleanup_failed' ? '安装临时目录清理失败。' : '组件已写入，但收尾未完成。';
    action = '先在“状态与日志”确认核心状态。若仍提示任务占用，确认设备空闲后点“恢复网络”。';
  } else if (/^(controller_|core_|yaml_parser_|service_(script|protocol|patch)|missing_|panel_(candidate|postcheck)|unexpected_panel|template_|executable_)/.test(code)) {
    stage = code.startsWith('panel_') ? '校验面板文件' : code.startsWith('template_') ? '校验配置模板' : '检查组件和启动脚本';
    action = /executable|permission/.test(code) ? '确认设备为 ARM64 架构，且 /data 允许执行程序。' : '重新获取与插件配套的完整组件包，用“导入组件包”安装。';
  } else if (/^(invalid_config|invalid_subscription|config|secret_|panel_config|user_data_|preserve_|gist_)/.test(code)) {
    stage = '迁移和校验配置';
    action = code === 'invalid_subscription' ? '检查订阅地址，使用不含账号密码的 HTTP 或 HTTPS 链接。' : '备份现有配置，检查 YAML 格式及配置目录的读写权限后重试。';
  } else if (diagnostic.unsupportedProxyType) {
    stage = '启动并验证核心';
    reason = F50_DIAGNOSTIC_LABELS.unsupported_proxy_type;
    action = '请升级 Mihomo 核心，或使用包含兼容核心的组件包重试。';
  } else if (/^(network_apply|tun|service_failed|service_finalize|start_timeout|activation_)/.test(code)) {
    stage = code === 'network_apply_failed' ? '应用网络接管规则' : '启动并验证核心';
    const cause = details.match(/^F50_(?:INSTALL_CAUSE|ERROR)=(ip6?tables_apply_failed|policy_apply_failed|core_start_failed|curl_executable_unavailable)$/m)?.[1];
    if (cause) {
      code = cause;
      reason = cause.startsWith('ip') ? '无法写入 ' + cause.split('_')[0] + ' 防火墙规则。'
        : cause === 'core_start_failed' ? 'Mihomo 核心未能启动。' : cause === 'policy_apply_failed' ? '代理策略应用失败。' : '设备缺少可用的 curl 工具。';
    }
    action = '执行“恢复网络”，检查设备联网状态和端口占用，再重试安装。';
  } else if (/^(backup_|commit_|target_|stale_|stopped_|patch_merge)/.test(code)) {
    stage = '替换组件目录'; action = '保留原目录和备份，检查 /data 可用空间和写入权限后重试。';
  } else if (/^(stage_create|package_directory|lock_write)/.test(code)) {
    stage = '准备安装目录'; action = '检查设备 /data 的可用空间和写入权限。';
  } else if (['检查旧运行环境','检查缓存组件包','获取安装锁','解压、校验并安装组件','清理旧环境并安装组件'].includes(phase)) stage = phase;
  const state = componentsInstalled ? '组件已安装，未回滚' : rollback === 'restored' ? '已恢复安装前状态'
    : rollback === 'restored_stopped' ? '已回滚，核心已停止' : rollback ? '回滚未完成' : '';
  if (rollback && !['restored','restored_stopped'].includes(rollback)) action = '请保留备份，暂停重装。先到“状态与日志”检查回滚详情。';
  return {stage, reason:reason || '未收到明确的失败原因。', action, state,
    reference:(code || 'unknown') + (/^\d{1,3}$/.test(serviceRc) ? ' · 服务退出码 ' + serviceRc : '')};
}

// @f50-section:end diagnostic_block
function f50StartResult(response = {}, fallback = '') {
  const diagnostic=f50Diagnostic(response.content || fallback);
  const text=diagnostic.details, lines=text.split(/\r?\n/);
  const last=(name)=>{const value=lines.filter(line=>line.startsWith(name+'=')).pop();return value?value.slice(name.length+1):'';};
  const ok=response.success===true && last('F50_START_OK')==='1' && last('START_STATE')==='started_verified_process' && !/^F50_ERROR=/m.test(text);
  const panelFailed=last('F50_HEALTH_PANEL')==='failed';
  const coreStarted=last('START_STATE')==='started_verified_process';
  return {...response,ok,success:ok,code:last('F50_START_CODE') || diagnostic.code || (ok?'started':'start_result_unknown'),
    detail:text,content:text,panelFailed,coreStarted,finalized:ok,summary:ok ? (panelFailed?'核心已启动；Zashboard 面板暂不可用':'核心已启动；代理连通性未测试') : diagnostic.summary,
    serviceRc:diagnostic.serviceRc,transportOk:response.success===true};
}
