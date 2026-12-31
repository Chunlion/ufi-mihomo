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
  return {code, summary: summary.slice(0, 280), details, serviceRc, rollback, componentsInstalled, transactionState, ok: false};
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
// @part routing
  // KPR: dual-stack private routing; disabled until explicitly enabled.
// SPDX-License-Identifier: AGPL-3.0-or-later
// CIDR arithmetic uses bit strings so IPv6 never passes through a JS Number.
// @f50-section:start private_route_logic
function createPrivateRouteLogic() {
  'use strict';
  const PRIVATE = ['10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16', 'fc00::/7'];
  const META = 'x-kano-private-route';
  const own = (o, k) => Object.prototype.hasOwnProperty.call(o, k);
  const clone = (v) => JSON.parse(JSON.stringify(v));
  const equal = (a, b) => JSON.stringify(a) === JSON.stringify(b);
  function address(bits, family) {
    if (family === 4) return bits.match(/.{8}/g).map((b) => parseInt(b, 2)).join('.');
    const groups = bits.match(/.{16}/g).map((b) => parseInt(b, 2).toString(16));
    let best = -1, length = 1;
    for (let i = 0; i < 8;) {
      if (groups[i] !== '0') { i++; continue; }
      let j = i; while (j < 8 && groups[j] === '0') j++;
      if (j - i > length) { best = i; length = j - i; }
      i = j;
    }
    return best < 0 ? groups.join(':') : groups.slice(0, best).join(':') + '::' + groups.slice(best + length).join(':');
  }
  function cidr(value) {
    const text = String(value == null ? '' : value).trim();
    const parts = text.split('/');
    if (!parts[0] || parts.length > 2 || (parts.length === 2 && !/^(0|[1-9]\d{0,2})$/.test(parts[1]))) throw new Error('Invalid IP/CIDR: ' + text);
    let raw = parts[0], family = raw.includes(':') ? 6 : 4, bits;
    if (family === 4) {
      const octets = raw.split('.');
      if (octets.length !== 4 || octets.some((s) => !/^(0|[1-9]\d{0,2})$/.test(s) || Number(s) > 255)) throw new Error('Invalid IPv4: ' + text);
      bits = octets.map((s) => Number(s).toString(2).padStart(8, '0')).join('');
    } else {
      if (raw.includes('.')) {
        const pos = raw.lastIndexOf(':');
        const v4 = cidr(raw.slice(pos + 1));
        raw = raw.slice(0, pos + 1) + [v4.bits.slice(0, 16), v4.bits.slice(16)].map((b) => parseInt(b, 2).toString(16)).join(':');
      }
      if (!/^[0-9a-f:]+$/i.test(raw) || raw.split('::').length > 2) throw new Error('Invalid IPv6: ' + text);
      const halves = raw.split('::');
      const left = halves[0] ? halves[0].split(':') : [];
      const right = halves.length === 2 && halves[1] ? halves[1].split(':') : [];
      if ([...left, ...right].some((s) => !/^[0-9a-f]{1,4}$/i.test(s)) ||
          (halves.length === 1 ? left.length !== 8 : left.length + right.length >= 8)) throw new Error('Invalid IPv6: ' + text);
      bits = [...left, ...Array(8 - left.length - right.length).fill('0'), ...right]
        .map((s) => parseInt(s, 16).toString(2).padStart(16, '0')).join('');
    }
    const width = family === 4 ? 32 : 128;
    const prefix = parts.length === 2 ? Number(parts[1]) : width;
    if (prefix > width) throw new Error('Invalid prefix: ' + text);
    bits = bits.slice(0, prefix).padEnd(width, '0');
    return { family, prefix, bits, text: address(bits, family) + '/' + prefix };
  }
  const contains = (a, b) => a.family === b.family && a.prefix <= b.prefix && a.bits.slice(0, a.prefix) === b.bits.slice(0, a.prefix);
  const overlaps = (a, b) => contains(a, b) || contains(b, a);
  function compact(values) {
    const nets = values.map((v) => typeof v === 'string' ? cidr(v) : v)
      .sort((a, b) => a.family - b.family || a.prefix - b.prefix || a.bits.localeCompare(b.bits));
    const result = [];
    for (const n of nets) if (!result.some((p) => contains(p, n))) result.push(n);
    return result.sort((a, b) => a.family - b.family || a.bits.localeCompare(b.bits) || a.prefix - b.prefix).map((n) => n.text);
  }
  function subtractOne(base, cut) {
    if (!overlaps(base, cut)) return [base.text];
    if (contains(cut, base)) return [];
    return ['0', '1'].flatMap((bit) => {
      const bits = (base.bits.slice(0, base.prefix) + bit).padEnd(base.bits.length, '0');
      return subtractOne(cidr(address(bits, base.family) + '/' + (base.prefix + 1)), cut);
    });
  }
  function subtract(bases, exceptions) {
    let result = compact(bases);
    for (const target of exceptions.map(cidr)) {
      result = result.flatMap((base) => subtractOne(cidr(base), target));
      if (result.length > 4096) throw new Error('CIDR expansion exceeds 4096 entries');
    }
    return compact(result);
  }
  function normalize(input = {}) {
    const enabled = input.enabled === true || input.enabled === 'on';
    const raw = Array.isArray(input.cidrs) ? input.cidrs : String(input.cidrs || '').replace(/#[^\n]*/g, '').split(/[\s,;]+/);
    const values = raw.map((v) => String(v).trim()).filter(Boolean);
    if (values.length > 64) throw new Error('私网网段最多可配置 64 个');
    const cidrs = compact(values);
    for (const n of cidrs) if (!PRIVATE.some((p) => contains(cidr(p), cidr(n)))) {
      throw new Error('仅支持 IPv4 私网网段（RFC1918）或 IPv6 ULA 网段（fc00::/7）：' + n);
    }
    const policy = String(input.policy || '').trim();
    if (/[,\r\n\x00-\x1f\x7f]/.test(policy)) throw new Error('代理组名称包含不支持的字符');
    if (enabled && (!cidrs.length || !policy)) throw new Error('启用前请填写目标网段并选择代理出站');
    if (enabled && ['DIRECT', 'REJECT', 'REJECT-DROP', 'PASS', 'COMPATIBLE', 'GLOBAL'].includes(policy.toUpperCase())) throw new Error('不能选择内置策略：' + policy);
    return { enabled, cidrs, policy };
  }
  function fromOptions(o = {}) {
    return normalize({ enabled: o.private_route_enabled, cidrs: o.private_route_cidrs || '', policy: o.private_route_policy || '' });
  }
  function checkConnected(state, connected) {
    for (const t of state.cidrs.map(cidr)) for (const item of connected) {
      const local = cidr(typeof item === 'string' ? item : item.cidr);
      if (overlaps(t, local)) throw new Error('远端网段 ' + t.text + ' 与 F50 直连网段 ' + local.text + ' 重叠');
    }
  }
  function strip(config) {
    const out = clone(config), meta = out[META];
    if (!meta || ![1, 2].includes(meta.version)) return out;
    const rules = Array.isArray(out.rules) ? out.rules.slice() : [];
    const inserted = Array.isArray(meta.rules) ? meta.rules : [];
    if (inserted.every((r, i) => rules[i] === r)) rules.splice(0, inserted.length);
    else for (const r of inserted) { const i = rules.indexOf(r); if (i >= 0) rules.splice(i, 1); }
    if (rules.length || meta.rulesPresent !== false) out.rules = rules; else delete out.rules;
    for (const [key, saved] of Object.entries(meta.tun || {})) {
      if (!out.tun || !equal(out.tun[key], saved.applied)) continue;
      if (saved.present) out.tun[key] = clone(saved.before); else delete out.tun[key];
    }
    if (out.tun && !Object.keys(out.tun).length && meta.tunPresent === false) delete out.tun;
    delete out[META];
    return out;
  }
  function list(tun, key) {
    if (tun[key] == null) return [];
    if (!Array.isArray(tun[key]) || tun[key].some((v) => typeof v !== 'string')) throw new Error('tun.' + key + ' must be a string array');
    return tun[key];
  }
  function transform(out, state, mode, connected) {
    checkConnected(state, connected);
    if (String(out.mode || 'rule').toLowerCase() !== 'rule') throw new Error('私网定向代理仅在 Mihomo 规则模式下可用');
    if (state.cidrs.some((n) => cidr(n).family === 6) && out.ipv6 !== true) throw new Error('目标网段包含 IPv6；请先启用 IPv6 接管');
    const groups = out['proxy-groups'] || [], proxies = out.proxies || [];
    const target = [...groups, ...proxies].find((p) => p && p.name === state.policy);
    if (!target) throw new Error('配置中不存在该出站：' + state.policy);
    if (['direct', 'reject', 'reject-drop', 'pass'].includes(String(target.type || '').toLowerCase())) throw new Error('所选出站不是代理类型');
    const meta = { version: 2, mode, cidrs: state.cidrs, policy: state.policy, rules: [], tun: {}, rulesPresent: own(out, 'rules'), tunPresent: own(out, 'tun') };
    const rule = (n, policy) => (cidr(n).family === 4 ? 'IP-CIDR,' : 'IP-CIDR6,') + n + ',' + policy + ',no-resolve';
    meta.rules = [...state.cidrs.map((n) => rule(n, state.policy)), ...PRIVATE.filter((n) => !state.cidrs.includes(n)).map((n) => rule(n, 'DIRECT'))];
    out.rules = [...meta.rules, ...(out.rules || [])];
    if (mode === 'tun') {
      if (out.tun != null && (typeof out.tun !== 'object' || Array.isArray(out.tun))) throw new Error('tun must be an object');
      const tun = out.tun || (out.tun = {});
      const set = (key, value) => {
        meta.tun[key] = { present: own(tun, key), ...(own(tun, key) ? { before: clone(tun[key]) } : {}), applied: clone(value) };
        tun[key] = value;
      };
      const excluded = [...PRIVATE, ...list(tun, 'route-exclude-address'),
        ...list(tun, 'inet4-route-exclude-address'), ...list(tun, 'inet6-route-exclude-address')];
      set('route-exclude-address', subtract(excluded, state.cidrs));
      for (const key of ['inet4-route-exclude-address', 'inet6-route-exclude-address']) if (own(tun, key)) set(key, []);
      const included = [...list(tun, 'route-address'), ...list(tun, 'inet4-route-address'), ...list(tun, 'inet6-route-address')];
      if (included.length) {
        set('route-address', compact([...included, ...state.cidrs]));
        for (const key of ['inet4-route-address', 'inet6-route-address']) if (own(tun, key)) set(key, []);
      }
      set('dns-hijack', []);
    }
    out[META] = meta;
    return out;
  }
  const mergePlain = (base, delta) => {
    return { ...clone(base || {}), ...clone(delta || {}) };
  };
  // dns/tun 按子键合并：受控子键取 profile，其余保留用户值；用户未写的键仍由 profile 补齐。
  function mergeDnsValue(profileDns, userDns) {
    if (!userDns || typeof userDns !== 'object' || Array.isArray(userDns)) return clone(profileDns);
    const merged = mergePlain(profileDns, userDns);
    for (const key of CONTROLLED_DNS_KEYS) merged[key] = clone(profileDns[key]);
    return merged;
  }
  function normalizeTunMtu(tun) {
    if (!own(tun, 'mtu')) return;
    const mtu = Number(tun.mtu);
    if (!Number.isInteger(mtu) || mtu < 1280 || mtu > 65535) throw new Error('tun.mtu 需为 1280~65535 的整数');
    tun.mtu = mtu;
  }
  function mergeTunValue(profileTun, userTun) {
    if (!userTun || typeof userTun !== 'object' || Array.isArray(userTun)) return clone(profileTun);
    const merged = mergePlain(profileTun, userTun);
    for (const key of CONTROLLED_TUN_KEYS) {
      if (own(profileTun, key)) merged[key] = clone(profileTun[key]);
      else delete merged[key];
    }
    normalizeTunMtu(merged);
    return merged;
  }
  // 用户只写了一个端口时，插件补齐的另外两个默认监听器若撞车就关掉，并记入 overridden 让面板可见。
  // 判断基准取 profile 默认值而不是当前值：上一轮已经写成 0 的键要能继续得到同一条记录，否则整形不幂等。
  function checkLocalPorts(out, profile, source, overridden) {
    const keys = ['port', 'socks-port', 'mixed-port'];
    for (const key of keys) {
      if (own(source, key) && Number(source[key]) !== 0) continue;
      const clash = keys.some(other => other !== key && own(source, other)
        && Number(source[other]) > 0 && Number(source[other]) === Number(profile[key]));
      if (!clash) continue;
      out[key] = 0;
      overridden.push(key + ' 与已指定的监听端口冲突，已关闭');
    }
    const ports = keys
      .map((key) => Number(out[key])).filter((port) => Number.isInteger(port) && port > 0);
    const reserved = new Set([
      Number(profile['tproxy-port']) || 0,
      Number(String((profile.dns || {}).listen || '').split(':').pop()) || 0,
      Number(String(profile['external-controller'] || '').split(':').pop()) || 0,
    ].filter(Boolean));
    if (new Set(ports).size !== ports.length) throw new Error('port、socks-port、mixed-port 不能重复');
    for (const port of ports) {
      if (reserved.has(port)) throw new Error('本地代理端口与受管端口冲突：' + port);
    }
  }

  function runtime(config, options = {}, connected = [], preserveConfig = false, feature = fromOptions(options)) {
  const source = strip(config);
  for (const key of ['dns', 'tun', 'sniffer', 'profile']) {
    if (source[key] != null && !f50IsPlainObject(source[key])) throw new Error(key + ' must be a mapping');
  }
  const mode = options.traffic_mode || 'tproxy';
  if (!['tproxy', 'tun', 'off'].includes(mode)) throw new Error('Invalid traffic mode');
  const profile = F50_FIXED_PROFILES[mode + (options.ipv6 === 'on' ? '6' : '4')];
    const out = clone(preserveConfig ? source : profile);
    // 被强制纠正的用户设置，供界面提示；Mihomo 忽略 x- 前缀键。
    const overridden = [];
    if (preserveConfig) {
      for (const key of F50_ORIGINAL_MANAGED_KEYS) out[key] = clone(profile[key]);
      out.dns = clone(source.dns || profile.dns);
      out.tun = mergePlain(profile.tun, source.tun);
      if (!f50IsPlainObject(out.dns) || !f50IsPlainObject(out.tun)) throw new Error('dns and tun must be mappings');
      for (const key of F50_ORIGINAL_DNS_KEYS) out.dns[key] = clone(profile.dns[key]);
      for (const key of CONTROLLED_TUN_KEYS) {
        if (own(profile.tun, key)) out.tun[key] = clone(profile.tun[key]);
        else delete out.tun[key];
      }
      normalizeTunMtu(out.tun);
      for (const key of F50_FORBIDDEN_TOP_KEYS) delete out[key];
    } else {
      // 固定 profile 打底，用户显式写入的非受控键全部保留；
      // 缺失的键仍由 profile 补齐，因此默认行为与之前一致。
      for (const key of Object.keys(source)) {
        if (key === META) continue;
        if (key === 'dns') { out.dns = mergeDnsValue(out.dns, source.dns); continue; }
        if (key === 'tun') { out.tun = mergeTunValue(out.tun, source.tun); continue; }
        if (key === 'sniffer' || key === 'profile') { out[key] = source[key] === null ? null : mergePlain(out[key], source[key]); continue; }
        if (CONTROLLED_TOP_KEYS.includes(key) || F50_FORBIDDEN_TOP_KEYS.includes(key)) continue;
        Object.defineProperty(out, key, { value: clone(source[key]), enumerable: true, writable: true, configurable: true });
      }
      checkLocalPorts(out, profile, source, overridden);
    }
  if (mode === 'tun') out.tun.stack = f50TunStack(options);
  // IPv6 关闭时不能保留 TUN 的 v6 地址：preserve 模式下它与"用户手填"无法区分，
  // 但值可能来自上一轮 tun6 由固定 profile 写入，留着会和已撤销的 ip6tables 接管不一致。
  if (mode === 'tun' && options.ipv6 !== 'on' && f50IsPlainObject(out.tun) && own(out.tun, 'inet6-address')) {
    delete out.tun['inet6-address'];
    overridden.push('tun.inet6-address（IPv6 已关闭）');
  }
  if (out.proxies != null && !Array.isArray(out.proxies)) throw new Error('proxies must be a list');
  if (!own(out,'proxies')) out.proxies = [];
  if (out['proxy-groups'] != null && !Array.isArray(out['proxy-groups'])) throw new Error('proxy-groups must be a list');
  if (!own(out,'proxy-groups')) out['proxy-groups'] = [];
  if (out.rules != null && !Array.isArray(out.rules)) throw new Error('rules must be a list');
  if (!own(out,'rules')) out.rules = ['MATCH,DIRECT'];
  for (const key of ['proxies','proxy-groups']) for(const node of out[key] || []) {
    if(node && typeof node==='object'){delete node['interface-name'];delete node['routing-mark'];}
  }
  for(const key of ['proxy-providers','rule-providers']) for(const provider of Object.values(out[key]||{})) {
    if(provider && typeof provider==='object'){
      if(provider.override){delete provider.override['interface-name'];delete provider.override['routing-mark'];}
      if(!preserveConfig && key==='rule-providers' && provider.type==='http' && !String(provider.proxy ?? '').trim())provider.proxy='DIRECT';
    }
  }
  for (const name of ['cn_domain', 'private_domain', 'add_direct_domain']) {
    if (!preserveConfig && out['rule-providers']?.[name]?.behavior === 'domain') {
      out.dns['nameserver-policy'] = out.dns['nameserver-policy'] || {};
      // 用户自建的同名策略优先，这里只补缺失项。
      if (!own(out.dns['nameserver-policy'], 'rule-set:' + name)) {
        out.dns['nameserver-policy']['rule-set:' + name] = ['https://dns.alidns.com/dns-query', 'https://doh.pub/dns-query'];
      }
    }
  }
  out['x-f50-profile'] = F50_COMPAT_VERSION;
  for (const key of CONTROLLED_TOP_KEYS) {
    if (own(source, key) && !equal(source[key], out[key])) overridden.push(key);
  }
  for (const key of CONTROLLED_DNS_KEYS) {
    if (own(source.dns || {}, key) && !equal(source.dns[key], out.dns[key])) overridden.push('dns.' + key);
  }
  for (const key of CONTROLLED_TUN_KEYS) {
    if (own(source.tun || {}, key) && !equal(source.tun[key], (out.tun || {})[key])) overridden.push('tun.' + key);
  }
  for (const key of F50_FORBIDDEN_TOP_KEYS) {
    if (own(source, key)) overridden.push(key);
  }
  if (overridden.length) out['x-f50-overridden'] = overridden;
  // 没有纠正项时必须清掉旧标记，否则上一轮的值会一直留在配置里让面板误报。
  else if (own(out, 'x-f50-overridden')) delete out['x-f50-overridden'];
  // Kernel routing belongs to clashctl; TUN still needs its matching route exclusions.
  if (!feature.enabled || mode === 'off') return out;
  return transform(out, feature, mode, connected);
}
  function resolveSelection(proxies, name) {
    const visited = new Set();
    let current = name;
    while (true) {
      if (visited.has(current)) throw new Error('Proxy group cycle: ' + current);
      visited.add(current);
      if (['DIRECT', 'REJECT', 'REJECT-DROP', 'PASS', 'COMPATIBLE'].includes(String(current).toUpperCase())) throw new Error('代理组当前指向 ' + current);
      const value = proxies[current];
      if (!value) throw new Error('核心未加载该出站：' + current);
      if (value.now) { current = value.now; continue; }
      if (['direct', 'reject', 'reject-drop', 'pass', 'compatible'].includes(String(value.type || '').toLowerCase())) throw new Error('所选出站为直连或拒绝类型，无法用于代理');
      if (Array.isArray(value.all) || /^(selector|select|urltest|fallback|loadbalance|relay)$/i.test(String(value.type || '').replace(/[-_]/g, ''))) throw new Error('请选择固定节点，或选择可确认当前出站的手动选择组');
      return current;
    }
  }
  return { PRIVATE, META, cidr, address, compact, contains, overlaps, subtract, normalize, fromOptions, checkConnected, strip, transform, runtime, resolveSelection };
}
// SPDX-License-Identifier: AGPL-3.0-or-later


// @f50-section:end private_route_logic
// SPDX-License-Identifier: AGPL-3.0-or-later
// Embedded inside the original plugin closure; no new runtime dependency.
const KPR = createPrivateRouteLogic();

function readF50TproxyPortCmd() { return `printf \"tproxy_port=${F50_PORTS.tproxy}\\ndns_port=${F50_PORTS.dns}\\n\"`; }

async function kprReadOptions() {
  const result = await runShellWithRoot('if [ -f ' + shellQuote(CLASH_POLICY_OPTIONS_FILE) + ' ]; then cat ' + shellQuote(CLASH_POLICY_OPTIONS_FILE) + ' || exit 1; fi\n' + readF50TproxyPortCmd(), 10000);
  if (!result.success) {
    if (/^F50_OPERATION_(?:BUSY|RECOVERY_BUSY)$/m.test(String(result.content || ''))) {
      throw new Error('设备正忙：已有其他页面或操作正在占用设备锁，请稍后重试；配置未修改');
    }
    throw new Error('无法读取网络设置；配置未修改');
  }
  return parsePolicyOptionsText(String(result.content || ''));
}

// @f50-section:start kpr_read_connected
async function kprReadConnected(config = {}, options = {}) {
  const v6 = options.ipv6 === 'on';
  const result = await runShellWithRoot('ip -o -4 addr show' + (v6 ? ' && ip -o -6 addr show' : ''), 10000);
  if (!result.success) throw new Error('无法检查 F50 直连网段；配置未修改');
  const tun = String(config.tun && config.tun.device || 'KanoTun');
  const addresses = String(result.content || '').split('\n').map((line) => {
    const match = line.match(/^\s*\d+:\s+(\S+)\s+inet6?\s+(\S+)/);
    return match ? { iface: match[1].split('@')[0], cidr: match[2] } : null;
  }).filter((item) => item && item.iface !== tun && !/^(Mihomo|Meta|utun\d*|tun\d*)$/i.test(item.iface));
  if (!addresses.length) throw new Error('未读取到网络接口');
  if (options.traffic_mode === 'tun' && v6) {
    const tunV6 = Array.isArray(config.tun && config.tun['inet6-address']) && config.tun['inet6-address'].length
      ? config.tun['inet6-address']
      : (F50_FIXED_PROFILES.tun6?.tun?.['inet6-address'] || []);
    for (const cidr of tunV6) if (typeof cidr === 'string' && cidr.trim()) addresses.push({ iface: tun, cidr: cidr.trim() });
  }
  return addresses;
}

// @f50-section:end kpr_read_connected
// @f50-section:start kpr_shape
async function kprShapeRuntimeConfig(value, options = null, configSource = null) {
  options = options || await kprReadOptions();
  const stack = await verifyF50TunStack(options);
  const preserveConfig = (configSource === null ? await readConfigSource() : configSource) === 'subscription_original';
  if (!(await ensureOriginalSubscriptionService())) throw new Error('配置处理组件更新失败；配置未修改');
  const feature = KPR.fromOptions(options);
  const connected = feature.enabled && options.traffic_mode !== 'off' ? await kprReadConnected(value, options) : [];
  return KPR.runtime(value, options.traffic_mode === 'tun' ? { ...options, tun_stack: stack } : options, connected, preserveConfig, feature);
}

async function writeYamlObjectAtomic(yamlPath, objectValue, options = {}) {
  try {
    const value = yamlPath === CLASH_CONFIG ? await kprShapeRuntimeConfig(objectValue, options.runtimeOptions, options.configSource ?? null) : objectValue;
    return await kprBaseWriteYamlObjectAtomic(yamlPath, value, options);
  } catch (error) {
    return { ok: false, content: String(error && error.message || error), shell: null };
  }
}

// @f50-section:end kpr_shape
async function kprVerifySelection(options) {
  const feature = KPR.fromOptions(options);
  if (!feature.enabled || options.traffic_mode === 'off') return '';
  const live = await callMihomoApi('/configs', 'GET', null, null, 5);
  if (!live.success || String(JSON.parse(live.responseText || '{}').mode).toLowerCase() !== 'rule') throw new Error('私网定向代理要求核心实际运行在规则模式');
  const response = await callMihomoApi('/proxies', 'GET', null, null, 8);
    if (!response.success) throw new Error('无法读取代理组的实际出站');
  const payload = JSON.parse(response.responseText || '{}');
  return KPR.resolveSelection(payload.proxies || {}, feature.policy);
}

// 影响 config.yaml 与接管规则的字段；新增 options 字段必须在这里登记，
// 否则改了设置不会触发配置重建，表现为「设置不生效」。
const NETWORK_RUNTIME_FIELDS = ['traffic_mode', 'transparent', 'ipv6', 'tun_stack', 'dns_hijack', 'dns_port', 'private_route_enabled', 'private_route_cidrs', 'private_route_policy', 'tproxy_port'];
const NETWORK_EXTRA_FIELDS = ['quic_block', 'proxy_group'];
const NETWORK_LIST_FIELDS = ['deviceBypass', 'directDomain', 'directIp', 'proxyDomain', 'rejectDomain'];

function networkStateKey(state, { runtimeOnly = false } = {}) {
  const options = state.options || {};
  const keys = runtimeOnly ? NETWORK_RUNTIME_FIELDS : [...NETWORK_RUNTIME_FIELDS, ...NETWORK_EXTRA_FIELDS];
  const values = keys.map((key) => String(options[key] == null ? (key === 'tun_stack' ? 'auto' : '') : options[key]).trim());
  if (!runtimeOnly) for (const key of NETWORK_LIST_FIELDS) values.push(String(state[key] || '').trim());
  return JSON.stringify(values);
}

// @f50-section:start ipv6_state
async function normalizeIpv6DnsCapability(state) {
  if (!state?.options || state.options.traffic_mode === 'off' || state.options.ipv6 !== 'on' || state.options.dns_hijack !== 'on') return false;
  const probe = await runShellWithRoot(buildF50NatProbe(), 7000);
  if (!probe?.success || !/^F50_IPV6_NAT=0$/m.test(String(probe.content || ''))) return false;
  createToast('当前内核不支持 IPv6 NAT；已保留 IPv4 DNS 劫持，IPv6 接管仍保持开启。', 'yellow', 10000);
  return true;
}
async function verifyF50TunStack(options) {
  const stack = f50TunStack(options);
  const automatic = !options.tun_stack || options.tun_stack === 'auto';
  if (options.traffic_mode !== 'tun' || (!automatic && stack !== 'mips')) return stack;
  // 探针结果与内核版本强相关，不做跨调用缓存：换了内核后旧结果会让 stack 判断失真。
  const result = await runShellWithRoot(buildF50Tun6CompatFunctions() + '\nf50_check_mips_version', 5000);
  if (!result?.success) throw new Error('无法检查 Mihomo 版本；配置未修改。');
  if (/^F50_MIPS_VERSION_OK=1$/m.test(String(result.content || ''))) return 'mips';
  if (!/^F50_ERROR=mips_requires_mihomo_/m.test(String(result.content || ''))) throw new Error('无法检查 Mihomo 版本；配置未修改。');
  if (automatic) return stack;
  throw new Error(`mips 协议栈需要 Mihomo v${F50_MIPS_MIN_VERSION} 或以上；当前内核版本未通过检查。`);
}

// @f50-section:end ipv6_state
const policyTransactionFiles = () => [
  CLASH_DEVICE_BYPASS_FILE,
  CLASH_IPV6_BYPASS_SUFFIXES_FILE,
  CLASH_MAC_BYPASS_FILE,
  BOOT_FILE,
  CLASH_DIRECT_DOMAIN_FILE,
  CLASH_DIRECT_IP_FILE,
  CLASH_PROXY_DOMAIN_FILE,
  CLASH_REJECT_DOMAIN_FILE,
  CLASH_SAFE_DIRECT_DOMAIN_FILE,
  CLASH_SAFE_DIRECT_IP_FILE,
  CLASH_SAFE_PROXY_DOMAIN_FILE,
  CLASH_SAFE_REJECT_DOMAIN_FILE,
  CLASH_POLICY_OPTIONS_FILE,
  CLASH_SUB_RULE_MODE_FILE,
];

// @f50-section:start ipv6_preference
function syncConfigIpv6Preference(config, options = {}, { force = false } = {}) {
  if (!config || typeof config !== 'object' || Array.isArray(config)) return config;
  const wantIpv6 = options.ipv6 === 'on';
  if (force) {
    config.ipv6 = wantIpv6;
    if (config.dns == null || f50IsPlainObject(config.dns)) {
      config.dns = config.dns || {};
      config.dns.ipv6 = wantIpv6;
      const dns4 = ['223.5.5.5', '119.29.29.29'];
      const dns6 = ['2400:3200::1', '2402:4e00::'];
      const cur = Array.isArray(config.dns['default-nameserver']) ? config.dns['default-nameserver'] : null;
      if (wantIpv6 && cur && cur.length === 2 && cur[0] === dns4[0] && cur[1] === dns4[1]) {
        config.dns['default-nameserver'] = [...dns4, ...dns6];
      } else if (!wantIpv6 && cur && cur.length === 4 && cur[0] === dns4[0] && cur[1] === dns4[1] && cur[2] === dns6[0] && cur[3] === dns6[1]) {
        config.dns['default-nameserver'] = [...dns4];
      }
    }
  }
  if (options.traffic_mode === 'tun' && wantIpv6 && f50IsPlainObject(config.tun)) {
    if (!Array.isArray(config.tun['inet6-address']) || !config.tun['inet6-address'].length) {
      delete config.tun['inet6-address'];
    }
  }
  return config;
}

// @f50-section:end ipv6_preference
// @f50-section:start kpr_save_network
async function kprSaveNetworkState(previous, next) {
  let backup = '', policySnapshot = '', snapshotCommitted = false, snapshotRestored = false, saved = false, restartAttempted = false, wasRunning = false, configChanged = false;
  const applyNetwork = () => configChanged
    ? restartClashOk({ skipCheck: true })
    : reapplyPolicyRulesSilent({ ensureScript: false });
  try {
    operationStage('检查模式和网络设置', 0, 4);
    next = { ...next, options: { ...next.options } };
    const feature = KPR.fromOptions(next.options);
    next.options.private_route_enabled = feature.enabled ? 'on' : 'off';
    next.options.private_route_cidrs = feature.cidrs.join(' ');
    next.options.private_route_policy = feature.policy;
    next.options.transparent = next.options.traffic_mode === 'tproxy' ? 'on' : 'off';
    await normalizeIpv6DnsCapability(next);
    if (networkStateKey(previous) === networkStateKey(next)) {
      operationFinish(true, '网络设置未变更');
      if (activeCriticalOperation) activeCriticalOperation.finalToast = ['网络设置未变更', 'green'];
      else createToast('网络设置未变更', 'green');
      return true;
    }
    configChanged = networkStateKey(previous, { runtimeOnly: true }) !== networkStateKey(next, { runtimeOnly: true });
    const devices = normalizeDeviceBypassText(next.deviceBypass || '');
    if (devices.invalid.length) throw new Error('直连设备列表格式错误：' + devices.invalid.join('; '));
    // Preserve the list; PolicyTools disables its effect outside TProxy.
    next.deviceBypass = devices.text;
    const source = await readYamlObject(CLASH_CONFIG, 'config.yaml');
    if (!source.ok) throw new Error(source.message || '无法读取运行配置（config.yaml）');
    const sourceOrigin = typeof readConfigSource === 'function' ? await readConfigSource().catch(() => '') : '';
    const ipv6Toggled = (previous?.options?.ipv6 === 'on') !== (next.options.ipv6 === 'on');
    const configInput = syncConfigIpv6Preference(cloneJsonValue(source.value), next.options, {
      force: ipv6Toggled || (!['uploaded_config', 'subscription_original'].includes(sourceOrigin)),
    });
    const prepared = await kprShapeRuntimeConfig(configInput, next.options);
    wasRunning = !!(await getCorePid());
    if (wasRunning) await kprVerifySelection(next.options);
    if (configChanged) {
      backup = await createConfigRollbackPoint('network');
      if (!backup) throw new Error('无法创建 config.yaml 回滚点；操作已中止');
    }
    policySnapshot = `/data/kano_network_save_${Date.now()}_${createRandomString(6)}`;
    const snapshot = await runShellWithRoot(`set -e
umask 077
for old_tx in /data/kano_network_save_*; do
  [ -d "$old_tx" ] && [ ! -L "$old_tx" ] && [ -f "$old_tx/committed" ] && rm -rf "$old_tx" 2>/dev/null || true
done
TX=${shellQuote(policySnapshot)}
mkdir "$TX"
${fileSnapshotHelpersCmd(policyTransactionFiles())}
echo NETWORK_SNAPSHOT_READY`, 20000);
    if (!snapshot.success || !/^NETWORK_SNAPSHOT_READY$/m.test(String(snapshot.content || ''))) throw new Error('网络设置快照创建失败；新设置未保存');
    operationStage('写入设置与运行配置', 1, 4);
    saved = true;
    if (!(await kprBaseSavePolicyState(next, devices))) throw new Error('网络设置未保存');
    if (configChanged) {
      const written = await kprBaseWriteYamlObjectAtomic(CLASH_CONFIG, prepared, { label: 'config.yaml', backup: false });
      if (!written.ok) throw new Error(written.content || 'config.yaml 写入失败');
    }
    if (wasRunning) {
      operationStage('同步内核模式与接管规则', 2, 4);
      restartAttempted = true;
      if (!(await applyNetwork())) throw new Error('新设置未通过运行检查');
      await kprVerifySelection(next.options);
    }
    operationStage('确认模式已生效', 3, 4);
    const committed = await runShellWithRoot('touch ' + shellQuote(policySnapshot + '/committed'), 5000);
    if (!committed.success) throw new Error('无法确认网络设置已提交');
    invalidateStatusSnapshot();
    snapshotCommitted = true;
    Object.assign(previous, JSON.parse(JSON.stringify(next)));
    if (wasRunning) {
      try { await refreshDashboardAfterModeChange(); } catch (_) {}
    }
    if (next.options.traffic_mode === 'tun' && devices.text.trim()) createToast('TUN 模式已暂停直连设备生效，名单保留；切回 TProxy 后自动恢复', 'yellow', 8000);
    const message = wasRunning ? '网络设置已保存并应用' : '网络设置已保存；核心保持停止';
    operationFinish(true, message);
    const successToast = [message, 'green', 8000];
    if (activeCriticalOperation) activeCriticalOperation.finalToast = successToast;
    else createToast(...successToast);
    return true;
  } catch (error) {
    if (error.name === 'OperationCancelled' || activeCriticalOperation?.token.cancelled) return false;
    operationStage('应用失败，正在恢复原设置');
    let recovered = !saved;
    if (saved) {
      let restoredSettings = false, restoredConfig = !backup;
      try {
        const rollback = await runShellWithRoot(`set -e
TX=${shellQuote(policySnapshot)}
${fileSnapshotHelpersCmd(policyTransactionFiles(), 'restore')}
echo NETWORK_SETTINGS_RESTORED`, 20000);
        restoredSettings = !!rollback.success && /^NETWORK_SETTINGS_RESTORED$/m.test(String(rollback.content || ''));
      } catch (_) {}
      try { if (backup) restoredConfig = await restoreConfigRollbackPoint(backup, '网络设置', { showToast: false }); } catch (_) {}
      recovered = restoredSettings && restoredConfig;
      if (recovered && wasRunning && restartAttempted) {
        try { recovered = await applyNetwork(); } catch (_) { recovered = false; }
      }
      if (recovered) {
        snapshotRestored = true;
        await runShellWithRoot('touch ' + shellQuote(policySnapshot + '/committed'), 5000).catch(() => {});
      } else {
        try { await networkRescue({ showOutput: false }); } catch (_) {}
      }
    }
    operationFinish(false, recovered ? '应用失败，已恢复原设置' : '应用失败，且回滚未完成');
    createToast(safeTextToHtml(error.message || String(error)) + '<br>' +
      (recovered ? (saved ? '已恢复原设置与配置' : '新设置未应用') : '回滚失败；已尝试停止核心并清理规则，详见“状态与日志”'), recovered ? 'yellow' : 'red', 14000);
    return false;
  } finally {
    if (policySnapshot && (snapshotCommitted || snapshotRestored || !saved) && !(activeCriticalOperation && activeCriticalOperation.token.cancelled)) {
      try {
        const cleaned = await runShellWithRoot('rm -rf ' + shellQuote(policySnapshot), 10000);
        if (!cleaned.success) createToast('网络设置临时快照清理失败（不影响已保存的设置）：' + escapeHtml(policySnapshot), 'yellow', 10000);
      } catch (_) {}
    }
  }
}
// @part subscription-mode
  function validateSubscriptionMode(sources, mode) {
    if (normalizeSubRuleModeValue(mode) !== SUB_RULE_MODE_TEMPLATE) {
      throw new Error('订阅原配置模式已停用；请迁移到本地模板，原配置不会自动覆盖');
    }
    const stored = normalizeStoredSubSourceList(sources);
    return { stored, enabled: enabledSubSources(stored) };
  }



// @f50-section:end kpr_save_network
// @part paths
  let refreshDashboardAfterModeChange = null;
  let refreshBootButtonState = null;



  // ===== Constants =====
  const CLASH_DIR = '/data/clash';
  const CLASH_SERVICE = `${CLASH_DIR}/Scripts/Clash.Service`;
  const CLASH_PROXY_DIR = `${CLASH_DIR}/Proxy`;
  const CLASH_CONFIG = `${CLASH_PROXY_DIR}/config.yaml`;
  const CLASH_SUB_URLS = `${CLASH_PROXY_DIR}/subscription_urls.txt`;
  const CLASH_TEMPLATE = `${CLASH_DIR}/Tools/template.yaml`;
  const CLASH_TEMPLATE_BASE = `${CLASH_DIR}/Tools/template.base.yaml`;
  const CLASH_OVERRIDE_JS = `${CLASH_DIR}/Tools/override.js`;
  const CLASH_RULE_OVERRIDE_JSON = `${CLASH_DIR}/Tools/rule_override.json`;
  const CLASH_RULE_OVERRIDE_APPLIED_JSON = `${CLASH_DIR}/Tools/rule_override_applied.json`;
  const CLASH_CORE = `${CLASH_PROXY_DIR}/Clash.Core`;
  const CLASH_MAC_BYPASS_FILE = `${CLASH_PROXY_DIR}/mac_bypass.txt`;
  const CLASH_MAC_BYPASS_SCRIPT = `${CLASH_DIR}/Scripts/Clash.MacBypass`;
  const CLASH_POLICY_DIR = `${CLASH_DIR}/Policy`;
  const CLASH_POLICY_SCRIPT = `${CLASH_DIR}/Scripts/Clash.PolicyTools`;
  const CLASH_DEVICE_BYPASS_FILE = `${CLASH_POLICY_DIR}/device_bypass.txt`;
  const CLASH_IPV6_BYPASS_SUFFIXES_FILE = `${CLASH_POLICY_DIR}/ipv6_bypass_suffixes.txt`;
  const CLASH_IPV6_SNAT_MAPPINGS_FILE = `${CLASH_POLICY_DIR}/ipv6_snat_mappings.txt`;
  const CLASH_DEVICE_NOTES_FILE = `${CLASH_DIR}/Tools/device_notes.json`;
  const CLASH_DIRECT_DOMAIN_FILE = `${CLASH_POLICY_DIR}/direct_domain.list`;
  const CLASH_DIRECT_IP_FILE = `${CLASH_POLICY_DIR}/direct_ip.list`;
  const CLASH_PROXY_DOMAIN_FILE = `${CLASH_POLICY_DIR}/proxy_domain.list`;
  const CLASH_REJECT_DOMAIN_FILE = `${CLASH_POLICY_DIR}/reject_domain.list`;
  const CLASH_POLICY_OPTIONS_FILE = `${CLASH_POLICY_DIR}/options.conf`;
  const CLASH_SUB_RULE_MODE_FILE = `${CLASH_DIR}/Tools/sub_rule_mode.conf`;
  const CLASH_SUB_USER_AGENT_FILE = `${CLASH_DIR}/Tools/sub_user_agent.conf`;
  const CLASH_CONFIG_SOURCE_FILE = `${CLASH_DIR}/Tools/config_source.conf`;
  const KANO_SUBSCRIPTION_RAW = '/data/kano_subscription_config.raw';
  const KANO_SUBSCRIPTION_YAML = '/data/kano_subscription_config.yaml';
  const KANO_SUBSCRIPTION_MODE_CHECK = '/data/kano_subscription_mode_check.out';
  const CLASH_SAFE_POLICY_DIR = `${CLASH_PROXY_DIR}/Policy`;
  const CLASH_SAFE_DIRECT_DOMAIN_FILE = `${CLASH_SAFE_POLICY_DIR}/direct_domain.list`;
  const CLASH_SAFE_DIRECT_IP_FILE = `${CLASH_SAFE_POLICY_DIR}/direct_ip.list`;
  const CLASH_SAFE_PROXY_DOMAIN_FILE = `${CLASH_SAFE_POLICY_DIR}/proxy_domain.list`;
  const CLASH_SAFE_REJECT_DOMAIN_FILE = `${CLASH_SAFE_POLICY_DIR}/reject_domain.list`;
  const KANO_TEMPLATE_WRITE_CHECK = '/data/kano_template_write_check.out';
  const KANO_TEMPLATE_FLOW_DEBUG = '/data/kano_template_flow_debug.out';
  const BOOT_FILE = '/sdcard/ufi_tools_boot.sh';
  const F50_FILES_DIR = '/data/data/com.minikano.f50_sms/files';
  const KANO_INSTALL_TOOLBOX_BIN = '/data/kano_tproxy_tools/bin';
  const LOG_FILE = '/data/clash/Proxy/Clash.log';
  const DOWNLOAD_ZIP = '/data/kano_clash.zip';
  const DOWNLOAD_LOG = '/data/kano_mihomo_latest.dlog';
  const CLASH_PACKAGE_URL = 'https://gitee.com/womye/123/releases/download/v1/tproxy-yq.zip';
  // 实测 GitCode 在 F50 上最稳定，作为首选源；常量名与实际优先级保持一致。
  const CLASH_PACKAGE_PRIMARY_URL = 'https://gitcode.com/Cuty/tp-yq/releases/download/v1/tproxy-yq.zip';
  const CLASH_PACKAGE_REPO_URL = 'https://github.com/Chunlion/ufi-mihomo/releases/latest/download/tproxy-yq.zip';
  const ZASHBOARD_UI_DIR = F50_PANEL_DIR_REL;
  const ZASHBOARD_UI_URL = F50_ZASHBOARD_UI_URL;
  // tproxy-yq.zip is intentionally updateable. Do not pin package size/hash/core hash in the plugin.
  // Installation only requires a readable ZIP with the expected base layout; deeper features fail locally if incompatible.
  const DOWNLOAD_SOURCE_FILE = '/data/kano_clash.source';
  const CLASH_RUNTIME_MANAGER = `${CLASH_DIR}/Scripts/Clash.KanoStart`;
  const CLASH_SERVICE_WRAPPER_VERSION = F50_COMPAT_VERSION;
  const BOOT_CLEANUP_LINE = `[ -x ${CLASH_POLICY_SCRIPT} ] && ${CLASH_POLICY_SCRIPT} flush >/dev/null 2>&1 || true`;
  // UFI-TOOLS 原生 samba_exec.sh 会在开机窗口直接执行: sh /sdcard/ufi_tools_boot.sh
  // 因此基础自启保持 1.3 已验证语义，不再要求 Clash.KanoStart / boot manager 作为必经路径。
  const BOOT_SERVICE_LINE = `${CLASH_SERVICE} boot`;
  const BOOT_ASYNC_LINE = `nohup ${CLASH_SERVICE} boot </dev/null >/dev/null 2>&1 &`;
  const LEGACY_BOOT_SERVICE_LINE = `${CLASH_RUNTIME_MANAGER} --boot`;
  const LEGACY_BOOT_FIX_WRAPPER_LINE = '/data/f50_boot_fix/clash_boot.sh >/dev/null 2>&1 &';
  const CLASH_INOTIFY_DIR = `${CLASH_DIR}/Clash`;
  const LEGACY_BOOT_INOTIFY_LINE =
    `mkdir -p "${CLASH_INOTIFY_DIR}" && inotifyd ${CLASH_DIR}/Scripts/Clash.Inotify "${CLASH_INOTIFY_DIR}" >> /dev/null &`;
  const BOOT_INOTIFY_LINE =
    `inotifyd ${CLASH_DIR}/Scripts/Clash.Inotify "${CLASH_INOTIFY_DIR}" >> /dev/null &`;
  const LEGACY_BOOT_POLICY_TOOLS_LINE = `sleep 8; ${CLASH_POLICY_SCRIPT} apply`;
  const BOOT_POLICY_TOOLS_LINE =
    `[ -x ${CLASH_POLICY_SCRIPT} ] && ${CLASH_POLICY_SCRIPT} boot-apply >/data/kano_policy_boot.log 2>&1 || true`;
  const LEGACY_BOOT_MAC_BYPASS_LINE = `sleep 10; ${CLASH_MAC_BYPASS_SCRIPT}`;
  const SUB_RULE_MODE_TEMPLATE = 'template';
  const SUB_CONVERT_MODE_PROVIDER = 'provider';
  const SUB_CONVERT_MODE_LOCAL = 'local';
  const SUB_DISABLED_MARKER = '# KANO_SUB_DISABLED ';
  const KANO_PROVIDER_USER_AGENT = 'clash.meta';
  const ADVANCED_ACCESS_CACHE_TTL = 30 * 1000;
  const ADVANCED_ACCESS_FAILURE_CACHE_TTL = 2 * 1000;
  const KANO_HELPER_PATH = `${CLASH_DIR}/Tools/kano-f50-helper`;
  const KANO_HELPER_SNAPSHOT_TTL = 1500;
// @part file-helpers
  const templateFlowMessages = [];
  let templateFlowTimer = null;
  let templateFlowWriting = false;
  const flushTemplateFlowDebug = async () => {
    templateFlowTimer = null;
    if (pluginArtifactsRemoved || templateFlowWriting || !templateFlowMessages.length) return;
    templateFlowWriting = true;
    const messages = templateFlowMessages.splice(0);
    try {
      await runShellWithRoot(`
        FLOW=${shellQuote(KANO_TEMPLATE_FLOW_DEBUG)}
        if [ -f "$FLOW" ] && [ "$(wc -c < "$FLOW")" -gt 262144 ]; then
          tail -c 131072 "$FLOW" > "$FLOW.trim.$$" && mv "$FLOW.trim.$$" "$FLOW"
        fi
        printf '%s\\n' ${messages.map(shellQuote).join(' ')} >> "$FLOW"
      `, 5000);
    } catch (e) {
      console.error(e);
    } finally {
      templateFlowWriting = false;
      if (templateFlowMessages.length && templateFlowTimer === null) {
        templateFlowTimer = setTimeout(flushTemplateFlowDebug, 250);
      }
    }
  };
  const appendTemplateFlowDebug = (message = '') => {
    if (pluginArtifactsRemoved || (activeCriticalOperation && activeCriticalOperation.token.cancelled)) return;
    templateFlowMessages.push(`${new Date().toISOString()} ${sanitizeSubscriptionSecrets(String(message || '')).replace(/[\r\n]+/g, ' ').slice(0, 2000)}`);
    if (templateFlowMessages.length > 100) templateFlowMessages.shift();
    if (templateFlowTimer === null && !templateFlowWriting) {
      templateFlowTimer = setTimeout(flushTemplateFlowDebug, 250);
    }
  };

  const runDangerousShellWithRoot = async (script = '', timeout = 20 * 1000, label = 'dangerous') => {
    appendTemplateFlowDebug(`dangerous_shell ${label}`);
    return runShellWithRoot(script, timeout);
  };

  const escapeHtml = (value = '') =>
    String(value).replace(/[&<>"']/g, (ch) => ({
      '&': '&amp;',
      '<': '&lt;',
      '>': '&gt;',
      '"': '&quot;',
      "'": '&#39;',
    }[ch]));

  const textToHtml = (value = '') => escapeHtml(value).replace(/\n/g, '<br>');

  const maskSubscriptionUrl = (value = '') => {
    try {
      const parsed = new URL(String(value || ''));
      const segments = parsed.pathname.split('/').filter(Boolean);
      const safePrefix = segments.length > 0 && /^(?:api|link|sub|subscribe|subscription|client|clash|v[1-9])$/i.test(segments[0])
        ? `/${segments[0]}`
        : '';
      const maskedPath = segments.length > 0 ? `${safePrefix}/***` : '/';
      const maskedQuery = String(parsed.search || '').replace(/^\?/, '').split('&').filter(Boolean).map((item) => {
        const separator = item.indexOf('=');
        const key = separator >= 0 ? item.slice(0, separator) : item;
        return `${key || 'param'}=***`;
      });
      return `${parsed.protocol}//${parsed.host}${maskedPath}${maskedQuery.length > 0 ? `?${maskedQuery.join('&')}` : ''}`;
    } catch {
      return '';
    }
  };

  const sanitizeSubscriptionSecrets = (value = '') => String(value || '')
    .replace(/https?:\/\/[^\s"'<>)}\]]+/gi, (url) => maskSubscriptionUrl(url) || '[订阅地址已隐藏]')
    .replace(/\b(?!https?:)[a-z][a-z0-9+.-]*:\/\/[^\s"'<>)}\]]+/gi, '[链接已隐藏]')
    .replace(/\bbearer\s+[^\s,;"']+/gi, 'Bearer ***')
    .replace(new RegExp(`(["']?(?:${F50_SENSITIVE_KEYS})["']?\\s*[=:]\\s*)(?:"[^"]*"|'[^']*'|[^\\s,;&}]+)`, 'gi'), '$1***');

  const safeTextToHtml = (value = '') => textToHtml(sanitizeSubscriptionSecrets(value));

  const setText = (el, value = '') => {
    if (el) el.textContent = String(value || '');
  };

  const resetChildren = (el) => {
    if (!el) return;
    while (el.firstChild) el.removeChild(el.firstChild);
  };

  const isHttpUrl = (value = '') => {
    try {
      const url = new URL(value);
      return url.protocol == 'http:' || url.protocol == 'https:';
    } catch {
      return false;
    }
  };

  const isPrivateOrReservedIpv4 = (hostname = '') => {
    let normalized = String(hostname || '').trim().toLowerCase();
    if (/^(0x[0-9a-f]+|[0-9]+)$/.test(normalized)) {
      const numeric = normalized.startsWith('0x') ? parseInt(normalized, 16) : Number(normalized);
      if (!Number.isSafeInteger(numeric) || numeric < 0 || numeric > 4294967295) return false;
      normalized = [(numeric >>> 24) & 255, (numeric >>> 16) & 255, (numeric >>> 8) & 255, numeric & 255].join('.');
    }
    const parts = normalized.split('.');
    if (parts.length != 4 || parts.some((part) => !/^\d+$/.test(part) || Number(part) > 255)) return false;
    const [a, b, c] = parts.map(Number);
    return a == 0 || a == 10 || a == 127 || a >= 224
      || (a == 100 && b >= 64 && b <= 127)
      || (a == 169 && b == 254)
      || (a == 172 && b >= 16 && b <= 31)
      || (a == 192 && b == 0 && (c == 0 || c == 2))
      || (a == 192 && b == 168)
      || (a == 198 && (b == 18 || b == 19))
      || (a == 198 && b == 51 && c == 100)
      || (a == 203 && b == 0 && c == 113);
  };

  const isPrivateOrReservedIpv6 = (hostname = '') => {
    let value;
    try { value = new URL(`http://[${String(hostname).replace(/^\[|\]$/g, '')}]/`).hostname.slice(1, -1); }
    catch (_) { return true; }
    const halves = value.split('::');
    const left = halves[0] ? halves[0].split(':') : [];
    const right = halves[1] ? halves[1].split(':') : [];
    const words = (halves.length === 1 ? left : [...left, ...Array(8 - left.length - right.length).fill('0'), ...right]).map(word => parseInt(word, 16));
    const embeddedIpv4 = offset => [words[offset] >> 8, words[offset] & 255, words[offset + 1] >> 8, words[offset + 1] & 255].join('.');
    if (words.slice(0, 5).every(word => word === 0) && words[5] === 0xffff) return isPrivateOrReservedIpv4(embeddedIpv4(6));
    if (words[0] === 0x64 && words[1] === 0xff9b && words.slice(2, 6).every(word => word === 0)) return isPrivateOrReservedIpv4(embeddedIpv4(6));
    if (words[0] === 0x2002) return isPrivateOrReservedIpv4(embeddedIpv4(1));
    return words.slice(0, 6).every(word => word === 0)
      || (words[0] & 0xfe00) === 0xfc00 || (words[0] & 0xffc0) === 0xfe80 || (words[0] & 0xff00) === 0xff00
      || (words[0] === 0x100 && words.slice(1, 4).every(word => word === 0))
      || (words[0] === 0x64 && words[1] === 0xff9b && words[2] === 1)
      || (words[0] === 0x2001 && words[1] === 0xdb8);
  };

  const validateLocalSubscriptionUrl = (value = '') => {
    let url;
    try {
      url = new URL(String(value || '').trim());
    } catch {
      return { ok: false, message: '本地转换的订阅地址无效' };
    }
    if (url.protocol != 'http:' && url.protocol != 'https:') {
      return { ok: false, message: '订阅地址只允许 HTTP 或 HTTPS' };
    }
    if (url.username || url.password) {
      return { ok: false, message: '订阅地址不得在 URL 中携带用户名或密码' };
    }
    const hostname = String(url.hostname || '').replace(/^\[|\]$/g, '').replace(/\.$/, '').toLowerCase();
    if (!hostname) {
      return { ok: false, message: '订阅地址缺少主机名' };
    }
    if (
      hostname == 'localhost'
      || hostname.endsWith('.localhost')
      || hostname.endsWith('.local')
      || hostname.endsWith('.lan')
      || hostname.endsWith('.home.arpa')
      || isPrivateOrReservedIpv4(hostname)
      || (hostname.includes(':') && isPrivateOrReservedIpv6(hostname))
    ) {
      return { ok: false, message: '本地转换拒绝回环、私网或保留地址' };
    }
    return { ok: true, message: '', port: url.port || (url.protocol === 'https:' ? '443' : '80') };
  };

  const getUploadedPath = (url) => {
    const normalized = String(url || '').replace(/^\/+/, '');
    if (!normalized || normalized.includes('..')) {
      throw new Error('上传路径异常');
    }
    return `${F50_FILES_DIR}/${normalized}`;
  };

  const uploadFileToDevice = async (file) => {
    const operation = activeCriticalOperation;
    const formData = new FormData();
    formData.append('file', file);
    const response = await fetch(`${KANO_baseURL}/upload_img`, {
      method: 'POST',
      headers: common_headers,
      body: formData,
    });
    if (!response.ok) throw new Error(`HTTP ${response.status}`);
    const result = await response.json();
    if (!result || typeof result.url !== 'string' || !result.url.trim()) {
      throw new Error((result && result.error) || '上传失败');
    }
    const uploadedPath = getUploadedPath(result.url);
    if (operation && operation.token.cancelled) {
      await hostRunShellWithRoot.call(globalThis, `rm -f ${shellQuote(uploadedPath)}`, 5000);
      throw operationCancelled();
    }
    return uploadedPath;
  };

  // ===== File and boot helpers =====

  // @f50-section:start config_package_files
  const configFile = path => ({ path, label: path.split('/').pop() });
  const configPackageBackupFiles = () => [
    ...[CLASH_CONFIG, CLASH_TEMPLATE, CLASH_TEMPLATE_BASE, CLASH_SUB_URLS, CLASH_OVERRIDE_JS,
      CLASH_RULE_OVERRIDE_JSON, CLASH_RULE_OVERRIDE_APPLIED_JSON, CLASH_SUB_RULE_MODE_FILE,
      CLASH_SUB_USER_AGENT_FILE, CLASH_CONFIG_SOURCE_FILE, CLASH_POLICY_OPTIONS_FILE, CLASH_MAC_BYPASS_FILE].map(configFile),
    ...[CLASH_DEVICE_BYPASS_FILE, CLASH_IPV6_BYPASS_SUFFIXES_FILE, CLASH_IPV6_SNAT_MAPPINGS_FILE, CLASH_DEVICE_NOTES_FILE,
      CLASH_DIRECT_DOMAIN_FILE, CLASH_DIRECT_IP_FILE, CLASH_PROXY_DOMAIN_FILE, CLASH_REJECT_DOMAIN_FILE]
      .map(path => ({ ...configFile(path), optional: true })),
  ];

  // @f50-section:end config_package_files
  const editableLocalFiles = () => [
    CLASH_CONFIG, CLASH_SUB_URLS, CLASH_TEMPLATE, CLASH_TEMPLATE_BASE, CLASH_OVERRIDE_JS,
    CLASH_RULE_OVERRIDE_JSON, CLASH_RULE_OVERRIDE_APPLIED_JSON, CLASH_SUB_RULE_MODE_FILE,
    CLASH_POLICY_OPTIONS_FILE, CLASH_CONFIG_SOURCE_FILE,
  ].map(path => ({ ...configFile(path), allowEmpty: !path.endsWith('.yaml') }));

  const findEditableLocalFile = (path = '') =>
    editableLocalFiles().find((fileInfo) => fileInfo.path == path) || null;
// @part config
  const setButtonBusy = (button, busy, busyText = '') => {
    if (!button) return;
    if (busy) {
      if (button.dataset.kanoBusy !== '1') {
        button.dataset.rawText = button.textContent || '';
        button.dataset.rawDisabled = button.disabled ? '1' : '0';
      }
      button.dataset.kanoBusy = '1';
      button.disabled = true;
      if (busyText) button.textContent = busyText;
    } else if (button.dataset.kanoBusy === '1') {
      button.disabled = button.dataset.rawDisabled === '1';
      button.textContent = button.dataset.rawText;
      delete button.dataset.rawText;
      delete button.dataset.rawDisabled;
      delete button.dataset.kanoBusy;
    }
  };

  let activeCriticalOperation = null;
  let refreshSubscriptionAfterRestore = null;
  const syncCriticalOperationStatus = () => {
    const statusEl = document.querySelector('#mm_task_status');
    if (!statusEl) return;
    const label = activeCriticalOperation && activeCriticalOperation.label
      ? activeCriticalOperation.label
      : '';
    statusEl.dataset.state = deviceTaskUncertain ? 'failed' : label ? 'running' : 'idle';
    statusEl.textContent = deviceTaskUncertain ? '任务：失败' : label ? `任务：${label}` : '任务：空闲';
  };
  const acquireCriticalOperation = (label = '关键操作', token = null, allowUninstallRecovery = false, allowInstallRecovery = false) => {
    if ((deviceTaskUncertain && !allowUninstallRecovery && !allowInstallRecovery) || transientShellOperation) {
      createToast(deviceTaskUncertain ? '上次操作失败；请先执行“恢复网络”后重试' : '设备读取尚未结束；请稍后重试', 'yellow');
      return null;
    }
    if (recoveryInProgress) {
      createToast('网络恢复正在执行，请等待完成', 'yellow');
      return null;
    }
    if (activeCriticalOperation) {
      if (token && activeCriticalOperation.token === token) return token;
      createToast(`“${escapeHtml(activeCriticalOperation.label)}”正在执行；请等待完成后再试。`, 'yellow', 5000);
      return null;
    }
    const operationToken = token || { id: `${Date.now()}_${createRandomString(6)}` };
    activeCriticalOperation = { label: String(label || '关键操作'), token: operationToken, progress: createOperationProgress(label), uninstall: allowUninstallRecovery };
    invalidateStatusSnapshot();
    syncCriticalOperationStatus();
    return operationToken;
  };

  const releaseCriticalOperation = async (token) => {
    const op = activeCriticalOperation;
    if (!op || op.token !== token) return;
    op.closing = true;
    if (op.requests) await new Promise(resolve => { op.drained = resolve; });
    await f50ReleaseLease(op);
    if (activeCriticalOperation === op) {
      if (op.progress && !token.cancelled) {
        const final = op.finalResult || { ok: null, detail: '' };
        op.progress.finish(final.ok, final.detail);
        if (final.ok !== false && op.finalToast) createToast(...op.finalToast);
      }
      activeCriticalOperation = null;
      invalidateStatusSnapshot();
      syncCriticalOperationStatus();
    }
  };

  const runCriticalOperation = async (label, action, token = null, allowInstallRecovery = false) => {
    const reentrant = !!(token && activeCriticalOperation && activeCriticalOperation.token === token);
    const operationToken = acquireCriticalOperation(label, token, false, allowInstallRecovery);
    if (!operationToken) return false;
    const ownsLock = !reentrant;
    let result = false;
    try {
      result = await action(operationToken);
      if (ownsLock) operationFinish(typeof result === 'boolean' ? result : null);
    } catch (error) {
      if (ownsLock) operationFinish(false, sanitizeSubscriptionSecrets(error.message || String(error)));
      if (error.name !== 'OperationCancelled') throw error;
      result = false;
    } finally {
      if (ownsLock) await releaseCriticalOperation(operationToken);
    }
    return operationToken.cancelled ? false : result;
  };

  const runCriticalButtonOperation = async (label, button, busyText, action) => {
    const token = acquireCriticalOperation(label);
    if (!token) return;
    let result;
    try {
      setButtonBusy(button, true, busyText);
      result = await action();
    } finally {
      try { setButtonBusy(button, false); }
      finally { await releaseCriticalOperation(token); }
    }
    return token.cancelled ? false : result;
  };

  let advancedAccessCache = null;
  let advancedAccessCacheExpiresAt = 0;
  let advancedAccessLoadPromise = null;

  const checkAdvanceFunc = async ({ fresh = false } = {}) => {
    const now = Date.now();
    if (!fresh && advancedAccessCache !== null && advancedAccessCacheExpiresAt > now) {
      return advancedAccessCache;
    }
    if (!fresh && advancedAccessLoadPromise) return advancedAccessLoadPromise;
    const loadPromise = (async () => {
      try {
        const res = await hostRunShellWithRoot.call(globalThis, 'whoami', 5000);
        return !!(res.success && String(res.content || '').includes('root'));
      } catch (e) {
        console.error(e);
        return false;
      }
    })();
    if (!fresh) advancedAccessLoadPromise = loadPromise;
    try {
      const allowed = await loadPromise;
      advancedAccessCache = allowed;
      advancedAccessCacheExpiresAt = Date.now() + (allowed
        ? ADVANCED_ACCESS_CACHE_TTL
        : ADVANCED_ACCESS_FAILURE_CACHE_TTL);
      return allowed;
    } finally {
      if (advancedAccessLoadPromise == loadPromise) advancedAccessLoadPromise = null;
    }
  };

  // ===== Subscription helpers =====

  const ensureAdvanced = async () => {
    if (await checkAdvanceFunc()) return true;
    createToast('未开启高级功能；无法执行此操作', 'red');
    return false;
  };

  let currentProviderUserAgent = KANO_PROVIDER_USER_AGENT;
  let providerUserAgentLoaded = false;

  const normalizeProviderUserAgent = (value = '') => {
    const normalized = String(value || '').trim();
    if (!normalized) return '';
    if (/[\x00-\x1f\x7f]/.test(normalized)) throw new Error('User-Agent 不能包含控制字符');
    if (normalized.length > 512) throw new Error('User-Agent 不能超过 512 个字符');
    return normalized;
  };

  const parseStoredProviderUserAgent = (value = '') => {
    let normalized = String(value || '').replace(/\r/g, '').split('\n')[0].trim();
    const legacyMatch = normalized.match(/^KANO_SUB_USER_AGENT\s*=\s*(.*)$/);
    if (legacyMatch) normalized = legacyMatch[1].trim();
    if (
      normalized.length >= 2 &&
      ((normalized.startsWith("'") && normalized.endsWith("'")) ||
        (normalized.startsWith('"') && normalized.endsWith('"')))
    ) {
      normalized = normalized.slice(1, -1).trim();
    }
    return normalizeProviderUserAgent(normalized);
  };

  const loadProviderUserAgent = async ({ fresh = false } = {}) => {
    if (!fresh && providerUserAgentLoaded) return currentProviderUserAgent;
    const res = await hostRunShellWithRoot.call(globalThis, `
        if [ -f ${shellQuote(CLASH_SUB_USER_AGENT_FILE)} ]; then
          sed -n '1p' ${shellQuote(CLASH_SUB_USER_AGENT_FILE)}
        fi
        `, 10 * 1000).then(f50ShellReply);
    if (!res.success) throw new Error('读取订阅 User-Agent 失败，未继续更新');
    try {
      currentProviderUserAgent =
        parseStoredProviderUserAgent(res.content || '') ||
        KANO_PROVIDER_USER_AGENT;
    } catch {
      currentProviderUserAgent = KANO_PROVIDER_USER_AGENT;
    }
    providerUserAgentLoaded = true;
    return currentProviderUserAgent;
  };

  const persistProviderUserAgent = async (value = '') => {
    let customValue = '';
    try {
      customValue = normalizeProviderUserAgent(value);
    } catch (e) {
      return { ok: false, value: currentProviderUserAgent, message: e.message || String(e) };
    }
    const res = await runShellWithRoot(`
        set -e
        TARGET=${shellQuote(CLASH_SUB_USER_AGENT_FILE)}
        mkdir -p ${shellQuote(`${CLASH_DIR}/Tools`)}
        if [ -z ${shellQuote(customValue)} ]; then
          rm -f "$TARGET"
        else
          NEW="$TARGET.kano_new.$$"
          trap 'rm -f "$NEW" 2>/dev/null || true' EXIT
          printf '%s\\n' ${shellQuote(customValue)} > "$NEW"
          chmod 600 "$NEW"
          mv -f "$NEW" "$TARGET"
          trap - EXIT
          stored="$(sed -n '1p' "$TARGET" 2>/dev/null | tr -d '\\r')"
          [ "$stored" = ${shellQuote(customValue)} ] || { echo "USER_AGENT_WRITE_VERIFY_FAILED"; exit 1; }
        fi
        echo USER_AGENT_SAVED
        `, 15 * 1000);
    if (!res.success) {
      return { ok: false, value: currentProviderUserAgent, message: res.content || '写入失败' };
    }
    currentProviderUserAgent = customValue || KANO_PROVIDER_USER_AGENT;
    providerUserAgentLoaded = true;
    return { ok: true, value: currentProviderUserAgent, custom: !!customValue, message: '' };
  };

  // 创建随机数
  const createRandomString = (length = 8) => {
    const characters =
      'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789';
    const random = globalThis.crypto?.getRandomValues
      ? crypto.getRandomValues(new Uint8Array(length)) : null;
    let result = '';
    for (let i = 0; i < length; i++) {
      result += characters.charAt(
        random ? random[i] % characters.length : Math.floor(Math.random() * characters.length),
      );
    }
    return result;
  };


  const wait = (ms = 1000) =>
    new Promise((resolve) => {
      setTimeout(resolve, ms);
    });

  let binarySnapshotCache = null;

  const parseBinaryHelperJsonOutput = (content = '') => {
    const text = String(content || '').trim();
    // 兼容多行 JSON 以及宿主在输出首尾附加的提示。
    for (const line of [text, ...text.split('\n').reverse()]) {
      const start = line.indexOf('{'), end = line.lastIndexOf('}');
      if (start < 0 || end <= start) continue;
      try {
        const value = JSON.parse(line.slice(start, end + 1));
        if (value?.ok === true) return value;
      } catch (_) {}
    }
    return null;
  };

  const runBinaryHelperJson = async (command, args = [], timeout = 15 * 1000, run = runShellWithRoot) => {
    const helper = shellQuote(KANO_HELPER_PATH);
    const commandArgs = [command, ...args].map(shellQuote).join(' ');
    try {
      const res = await run(`[ -x ${helper} ] || exit 127; ${helper} ${commandArgs}`, timeout);
      return res.success ? parseBinaryHelperJsonOutput(res.content) : null;
    } catch (_) {
      return null;
    }
  };

  const readBinarySnapshot = async ({ fresh = false, run = runShellWithRoot } = {}) => {
    const status = await readStatusSnapshot({ fresh }).catch(() => null);
    if (typeof status?.configExists === 'boolean' && Number.isFinite(status.configSize)) {
      return { configExists: status.configExists, configSize: status.configSize };
    }
    // 旧 Service 缺少文件信息时才单独探测。缓存进行中的请求，失败后 5 秒内不重复探测。
    if (!fresh && binarySnapshotCache?.expires > Date.now()) return binarySnapshotCache.pending;
    const pending = runBinaryHelperJson('snapshot', [
      '--config', CLASH_CONFIG, '--options', CLASH_POLICY_OPTIONS_FILE,
    ], 15000, run);
    const entry = { pending, expires: Infinity };
    binarySnapshotCache = entry;
    const snapshot = await pending;
    entry.expires = Date.now() + (snapshot ? KANO_HELPER_SNAPSHOT_TTL : 5000);
    return snapshot;
  };

  const invalidateBinarySnapshot = () => { binarySnapshotCache = null; };

  const providerNameFor = (index = 0) => `Provider${index + 1}`;
  let subscriptionPreferences = null;

  const loadSubscriptionPreferences = async () => {
    const settings = await f50GistExec(['subscription-status']);
    if (!settings.ok) {
      if (['invalid_command', 'components_missing'].includes(settings.code)) { subscriptionPreferences = null; return null; }
      throw Error(f50GistMessage(settings.code));
    }
    subscriptionPreferences = settings;
    return settings;
  };

  const readExistingSubscriptionNodes = async () => {
    const config = await readYamlObject(CLASH_CONFIG, 'config.yaml');
    if (!config.ok) throw Error('无法读取现有配置中的节点');
    const available = [];
    const append = (provider, nodes) => {
      for (const node of Array.isArray(nodes) ? nodes : []) {
        if (node?.name && node.type && node.server && !node['dialer-proxy']) available.push({ provider, node });
      }
    };
    append('配置内节点', config.value.proxies);
    for (const [name, provider] of Object.entries(config.value['proxy-providers'] || {})) {
      let nodes = provider.payload;
      // Mihomo stores an HTTP provider without an explicit path under proxies/<URL MD5>.
      const path = provider.path || (provider.type === 'http' && provider.url && typeof CryptoJS !== 'undefined' ? 'proxies/' + CryptoJS.MD5(provider.url).toString() : '');
      if (provider.type !== 'inline' && path) {
        const cached = await readYamlObject(path.startsWith('/') ? path : `${CLASH_DIR}/Proxy/${path.replace(/^\.\//, '')}`, '订阅节点缓存');
        if (cached.ok) nodes = cached.value.proxies;
      }
      append(name, nodes);
    }
    return available;
  };

  // 受管订阅槽位：名字与缓存路径必须成对匹配，手工 provider 不能混进订阅更新/模式判定。
  const isManagedProviderEntry = (name = '', provider = null) =>
    /^Provider[1-9]\d*$/.test(name) && !!provider && provider.path === `./proxies/${name}.yaml`;

  const normalizeSubUrl = (value = '') =>
    String(value).trim();

  const normalizeStoredSubSourceList = (sources = []) => {
    const rows = [];
    const seen = new Set();
    (sources || []).forEach((source) => {
      const url = normalizeSubUrl(typeof source === 'string' ? source : source?.url || '');
      if (!url || seen.has(url)) return;
      seen.add(url);
      rows.push({ url, name: providerNameFor(rows.length), enabled: source?.enabled !== false });
    });
    return rows;
  };

  const enabledSubSources = (stored) => stored.filter((source) => source.enabled)
    .map(({ url }, index) => ({ url, name: providerNameFor(index) }));
  const normalizeSubSourceList = (sources) => enabledSubSources(normalizeStoredSubSourceList(sources));

  const buildSubUrlsFileText = (
    sources = [],
    mode = SUB_RULE_MODE_TEMPLATE,
    convertMode = SUB_CONVERT_MODE_PROVIDER,
  ) => {
    const storedSources = normalizeStoredSubSourceList(sources);
    const cleanMode = normalizeSubRuleModeValue(mode);
    const cleanConvertMode = normalizeSubConvertModeValue(convertMode);
    let activeIndex = 0;
    return [
      `# KANO_SUB_RULE_MODE=${cleanMode}`,
      `# KANO_SUB_CONVERT_MODE=${cleanConvertMode}`,
      ...storedSources.map((source) => source.enabled
        ? `${source.url} ${providerNameFor(activeIndex++)}`
        : `${SUB_DISABLED_MARKER}${source.url}`),
    ].join('\n') + '\n';
  };

  const providerNamesForTemplate = (sources) => normalizeSubSourceList(sources).map((source) => source.name);

  const parseStoredSubSourcesFromText = (content = '') => {
    const sources = [];
    for (const raw of String(content || '').split('\n')) {
      const line = raw.trim();
      const disabled = line.startsWith(SUB_DISABLED_MARKER);
      if (!line || (line.startsWith('#') && !disabled)) continue;
      const entry = disabled ? line.slice(SUB_DISABLED_MARKER.length).trim() : line;
      const [url] = entry.split(/\s+/, 1);
      if (isHttpUrl(url)) sources.push({ url, enabled: !disabled });
    }
    return normalizeStoredSubSourceList(sources);
  };

  const normalizeSubRuleModeValue = (value = '') =>
    String(value || '').trim().toLowerCase() == 'original'
      ? 'original' : SUB_RULE_MODE_TEMPLATE;
  const readCurrentSubRuleMode = async () => {
    const res = await hostRunShellWithRoot.call(globalThis, `
      if [ -f ${shellQuote(CLASH_SUB_URLS)} ]; then
        sed -n '/^# KANO_SUB_RULE_MODE=/p' ${shellQuote(CLASH_SUB_URLS)} | head -n 1
      fi
    `, 10 * 1000).then(f50ShellReply);
    if (!res.success) throw new Error('读取订阅模式失败，未修改配置');
    return parseSubRuleModeFromText(res.content || '');
  };

  const parseSubRuleModeFromText = (content = '') => {
    const match = String(content || '').match(/^# KANO_SUB_RULE_MODE=(\S+)\s*$/m);
    return normalizeSubRuleModeValue(match ? match[1] : '');
  };

  const readConfigSource = async () => {
    const res = await hostRunShellWithRoot.call(globalThis, `
      if [ -f ${shellQuote(CLASH_CONFIG_SOURCE_FILE)} ]; then
        sed -n 's/^KANO_CONFIG_SOURCE=//p' ${shellQuote(CLASH_CONFIG_SOURCE_FILE)} | head -n 1
      fi
    `, 10 * 1000).then(f50ShellReply);
    if (!res.success) throw new Error('读取配置来源失败，未修改配置');
    return String(res.content || '').trim();
  };
  const normalizeSubConvertModeValue = (value = '') =>
    String(value || '').trim().toLowerCase() === SUB_CONVERT_MODE_LOCAL
      ? SUB_CONVERT_MODE_LOCAL : SUB_CONVERT_MODE_PROVIDER;

  const parseSubConvertModeFromText = (content = '') => {
    const match = String(content || '').match(/^# KANO_SUB_CONVERT_MODE=(\S+)\s*$/m);
    return normalizeSubConvertModeValue(match ? match[1] : '');
  };

  const subFileCmd = (reader = 'timeout 5s cat') => `
    if [ -f ${shellQuote(CLASH_SUB_URLS)} ]; then ${reader} ${shellQuote(CLASH_SUB_URLS)} || exit 1; fi
    if [ -s ${shellQuote(CLASH_CONFIG)} ]; then printf '\\nKANO_CONFIG_PRESENT=1\\n'; fi`;

  const readSavedSubConvertMode = async (text) => {
    if (text === undefined) {
      const res = await hostRunShellWithRoot.call(globalThis, subFileCmd('cat'), 10000).then(f50ShellReply);
      if (!res.success) throw new Error('读取订阅转换模式失败，未修改配置');
      text = String(res.content || '');
    }
    const match = text.match(/^# KANO_SUB_CONVERT_MODE=(provider|local)\s*$/im);
    if (match) return normalizeSubConvertModeValue(match[1]);
    if (!/^KANO_CONFIG_PRESENT=1$/m.test(text)) return SUB_CONVERT_MODE_PROVIDER;
    const read = await readYamlObject(CLASH_CONFIG, 'config.yaml');
    if (!read.ok) throw new Error(read.message || '读取历史订阅模式失败，未修改配置');
    const types = Object.entries(read.value['proxy-providers'] || {})
      .filter(([name, provider]) => isManagedProviderEntry(name, provider))
      .map(([, provider]) => provider.type);
    return types.length > 0 && types.every((type) => type === 'file')
      ? SUB_CONVERT_MODE_LOCAL : SUB_CONVERT_MODE_PROVIDER;
  };

  const fileSnapshotHelpersCmd = (paths = [], action = 'snapshot') => `
        snapshot_transaction_file() {
          name="$1"
          path="$2"
          if [ -e "$path" ]; then
            cp -p "$path" "$TX/$name" 2>/dev/null || cp "$path" "$TX/$name" || return 1
            touch "$TX/$name.had" || return 1
          else
            touch "$TX/$name.absent" || return 1
          fi
        }
        restore_transaction_file() {
          name="$1"
          path="$2"
          if [ -f "$TX/$name.had" ] && [ -f "$TX/$name" ]; then
            mkdir -p "$(dirname "$path")" || return 1
            restored="$path.kano_restore.$$"
            cp -p "$TX/$name" "$restored" 2>/dev/null || cp "$TX/$name" "$restored" || return 1
            mv -f "$restored" "$path" || return 1
          elif [ -f "$TX/$name.absent" ]; then
            rm -f "$path" || return 1
          else
            return 1
          fi
          return 0
        }
${transactionFilesCmd(paths, action, 'exit 1')}`;

  // 数字索引和订阅文件名沿用旧快照格式，恢复时按写入的逆序处理。
  const transactionFilesCmd = (paths, action, onFailure) => {
    const files = Object.entries(paths).map(([name, path]) => `${name} ${shellQuote(path)}`);
    return action === 'restore'
      ? files.reverse().map((file) => `restore_transaction_file ${file} || ${onFailure}`).join('\n')
      : files.map((file) => `snapshot_transaction_file ${file}`).join('\n');
  };

  const fileTransactionHelpersCmd = (prefix, paths, kind, cleanup = '') => fileSnapshotHelpersCmd() + `
        TX=/data/${prefix}.$$
        restore_transaction() {
          restore_rc=0
          ${transactionFilesCmd(paths, 'restore', 'restore_rc=1')}
          [ "$restore_rc" -eq 0 ]
        }
        recover_stale_transactions() {
          current_tx="$TX"
          now="$(date +%s 2>/dev/null || echo 0)"
          for stale_tx in /data/${prefix}.*; do
            [ -d "$stale_tx" ] || continue
            [ "$stale_tx" = "$current_tx" ] && continue
            stale_pid="\${stale_tx##*.}"
            case "$stale_pid" in
              ''|*[!0-9]*) ;;
              *) [ -d "/proc/$stale_pid" ] && continue ;;
            esac
            if [ -f "$stale_tx/committed" ]; then
              rm -rf "$stale_tx" 2>/dev/null || true
              continue
            fi
            if [ -f "$stale_tx/pending" ]; then
              pending_time="$(stat -c %Y "$stale_tx/pending" 2>/dev/null || echo 0)"
              if [ "$now" -gt 0 ] && [ "$pending_time" -gt 0 ] && [ $((now - pending_time)) -lt 300 ]; then
                continue
              fi
            fi
            TX="$stale_tx"
            if restore_transaction; then
              echo "TRANSACTION_RECOVERY=restored:$stale_tx"
              rm -rf "$stale_tx" 2>/dev/null || true
            else
              echo "KANO_ERROR_STAGE=transaction_recovery"
              echo "KANO_ERROR_CODE=restore_failed"
              TX="$current_tx"
              return 1
            fi
          done
          TX="$current_tx"
        }
        finish_transaction() {
          rc=$?
          trap - EXIT
          if [ "$rc" -ne 0 ]; then
            set +e
            restore_transaction || { echo "F50_RECOVERY_${kind}=$TX"; exit 1; }
          fi
          ${cleanup}
          rm -rf "$TX" 2>/dev/null || true
          exit "$rc"
        }
        recover_stale_transactions
        rm -rf "$TX" 2>/dev/null || true
        mkdir -p "$TX"
        trap finish_transaction EXIT
        ${transactionFilesCmd(paths, 'snapshot')}`;

  const subRuleModePersistSidecarsCmd = (mode = SUB_RULE_MODE_TEMPLATE) => `
        KANO_MODE=${shellQuote(normalizeSubRuleModeValue(mode))}
        mkdir -p ${shellQuote(CLASH_POLICY_DIR)} ${shellQuote(`${CLASH_DIR}/Tools`)}
        printf 'KANO_SUB_RULE_MODE=%s\n' "$KANO_MODE" > ${shellQuote(CLASH_SUB_RULE_MODE_FILE)}
        touch ${shellQuote(CLASH_POLICY_OPTIONS_FILE)}
        if grep -q '^KANO_SUB_RULE_MODE=' ${shellQuote(CLASH_POLICY_OPTIONS_FILE)} 2>/dev/null; then
          sed -i "s/^KANO_SUB_RULE_MODE=.*/KANO_SUB_RULE_MODE=$KANO_MODE/" ${shellQuote(CLASH_POLICY_OPTIONS_FILE)}
        else
          printf 'KANO_SUB_RULE_MODE=%s\n' "$KANO_MODE" >> ${shellQuote(CLASH_POLICY_OPTIONS_FILE)}
        fi
        chmod 600 ${shellQuote(CLASH_SUB_RULE_MODE_FILE)} ${shellQuote(CLASH_POLICY_OPTIONS_FILE)} 2>/dev/null || true
        `;

  const persistSubSourceState = async (
    sources,
    mode = SUB_RULE_MODE_TEMPLATE,
    convertMode = SUB_CONVERT_MODE_PROVIDER,
    { allowEmpty = false } = {},
  ) => {
    const cleanMode = normalizeSubRuleModeValue(mode);
    const cleanConvertMode = normalizeSubConvertModeValue(convertMode);
    const storedSources = normalizeStoredSubSourceList(sources);
    if (!allowEmpty && storedSources.length == 0) return false;
    const subUrlsText = buildSubUrlsFileText(storedSources, cleanMode, cleanConvertMode);
    const sourceRes = await runShellWithRoot(`
        set -e
        SUB=${shellQuote(CLASH_SUB_URLS)}
        ${fileTransactionHelpersCmd('kano_sub_persist', {
          subscription: CLASH_SUB_URLS, mode: CLASH_SUB_RULE_MODE_FILE, options: CLASH_POLICY_OPTIONS_FILE,
        }, 'SUB', 'rm -f "$SUB.kano_new.$$" 2>/dev/null || true')}
        mkdir -p ${shellQuote(CLASH_PROXY_DIR)}
        ${subRuleModePersistSidecarsCmd(cleanMode)}
        SUB_NEW="$SUB.kano_new.$$"
        printf '%s' ${shellQuote(subUrlsText)} > "$SUB_NEW"
        chmod 600 "$SUB_NEW"
        mv -f "$SUB_NEW" "$SUB"
        first_line="$(sed -n '1p' "$SUB" 2>/dev/null | tr -d '\r')"
        [ "$first_line" = ${shellQuote(`# KANO_SUB_RULE_MODE=${cleanMode}`)} ] || {
          echo "KANO_ERROR_STAGE=subscription_commit"
          echo "KANO_ERROR_CODE=mode_header_mismatch"
          exit 1
        }
        touch "$TX/committed"
        echo SUB_SOURCES_COMMITTED
        trap - EXIT
        rm -rf "$TX" 2>/dev/null || true
        `, 20 * 1000);
    return !!(sourceRes.success && String(sourceRes.content || '').includes('SUB_SOURCES_COMMITTED'));
  };

  

  const readSavedSubSourcesForTemplate = async () => {
    const res = await runShellWithRoot(subFileCmd());
    return res.success ? enabledSubSources(parseStoredSubSourcesFromText(res.content || '')) : [];
  };


  const readTemplateProviderSubSources = async (
    templateBasePath = CLASH_TEMPLATE_BASE,
    templatePath = CLASH_TEMPLATE,
  ) => {
    const res = await runShellWithRoot(`
        TEMPLATE_SOURCE=${shellQuote(templateBasePath)}
        [ -s "$TEMPLATE_SOURCE" ] || TEMPLATE_SOURCE=${shellQuote(templatePath)}
        YQ=${shellQuote(`${CLASH_DIR}/Tools/yq_linux_arm64`)}
        ${prepareYqRuntimeCmd()}
        [ -s "$TEMPLATE_SOURCE" ] || exit 0
        if [ -x "$YQ" ]; then
          "$YQ" e -r '[(."proxy-providers" // {})[] | (.url // "")] | .[]' "$TEMPLATE_SOURCE" 2>/dev/null |
            grep -E '^https?://' || true
        fi
        `);
    return res.success ? parseStoredSubSourcesFromText(res.content || '') : [];
  };

  const persistSubSourcesForTemplate = async (
    sources = [],
    mode = SUB_RULE_MODE_TEMPLATE,
    convertMode = SUB_CONVERT_MODE_PROVIDER,
  ) => {
    const storedSources = normalizeStoredSubSourceList(sources);
    if (!storedSources.some((source) => source.enabled)) return false;
    return persistSubSourceState(storedSources, mode, convertMode);
  };

  const hasUserTemplateYaml = async () => {
    const res = await runShellWithRoot(`
        TEMPLATE=${shellQuote(CLASH_TEMPLATE)}
        TEMPLATE_BASE=${shellQuote(CLASH_TEMPLATE_BASE)}
        if [ -s "$TEMPLATE_BASE" ]; then
          echo 1
          exit 0
        fi
        if [ -s "$TEMPLATE" ] &&
          grep -qF 'kano_reject_domain' "$TEMPLATE" 2>/dev/null &&
          grep -qF './proxies/Provider1.yaml' "$TEMPLATE" 2>/dev/null &&
          grep -qF 'RULE-SET,kano_proxy_domain,Proxy' "$TEMPLATE" 2>/dev/null; then
          echo 0
          exit 0
        fi
        if [ -s "$TEMPLATE" ] && ! grep -qF '# F50 mihomo template - generated by Kano policy tools' "$TEMPLATE" 2>/dev/null; then
          echo 1
          exit 0
        fi
        echo 0
        `);
    return String(res.content || '').trim() == '1';
  };

  const ensureTemplateForF50 = async (
    sources = [],
    { forceDefault = false, showToast = false, templatePath = CLASH_TEMPLATE, backup = true } = {},
  ) => {
    // 此阶段将受管 ProviderN 绑定为本地缓存；保留已有字段，写运行配置时再加载订阅 UA。
    const cleanSources = normalizeSubSourceList(sources);
    const storage = await ensurePolicyStorage();
    if (!storage.ok) {
      createToast(`准备模板目录失败<br>${safeTextToHtml(storage.content || '')}`, 'red', 9000);
      return false;
    }

    const existsRes = await runShellWithRoot(`[ -s ${shellQuote(templatePath)} ] && echo 1 || echo 0`, 10 * 1000);
    if (!existsRes.success) {
      createToast('模板状态探测失败；操作已中止，原模板未改写。', 'red', 9000);
      return false;
    }
    const exists = String(existsRes.content || '').trim() == '1';
    let generated = !!forceDefault || !exists;
    let baseObject = null;

    if (generated) {
      const controllerInfo = await buildControllerInfo();
      baseObject = buildF50TemplateObject(cleanSources, {
        controller: controllerInfo.externalController,
        secret: controllerInfo.secretSet ? controllerInfo.secret : F50_DEFAULT_SECRET,
      });
    } else {
      const read = await readYamlObject(templatePath, 'template.yaml', { generatedMarker: true });
      if (!read.ok) {
        createToast(`模板自动处理失败<br>${safeTextToHtml(read.message || '')}`, 'red', 10000);
        return false;
      }
      baseObject = read.value;
      generated = read.generated;
    }

    let normalized;
    try {
      normalized = normalizeManagedTemplateObject(baseObject, cleanSources, {
        generated,
        emptyProviderUrls: true,
      });
    } catch (e) {
      createToast(`模板结构不兼容；原文件未改写<br>${safeTextToHtml(e.message || e)}`, 'red', 10000);
      return false;
    }

    const write = await writeYamlObjectAtomic(templatePath, normalized.config, {
      label: 'template.yaml',
      marker: generated ? GENERATED_TEMPLATE_MARKER : '',
      backup: backup && exists,
      backupTag: 'f50_template',
    });
    if (!write.ok) {
      createToast(`模板自动处理失败；原文件未被覆盖<br>${safeTextToHtml(write.content || '')}`, 'red', 10000);
      return false;
    }

    if (showToast) {
      createToast(
        `模板已转换为 F50 可用格式，共 ${normalized.providerNames.length} 个节点来源`,
        'green',
        7000,
      );
    }
    return true;
  };

  const RULE_OVERRIDE_TYPES = new Set([
    'DOMAIN', 'DOMAIN-SUFFIX', 'DOMAIN-KEYWORD', 'DOMAIN-REGEX',
    'GEOSITE', 'GEOIP', 'IP-CIDR', 'IP-CIDR6', 'SRC-IP-CIDR',
    'DST-PORT', 'SRC-PORT', 'RULE-SET', 'PROCESS-NAME', 'PROCESS-PATH',
  ]);

  const defaultRuleOverrideConfig = () => ({
    enabled: true,
    rules: [],
  });

  const normalizeRuleOverrideRule = (rule = {}) => {
    if (!rule || typeof rule != 'object' || Array.isArray(rule)) return null;
    const type = String(rule.type || 'DOMAIN-SUFFIX').trim().toUpperCase();
    const content = String(rule.content || '').trim();
    const policy = String(rule.policy || 'DIRECT').trim();
    const position = String(rule.position || 'prepend').trim() == 'append' ? 'append' : 'prepend';
    const noResolve = !!rule.noResolve;
    if (!RULE_OVERRIDE_TYPES.has(type) || !content || !policy) return null;
    return { type, content, policy, position, noResolve };
  };

  const normalizeRuleOverrideConfig = (config = {}) => {
    const source = config && typeof config == 'object' && !Array.isArray(config)
      ? config
      : defaultRuleOverrideConfig();
    const rules = Array.isArray(source.rules)
      ? source.rules.map(normalizeRuleOverrideRule).filter(Boolean)
      : [];
    return {
      enabled: source.enabled !== false,
      rules,
    };
  };

  const hasActiveRuleOverride = (config = {}) => {
    const normalized = normalizeRuleOverrideConfig(config);
    return !!(normalized.enabled && normalized.rules.length > 0);
  };

  const formatRuleOverrideRule = (rule = {}) => {
    const normalized = normalizeRuleOverrideRule(rule);
    if (!normalized) return '';
    const parts = [normalized.type, normalized.content, normalized.policy];
    if (normalized.noResolve) parts.push('no-resolve');
    return parts.join(',');
  };

  const collectRuleOverrideTexts = (...configs) => {
    const texts = [];
    configs.forEach((cfg) => {
      const normalized = normalizeRuleOverrideConfig(cfg || {});
      normalized.rules.forEach((rule) => {
        const text = formatRuleOverrideRule(rule);
        if (text) texts.push(text);
      });
    });
    return [...new Set(texts)];
  };

  const applyUiRuleOverridesToConfig = (config = {}, overrideConfig = {}, cleanupConfig = null) => {
    const normalized = normalizeRuleOverrideConfig(overrideConfig);
    const out = JSON.parse(JSON.stringify(config || {}));
    const currentRules = Array.isArray(out.rules) ? out.rules.slice() : [];
    const prependRules = [];
    const appendRules = [];
    normalized.rules.forEach((rule) => {
      const text = formatRuleOverrideRule(rule);
      if (!text) return;
      if (rule.position == 'append') appendRules.push(text);
      else prependRules.push(text);
    });
    const cleanupSet = new Set(collectRuleOverrideTexts(normalized, cleanupConfig));
    const middleRules = currentRules.filter((rule) => !cleanupSet.has(String(rule || '').trim()));
    if (hasActiveRuleOverride(normalized)) {
      const fallback = middleRules.findIndex(rule => /^\s*(?:MATCH|FINAL)\s*,/i.test(rule));
      middleRules.splice(fallback < 0 ? middleRules.length : fallback, 0,
        ...new Set(appendRules.filter(rule => !prependRules.includes(rule))));
      middleRules.unshift(...new Set(prependRules));
    }
    out.rules = middleRules;
    return out;
  };


  const yamlScalar = (value) => {
    if (value === null || value === undefined) return 'null';
    if (typeof value == 'number' && !Number.isFinite(value)) throw new TypeError('YAML 不支持 NaN 或 Infinity');
    if (typeof value == 'number' || typeof value == 'boolean') return String(value);
    return JSON.stringify(String(value)).replace(/[\u0085\u2028\u2029]/g, char => '\\u' + char.charCodeAt(0).toString(16).padStart(4, '0'));
  };

  const yamlKey = (key = '') => {
    const text = String(key);
    const reserved = /^(?:null|~|true|false|yes|no|on|off|nan|inf|-inf)$/i.test(text);
    const numericLike = /^[+-]?(?:\d+(?:\.\d*)?|\.\d+)(?:e[+-]?\d+)?$/i.test(text);
    const dateLike = /^\d{4}-\d{1,2}-\d{1,2}(?:[Tt ].*)?$/.test(text);
    return /^[A-Za-z_][A-Za-z0-9_.-]*$/.test(text) && !reserved && !numericLike && !dateLike
      ? text
      : yamlScalar(text);
  };

  const isPlainYamlObject = (value) =>
    !!value && typeof value == 'object' && !Array.isArray(value);

  // 写模板前只校验顶层容器类型：JS 覆写返回错类型时当场失败，而不是把 template.yaml 写坏、
  // 等下一次 ensureTemplateForF50 才报错（那时用户的模板已经被覆盖一次）。子键语义交给核心 -t。
  const TEMPLATE_ARRAY_KEYS = ['proxies', 'proxy-groups', 'rules'];
  const TEMPLATE_MAPPING_KEYS = ['dns', 'tun', 'sniffer', 'profile', 'proxy-providers', 'rule-providers'];
  const assertTemplateShapeForWrite = (config, label = 'template.yaml') => {
    assertYamlRootMap(config, label);
    for (const key of TEMPLATE_ARRAY_KEYS) {
      if (config[key] != null && !Array.isArray(config[key])) throw new Error(`${label} 的 ${key} 必须是数组`);
    }
    for (const key of TEMPLATE_MAPPING_KEYS) {
      if (config[key] != null && !isPlainYamlObject(config[key])) throw new Error(`${label} 的 ${key} 必须是映射对象`);
    }
    return config;
  };

  const dumpYamlValue = (value, indent = 0) => {
    const pad = ' '.repeat(indent);
    if (Array.isArray(value)) {
      if (value.length == 0) return '[]';
      return value.map((item) => {
        if (Array.isArray(item) || isPlainYamlObject(item)) {
          const renderedLines = dumpYamlValue(item, indent + 2).split('\n');
          const firstLine = (renderedLines.shift() || '').trimStart();
          return `${pad}- ${firstLine}${renderedLines.length ? `\n${renderedLines.join('\n')}` : ''}`;
        }
        return `${pad}- ${yamlScalar(item)}`;
      }).join('\n');
    }
    if (isPlainYamlObject(value)) {
      const entries = Object.entries(value).filter(([, item]) => item !== undefined);
      if (entries.length == 0) return '{}';
      return entries.map(([key, item]) => {
        if (Array.isArray(item)) {
          return `${pad}${yamlKey(key)}:${item.length ? `\n${dumpYamlValue(item, indent + 2)}` : ' []'}`;
        }
        if (isPlainYamlObject(item)) {
          const rendered = dumpYamlValue(item, indent + 2);
          return `${pad}${yamlKey(key)}:${rendered === '{}' ? ' {}' : `\n${rendered}`}`;
        }
        return `${pad}${yamlKey(key)}: ${yamlScalar(item)}`;
      }).join('\n');
    }
    return yamlScalar(value);
  };

  const dumpConfigYaml = (config = {}) => `${dumpYamlValue(config, 0)}\n`;

  // ===== Compatibility-first YAML JSON bridge =====
  // yq is used only as a read-only YAML parser/validator. All mutations happen
  // on plain JavaScript objects, then a complete YAML document is staged,
  // validated and atomically committed beside the target file.
  const YAML_BRIDGE_VERSION = '1';
  const YAML_BRIDGE_MAX_BYTES = 8 * 1024 * 1024;
  const GENERATED_TEMPLATE_MARKER = '# F50 mihomo template - generated by Kano policy tools';

  const cloneJsonValue = (value) => JSON.parse(JSON.stringify(value));

  const assertYamlRootMap = (value, label = 'YAML') => {
    if (!isPlainYamlObject(value)) {
      throw new Error(`${label} 顶层必须是映射对象`);
    }
    return value;
  };



  const utf8ByteLength = (text = '') => {
    const value = String(text || '');
    if (typeof TextEncoder != 'undefined') return new TextEncoder().encode(value).length;
    try {
      return unescape(encodeURIComponent(value)).length;
    } catch (_) {
      return value.length;
    }
  };


  // yq is an advanced-feature dependency, not a prerequisite for installing/starting Mihomo.
  // On a clean UFI environment, repair it lazily only when a YAML-backed feature is actually used.
  const yqExecutableCheckCmd = () => `
    [ -x "$YQ" ] || { echo "YQ_MISSING: $YQ"; exit 1; }
  `;

  // yq 是否支持 --yaml-fix-merge-anchor-to-spec 由设备上的实际版本决定；整页只探测一次。
  let yqMergeAnchorFlag = null;
  const yqMergeAnchorFlagCmd = async () => {
    if (yqMergeAnchorFlag === null) {
      const res = await runShellWithRoot(`YQ=${shellQuote(`${CLASH_DIR}/Tools/yq_linux_arm64`)}
        if [ -x "$YQ" ] && "$YQ" --help 2>/dev/null | grep -q -- '--yaml-fix-merge-anchor-to-spec'; then echo 1; else echo 0; fi`, 10000);
      yqMergeAnchorFlag = res?.success && String(res.content || '').trim() === '1' ? ' --yaml-fix-merge-anchor-to-spec' : '';
    }
    return yqMergeAnchorFlag;
  };

  const readYamlObject = async (yamlPath, label = 'YAML', { generatedMarker = false } = {}) => {
    const res = await runShellWithRoot(`
        set -e
        ${buildF50ShellBase()}
        FILE=${shellQuote(yamlPath)}
        YQ=${shellQuote(`${CLASH_DIR}/Tools/yq_linux_arm64`)}
        ${prepareYqRuntimeCmd()}
        ${yqExecutableCheckCmd()}
        [ -s "$FILE" ] || { echo "YAML_FILE_MISSING: $FILE"; exit 1; }
        size="$(wc -c < "$FILE" 2>/dev/null || echo 0)"
        echo "$size" | grep -Eq '^[0-9]+$' || size=0
        [ "$size" -le ${YAML_BRIDGE_MAX_BYTES} ] || {
          echo "YAML_FILE_TOO_LARGE: bytes=$size limit=${YAML_BRIDGE_MAX_BYTES}"
          exit 1
        }
        set -- e${await yqMergeAnchorFlagCmd()}
        yaml_read_stderr="$KANO_YQ_TMP/yq_json_read.$$.err"
        trap 'rm -f "$yaml_read_stderr"' EXIT
        if f50_limit 15 "$YQ" "$@" -e -o=json 'select([.. | select(tag == "!!map") | keys | select(length != (unique | length))] | length == 0)' "$FILE" 2>"$yaml_read_stderr"; then
          :
        else
          yaml_read_rc=$?
          cat "$yaml_read_stderr"
          exit "$yaml_read_rc"
        fi
        ${generatedMarker ? `printf '\\nF50_YAML_GENERATED=%s\\n' "$(grep -qF ${shellQuote(GENERATED_TEMPLATE_MARKER)} "$FILE" && echo 1 || echo 0)"` : ''}
        `, 20 * 1000);
    if (!res.success) {
      return {
        ok: false,
        value: null,
        message: `${label} 读取或解析失败\n${res.content || ''}`.trim(),
        shell: res,
      };
    }
    try {
      let text = String(res.content || '');
      let generated;
      if (generatedMarker) {
        const at = text.indexOf('\nF50_YAML_GENERATED=');
        if (at < 0) throw new Error('缺少模板生成标记');
        generated = text.slice(at + '\nF50_YAML_GENERATED='.length).trim() === '1';
        text = text.slice(0, at);
      }
      const value = JSON.parse(text.trim());
      assertYamlRootMap(value, label);
      f50AssertSafeJsonNumbers(value);
      return { ok: true, value, generated, message: '', shell: res };
    } catch (e) {
      return {
        ok: false,
        value: null,
        message: `${label} 转换为单个 JSON 映射失败：${e.message || e}`,
        shell: res,
      };
    }
  };

  const yamlHasGeneratedMarker = async (yamlPath) => {
    const res = await runShellWithRoot(`
        [ -s ${shellQuote(yamlPath)} ] && grep -qF ${shellQuote(GENERATED_TEMPLATE_MARKER)} ${shellQuote(yamlPath)} && echo 1 || echo 0
        `, 10 * 1000);
    if (!res || !res.success) return null;
    return String(res.content || '').trim() == '1';
  };
  const stageTextBesideTarget = async (targetPath, text, label = 'YAML') => {
    const value = String(text || '');
    const expectedBytes = utf8ByteLength(value);
    if (expectedBytes <= 0) {
      return { ok: false, stagePath: '', message: `${label} 输出为空，已拒绝写入` };
    }
    if (expectedBytes > YAML_BRIDGE_MAX_BYTES) {
      return {
        ok: false,
        stagePath: '',
        message: `${label} 输出过大：${expectedBytes} bytes，限制 ${YAML_BRIDGE_MAX_BYTES} bytes`,
      };
    }
    const token = `${Date.now()}_${createRandomString(8)}`;
    const stagePath = `${targetPath}.kano_stage_${token}`;
    let uploadedPath = '';
    try {
      uploadedPath = await uploadFileToDevice(
        new File([value], `kano_yaml_stage_${token}.yaml`, { type: 'text/yaml' }),
      );
    } catch (e) {
      return {
        ok: false,
        stagePath: '',
        message: `${label} 上传暂存失败：${e && e.message ? e.message : e}`,
      };
    }

    const stageRes = await runShellWithRoot(`
        set -e
        TARGET=${shellQuote(targetPath)}
        STAGE=${shellQuote(stagePath)}
        UPLOADED=${shellQuote(uploadedPath)}
        DIR=${shellQuote(stagePath.replace(/\/[^/]*$/, ''))}
        expected=${expectedBytes}
        cleanup_yaml_upload() {
          rc=$?
          rm -f "$UPLOADED" 2>/dev/null || true
          if [ "$rc" -ne 0 ]; then rm -f "$STAGE" 2>/dev/null || true; fi
          trap - EXIT
          exit "$rc"
        }
        trap cleanup_yaml_upload EXIT
        [ -d "$DIR" ] || { echo "YAML_STAGE_DIR_MISSING: $DIR"; exit 1; }
        [ ! -L "$TARGET" ] || { echo "YAML_TARGET_SYMLINK_REJECTED: $TARGET"; exit 1; }
        [ -s "$UPLOADED" ] || { echo "YAML_UPLOAD_MISSING: $UPLOADED"; exit 1; }
        uploaded_size="$(wc -c < "$UPLOADED" 2>/dev/null || echo 0)"
        [ "$uploaded_size" = "$expected" ] || {
          echo "YAML_UPLOAD_SIZE_MISMATCH: expected=$expected actual=$uploaded_size"
          exit 1
        }
        umask 077
        mv -f "$UPLOADED" "$STAGE" || { echo "YAML_STAGE_MOVE_FAILED: $STAGE"; exit 1; }
        staged_size="$(wc -c < "$STAGE" 2>/dev/null || echo 0)"
        [ "$staged_size" = "$expected" ] || {
          echo "YAML_STAGE_SIZE_MISMATCH: expected=$expected actual=$staged_size"
          exit 1
        }
        echo "YAML_STAGE_BYTES=$staged_size"
        `, 20 * 1000, 3);
    if (!stageRes.success) {
      return { ok: false, stagePath: '', message: stageRes.content || `${label} 上传暂存提交失败` };
    }
    return { ok: true, stagePath, message: stageRes.content || '' };
  };

  const commitStagedYaml = async ({targetPath, stagePath, label = 'YAML', backup = true,
  backupTag = 'yaml_bridge', configSource = null, preserveSecret = true, sourceStagePath = null, removeSource = false,
  baseStagePath = null, basePath = null}) => {
  const withBase = baseStagePath !== null;
  const withSource = withBase || configSource !== null || sourceStagePath !== null || removeSource;
  if (withBase && (typeof baseStagePath !== 'string' || typeof basePath !== 'string' || targetPath === CLASH_CONFIG || configSource !== null || sourceStagePath !== null || removeSource)
    || !withBase && withSource && targetPath !== CLASH_CONFIG || configSource !== null && !['template.yaml','subscription_original','uploaded_config'].includes(configSource) || sourceStagePath !== null && typeof sourceStagePath !== 'string' || removeSource && sourceStagePath !== null) {
    return {ok:false,content:'F50_ERROR=invalid_config_source'};
  }
  const safeTag = String(backupTag || 'yaml_bridge').replace(/[^A-Za-z0-9_.-]+/g, '_');
  const script = `set -e
umask 077
TARGET=${shellQuote(targetPath)}
STAGE=${shellQuote(stagePath)}
SOURCE_FILE=${shellQuote(withBase ? basePath : CLASH_CONFIG_SOURCE_FILE)}
SOURCE_VALUE=${shellQuote(configSource || '')}
WITH_SOURCE=${withSource ? 1 : 0}
SOURCE_STAGE=${shellQuote(baseStagePath || sourceStagePath || '')}
SOURCE_DELETE=${removeSource ? 1 : 0}
PROTECT_SECRET=${targetPath === CLASH_CONFIG && preserveSecret ? 1 : 0}
BACKUP_REQUESTED=${backup ? 1 : 0}
BACKUP_TAG=${shellQuote(safeTag)}
YQ=${shellQuote(`${CLASH_DIR}/Tools/yq_linux_arm64`)}
${buildF50YamlCommitBody(withBase)}
`;
  const res = await runShellWithRoot(script, 45000);
  if (res.success) invalidateStatusSnapshot();
  const content = String(res.content || '');
  const field = (name) => (content.split(/\r?\n/).find(line => line.startsWith(name + '=')) || '').slice(name.length + 1);
  return {ok:res.success === true && /^YAML_COMMIT_(?:OK|UNCHANGED)=1$/m.test(content),
    unchanged:/^YAML_COMMIT_UNCHANGED=1$/m.test(content), backupPath:field('YAML_BACKUP'),
    oldHash:field('YAML_OLD_HASH'),newHash:field('YAML_NEW_HASH'),content,shell:res};
};


  const kprBaseWriteYamlObjectAtomic = async (yamlPath, objectValue, {
    label = 'YAML',
    marker = '',
    backup = true,
    backupTag = 'yaml_bridge',
    configSource = null,
    preserveSecret = true,
  } = {}) => {
    try {
      assertYamlRootMap(objectValue, label);
      if (yamlPath !== CLASH_CONFIG) assertTemplateShapeForWrite(objectValue, label);
      f50AssertSafeJsonNumbers(objectValue);
    } catch (e) {
      return { ok: false, content: e.message || String(e), shell: null };
    }
    const yamlBody = dumpConfigYaml(objectValue);
    const text = marker ? `${marker}\n${yamlBody}` : yamlBody;
    const staged = await stageTextBesideTarget(yamlPath, text, label);
    if (!staged.ok) return { ok: false, content: staged.message || '', shell: null };
    return commitStagedYaml({
      targetPath: yamlPath,
      stagePath: staged.stagePath,
      label,
      backup,
      backupTag,
      configSource,
      preserveSecret,
    });
  };


  const ensurePolicyStorage = async () => {
    const res = await runShellWithRoot(`
        set -e
        mkdir -p ${shellQuote(`${CLASH_DIR}/Tools`)} ${shellQuote(`${CLASH_PROXY_DIR}/proxies`)} ${shellQuote(CLASH_POLICY_DIR)} ${shellQuote(CLASH_SAFE_POLICY_DIR)}
        for POLICY_FILE in ${shellQuote(CLASH_REJECT_DOMAIN_FILE)} ${shellQuote(CLASH_DIRECT_DOMAIN_FILE)} ${shellQuote(CLASH_DIRECT_IP_FILE)} ${shellQuote(CLASH_PROXY_DOMAIN_FILE)}; do
          [ -f "$POLICY_FILE" ] || printf '# empty\\n' > "$POLICY_FILE"
          chmod 600 "$POLICY_FILE" 2>/dev/null || true
        done
        ${syncSafePolicyFilesCmd()}
        echo "POLICY_STORAGE_READY"
        `, 20 * 1000);
    return { ok: !!res.success, content: res.content || '', shell: res };
  };

  // TProxy 端口属于受控集合：iptables、DNS nat 与启动校验都按固定值下发，不从 options 读取。
  const buildManagedProxyProviders = (
    sources = [],
    { emptyUrls = false, localFiles = false } = {},
  ) => {
    let cleanSources = normalizeSubSourceList(sources);
    // A template without configured sources is an empty mapping, never a live URL placeholder.
    const providers = {};
    cleanSources.forEach((source) => {
      const provider = {
        type: localFiles || emptyUrls ? 'file' : 'http',
        path: `./proxies/${source.name}.yaml`,
        'health-check': {
          enable: true,
          url: 'https://www.gstatic.com/generate_204',
          interval: 900,
        },
      };
      if (!localFiles && !emptyUrls) {
        provider.url = source.url;
        provider.interval = subscriptionPreferences?.configured
          ? (subscriptionPreferences.auto ? subscriptionPreferences.intervalHours * 3600 : 0) : 86400;
        provider.header = {
          'User-Agent': [currentProviderUserAgent],
        };
      }
      providers[source.name] = provider;
    });
    return providers;
  };

  const buildManagedRuleProviders = () => ({
    kano_reject_domain: {
      type: 'file',
      behavior: 'classical',
      path: CLASH_SAFE_REJECT_DOMAIN_FILE,
      format: 'text',
    },
    kano_direct_domain: {
      type: 'file',
      behavior: 'classical',
      path: CLASH_SAFE_DIRECT_DOMAIN_FILE,
      format: 'text',
    },
    kano_direct_ip: {
      type: 'file',
      behavior: 'classical',
      path: CLASH_SAFE_DIRECT_IP_FILE,
      format: 'text',
    },
    kano_proxy_domain: {
      type: 'file',
      behavior: 'classical',
      path: CLASH_SAFE_PROXY_DOMAIN_FILE,
      format: 'text',
    },
  });

  const buildManagedFallbackRules = (proxyGroup = 'Proxy') => [
    'RULE-SET,kano_reject_domain,REJECT',
    'RULE-SET,kano_direct_domain,DIRECT',
    'RULE-SET,kano_direct_ip,DIRECT',
    `RULE-SET,kano_proxy_domain,${proxyGroup}`,
    'GEOSITE,private,DIRECT',
    'GEOSITE,cn,DIRECT',
    'GEOIP,cn,DIRECT,no-resolve',
    'GEOSITE,apple@cn,DIRECT',
    'GEOSITE,microsoft@cn,DIRECT',
    'GEOSITE,steam@cn,DIRECT',
    `GEOSITE,geolocation-!cn,${proxyGroup}`,
    `MATCH,${proxyGroup}`,
  ];

  const applyManagedDashboardFields = (config, { preserveConfig = false } = {}) => {
    assertYamlRootMap(config, '配置');
    // unified-delay 不参与接管、路由与面板校验，仅在用户未设置时补默认值。
    const needsUnifiedDelay = !preserveConfig && !Object.prototype.hasOwnProperty.call(config, 'unified-delay');
    const changed = config['external-ui'] == null
      || Object.prototype.hasOwnProperty.call(config, 'external-ui-name')
      || config['external-ui-url'] == null
      || needsUnifiedDelay;
    config['external-ui'] ??= ZASHBOARD_UI_DIR;
    config['external-ui-url'] ??= ZASHBOARD_UI_URL;
    if (needsUnifiedDelay) config['unified-delay'] = true;
    delete config['external-ui-name'];
    return changed;
  };

  const applyRequiredF50Fields = (config, {
    preservedSecret = '',
    preserveConfig = false,
  } = {}) => {
    assertYamlRootMap(config, '配置');
    if (typeof config['external-controller'] != 'string' || !config['external-controller'].trim()) {
      config['external-controller'] = `0.0.0.0:${F50_PORTS.controller}`;
    }
    applyManagedDashboardFields(config, { preserveConfig });
    if (typeof config.secret != 'string' || !config.secret.trim()) config.secret = preservedSecret || F50_DEFAULT_SECRET;
    if (!Object.prototype.hasOwnProperty.call(config, 'proxies')) config.proxies = [];
    return config;
  };

  const normalizeManagedProxyGroups = (config, providerNames = [], renamedProviders = null) => {
    if (config['proxy-groups'] != null && !Array.isArray(config['proxy-groups'])) {
      throw new Error('proxy-groups 必须是数组');
    }
    let groups = Array.isArray(config['proxy-groups']) ? cloneJsonValue(config['proxy-groups']) : [];
    let createdFallback = false;
    if (groups.length == 0) {
      createdFallback = true;
      groups = [
        {
          name: 'Proxy',
          type: 'select',
          proxies: ['Auto', 'DIRECT'],
          use: providerNames.slice(),
        },
        {
          name: 'Auto',
          type: 'url-test',
          url: 'https://www.gstatic.com/generate_204',
          interval: 900,
          tolerance: 80,
          use: providerNames.slice(),
        },
      ];
    }
    const names = new Set();
    groups.forEach((group, index) => {
      if (!isPlainYamlObject(group)) throw new Error(`proxy-groups[${index}] 必须是映射对象`);
      const name = String(group.name || '');
      if (!name.trim()) throw new Error(`proxy-groups[${index}] 缺少非空 name`);
      if (names.has(name)) throw new Error(`proxy-groups 存在重复组名：${name}`);
      names.add(name);
      group.name = name;
      if (Object.prototype.hasOwnProperty.call(group, 'use')) {
        if (!Array.isArray(group.use) || group.use.some(name => typeof name !== 'string')) {
          throw new Error(`proxy-groups[${index}].use 必须是字符串数组`);
        }
        // 引用的 provider 被合并或删除时映射为空数组，原样保留（删掉的槽位就不该再被引用）。
        // 只有在整个 use 被清空、组又没有 proxies 时才会被核心以 "use or proxies missing" 拒绝，
        // 那时回落到当前全部 provider，比让整份配置校验失败好。
        let useFallback = false;
        group.use = group.use.flatMap(name => {
          const mapped = renamedProviders && Object.prototype.hasOwnProperty.call(renamedProviders, name)
            ? renamedProviders[name] : null;
          if (mapped) return mapped;
          if (providerNames.includes(name)) return [name];
          useFallback = true;
          return [];
        });
        if (useFallback) group.use.push(...providerNames.filter(name => !group.use.includes(name)));
        if (!group.use.length && providerNames.length
          && !(Array.isArray(group.proxies) && group.proxies.length)) group.use = providerNames.slice();
      }
    });
    config['proxy-groups'] = groups;
    return { groups, proxyGroup: groups[0] ? groups[0].name : 'Proxy', createdFallback };
  };

  const MANAGED_RULE_SET_PATTERN = /^RULE-SET\s*,\s*kano_(reject_domain|direct_domain|direct_ip|proxy_domain)\s*,/;
  const removeLegacyManagedRulePrefix = (rules = [], proxyGroup = 'Proxy') => {
    let output = rules.slice();
    const expected = buildManagedFallbackRules(proxyGroup);
    const legacyProxy = buildManagedFallbackRules('Proxy');
    const prefixMatches = output.length >= expected.length && output.slice(0, expected.length).every((rule, index) => {
      return rule === expected[index] || rule === legacyProxy[index];
    });
    if (prefixMatches) {
      output = output.slice(expected.length);
      if (output[0] === `MATCH,${proxyGroup}` || output[0] === 'MATCH,Proxy') output = output.slice(1);
    }
    return output.filter((rule) => !MANAGED_RULE_SET_PATTERN.test(String(rule).trim()));
  };

  const applyManagedRules = (config, { generated = false, proxyGroup = 'Proxy' } = {}) => {
    if (config.rules != null && !Array.isArray(config.rules)) {
      throw new Error('rules 必须是数组');
    }
    if (config['rule-providers'] != null && !isPlainYamlObject(config['rule-providers'])) {
      throw new Error('rule-providers 必须是映射对象');
    }
    const rules = Array.isArray(config.rules) ? config.rules.slice() : [];
    const cleaned = rules.length > 0 && !generated ? removeLegacyManagedRulePrefix(rules, proxyGroup) : [];
    if (cleaned.length > 0) {
      if (config['rule-providers'] != null) {
        const providers = { ...config['rule-providers'] };
        delete providers.kano_reject_domain;
        delete providers.kano_direct_domain;
        delete providers.kano_direct_ip;
        delete providers.kano_proxy_domain;
        if (Object.keys(providers).length > 0) config['rule-providers'] = providers;
        else delete config['rule-providers'];
      }
      config.rules = cleaned;
      return;
    }
    config['rule-providers'] = {
      ...(isPlainYamlObject(config['rule-providers']) ? config['rule-providers'] : {}),
      ...buildManagedRuleProviders(),
    };
    config.rules = buildManagedFallbackRules(proxyGroup);
  };

  const validateManagedConfigObject = (config, {
    expectedProviderCount = null,
    requireProviderUrls = false,
  } = {}) => {
    assertYamlRootMap(config, '配置');
    if (!isPlainYamlObject(config['proxy-providers'])) throw new Error('proxy-providers 必须是映射对象');
    const providerEntries = Object.entries(config['proxy-providers']);
    if (expectedProviderCount != null && providerEntries.length != expectedProviderCount) {
      throw new Error(`proxy-providers 数量不匹配：expected=${expectedProviderCount} actual=${providerEntries.length}`);
    }
    providerEntries.forEach(([name, provider]) => {
      if (!name.trim() || !isPlainYamlObject(provider)) throw new Error(`proxy-provider ${name || '<empty>'} 格式无效`);
      if (provider.type == 'http' && requireProviderUrls && !isHttpUrl(provider.url || '')) {
        throw new Error(`proxy-provider ${name} 缺少有效 http/https URL`);
      }
      if (provider.type == 'file' && !String(provider.path || '').trim()) {
        throw new Error(`proxy-provider ${name} 缺少本地 path`);
      }
      if (!['http', 'file', 'inline'].includes(provider.type)) {
        throw new Error(`proxy-provider ${name} 类型不支持：${provider.type || '<empty>'}`);
      }
    });
    if (!Array.isArray(config['proxy-groups'])) throw new Error('proxy-groups 必须是数组');
    const names = new Set();
    config['proxy-groups'].forEach((group, index) => {
      if (!isPlainYamlObject(group)) throw new Error(`proxy-groups[${index}] 必须是映射对象`);
      const name = String(group.name || '');
      if (!name.trim()) throw new Error(`proxy-groups[${index}] 缺少 name`);
      if (names.has(name)) throw new Error(`proxy-groups 存在重复组名：${name}`);
      names.add(name);
    });
    if (!Array.isArray(config.rules)) throw new Error('rules 必须是数组');
    if (config.rules.length == 0) throw new Error('rules 为空，拒绝生成无规则配置');
    if (config.proxies != null && !Array.isArray(config.proxies)) throw new Error('proxies 必须是数组');
    if (config['rule-providers'] != null && !isPlainYamlObject(config['rule-providers'])) {
      throw new Error('rule-providers 必须是映射对象');
    }
    return true;
  };

  const normalizeManagedTemplateObject = (rawConfig, sources = [], {
    generated = false,
    emptyProviderUrls = true,
    localProviderFiles = false,
  } = {}) => {
    const config = cloneJsonValue(assertYamlRootMap(rawConfig, 'template.yaml'));
    const providerNames = providerNamesForTemplate(sources);
    // 生成的模板统一补默认面板字段；用户已有模板则尊重其 unified-delay 设置。
    applyRequiredF50Fields(config, { preserveConfig: !generated });
    delete config['Proxy-Providers'];
    delete config['proxy-Providers'];
    delete config['Proxy-providers'];
    const originalProviders = config['proxy-providers'] == null ? {} : config['proxy-providers'];
    if (!isPlainYamlObject(originalProviders)) throw new Error('proxy-providers 必须是映射对象');
    const cleanSources = normalizeSubSourceList(sources);
    const managedFile = ([name, provider]) => provider && provider.type === 'file'
      && /^Provider[1-9]\d*$/.test(name) && provider.path === `./proxies/${name}.yaml`;
    const entries = Object.entries(originalProviders);
    const managedSlot = (name) => /^Provider[1-9]\d*$/.test(name);
    const candidates = entries.filter(entry => entry[1] && entry[1].type === 'http' || managedFile(entry));
    const used = new Set(), bindings = new Map();
    // 中间模板的受管 file 已有稳定身份，不能被同 URL 的 HTTP 别名替换。
    for (const source of cleanSources) {
      const matched = candidates.find(entry => managedFile(entry) && entry[0] === source.name);
      if (matched) { bindings.set(source.name, matched); used.add(matched[0]); }
    }
    // 其余先按 URL 匹配全部来源，避免删掉首个订阅后错用它的覆写。
    for (const source of cleanSources) {
      if (bindings.has(source.name)) continue;
      const matches = candidates.filter(([name, provider]) => !used.has(name) && provider.type === 'http' && provider.url === source.url);
      const matched = matches.find(([name]) => name === source.name) || matches[0];
      if (matched) { bindings.set(source.name, matched); used.add(matched[0]); }
    }
    // 只有受管槽位（ProviderN）能按位置回收给剩余来源。用户自建的其它 http provider 不参与，
    // 否则旧订阅留下的 override/filter 会被静默套到另一个订阅上。
    for (const source of cleanSources) {
      if (bindings.has(source.name)) continue;
      const matched = candidates.find(([name, provider]) => !used.has(name) && managedSlot(name) && !cleanSources.some(source => provider.url === source.url));
      if (matched) { bindings.set(source.name, matched); used.add(matched[0]); }
    }
    const renamedProviders = Object.fromEntries(candidates.map(([name]) => [name, []]));
    for (const [name, bound] of bindings) renamedProviders[bound[0]] = [name];
    const aliases = candidates.filter(([name, provider]) => !used.has(name) && provider.type === 'http'
      && cleanSources.some(source => provider.url === source.url));
    // 未绑定也不是别名的槽位直接丢弃：它对应已删除的订阅，留着会继续去下载那个地址。
    const manual = entries.filter(entry => !candidates.includes(entry)).filter(([name, provider]) => {
      const cache = provider && provider.type === 'file' && /^\.\/proxies\/(Provider[1-9]\d*)\.yaml$/.exec(provider.path || '');
      if (!cache || !Object.prototype.hasOwnProperty.call(renamedProviders, cache[1])) return true;
      const target = renamedProviders[cache[1]][0];
      if (!target) { renamedProviders[name] = []; return false; }
      provider.path = `./proxies/${target}.yaml`;
      return true;
    });
    const providers = {};
    for (const [name, provider] of manual) {
      let target = name;
      while (providerNames.includes(target) || Object.prototype.hasOwnProperty.call(providers, target)
        || target !== name && Object.prototype.hasOwnProperty.call(originalProviders, target)) target += '_alias';
      Object.defineProperty(providers, target, { value: provider, enumerable: true, writable: true, configurable: true });
      if (target !== name) renamedProviders[name] = [target];
    }
    const defaults = buildManagedProxyProviders(cleanSources, { emptyUrls: emptyProviderUrls, localFiles: localProviderFiles });
    for (const source of cleanSources) {
      const bound = bindings.get(source.name), previous = bound ? bound[1] : {};
      const provider = { ...defaults[source.name], ...cloneJsonValue(previous), type: defaults[source.name].type, path: defaults[source.name].path };
      if (provider.type === 'http') {
        provider.url = source.url;
        if (subscriptionPreferences?.configured) provider.interval = defaults[source.name].interval;
        if (provider.header != null && !isPlainYamlObject(provider.header)) throw new Error(`proxy-provider ${source.name}.header 必须是映射对象`);
        provider.header = { ...(provider.header || {}), 'User-Agent': defaults[source.name].header['User-Agent'] };
      } else delete provider.url;
      providers[source.name] = provider;
      if (bound) renamedProviders[bound[0]] = [source.name];
    }
    for (const [name, previous] of aliases) {
      let target = name;
      while (Object.prototype.hasOwnProperty.call(providers, target)
        || target !== name && Object.prototype.hasOwnProperty.call(originalProviders, target)) target += '_alias';
      const provider = cloneJsonValue(previous);
      if (localProviderFiles) {
        const source = cleanSources.find(source => source.url === provider.url);
        provider.type = 'file';
        provider.path = `./proxies/${source.name}.yaml`;
        delete provider.url;
      }
      Object.defineProperty(providers, target, { value: provider, enumerable: true, writable: true, configurable: true });
      renamedProviders[name] = [target];
    }
    config['proxy-providers'] = providers;
    const groupResult = normalizeManagedProxyGroups(config, Object.keys(providers), renamedProviders);
    applyManagedRules(config, { generated, proxyGroup: groupResult.proxyGroup });
    validateManagedConfigObject(config, {
      expectedProviderCount: providerNames.length + manual.length + aliases.length,
      requireProviderUrls: !emptyProviderUrls,
    });
    return {
      config,
      providerNames,
      proxyGroup: groupResult.proxyGroup,
      rulesCount: config.rules.length,
      groupCount: config['proxy-groups'].length,
    };
  };

  const buildF50TemplateObject = (sources = [], controllerSettings = {}) => ({
    port: F50_PORTS.http,
    'socks-port': F50_PORTS.socks,
    'mixed-port': F50_PORTS.mixed,
    'redir-port': 0,
    'tproxy-port': F50_PORTS.tproxy,
    'allow-lan': true,
    'bind-address': '*',
    mode: 'rule',
    'log-level': 'info',
    ipv6: false,
    'external-controller': String(controllerSettings.controller || `0.0.0.0:${F50_PORTS.controller}`),
    'external-ui': ZASHBOARD_UI_DIR,
    'external-ui-url': ZASHBOARD_UI_URL,
    'unified-delay': true,
    secret: String(controllerSettings.secret || F50_DEFAULT_SECRET),
    profile: {
      'store-selected': true,
      'store-fake-ip': false,
    },
    dns: {
      enable: true,
      listen: `0.0.0.0:${F50_PORTS.dns}`,
      ipv6: false,
      'enhanced-mode': 'redir-host',
      'default-nameserver': ['223.5.5.5', '119.29.29.29'],
      nameserver: ['https://dns.alidns.com/dns-query', 'https://doh.pub/dns-query'],
    },
    'proxy-providers': buildManagedProxyProviders(sources, { emptyUrls: true }),
    'proxy-groups': [],
    'rule-providers': {},
    rules: [],
    proxies: [],
  });


  const updateAirportDnsTemplate = (template, policy) => {
    const config = cloneJsonValue(assertYamlRootMap(template, '基础模板'));
    if (config.dns != null && !isPlainYamlObject(config.dns)) throw new Error('模板中的 DNS 必须是映射对象');
    if (!isPlainYamlObject(policy)) throw new Error('节点 DNS 策略必须是“域名 → DNS”的映射');
    const entries = Object.entries(policy).map(([domain, value]) => {
      const name = domain.trim();
      if (!name || /[\s/?#]/.test(name)) throw new Error('填写节点域名或域名后缀，不要填写订阅链接');
      const servers = Array.isArray(value) ? value : [value];
      if (!servers.length || servers.some((server) => typeof server !== 'string' || !server.trim() || /\s/.test(server.trim()))) {
        throw new Error('每个节点域名至少需要一个 DNS 地址，每行一个');
      }
      const clean = [...new Set(servers.map((server) => server.trim()))];
      return [name, Array.isArray(value) ? clean : clean[0]];
    });
    config.dns = config.dns || {};
    if (entries.length) {
      config.dns['proxy-server-nameserver-policy'] = Object.fromEntries(entries);
      const defaults = config.dns['proxy-server-nameserver'];
      if (defaults == null || Array.isArray(defaults) && defaults.length === 0) {
        config.dns['proxy-server-nameserver'] = cloneJsonValue(PROFILE_BASE.dns['proxy-server-nameserver']);
      }
    } else {
      delete config.dns['proxy-server-nameserver-policy'];
    }
    return config;
  };

  const readAirportDnsTemplate = async () => {
    const probe = await runShellWithRoot(`
      if [ -s ${shellQuote(CLASH_TEMPLATE_BASE)} ]; then printf base;
      elif [ -s ${shellQuote(CLASH_TEMPLATE)} ]; then printf current;
      elif [ -s ${shellQuote(CLASH_CONFIG)} ]; then printf runtime; fi
    `, 5000);
    if (!probe.success) return { ok: false, message: '无法读取模板状态' };
    const kind = String(probe.content || '').trim();
    if (!['base', 'current', 'runtime'].includes(kind)) return { ok: false, message: '请先上传模板或配置文件' };
    const path = kind === 'base' ? CLASH_TEMPLATE_BASE : kind === 'current' ? CLASH_TEMPLATE : CLASH_CONFIG;
    const read = await readYamlObject(path, '基础模板', { generatedMarker: true });
    if (!read.ok) return read;
    const generated = read.generated;
    try {
      updateAirportDnsTemplate(read.value, read.value.dns && read.value.dns['proxy-server-nameserver-policy'] || {});
      return { ...read, generated };
    } catch (error) {
      return { ok: false, message: error.message };
    }
  };

  const saveAirportDnsPolicy = async (policy) => {
    const read = await readAirportDnsTemplate();
    if (!read.ok) { createToast(safeTextToHtml(read.message), 'red', 8000); return false; }
    try {
      const write = await writeYamlObjectAtomic(CLASH_TEMPLATE_BASE, updateAirportDnsTemplate(read.value, policy), {
        label: '基础模板', marker: read.generated ? GENERATED_TEMPLATE_MARKER : '', backup: true, backupTag: 'airport_dns',
      });
      if (!write.ok) { createToast(`节点 DNS 策略保存失败<br>${safeTextToHtml(write.content || '')}`, 'red', 8000); return false; }
      return true;
    } catch (error) {
      createToast(safeTextToHtml(error.message), 'red', 8000);
      return false;
    }
  };

  const extractAirportDnsPolicy = (value) => {
    const source = value && value.dns || value;
    if (!isPlainYamlObject(source)) throw new Error('请粘贴域名与 DNS 的 YAML 映射');
    const policy = source['proxy-server-nameserver-policy'] || source;
    const normalized = updateAirportDnsTemplate({}, policy);
    const result = normalized.dns['proxy-server-nameserver-policy'] || {};
    if (!Object.keys(result).length) throw new Error('没有可导入的节点 DNS 策略');
    return result;
  };

  const parseAirportDnsText = async (text) => {
    if (!String(text || '').trim()) throw new Error('请先粘贴节点 DNS 策略配置');
    const staged = await stageTextBesideTarget(CLASH_TEMPLATE_BASE, text, '节点 DNS 策略');
    if (!staged.ok) throw new Error('节点 DNS 策略暂存失败；请检查设备连接与可用空间');
    try {
      const read = await readYamlObject(staged.stagePath, '节点 DNS 策略');
      if (!read.ok) throw new Error('无法解析粘贴内容；请检查 YAML 缩进与 DNS 地址');
      return extractAirportDnsPolicy(read.value);
    } finally {
      await runShellWithRoot('rm -f ' + shellQuote(staged.stagePath), 5000);
    }
  };

  const readRuleOverrideConfig = async () => {
    const res = await runShellWithRoot(`
        if [ -f ${shellQuote(CLASH_RULE_OVERRIDE_JSON)} ]; then timeout 5s cat ${shellQuote(CLASH_RULE_OVERRIDE_JSON)}; fi
        `);
    if (!res.success) throw new Error('无法读取图形规则，请重试');
    const text = String(res.content || '').trim();
    if (!text) return defaultRuleOverrideConfig();
    try {
      const parsed = JSON.parse(text);
      if (!isPlainYamlObject(parsed)) throw new Error();
      return normalizeRuleOverrideConfig(parsed);
    } catch (_) {
      throw new Error('图形规则文件无效，请在“配置文件”中修复');
    }
  };

  const saveOverrideText = async (target, text, label) => {
    const res = await runShellWithRoot(`
        set -e
        mkdir -p ${shellQuote(`${CLASH_DIR}/Tools`)}
        TARGET=${shellQuote(target)}
        TMP="$TARGET.kano_new.$$"
        trap 'rm -f "$TMP" 2>/dev/null || true' EXIT
        printf '%s' ${shellQuote(text)} > "$TMP"
        chmod 600 "$TMP"
        mv -f "$TMP" "$TARGET"
        trap - EXIT
        `);
    if (!res.success) {
      createToast(`保存${label}失败<br>${safeTextToHtml(res.content || '')}`, 'red', 8000);
    }
    return !!res.success;
  };
  const saveRuleOverrideConfig = async (config = {}) =>
    saveOverrideText(CLASH_RULE_OVERRIDE_JSON, JSON.stringify(normalizeRuleOverrideConfig(config), null, 2) + '\n', '图形规则');







  const buildDefaultOverrideJs = () => [
    '/**',
    ' * F50 JS 覆写：写法尽量贴近桌面端 mihomo/Clash Verge 覆写脚本。',
    ' * 保存后会基于 template.base.yaml 生成 template.yaml，不会直接把整份模板替换成固定内容。',
    ' * 常用写法：只改 config.rules，或少量改 proxy-groups。',
    ' */',
    'function main(config) {',
    '  config.rules = config.rules || [];',
    '',
    '  // 示例 1：让某个域名直连，放到规则最前面',
    '  // config.rules.unshift("DOMAIN-SUFFIX,apple.com,DIRECT");',
    '',
    '  // 示例 2：让某个域名强制走代理组 Proxy',
    '  // config.rules.unshift("DOMAIN-SUFFIX,google.com,Proxy");',
    '',
    '  // 示例 3：拦截广告域名',
    '  // config.rules.unshift("DOMAIN-SUFFIX,doubleclick.net,REJECT");',
    '',
    '  return config;',
    '}',
    '',
  ].join('\n');

  const normalizeOverrideJs = (code = '') => String(code || '')
    .replace(/export\s+default\s+function\s+main\s*\(/g, 'function main(')
    .replace(/export\s+default\s+function\s*\(/g, 'function main(')
    // 其余 `export default (config) => ...` / `export default {...}` 统一转成 CommonJS 形式。
    .replace(/\bexport\s+default\s+/g, 'module.exports = ');

  // 静态层只拦"能在 Worker 内重新获得执行能力"的写法。浏览器/网络能力（fetch、WebSocket、
  // importScripts、document、location 等）由 Worker 运行时逐个 defineProperty 成 undefined，
  // 静态层再拦它们只会误伤正常内容：规则里的 `.top` 域名、注释里的 document/fetch 都会被判违规。
  const OVERRIDE_JS_MAX_BYTES = 60000;
  const validateOverrideJsSafety = (code = '') => {
    const safeCode = normalizeOverrideJs(code);
    const blockedPattern = /\b(eval|Function|WebAssembly|import|importScripts|self|globalThis|constructor|__proto__|prototype|runShellWithRoot|KANO_baseURL|common_headers)\b/;
    if (utf8ByteLength(safeCode.trim() ? safeCode.trimEnd() + '\n' : '') > OVERRIDE_JS_MAX_BYTES) {
      throw new Error('JS 覆写内容超过 60,000 字节，请精简后保存');
    }
    const decoded = safeCode.replace(/\\(?:u([0-9a-fA-F]{4})|u\{([0-9a-fA-F]{1,6})\}|x([0-9a-fA-F]{2}))/g,
      (match, utf16, point, byte) => {
        const value = parseInt(utf16 || point || byte, 16);
        return value <= 0x10ffff ? String.fromCodePoint(value) : match;
      });
    if (blockedPattern.test(decoded)) {
      throw new Error('JS 覆写包含被禁止的动态执行、动态导入或原型访问写法；已拒绝保存');
    }
    return safeCode;
  };

  const readJsOverrideText = async () => {
    const res = await runShellWithRoot(`
        if [ -f ${shellQuote(CLASH_OVERRIDE_JS)} ]; then timeout 5s cat ${shellQuote(CLASH_OVERRIDE_JS)}; fi
        `);
    if (!res.success) throw new Error('无法读取 JS 覆写，请重试');
    return String(res.content || '');
  };

  const saveJsOverrideText = async (text = '') => {
    let code;
    try {
      code = validateOverrideJsSafety(String(text || '').replace(/\r\n/g, '\n'));
    } catch (e) {
      createToast(textToHtml(e.message || e), 'red', 8000);
      return false;
    }
    const output = code.trim() ? `${code.replace(/\s+$/, '')}\n` : '';
    return saveOverrideText(CLASH_OVERRIDE_JS, output, ' JS 覆写');
  };


  const hasSavedJsOverride = async () => {
    const res = await runShellWithRoot(`[ -s ${shellQuote(CLASH_OVERRIDE_JS)} ] && echo 1 || echo 0`);
    if (!res.success) throw new Error('无法检查 JS 覆写，请重试');
    return String(res.content || '').trim() == '1';
  };

  const runJsOverrideOnConfig = async (code = '', config = {}) => {
    const safeCode = validateOverrideJsSafety(code);
    if (typeof Worker != 'function' || typeof Blob != 'function' || !globalThis.URL || typeof globalThis.URL.createObjectURL != 'function') {
      throw new Error('当前浏览器不支持隔离 Worker；已拒绝在主线程执行 JS 覆写');
    }

    const input = JSON.parse(JSON.stringify(config || {}));
    delete input.secret;
    const workerSource = `
      "use strict";
      (() => {
      const FunctionConstructor = Function;
      const safePostMessage = self.postMessage.bind(self);
      const safeAddEventListener = self.addEventListener.bind(self);
      for (const prototype of [Function.prototype, Object.getPrototypeOf(async function() {}), Object.getPrototypeOf(function*() {}), Object.getPrototypeOf(async function*() {})]) {
        Object.defineProperty(prototype, "constructor", { value: undefined, writable: false, configurable: false });
      }
      const blockedGlobals = [
        "Function", "eval",
        "fetch", "XMLHttpRequest", "WebSocket", "WebSocketStream", "EventSource", "WebTransport",
        "FontFace", "fonts", "Notification",
        "Worker", "SharedWorker", "importScripts", "indexedDB", "caches",
        "navigator", "location", "postMessage", "close", "setTimeout", "setInterval", "BroadcastChannel",
        "addEventListener", "removeEventListener", "dispatchEvent"
      ];
      // Worker APIs can also be reached through WorkerGlobalScope.prototype.
      for (let scope = self; scope; scope = Object.getPrototypeOf(scope)) {
        for (const name of blockedGlobals) {
          if (scope !== self && !Object.prototype.hasOwnProperty.call(scope, name)) continue;
          Object.defineProperty(scope, name, { value: undefined, writable: false, configurable: false });
        }
      }
      safeAddEventListener("message", (event) => {
        try {
          const code = String(event.data && event.data.code || "");
          const config = event.data && event.data.config;
          const module = { exports: {} };
          const exports = module.exports;
          const runnerBody =
            '\"use strict\";\\n' + code + '\\n' +
            'let fn = null;\\n' +
            'if (typeof main === "function") fn = main;\\n' +
            'else if (typeof module.exports === "function") fn = module.exports;\\n' +
            'else if (module.exports && typeof module.exports.default === "function") fn = module.exports.default;\\n' +
            'else if (module.exports && typeof module.exports.main === "function") fn = module.exports.main;\\n' +
            'else if (typeof exports.default === "function") fn = exports.default;\\n' +
            'if (!fn) return config;\\n' +
            'const out = fn(config);\\n' +
            'return out || config;\\n';
          const runner = new FunctionConstructor("config", "module", "exports", runnerBody);
          const output = runner(config, module, exports);
          safePostMessage({ ok: true, output });
        } catch (error) {
          safePostMessage({
            ok: false,
            error: String(error && (error.stack || error.message) || error)
          });
        }
      });
      })();
    `;

    const blobUrl = URL.createObjectURL(new Blob([workerSource], { type: 'text/javascript' }));
    let worker = null;
    try {
      worker = new Worker(blobUrl);
      const output = await new Promise((resolve, reject) => {
        const timer = setTimeout(() => {
          try { worker.terminate(); } catch (_) {}
          reject(new Error('JS 覆写执行超时（3.5 秒）；隔离 Worker 已终止'));
        }, 3500);
        worker.onmessage = (event) => {
          clearTimeout(timer);
          const data = event.data || {};
          if (!data.ok) {
            reject(new Error(data.error || 'JS 覆写执行失败'));
            return;
          }
          resolve(data.output);
        };
        worker.onerror = (event) => {
          clearTimeout(timer);
          reject(new Error(event.message || '隔离 Worker 启动失败'));
        };
        worker.postMessage({ code: safeCode, config: input });
      });
      if (!output || typeof output != 'object' || Array.isArray(output)) {
        throw new Error('JS 覆写必须返回配置对象');
      }
      if (output.rules && !Array.isArray(output.rules)) {
        throw new Error('config.rules 必须是数组');
      }
      if (output['proxy-groups'] && !Array.isArray(output['proxy-groups'])) {
        throw new Error('config["proxy-groups"] 必须是数组');
      }
      if (Object.prototype.hasOwnProperty.call(config, 'secret')) output.secret = config.secret;
      else delete output.secret;
      const serialized = JSON.stringify(output);
      if (serialized.length > 5 * 1024 * 1024) {
        throw new Error('JS 覆写输出超过 5 MiB；已拒绝写入');
      }
      return JSON.parse(serialized);
    } finally {
      if (worker) {
        try { worker.terminate(); } catch (_) {}
      }
      URL.revokeObjectURL(blobUrl);
    }
  };

  const prepareTemplateFromBase = async (
    sources = [],
    { templateBasePath = CLASH_TEMPLATE_BASE, templatePath = CLASH_TEMPLATE, backup = true } = {},
  ) => {
    const cleanSources = normalizeSubSourceList(sources);
    const candidate = `${templatePath}.kano_candidate_${Date.now()}_${createRandomString(6)}`;
    const baseCandidate = candidate + '.base';
    try {
      const pre = await runShellWithRoot(`set -e
umask 077
mkdir -p ${shellQuote(`${CLASH_DIR}/Tools`)}
[ ! -L ${shellQuote(templateBasePath)} ] && [ ! -L ${shellQuote(templatePath)} ] || exit 1
if [ -s ${shellQuote(templateBasePath)} ]; then
  cp ${shellQuote(templateBasePath)} ${shellQuote(candidate)}
  echo BASE_TEMPLATE_PRESENT
elif [ -s ${shellQuote(templatePath)} ]; then
  cp ${shellQuote(templatePath)} ${shellQuote(candidate)}
  cp ${shellQuote(templatePath)} ${shellQuote(baseCandidate)}
fi`, 20000);
      if (!pre.success) throw new Error(pre.content || '无法准备候选模板');
      if (!(await ensureTemplateForF50(cleanSources, { showToast: false, templatePath: candidate, backup: false }))) return false;
      const newBase = !/^BASE_TEMPLATE_PRESENT$/m.test(String(pre.content || ''));
      if (newBase) {
        const base = await runShellWithRoot(`[ -s ${shellQuote(baseCandidate)} ] || cp ${shellQuote(candidate)} ${shellQuote(baseCandidate)}`, 10000);
        if (!base.success) throw new Error(base.content || '无法准备基础模板');
      }
      if (!(await applyJsOverrideToTemplate(candidate))) return false;
      const committed = await commitStagedYaml({ targetPath: templatePath, stagePath: candidate,
        label: 'template.yaml', backup, backupTag: 'template',
        baseStagePath: newBase ? baseCandidate : null, basePath: templateBasePath });
      if (!committed.ok) throw new Error(committed.content || '模板事务提交失败');
      return true;
    } catch (error) {
      createToast(`准备模板失败；旧模板与运行配置已保留<br>${safeTextToHtml(error.message || error)}`, 'red', 9000);
      return false;
    } finally {
      await runShellWithRoot('rm -f ' + shellQuote(candidate) + ' ' + shellQuote(baseCandidate), 10000);
    }
  };

  const applyJsOverrideToTemplate = async (templatePath) => {
    const saved = await hasSavedJsOverride();
    const ruleOverrideConfig = await readRuleOverrideConfig();
    const hasUiOverride = hasActiveRuleOverride(ruleOverrideConfig);
    if (!saved && !hasUiOverride) return true;

    const read = await readYamlObject(templatePath, 'template.yaml');
    if (!read.ok) {
      createToast(`无法读取 template.yaml<br>${safeTextToHtml(read.message || '')}`, 'red', 9000);
      return false;
    }

    let outputObj = read.value;
    const preservedSecret = typeof read.value.secret == 'string' ? read.value.secret : '';
    const generated = await yamlHasGeneratedMarker(templatePath);
    if (generated === null) {
      createToast('无法读取 template.yaml 生成标记；操作已中止，原文件未改写。', 'red', 9000);
      return false;
    }
    try {
      if (hasUiOverride) outputObj = applyUiRuleOverridesToConfig(outputObj, ruleOverrideConfig);
      if (saved) {
        const code = await readJsOverrideText();
        outputObj = await runJsOverrideOnConfig(code, outputObj);
      }
      applyRequiredF50Fields(outputObj, { preservedSecret, preserveConfig: !generated });
      assertYamlRootMap(outputObj, 'template.yaml 覆写结果');
    } catch (e) {
      createToast(`覆写执行失败<br>${safeTextToHtml(e.message || e)}`, 'red', 9000);
      return false;
    }

    const write = await writeYamlObjectAtomic(templatePath, outputObj, {
      label: 'template.yaml',
      marker: generated ? GENERATED_TEMPLATE_MARKER : '',
      backup: false,
      backupTag: 'override',
    });
    if (!write.ok) {
      createToast(`覆写结果写入失败；原模板未被覆盖<br>${safeTextToHtml(write.content || '')}`, 'red', 10000);
      return false;
    }
    return true;
  };




  const writeRuntimeConfigFromTemplate = async (
    sources = [],
    {
      backup = true,
      showToast = false,
      forceTemplate = false,
      localProviderFiles = false,
    } = {},
  ) => {
    await loadProviderUserAgent();
    const cleanSources = normalizeSubSourceList(sources);
    appendTemplateFlowDebug(`enter writeRuntimeConfigFromTemplate json_bridge=1 forceTemplate=${forceTemplate ? '1' : '0'} sources=${cleanSources.length}`);

    const writeCheckStart = async () => {
      await runShellWithRoot(`
        cat > ${shellQuote(KANO_TEMPLATE_WRITE_CHECK)} <<'KANO_WRITE_CHECK_EOF'
mode=template
step=enter
sources_count=${cleanSources.length}
forceTemplate=${forceTemplate ? '1' : '0'}
template=${CLASH_TEMPLATE}
config=${CLASH_CONFIG}
yaml_bridge=${YAML_BRIDGE_VERSION}
KANO_WRITE_CHECK_EOF
        printf 'time=%s\\n' "$(date +%Y-%m-%dT%H:%M:%S%z 2>/dev/null)" >> ${shellQuote(KANO_TEMPLATE_WRITE_CHECK)}
        `, 10 * 1000);
    };

    let configCommitted = false;
    const fail = async (step, message) => {
      const detail = sanitizeSubscriptionSecrets(String(message || 'unknown error'));
      await runShellWithRoot(`
        {
          echo 'failed_rc=1'
          echo ${shellQuote(`failed_step=${step}`)}
          printf 'failed_time=%s\\n' "$(date +%Y-%m-%dT%H:%M:%S%z 2>/dev/null)"
        } >> ${shellQuote(KANO_TEMPLATE_WRITE_CHECK)}
        `, 10 * 1000);
      appendTemplateFlowDebug(`writeRuntimeConfigFromTemplate failed step=${step} detail=${detail.replace(/[\r\n]+/g, ' ').slice(0, 500)}`);
      const checkRes = await runShellWithRoot(`cat ${shellQuote(KANO_TEMPLATE_WRITE_CHECK)} 2>/dev/null || true`, 10 * 1000);
      createToast(
        `${configCommitted ? "配置已写入，但来源标记提交失败；本次应用失败" : "生成运行配置失败，config.yaml 未提交"}<br>${safeTextToHtml(detail)}<br><br>[kano_template_write_check.out]<br>${safeTextToHtml(checkRes.content || '')}`,
        'red',
        12000,
      );
      return false;
    };

    await writeCheckStart();

    if (cleanSources.length == 0) return fail('validate_sources', '没有订阅链接；无法生成运行配置');
    const invalidSource = cleanSources.find((source) => !isHttpUrl(source.url));
    if (invalidSource) return fail('validate_sources', `订阅链接格式不正确：${invalidSource.url}`);

    const storage = await ensurePolicyStorage();
    if (!storage.ok) return fail('prepare_policy_storage', storage.content || '策略文件目录准备失败');

    const read = await readYamlObject(CLASH_TEMPLATE, 'template.yaml', { generatedMarker: true });
    if (!read.ok) return fail('read_template', read.message || 'template.yaml 无法读取');

    const generated = read.generated;
    let normalized;
    try {
      normalized = normalizeManagedTemplateObject(read.value, cleanSources, {
        generated,
        emptyProviderUrls: false,
        localProviderFiles,
      });
    } catch (e) {
      return fail('normalize_runtime_object', e.message || String(e));
    }

    const runtimeOptions = await kprReadOptions().catch(() => null);
    if (runtimeOptions && typeof syncConfigIpv6Preference === 'function') syncConfigIpv6Preference(normalized.config, runtimeOptions, { force: true });

    const write = await writeYamlObjectAtomic(CLASH_CONFIG, normalized.config, {
      label: 'config.yaml',
      marker: generated ? GENERATED_TEMPLATE_MARKER : '',
      backup,
      backupTag: 'runtime',
      configSource: 'template.yaml',
      runtimeOptions,
    });
    if (!write.ok) return fail('validate_or_commit_runtime', write.content || '运行配置验证或提交失败');

    configCommitted = true;


    const oldSize = ((write.content.split('\n').find((line) => line.startsWith('YAML_OLD_SIZE=')) || '').replace(/^YAML_OLD_SIZE=/, '').trim());
    const newSize = ((write.content.split('\n').find((line) => line.startsWith('YAML_NEW_SIZE=')) || '').replace(/^YAML_NEW_SIZE=/, '').trim());
    await runShellWithRoot(`
        {
          echo ${shellQuote(`old_sha=${write.oldHash || ''}`)}
          echo ${shellQuote(`old_size=${oldSize || '0'}`)}
          echo ${shellQuote(`new_sha=${write.newHash || ''}`)}
          echo ${shellQuote(`new_size=${newSize || '0'}`)}
          echo 'step=committed'
          echo ${shellQuote(`provider_count=${cleanSources.length}`)}
          echo ${shellQuote(`provider_url_count=${cleanSources.length}`)}
          echo ${shellQuote(`runtime_rules_count=${normalized.rulesCount}`)}
          echo ${shellQuote(`runtime_group_count=${normalized.groupCount}`)}
          echo ${shellQuote(`providers=${normalized.providerNames.join(',')}`)}
          echo ${shellQuote(`commit_unchanged=${write.unchanged ? '1' : '0'}`)}
          printf 'committed_time=%s\\n' "$(date +%Y-%m-%dT%H:%M:%S%z 2>/dev/null)"
        } >> ${shellQuote(KANO_TEMPLATE_WRITE_CHECK)}
        `, 15 * 1000);

    appendTemplateFlowDebug(`writeRuntimeConfigFromTemplate committed json_bridge=1 providers=${normalized.providerNames.join(',')} unchanged=${write.unchanged ? '1' : '0'}`);
    if (showToast) {
      createToast(
        '运行配置已通过结构检查并写入',
        'green',
        8000,
      );
    }
    return true;
  };


  const inspectTemplateNodeSources = async () => {
    const res = await runShellWithRoot(`
        TEMPLATE=${shellQuote(CLASH_TEMPLATE_BASE)}
        [ -s "$TEMPLATE" ] || TEMPLATE=${shellQuote(CLASH_TEMPLATE)}
        YQ=${shellQuote(`${CLASH_DIR}/Tools/yq_linux_arm64`)}
        ${prepareYqRuntimeCmd()}
        if [ ! -s "$TEMPLATE" ]; then
          echo "TEMPLATE_NODE_CHECK=missing"
          exit 0
        fi
        if [ ! -x "$YQ" ]; then
          if grep -Eq '^[[:space:]]*-[[:space:]]*name[[:space:]]*:' "$TEMPLATE" 2>/dev/null || grep -Eq '^[[:space:]]*url[[:space:]]*:[[:space:]]*https?://' "$TEMPLATE" 2>/dev/null; then
            echo "TEMPLATE_NODE_CHECK=has_nodes"
          else
            echo "TEMPLATE_NODE_CHECK=no_nodes"
          fi
          exit 0
        fi
        "$YQ" e '.' "$TEMPLATE" >/dev/null 2>/data/kano_template_node_check.err || {
          echo "TEMPLATE_NODE_CHECK=invalid"
          cat /data/kano_template_node_check.err 2>/dev/null
          rm -f /data/kano_template_node_check.err
          exit 0
        }
        rm -f /data/kano_template_node_check.err
        proxy_count="$("$YQ" e '(.proxies // []) | length' "$TEMPLATE" 2>/dev/null)"
        provider_url_count="$("$YQ" e '[(."proxy-providers" // {})[] | (.url // "")] | .[]' "$TEMPLATE" 2>/dev/null | grep -Ec '^https?://' || true)"
        echo "$proxy_count" | grep -Eq '^[0-9]+$' || proxy_count=0
        echo "$provider_url_count" | grep -Eq '^[0-9]+$' || provider_url_count=0
        if [ "$proxy_count" -gt 0 ] || [ "$provider_url_count" -gt 0 ]; then
          echo "TEMPLATE_NODE_CHECK=has_nodes"
        else
          echo "TEMPLATE_NODE_CHECK=no_nodes"
        fi
        echo "proxy_count=$proxy_count"
        echo "provider_url_count=$provider_url_count"
        `);
    const status = ((String(res.content || '').split('\n').find((line) => line.startsWith('TEMPLATE_NODE_CHECK=')) || '')
      .replace(/^TEMPLATE_NODE_CHECK=/, '')
      .trim());
    return {
      ok: res.success,
      status,
      hasNodes: status == 'has_nodes',
      content: res.content || '',
    };
  };


  const getCurlBinCmd = () => `
        ${buildF50CurlLocator()}
        f50_find_curl || exit 1
        CURL_BIN=$F50_CURL_BIN
        `;

  const getCorePid = async () => (await readStatusSnapshot()).corePid;
// @part providers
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
// @part rollback
  const startClashServiceClean = async ({stopFirst=false}={}) => {
    let response;
    try {
      if (!(await ensureCompatBackend())) response = {success:false, content:'F50_BACKEND_REQUIRED'};
      else response = await runShellWithRoot(buildF50StartScript(stopFirst ? 'restart' : 'start'), 120000);
    } catch (error) {
      if (error?.name === 'OperationCancelled') throw error;
      response = {success:false, content:error?.message || String(error)};
    }
    invalidateStatusSnapshot();
    return f50StartResult(response);
  };






  const createConfigRollbackPoint = async (label = 'runtime') => {
    const safeLabel = String(label || 'runtime').replace(/[^A-Za-z0-9_]/g, '_');
    const res = await runShellWithRoot(`
        CONFIG=${shellQuote(CLASH_CONFIG)}
        stamp="$(date +%Y%m%d%H%M%S 2>/dev/null)"
        [ -n "$stamp" ] || stamp="$(cat /proc/uptime 2>/dev/null | cut -d. -f1)"
        backup="$CONFIG.before_${safeLabel}_\${stamp}_$$"
        if [ -f "$CONFIG" ]; then
          cp "$CONFIG" "$backup" || exit 1
          rm -f "$backup.source" "$backup.source.absent" || exit 1
          if [ -f ${shellQuote(CLASH_CONFIG_SOURCE_FILE)} ]; then
            cp ${shellQuote(CLASH_CONFIG_SOURCE_FILE)} "$backup.source" || exit 1
          else
            touch "$backup.source.absent" || exit 1
          fi
          chmod 600 "$backup" || exit 1
          echo "CONFIG_ROLLBACK=$backup"
        else
          echo "CONFIG_ROLLBACK="
        fi
        `);
    if (!res.success) return null;
    const line = String(res.content || '').split('\n').find((item) => item.startsWith('CONFIG_ROLLBACK='));
    if (line === undefined) return null;
    return line.replace(/^CONFIG_ROLLBACK=/, '').trim();
  };

  const restoreConfigRollbackPoint = async (rollbackPath='',context='回滚',{showToast=true}={}) => {
  if (!rollbackPath) return false;
  const stagePath=CLASH_CONFIG+'.kano_rollback_'+Date.now()+'_'+createRandomString(6);
  const prepared=await runShellWithRoot(`set -e
umask 077
BACKUP=${shellQuote(rollbackPath)}
STAGE=${shellQuote(stagePath)}
[ -s "$BACKUP" ] && [ ! -L "$BACKUP" ] || exit 1
cp "$BACKUP" "$STAGE" && chmod 600 "$STAGE" || exit 1
if [ -f "$BACKUP.source" ]; then echo SOURCE_STATE=present
elif [ -f "$BACKUP.source.absent" ]; then echo SOURCE_STATE=absent
else echo SOURCE_STATE=unchanged; fi`,15000);
  let restored={ok:false,content:prepared.content};
  if (prepared.success) restored=await commitStagedYaml({targetPath:CLASH_CONFIG,stagePath,backup:false,
    preserveSecret:false,sourceStagePath:/^SOURCE_STATE=present$/m.test(prepared.content)?rollbackPath+'.source':null,
    removeSource:/^SOURCE_STATE=absent$/m.test(prepared.content)});
  if (showToast) createToast(escapeHtml(context)+(restored.ok?'失败；已恢复旧配置与来源标记':'失败，且配置未能回滚'),restored.ok?'yellow':'red',9000);
  return restored.ok;
};

  const restoreOrRemoveConfigAtRollback = async (rollbackPath = '', context = '回滚') => {
    if (rollbackPath) {
      return await restoreConfigRollbackPoint(rollbackPath, context, { showToast: false });
    }
    const removed = await runShellWithRoot(`
      rm -f ${shellQuote(CLASH_CONFIG)} 2>/dev/null || exit 1
      [ ! -e ${shellQuote(CLASH_CONFIG)} ] || exit 1
      echo CONFIG_ROLLBACK_RESTORED_ABSENT
    `, 15 * 1000);
    return !!removed.success && String(removed.content || '').includes('CONFIG_ROLLBACK_RESTORED_ABSENT');
  };

  const restartClashWithConfigRollback = async (rollbackPath = null, context = '重启') => {
    appendTemplateFlowDebug(`enter restartClashWithConfigRollback context=${context}`);
    const ok = await restartClashOk({ skipCheck: true });
    appendTemplateFlowDebug(`leave restartClashWithConfigRollback ok=${ok ? '1' : '0'} context=${context}`);
    if (ok) return true;

    if (rollbackPath === null) {
      createToast(
        `${escapeHtml(context)}失败，且没有可用的 config.yaml 回滚点；已清理运行规则以避免断网。`,
        'red',
        12000,
      );
      await isMMRunning();
      return false;
    }

    if (rollbackPath === '') {
      const removed = await restoreOrRemoveConfigAtRollback('', context);
      await networkRescue({ showOutput: false });
      createToast(
        removed
          ? `${escapeHtml(context)}失败；写入前没有 config.yaml，已移除新配置并清理网络规则。`
          : `${escapeHtml(context)}失败；写入前没有 config.yaml，且新配置移除失败。`,
        removed ? 'yellow' : 'red',
        12000,
      );
      await isMMRunning();
      return false;
    }

    appendTemplateFlowDebug(`restart failed, restoring config rollback=${rollbackPath}`);
    const restored = await restoreConfigRollbackPoint(rollbackPath, context, { showToast: false });
    if (!restored) {
      createToast(`${escapeHtml(context)}失败，且上一份 config.yaml 未能回滚。`, 'red', 12000);
      await isMMRunning();
      return false;
    }

    createToast('新配置启动失败，正在尝试用上一份 config.yaml 恢复核心…', 'yellow', 9000);
    const recoveryOk = await restartClashOk({ skipCheck: true });
    appendTemplateFlowDebug(`rollback recovery restart result=${recoveryOk ? '1' : '0'} context=${context}`);
    if (recoveryOk) {
      createToast(`${escapeHtml(context)}失败；上一份 config.yaml 已恢复，核心已重新启动。`, 'yellow', 12000);
    } else {
      await networkRescue({ showOutput: false });
      createToast(`${escapeHtml(context)}失败；旧配置也未能启动，已停止核心并清理 TProxy/DNS 规则。`, 'red', 12000);
    }
    await isMMRunning();
    return false;
  };


  const saveTemplate = async (file, opener) => {
    const txId = `${Date.now()}_${createRandomString(6)}`;
    const txBase = `/data/kano_template_upload_${txId}.base.yaml`;
    const txTemplate = `/data/kano_template_upload_${txId}.yaml`;
    let subRollbackPath = '';
    let subSourcesPersisted = false;
    let uploadedPath = '';
    try {
      const preserveSubscription = ['uploaded_config', 'subscription_original'].includes(await readConfigSource());
      uploadedPath = await uploadFileToDevice(file);
      const foundFile = await runShellWithRoot(`
                        [ -s ${shellQuote(uploadedPath)} ] && echo 1 || echo 0
                    `);
      if (String(foundFile.content || '').trim() != '1') {
        throw '上传失败';
      }

      const stageRes = await runShellWithRoot(`
        set -e
        mkdir -p /data ${shellQuote(`${CLASH_DIR}/Tools`)}
        mv ${shellQuote(uploadedPath)} ${shellQuote(txBase)}
        cp ${shellQuote(txBase)} ${shellQuote(txTemplate)}
        chmod 600 ${shellQuote(txBase)} ${shellQuote(txTemplate)}
        [ -s ${shellQuote(txBase)} ] && [ -s ${shellQuote(txTemplate)} ] && echo TEMPLATE_STAGED
      `);
      if (!stageRes.success || !String(stageRes.content || '').includes('TEMPLATE_STAGED')) {
        throw stageRes.content || '模板临时落盘失败';
      }
      const yamlCheckRes = await runShellWithRoot(`
        YQ=${shellQuote(`${CLASH_DIR}/Tools/yq_linux_arm64`)}
        ${prepareYqRuntimeCmd()}
        TEMPLATE=${shellQuote(txBase)}
        ${yqExecutableCheckCmd()}
        "$YQ" e '.' "$TEMPLATE" >/dev/null 2>/data/kano_template_upload_check.err || {
          echo "TEMPLATE_YAML_INVALID:"
          cat /data/kano_template_upload_check.err 2>/dev/null
          rm -f /data/kano_template_upload_check.err
          exit 1
        }
        upload_root_type="$("$YQ" e 'type' "$TEMPLATE" 2>/dev/null)"
        [ "$upload_root_type" = "!!map" ] || {
          echo "TEMPLATE_ROOT_NOT_MAP: 上传模板顶层必须是 YAML 映射，当前类型=$upload_root_type"
          exit 1
        }
        rm -f /data/kano_template_upload_check.err
        echo "TEMPLATE_YAML_OK"
      `, 30 * 1000);
      if (!yamlCheckRes.success) {
        throw yamlCheckRes.content || '模板 YAML 校验未通过；已保留原 template.base.yaml 与 template.yaml';
      }

      let savedSources = await readSavedSubSourcesForTemplate();
      let templateSubSourcesToPersist = [];
      let templateSubSyncMessage = '';
      const templateSources = await readTemplateProviderSubSources(txBase, txTemplate);
      if (preserveSubscription) {
        savedSources = templateSources;
      } else if (templateSources.length > 0) {
        const savedKey = normalizeSubSourceList(savedSources).map((source) => source.url).join('\n');
        const templateKey = normalizeSubSourceList(templateSources).map((source) => source.url).join('\n');
        if (savedSources.length == 0) {
          savedSources = templateSources;
          templateSubSourcesToPersist = templateSources;
          templateSubSyncMessage = '已从模板 proxy-providers 导入订阅链接，并统一命名为 Provider1、Provider2 等。';
        } else if (savedKey != templateKey) {
          const oldSources = normalizeSubSourceList(savedSources);
          const newSources = normalizeSubSourceList(templateSources);
          const confirmed = await askConfirm(
            `mm_template_sub_replace_confirm_${createRandomString(4)}`,
            '替换订阅链接？',
            `模板包含 ${newSources.length} 个订阅链接；将替换当前已保存的 ${oldSources.length} 个链接。`,
            '替换',
            '取消',
            opener,
          );
          if (!confirmed) return false;
          const oldCount = savedSources.length;
          savedSources = templateSources;
          templateSubSourcesToPersist = templateSources;
          templateSubSyncMessage = `已按新模板的 proxy-providers 替换订阅链接：${oldCount} 个 → ${templateSources.length} 个。`;
        } else {
          savedSources = templateSources;
        }
      }
      if (!(await prepareTemplateFromBase(savedSources, { templateBasePath: txBase, templatePath: txTemplate, backup: false }))) {
        throw '准备模板失败；已保留原 template.base.yaml 与 template.yaml';
      }
      if (templateSubSourcesToPersist.length > 0) {
        const subBackupRes = await runShellWithRoot(`
          SUB=${shellQuote(CLASH_SUB_URLS)}
          BACKUP=${shellQuote(`/data/kano_subscription_urls_before_template_${txId}.txt`)}
          if [ -f "$SUB" ]; then
            cp "$SUB" "$BACKUP" || exit 1
            echo "SUB_ROLLBACK=$BACKUP"
          else
            echo "SUB_ROLLBACK="
          fi
        `, 10 * 1000);
        if (!subBackupRes.success) {
          throw `备份旧订阅链接失败\n${subBackupRes.content || ''}`.trim();
        }
        subRollbackPath = ((String(subBackupRes.content || '').split('\n').find((line) => line.startsWith('SUB_ROLLBACK=')) || '')
          .replace(/^SUB_ROLLBACK=/, '')
          .trim());
        subSourcesPersisted = true;
        if (!(await persistSubSourcesForTemplate(
          templateSubSourcesToPersist,
          SUB_RULE_MODE_TEMPLATE,
          await readSavedSubConvertMode(),
        ))) {
          throw '订阅链接写入失败；已保留原 template.base.yaml 与 template.yaml';
        }
      }
      const committed = await commitStagedYaml({
        targetPath: CLASH_TEMPLATE,
        stagePath: txTemplate,
        label: 'template.yaml',
        backup: true,
        backupTag: 'template_upload',
        baseStagePath: txBase,
        basePath: CLASH_TEMPLATE_BASE,
      });
      if (!committed.ok) {
        throw committed.content || '模板提交失败；已尝试恢复原模板';
      }
      await runShellWithRoot(pruneKanoBackupsCmd(), 10 * 1000).catch(() => {});
      if (templateSubSyncMessage) {
        createToast(templateSubSyncMessage, 'yellow', 7000);
      }
      createToast('模板已保存；请在“配置与规则”中点击“应用模板”写入 config.yaml。', 'green');
      return true;
    } catch (e) {
      console.error(e);
      if (subSourcesPersisted) {
        await runShellWithRoot(`
          SUB=${shellQuote(CLASH_SUB_URLS)}
          BACKUP=${shellQuote(subRollbackPath)}
          mkdir -p ${shellQuote(CLASH_PROXY_DIR)}
          if [ -n "$BACKUP" ] && [ -f "$BACKUP" ]; then
            cp "$BACKUP" "$SUB" 2>/dev/null || true
          else
            : > "$SUB"
          fi
          chmod 600 "$SUB" 2>/dev/null || true
        `, 10 * 1000);
      }
      createToast(
        `模板上传失败<br>${textToHtml(sanitizeSubscriptionSecrets(e && e.message ? e.message : e || '未返回错误信息'))}`,
        'red',
        9000,
      );
      return false;
    } finally {
      if (uploadedPath) await hostRunShellWithRoot.call(globalThis, `rm -f ${shellQuote(uploadedPath)}`, 5000);
      await runShellWithRoot(`
        rm -f ${shellQuote(txBase)} ${shellQuote(txTemplate)} ${shellQuote(`${txBase}.new`)} ${shellQuote(`${txTemplate}.new`)} ${shellQuote(subRollbackPath)} 2>/dev/null || true
      `, 5000);
    }
  };
// @part runtime
  const sanitizeConfigForTProxy = async ({ showToast = false, errorToast = true } = {}) => {
    let runtimeOptions;
    try {
      runtimeOptions = await kprReadOptions();
    } catch (error) {
      if (errorToast) createToast(safeTextToHtml(error.message || String(error)), 'red', 9000);
      return false;
    }
    const runtimeRes = await runShellWithRoot(`
        echo "config_source=$(sed -n 's/^KANO_CONFIG_SOURCE=//p' ${shellQuote(CLASH_CONFIG_SOURCE_FILE)} 2>/dev/null | head -n 1)"
        `, 15 * 1000);
    if (!runtimeRes.success) {
      if (errorToast) createToast(`无法读取配置自检环境<br>${safeTextToHtml(runtimeRes.content || '')}`, 'red', 9000);
      return false;
    }
    const values = {};
    String(runtimeRes.content || '').split('\n').forEach((line) => {
      const index = line.indexOf('=');
      if (index > 0) values[line.slice(0, index).trim()] = line.slice(index + 1).trim();
    });
    const trafficMode = runtimeOptions.traffic_mode;
    const ipv6Enabled = runtimeOptions.ipv6 == 'on';
    const storage = await ensurePolicyStorage();
    if (!storage.ok) {
      if (errorToast) createToast(`配置自检失败<br>${safeTextToHtml(storage.content || '')}`, 'red', 9000);
      return false;
    }

    const read = await readYamlObject(CLASH_CONFIG, 'config.yaml');
    if (!read.ok) {
      if (errorToast) createToast(`配置自检与修复失败；原 config.yaml 未改写<br>${safeTextToHtml(read.message || '')}`, 'red', 10000);
      return false;
    }

    let config;
    try {
      config = cloneJsonValue(read.value);
      applyRequiredF50Fields(config, { preserveConfig: values.config_source === 'subscription_original' });
      if (typeof syncConfigIpv6Preference === 'function') {
        syncConfigIpv6Preference(config, runtimeOptions, {
          force: !['subscription_original', 'uploaded_config'].includes(values.config_source),
        });
      }

      const preserveUserRules = ['subscription_original', 'uploaded_config'].includes(values.config_source);
      if (config['rule-providers'] != null) {
        if (!isPlainYamlObject(config['rule-providers'])) throw new Error('rule-providers 必须是映射对象');
        const managedPaths = {
          kano_reject_domain: CLASH_SAFE_REJECT_DOMAIN_FILE,
          kano_direct_domain: CLASH_SAFE_DIRECT_DOMAIN_FILE,
          kano_direct_ip: CLASH_SAFE_DIRECT_IP_FILE,
          kano_proxy_domain: CLASH_SAFE_PROXY_DOMAIN_FILE,
        };
        if (!preserveUserRules) {
          Object.entries(managedPaths).forEach(([name, path]) => {
            if (isPlainYamlObject(config['rule-providers'][name])) config['rule-providers'][name].path = path;
          });
        }
      }
    } catch (e) {
      if (errorToast) createToast(`配置自检与修复失败；原 config.yaml 未改写<br>${safeTextToHtml(e.message || e)}`, 'red', 10000);
      return false;
    }

    let shaped;
    try { shaped = await kprShapeRuntimeConfig(config, runtimeOptions); }
    catch (error) { if (errorToast) createToast(safeTextToHtml(error.message || String(error)), 'red', 9000); return false; }
    if (!['subscription_original', 'uploaded_config'].includes(values.config_source)) {
      const wantIpv6 = runtimeOptions.ipv6 === 'on';
      const syncNotices = [];
      if (Object.prototype.hasOwnProperty.call(read.value, 'ipv6') && typeof read.value.ipv6 === 'boolean' && read.value.ipv6 !== wantIpv6) syncNotices.push('ipv6');
      if (isPlainYamlObject(read.value.dns) && Object.prototype.hasOwnProperty.call(read.value.dns, 'ipv6') && typeof read.value.dns.ipv6 === 'boolean' && read.value.dns.ipv6 !== wantIpv6) syncNotices.push('dns.ipv6');
      if (syncNotices.length) shaped['x-f50-overridden'] = [...new Set([...(shaped['x-f50-overridden'] || []), ...syncNotices])];
    }
    const write = JSON.stringify(shaped) === JSON.stringify(read.value)
      ? { ok: true }
      : await kprBaseWriteYamlObjectAtomic(CLASH_CONFIG, shaped, { label: 'config.yaml', backup: true, backupTag: 'f50_sanitize' });
    if (!write.ok) {
      if (errorToast) createToast(`配置自检与修复失败；原 config.yaml 未改写<br>${safeTextToHtml(write.content || '')}`, 'red', 12000);
      return false;
    }
    const overridden = shaped['x-f50-overridden'] || [];
    if (showToast || overridden.length) {
      createToast(
        `配置已整理<br>${escapeHtml(trafficMode.toUpperCase())} · IPv6 ${ipv6Enabled ? '已开启' : '已关闭'} · 端口 ${F50_PORTS.tproxy}`
          + (overridden.length ? `<br>已按接管要求纠正：${escapeHtml(overridden.join('、'))}` : ''),
        overridden.length ? 'yellow' : 'green',
        6000,
      );
    }
    return true;
  };



  const createActionButton = (label, ...classes) => {
    const button = document.createElement('button');
    button.classList.add('btn', ...classes);
    button.textContent = label;
    return button;
  };

  const btn_enabled = createActionButton('在线安装/更新');
  btn_enabled.onclick = async () => {
    setButtonBusy(btn_enabled, true, '安装中…');
    try { return await installF50PackageFromNetwork(); }
    finally { setButtonBusy(btn_enabled, false); }
  };
  const localPackageBtn = createActionButton('导入组件包');
  localPackageBtn.onclick = chooseF50Package;
  // 上个页面没跑完就消失了，设备端可能还在装：先给个提示，别让人以为是没装过。
  const pendingOperation = readF50OperationInFlight();
  if (pendingOperation) {
    createToast(`上次${escapeHtml(pendingOperation.label)}（${new Date(pendingOperation.at).toLocaleTimeString()} 开始）可能仍在设备上执行；请先在“状态与日志”确认设备空闲，再开始新的操作。`, 'yellow', 12000);
  }
  const btn_disabled = createActionButton('卸载插件', 'kano-danger');

btn_disabled.onclick = async () => {
  if (!(await confirmF50OperationNotInFlight(btn_disabled))) return;
  // 卸载会 rm -rf /data/clash，含订阅链接与 Gist 私钥，误触无法挽回：先要一次明确确认。
  const uninstallPlain = '卸载将删除 /data/clash 下的全部组件、运行配置、订阅链接和 Gist 私钥，无法撤销。\n\n卸载后需要重新导入组件包并重新配置订阅。确认继续？';
  const uninstallConfirmed = typeof askConfirm === 'function'
    ? await askConfirm(
        'mm_uninstall_confirm',
        '确认卸载猫猫插件？',
        '卸载将删除 <code>/data/clash</code> 下的全部组件、运行配置、订阅链接和 Gist 私钥，无法撤销。<br><br>卸载后需要重新导入组件包并重新配置订阅。',
        '确认卸载',
        '取消',
        btn_disabled,
        { danger: true },
      )
    : window.confirm(uninstallPlain);
  if (!uninstallConfirmed) return;
  const operationToken = acquireCriticalOperation('卸载猫猫', null, true);
  if (!operationToken) return;
  markF50OperationInFlight('卸载');
  setButtonBusy(btn_disabled, true, '卸载中\u2026');
  pluginArtifactsRemoved = true;
  let result;
  try {
    if (templateFlowTimer !== null) clearTimeout(templateFlowTimer);
    templateFlowTimer = null;
    templateFlowMessages.length = 0;
    result = await performF50Uninstall();
    if (result.ok) {
      clearF50OperationInFlight();
      runtimePreflightCache = null; runtimePreflightLoadPromise = null; f50BackendReady = false;
      invalidateBinarySnapshot(); invalidateStatusSnapshot();
      try { localStorage.removeItem('kano_mm_web_panel_visible'); localStorage.removeItem('#collapse_mm'); } catch (_) {}
      const frame = document.getElementById('mm_iframe'); if (frame) frame.src = 'about:blank';
      renderRuntimeStatus('stopped', '猫猫 - 未安装', document.querySelector('#running_mm'));
      const ruleStatus = document.querySelector('#mm_rule_mode_status'); if (ruleStatus) ruleStatus.textContent = '猫猫组件已删除';
      if (refreshBootButtonState) await refreshBootButtonState();
    } else {
      pluginArtifactsRemoved = false;
      if (result.code !== 'operation_busy') clearF50OperationInFlight();
    }
    operationFinish(result.ok, result.summary);
  } catch (error) {
    pluginArtifactsRemoved = false;
    // 用户主动取消不是失败；卸载中途取消时组件状态未知，仍需提示去“状态与日志”确认。
    if (error?.name === 'OperationCancelled') {
      lastInstallDiagnostic = f50Diagnostic(error?.message || '卸载已取消');
      operationFinish(false, '卸载已取消');
      createToast('卸载已取消；若已开始停止核心，请在“状态与日志”确认当前状态', 'yellow', 10000);
      return false;
    }
    lastInstallDiagnostic = f50Diagnostic(error?.message || String(error));
    operationFinish(false, lastInstallDiagnostic.summary);
    createToast(safeTextToHtml(lastInstallDiagnostic.summary), 'red', 12000);
    return false;
  } finally {
    await releaseCriticalOperation(operationToken);
    setButtonBusy(btn_disabled, false);
  }
  if (operationToken.cancelled) return false;
  createToast(safeTextToHtml(result.summary), result.ok ? 'green' : 'red', result.ok ? 5000 : 12000);
  return result.ok;
};
// @part backup
  const restartClash = async ({ skipCheck = false } = {}) => {
  if (!skipCheck && !(await ensureReady())) return f50StartResult({success:false,content:'F50_START_CODE=backend_not_ready'});
  operationStage('验证固定配置并启动核心');
  const result = await startClashServiceClean({stopFirst:true});
  invalidateStatusSnapshot(); invalidateBinarySnapshot(); runtimePreflightCache = null; runtimePreflightLoadPromise = null;
  if (!result.ok) {
    lastInstallDiagnostic = {...f50Diagnostic(result.detail), ok:false, code:result.code};
    operationFinish(false, result.summary);
    createToast(safeTextToHtml(result.summary), 'red', 12000);
    return result;
  }
  const refresh = await Promise.allSettled([
    buildControllerInfo({fresh:true}), isMMRunning(),
    refreshDashboardAfterModeChange(),
  ]);
  result.warnings = refresh.filter(item => item.status === 'rejected').map(item => f50Diagnostic(item.reason?.message || String(item.reason)).summary);
  createToast(result.summary, result.panelFailed ? 'yellow' : 'green');
  return result;
};
  const restartClashOk = async options => (await restartClash(options)).ok;

  const coreButtonAction = (button, busyText, action) => {
    const label = button.textContent;
    return async () => {
      await runCriticalOperation(label, async () => {
        setButtonBusy(button, true, busyText);
        try { return await action(); }
        finally { setButtonBusy(button, false); }
      });
    };
  };
  const btn_restart = createActionButton('重启核心');
  btn_restart.onclick = coreButtonAction(btn_restart, '重启中…', restartClashOk);
  const stopBtn = createActionButton('停止核心');
  stopBtn.onclick = coreButtonAction(stopBtn, '停止中…', () => networkRescue({ showOutput: false }));

  const createImportInput = (accept, label, action, maxBytes) => {
    const input = document.createElement('input');
    input.type = 'file';
    input.accept = accept;
    input.onchange = async (event) => {
      const opener = document.activeElement;
      try {
        const file = event?.target?.files?.[0];
        if (!file || !(await ensureReady())) return;
        if (maxBytes && file.size > maxBytes) {
          createToast('模板文件大小不能超过 2 MB', 'red');
          return;
        }
        await runCriticalOperation(label, () => action(file, opener));
      } finally {
        input.value = '';
      }
    };
    return input;
  };
  const uploadEl = createImportInput('.yaml,.yml,text/yaml,text/plain', '上传模板', saveTemplate, 2 * 1024 * 1024);

  const packageOutputValues = (output, prefix) => String(output || '').split('\n')
    .filter((line) => line.startsWith(prefix)).map((line) => line.slice(prefix.length).trim()).filter(Boolean);

  // @f50-section:start restore_config_package
  const restoreConfigPackageFromFile = async (file, opener) => {
    const txId = `${Date.now()}_${createRandomString(6)}`;
    // 先恢复依赖文件，最后替换运行配置。
    const backupFiles = configPackageBackupFiles();
    const restoreFiles = [...backupFiles.filter((item) => item.label !== 'config.yaml'),
      ...backupFiles.filter((item) => item.label === 'config.yaml')];
    const requiredNames = backupFiles.filter((item) => !item.optional).map((item) => item.label);
    const restoreOrderText = restoreFiles.map((item) => item.label).join('\n');
    const confirmed = await askConfirm(
      `mm_config_package_restore_confirm_${createRandomString(4)}`,
      '导入配置包？',
      `将按以下顺序回灌配置文件：<br>${textToHtml(restoreOrderText)}<br><br>缺少必要文件时不会覆盖现有配置。订阅自动更新、备用节点和 Gist 设置不在配置包内。`,
      '开始导入',
      '取消',
      opener,
    );
    if (!confirmed) return false;

    const isZipPackage = /\.zip$/i.test(file.name || '');
    const isTarPackage = /\.(tar\.gz|tgz)$/i.test(file.name || '');
    if (!isZipPackage && !isTarPackage) {
      createToast('仅支持 .tar.gz、.tgz 或 .zip 格式的配置包', 'red');
      return false;
    }
    if (file.size > 8 * 1024 * 1024) {
      createToast('配置包大小不能超过 8 MB', 'red');
      return false;
    }

    const wasRunning = !!(await getCorePid());
    const oldControllerInfo = wasRunning ? await buildControllerInfo() : null;
    const rollbackPath = await createConfigRollbackPoint('config_package_restore');
    if (rollbackPath === null) {
      createToast('无法创建 config.yaml 回滚点；配置包导入已取消，现有配置未改动。', 'red', 9000);
      return false;
    }
    let uploadedPath = '';
    try {
      uploadedPath = await uploadFileToDevice(file);
    } catch (e) {
      createToast(`配置包上传失败<br>${safeTextToHtml(e && e.message ? e.message : e)}`, 'red', 9000);
      return false;
    }
    const requiredNamesCmd = requiredNames.map((name) => shellQuote(name)).join(' ');
    const fileArgs = restoreFiles.map(({ label, path }) => `${shellQuote(label)} ${shellQuote(path)}`);
    const cleanupStagedFilesCmd = restoreFiles.map(({ path }) => `rm -f ${shellQuote(path)}.kano_restore.$$ || true`).join('\n');
    const rollbackFilesCmd = (postCommit) => `
        rollback_restore_file() {
          name="$1"
          dst="$2"
          staged="$dst.${postCommit ? 'kano_post_restore' : 'kano_restore'}.$$"
          rm -f "$staged" 2>/dev/null || true
          if [ -f "$ROLLBACK_DIR/$name.had" ] && [ -f "$ROLLBACK_DIR/$name" ]; then
            cp "$ROLLBACK_DIR/$name" "$staged" && chmod 600 "$staged" && mv -f "$staged" "$dst" || return 1
          elif [ -f "$ROLLBACK_DIR/$name.absent" ]; then
            rm -f "$dst" || return 1
          fi
        }
        ${fileArgs.slice().reverse().map((args) =>
          `rollback_restore_file ${args} || ${postCommit ? 'exit 1' : 'restore_failed=1'}`).join('\n')}`;
    const restoreRes = await runShellWithRoot(`
        set +e
        SRC=${shellQuote(uploadedPath)}
        STAGE=${shellQuote(`/data/kano_config_package_restore_${txId}`)}
        ROLLBACK_DIR=${shellQuote(`/data/kano_config_package_restore_${txId}_rollback`)}
        YQ=${shellQuote(`${CLASH_DIR}/Tools/yq_linux_arm64`)}
        ${prepareYqRuntimeCmd()}
        COMMIT_STARTED=0
        COMMIT_DONE=0
        cleanup_restore_transaction() {
          rc=$?
          trap - EXIT
          if [ "$rc" -ne 0 ] && [ "$COMMIT_STARTED" = "1" ] && [ "$COMMIT_DONE" != "1" ]; then
            restore_failed=0
            ${rollbackFilesCmd(false)}
            if [ "$restore_failed" = 0 ]; then echo RESTORE_TRANSACTION_ROLLED_BACK
            else echo "F50_RECOVERY_PACKAGE=$ROLLBACK_DIR"; echo RESTORE_TRANSACTION_INCOMPLETE; fi
          fi
          ${cleanupStagedFilesCmd}
          rm -rf "$STAGE" 2>/dev/null || true
          if [ "$rc" -ne 0 ]; then
            if [ "$COMMIT_STARTED" = 0 ] || { [ "$COMMIT_DONE" != 1 ] && [ "\${restore_failed:-0}" = 0 ]; }; then
              rm -rf "$ROLLBACK_DIR" || echo "F50_RECOVERY_PACKAGE=$ROLLBACK_DIR"
            else echo "F50_RECOVERY_PACKAGE=$ROLLBACK_DIR"; fi
          fi
          rm -f "$SRC" 2>/dev/null || true
          exit "$rc"
        }
        trap cleanup_restore_transaction EXIT
        [ -s "$SRC" ] || { echo "RESTORE_FAILED: uploaded package missing"; exit 1; }
        rm -rf "$STAGE" "$ROLLBACK_DIR" 2>/dev/null || true
        mkdir -p "$STAGE" "$ROLLBACK_DIR" ${shellQuote(CLASH_PROXY_DIR)} ${shellQuote(`${CLASH_DIR}/Tools`)} || exit 1
        if [ ${shellQuote(isZipPackage ? '1' : '0')} = '1' ]; then
          command -v unzip >/dev/null 2>&1 || { echo "RESTORE_FAILED: unzip missing"; exit 1; }
          unzip -t "$SRC" >/data/kano_config_package_archive_test.out 2>&1 || {
            echo "RESTORE_FAILED: zip integrity test failed"
            cat /data/kano_config_package_archive_test.out 2>/dev/null || true
            exit 1
          }
          archive_names=$(unzip -Z1 "$SRC" 2>/dev/null); list_rc=$?
          if [ "$list_rc" != 0 ]; then
            archive_listing=$(unzip -l "$SRC" 2>/dev/null); list_rc=$?
            archive_names=$(printf '%s\\n' "$archive_listing" | awk '/^[ \\t]*[0-9]+[ \\t]+[-0-9]+[ \\t]+[0-9:]+[ \\t]+/ {sub(/^[ \\t]*[0-9]+[ \\t]+[-0-9]+[ \\t]+[0-9:]+[ \\t]+/,"");print}')
          fi
          [ "$list_rc" = 0 ] || { echo "RESTORE_FAILED: zip listing failed"; exit 1; }
        else
          command -v tar >/dev/null 2>&1 || { echo "RESTORE_FAILED: tar missing"; exit 1; }
          tar -tzf "$SRC" >/data/kano_config_package_archive_list.out 2>&1 || {
            echo "RESTORE_FAILED: tar integrity test failed"
            cat /data/kano_config_package_archive_list.out 2>/dev/null || true
            exit 1
          }
          archive_names=$(cat /data/kano_config_package_archive_list.out) || exit 1
        fi
        [ -n "$archive_names" ] || { echo "RESTORE_FAILED: empty archive listing"; exit 1; }
        while IFS= read -r member; do
          case "$member" in /*|../*|*/../*|*/..|..|*\\\\*|*[[:cntrl:]]*) echo "RESTORE_FAILED: unsafe archive path"; exit 1;; esac
        done <<EOF_F50_RESTORE_MEMBERS
$archive_names
EOF_F50_RESTORE_MEMBERS
        if [ ${shellQuote(isZipPackage ? '1' : '0')} = '1' ]; then
          unzip -q "$SRC" -d "$STAGE" || { echo "RESTORE_FAILED: unzip failed"; exit 1; }
        else
          tar -xzf "$SRC" -C "$STAGE" || { echo "RESTORE_FAILED: tar failed"; exit 1; }
        fi
        if find "$STAGE" -type l 2>/dev/null | grep -q .; then
          echo "RESTORE_FAILED: package contains symbolic links"
          exit 1
        fi
        if find "$STAGE" ! -type f ! -type d 2>/dev/null | grep -q .; then
          echo "RESTORE_FAILED: package contains unsupported file types"
          exit 1
        fi
        stage_kb="$(du -sk "$STAGE" 2>/dev/null | awk '{print $1}')"
        echo "$stage_kb" | grep -Eq '^[0-9]+$' || stage_kb=0
        [ "$stage_kb" -le 32768 ] || { echo "RESTORE_FAILED: extracted package exceeds 32 MiB"; exit 1; }
        missing=0
        for name in ${requiredNamesCmd}; do
          if [ ! -f "$STAGE/$name" ]; then
            echo "RESTORE_MISSING: $name"
            missing=1
          fi
        done
        [ "$missing" -eq 0 ] || exit 2
        for name in ${requiredNamesCmd}; do
          file_size="$(wc -c < "$STAGE/$name" 2>/dev/null || echo 0)"
          echo "$file_size" | grep -Eq '^[0-9]+$' || file_size=0
          [ "$file_size" -le 8388608 ] || { echo "RESTORE_FAILED: $name exceeds 8 MiB"; exit 1; }
        done
        [ -s "$STAGE/config.yaml" ] || { echo "RESTORE_FAILED: config.yaml empty"; exit 1; }
        ${yqExecutableCheckCmd()}
        for yaml_file in "$STAGE/config.yaml" "$STAGE/template.yaml" "$STAGE/template.base.yaml"; do
          "$YQ" e '.' "$yaml_file" >/dev/null 2>/data/kano_config_package_yaml_test.out || {
            echo "RESTORE_FAILED: invalid YAML in $(basename "$yaml_file")"
            cat /data/kano_config_package_yaml_test.out 2>/dev/null || true
            exit 1
          }
          root_type="$("$YQ" e 'type' "$yaml_file" 2>/dev/null)"
          [ "$root_type" = "!!map" ] || {
            echo "RESTORE_FAILED: $(basename "$yaml_file") root must be a map"
            exit 1
          }
        done
        for json_file in "$STAGE/rule_override.json" "$STAGE/rule_override_applied.json"; do
          if command -v jq >/dev/null 2>&1; then
            jq -e 'type == "object"' "$json_file" >/dev/null 2>&1 || { echo "RESTORE_FAILED: invalid JSON object in $(basename "$json_file")"; exit 1; }
          else
            "$YQ" e -e 'type == "!!map"' "$json_file" >/dev/null 2>&1 || { echo "RESTORE_FAILED: invalid JSON object in $(basename "$json_file")"; exit 1; }
          fi
        done
        override_size="$(wc -c < "$STAGE/override.js")" || exit 1
        [ "$override_size" -le ${OVERRIDE_JS_MAX_BYTES} ] || { echo "RESTORE_FAILED: override.js exceeds ${OVERRIDE_JS_MAX_BYTES} bytes"; exit 1; }
        stage_restore_file() {
          name="$1"
          dst="$2"
          src="$STAGE/$name"
          if [ "$3" = 1 ] && [ ! -e "$src" ]; then echo "PRESERVED_OPTIONAL: $name"; return 0; fi
          [ ! -L "$src" ] && [ ! -L "$dst" ] || return 1
          staged="$dst.kano_restore.$$"
          mkdir -p "$(dirname "$dst")" || return 1
          if [ -e "$dst" ]; then
            cp "$dst" "$ROLLBACK_DIR/$name" || return 1
            touch "$ROLLBACK_DIR/$name.had" || return 1
          else
            touch "$ROLLBACK_DIR/$name.absent" || return 1
          fi
          cp "$src" "$staged" || return 1
          chmod 600 "$staged" || return 1
          touch "$ROLLBACK_DIR/$name.selected" || return 1
          echo "STAGED: $name"
        }
        commit_restore_file() {
          name="$1"
          dst="$2"
          [ -f "$ROLLBACK_DIR/$name.selected" ] || return 0
          staged="$dst.kano_restore.$$"
          [ -f "$staged" ] || return 1
          mv -f "$staged" "$dst" || return 1
          echo "RESTORED: $name"
        }
        export F50_LIVE_CONFIG=${shellQuote(CLASH_CONFIG)}
        export F50_FIXED_SECRET=${shellQuote(F50_DEFAULT_SECRET)}
        if [ -s "$F50_LIVE_CONFIG" ]; then
          "$YQ" e '.secret = (load(strenv(F50_LIVE_CONFIG)).secret // strenv(F50_FIXED_SECRET))' "$STAGE/config.yaml" > "$STAGE/config.safe" || exit 1
        else
          "$YQ" e '.secret = strenv(F50_FIXED_SECRET)' "$STAGE/config.yaml" > "$STAGE/config.safe" || exit 1
        fi
        mv -f "$STAGE/config.safe" "$STAGE/config.yaml" || exit 1
        unset F50_LIVE_CONFIG F50_FIXED_SECRET
        ${fileArgs.map((args, i) => `stage_restore_file ${args} ${restoreFiles[i].optional ? 1 : 0} || exit 1`).join('\n')}
        COMMIT_STARTED=1
        ${fileArgs.map((args) => `commit_restore_file ${args} || exit 1`).join('\n')}
        COMMIT_DONE=1
        sync 2>/dev/null || true
        ${pruneKanoBackupsCmd()}
        rm -f /data/kano_config_package_archive_test.out /data/kano_config_package_archive_list.out /data/kano_config_package_yaml_test.out 2>/dev/null || true
        echo "RESTORE_ROLLBACK_DIR=$ROLLBACK_DIR"
        echo "RESTORE_DONE"
        `, 90 * 1000);
    const restoreOutput = String(restoreRes.content || '');
    if (!restoreRes.success || !restoreOutput.includes('RESTORE_DONE')) {
      const missingFiles = packageOutputValues(restoreOutput, 'RESTORE_MISSING: ');
      if (missingFiles.length > 0) {
        createToast(`配置包缺少必要文件，导入已停止<br>${textToHtml(missingFiles.join('\n'))}`, 'red', 10000);
      } else {
        createToast(`配置包导入失败<br>${safeTextToHtml(restoreOutput)}`, 'red', 10000);
      }
      return false;
    }

    const [packageRollbackDir] = packageOutputValues(restoreOutput, 'RESTORE_ROLLBACK_DIR=');
    const restoreOriginalConfigOnly = (context) => restoreOrRemoveConfigAtRollback(rollbackPath, context);
    const applyPackage = async ({ recovering = false } = {}) => {
      const reload = await reloadConfigHot(oldControllerInfo);
      if (reload.success) return reapplyPolicyRulesSilent();
      if (!recovering) createToast(`配置热重载失败，已改用服务重启<br>${safeTextToHtml(reload.responseText || reload.content || '')}`, 'yellow');
      return restartClashOk({ skipCheck: true });
    };
    const rollbackRestoredPackage = async (context = '配置包导入', detail = '') => {
      if (!packageRollbackDir) {
        const configRestored = await restoreOriginalConfigOnly(context);
        createToast(
          `${escapeHtml(context)}失败；完整配置包回滚点缺失，config.yaml ${configRestored ? '已恢复' : '未能恢复'}`,
          'red',
          10000,
        );
        return false;
      }
      const rollbackRes = await runShellWithRoot(`
        set +e
        ROLLBACK_DIR=${shellQuote(packageRollbackDir)}
        [ -d "$ROLLBACK_DIR" ] || { echo "PACKAGE_ROLLBACK_MISSING: $ROLLBACK_DIR"; exit 1; }
        ${rollbackFilesCmd(true)}
        sync 2>/dev/null || true
        rm -rf "$ROLLBACK_DIR" 2>/dev/null || true
        echo "PACKAGE_RESTORE_ROLLED_BACK"
      `, 45 * 1000);
      if (!rollbackRes.success || !String(rollbackRes.content || '').includes('PACKAGE_RESTORE_ROLLED_BACK')) {
        const configRestored = await restoreOriginalConfigOnly(context);
        createToast(
          `${escapeHtml(context)}失败，且完整配置包回滚失败；config.yaml ${configRestored ? '已单独恢复' : '也未能恢复'}<br>${safeTextToHtml(rollbackRes.content || detail || '')}`,
          'red',
          10000,
        );
        return false;
      }
      if (!wasRunning) {
        createToast(`${escapeHtml(context)}失败，已恢复导入前的配置，核心保持停止`, 'yellow', 9000);
        return true;
      }
      const sanitized = await sanitizeConfigForTProxy({ showToast: false, errorToast: false });
      const runtimeRecovered = sanitized ? await applyPackage({ recovering: true }) : await restartClashOk({ skipCheck: true });
      createToast(
        `${escapeHtml(context)}失败，已恢复导入前的配置${runtimeRecovered ? '和运行状态' : '；核心或网络策略未能恢复'}${detail ? `<br>${safeTextToHtml(detail)}` : ''}`,
        runtimeRecovered ? 'yellow' : 'red',
        9000,
      );
      return runtimeRecovered;
    };

    if (!(await sanitizeConfigForTProxy({ showToast: false, errorToast: false }))) {
      await rollbackRestoredPackage('导入配置包清理');
      return false;
    }
    if (wasRunning && !(await applyPackage())) {
      await rollbackRestoredPackage('导入配置包后启动');
      return false;
    }

    if (packageRollbackDir) {
      await runShellWithRoot(`rm -rf ${shellQuote(packageRollbackDir)} 2>/dev/null || true`);
    }
    const restoredFiles = packageOutputValues(restoreOutput, 'RESTORED: ');
    createToast(`配置包已回灌${wasRunning ? '' : '，核心保持停止'}<br>已恢复文件：${textToHtml(restoredFiles.join('\n') || restoreOrderText)}`, 'green', 9000);
    if (wasRunning && refreshSubscriptionAfterRestore) await refreshSubscriptionAfterRestore();
    return true;
  };

  // @f50-section:end restore_config_package
  const packageUploadEl = createImportInput('.tar.gz,.tgz,.zip,application/gzip,application/zip', '导入配置包', restoreConfigPackageFromFile);

  const backupBtn = createActionButton('导出配置包');
  backupBtn.onclick = async () => {
    if (!(await ensureReady({ readOnly: true }))) return;
    return runCriticalButtonOperation('导出配置包', backupBtn, '导出中…', async () => {
      try { await exportConfigPackage(); }
      catch (error) { createToast(`配置包导出失败<br>${safeTextToHtml(error?.message || String(error))}`, 'red'); }
    });
  };
  // @f50-section:start export_config_package
  const exportConfigPackage = async () => {
    createToast('正在导出猫猫配置包…', 'green');
    const t = `${Date.now()}_${Array.from(crypto.getRandomValues(new Uint8Array(16)), b => b.toString(16).padStart(2, '0')).join('')}`;
    const backupFiles = configPackageBackupFiles();
    const defaultOverrideJsForBackup = buildDefaultOverrideJs();
    const defaultRuleOverrideJsonForBackup = JSON.stringify(defaultRuleOverrideConfig(), null, 2) + '\n';
    const copyBackupFilesCmd = backupFiles.map((item) => `
        copy_backup_file ${shellQuote(item.path)} ${shellQuote(item.label)}
        `).join('');
    const res = await runShellWithRoot(`
        set -e
        UPLOAD_DIR=${shellQuote(`${F50_FILES_DIR}/uploads`)}
        PKG_DIR=/data/kano_config_package_${t}
        PKG_BASE="$UPLOAD_DIR/mm_config_package_${t}"
        PKG=
        PACK_READY=0
        trap 'rm -rf "$PKG_DIR"; [ "$PACK_READY" = 1 ] || rm -f "$PKG"' EXIT
        mkdir -p "$UPLOAD_DIR"
        rm -rf "$UPLOAD_DIR"/mm_config_package_* 2>/dev/null || true
        mkdir -p "$PKG_DIR"
        packed_count=0
        omitted_count=0
        copy_backup_file() {
          src="$1"
          name="$2"
          if [ -f "$src" ]; then
            cp "$src" "$PKG_DIR/$name" || exit 1
            chmod 600 "$PKG_DIR/$name" || return 1
            packed_count=$((packed_count + 1))
            echo "PACKED: $name"
            return 0
          fi
          # 源文件缺失时按名称兜底：mac_bypass.txt 是 tproxy 模式下 device_bypass 的派生镜像，
          # 从未保存过网络设置的设备上本来就不存在，不能因此判导出失败。
          case "$name" in
            config.yaml)
              echo "MISSING_REQUIRED: $name"
              return 1
              ;;
            template.yaml)
              cp "$PKG_DIR/config.yaml" "$PKG_DIR/$name" || return 1
              ;;
            template.base.yaml)
              cp "$PKG_DIR/template.yaml" "$PKG_DIR/$name" || return 1
              ;;
            subscription_urls.txt)
              printf '%s\n' '# KANO_SUB_RULE_MODE=template' > "$PKG_DIR/$name" || return 1
              ;;
            override.js)
              printf '%s' ${shellQuote(defaultOverrideJsForBackup)} > "$PKG_DIR/$name" || return 1
              ;;
             sub_rule_mode.conf)
               mode=$(sed -n 's/^# KANO_SUB_RULE_MODE=//p' "$PKG_DIR/subscription_urls.txt" | head -n 1 | tr -d '\\r')
               case "$mode" in original) ;; *) mode=template ;; esac
               printf 'KANO_SUB_RULE_MODE=%s\\n' "$mode" > "$PKG_DIR/$name" || return 1
               ;;
             config_source.conf|sub_user_agent.conf|mac_bypass.txt|device_bypass.txt|ipv6_bypass_suffixes.txt|direct_domain.list|direct_ip.list|proxy_domain.list|reject_domain.list)
              : > "$PKG_DIR/$name" || return 1
              ;;
            rule_override.json|rule_override_applied.json)
              printf '%s' ${shellQuote(defaultRuleOverrideJsonForBackup)} > "$PKG_DIR/$name" || return 1
              ;;
            ipv6_snat_mappings.txt)
              # An absent mapping is not an instruction to erase existing mappings on restore.
              omitted_count=$((omitted_count + 1))
              echo "OMITTED_OPTIONAL: $name"
              return 0
              ;;
            device_notes.json)
              printf '%s\n' '{}' > "$PKG_DIR/$name" || return 1
              ;;
            *)
              echo "MISSING_REQUIRED: $name"
              return 1
              ;;
          esac
          chmod 600 "$PKG_DIR/$name" || return 1
          packed_count=$((packed_count + 1))
          echo "DEFAULTED: $name"
        }
        ${copyBackupFilesCmd}
        [ "$((packed_count + omitted_count))" -eq ${backupFiles.length} ] || {
          echo "PACK_FAILED: incomplete package ($packed_count copied, $omitted_count optional omissions/${backupFiles.length})"
          exit 1
        }
        if command -v tar >/dev/null 2>&1; then
          PKG="$PKG_BASE.tar.gz"
          (cd "$PKG_DIR" && tar -czf "$PKG" .)
        elif command -v zip >/dev/null 2>&1; then
          PKG="$PKG_BASE.zip"
          (cd "$PKG_DIR" && zip -q -r "$PKG" .)
        else
          echo "PACK_FAILED: tar/zip missing"
          exit 1
        fi
        rm -rf "$PKG_DIR" 2>/dev/null || true
        [ -s "$PKG" ] || { echo "PACK_FAILED: empty package"; exit 1; }
        (
          unset KANO_TPROXY_TASK
          exec nohup sh -c 'sleep 300; rm -f "$1"' sh "$PKG"
        ) </dev/null >/dev/null 2>&1 &
        chmod 644 "$PKG"
        echo "PACKAGE_NAME=$(basename "$PKG")"
        PACK_READY=1
        `, 30 * 1000);
    if (!res.success) return createToast(`配置包导出失败<br>${safeTextToHtml(res.content || '')}`, 'red');
    const [packageName = `mm_config_package_${t}.tar.gz`] = packageOutputValues(res.content, 'PACKAGE_NAME=');
    const packedFiles = packageOutputValues(res.content, 'PACKED: ');
    const defaultedFiles = packageOutputValues(res.content, 'DEFAULTED: ');
    createToast(
      `配置包已导出<br>包含文件：${textToHtml([...packedFiles, ...defaultedFiles].join('\n') || '无')}` +
        (defaultedFiles.length ? `<br>已补默认文件：${textToHtml(defaultedFiles.join('\n'))}` : ''),
      defaultedFiles.length ? 'yellow' : 'green',
      8000,
    );
    const a = document.createElement('a');
    a.download = `猫猫配置备份包_${t}${packageName.endsWith('.zip') ? '.zip' : '.tar.gz'}`;
    a.href = `/api/uploads/${encodeURIComponent(packageName)}`;
    a.target = '_blank';
    a.style.display = 'none';
    document.body.appendChild(a);
    a.click();
    a.remove();
  };
// @part legacy-sources
    const parseLegacySubConfig = (content = '') => {
      const first = String(content).split('\n').map((line) => line.trim()).find((line) => line && !line.startsWith('#'));
      const urls = first ? first.split(/\s+/) : [];
      return urls.every(isHttpUrl) ? urls.map((url, index) => ({ url, name: providerNameFor(index) })) : [];
    };

    const parseLegacySubUrlsFromText = (content = '') => {
      const urls = String(content || '').match(/https?:\/\/[^\s"'<>]+/g) || [];
      return normalizeSubSourceList(urls);
    };


    const clearSubSourceFile = async ({ alreadySaved = false, quiet = false } = {}) => {
      const saved = alreadySaved || await persistSubSourceState(
        [],
        await readCurrentSubRuleMode(),
        await readSavedSubConvertMode(),
        { allowEmpty: true },
      );
      if (saved) {
        await runShellWithRoot(`
          rm -f ${shellQuote(KANO_SUBSCRIPTION_RAW)} ${shellQuote(KANO_SUBSCRIPTION_YAML)} ${shellQuote(KANO_SUBSCRIPTION_MODE_CHECK)} 2>/dev/null || true
          `);
        if (!quiet) createToast('订阅源已清空，现有节点和规则已保留', 'green');
        await refreshRuleModeStatus();
      } else {
        createToast('清空订阅源失败；订阅源未改动', 'red');
      }
      return saved;
    };

    const ensureTemplateProviders = async (sources, options = {}) => {
      // Interval settings only tune the generated providers; an unreadable settings file must not
      // stop template generation, which the subscription dialog reports separately.
      try { await loadSubscriptionPreferences(); } catch (_) {}
      const cleanSources = normalizeSubSourceList(sources);
      appendTemplateFlowDebug(`enter ensureTemplateProviders sources=${cleanSources.length} forceTemplate=${options && options.forceTemplate ? '1' : '0'}`);
      const { forceTemplate = false } = options;
      if (!forceTemplate && !(await hasUserTemplateYaml())) return true;
      if (!(await prepareTemplateFromBase(cleanSources))) {
        appendTemplateFlowDebug('ensureTemplateProviders failed at prepareTemplateFromBase');
        return false;
      }
      return true;
    };

    const writeSubEntrypoint = async (
      sources,
      { backup = true, convertMode = SUB_CONVERT_MODE_PROVIDER } = {},
    ) => {
      const cleanSources = normalizeSubSourceList(sources);
      appendTemplateFlowDebug(`enter writeSubEntrypoint sources=${cleanSources.length}`);
      if (cleanSources.length == 0) return false;
      const ok = await writeRuntimeConfigFromTemplate(cleanSources, {
        backup,
        showToast: false,
        forceTemplate: true,
        localProviderFiles: normalizeSubConvertModeValue(convertMode) == SUB_CONVERT_MODE_LOCAL,
      });
      appendTemplateFlowDebug(`leave writeSubEntrypoint ok=${ok ? '1' : '0'}`);
      return ok;
    };

    const providerUpdateNeedsLocalFallback = (providerResult = {}) =>
      Array.isArray(providerResult && providerResult.providers) && providerResult.providers.some((item) => {
        if (!item || item.ok) return false;
        if (item.errorType == 'upstream_390') return true;
        return /(?:HTTP|status(?: code)?)\s*[:=]?\s*390\b/i.test(`${item.message || ''}\n${item.rawMessage || ''}`);
      });

    const switchHttpProviderToLocal = async (
      cleanSources,
      cleanMode = SUB_RULE_MODE_TEMPLATE,
      { reason = 'HTTP 390', opener } = {},
    ) => {
      const sources = normalizeSubSourceList(cleanSources);
      if (sources.length == 0) return { ok: false, conversion: buildProviderUpdateResult([]) };
      createToast(`HTTP Provider 更新失败（${escapeHtml(reason)}）；正在改用设备本地下载与转换…`, 'yellow', 10000);
      appendTemplateFlowDebug(`provider_auto_local_fallback enter reason=${reason} sources=${sources.length}`);
      const storedSources = await readCurrentSubSources({ includeDisabled: true });
      const stored = storedSources.length > 0 ? storedSources : sources;
      let conversion = buildProviderUpdateResult([]);
      // Reuse the subscription transaction: it snapshots settings, config, caches and runtime state.
      const ok = await saveSubSources(stored, cleanMode, SUB_CONVERT_MODE_LOCAL, {
        applyToCustom: true,
        onProviderUpdate: (result) => { conversion = result; },
      });
      if (ok) {
        appendTemplateFlowDebug('provider_auto_local_fallback success convert=local');
        createToast('已自动切换为设备本地转换，节点恢复可用', 'green', 10000);
        await showSubscriptionUpdateSelfCheck(sources, cleanMode, conversion, null, SUB_CONVERT_MODE_LOCAL, opener);
      }
      return { ok, conversion };
    };

    const readLegacySubscriptionSources = async () => {
      const res = await runShellWithRoot(`
        set +e
        CONFIG=${shellQuote(CLASH_CONFIG)}
        SUB_YAML=${shellQuote(KANO_SUBSCRIPTION_YAML)}
        RAW=${shellQuote(KANO_SUBSCRIPTION_RAW)}
        SOURCE_FILE=${shellQuote(CLASH_CONFIG_SOURCE_FILE)}
        YQ=${shellQuote(`${CLASH_DIR}/Tools/yq_linux_arm64`)}
        ${prepareYqRuntimeCmd()}
        config_source="$(grep -m 1 '^KANO_CONFIG_SOURCE=' "$SOURCE_FILE" 2>/dev/null | sed 's/^KANO_CONFIG_SOURCE=//' | tr -d '\\r')"
        [ -n "$config_source" ] || config_source="unknown"
        echo "LEGACY_CONFIG_SOURCE=$config_source"
        [ "$config_source" = "subscription_yaml" ] && echo "LEGACY_DETECTED=1"
        for FILE in "$CONFIG" "$SUB_YAML" "$RAW"; do
          [ -s "$FILE" ] || continue
          echo "LEGACY_FILE=$FILE"
          if [ "$FILE" = "$SUB_YAML" ] || [ "$FILE" = "$RAW" ]; then
            echo "LEGACY_DETECTED=1"
          fi
          first_line="$(sed -n '1p' "$FILE" 2>/dev/null | tr -d '\\r' | sed 's/^[[:space:]]*//')"
          if echo "$first_line" | grep -Eq '^https?://'; then
            echo "LEGACY_ENTRYPOINT_BEGIN"
            sed -n '1,2p' "$FILE" 2>/dev/null
            echo "LEGACY_ENTRYPOINT_END"
            echo "LEGACY_DETECTED=1"
          fi
          if [ -x "$YQ" ]; then
            "$YQ" e -r '[(."proxy-providers" // {})[] | (.url // "")] | .[]' "$FILE" 2>/dev/null |
              grep -E '^https?://' |
              sed 's/^/LEGACY_PROVIDER_URL=/'
          fi
        done
        `, 15 * 1000);
      const content = String(res.content || '');
      const providerSources = content
        .split('\n')
        .filter((line) => line.startsWith('LEGACY_PROVIDER_URL='))
        .map((line) => line.replace(/^LEGACY_PROVIDER_URL=/, ''));
      const entrypointBlocks = [];
      let inEntrypoint = false;
      let currentBlock = [];
      content.split('\n').forEach((line) => {
        if (line == 'LEGACY_ENTRYPOINT_BEGIN') {
          inEntrypoint = true;
          currentBlock = [];
          return;
        }
        if (line == 'LEGACY_ENTRYPOINT_END') {
          inEntrypoint = false;
          entrypointBlocks.push(currentBlock.join('\n'));
          currentBlock = [];
          return;
        }
        if (inEntrypoint) currentBlock.push(line);
      });
      const entrypointSources = entrypointBlocks.flatMap((block) => parseLegacySubConfig(block));
      const fallbackSources = entrypointBlocks.flatMap((block) => parseLegacySubUrlsFromText(block));
      const providerSourcesClean = normalizeSubSourceList(providerSources);
      const entrypointSourcesClean = normalizeSubSourceList(entrypointSources);
      const fallbackSourcesClean = normalizeSubSourceList(fallbackSources);
      const sources = providerSourcesClean.length > 0
        ? providerSourcesClean
        : (entrypointSourcesClean.length > 0 ? entrypointSourcesClean : fallbackSourcesClean);
      return {
        legacyDetected: /(^|\n)LEGACY_DETECTED=1(\n|$)/.test(content),
        sources,
        content,
      };
    };

    const migrateLegacySubscriptionSources = async ({ showToast = true } = {}) => {
      const legacy = await readLegacySubscriptionSources();
      const cleanSources = normalizeSubSourceList(legacy.sources || []);
      if (cleanSources.length == 0) {
        if (legacy.legacyDetected && showToast) {
          createToast('检测到旧直通模式残留，但未找到可迁移的订阅链接；请重新保存订阅链接。', 'yellow', 9000);
        }
        return [];
      }
      if (!(await persistSubSourceState(cleanSources, SUB_RULE_MODE_TEMPLATE))) {
        if (showToast) createToast('旧直通模式迁移失败：订阅链接写入失败', 'red', 9000);
        return [];
      }
      appendTemplateFlowDebug(`legacy subscription migrated sources=${cleanSources.length}`);
      if (showToast) {
        createToast(`已迁移旧直通模式：${cleanSources.length} 个订阅链接已写入 subscription_urls.txt`, 'yellow', 8000);
      }
      return cleanSources;
    };

    const inspectConfigNodeSource = async (
      sources,
      { requireSavedSubscription = false } = {},
    ) => {
      const cleanSources = normalizeSubSourceList(sources);
      if (cleanSources.length > 0) {
        return {
          ok: true,
          source: 'saved_subscription',
          sources: cleanSources,
          message: `已检测到 ${cleanSources.length} 个已保存订阅链接。`,
        };
      }

      const nodeCheck = await inspectTemplateNodeSources();
      if (nodeCheck.hasNodes) {
        if (requireSavedSubscription) {
          return {
            ok: true,
            source: 'template_embedded',
            sources: [],
            nodeCheck,
            requiresTemplateRebuild: true,
            message: '未保存订阅链接；将使用 template.yaml 内嵌节点或带 URL 的 proxy-providers 生成 config.yaml',
          };
        }
        return {
          ok: true,
          source: 'template_embedded',
          sources: [],
          nodeCheck,
          message: 'template.yaml 包含内嵌节点或带 URL 的 proxy-providers。',
        };
      }

      const detail = nodeCheck.status == 'missing'
        ? 'template.yaml 不存在。'
        : nodeCheck.status == 'invalid'
          ? `template.yaml 解析失败<br>${safeTextToHtml(nodeCheck.content || '')}`
          : 'template.yaml 未包含 proxies 节点或带 URL 的 proxy-providers';
      return {
        ok: false,
        source: 'none',
        sources: [],
        nodeCheck,
        message: `没有可用节点来源：未保存订阅链接，${detail}<br>请先点“订阅设置”添加并保存订阅，或在“配置与规则”中上传包含节点的 template.yaml`,
      };
    };

    const inspectSubscriptionRuntimeConfig = async (sources = [], mode = SUB_RULE_MODE_TEMPLATE, convertMode = SUB_CONVERT_MODE_PROVIDER) => {
  const cleanSources = normalizeSubSourceList(sources), cleanMode = normalizeSubRuleModeValue(mode);
  const cleanConvertMode = normalizeSubConvertModeValue(convertMode);
  const [read, meta, ua] = await Promise.all([
    readYamlObject(CLASH_CONFIG, 'config.yaml'),
    runShellWithRoot(`
      [ ! -r ${shellQuote(CLASH_SUB_URLS)} ] || sed -n -e 's/^# KANO_SUB_RULE_MODE=/mode=/p' -e 's/^# KANO_SUB_CONVERT_MODE=/convert=/p' ${shellQuote(CLASH_SUB_URLS)}
      [ ! -r ${shellQuote(CLASH_CONFIG_SOURCE_FILE)} ] || sed -n 's/^KANO_CONFIG_SOURCE=/source=/p' ${shellQuote(CLASH_CONFIG_SOURCE_FILE)}
      echo SUBSCRIPTION_META_READ
    `, 8000),
    loadProviderUserAgent(),
  ]);
  const data = parseKeyValueOutput(meta.content || ''), config = read.ok ? read.value : {};
  const readable = !!read.ok && !!meta.success && String(meta.content || '').includes('SUBSCRIPTION_META_READ');
  const providers = isPlainYamlObject(config['proxy-providers']) ? config['proxy-providers'] : {};
  const issues = [];
  if (!read.ok) issues.push(read.message || '无法读取运行配置');
  if (!meta.success || !String(meta.content || '').includes('SUBSCRIPTION_META_READ')) issues.push('无法读取订阅标记');
  const modeLineOk = data.mode === cleanMode, convertModeOk = data.convert === cleanConvertMode;
  const managedProviders = Object.entries(providers).filter(([name, provider]) => isManagedProviderEntry(name, provider));
  const providerCount = managedProviders.length;
  const providerUrlCount = managedProviders.filter(([, provider]) => /^https?:\/\//.test(String(provider.url || ''))).length;
  const rulesCount = Array.isArray(config.rules) ? config.rules.length : 0;
  const proxyGroupsCount = Array.isArray(config['proxy-groups']) ? config['proxy-groups'].length : 0;
  let missingUrls = 0, providerShapeErrors = 0;
  if (!modeLineOk) issues.push('配置来源标记不一致');
  if (!convertModeOk) issues.push('节点处理方式标记不一致');
  {
    const local = cleanConvertMode === SUB_CONVERT_MODE_LOCAL;
    for (const source of cleanSources) {
      const p = providers[source.name] || {};
      if (p.type !== (local ? 'file' : 'http') || p.path !== './proxies/' + source.name + '.yaml') providerShapeErrors++;
      if (!local) {
        if (p.url !== source.url) missingUrls++;
        if (!p.header || !Array.isArray(p.header['User-Agent']) || p.header['User-Agent'][0] !== (ua || currentProviderUserAgent)) providerShapeErrors++;
      }
    }
    if (providerCount !== cleanSources.length || providerUrlCount !== (local ? 0 : cleanSources.length)) issues.push('节点来源数量不一致');
    if (missingUrls || providerShapeErrors) issues.push('订阅 URL、类型、路径或 User-Agent 不一致');
    if (!rulesCount || !proxyGroupsCount) issues.push('规则或策略组为空');
    if (cleanSources.length && data.source !== 'template.yaml') issues.push('当前配置不是由本地模板生成');
  }
  return { ok: !issues.length, readable, config: read.ok ? config : null, status: !readable ? 'read_failed' : issues.length ? 'invalid' : 'ok', providerCount, providerUrlCount,
    rulesCount, proxyGroupsCount, missingUrls, providerShapeErrors, modeLineOk, convertModeOk,
    convertMode: cleanConvertMode, configSource: data.source || 'unknown', issues, content: '' };
}
;

    const mergeProviderUpdateResults = (previousResult, retryResult) => {
      const merged = new Map();
      ((previousResult && previousResult.providers) || []).forEach((item) => merged.set(item.name, item));
      ((retryResult && retryResult.providers) || []).forEach((item) => merged.set(item.name, item));
      return buildProviderUpdateResult([...merged.values()], {
        controllerInfo: retryResult && retryResult.controllerInfo || previousResult && previousResult.controllerInfo || null,
        corePid: retryResult && Object.prototype.hasOwnProperty.call(retryResult, 'corePid')
          ? retryResult.corePid
          : previousResult && previousResult.corePid || '',
        apiStatusCode: retryResult && retryResult.apiStatusCode || previousResult && previousResult.apiStatusCode || 0,
      });
    };
