// 安装/卸载由页面驱动、设备端执行：页面一旦消失，设备上的任务仍在跑，新页面却看不到任何痕迹，
// 用户只能凭感觉重试，然后被设备租约拒绝。用短时效标记把这件事记下来，让后面的面板能开口提醒。
// @f50-section:start install_core
const F50_OPERATION_MARK = 'kano_f50_operation_inflight';
const F50_OPERATION_MARK_TTL = 15 * 60 * 1000;
function markF50OperationInFlight(label) {
  try { localStorage.setItem(F50_OPERATION_MARK, JSON.stringify({label, at: Date.now()})); } catch (_) {}
}
function clearF50OperationInFlight() {
  try { localStorage.removeItem(F50_OPERATION_MARK); } catch (_) {}
}
function readF50OperationInFlight() {
  try {
    const value = JSON.parse(localStorage.getItem(F50_OPERATION_MARK) || 'null');
    if (!value || typeof value.at !== 'number' || Date.now() - value.at > F50_OPERATION_MARK_TTL) {
      clearF50OperationInFlight();
      return null;
    }
    return value;
  } catch (_) { return null; }
}
let activeUiConfirm = null;
async function confirmWithDialog(id, title, bodyHtml, messageFallback, ok = '确认', cancel = '取消', opener = null, options = {}) {
  if (typeof activeUiConfirm === 'function') {
    const resolvedOpener = opener || (typeof document !== 'undefined' ? document.activeElement : null);
    return activeUiConfirm(id, title, bodyHtml, ok, cancel, resolvedOpener, options);
  }
  return typeof window !== 'undefined' && typeof window.confirm === 'function' ? window.confirm(messageFallback) : false;
}
async function confirmF50OperationNotInFlight(opener = null) {
  const pending = readF50OperationInFlight();
  if (!pending) return true;
  const started = new Date(pending.at).toLocaleTimeString();
  const label = String(pending.label || '操作');
  const plainMsg = `上次${label}（${started} 开始）可能仍在设备上执行。\n继续会被设备租约拒绝。仍要继续？`;
  if (typeof activeUiConfirm !== 'function') {
    return typeof window !== 'undefined' && typeof window.confirm === 'function' ? window.confirm(plainMsg) : false;
  }
  const htmlMsg = `上次${escapeHtml(label)}（${escapeHtml(started)} 开始）可能仍在设备上执行。<br>继续会被设备租约拒绝，确认仍要继续？`;
  return confirmWithDialog('mm_operation_inflight_confirm', '检测到未结束的操作', htmlMsg, plainMsg, '仍要继续', '取消', opener);
}
// @f50-section:end install_core
// @f50-section:start install_at_device
async function installF50PackageAtDevicePath(uploaded) {
  lastInstallDiagnostic = null;
  try {
    operationStage('检查旧运行环境');
    const checked = await runShellWithRoot(buildF50InspectScript(true), 25000);
    const text = String(checked?.content || '');
    if (!checked?.success || !text.includes('F50_INSPECT_OK=1')) {
      throw new Error(text || 'F50_INSTALL_CODE=old_environment_inspection_failed');
    }
    const hasOld = /^F50_OLD_FOUND=1$/m.test(text);
    operationStage(hasOld ? '清理旧环境并安装组件' : '解压、校验并安装组件');
    // 解包 35s、启动 85s、清理与复制用户数据串行执行，150s 在慢盘上不够用。
    const result = await runShellWithRoot(buildF50InstallScript(uploaded, text), 240000);
    const output = String(result?.content || '');
    const componentsInstalled = /^F50_INSTALL_COMPONENTS_OK=1$/m.test(output);
    if (componentsInstalled) {
      pluginArtifactsRemoved = false; f50BackendReady = false;
      invalidateStatusSnapshot(); invalidateBinarySnapshot(); runtimePreflightCache = null;
    }
    if (!result?.success || result.deviceCompleted !== true || result.deviceExitCode !== 0 ||
        !componentsInstalled || !/^F50_INSTALL_TRANSACTION_STATE=complete$/m.test(output) || !/^KANO_INSTALL_OK=1$/m.test(output)) {
      throw new Error(output || 'F50_INSTALL_CODE=transaction_interrupted');
    }
    const state = (output.match(/^F50_INSTALL_STATUS=(.+)$/m) || [])[1];
    const configState = (output.match(/^F50_CONFIG_STATE=(.+)$/m) || [])[1];
    let message = state === 'installed_running' ? '组件已安装并启动，网络接管规则已生效'
      : state === 'installed_waiting_network' ? '组件已安装，联网启动失败，核心保持停止。网络恢复后点“启动”即可，无需重新下载'
      : state === 'installed_stopped' ? '组件已更新；核心保持停止，接管规则未下发'
      : configState === 'invalid_subscription' ? '组件已安装，但订阅地址无效；请填写不含账号信息的 HTTP 或 HTTPS 订阅地址后启动'
      : configState === 'invalid_config' ? '组件已安装，但原配置格式有误；请修正后启动'
      : '组件已安装；尚未配置订阅，核心未启动';
    const warning = (output.match(/^F50_INSTALL_WARNING=(.+)$/m) || [])[1];
    const recoveredWithFallback = /^F50_CLEAN_WARNING=/m.test(output);
    if (recoveredWithFallback) message += '；旧环境恢复曾报错，已通过兜底清理复查';
    if (warning) message += warning === 'previous_components_retained' ? '；旧组件回滚目录已保留' : '；安装告警：' + warning;
    lastInstallDiagnostic = {...f50Diagnostic(output), summary: message, ok: true};
    if (refreshBootButtonState) await refreshBootButtonState();
    clearF50OperationInFlight();
    operationFinish(true, message);
    createToast(safeTextToHtml(message), warning || recoveredWithFallback || state === 'installed_waiting_network' ? 'yellow' : 'green', 9000);
    return true;
  } catch (error) {
    if (error?.name === 'OperationCancelled') return false;
    // 设备已经给出明确结局（成功或缺内核这类硬错误）才清标记；用户中止时设备可能还在执行，保留提示。
    clearF50OperationInFlight();
    lastInstallDiagnostic = f50Diagnostic(error?.message || String(error), '安装失败：未获取到具体原因');
    operationFinish(false, lastInstallDiagnostic.summary);
    return false;
  }
}

// @f50-section:end install_at_device
async function ensureF50InstallLease() {
  const ready = deviceTaskUncertain ? { success: false, content: 'F50_OPERATION_BUSY', deviceCompleted: false }
    : await runShellWithRoot(':', 5000);
  if (!/^F50_OPERATION_(?:RECOVERY_)?BUSY$/m.test(String(ready.content || ''))) return ready;
  const recovery = await recoverF50IdleLease(false);
  if (!recovery) return ready;
  return recovery.released ? runShellWithRoot(':', 5000) : { ...ready, content: ready.content + '\n' + recovery.content };
}

const F50_UPLOAD_MARK = 'kano_f50_uploaded_package';
async function cleanupF50UploadedPackage(uploaded = '') {
  if (!uploaded) {
    try { uploaded = localStorage.getItem(F50_UPLOAD_MARK) || ''; } catch (_) { return; }
  }
  if (!uploaded) return;
  if (!uploaded.startsWith(F50_FILES_DIR + '/uploads/') || uploaded.includes('..')) {
    try { localStorage.removeItem(F50_UPLOAD_MARK); } catch (_) {}
    return;
  }
  const removed = await runShellWithRoot('rm -f ' + shellQuote(uploaded), 5000);
  if (!removed?.success) throw new Error('F50_INSTALL_CODE=uploaded_package_cleanup_failed');
  try { localStorage.removeItem(F50_UPLOAD_MARK); } catch (_) {}
}

// @f50-section:start cached_archive
async function offerCachedArchive() {
  // 设备上可能躺着上一次没装完的整包（67MB）。只有「完整 + 与当前插件配套」才谈复用，
  // 而且必须让用户自己选：三个下载源都是可变地址，缓存包不保证是最新的。
  const probe = await runShellWithRoot(`set +e
ZIP=${shellQuote(DOWNLOAD_ZIP)}
[ -s "$ZIP" ] || { echo CACHE_ABSENT=1; exit 0; }
command -v unzip >/dev/null 2>&1 || { echo CACHE_ABSENT=1; exit 0; }
unzip -t "$ZIP" >/dev/null 2>&1 || { echo CACHE_INVALID=1; exit 0; }
prefix=
manifest=$(unzip -p "$ZIP" Tools/components.json 2>/dev/null)
if [ -z "$manifest" ]; then
  entry=$(unzip -l "$ZIP" 2>/dev/null | awk '/^[[:space:]]*[0-9]+[[:space:]]+[-0-9]+[[:space:]]+[0-9:]+[[:space:]]+/ {sub(/^[[:space:]]*[0-9]+[[:space:]]+[-0-9]+[[:space:]]+[0-9:]+[[:space:]]+/, ""); if ($0 ~ /\\/Tools\\/components\\.json$/) {entry=$0; count++}} END {if (count==1) print entry}')
  [ -n "$entry" ] || { echo CACHE_INVALID=1; exit 0; }
  prefix=\${entry%Tools/components.json}
  manifest=$(unzip -p "$ZIP" "$entry" 2>/dev/null)
fi
manifest=$(printf '%s' "$manifest" | tr -d '[:space:]')
printf '%s' "$manifest" | grep -qF '"plugin":"${F50_COMPAT_VERSION}"' || { echo CACHE_INVALID=1; exit 0; }
printf '%s' "$manifest" | grep -qF '"controller":"${F50_COMPAT_VERSION}"' || { echo CACHE_INVALID=1; exit 0; }
echo CACHE_OK=1
echo "CACHE_CORE_VERSION=$(unzip -p "$ZIP" "$prefix"Tools/mihomo.version 2>/dev/null | head -n 1)"
echo "CACHE_BYTES=$(wc -c < "$ZIP" | tr -d ' ')"
`, 25000);
  const text = String(probe?.content || '');
  if (!/^CACHE_OK=1$/m.test(text)) {
    // 不可用的缓存只会白占 67MB，顺手清掉；页面中断留下的日志一并带走。
    if (/^CACHE_(?:ABSENT|INVALID)=1$/m.test(text)) {
      await runShellWithRoot('rm -f ' + shellQuote(DOWNLOAD_ZIP) + ' ' + shellQuote(DOWNLOAD_LOG), 5000).catch(() => {});
    }
    return false;
  }
  const coreVersion = (text.match(/^CACHE_CORE_VERSION=(.+)$/m) || [])[1] || '未知版本';
  const bytes = Number((text.match(/^CACHE_BYTES=(\d+)$/m) || [])[1] || 0);
  const sizeText = bytes > 0 ? `，约 ${Math.round(bytes / 1048576)} MB` : '';
  const plainPrompt = `设备上有一份上次没装完的组件包（内核 ${coreVersion}${sizeText}），与当前插件版本匹配。\n\n`
    + '确定：直接安装它，不重新下载\n取消：重新下载最新包';
  if (typeof confirmWithDialog === 'function' && typeof activeUiConfirm === 'function') {
    const esc = typeof escapeHtml === 'function' ? escapeHtml : (v) => String(v);
    const htmlPrompt = `设备上有一份上次没装完的组件包（内核 <strong>${esc(coreVersion)}</strong>${esc(sizeText)}），与当前插件版本匹配。<br><br>选择“安装缓存包”可省去重新下载；如需最新组件包请选择“重新下载”。`;
    return confirmWithDialog('mm_cached_archive_confirm', '复用上次下载的组件包？', htmlPrompt, plainPrompt, '安装缓存包', '重新下载');
  }
  return window.confirm(plainPrompt);
}
// @f50-section:end cached_archive
async function installF50PackageFromNetwork() {
  return runCriticalOperation('安装核心', async () => {
    if (!(await confirmF50OperationNotInFlight())) return false;
    lastInstallDiagnostic = null;
    operationStage('获取安装锁');
    const ready = await ensureF50InstallLease();
    if (!ready.success) {
      lastInstallDiagnostic = f50Diagnostic(ready.content);
      operationFinish(false, lastInstallDiagnostic.summary);
      return false;
    }
    try { await cleanupF50UploadedPackage(); }
    catch (error) {
      if (error?.name === 'OperationCancelled') throw error;
      lastInstallDiagnostic = f50Diagnostic(error?.message || String(error));
      operationFinish(false, lastInstallDiagnostic.summary);
      return false;
    }
    // 页面中断或安装事务失败时保留完整包，下次可离线重试。
    // 能复用就省一次 67MB 传输；不能复用（缺失/损坏/版本不配套）就地清掉。
    operationStage('检查缓存组件包');
    const reuseCached = await offerCachedArchive();
    markF50OperationInFlight('安装');
    if (reuseCached) operationStage('复用上次下载的组件包');
    const archive = reuseCached
      ? { ok: true, source: 'cached', message: '', content: '' }
      : await downloadCoreArchive();
    if (!archive.ok) {
      if (archive.stage !== 'lease') clearF50OperationInFlight();
      const detail = archive.content || archive.message || '组件包下载失败';
      lastInstallDiagnostic = f50Diagnostic(detail);
      operationFinish(false, '组件包下载失败');
      return false;
    }
    const installed = await installF50PackageAtDevicePath(DOWNLOAD_ZIP);
    if (installed) {
      const cache = [DOWNLOAD_ZIP, DOWNLOAD_LOG, DOWNLOAD_SOURCE_FILE];
      for (const id of [1, 2, 3]) {
        const part = DOWNLOAD_ZIP + '.new.mirror' + id;
        cache.push(part, part + '.resume', part + '.headers');
      }
      const removed = await runShellWithRoot('rm -f ' + cache.map(shellQuote).join(' '), 5000)
        .catch(error => ({success:false, content:f50Diagnostic(error?.message || String(error)).details}));
      if (!removed?.success && lastInstallDiagnostic) lastInstallDiagnostic.details += '\nF50_INSTALL_WARNING=download_cache_cleanup_failed';
    }
    return installed;
  }, null, true);
}

async function chooseF50Package() {
  if (!f50PackageInput) {
    f50PackageInput = document.createElement('input');
    f50PackageInput.type = 'file';
    f50PackageInput.accept = '.zip,application/zip';
    f50PackageInput.hidden = true;
    document.body.appendChild(f50PackageInput);
    f50PackageInput.onchange = async () => {
      const file = f50PackageInput.files && f50PackageInput.files[0];
    f50PackageInput.value = '';
    if (!file) return;
    await runCriticalOperation('安装核心', async () => {
        if (!(await confirmF50OperationNotInFlight())) return false;
        lastInstallDiagnostic = null;
        let uploaded = '';
        let startedInstall = false;
        try {
          operationStage('检查本地组件包');
          const header = new Uint8Array(await file.slice(0, 4).arrayBuffer());
          if (header.length !== 4 || header[0] !== 0x50 || header[1] !== 0x4b || header[2] !== 0x03 || header[3] !== 0x04) {
            throw new Error('所选文件不是 ZIP 组件包；请重新选择完整的组件包。');
          }
          operationStage('获取安装锁');
          const ready = await ensureF50InstallLease();
          if (!ready.success) throw new Error(ready.content);
          await cleanupF50UploadedPackage();
          markF50OperationInFlight('安装');
          operationStage('上传组件包');
          uploaded = await uploadFileToDevice(file);
          try { localStorage.setItem(F50_UPLOAD_MARK, uploaded); } catch (_) {}
          startedInstall = true;
          return await installF50PackageAtDevicePath(uploaded);
        } catch (error) {
          if (error?.name === 'OperationCancelled') return false;
          if (!startedInstall) clearF50OperationInFlight();
          lastInstallDiagnostic = f50Diagnostic(error && (error.message || String(error)));
          operationFinish(false, lastInstallDiagnostic.summary);
          return false;
        } finally {
          if (uploaded) {
            try {
              await cleanupF50UploadedPackage(uploaded);
            } catch (cleanupError) {
              if (cleanupError?.name !== 'OperationCancelled') {
                if (lastInstallDiagnostic) lastInstallDiagnostic.details += '\nF50_INSTALL_WARNING=uploaded_package_cleanup_failed';
                createToast('临时上传文件删除失败；安装结果未受影响。', 'yellow', 7000);
              }
            }
          }
        }
      }, null, true);
    };
  }
  f50PackageInput.click();
}
