// @part emergency
function buildF50ConfigTxRecoverLoop(onFail) {
  return `for config_target in "$F50_ROOT/Proxy/config.yaml" "$F50_ROOT/Tools/template.yaml" "$F50_ROOT/Tools/template.base.yaml"; do
  config_source_file="$F50_ROOT/Tools/config_source.conf"
  if [ "$config_target" = "$F50_ROOT/Tools/template.yaml" ] && [ -f "$config_target.kano_tx/with_base" ]; then config_source_file="$F50_ROOT/Tools/template.base.yaml"; fi
  f50_config_tx_recover "$config_target" "$config_source_file" || ${onFail}
done`;
}
function buildF50EmergencyScript(resumeTag = '', requireIdle = false, releaseIdleOnly = false, forUninstall = releaseIdleOnly) {
  return buildF50MaintenanceFunctions('cleanup') + buildF50RecoveryEligibilityFunctions(forUninstall) + buildF50ConfigTransactionFunctions() + '\nF50_RESUME_TAG=' + shellQuote(resumeTag) + '\n' + `F50_SKIP_NATIVE_RECOVERY=1
F50_OPERATION_LOCK=\${F50_OPERATION_LOCK:-/dev/kano_tproxy_operation.lock}
F50_RECOVERY_LOCK=\${F50_RECOVERY_LOCK:-/dev/kano_tproxy_recovery.lock}
F50_WORK=$(mktemp -d "$F50_DATA/.f50-clean.XXXXXX") || exit 1
F50_RECOVERY_BODY_OK=0
f50_emergency_finish() {
  emergency_rc=$?
  trap - EXIT HUP INT TERM
  if ! rm -rf "$F50_WORK" || [ -e "$F50_WORK" ] || [ -L "$F50_WORK" ]; then
    echo F50_CLEAN_ERROR=recovery_work_cleanup_failed
    [ "$emergency_rc" != 0 ] || emergency_rc=1
  fi
  if [ "\${emergency_locked:-0}" = 1 ]; then
    if ! rm -f "$F50_RECOVERY_LOCK/owner" || ! rmdir "$F50_RECOVERY_LOCK" || [ -e "$F50_RECOVERY_LOCK" ] || [ -L "$F50_RECOVERY_LOCK" ]; then
      echo F50_CLEAN_ERROR=recovery_lock_cleanup_failed
      [ "$emergency_rc" != 0 ] || emergency_rc=1
    fi
  fi
  if [ "$F50_RECOVERY_BODY_OK" = 1 ]; then
    if [ "$emergency_rc" = 0 ]; then echo ${releaseIdleOnly ? 'F50_LEASE_RELEASED=1' : 'RECOVERY_VERIFIED'}
    else echo F50_RECOVERY_PARTIAL=1; fi
  fi
  exit "$emergency_rc"
}
trap f50_emergency_finish EXIT
trap 'exit 130' HUP INT TERM
[ ! -L "$F50_ROOT" ] && [ ! -L "$F50_OPERATION_LOCK" ] && [ ! -L "$F50_RECOVERY_LOCK" ] || { echo F50_CLEAN_ERROR=recovery_symlink; exit 1; }
if ! mkdir "$F50_RECOVERY_LOCK" 2>/dev/null; then
  read -r emergency_pid emergency_start < "$F50_RECOVERY_LOCK/owner" 2>/dev/null || { echo F50_CLEAN_ERROR=recovery_busy; exit 1; }
  case "$emergency_pid:$emergency_start" in *[!0-9:]*|:*) echo F50_CLEAN_ERROR=recovery_busy; exit 1 ;; esac
  if f50_same_process "$emergency_pid" "$emergency_start"; then echo F50_CLEAN_ERROR=recovery_busy; exit 1; fi
  rm -f "$F50_RECOVERY_LOCK/owner" && rmdir "$F50_RECOVERY_LOCK" && mkdir "$F50_RECOVERY_LOCK" || { echo F50_CLEAN_ERROR=recovery_busy; exit 1; }
fi
emergency_locked=1
${requireIdle || releaseIdleOnly ? 'f50_recovery_eligible || exit 1' : ''}
f50_stat "$$" || { echo F50_CLEAN_ERROR=recovery_identity_failed; exit 1; }
printf '%s %s\\n' "$$" "$F50_STAT_START" > "$F50_RECOVERY_LOCK/owner" || exit 1
f50_install_lock_idle || { echo F50_CLEAN_ERROR=installation_active_or_invalid; exit 1; }
${releaseIdleOnly ? `if [ -d "$F50_OPERATION_LOCK" ]; then
  rm -f "$F50_OPERATION_LOCK/frontend" "$F50_OPERATION_LOCK/owner" "$F50_OPERATION_LOCK/cancelled" && rmdir "$F50_OPERATION_LOCK" || exit 1
fi
F50_RECOVERY_BODY_OK=1
exit 0` : ''}
if [ -d "$F50_DATA/clash.install.lock.d" ]; then
  rm -f "$F50_DATA/clash.install.lock.d/pid" && rmdir "$F50_DATA/clash.install.lock.d" || exit 1
fi
if [ -n "$F50_RESUME_TAG" ]; then
  [ -d "$F50_OPERATION_LOCK" ] && [ ! -L "$F50_OPERATION_LOCK/owner" ] && [ ! -e "$F50_OPERATION_LOCK/cancelled" ] &&
    [ "$(cat "$F50_OPERATION_LOCK/owner" 2>/dev/null)" = "$F50_RESUME_TAG" ] || { echo F50_CLEAN_ERROR=resume_lease_owner_changed; exit 1; }
fi
if mkdir "$F50_OPERATION_LOCK" 2>/dev/null; then
  printf 'rescue_%s\\n' "$$" > "$F50_OPERATION_LOCK/owner" || exit 1
fi
[ -d "$F50_OPERATION_LOCK" ] && [ ! -L "$F50_OPERATION_LOCK/owner" ] && [ ! -L "$F50_OPERATION_LOCK/cancelled" ] || exit 1
printf 'recovery\\n' > "$F50_OPERATION_LOCK/cancelled" || exit 1
${requireIdle ? 'f50_recovery_eligible || exit 1' : ''}
# The fence is visible before any process is stopped. A cancelled browser is not a stopped worker.
if [ -d "$F50_ROOT/Policy" ] || [ -s "$F50_ROOT/Scripts/Clash.Service" ] || [ -s "$F50_ROOT/Proxy/Clash.Core" ]; then
  mkdir -p "$F50_ROOT/Policy" && printf 'emergency recovery\\n' > "$F50_ROOT/Policy/stopped" || { echo F50_CLEAN_ERROR=stop_latch_failed; exit 1; }
fi
f50_scan "$F50_WORK/pids" || exit 1
f50_stop_recorded "$F50_WORK/pids" || exit 1
f50_scan "$F50_WORK/after.pids" || exit 1
[ ! -s "$F50_WORK/after.pids" ] || { echo F50_CLEAN_ERROR=process_respawned; exit 1; }
config_recovery_failed=0
if [ -d "$F50_ROOT/Tools/gist-sync/activation" ]; then
  [ -x "$F50_ROOT/Tools/kano-gist-sync" ] && "$F50_ROOT/Tools/kano-gist-sync" recover-stopped >/dev/null 2>&1 || config_recovery_failed=1
fi
${buildF50ConfigTxRecoverLoop('config_recovery_failed=1')}
[ "$config_recovery_failed" = 0 ] || echo F50_RECOVERY_CONFIG_FAILED=1
for recovery_backup in "$F50_DATA/"kano_subscription_save_* "$F50_DATA/"kano_network_save_* "$F50_DATA/"kano_sub_persist.* "$F50_DATA/"kano_policy_save.*; do
  [ -d "$recovery_backup" ] && [ ! -f "$recovery_backup/committed" ] || continue
  printf 'F50_RECOVERY_BACKUP=%s\\n' "$recovery_backup"
done
${!requireIdle ? 'if [ "$config_recovery_failed" = 0 ] && [ -z "$F50_RESUME_TAG" ]; then F50_RECOVERY_PREEMPT=1 f50_recovery_eligible || exit 1; fi' : ''}
# Service rejects the cancelled lease; restore native journals after its workers have stopped.
for emergency_journal in ${F50_PROTECTED_JOURNALS}; do
  [ -s "$F50_ROOT/Policy/$emergency_journal" ] || continue
  case "$(getprop ro.product.cpu.abi 2>/dev/null) $(uname -m 2>/dev/null)" in
    *arm64*|*aarch64*|*armv8*) emergency_binary="$F50_ROOT/Scripts/clashctl_arm64" ;;
    *armeabi*|*armv7*) emergency_binary="$F50_ROOT/Scripts/clashctl_armv7" ;;
    *) emergency_binary="$F50_ROOT/Scripts/clashctl" ;;
  esac
  emergency_detail=$(PATH="/system/bin:/system/xbin:/vendor/bin:/data/kano_tproxy_tools/bin:$PATH" CLASH_ROOT="$F50_ROOT" f50_limit 35 "$emergency_binary" recover 2>&1); emergency_native_rc=$?
  printf 'F50_NATIVE_RECOVERY_RC=%s\\n' "$emergency_native_rc"
  printf '%s\\n' "$emergency_detail" | f50_redact
  break
done
if f50_clean_environment && [ "$config_recovery_failed" = 0 ]; then
  # Only the known lease files are removed; an unexpected file prevents release.
  emergency_owner=$(cat "$F50_OPERATION_LOCK/owner" 2>/dev/null)
  if [ -n "$F50_RESUME_TAG" ] && [ "$emergency_owner" = "$F50_RESUME_TAG" ]; then
    rm -f "$F50_OPERATION_LOCK/cancelled" || exit 1
  else
    rm -f "$F50_OPERATION_LOCK/frontend" "$F50_OPERATION_LOCK/owner" "$F50_OPERATION_LOCK/cancelled" || exit 1
    rmdir "$F50_OPERATION_LOCK" || { echo F50_CLEAN_ERROR=operation_lease_not_empty; exit 1; }
  fi
  F50_RECOVERY_BODY_OK=1
  exit 0
fi
f50_scan "$F50_WORK/partial.pids" || exit 1
[ ! -s "$F50_WORK/partial.pids" ] || { echo F50_CLEAN_ERROR=process_respawned; exit 1; }
# One unreadable family must not prevent removing verified hooks in the other.
# This is deliberately partial recovery: it never claims restored journals or unverified routes.
for emergency_bin in iptables ip6tables; do
  emergency_save="$F50_WORK/$emergency_bin.partial"
  emergency_plan="$emergency_save.plan"
  if f50_save "$emergency_bin" "$emergency_save" && f50_firewall_plan "$emergency_bin" "$emergency_save" "$emergency_plan"; then
    f50_execute_plan "$emergency_plan" || true
    if f50_save "$emergency_bin" "$emergency_save" && f50_firewall_plan "$emergency_bin" "$emergency_save" "$emergency_plan" && [ ! -s "$emergency_plan" ]; then
      printf 'F50_RECOVERY_FIREWALL_%s=clean\\n' "$emergency_bin"
    fi
  fi
done
for emergency_family in 4 6; do
  emergency_rules="$F50_WORK/partial.rules$emergency_family"
  emergency_routes="$F50_WORK/partial.routes$emergency_family"
  if f50_ip_snapshot "$emergency_rules" -"$emergency_family" rule show && f50_ip_snapshot "$emergency_routes" -"$emergency_family" route show table all; then
    printf '\\n' >> "$emergency_rules"
    if f50_routes_plan -"$emergency_family" "$emergency_rules" "$emergency_routes" "$F50_WORK/partial.routes.plan"; then
      f50_execute_plan "$F50_WORK/partial.routes.plan" || true
    fi
  fi
done
echo F50_RECOVERY_PARTIAL=1
echo F50_CLEAN_ERROR=recovery_requires_review
exit 1
`;
}

function buildF50RecoveryEligibilityFunctions(forUninstall = false) { return `F50_OPERATION_LOCK=\${F50_OPERATION_LOCK:-/dev/kano_tproxy_operation.lock}
F50_TASK_DIR=\${F50_TASK_DIR:-/dev/kano_tproxy_tasks}
f50_recovery_block() { echo "F50_RECOVERY_STATE=$1"; echo F50_RECOVERY_ELIGIBLE=0; return 1; }
f50_recovery_eligible() {
  [ -r "$F50_PROC" ] && [ -x "$F50_PROC" ] || { f50_recovery_block process_table_unreadable; return 1; }
  for recovery_path in "$F50_OPERATION_LOCK" "$F50_TASK_DIR" "$F50_OPERATION_LOCK/owner" "$F50_OPERATION_LOCK/cancelled" "$F50_OPERATION_LOCK/frontend"; do
    [ ! -L "$recovery_path" ] || { f50_recovery_block unsafe_path; return 1; }
  done
  if [ -e "$F50_TASK_DIR" ]; then
    [ -d "$F50_TASK_DIR" ] && [ -r "$F50_TASK_DIR" ] && [ -x "$F50_TASK_DIR" ] || { f50_recovery_block unknown_task_directory; return 1; }
  fi
  f50_install_lock_idle || { f50_recovery_block install_transaction_unresolved; return 1; }
  recovery_owner=
  if [ -e "$F50_OPERATION_LOCK" ]; then
    [ -d "$F50_OPERATION_LOCK" ] && [ -r "$F50_OPERATION_LOCK/owner" ] || { f50_recovery_block unknown_owner; return 1; }
    recovery_owner=$(cat "$F50_OPERATION_LOCK/owner") || { f50_recovery_block unknown_owner; return 1; }
    case "$recovery_owner" in
      mm_*) case "$recovery_owner" in *[!A-Za-z0-9_-]*) f50_recovery_block unknown_owner; return 1;; esac;;
      rescue_*)
        recovery_pid=\${recovery_owner#rescue_}
        case "$recovery_pid" in ''|0|*[!0-9]*) f50_recovery_block unknown_owner; return 1;; esac
        [ "$recovery_pid" = "$$" ] || [ ! -d "$F50_PROC/$recovery_pid" ] || { f50_recovery_block active_recovery; return 1; };;
      *) f50_recovery_block unknown_owner; return 1;;
    esac
    for recovery_entry in "$F50_OPERATION_LOCK"/* "$F50_OPERATION_LOCK"/.[!.]* "$F50_OPERATION_LOCK"/..?*; do
      [ -e "$recovery_entry" ] || [ -L "$recovery_entry" ] || continue
      case "$recovery_entry" in "$F50_OPERATION_LOCK/owner"|"$F50_OPERATION_LOCK/cancelled"|"$F50_OPERATION_LOCK/frontend") [ -f "$recovery_entry" ] || { f50_recovery_block unknown_lease_entry; return 1; };;
        *) f50_recovery_block unknown_lease_entry; return 1;; esac
    done
    case "$recovery_owner" in mm_service_*)
      recovery_pid=\${recovery_owner#mm_service_}
      case "$recovery_pid" in ''|*[!0-9]*) f50_recovery_block unknown_owner; return 1;; esac
      [ ! -d "$F50_PROC/$recovery_pid" ] || [ "\${F50_RECOVERY_PREEMPT:-0}" = 1 ] || { f50_recovery_block active_service; return 1; };; esac
  fi
  recovery_records=
  for recovery_entry in "$F50_TASK_DIR"/* "$F50_TASK_DIR"/.[!.]* "$F50_TASK_DIR"/..?*; do
    [ -e "$recovery_entry" ] || [ -L "$recovery_entry" ] || continue
    [ -f "$recovery_entry" ] && [ ! -L "$recovery_entry" ] || { f50_recovery_block unknown_task; return 1; }
    case "$recovery_entry" in *.output|*.receipt)
      [ -f "\${recovery_entry%.*}" ] && [ ! -L "\${recovery_entry%.*}" ] || { f50_recovery_block unknown_task; return 1; }
      continue;; esac
    read -r recovery_format recovery_tag recovery_request recovery_pid recovery_start recovery_manager recovery_manager_start recovery_state recovery_rc recovery_extra < "$recovery_entry" || { f50_recovery_block unknown_task; return 1; }
    [ "$recovery_format" = F50_TASK_V2 ] && [ -z "$recovery_extra" ] || { f50_recovery_block stale_task_record; return 1; }
    [ "$recovery_tag" = "$recovery_owner" ] && [ "$recovery_entry" = "$F50_TASK_DIR/$recovery_request" ] || { f50_recovery_block task_owner_mismatch; return 1; }
    case "$recovery_request" in "$recovery_tag".*) recovery_sequence=\${recovery_request#"$recovery_tag".};; *) f50_recovery_block task_owner_mismatch; return 1;; esac
    for recovery_number in "$recovery_sequence" "$recovery_pid" "$recovery_start" "$recovery_manager" "$recovery_manager_start" "$recovery_rc"; do
      case "$recovery_number" in ''|*[!0-9]*) f50_recovery_block task_record_invalid; return 1;; esac
    done
    [ "$recovery_pid" -gt 0 ] && [ "$recovery_manager" -gt 0 ] && [ "$recovery_manager_start" -gt 0 ] && [ "$recovery_rc" -le 255 ] || { f50_recovery_block task_record_invalid; return 1; }
    for recovery_identity in "$recovery_pid:$recovery_start" "$recovery_manager:$recovery_manager_start"; do
      recovery_process=\${recovery_identity%:*}; recovery_process_start=\${recovery_identity#*:}
      if [ -d "$F50_PROC/$recovery_process" ]; then
        f50_stat "$recovery_process" || { f50_recovery_block task_identity_unknown; return 1; }
        [ "$recovery_process_start" -gt 0 ] || { f50_recovery_block task_identity_unknown; return 1; }
        if [ "$F50_STAT_START" = "$recovery_process_start" ]; then
          case "$F50_STAT_STATE" in Z|X) ;; *) [ "\${F50_RECOVERY_PREEMPT:-0}" = 1 ] || { f50_recovery_block active_task; return 1; };; esac
        fi
      fi
    done
    [ "$recovery_state" = finished ] || { ${forUninstall ? ':' : '[ "\${F50_RECOVERY_PREEMPT:-0}" = 1 ]'} && [ "$recovery_state" = running ]; } || { f50_recovery_block task_receipt_missing; return 1; }
    recovery_hash=$(sha256sum "$recovery_entry" | awk '{print $1}')
    [ -n "$recovery_hash" ] || { f50_recovery_block task_receipt_unreadable; return 1; }
    recovery_records="$recovery_records $recovery_request:$recovery_hash"
  done
  for recovery_proc in "$F50_PROC"/[0-9]*; do
    [ -d "$recovery_proc" ] || continue
    recovery_pid=\${recovery_proc##*/}
    { IFS= read -r recovery_comm < "$recovery_proc/comm"; } 2>/dev/null || continue
    case "$recovery_comm" in ${F50_MANAGED_COMMS}) ;; *) continue;; esac
      [ "$recovery_pid" != "$$" ] || continue
      f50_stat "$recovery_pid" || { f50_recovery_block process_identity_unknown; return 1; }
      case "$F50_STAT_STATE" in Z|X) continue;; esac
      recovery_env=$(tr '\\000' '\\n' < "$recovery_proc/environ" 2>/dev/null) || { f50_recovery_block process_identity_unknown; return 1; }
      if printf '%s\\n' "$recovery_env" | grep -q '^KANO_TPROXY_TASK=mm_'; then
        case "$recovery_comm" in Clash.Core|Clash|clash|mihomo)
          recovery_exe=$(readlink "$recovery_proc/exe" 2>/dev/null)
          recovery_exe=\${recovery_exe% (deleted)}
          if f50_owned_exe "$recovery_exe"; then continue; fi;; esac
        [ "\${F50_RECOVERY_PREEMPT:-0}" = 1 ] && continue
        f50_recovery_block unreceipted_active_task; return 1
      fi
  done
  case "$recovery_owner" in mm_service_*|rescue_*|'') ;; mm_*)
    if [ ! -f "$F50_OPERATION_LOCK/frontend" ]; then
      f50_recovery_block frontend_activity_unknown; return 1
    else
      read -r recovery_frontend_owner recovery_deadline recovery_extra < "$F50_OPERATION_LOCK/frontend" || { f50_recovery_block frontend_record_invalid; return 1; }
      [ "$recovery_frontend_owner" = "$recovery_owner" ] && [ -z "$recovery_extra" ] || { f50_recovery_block frontend_owner_mismatch; return 1; }
      case "$recovery_deadline" in ''|*[!0-9]*) f50_recovery_block frontend_record_invalid; return 1;; esac
      read -r recovery_uptime recovery_idle < /proc/uptime || { f50_recovery_block frontend_clock_unknown; return 1; }
      [ "$recovery_deadline" -le "\${recovery_uptime%%.*}" ] || [ "\${F50_RECOVERY_PREEMPT:-0}" = 1 ] || { f50_recovery_block active_frontend; return 1; }
    fi;; esac
  if [ -n "$recovery_records" ]; then
    ${forUninstall ? '' : `if [ "\${F50_RECOVERY_PREEMPT:-0}" != 1 ]; then
      for recovery_tx in "$F50_ROOT/Proxy/"*.kano_tx "$F50_ROOT/Tools/"*.kano_tx "$F50_DATA/"kano_subscription_save_* "$F50_DATA/"kano_network_save_* "$F50_DATA/"kano_sub_persist.* "$F50_DATA/"kano_policy_save.*; do
        [ -e "$recovery_tx" ] || [ -L "$recovery_tx" ] || continue
        [ -d "$recovery_tx" ] && [ ! -L "$recovery_tx" ] && [ -f "$recovery_tx/committed" ] && [ ! -L "$recovery_tx/committed" ] || { f50_recovery_block config_transaction_unresolved; return 1; }
      done
    fi`}
    if [ "\${emergency_locked:-0}" = 1 ]; then
      for recovery_record in $recovery_records; do
        recovery_file="$F50_TASK_DIR/\${recovery_record%:*}"
        [ ! -L "$recovery_file" ] && [ "$(sha256sum "$recovery_file" | awk '{print $1}')" = "\${recovery_record#*:}" ] && rm -f "$recovery_file" "$recovery_file.output" "$recovery_file.receipt" || { f50_recovery_block task_cleanup_failed; return 1; }
      done
      rmdir "$F50_TASK_DIR" || { f50_recovery_block task_directory_changed; return 1; }
      echo F50_RECOVERY_TASKS_RECLAIMED=1
    fi
  fi
  [ -z "$recovery_owner" ] && echo F50_RECOVERY_STATE=idle || echo F50_RECOVERY_STATE=quiescent_lease
  echo F50_RECOVERY_ELIGIBLE=1
}
`; }
// @part uninstall
function f50UninstallVerdict(response = {}) {
  const detail = f50Diagnostic(response.content || '').details;
  const remains = detail.split(/\r?\n/).filter(line => line.startsWith('F50_REMAINS='));
  const unknown = /^F50_CHECK_UNKNOWN=|^F50_UNINSTALL_STATE=unknown$/m.test(detail);
  const clean = /^F50_UNINSTALL_STATE=clean$/m.test(detail) && /^UNINSTALL_VERIFIED$/m.test(detail);
  if (remains.length) return {ok:false, code:'residual', detail, remains};
  if (clean && !unknown && response.success !== false) return {ok:true, code:'clean', detail, remains};
  return {ok:false, code:'unknown', detail, remains};
}
async function performF50Uninstall() {
  const diagnostics = [];
  const stages = buildUninstallStages();
  let operationBlocked = false;
  let failedStage = '', failedStageIndex = -1;
  const recoverIdleLease = async () => (await recoverF50IdleLease(true, stages.length + 1, diagnostics))?.released;
  if (deviceTaskUncertain && !(await recoverIdleLease())) operationBlocked = true;
  for (let i=0; i<stages.length; i++) {
    if (operationBlocked) break;
    operationStage(stages[i].title, i, stages.length+1);
    try {
      let response = await runShellWithRoot(stages[i].script, stages[i].timeout);
      if (i === 0 && /^F50_OPERATION_(?:RECOVERY_)?BUSY$/m.test(String(response?.content || ''))) {
        if (await recoverIdleLease()) {
          operationStage(stages[i].title, i, stages.length+1);
          response = await runShellWithRoot(stages[i].script, stages[i].timeout);
        }
      }
      operationBlocked = /^F50_OPERATION_(?:RECOVERY_)?BUSY$/m.test(String(response?.content || ''));
      diagnostics.push({stage:stages[i].title, transportOk:response?.success === true,
        detail:f50Diagnostic(response?.content || 'F50_STAGE_ERROR=empty_response').details});
      if (!response?.success) { failedStage = stages[i].title; failedStageIndex = i; break; }
    } catch (error) {
      if (error?.name === 'OperationCancelled') throw error;
      diagnostics.push({stage:stages[i].title, transportOk:false,
        detail:f50Diagnostic(error?.message || String(error)).details});
      failedStage = stages[i].title;
      failedStageIndex = i;
      break;
    }
  }
  let uploadRemains = false;
  if (!operationBlocked && !failedStage) {
    try { await cleanupF50UploadedPackage(); }
    catch (error) {
      if (error?.name === 'OperationCancelled') throw error;
      uploadRemains = true;
      diagnostics.push({stage:'清理临时上传包', transportOk:false, detail:f50Diagnostic(error?.message || String(error)).details});
    }
  }
  operationStage('复查卸载结果', stages.length, stages.length+1);
  let finalResponse;
  try {
    // Independent read-only proof: no new cancellable worker or plugin directory is created by the wrapper.
    finalResponse = f50ShellReply(await hostRunShellWithRoot.call(globalThis, buildF50FinalCheckScript(), 25000));
  } catch (error) {
    finalResponse = {success:false, content:'F50_CHECK_UNKNOWN=final_transport\n' + f50Diagnostic(error?.message || String(error)).details};
  }
  if (uploadRemains) finalResponse.content += '\nF50_REMAINS=uploaded_package';
  const verdict = f50UninstallVerdict(finalResponse);
  const ok = verdict.ok && !operationBlocked && !failedStage;
  const details = diagnostics.map(item => 'STAGE=' + item.stage + '\nTRANSPORT_OK=' + Number(item.transportOk) + '\n' + item.detail).join('\n')
    + '\nFINAL_TRANSPORT_OK=' + Number(finalResponse?.success === true) + '\n' + verdict.detail;
  const summary = ok ? '猫猫及全部组件数据已卸载'
    : operationBlocked ? '卸载失败：设备操作锁检查未通过；请查看“状态与日志”'
    : failedStage ? '卸载失败：' + failedStage + '失败' + (failedStageIndex === 1
      ? '；核心已停止、组件仍在，可重试卸载' : '；请查看“状态与日志”')
    : uploadRemains ? '卸载未完成：临时上传包清理失败，请重试卸载。详情见“状态与日志”'
    : verdict.code === 'residual' ? '卸载失败：仍有猫猫残留；残留项见“状态与日志”'
    : '卸载失败：无法读取最终状态；请检查设备连接后重试';
  const result = {...verdict, ok, code:operationBlocked ? 'operation_busy' : failedStage ? 'stage_failed' : verdict.code, summary, details};
  lastInstallDiagnostic = {...result, diagnostics};
  return result;
}
// @part stages
function buildF50CleanupScript(forUninstall = false) {
  return buildF50MaintenanceFunctions('cleanup') + (forUninstall ? buildF50ConfigTransactionFunctions() : '') + `
F50_WORK=$(mktemp -d "$F50_DATA/.f50-clean.XXXXXX") || exit 1
trap 'rm -rf "$F50_WORK"' EXIT
${forUninstall ? `if ! f50_install_lock_idle; then
  # 卸载随后会删掉整个目录，只有无法排除「真有安装在跑」的形态才挡住这条出口。
  # extra_lock_entry 不可能是正常安装（安装只写 pid），可以安全降级为告警。
  case "$f50_install_lock_reason" in installer_running|legacy_lock_record|process_table_unreadable|unsafe_lock_path) echo F50_CLEAN_ERROR=installation_active_or_invalid; exit 1 ;; esac
  echo F50_CLEAN_WARNING=stale_install_lock
fi
if [ -e "$F50_DATA/clash.install.lock.d" ] || [ -L "$F50_DATA/clash.install.lock.d" ]; then
  rm -rf "$F50_DATA/clash.install.lock.d" || exit 1
fi
if [ -d "$F50_ROOT/Tools/gist-sync/activation" ]; then
  KANO_GIST_TRANSACTION=$(cat "$F50_ROOT/Tools/gist-sync/activation/id" 2>/dev/null)
  export KANO_GIST_TRANSACTION
fi
${buildF50ConfigTxRecoverLoop('echo F50_CLEAN_WARNING=uninstall_config_restore_failed')}` : ''}
f50_inspect || exit 1
if [ "$F50_OLD_FOUND" = 1 ]; then
  f50_clean_environment || exit 1
else
  echo F50_CLEAN_STATE=skipped_no_old_environment
fi
echo F50_CLEAN_OK=1
`;
}
function buildF50FinalCheckScript() {
  return buildF50MaintenanceFunctions('final') + `
F50_WORK=$(mktemp -d "$F50_DATA/.f50-verify.XXXXXX") || { echo F50_CHECK_UNKNOWN=verify_workdir; echo F50_UNINSTALL_STATE=unknown; exit 1; }
trap 'rm -rf "$F50_WORK"' EXIT
f50_final_probe
if ! rm -rf "$F50_WORK"; then echo F50_REMAINS=verification_workdir; F50_FINAL_REMAINS=1; fi
trap - EXIT
if [ "$F50_FINAL_REMAINS" = 1 ]; then echo F50_UNINSTALL_STATE=residual; exit 1; fi
if [ "$F50_FINAL_UNKNOWN" = 1 ]; then echo F50_UNINSTALL_STATE=unknown; exit 1; fi
echo F50_UNINSTALL_STATE=clean
echo UNINSTALL_VERIFIED
`;
}
function buildUninstallStages() { return [
  {title:'停止猫猫并恢复网络', timeout:60000, script:buildF50CleanupScript(true)},
  {title:'移除猫猫开机启动项', timeout:15000, script:`set -e
if [ -f ${shellQuote(BOOT_FILE)} ]; then
  ${removeBootLinesCmd({ removeGist: true })}
fi
if [ -f /data/f50_boot_fix/clash_boot.sh ]; then rm -f /data/f50_boot_fix/clash_boot.sh; fi
echo F50_BOOT_REMOVED
`},
  {title:'删除猫猫组件和数据', timeout:45000, script:buildF50MaintenanceFunctions('remove') + `
F50_WORK=$(mktemp -d "$F50_DATA/.f50-delete.XXXXXX") || exit 1
trap 'rm -rf "$F50_WORK"' EXIT
# Do not erase recoverable runtime files while owned processes or interception are demonstrably active.
f50_runtime_guard || exit 1
f50_remove_artifacts || exit 1
delete_rc=0
${removePluginOwnedArtifactsCmd()} || delete_rc=1
[ "$delete_rc" = 0 ] && echo UNINSTALL_NO_BACKUP_DONE
exit "$delete_rc"
`},
]; }
// @part rescue
  // 安装锁判定失败时，设备端只给出原因码；这里换成用户能照做的说明。
  const f50InstallLockSummary = (reason, pid) => {
    const owner = pid ? `（pid ${pid}）` : '';
    switch (reason) {
      case 'installer_running': return `安装或更新仍在进行${owner}，等它结束后重试`;
      case 'legacy_lock_record': return `安装锁是旧版本留下的记录${owner}；确认没有安装在运行后，可在“检查修复”中清理安装锁`;
      case 'extra_lock_entry': return '安装锁目录里有额外文件，无法自动回收；请在“检查修复”中清理安装锁';
      case 'unsafe_lock_path': return '安装锁路径异常（符号链接），需要人工处理';
      case 'lock_not_removable': return '安装锁残留但无法自动删除；请在“检查修复”中清理安装锁';
      case 'process_table_unreadable': return '无法读取进程表，不能判断安装是否结束；请检查设备状态后重试';
      default: return '安装事务未结束；详见“状态与日志”';
    }
  };

  const networkRescue = async ({ showOutput = true, preempt = false, opener } = {}) => {
  if (recoveryInProgress) return false;
  recoveryInProgress = true;
  const interruptedOperations = [];
  if (preempt) {
    try {
      const checked = f50ShellReply(await hostRunShellWithRoot.call(globalThis,
        buildF50ShellBase() + buildF50ProcessHelpers() + buildF50RecoveryEligibilityFunctions() + '\nF50_RECOVERY_PREEMPT=1 f50_recovery_eligible', 10000));
      if (!checked?.success || !/^F50_RECOVERY_ELIGIBLE=1$/m.test(String(checked.content || ''))) {
        const content = String(checked?.content || '');
        const detail = f50Diagnostic(content || 'F50_RECOVERY_STATE=check_unconfirmed').details;
        const lockReason = (content.match(/^F50_INSTALL_LOCK_REASON=(.+)$/m) || [])[1] || '';
        const lockPid = (content.match(/^F50_INSTALL_LOCK_PID=(\d+)$/m) || [])[1] || '';
        const summary = /^F50_RECOVERY_ELIGIBLE=0$/m.test(content)
          ? '恢复失败：' + f50InstallLockSummary(lockReason, lockPid)
          : '恢复失败：无法读取设备状态；请检查设备连接后重试';
        createToast(summary, 'red', 12000);
        lastInstallDiagnostic = { ...f50Diagnostic(detail), ok: false, summary };
        recoveryInProgress = false;
        return false;
      }
    } catch (error) {
      lastInstallDiagnostic = { ...f50Diagnostic(error.message || String(error)), ok: false, summary: '恢复失败：无法读取设备状态' };
      createToast('恢复失败：无法读取设备状态；请检查设备连接后重试', 'red', 12000);
      recoveryInProgress = false;
      return false;
    }
    for (const op of [activeCriticalOperation, transientShellOperation]) {
      if (!op) continue;
      interruptedOperations.push(op);
      op.token.cancelled = true;
      clearInterval(op.heartbeat);
    }
  }
  const own = preempt || !activeCriticalOperation;
  const progress = own ? createOperationProgress('恢复网络') : activeCriticalOperation.progress;
  try {
    if (progress) progress.stage('停止进程并释放接管规则');
    let nativeDetail = '';
    // Normal stop/rollback retains the known backend's journal restoration. Manual rescue never needs it.
    if (!preempt && !deviceTaskUncertain) {
      try {
        const trusted = await runShellWithRoot(`hash=$(sha256sum ${shellQuote(CLASH_SERVICE)} 2>/dev/null | awk '{print $1}')
case "$hash" in ${F50_TRUSTED_SERVICE_HASHES.join('|')}) echo F50_NATIVE_RECOVERY_TRUSTED=1 ;; esac`, 5000);
        if (trusted.success && /^F50_NATIVE_RECOVERY_TRUSTED=1$/m.test(String(trusted.content || ''))) {
          const native = await f50Command('recover', 60000);
          nativeDetail = 'F50_NATIVE_RECOVERY_RC=' + (native.success ? '0' : '1') + '\n' + f50Diagnostic(native.content).details + '\n';
        }
      } catch (error) { nativeDetail = 'F50_NATIVE_RECOVERY_UNCONFIRMED=1\n' + f50Diagnostic(error.message || String(error)).details + '\n'; }
    }
    if (!preempt && activeCriticalOperation && !activeCriticalOperation.leaseOwned) {
      throw new Error('未取得设备操作租约；停止操作未执行，请等待其他页面任务结束');
    }
    const canResume = !preempt && activeCriticalOperation?.leaseOwned && !activeCriticalOperation.uncertain &&
      !activeCriticalOperation.token.cancelled && !activeCriticalOperation.requests;
    const resumeTag = canResume ? f50TaskTag(activeCriticalOperation.token) : '';
    const r = f50ShellReply(await hostRunShellWithRoot.call(globalThis, buildF50EmergencyScript(resumeTag, !preempt && !canResume), 120000));
    const ok = !!r.success && /^RECOVERY_VERIFIED$/m.test(String(r.content || ''));
    if (ok) {
      for (const op of interruptedOperations) { op.recovered = true; op.leaseOwned = false; }
      deviceTaskUncertain = false;
    } else deviceTaskUncertain = true;
    const confirmed = ok || /^F50_(CLEAN_ERROR=|RECOVERY_(PARTIAL=1|ELIGIBLE=0|STATE=))/m.test(String(r.content || ''));
    const summary = ok ? (/^F50_RECOVERY_BACKUP=/m.test(r.content) ? '网络接管已释放，配置备份已保留' : '网络接管已释放')
      : /^F50_NETWORK_RELEASED=1$/m.test(r.content) ? (/^F50_RECOVERY_CONFIG_FAILED=1$/m.test(r.content)
        ? '网络接管已释放，但配置恢复失败；详见“状态与日志”' : '网络规则已释放，但配置恢复失败；详见“状态与日志”')
      : confirmed ? '恢复失败；详见“状态与日志”' : '恢复失败：无法读取执行结果；请检查设备连接后重试';
    lastInstallDiagnostic = { ...f50Diagnostic(nativeDetail + r.content), ok,
      summary };
    invalidateStatusSnapshot(); invalidateBinarySnapshot(); runtimePreflightCache = null;
    const resultDetail = ok ? '已停止核心并释放网络接管' : summary;
    if (own) { if (progress) progress.finish(ok, resultDetail); }
    else { operationFinish(ok, resultDetail); if (progress && ok) progress.stage('网络清理完成；正在等待设备租约释放'); }
    if (ok) renderRuntimeStatus('stopped', '猫猫 - 已停止', document.querySelector('#running_mm'));
    const resultToast = [summary, ok ? 'green' : 'red', ok ? 5000 : 15000];
    if (!own && ok) activeCriticalOperation.finalToast = resultToast;
    else createToast(...resultToast);
    if (showOutput || !ok) showInfoDialog('mm_network_rescue', ok ? (own ? '恢复完成' : '网络清理完成；正在收尾') : '恢复失败', '<pre style="white-space:pre-wrap;overflow-wrap:anywhere;max-height:400px;overflow:auto">' + safeTextToHtml(sanitizeSubscriptionSecrets(r.content || '')) + '</pre>', opener);
    return ok;
  } catch (error) {
    deviceTaskUncertain = true;
    lastInstallDiagnostic = { ...f50Diagnostic(error.message || String(error)), ok: false, summary: '恢复失败：无法读取执行结果' };
    if (own) { if (progress) progress.finish(false, '恢复失败；请检查设备连接后重试'); }
    else operationFinish(false, '恢复失败；请检查设备连接后重试');
    createToast('恢复失败：无法读取执行结果；请检查设备连接后重试', 'red', 12000); return false;
  } finally { recoveryInProgress = false; syncCriticalOperationStatus(); }
};
