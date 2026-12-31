// @part lock
function buildF50LeaseFunctions(includeFrontend = true) { return `umask 077
F50_OPERATION_LOCK=\${F50_OPERATION_LOCK:-/dev/kano_tproxy_operation.lock}
F50_TASK_DIR=\${F50_TASK_DIR:-/dev/kano_tproxy_tasks}
${includeFrontend ? `F50_RECOVERY_LOCK=\${F50_RECOVERY_LOCK:-/dev/kano_tproxy_recovery.lock}
f50_writer_enter() {
  [ ! -L "$F50_RECOVERY_LOCK" ] || { echo F50_OPERATION_UNSAFE_PATH; return 1; }
  writer_tries=0
  until mkdir "$F50_RECOVERY_LOCK" 2>/dev/null; do
    writer_tries=$((writer_tries + 1))
    [ "$writer_tries" -lt 20 ] || { echo F50_OPERATION_RECOVERY_BUSY; return 1; }
    sleep 0.1
  done
  writer_start=$(awk '{sub(/^.*\\) /, ""); split($0,s," "); print s[20]}' /proc/$$/stat) || { rmdir "$F50_RECOVERY_LOCK"; return 1; }
  case "$writer_start" in ''|*[!0-9]*) rmdir "$F50_RECOVERY_LOCK"; return 1;; esac
  printf '%s %s\\n' "$$" "$writer_start" > "$F50_RECOVERY_LOCK/owner" || { rmdir "$F50_RECOVERY_LOCK"; return 1; }
  trap 'f50_writer_leave' EXIT
  trap 'exit 130' HUP INT TERM
}
f50_writer_leave() {
  read -r writer_pid writer_start < "$F50_RECOVERY_LOCK/owner" || return 1
  [ "$writer_pid" = "$$" ] && [ "$writer_start" = "$(awk '{sub(/^.*\\) /, ""); split($0,s," "); print s[20]}' /proc/$$/stat)" ] || return 1
  rm -f "$F50_RECOVERY_LOCK/owner" && rmdir "$F50_RECOVERY_LOCK" || return 1
  trap - EXIT HUP INT TERM
}
f50_frontend_write() {
  [ ! -L "$F50_OPERATION_LOCK/frontend" ] && [ ! -e "$F50_OPERATION_LOCK/cancelled" ] &&
    [ "$(cat "$F50_OPERATION_LOCK/owner" 2>/dev/null)" = "$1" ] || { echo F50_OPERATION_OWNER_CHANGED; return 1; }
  frontend_deadline=0
  if [ "$2" != ended ]; then
    read -r frontend_uptime frontend_idle < /proc/uptime || return 1
    frontend_now=\${frontend_uptime%%.*}
    case "$frontend_now" in ''|*[!0-9]*) return 1;; esac
    frontend_deadline=$((frontend_now + 120))
  fi
  printf '%s %s\\n' "$1" "$frontend_deadline" > "$F50_OPERATION_LOCK/frontend.$$" &&
    mv -f "$F50_OPERATION_LOCK/frontend.$$" "$F50_OPERATION_LOCK/frontend" || return 1
  return 0
}
f50_frontend_touch() (
  f50_writer_enter || return 1
  f50_frontend_write "$@"; frontend_rc=$?
  f50_writer_leave || return 1
  [ "$frontend_rc" != 0 ] || echo F50_FRONTEND_RECORDED=1
  return "$frontend_rc"
)
f50_task_receipt() {
  receipt_tag=$1; receipt_file=$2
  [ -f "$receipt_file" ] && [ ! -L "$receipt_file" ] || return 1
  read -r receipt_format receipt_owner receipt_request receipt_pid receipt_start receipt_manager receipt_manager_start receipt_state F50_RECEIPT_RC receipt_extra < "$receipt_file" || return 1
  [ "$receipt_format" = F50_TASK_V2 ] && [ "$receipt_owner" = "$receipt_tag" ] &&
    [ "$receipt_file" = "$F50_TASK_DIR/$receipt_request" ] && [ "$receipt_state" = finished ] && [ -z "$receipt_extra" ] || return 1
  case "$receipt_request" in "$receipt_tag".*) receipt_sequence=\${receipt_request#"$receipt_tag".};; *) return 1;; esac
  for receipt_number in "$receipt_sequence" "$receipt_pid" "$receipt_start" "$receipt_manager" "$receipt_manager_start" "$F50_RECEIPT_RC"; do
    case "$receipt_number" in ''|*[!0-9]*) return 1;; esac
  done
  [ "$receipt_pid" -gt 0 ] && [ "$receipt_manager" -gt 0 ] && [ "$receipt_manager_start" -gt 0 ] && [ "$F50_RECEIPT_RC" -le 255 ]
}
f50_task_sidecar() {
  [ -f "$1" ] && [ ! -L "$1" ] && [ -f "\${1%.*}" ] && [ ! -L "\${1%.*}" ]
}
f50_task_result() (
  f50_writer_enter || return 1
  f50_task_receipt "$1" "$F50_TASK_DIR/$2" || { echo F50_TASK_RESULT_UNCONFIRMED; return 1; }
  sed '1d' "$receipt_file" || return 1
  f50_writer_leave || return 1
  printf '\\nF50_TASK_FINISHED=%s:%s\\n' "$2" "$F50_RECEIPT_RC"
)
f50_lease_status() {
  [ ! -L "$F50_OPERATION_LOCK" ] && [ ! -L "$F50_OPERATION_LOCK/owner" ] || return 1
  if [ ! -e "$F50_OPERATION_LOCK" ]; then echo F50_LEASE_RELEASED=1
  else
    status_owner=$(cat "$F50_OPERATION_LOCK/owner" 2>/dev/null) || return 1
    [ -n "$status_owner" ] || return 1
    if [ "$status_owner" = "$1" ]; then
      [ ! -e "$F50_OPERATION_LOCK/cancelled" ] || return 1
      echo F50_LEASE_OWNED=1
    else echo F50_OPERATION_OWNER_CHANGED; fi
  fi
}
` : ''}f50_lease_acquire() (
  lease_tag=$1
  case "$lease_tag" in mm_*) ;; *) echo F50_OPERATION_INVALID_OWNER; return 1 ;; esac
  [ ! -L "$F50_OPERATION_LOCK" ] && [ ! -L "$F50_TASK_DIR" ] || { echo F50_OPERATION_UNSAFE_PATH; return 1; }
${includeFrontend ? '  if [ "$2" = browser ]; then f50_writer_enter || return 1; fi\n' : ''}  if mkdir "$F50_OPERATION_LOCK" 2>/dev/null; then
    if ! chmod 700 "$F50_OPERATION_LOCK"; then rmdir "$F50_OPERATION_LOCK" 2>/dev/null; return 1; fi
    if ! printf '%s\\n' "$lease_tag" > "$F50_OPERATION_LOCK/owner"; then
      rm -f "$F50_OPERATION_LOCK/owner" 2>/dev/null
      rmdir "$F50_OPERATION_LOCK" 2>/dev/null
      return 1
    fi
  fi
  [ ! -L "$F50_OPERATION_LOCK/owner" ] || return 1
${includeFrontend ? `  # 页面在任务执行途中被关掉/锁屏时，壳进程来不及写回执，记录会永远停在 running。
  # 那种记录对应的 worker 与 manager 进程都已消失，永远不可能再产生回执，必须允许回收，
  # 否则租约会一直 BUSY，用户只能去“恢复网络”才能继续操作。
  f50_pid_gone() {
    [ -n "$1" ] && [ -d "/proc/$1" ] || return 0
    [ -z "$2" ] && return 1
    [ "$(awk '{sub(/^.*\\) /, ""); split($0, s, " "); print s[20]}' "/proc/$1/stat" 2>/dev/null)" = "$2" ] && return 1
    return 0
  }
  f50_task_dead_record() {
    read -r dr_fmt dr_owner dr_req dr_pid dr_start dr_mgr dr_mstart dr_state dr_rc dr_extra < "$1" 2>/dev/null || return 1
    [ "$dr_fmt" = F50_TASK_V2 ] && [ "$dr_state" = running ] || return 1
    f50_pid_gone "$dr_pid" "$dr_start" && f50_pid_gone "$dr_mgr" "$dr_mstart"
  }
  # Reclaim an expired frontend only when every device task either has a completion receipt
  # or its processes are provably gone.
  if [ "$(cat "$F50_OPERATION_LOCK/owner" 2>/dev/null)" != "$lease_tag" ] && [ ! -e "$F50_OPERATION_LOCK/cancelled" ]; then
    read -r stale_owner stale_deadline < "$F50_OPERATION_LOCK/frontend" 2>/dev/null
    if [ "$stale_owner" = "$(cat "$F50_OPERATION_LOCK/owner" 2>/dev/null)" ] && [ -n "$stale_deadline" ] && [ "$stale_deadline" -le "$(cut -d' ' -f1 /proc/uptime | cut -d. -f1)" ] 2>/dev/null; then
      for stale_task in "$F50_TASK_DIR/$stale_owner."*; do
        [ -e "$stale_task" ] || [ -L "$stale_task" ] || continue
        case "$stale_task" in *.output|*.receipt)
          f50_task_sidecar "$stale_task" || { echo F50_OPERATION_BUSY; return 1; }
          continue;; esac
        f50_task_receipt "$stale_owner" "$stale_task" || f50_task_dead_record "$stale_task" || { echo F50_OPERATION_BUSY; return 1; }
      done
      for stale_task in "$F50_TASK_DIR/$stale_owner."*; do
        case "$stale_task" in *.output|*.receipt) continue;; esac
        [ ! -e "$stale_task" ] || rm -f "$stale_task.output" "$stale_task.receipt" "$stale_task" || return 1
      done
      rm -f "$F50_OPERATION_LOCK/frontend" "$F50_OPERATION_LOCK/owner"
      rmdir "$F50_OPERATION_LOCK" 2>/dev/null
      mkdir "$F50_OPERATION_LOCK" 2>/dev/null && chmod 700 "$F50_OPERATION_LOCK" && printf '%s\\n' "$lease_tag" > "$F50_OPERATION_LOCK/owner"
    fi
  fi
` : ''}  [ ! -e "$F50_OPERATION_LOCK/cancelled" ] && [ "$(cat "$F50_OPERATION_LOCK/owner" 2>/dev/null)" = "$lease_tag" ] || { echo F50_OPERATION_BUSY; return 1; }
${includeFrontend ? '  if [ "$2" = browser ]; then f50_frontend_write "$lease_tag" running && f50_writer_leave || return 1; fi\n' : ''}  echo F50_LEASE_ACQUIRED=1
)
f50_lease_release() (
  lease_tag=$1
${includeFrontend ? '  f50_writer_enter || return 1\n' : ''}  if [ ! -e "$F50_OPERATION_LOCK" ]; then echo F50_LEASE_RELEASED=1; return 0; fi
  [ ! -L "$F50_OPERATION_LOCK" ] && [ ! -L "$F50_OPERATION_LOCK/owner" ] || return 1
  [ "$(cat "$F50_OPERATION_LOCK/owner" 2>/dev/null)" = "$lease_tag" ] || { echo F50_OPERATION_OWNER_CHANGED; return 1; }
  [ ! -e "$F50_OPERATION_LOCK/cancelled" ] || { echo F50_OPERATION_RECOVERY_REQUIRED; return 1; }
  for lease_task in "$F50_TASK_DIR/$lease_tag."*; do
    [ -e "$lease_task" ] || [ -L "$lease_task" ] || continue
${includeFrontend ? `    case "$lease_task" in *.output|*.receipt)
      f50_task_sidecar "$lease_task" || { echo F50_OPERATION_WORKER_REMAINS; return 1; }
      continue;; esac
    f50_task_receipt "$lease_tag" "$lease_task" || { echo F50_OPERATION_WORKER_REMAINS; return 1; }` : '    echo F50_OPERATION_WORKER_REMAINS; return 1'}
  done
${includeFrontend ? `  for lease_task in "$F50_TASK_DIR/$lease_tag."*; do
    case "$lease_task" in *.output|*.receipt) continue;; esac
    [ ! -e "$lease_task" ] || rm -f "$lease_task.output" "$lease_task.receipt" "$lease_task" || return 1
  done
  rmdir "$F50_TASK_DIR" 2>/dev/null || true
` : ''}${includeFrontend ? '  [ ! -L "$F50_OPERATION_LOCK/frontend" ] || return 1\n  rm -f "$F50_OPERATION_LOCK/frontend" ' : '  rm -f '}"$F50_OPERATION_LOCK/owner" && rmdir "$F50_OPERATION_LOCK" || return 1
${includeFrontend ? '  f50_writer_leave || return 1\n' : ''}  echo F50_LEASE_RELEASED=1
)
`; }

// Direct boot and CLI calls share the browser lease. Check its owner even in a recursive call.
function buildF50ServiceLeaseGate() { return buildF50LeaseFunctions(false) + "\n" + `case "$1" in snapshot|status|version|--version|help|--help|profile|verify-clean|verify-stopped) ;;
*)
  if [ "\${F50_SERVICE_LEASED:-0}" != 1 ]; then
    case "\${KANO_TPROXY_TASK:-}" in
      mm_*)
        export F50_SERVICE_LEASED=1
        ;;
      *)
        direct_tag=mm_service_$$
        f50_lease_acquire "$direct_tag" || { echo F50_ERROR=operation_busy; exit 1; }
        KANO_TPROXY_TASK="$direct_tag" F50_SERVICE_LEASED=1 sh "$0" "$@"
        direct_rc=$?
        f50_lease_release "$direct_tag" || { echo F50_ERROR=operation_release_unverified; exit 1; }
        exit "$direct_rc"
        ;;
    esac
  fi
  [ ! -L "$F50_OPERATION_LOCK" ] && [ ! -L "$F50_OPERATION_LOCK/owner" ] &&
    [ ! -e "$F50_OPERATION_LOCK/cancelled" ] &&
    [ -n "$KANO_TPROXY_TASK" ] &&
    [ "$(cat "$F50_OPERATION_LOCK/owner" 2>/dev/null)" = "$KANO_TPROXY_TASK" ] || { echo F50_ERROR=operation_busy; exit 1; }
  if [ -d "\${CLASH_ROOT%/*}/clash.install.lock.d" ] && [ -z "\${F50_INSTALL_TRANSACTION:-}" ]; then
    echo F50_ERROR=install_transaction_pending; exit 1
  fi
  GIST_TX="$CLASH_ROOT/Tools/gist-sync/activation"
  if [ -e "$GIST_TX" ] || [ -L "$GIST_TX" ]; then
    [ ! -L "$GIST_TX" ] && [ -n "\${KANO_GIST_TRANSACTION:-}" ] && [ "\${KANO_GIST_TRANSACTION:-}" = "$(cat "$GIST_TX/id" 2>/dev/null)" ] || { echo F50_ERROR=gist_transaction_pending; exit 1; }
  fi
  for pending_config in "$CLASH_ROOT/Proxy/config.yaml.kano_tx" "$CLASH_ROOT/Tools/template.yaml.kano_tx" "$CLASH_ROOT/Tools/template.base.yaml.kano_tx"; do
    [ ! -d "$pending_config" ] || { echo F50_ERROR=config_transaction_pending; exit 1; }
  done
  ;;
esac
`; }
// @part recover
// @f50-section:start install_lease
async function recoverF50IdleLease(forUninstall, totalStages, diagnostics) {
  const op = activeCriticalOperation;
  if (!op || op.leaseOwned || op.uncertain || op.token.cancelled || op.requests) return null;
  if (forUninstall) operationStage('检查并恢复闲置操作锁', 0, totalStages);
  let response;
  try {
    const script = buildF50EmergencyScript('', true, true, forUninstall);
    response = f50ShellReply(await hostRunShellWithRoot.call(globalThis, script, 120000));
  } catch (error) { throw f50UnknownCompletion(op, error?.message || String(error)); }
  const content = String(response?.content || '');
  diagnostics?.push({ stage: '恢复闲置操作锁', transportOk: response?.success === true,
    detail: f50Diagnostic(content || 'F50_RECOVERY_STATE=check_unconfirmed').details });
  if (!response?.success || !/^F50_LEASE_RELEASED=1$/m.test(content)) return { released: false, content };
  if (op !== activeCriticalOperation || op.token.cancelled) throw operationCancelled();
  op.leasePromise = null;
  deviceTaskUncertain = false;
  return { released: true };
}

// @f50-section:end install_lease
// @part process
function buildF50ShellBase() { return `# Shared bootstrap maintenance: no installed helper is required.
F50_ROOT=\${F50_ROOT:-/data/clash}
F50_PROC=\${F50_PROC:-/proc}
F50_SYSNET=\${F50_SYSNET:-/sys/class/net}
F50_DATA=\${F50_ROOT%/*}
F50_BOOT=\${F50_BOOT:-/sdcard/ufi_tools_boot.sh}
F50_TASK=\${KANO_TPROXY_TASK:-}
umask 077
f50_limit() {
  f50_seconds=$1; shift
  # Some Android timeout builds accept -k but return zero on child failure.
  f50_probe=0
  timeout -k 2 1 sh -c 'exit 9' >/dev/null 2>&1 || f50_probe=$?
  if [ "$f50_probe" = 9 ]; then
    timeout -k 2 "$f50_seconds" "$@"
  else
    "$@" & f50_child=$!
    (
      # The timer can still have this shell's TERM handler before exec.
      trap 'kill -KILL "$!"; wait "$!"; exit 0' TERM
      sleep "$f50_seconds" & wait "$!" || exit 1
      kill -TERM "$f50_child" || exit 1
      sleep 2 & wait "$!" || exit 1
      kill -KILL "$f50_child"
    ) >/dev/null 2>&1 & f50_guard=$!
    f50_rc=0
    wait "$f50_child" || f50_rc=$?
    kill "$f50_guard" 2>/dev/null || :
    wait "$f50_guard" 2>/dev/null || :
    case "$f50_rc" in 143) return 124 ;; esac
    return "$f50_rc"
  fi
}
${buildF50RedactFunction()}
`; }
function buildF50ProcessHelpers(includeInstallLock = true) { return `f50_stat() {
  F50_STAT_START=; F50_STAT_PARENT=; F50_STAT_STATE=
  { IFS= read -r ps_stat < "$F50_PROC/$1/stat"; } 2>/dev/null || return 1
  ps_stat=\${ps_stat##*) }
  set -f; set -- $ps_stat; set +f
  [ "$#" -ge 20 ] || return 1
  F50_STAT_STATE=$1; F50_STAT_PARENT=$2
  shift 19; F50_STAT_START=$1
  case "$F50_STAT_START:$F50_STAT_PARENT" in *[!0-9:]*) return 1 ;; esac
}
f50_owned_exe() {
  case "$1" in
    "$F50_ROOT"/*|"$F50_ROOT".rollback-*/*|"$F50_ROOT".rollback.*/*|"$F50_ROOT".stage-*/*|"$F50_ROOT".stage.*/*|"$F50_ROOT".before_install.*/*|"$F50_ROOT".before_repair.*/*|"$F50_ROOT".failed_repair.*/*|"$F50_DATA"/kano_tproxy_tools/*|"$F50_DATA"/kano_yq_runtime/*) return 0 ;;
  esac
  return 1
}
f50_scan() {
  # Only candidate comm values incur readlink/tr. Ancestors and read-only probes are excluded.
  [ -r "$F50_PROC" ] && [ -x "$F50_PROC" ] || { echo F50_CLEAN_ERROR=process_table_unreadable; return 1; }
  ps_out=$1; ps_graph="$ps_out.graph"; ps_protected=" 1 $$ "
  ps_parent=$$
  while f50_stat "$ps_parent"; do
    ps_parent=$F50_STAT_PARENT
    case "$ps_parent" in ''|0|1) break ;; esac
    case "$ps_protected" in *" $ps_parent "*) break ;; esac
    ps_protected="$ps_protected$ps_parent "
  done
  : > "$ps_graph" || return 1
  for ps_dir in "$F50_PROC"/[0-9]*; do
    ps_pid=\${ps_dir##*/}; ps_owned=0; ps_kind=child; ps_excluded=0
    { IFS= read -r ps_name < "$ps_dir/comm"; } 2>/dev/null || continue
    f50_stat "$ps_pid" || continue
    case "$ps_protected" in *" $ps_pid "*) ps_excluded=1 ;; esac
    case "$F50_STAT_STATE" in Z|X) ps_excluded=1 ;; esac
    if [ "$ps_excluded" = 0 ]; then
      case "$ps_name" in
        ${F50_MANAGED_COMMS})
          ps_exe=$(readlink "$ps_dir/exe" 2>/dev/null)
          ps_exe=\${ps_exe% (deleted)}
          if f50_owned_exe "$ps_exe"; then
            ps_owned=1; ps_kind=binary
            case "\${ps_exe##*/}" in Clash.Core|mihomo) ps_kind=core ;; esac
          fi
          case "\${ps_exe##*/}" in
            clashctl*|kano-gist-sync|Clash.*|sh|bash|dash|mksh|toybox|busybox|inotifyd)
              ps_args=$(tr '\\000' '\\n' < "$ps_dir/cmdline" 2>/dev/null)
              ps_index=0; ps_script=0; ps_action=
              while IFS= read -r ps_arg; do
                if [ "$ps_kind" = core ]; then case "$ps_arg" in -t|--test) ps_kind=config_test ;; esac; fi
                if [ "$ps_index" = 1 ]; then
                  case "\${ps_exe##*/}" in clashctl*|kano-gist-sync) ps_action=$ps_arg ;; esac
                fi
                [ "$ps_script" = 2 ] && { ps_action=$ps_arg; ps_script=3; }
                case "$ps_arg" in
                  -c) break ;;
                  */Scripts/Clash.Service|*/Scripts/Clash.GistSync|*/Scripts/Clash.Inotify|*/Scripts/Clash.KanoStart|*/Scripts/Clash.PolicyTools|*/Scripts/Clash.MacBypass)
                    if f50_owned_exe "$ps_arg"; then ps_owned=1; ps_kind=service; ps_script=2; fi ;;
                esac
                ps_index=$((ps_index+1))
              done <<EOF_F50_ARGS
$ps_args
EOF_F50_ARGS
              case "$ps_action" in snapshot|status|version|--version|help|--help|profile|job|verify-clean|verify-stopped) ps_owned=0; ps_excluded=1 ;; esac
              ;;
          esac
          if [ "$ps_owned:$ps_excluded" = 0:0 ]; then
            case "\${ps_exe##*/}" in sh|ash|bash|dash|mksh|toybox|busybox|age|curl|wget|unzip|tar|gzip|xz|timeout|cp|mv|rm|awk|sed|tee|dd|base64)
              ps_env=$(tr '\\000' '\\n' < "$ps_dir/environ" 2>/dev/null)
              while IFS= read -r ps_var; do
                case "$ps_var" in KANO_TPROXY_TASK=mm_*)
                  ps_tag=\${ps_var#KANO_TPROXY_TASK=}
                  [ "$ps_tag" = "$F50_TASK" ] || { ps_owned=1; ps_kind=worker; }
                  break ;;
                esac
              done <<EOF_F50_ENV
$ps_env
EOF_F50_ENV
              ;;
            esac
          fi
          ;;
      esac
    fi
    printf '%s %s %s %s %s %s\\n' "$ps_pid" "$F50_STAT_PARENT" "$F50_STAT_START" "$ps_owned" "$ps_excluded" "$ps_kind" >> "$ps_graph"
  done
  awk '{par[$1]=$2; start[$1]=$3; own[$1]=$4; skip[$1]=$5; kind[$1]=$6}
    END{ do {changed=0; for(p in par) if(!skip[p]&&!own[p]&&own[par[p]]&&!skip[par[p]]){own[p]=1;changed=1}}while(changed);
      for(p in par)if(own[p]&&!skip[p])print p,start[p],kind[p] }' "$ps_graph" > "$ps_out"
  ps_rc=$?; rm -f "$ps_graph"; return "$ps_rc"
}
f50_same_process() {
  f50_stat "$1" || return 1
  [ "$F50_STAT_START" = "$2" ] || return 1
  case "$F50_STAT_STATE" in Z|X) return 1 ;; esac
}
${includeInstallLock ? `f50_install_lock_block() {
  f50_install_lock_reason=$1
  printf 'F50_INSTALL_LOCK_REASON=%s\\n' "$1"
  [ -z "$f50_install_lock_pid" ] || printf 'F50_INSTALL_LOCK_PID=%s\\n' "$f50_install_lock_pid"
  return 1
}
f50_install_lock_idle() {
  install_lock="$F50_DATA/clash.install.lock.d"
  f50_install_lock_pid=
  [ -e "$install_lock" ] || [ -L "$install_lock" ] || return 0
  [ -d "$install_lock" ] && [ ! -L "$install_lock" ] || { f50_install_lock_block unsafe_lock_path; return 1; }
  install_pid=; install_start=; install_extra=
  if [ -f "$install_lock/pid" ] && [ ! -L "$install_lock/pid" ]; then read -r install_pid install_start install_extra < "$install_lock/pid"; fi
  case "$install_pid" in ''|0|*[!0-9]*) install_pid=;; *) f50_install_lock_pid="$install_pid";; esac
  if [ -n "$install_pid" ]; then
    [ -z "$install_extra" ] || { f50_install_lock_block invalid_lock_record; return 1; }
    [ -r "$F50_PROC" ] && [ -x "$F50_PROC" ] || { f50_install_lock_block process_table_unreadable; return 1; }
    if [ -d "$F50_PROC/$install_pid" ]; then
      # 旧格式只有 pid，无法判断是否被复用，保守视为进行中。
      [ -n "$install_start" ] || { f50_install_lock_block legacy_lock_record; return 1; }
      if f50_stat "$install_pid" && [ "$F50_STAT_START" = "$install_start" ]; then f50_install_lock_block installer_running; return 1; fi
    fi
  fi
  # 安装器先建锁目录再写 pid；任务仍存活时不能回收这个初始化中的锁。
  if [ -z "$install_pid" ]; then
    for install_task in "\${F50_TASK_DIR:-/dev/kano_tproxy_tasks}"/*; do
      [ -f "$install_task" ] && [ ! -L "$install_task" ] || continue
      case "$install_task" in *.output|*.receipt) continue ;; esac
      read -r install_format install_tag install_request install_worker install_worker_start install_manager install_manager_start install_state install_rc install_extra < "$install_task" || continue
      [ "$install_format" = F50_TASK_V2 ] && [ "$install_state" = running ] || continue
      [ "$install_worker" != "$$" ] || continue
      for install_identity in "$install_worker:$install_worker_start" "$install_manager:$install_manager_start"; do
        install_process=\${install_identity%:*}; install_process_start=\${install_identity#*:}
        case "$install_identity" in *[!0-9:]*|:*|*:) f50_install_lock_block invalid_lock_record; return 1 ;; esac
        if [ -d "$F50_PROC/$install_process" ]; then
          f50_stat "$install_process" || { f50_install_lock_block process_table_unreadable; return 1; }
          if [ "$F50_STAT_START" = "$install_process_start" ]; then
            case "$F50_STAT_STATE" in Z|X) ;; *) f50_install_lock_pid=$install_process; f50_install_lock_block installer_running; return 1 ;; esac
          fi
        fi
      done
    done
  fi
  for install_entry in "$install_lock"/* "$install_lock"/.[!.]* "$install_lock"/..?*; do
    [ -e "$install_entry" ] || [ -L "$install_entry" ] || continue
    [ "$install_entry" = "$install_lock/pid" ] || [ "\${1:-}" = clear ] || { f50_install_lock_block extra_lock_entry; return 1; }
  done
  if [ "\${1:-}" = clear ]; then
    rm -rf "$install_lock" || { f50_install_lock_block lock_not_removable; return 1; }
  else
    rm -f "$install_lock/pid" 2>/dev/null
    rmdir "$install_lock" 2>/dev/null || { f50_install_lock_block lock_not_removable; return 1; }
  fi
  return 0
}
` : ''}f50_stop_recorded() {
  ps_list=$1
  [ -s "$ps_list" ] || { echo PROCESSES_STOPPED; return 0; }
  while read -r ps_pid ps_start ps_kind; do
    f50_same_process "$ps_pid" "$ps_start" && kill -TERM "$ps_pid" 2>/dev/null
  done < "$ps_list"
  sleep 1
  ps_killed=0
  while read -r ps_pid ps_start ps_kind; do
    if f50_same_process "$ps_pid" "$ps_start"; then
      kill -KILL "$ps_pid" 2>/dev/null; ps_killed=1
    fi
  done < "$ps_list"
  [ "$ps_killed" = 0 ] || sleep 1
  ps_remaining=0
  while read -r ps_pid ps_start ps_kind; do
    if f50_same_process "$ps_pid" "$ps_start"; then
      printf 'PROCESS_REMAINS=%s\\n' "$ps_pid"; ps_remaining=1
    fi
  done < "$ps_list"
  [ "$ps_remaining" = 0 ] || return 1
  echo PROCESSES_STOPPED
}
`; }
// @part receipts
  // ===== Basic helpers =====
    let transientShellOperation = null;
  let deviceTaskUncertain = false;
  const f50ShellReply = response => {
    const candidates = [response?.data?.content, response?.data?.result, response?.result, response?.content, response].filter(value => typeof value === 'string');
    const receipt = /^(?:F50_(?:TASK_(?:FINISHED|NOT_STARTED)=|LEASE_(?:ACQUIRED|RELEASED|OWNED)=|FRONTEND_RECORDED=|OPERATION_(?:BUSY|INVALID_OWNER|UNSAFE_PATH|OWNER_CHANGED|RECOVERY_BUSY|RECOVERY_REQUIRED|WORKER_REMAINS)\r?$|RECOVERY_(?:ELIGIBLE|STATE|PARTIAL)=|CLEAN_ERROR=)|RECOVERY_VERIFIED\r?$)/m;
    return { ...(response && typeof response === 'object' ? response : {}),
      success: response?.success !== false && response?.data?.success !== false,
      content: candidates.find(value => receipt.test(value)) || candidates[0] || '' };
  };
  const f50TaskTag = (token) => 'mm_' + String(token.id).replace(/[^A-Za-z0-9_-]/g, '_');
  const f50UnknownCompletion = (op, cause = '') => {
    if (op.recovered) return operationCancelled();
    op.uncertain = true;
    op.token.cancelled = true;
    deviceTaskUncertain = true;
    const error = operationCancelled();
    error.message = '操作失败：无法读取设备执行结果；请检查连接后执行“恢复网络”。';
    error.code = 'device_completion_unknown';
    lastInstallDiagnostic = f50Diagnostic('F50_ERROR=device_completion_unknown\n' + String(cause) + (op.heartbeatError ? '\n' + op.heartbeatError : ''));
    lastInstallDiagnostic.summary = error.message;
    if (op.progress) op.progress.finish(false, error.message);
    syncCriticalOperationStatus();
    createToast(safeTextToHtml(error.message), 'red', 12000);
    return error;
  };
  const f50ReleaseLease = async (op) => {
    clearInterval(op.heartbeat);
    if (op.heartbeatPending) await op.heartbeatPending;
    if (!op.leaseOwned || op.recovered) return;
    // 已释放的租约必须允许后续命令重新获取，否则同一操作内的下一条 shell 会被设备端 owner 校验拒绝。
    const dropped = () => { op.leaseOwned = false; op.leasePromise = null; };
    try {
      if (op.uncertain) {
        await hostRunShellWithRoot.call(globalThis,
          buildF50LeaseFunctions() + '\nf50_frontend_touch ' + shellQuote(f50TaskTag(op.token)) + ' ended', 6000);
        return;
      }
      for (let attempt = 0; attempt < 2; attempt++) {
        const result = await hostRunShellWithRoot.call(globalThis,
          buildF50LeaseFunctions() + '\nf50_lease_release ' + shellQuote(f50TaskTag(op.token)), 6000)
          .then(f50ShellReply)
          .catch(error => ({ success: false, content: error?.message || String(error) }));
        if (result?.success && /^F50_LEASE_RELEASED=1$/m.test(String(result.content || ''))) {
          dropped();
          return;
        }
        const checked = f50ShellReply(await hostRunShellWithRoot.call(globalThis,
          buildF50LeaseFunctions() + '\nf50_lease_status ' + shellQuote(f50TaskTag(op.token)), 6000));
        const state = String(checked?.content || '');
        if (checked?.success && /^(F50_LEASE_RELEASED=1|F50_OPERATION_OWNER_CHANGED)$/m.test(state)) {
          dropped();
          return;
        }
        if (!(checked?.success && /^F50_LEASE_OWNED=1$/m.test(state)) || attempt) {
          throw f50UnknownCompletion(op, result?.content || 'lease_release_unconfirmed');
        }
      }
    } catch (error) {
      if (op.recovered) return;
      deviceTaskUncertain = true;
      op.uncertain = true;
      if (error?.name !== 'OperationCancelled') f50UnknownCompletion(op, error?.message || error);
    }
  };
  const runShellWithRoot = async (script = '', timeout) => {
    if (typeof script !== 'string' || script.includes(String.fromCharCode(0))) {
      return { success: false, content: 'SHELL_INVALID_TEXT: command contains NUL or is not a string' };
    }
    // uncertain 阻塞新操作（而非用户主动中止）：deviceTaskUncertain 时 recovery 要么已恢复、要么确认设备任务仍在运行。
    if (deviceTaskUncertain) {
      const blocked = operationCancelled();
      blocked.message = '操作失败：上次任务结果未确认，设备后台任务可能仍在运行；请稍后重试，仍失败时执行“恢复网络”。';
      throw blocked;
    }
    const critical = activeCriticalOperation;
    if (!critical && !transientShellOperation) {
      transientShellOperation = { token: { id: `${Date.now()}_${createRandomString(10)}` }, requests: 0 };
    }
    const op = critical || transientShellOperation;
    if (op.token.cancelled || op.closing) throw operationCancelled();
    op.requests = (op.requests || 0) + 1;
    if (op.progress) op.progress.request(1);
    try {
      const tag = f50TaskTag(op.token);
      if (!op.leasePromise) {
        op.leasePromise = (async () => {
          let result;
          try {
            result = f50ShellReply(await hostRunShellWithRoot.call(globalThis,
              buildF50LeaseFunctions() + '\nf50_lease_acquire ' + shellQuote(tag) + ' browser', 6000));
          } catch (error) { result = { success: false, content: error?.message || String(error) }; }
          let text = String(result?.content || '');
          if (!(result?.success && /^F50_LEASE_ACQUIRED=1$/m.test(text)) && !/^F50_OPERATION_(BUSY|RECOVERY_BUSY|INVALID_OWNER|UNSAFE_PATH)$/m.test(text)) {
            const checked = await hostRunShellWithRoot.call(globalThis,
              buildF50LeaseFunctions() + '\nf50_lease_status ' + shellQuote(tag), 6000)
              .then(f50ShellReply)
              .catch(error => ({ success: false, content: error?.message || String(error) }));
            const state = String(checked?.content || '');
            if (checked?.success && /^F50_LEASE_OWNED=1$/m.test(state)) { result = { success: true }; text = 'F50_LEASE_ACQUIRED=1'; }
            else if (checked?.success && /^(F50_LEASE_RELEASED=1|F50_OPERATION_OWNER_CHANGED)$/m.test(state)) return { success: false, content: text || state, deviceCompleted: false };
          }
          if (result?.success && /^F50_LEASE_ACQUIRED=1$/m.test(text)) { op.leaseOwned = true;
            op.heartbeat = setInterval(() => {
              if (op.closing || op.uncertain || op.heartbeatPending) return;
              op.heartbeatPending = hostRunShellWithRoot.call(globalThis,
                buildF50LeaseFunctions() + '\nf50_frontend_touch ' + shellQuote(tag) + ' running', 6000)
                .then(f50ShellReply)
                .catch(error => ({ success: false, content: error?.message || String(error) }))
                .then(r => {
                  if (op.recovered) return;
                  op.heartbeatError = r?.success && /^F50_FRONTEND_RECORDED=1$/m.test(String(r?.content || ''))
                    ? '' : String(r?.content || 'frontend_touch_unconfirmed');
                }).finally(() => { op.heartbeatPending = null; });
            }, 20000);
            return true; }
          if (/^F50_OPERATION_(BUSY|RECOVERY_BUSY|INVALID_OWNER|UNSAFE_PATH)$/m.test(text)) return { ...result, success: false, content: text, deviceCompleted: false };
          throw f50UnknownCompletion(op, text);
        })();
      }
      const lease = await op.leasePromise;
      if (lease !== true) return lease;
      if (op.token.cancelled || op.closing) throw operationCancelled();
      const request = tag + '.' + (++taskCommandSequence);
      const base = `if [ -d '${KANO_INSTALL_TOOLBOX_BIN}' ]; then export PATH='${KANO_INSTALL_TOOLBOX_BIN}':"$PATH"; fi\n${op.uninstall ? '' : buildF50GistFence()}\n${script}`;
      const command = `set +e
exec 2>&1
umask 077
${buildF50LeaseFunctions()}
if [ -e "$F50_OPERATION_LOCK/cancelled" ] || [ "$(cat "$F50_OPERATION_LOCK/owner" 2>/dev/null)" != ${shellQuote(tag)} ]; then
  echo F50_TASK_NOT_STARTED=${request}
  exit 1
fi
f50_writer_enter || { echo F50_TASK_NOT_STARTED=${request}; exit 1; }
if [ -e "$F50_OPERATION_LOCK/cancelled" ] || [ "$(cat "$F50_OPERATION_LOCK/owner" 2>/dev/null)" != ${shellQuote(tag)} ]; then
  f50_writer_leave
  echo F50_TASK_NOT_STARTED=${request}
  exit 1
fi
f50_frontend_write ${shellQuote(tag)} running || exit 1
mkdir -p "$F50_TASK_DIR" && chmod 700 "$F50_TASK_DIR" || exit 1
env KANO_TPROXY_TASK=${shellQuote(tag)} sh -c ${shellQuote(base)} > "$F50_TASK_DIR/${request}.output" 2>&1 &
kano_task_pid=$!
kano_task_start=$(awk '{sub(/^.*\\) /, ""); split($0,s," "); print s[20]}' "/proc/$kano_task_pid/stat" 2>/dev/null)
case "$kano_task_start" in ''|*[!0-9]*) kano_task_start=0;; esac
kano_manager_start=$writer_start
printf 'F50_TASK_V2 %s %s %s %s %s %s running 0\\n' ${shellQuote(tag)} ${shellQuote(request)} "$kano_task_pid" "$kano_task_start" "$$" "$kano_manager_start" > "$F50_TASK_DIR/${request}" || { wait "$kano_task_pid"; exit 1; }
f50_writer_leave || { wait "$kano_task_pid"; exit 1; }
wait "$kano_task_pid"
kano_task_rc=$?
f50_writer_enter || exit 1
{ printf 'F50_TASK_V2 %s %s %s %s %s %s finished %s\\n' ${shellQuote(tag)} ${shellQuote(request)} "$kano_task_pid" "$kano_task_start" "$$" "$kano_manager_start" "$kano_task_rc" &&
  cat "$F50_TASK_DIR/${request}.output"; } > "$F50_TASK_DIR/${request}.receipt" &&
  mv -f "$F50_TASK_DIR/${request}.receipt" "$F50_TASK_DIR/${request}" || exit 1
rm -f "$F50_TASK_DIR/${request}.output" || exit 1
sed '1d' "$F50_TASK_DIR/${request}" || exit 1
f50_writer_leave || exit 1
printf '\\nF50_TASK_FINISHED=${request}:%s\\n' "$kano_task_rc"
exit "$kano_task_rc"`;
      let result;
      try { result = f50ShellReply(await hostRunShellWithRoot.call(globalThis, command, timeout)); }
      catch (error) { result = { success: false, content: error?.message || String(error) }; }
      let text = String(result?.content || '');
      if (text.trim() === 'F50_TASK_NOT_STARTED=' + request) {
        op.token.cancelled = true;
        throw operationCancelled();
      }
      const receiptPattern = new RegExp('(?:^|\\n)F50_TASK_FINISHED=(' + request.replace(/\./g, '\\.') + '):([0-9]+)[ \\t]*(?=\\r?\\n|$)');
      let tail = text.match(receiptPattern);
      if ((!tail || tail[1] !== request) && !op.token.cancelled) {
        const checked = await hostRunShellWithRoot.call(globalThis,
          buildF50LeaseFunctions() + '\nf50_task_result ' + shellQuote(tag) + ' ' + shellQuote(request), 6000)
          .then(f50ShellReply)
          .catch(error => ({ success: false, content: error?.message || String(error) }));
        const receiptText = String(checked?.content || '');
        const receiptTail = receiptText.match(receiptPattern);
        if (receiptTail?.[1] === request) { result = checked; text = receiptText; tail = receiptTail; }
      }
      if (!tail || tail[1] !== request) throw f50UnknownCompletion(op, text);
      if (op.token.cancelled) throw operationCancelled();
      op.heartbeatError = '';
      syncCriticalOperationStatus();
      return { ...result, success: Number(tail[2]) === 0,
        content: text.slice(0, tail.index), deviceCompleted: true, deviceExitCode: Number(tail[2]) };
    } finally {
      op.requests--;
      if (op.progress) op.progress.request(-1);
      if (!op.requests) {
        if (op.drained) { op.drained(); op.drained = null; }
        if (!critical) {
          op.closing = true;
          const alreadyUncertain = op.uncertain;
          await f50ReleaseLease(op);
          if (transientShellOperation === op) transientShellOperation = null;
          if (!alreadyUncertain && op.uncertain) throw operationCancelled();
        }
      }
    }
  };
  // 只读查询失败只降级对应项，不进入写任务回执检查或封锁后续操作。
  const probeShell = async (script = '', timeout) => {
    const command = `if [ -d '${KANO_INSTALL_TOOLBOX_BIN}' ]; then export PATH='${KANO_INSTALL_TOOLBOX_BIN}':"$PATH"; fi\n${script}`;
    const result = f50ShellReply(await hostRunShellWithRoot.call(globalThis, command, timeout));
    if (!result.success) throw new Error(result.content || '无法读取设备状态；请重试');
    return result;
  };



  const shellQuote = (value) =>
    "'" + String(value).replace(/'/g, "'\\''") + "'";
