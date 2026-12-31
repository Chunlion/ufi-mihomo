// @part start
const rotateClashLogCmd = () => `if [ -f '/data/clash/Proxy/Clash.log' ]; then
  kano_log_size=$(wc -c < '/data/clash/Proxy/Clash.log' 2>/dev/null || echo 0)
  case "$kano_log_size" in ''|*[!0-9]*) ;; *) [ "$kano_log_size" -gt 5242880 ] && mv -f '/data/clash/Proxy/Clash.log' '/data/clash/Proxy/Clash.log.1' 2>/dev/null || true ;; esac
fi
`;
const dataSpaceGuardCmd = (onLow = 'exit 1') => `kano_data_avail_kb=$(df -k /data 2>/dev/null | awk 'NR==2 {print $4}')
case "$kano_data_avail_kb" in ''|*[!0-9]*) ;; *) [ "$kano_data_avail_kb" -ge 51200 ] || { ${onLow}; } ;; esac
`;
function buildF50StartScript(action) {
  if (!['start', 'restart'].includes(action)) throw new Error('invalid_start_action');
  return rotateClashLogCmd() + buildF50MaintenanceFunctions('start') + '\nf50_start_service ' + shellQuote(action) + ' 85\n';
}
// @part maintenance
async function f50Command(action, timeout = 60000, args = []) {
  if (!(await ensureCompatBackend())) return { success: false, content: 'F50_BACKEND_REQUIRED' };
  if (/^(?:stop|recover|restart)$/.test(action) && !(await ensureOriginalSubscriptionService())) {
    return { success: false, content: 'F50_ERROR=tun_rule_cleanup_patch_failed' };
  }
  return runShellWithRoot('sh ' + [CLASH_SERVICE, action, ...args].map(shellQuote).join(' '), timeout);
}
let f50PackageInput = null;
function buildF50ZashboardValidationFunction() { return `
f50_validate_zashboard() {
  ui_dir=$1
  [ -s "$ui_dir/index.html" ] || { echo F50_PANEL_CODE=missing_index; return 1; }
  grep -Eiq '<title>[[:space:]]*zashboard[[:space:]]*</title>' "$ui_dir/index.html" || { echo F50_PANEL_CODE=wrong_identity; return 1; }
  scripts=$(tr "\\047" '"' < "$ui_dir/index.html" | grep -Eo '<script[^>]*src="[^"]+"' | sed 's/.*src="//;s/"$//')
  [ -n "$scripts" ] || { echo F50_PANEL_CODE=missing_main_asset; return 1; }
  for asset in $scripts; do
    case "$asset" in https://*|http://*) continue ;; esac
    asset=\${asset%%[?#]*}; asset=\${asset#./}; asset=\${asset#/}
    [ -s "$ui_dir/$asset" ] || { echo F50_PANEL_CODE=missing_main_asset; return 1; }
  done
  echo F50_PANEL_VALIDATED=1
}
`; }
function buildF50MaintenanceFunctions(operation = 'all', stagedPatch) {
  const base = buildF50ShellBase;
  const core = [base, () => buildF50ProcessHelpers(operation !== 'install'), buildF50NetworkHelpers];
  const compat = () => buildF50NetworkCompatHelpers(operation === 'all');
  const start = () => buildF50StartHelpers(stagedPatch);
  const inspect = [...core, buildF50InspectHelpers];
  const cleanup = [...inspect, buildF50CleanupHelpers];
  const artifacts = [...core, buildF50ArtifactHelpers];
  const sections = {
    inspect, cleanup,
    start: [base, buildF50PanelHelpers, compat, start],
    install: [...cleanup, buildF50PanelHelpers, compat, start, buildF50InstallHelpers],
    final: [...artifacts, buildF50FinalProbeHelpers],
    remove: [...artifacts, buildF50RemovalHelpers],
    all: [...core, compat, buildF50InspectHelpers, buildF50CleanupHelpers, buildF50ArtifactHelpers,
      buildF50InstallHelpers, buildF50RemovalHelpers, buildF50FinalProbeHelpers, buildF50PanelHelpers, start],
  }[operation];
  if (!Array.isArray(sections)) throw new Error('invalid_maintenance_operation');
  return sections.map((build) => {
    const script = build();
    // 安装命令经过多层 shell 引用。只压缩固定脚本段，保留 Service 迁移匹配的原文。
    return operation === 'install' && build !== start
      ? script.replace(/^ +/gm, '').replace(/^# [^\n]*\n/gm, '') : script;
  }).join('\n');
}
// @part package
// @f50-section:start inspect_helpers
function buildF50InspectHelpers() { return `f50_inspect() {
  f50_scan "$F50_WORK/pids" || return 1
  f50_network_snapshot "$F50_WORK/net" || return 1
  F50_OLD_INSTALL=0; F50_OLD_BOOT=0; F50_OLD_RUNNING=0; F50_OLD_FOUND=0
  for inspect_file in Proxy/Clash.Core Scripts/Clash.Service Scripts/clashctl_arm64 Scripts/clashctl_armv7; do
    [ ! -s "$F50_ROOT/$inspect_file" ] || F50_OLD_INSTALL=1
  done
  while read -r inspect_pid inspect_start inspect_kind; do [ "$inspect_kind" != core ] || F50_OLD_RUNNING=1; done < "$F50_WORK/pids"
  if [ -f "$F50_BOOT" ] && awk '${F50_BOOT_MARK_AWK}' "$F50_BOOT"; then F50_OLD_BOOT=1; fi
  if [ "$F50_OLD_INSTALL:$F50_OLD_BOOT" != 0:0 ] || [ -s "$F50_WORK/pids" ] || [ -s "$F50_WORK/net/plan" ]; then F50_OLD_FOUND=1; fi
  printf 'F50_OLD_FOUND=%s\\nF50_OLD_INSTALL=%s\\nF50_OLD_RUNNING=%s\\nF50_OLD_BOOT=%s\\n' "$F50_OLD_FOUND" "$F50_OLD_INSTALL" "$F50_OLD_RUNNING" "$F50_OLD_BOOT"
  echo F50_INSPECT_OK=1
}
`; }
function buildF50CleanupHelpers() { return `f50_clean_environment() {
  clean_recover=missing; clean_detail=
  # Never invoke a missing installation on a clean device: recover itself creates Policy/.
  if [ "\${F50_SKIP_NATIVE_RECOVERY:-0}" != 1 ] && [ -s "$F50_ROOT/Scripts/Clash.Service" ]; then
    clean_detail=$(CLASH_ROOT="$F50_ROOT" f50_limit 35 sh "$F50_ROOT/Scripts/Clash.Service" recover 2>&1); clean_rc=$?
    if [ "$clean_rc" = 0 ]; then clean_recover=ok; else clean_recover=failed; fi
    printf 'F50_RECOVER_RC=%s\\n' "$clean_rc"
    [ "$clean_recover" = ok ] || printf '%s\\n' "$clean_detail" | f50_redact
  fi
  f50_scan "$F50_WORK/pids" || return 1
  # Native recovery failed or left evidence: only the captured candidates/rules are touched.
  if [ -s "$F50_WORK/pids" ]; then
    if [ -s "$F50_ROOT/Scripts/Clash.Service" ] || [ -s "$F50_ROOT/Proxy/Clash.Core" ]; then
      mkdir -p "$F50_ROOT/Policy" && printf '%s\\n' 'maintenance' > "$F50_ROOT/Policy/stopped" || { echo F50_CLEAN_ERROR=stop_latch_failed; return 1; }
    fi
    f50_stop_recorded "$F50_WORK/pids" || return 1
  fi
  f50_scan "$F50_WORK/after.pids" || return 1
  [ ! -s "$F50_WORK/after.pids" ] || { echo F50_CLEAN_ERROR=process_respawned; return 1; }
  # Service 缺失或恢复失败时，进程停止后用原生控制器恢复 journal。
  if [ "\${F50_SKIP_NATIVE_RECOVERY:-0}" != 1 ] && [ "$clean_recover" != ok ]; then
    for clean_journal in ${F50_PROTECTED_JOURNALS}; do
      [ -s "$F50_ROOT/Policy/$clean_journal" ] || continue
      case "$(getprop ro.product.cpu.abi 2>/dev/null) $(uname -m 2>/dev/null)" in
        *arm64*|*aarch64*|*armv8*) clean_binary="$F50_ROOT/Scripts/clashctl_arm64" ;;
        *armeabi*|*armv7*) clean_binary="$F50_ROOT/Scripts/clashctl_armv7" ;;
        *) clean_binary="$F50_ROOT/Scripts/clashctl" ;;
      esac
      [ -x "$clean_binary" ] || break
      clean_native=$(PATH="/system/bin:/system/xbin:/vendor/bin:/data/kano_tproxy_tools/bin:$PATH" CLASH_ROOT="$F50_ROOT" f50_limit 35 "$clean_binary" recover 2>&1); clean_native_rc=$?
      printf 'F50_NATIVE_RECOVERY_RC=%s\\n' "$clean_native_rc"
      printf '%s\\n' "$clean_native" | f50_redact
      break
    done
  fi
  f50_network_snapshot "$F50_WORK/net" || return 1
  if [ -s "$F50_WORK/net/plan" ]; then
    clean_plan_rc=0
    f50_execute_plan "$F50_WORK/net/plan" || clean_plan_rc=$?
    f50_network_snapshot "$F50_WORK/check" || return 1
    [ ! -s "$F50_WORK/check/plan" ] || { echo F50_CLEAN_ERROR=network_rules_remain; return 1; }
    [ "$clean_plan_rc" = 0 ] || echo F50_CLEAN_WARNING=delete_error_final_network_clean
  fi
  echo F50_NETWORK_RELEASED=1
  # A failed native recovery may include journal/sysctl restoration beyond the firewall.
  for clean_journal in ${F50_PROTECTED_JOURNALS}; do
      if [ -s "$F50_ROOT/Policy/$clean_journal" ]; then echo F50_CLEAN_ERROR=journal_restore_incomplete; return 1; fi
  done
  [ "$clean_recover" != failed ] || echo F50_CLEAN_WARNING=native_recovery_failed_fallback_verified
  echo F50_CLEAN_OK=1
}
`; }
function buildF50ArtifactHelpers() { return `f50_artifact_paths() {
  # Bounded plugin paths only. Never enumerate or remove the shared UFI uploads folder.
  for artifact in \\
    "$F50_ROOT" "$F50_ROOT".rollback-* "$F50_ROOT".rollback.* \\
    "$F50_ROOT".stage-* "$F50_ROOT".stage.* "$F50_ROOT".before_install.* \\
    "$F50_ROOT".before_repair.* "$F50_ROOT".failed_repair.* \\
    "$F50_DATA"/.f50-check.* "$F50_DATA"/.f50-clean.* "$F50_DATA"/.f50-delete.* \\
    "$F50_DATA"/.f50-verify.* "$F50_DATA"/.f50-install.* \\
    "$F50_DATA"/clash.install.lock "$F50_DATA"/clash.install.lock.d \\
    "$F50_DATA"/kano_tproxy_tools "$F50_DATA"/kano_yq_runtime /dev/kano_gist_sync \\
    "$F50_DATA"/kano_clash.zip "$F50_DATA"/kano_clash.zip.new.* "$F50_DATA"/kano_clash.source \\
    "$F50_DATA"/kano_mihomo_latest.dlog "$F50_DATA"/kano_mihomo_latest.dlog.verify \\
    "$F50_DATA"/kano_subscription_config.raw "$F50_DATA"/kano_subscription_config.yaml \\
    "$F50_DATA"/kano_subscription_mode_check.out "$F50_DATA"/kano_template_write_check.out \\
    "$F50_DATA"/kano_template_flow_debug.out "$F50_DATA"/kano_policy_boot.log \\
    "$F50_DATA"/kano_policy_boot.previous.log "$F50_DATA"/kano_clash_config_test.log \\
    "$F50_DATA"/kano_clash_start.log "$F50_DATA"/kano_clash_repair_zip_test.out \\
    "$F50_DATA"/kano_clash_repair_unzip.out "$F50_DATA"/kano_clash_repair_config.err \\
    "$F50_DATA"/kano_yq_expression_smoke.err "$F50_DATA"/kano_yq_repair.zip \\
    "$F50_DATA"/kano_yq_repair.zip.new.* "$F50_DATA"/kano_template_node_check.err \\
    "$F50_DATA"/kano_template_upload_check.err "$F50_DATA"/kano_clash_zip_test.out \\
    "$F50_DATA"/kano_clash_unzip.out "$F50_DATA"/kano_policy_script_check.out \\
    "$F50_DATA"/kano_config_package_archive_test.out "$F50_DATA"/kano_config_package_archive_list.out \\
    "$F50_DATA"/kano_config_package_yaml_test.out "$F50_DATA"/kano_runtime_landed_check.err \\
    "$F50_DATA"/kano_yaml_after_override.yaml "$F50_DATA"/kano_ui_rules_patch.yaml \\
    "$F50_DATA"/mm_uninstall_backup.err "$F50_DATA"/kano_mihomo_api_*.out \\
    "$F50_DATA"/kano_mihomo_api_*.err "$F50_DATA"/kano_ui_rules_*.txt \\
    "$F50_DATA"/kano_helper_bundled_* "$F50_DATA"/kano_helper_gitee_* \\
    "$F50_DATA"/kano_clash_install.* "$F50_DATA"/kano_clash_repair.* \\
    "$F50_DATA"/kano_clash_user_backup.* "$F50_DATA"/kano_policy_save.* \\
    "$F50_DATA"/kano_sub_persist.* "$F50_DATA"/kano_template_upload_* \\
    "$F50_DATA"/kano_subscription_save_* "$F50_DATA"/kano_network_save_* "$F50_DATA"/kano_subscription_urls_before_template_* \\
    "$F50_DATA"/kano_config_package_[0-9]* "$F50_DATA"/kano_config_package_restore_* "$F50_DATA"/kano_compat_*.json \\
    "$F50_DATA"/kano_compat_bootstrap_* "$F50_DATA"/kano_install_unzip.log \\
    "$F50_DATA"/kano_uninstall_recover.log "$F50_DATA"/kano_uninstall_boot.log \\
    "$F50_DATA"/kano_uninstall_artifacts.log "$F50_DATA"/f50_boot_fix/clash_boot.sh; do
    [ "$artifact" != "$F50_WORK" ] || continue
    if [ -e "$artifact" ] || [ -L "$artifact" ]; then printf '%s\\n' "$artifact"; fi
  done
}
`; }
function buildF50InstallHelpers() { return `f50_root_has_data() {
  [ -d "$F50_ROOT" ] || return 1
  # A latch left by an old uninstaller is not an installation worth backing up.
  find "$F50_ROOT" \\( -type f -o -type l \\) ! -path "$F50_ROOT/Policy/stopped" -print 2>/dev/null | grep -q .
}
`; }
function buildF50RemovalHelpers() { return `f50_runtime_guard() {
  f50_install_lock_idle || { echo F50_DELETE_BLOCKED=installation_active_or_invalid; return 1; }
  for guard_journal in ${F50_PROTECTED_JOURNALS}; do
    [ ! -s "$F50_ROOT/Policy/$guard_journal" ] || { echo F50_DELETE_BLOCKED=unresolved_journal; return 1; }
  done
  f50_scan "$F50_WORK/guard.pids" || return 1
  f50_network_snapshot "$F50_WORK/guard.net" || return 1
  if [ -s "$F50_WORK/guard.pids" ]; then echo F50_DELETE_BLOCKED=owned_process_alive; return 1; fi
  if [ -s "$F50_WORK/guard.net/plan" ]; then echo F50_DELETE_BLOCKED=owned_network_active; return 1; fi
}
f50_remove_artifacts() {
  # Uninstall discards configuration backups only after the runtime guard has passed.
  delete_failed=0
  f50_artifact_paths > "$F50_WORK/artifacts" || return 1
  while IFS= read -r artifact; do
    rm -rf "$artifact" 2>/dev/null
    if [ -e "$artifact" ] || [ -L "$artifact" ]; then
      printf 'F50_ARTIFACT_DELETE_FAILED=%s\\n' "$artifact"; delete_failed=1
    fi
  done < "$F50_WORK/artifacts"
  [ "$delete_failed" = 0 ]
}
`; }
function buildF50FinalProbeHelpers() { return `f50_final_probe() {
  F50_FINAL_REMAINS=0; F50_FINAL_UNKNOWN=0
  if f50_scan "$F50_WORK/final.pids"; then
    while read -r final_pid final_start final_kind; do
      printf 'F50_REMAINS=process:%s:%s\\n' "$final_pid" "$final_kind"; F50_FINAL_REMAINS=1
    done < "$F50_WORK/final.pids"
  else
    echo F50_CHECK_UNKNOWN=processes; F50_FINAL_UNKNOWN=1
  fi
  if f50_network_snapshot "$F50_WORK/final.net"; then
    for final_family in iptables ip6tables ip4 ip6; do
      if [ -s "$F50_WORK/final.net/$final_family.plan" ]; then
        printf 'F50_REMAINS=network:%s\\n' "$final_family"; F50_FINAL_REMAINS=1
      fi
    done
    if awk '$2 ~ /^KanoTun(:|@)/{f=1} END{exit !f}' "$F50_WORK/final.net/links"; then
      echo F50_REMAINS=interface:KanoTun; F50_FINAL_REMAINS=1
    fi
  else
    echo F50_CHECK_UNKNOWN=network; F50_FINAL_UNKNOWN=1
  fi
  if [ ! -r "$F50_DATA" ] || [ ! -x "$F50_DATA" ]; then
    echo F50_CHECK_UNKNOWN=data_directory; F50_FINAL_UNKNOWN=1
  else
    f50_artifact_paths > "$F50_WORK/final.artifacts"
    while IFS= read -r artifact; do
      printf 'F50_REMAINS=path:%s\\n' "$artifact"; F50_FINAL_REMAINS=1
    done < "$F50_WORK/final.artifacts"
  fi
  if [ -f "$F50_BOOT" ]; then
    if [ ! -r "$F50_BOOT" ]; then echo F50_CHECK_UNKNOWN=boot_file; F50_FINAL_UNKNOWN=1
    elif awk '${F50_BOOT_MARK_AWK}' "$F50_BOOT"; then
      printf 'F50_REMAINS=autostart:%s\\n' "$F50_BOOT"; F50_FINAL_REMAINS=1
    fi
  fi
}
`; }
function buildF50PanelHelpers() { return `${buildF50ZashboardValidationFunction()}${buildF50CurlLocator()}
f50_verify_zashboard_endpoint() {
  panel_probe=$(f50_validate_zashboard "$F50_ROOT/Proxy/${F50_PANEL_DIR_REL}" 2>&1)
  panel_rc=$?
  printf '%s\n' "$panel_probe"
  if [ "$panel_rc" != 0 ]; then
    echo F50_ERROR=panel_disk_identity_mismatch
    return 1
  fi
  panel_tmp="$F50_DATA/kano_f50_panel_probe.$$"
  f50_find_curl || { echo F50_ERROR=panel_probe_curl_missing; return 1; }
  panel_curl=$F50_CURL_BIN
  panel_status=$("$panel_curl" -fsS --noproxy '*' --connect-timeout 3 --max-time 6 \
    -o "$panel_tmp" -w '%{http_code}' "http://127.0.0.1:${F50_PORTS.controller}/ui/?_f50=$$" 2>/dev/null)
  panel_rc=$?
  if [ "$panel_rc" != 0 ] || [ "$panel_status" != 200 ]; then
    rm -f "$panel_tmp" 2>/dev/null || true
    echo "F50_ERROR=panel_http_status_\${panel_status:-unavailable}"
    return 1
  fi
  if grep -Eiq '<title>[[:space:]]*metacubexd[[:space:]]*</title>' "$panel_tmp" 2>/dev/null \
      || ! grep -Eiq '<title>[[:space:]]*zashboard[[:space:]]*</title>' "$panel_tmp" 2>/dev/null; then
    rm -f "$panel_tmp" 2>/dev/null || true
    echo F50_ERROR=panel_http_identity_mismatch
    return 1
  fi
  rm -f "$panel_tmp" 2>/dev/null || true
  echo F50_PANEL_HTTP_STATUS=200
  return 0
}
f50_fill_secret() (
  value=$(f50_limit 5 "$2" e -r '.secret // ""' "$1" 2>/dev/null) || return 2
  case "$value" in *[![:space:]]*) return 0 ;; esac
  export F50_FIXED_SECRET=${shellQuote(F50_DEFAULT_SECRET)}
  f50_update_yaml "$1" "$2" '.secret = strenv(F50_FIXED_SECRET)' 5
)
f50_ensure_live_secret() {
  live_cfg="$F50_ROOT/Proxy/config.yaml"
  live_yq="$F50_ROOT/Tools/yq_linux_arm64"
  [ -s "$live_cfg" ] && [ -x "$live_yq" ] || return 0
  f50_fill_secret "$live_cfg" "$live_yq"
}
f50_update_yaml() {
  update_cfg=$1; update_yq=$2; update_expr=$3; update_budget=$4
  update_tmp="$update_cfg.kano_update.$$"
  if ! f50_limit "$update_budget" "$update_yq" e "$update_expr" "$update_cfg" > "$update_tmp" \
      || ! chmod 600 "$update_tmp" || ! mv -f "$update_tmp" "$update_cfg"; then
    rm -f "$update_tmp" 2>/dev/null || true
    return 1
  fi
}
f50_update_panel_config() (
  panel_cfg="$1/Proxy/config.yaml"
  panel_yq="$1/Tools/yq_linux_arm64"
  [ -s "$panel_cfg" ] && [ -x "$panel_yq" ] || return 1
  export F50_CONFIG_SOURCE=$(sed -n 's/^KANO_CONFIG_SOURCE=//p' "$1/Tools/config_source.conf" 2>/dev/null | head -n 1)
  export F50_PANEL_DIR=${shellQuote(F50_PANEL_DIR_REL)}
  export F50_PANEL_URL=${shellQuote(F50_ZASHBOARD_UI_URL)}
  panel_check=${shellQuote(buildF50PanelConfigCheck())}
  if ! f50_limit 5 "$panel_yq" e -e "$panel_check" "$panel_cfg" >/dev/null 2>&1; then
    f50_update_yaml "$panel_cfg" "$panel_yq" '."external-ui" = (."external-ui" // strenv(F50_PANEL_DIR)) | ."external-ui-url" = (."external-ui-url" // strenv(F50_PANEL_URL)) | del(."external-ui-name") | (select(strenv(F50_CONFIG_SOURCE) == "subscription_original"), (select(strenv(F50_CONFIG_SOURCE) != "subscription_original") | (select(has("unified-delay")), (select(has("unified-delay") | not) | ."unified-delay" = true))))' 8
  fi
)
f50_ensure_live_panel_config() {
  f50_update_panel_config "$F50_ROOT" || return 1
  chmod 600 "$F50_ROOT/Proxy/config.yaml" 2>/dev/null || true
}
`; }
function buildF50StartHelpers() { return `f50_resume_schedulers() {
resume_schedule=0
for schedule_file in "$F50_ROOT/Tools/gist-sync/settings.conf" "$F50_ROOT/Tools/subscription-settings.json"; do
  [ -s "$schedule_file" ] || continue
  if "$F50_ROOT/Tools/yq_linux_arm64" e -p=json -e '.auto == true' "$schedule_file" >/dev/null 2>&1; then resume_schedule=1; break; fi
done
if [ -x "$F50_ROOT/Tools/kano-gist-sync" ] && [ "$resume_schedule" = 1 ]; then
  CLASH_ROOT="$F50_ROOT" f50_limit 8 "$F50_ROOT/Tools/kano-gist-sync" start-daemon >/dev/null 2>&1 || echo F50_WARNING=scheduler_resume_failed
fi
}
f50_patch_service() {
  ${arguments[0] ? 'sh "$F50_WORK/service.patch" "$1"' : buildF50OriginalServicePatchScript('"$1"')}
}
f50_start_service() {
  service_output=$(
  start_action=$1; start_budget=$2
  case "$start_action" in start|restart) ;; *) echo F50_ERROR=invalid_start_action; return 2 ;; esac
  if ! f50_patch_service "$F50_ROOT/Scripts/Clash.Service"; then
    echo F50_ERROR=service_patch_failed
    echo F50_START_CODE=service_patch_failed
    echo F50_START_OK=0
    return 1
  fi
  if ! f50_ensure_live_secret; then
    F50_START_RC=1; F50_START_DETAIL=F50_ERROR=secret_ensure_failed
    F50_START_CODE=secret_ensure_failed; F50_START_OK=0
    printf '%s\n' "$F50_START_DETAIL"
    printf 'START_SERVICE_RC=%s\nF50_START_CODE=%s\nF50_START_OK=%s\n' "$F50_START_RC" "$F50_START_CODE" "$F50_START_OK"
    return 1
  fi
  if ! f50_ensure_live_panel_config; then
    F50_START_RC=1; F50_START_DETAIL=F50_ERROR=panel_config_write_failed
    F50_START_CODE=panel_config_write_failed; F50_START_OK=0
    printf '%s\n' "$F50_START_DETAIL"
    printf 'START_SERVICE_RC=%s\nF50_START_CODE=%s\nF50_START_OK=%s\n' "$F50_START_RC" "$F50_START_CODE" "$F50_START_OK"
    return 1
  fi
  f50_disable_unsupported_ipv6_dns_hijack || return 1
  f50_drop_detached_tun_rules "$start_action" || return 1
  start_raw=$(F50_SERVICE_CAPTURED=1 CLASH_ROOT="$F50_ROOT" f50_limit "$start_budget" sh "$F50_ROOT/Scripts/Clash.Service" "$start_action" 2>&1)
  F50_START_RC=$?
  F50_START_DETAIL=$(printf '%s\\n' "$start_raw" | f50_redact)
  start_cause=$(printf '%s\\n' "$F50_START_DETAIL" | awk '/^F50_ERROR=/{sub(/^F50_ERROR=/,"");print;exit}')
  if [ "$F50_START_RC" = 0 ] && printf '%s\\n' "$F50_START_DETAIL" | grep -q '^START_STATE=started_verified_process$'; then
    case "$start_cause" in
      provider\\ *:\\ node\\ validation\\ failed:*) start_cause=;;
    esac
  fi
  F50_START_CODE=service_failed; F50_START_OK=0
  case "$start_cause" in
    *'subscription URL must be HTTPS without userinfo'*|*'subscription URL must use HTTP(S), no userinfo'*|*'empty provider URL'*) F50_START_CODE=invalid_subscription ;;
    panel_config_reload_failed:*|curl_executable_unavailable) F50_START_CODE=service_finalize_failed ;;
    *original_config_invalid*|*CONFIG_TEST_FAILED*|*'configuration is not a YAML mapping'*|*'yq parse failed'*|*'rules must be a list'*) F50_START_CODE=invalid_config ;;
    *iptables*|*ip6tables*|*policy*|*route*|*downstream*|*network_apply*|*tun*|*TUN*|*listener*) F50_START_CODE=network_apply_failed ;;
    *'network is unreachable'*) F50_START_CODE=service_failed ;;
    *network*) F50_START_CODE=network_apply_failed ;;
    *) case "$F50_START_RC" in 124|137) F50_START_CODE=start_timeout ;; esac ;;
  esac
  if [ "$F50_START_RC" = 0 ] && [ -z "$start_cause" ]; then
    case "$F50_START_DETAIL" in
      *START_STATE=started_verified_process*) F50_START_OK=1; F50_START_CODE=started ;;
      *) F50_START_CODE=activation_unverified ;;
    esac
  fi
  case "$F50_START_DETAIL" in *START_STATE=started_verified_process*)
    echo F50_HEALTH_CORE=controller_confirmed
    [ "$F50_START_CODE" != service_finalize_failed ] || { echo F50_HEALTH_API=unverified; echo F50_HEALTH_PANEL_RELOAD=failed; echo F50_SERVICE_FINALIZED=0; }
    ;; esac
  if [ "$F50_START_OK" = 1 ]; then
    f50_resume_schedulers
    echo F50_SERVICE_FINALIZED=1
    panel_check_output=$(f50_verify_zashboard_endpoint 2>&1); panel_check_rc=$?
    if [ "$panel_check_rc" = 0 ]; then
      printf '%s\\n' "$panel_check_output"
      echo F50_HEALTH_PANEL=ok
    else
      printf '%s\\n' "$panel_check_output" | sed 's/^F50_ERROR=/F50_WARNING=/'
      echo F50_HEALTH_PANEL=failed
    fi
    echo F50_HEALTH_TAKEOVER=controller_reported
    echo F50_HEALTH_API=unverified
    echo F50_HEALTH_PROVIDERS=unverified
    echo F50_HEALTH_CONNECTIVITY=unverified
  fi
  printf '%s\\n' "$F50_START_DETAIL"
  printf 'START_SERVICE_RC=%s\\nF50_START_CODE=%s\\nF50_START_OK=%s\\n' "$F50_START_RC" "$F50_START_CODE" "$F50_START_OK"
  [ "$F50_START_OK" = 1 ]
  )
  service_output_rc=$?
  service_output=$(printf '%s\\n' "$service_output" | f50_redact)
  service_status=$(printf '%s\\n' "$service_output" | awk -v rc="$service_output_rc" '
    BEGIN {code="service_failed";ok=0}
    /^F50_START_CODE=[A-Za-z0-9_]+$/ {code=substr($0,16)}
    /^F50_START_OK=[01]$/ {ok=substr($0,14)}
    /^START_SERVICE_RC=[0-9]+$/ {rc=substr($0,18)}
    END {printf "%s:%s:%s\\n",code,ok,rc}')
  IFS=: read -r F50_START_CODE F50_START_OK F50_START_RC <<EOF_F50_START_STATUS
$service_status
EOF_F50_START_STATUS
  START_SERVICE_RC=$F50_START_RC
  F50_START_DETAIL=$service_output
  (umask 077; printf '%s\\n' "$service_output" > "$F50_DATA/kano_clash_start.log" && chmod 600 "$F50_DATA/kano_clash_start.log") || echo F50_START_LOG_WRITE_FAILED=1
  printf '%s\\n' "$service_output"
  return "$service_output_rc"
}
`; }
function buildF50InspectScript() {
  // Stage the static Service patch once, keeping both root requests within the transport budget.
  const stage = arguments[0] ? ` || exit 1
patch=$(mktemp "$F50_DATA/.f50-check.XXXXXX") || exit 1
cat > "$patch" <<'F50_SERVICE_PATCH_EOF' || exit 1
${buildF50OriginalServicePatchScript('"$1"')}
F50_SERVICE_PATCH_EOF
sh -n "$patch" || { rm -f "$patch"; exit 1; }
echo "F50_PATCH=$patch:$(sha256sum "$patch" | awk '{print $1}')"` : '';
  return buildF50MaintenanceFunctions('inspect') + `
F50_WORK=$(mktemp -d "$F50_DATA/.f50-check.XXXXXX") || exit 1
trap 'rm -rf "$F50_WORK"' EXIT
f50_inspect${stage}
`;
}
// Preflight counts unpacked files and copied data. The old tree is moved on the
// same filesystem. Reject symlinks in staging before probing any component.
function buildF50InstallScript(uploaded) {
  const replacedProxyEntries = 'Clash.Core|GeoIP.dat|GeoSite.dat|WebUI|Clash.log|.git';
  const preservedSettings = 'Tools/gist-sync Tools/subscription-settings.json Tools/subscription-state.json Tools/template.yaml Tools/template.base.yaml Tools/override.js Tools/rule_override.json Tools/rule_override_applied.json Tools/sub_rule_mode.conf Tools/sub_user_agent.conf Tools/device_notes.json Tools/config_source.conf Policy/options.conf Policy/device_bypass.txt Policy/ipv6_bypass_suffixes.txt Policy/ipv6_snat_mappings.txt Policy/direct_domain.list Policy/direct_ip.list Policy/proxy_domain.list Policy/reject_domain.list';
  const staged = arguments.length > 1;
  const patch = staged && /^F50_PATCH=(\/data\/\.f50-check\.[a-zA-Z0-9]{6,12}):([a-f0-9]{64})\r?$/m.exec(arguments[1]);
  if (staged && !patch) throw new Error('F50_INSTALL_CODE=service_patch_failed');
  const transaction = `# The transaction owns staging, backup, activation and rollback until a terminal result.
set +e
F50_WORK=$(mktemp -d "$F50_DATA/.f50-install.XXXXXX") || { echo F50_INSTALL_CODE=stage_create_failed; exit 1; }
STAGE="$F50_WORK/unpacked"; PKG=; BACKUP=; HAD_OLD=0; MOVED_OLD=0; COMMITTED=0; SUCCESS=0
OLD_RUNNING=0; OLD_LATCH=0; CLEAN_ATTEMPTED=0; NEEDS_CONFIG=; HAD_USER_CONFIG=0
F50_INSTALL_CODE=; F50_INSTALL_DETAIL=; KEEP_WORK=0; LOCKED=0
LOCK="$F50_DATA/clash.install.lock.d"
f50_install_fail() {
  F50_INSTALL_CODE=$1; F50_INSTALL_DETAIL=\${2:-}; return 1
}
f50_restore_previous() {
  # Refuse to overwrite a live new runtime. The backup stays available if cleanup fails.
  if [ "$COMMITTED" = 1 ]; then
    if ! f50_clean_environment; then echo F50_ROLLBACK=blocked_by_cleanup; KEEP_WORK=1; return 1; fi
    if ! mv "$F50_ROOT" "$F50_WORK/failed-new"; then echo F50_ROLLBACK=move_new_failed; KEEP_WORK=1; return 1; fi
    if [ "$HAD_OLD" = 1 ]; then
      if ! mv "$BACKUP" "$F50_ROOT"; then echo F50_ROLLBACK=restore_directory_failed; KEEP_WORK=1; return 1; fi
      BACKUP=
    fi
    COMMITTED=0; MOVED_OLD=0
  elif [ "$MOVED_OLD" = 1 ]; then
    if ! mv "$BACKUP" "$F50_ROOT"; then echo F50_ROLLBACK=restore_directory_failed; KEEP_WORK=1; return 1; fi
    BACKUP=; MOVED_OLD=0
  fi
  if [ "$OLD_RUNNING" = 1 ] && [ "$CLEAN_ATTEMPTED" = 1 ] && [ -s "$F50_ROOT/Scripts/Clash.Service" ]; then
    case "$F50_INSTALL_CODE" in interrupted|transport_unknown)
      echo F50_ROLLBACK=restored_stopped; return 0 ;;
    esac
    restore_output=$(CLASH_ROOT="$F50_ROOT" f50_limit 55 sh "$F50_ROOT/Scripts/Clash.Service" start 2>&1); restore_rc=$?
    if [ "$restore_rc" != 0 ]; then
      printf '%s\\n' "$restore_output" | f50_redact
      printf 'F50_ROLLBACK=old_start_failed\\nROLLBACK_SERVICE_RC=%s\\n' "$restore_rc"; return 1
    fi
    case "$restore_output" in *START_STATE=started_verified_process*) ;; *) echo F50_ROLLBACK=old_start_unverified; return 1 ;; esac
  elif [ "$OLD_LATCH" = 0 ] && [ "$HAD_OLD" = 1 ] && [ "$CLEAN_ATTEMPTED" = 1 ]; then
    rm -f "$F50_ROOT/Policy/stopped" || { echo F50_ROLLBACK=restore_latch_failed; return 1; }
  fi
  echo F50_ROLLBACK=restored
}
f50_install_finish() {
  finish_rc=$?
  trap - EXIT HUP INT TERM
  if [ "$SUCCESS" != 1 ]; then
    [ -n "$F50_INSTALL_CODE" ] || F50_INSTALL_CODE=transaction_interrupted
    printf 'F50_INSTALL_CODE=%s\\n' "$F50_INSTALL_CODE"
    if [ -n "$F50_INSTALL_DETAIL" ]; then
      install_detail_redacted=$(printf '%s\\n' "$F50_INSTALL_DETAIL" | f50_redact)
      printf '%s\\n' "$install_detail_redacted" | awk '/^F50_ERROR=/{sub(/^F50_ERROR=/,"F50_INSTALL_CAUSE=");print;exit}'
      printf '%s\\n' "$install_detail_redacted"
      unset install_detail_redacted
    fi
    if [ "$COMMITTED" = 1 ] || [ "$MOVED_OLD" = 1 ] || [ "$CLEAN_ATTEMPTED" = 1 ]; then
      if f50_restore_previous; then :; else KEEP_WORK=1; fi
    fi
    [ -z "$BACKUP" ] || printf 'F50_RECOVERY_BACKUP=%s\\n' "$BACKUP"
    finish_rc=1
  fi
  # Release only our known lock entry; unknown files keep the lock and recovery marker for review.
  if [ "$LOCKED" = 1 ]; then
    if ! rm -f "$LOCK/pid" || ! rmdir "$LOCK"; then
      echo F50_INSTALL_WARNING=lock_cleanup_failed
      printf 'F50_RECOVERY_LOCK=%s\n' "$LOCK"
      [ "$finish_rc" != 0 ] || finish_rc=1
      KEEP_WORK=1
    fi
  fi
  if [ "$KEEP_WORK" = 0 ]; then
    if ! rm -rf "$F50_WORK"; then
      echo F50_INSTALL_WARNING=staging_cleanup_failed
      [ "$finish_rc" != 0 ] || finish_rc=1
      KEEP_WORK=1
    fi
  fi
  [ "$KEEP_WORK" = 0 ] || printf 'F50_RECOVERY_WORK=%s\n' "$F50_WORK"
  if [ "$SUCCESS" = 1 ]; then
    printf 'F50_INSTALL_COMPONENTS_OK=1\nF50_INSTALL_STATUS=%s\nF50_CONFIG_STATE=%s\n' "$status" "$NEEDS_CONFIG"
    [ -z "$BACKUP" ] || printf 'F50_BACKUP_LEFT=%s\n' "$BACKUP"
    if [ "$finish_rc" = 0 ]; then
      printf 'F50_INSTALL_TRANSACTION_STATE=complete\nKANO_INSTALL_OK=1\n'
    else
      printf 'F50_INSTALL_CODE=%s\nF50_INSTALL_TRANSACTION_STATE=finalize_failed\nKANO_INSTALL_OK=0\n' "\${F50_INSTALL_CODE:-finalization_failed}"
    fi
  else
    printf 'F50_INSTALL_COMPONENTS_OK=0\nF50_INSTALL_TRANSACTION_STATE=failed\nKANO_INSTALL_OK=0\n'
  fi
  exit "$finish_rc"
}
trap f50_install_finish EXIT
trap 'F50_INSTALL_CODE=interrupted; exit 130' HUP INT TERM
${staged ? `patch=${shellQuote(patch[1])}
[ -f "$patch" ] && [ ! -L "$patch" ] && mv "$patch" "$F50_WORK/service.patch" &&
  [ "$(sha256sum "$F50_WORK/service.patch" | awk '{print $1}')" = ${patch[2]} ] || { f50_install_fail service_patch_failed; exit 1; }` : ''}
if ! mkdir "$LOCK" 2>/dev/null; then f50_install_fail installation_busy; exit 1; fi
LOCKED=1
export F50_INSTALL_TRANSACTION="$F50_WORK"
{ f50_stat "$$" && printf '%s %s\\n' "$$" "$F50_STAT_START" > "$LOCK/pid"; } || { f50_install_fail lock_write_failed; exit 1; }
[ ! -L "$F50_ROOT" ] || { f50_install_fail target_symlink; exit 1; }
${rotateClashLogCmd()}${dataSpaceGuardCmd('f50_install_fail data_space_low; exit 1')}
[ -s "$ZIP" ] || { f50_install_fail zip_missing_or_empty; exit 1; }
command -v unzip >/dev/null 2>&1 || { f50_install_fail unzip_missing; exit 1; }
names=$(unzip -Z1 "$ZIP" 2>/dev/null); list_rc=$?
if [ "$list_rc" != 0 ]; then
  archive_listing=$(unzip -l "$ZIP" 2>/dev/null); list_rc=$?
  names=$(printf '%s\\n' "$archive_listing" | awk '/^[ \\t]*[0-9]+[ \\t]+[-0-9]+[ \\t]+[0-9:]+[ \\t]+/ {sub(/^[ \\t]*[0-9]+[ \\t]+[-0-9]+[ \\t]+[0-9:]+[ \\t]+/,"");print}')
else
  archive_listing=$(unzip -l "$ZIP" 2>/dev/null)
fi
[ "$list_rc" = 0 ] && [ -n "$names" ] || { f50_install_fail archive_list_failed; exit 1; }
while IFS= read -r member; do
  case "$member" in /*|../*|*/../*|*/..|..|*\\\\*) f50_install_fail unsafe_archive_path; exit 1 ;; esac
done <<EOF_F50_MEMBERS
$names
EOF_F50_MEMBERS
archive_bytes=$(printf '%s\\n' "$archive_listing" | awk '$1 ~ /^[0-9]+$/ && $NF ~ /^files?$/ && NF <= 4 {n=$1} END {print n}')
case "$archive_bytes" in ''|*[!0-9]*) echo F50_INSTALL_WARNING=archive_size_unknown; archive_bytes=0 ;; esac
required_kb=$(( (archive_bytes + 1023) / 1024 + 51200 ))
if [ -d "$F50_ROOT" ]; then
  # Full packages replace the binaries and UI. Core-less patches copy the entire tree first.
  old_kb=$(
    if printf '%s\\n' "$names" | grep -Eq '(^|/)Proxy/Clash[.]Core$'; then
      set --
      for rel in ${preservedSettings}; do
        [ ! -e "$F50_ROOT/$rel" ] || set -- "$@" "$F50_ROOT/$rel"
      done
      for src in "$F50_ROOT"/Proxy/* "$F50_ROOT"/Proxy/.[!.]* "$F50_ROOT"/Proxy/..?*; do
        [ -e "$src" ] || continue
        case "\${src##*/}" in ${replacedProxyEntries}) continue ;; esac
        set -- "$@" "$src"
      done
    else
      set -- "$F50_ROOT"
    fi
    if [ "$#" -gt 0 ]; then f50_limit 20 du -sk "$@" 2>/dev/null | awk '{s+=$1} END {print s+0}'; else echo 0; fi
  )
  required_kb=$((required_kb + old_kb))
fi
avail_kb=$(df -k "$F50_DATA" 2>/dev/null | awk 'NR==2{print $4}')
case "$avail_kb" in ''|*[!0-9]*) f50_install_fail data_space_unknown; exit 1 ;; esac
[ "$avail_kb" -ge "$required_kb" ] || { f50_install_fail data_space_insufficient_for_archive "F50_SPACE_KB=available:$avail_kb required:$required_kb"; exit 1; }
mkdir -p "$STAGE" || { f50_install_fail stage_create_failed; exit 1; }
unzip_output=$(f50_limit 35 unzip -q "$ZIP" -d "$STAGE" 2>&1); unzip_rc=$?
[ "$unzip_rc" = 0 ] || { f50_install_fail unzip_failed "$unzip_output"; exit 1; }
links=$(find "$STAGE" -type l 2>/dev/null)
[ -z "$links" ] || { f50_install_fail archive_symlink; exit 1; }
CTL=$(find "$STAGE" -type f -name clashctl_arm64 | head -n 1)
[ -n "$CTL" ] || { f50_install_fail missing_controller; exit 1; }
PKG=\${CTL%/Scripts/clashctl_arm64}
case "$PKG" in "$STAGE"|"$STAGE"/*) ;; *) f50_install_fail invalid_package_root; exit 1 ;; esac
if [ ! -s "$PKG/Proxy/Clash.Core" ]; then
  [ -s "$F50_ROOT/Proxy/Clash.Core" ] || { f50_install_fail missing_core; exit 1; }
  MERGED="$F50_WORK/merged"
  f50_limit 60 cp -pR "$F50_ROOT" "$MERGED" && cp -pR "$PKG/." "$MERGED/" || { f50_install_fail patch_merge_failed; exit 1; }
  PKG=$MERGED
fi
mkdir -p "$PKG/Scripts" "$PKG/Proxy" "$PKG/Tools" "$PKG/Policy" || { f50_install_fail package_directory_failed; exit 1; }
# Only carry the old age executable when retaining its GistSync from an older install.
legacy_age=
if [ ! -e "$PKG/Tools/kano-gist-sync" ] && [ -f "$F50_ROOT/Tools/kano-gist-sync" ]; then legacy_age=Tools/age; fi
for grel in $legacy_age Tools/kano-gist-sync Tools/age.LICENSE Tools/gist-sync-component.json Scripts/Clash.GistSync Scripts/Clash.ConfigCommit; do
  if [ ! -e "$PKG/$grel" ] && [ -f "$F50_ROOT/$grel" ]; then
    cp -p "$F50_ROOT/$grel" "$PKG/$grel" || { f50_install_fail gist_preserve_failed; exit 1; }
  fi
done

for file in "$PKG"/Scripts/* "$PKG"/Tools/kano-f50-helper* "$PKG"/Tools/kano-gist-sync "$PKG"/Tools/age "$PKG"/Tools/yq_linux_arm64 "$PKG"/Tools/mosdns_arm64 "$PKG"/Proxy/Clash.Core; do
  [ ! -f "$file" ] || chmod 755 "$file" || { f50_install_fail executable_permission_failed; exit 1; }
done
${buildF50HttpSubscriptionPatchScript('"$PKG"')} || { f50_install_fail controller_http_patch_failed; exit 1; }
probe=$(CLASH_ROOT="$PKG" f50_limit 5 "$PKG/Scripts/clashctl_arm64" version 2>&1); probe_rc=$?
[ "$probe_rc" = 0 ] || { f50_install_fail controller_not_executable "$probe"; exit 1; }
case "$probe" in *F50_CONTROLLER=?*) ;; *) f50_install_fail controller_protocol_mismatch; exit 1 ;; esac
probe=$(f50_limit 5 "$PKG/Proxy/Clash.Core" -v 2>&1); probe_rc=$?
[ "$probe_rc" = 0 ] || { f50_install_fail core_not_executable "$probe"; exit 1; }
# A separately upgraded core can be newer than its package metadata. Compare actual stable builds.
live_core="$F50_ROOT/Proxy/Clash.Core"
if [ -f "$live_core" ] && [ -x "$live_core" ] && [ ! -L "$live_core" ] &&
   live_banner=$(f50_limit 5 "$live_core" -v 2>/dev/null) &&
   awk -v live="$live_banner" -v pkg="$probe" '
     function parse(banner, v) {
       if (banner !~ /^Mihomo Meta v[0-9]+[.][0-9]+[.][0-9]+([[:space:]]|$)/) return 0
       split(substr(banner,14), v, /[.[:space:]]/)
       return 1
     }
     BEGIN {
       if (!parse(live,a) || !parse(pkg,b)) exit 1
       for (i=1;i<=3;i++) if (a[i]+0!=b[i]+0) exit !(a[i]+0>b[i]+0)
       exit 1
     }'; then
  cp -p "$live_core" "$PKG/Proxy/Clash.Core" || { f50_install_fail preserve_user_data_failed; exit 1; }
  echo F50_CORE_PRESERVED=newer_installed
fi
f50_patch_service "$PKG/Scripts/Clash.Service" || { f50_install_fail service_patch_failed; exit 1; }
sh -n "$PKG/Scripts/Clash.Service" || { f50_install_fail service_script_invalid; exit 1; }
probe=$(CLASH_ROOT="$PKG" f50_limit 5 sh "$PKG/Scripts/Clash.Service" version 2>&1); probe_rc=$?
[ "$probe_rc" = 0 ] || { f50_install_fail service_script_failed "$probe"; exit 1; }
case "$probe" in *F50_CONTROLLER=?*) ;; *) f50_install_fail service_protocol_mismatch; exit 1 ;; esac
panel_probe=$(f50_validate_zashboard "$PKG/Proxy/WebUI/zashboard" 2>&1); panel_rc=$?
printf '%s\\n' "$panel_probe"
[ "$panel_rc" = 0 ] || { f50_install_fail panel_candidate_rejected "$panel_probe"; exit 1; }
[ ! -e "$PKG/Proxy/WebUI/metacubexd" ] || { f50_install_fail unexpected_panel_payload metacubexd; exit 1; }
printf 'F50_BINARY_PROBES=ok\\n'

# Repeat detection after unpacking: an old service may have started while uploading.
f50_inspect || { f50_install_fail old_environment_inspection_failed; exit 1; }
OLD_RUNNING=$F50_OLD_RUNNING
[ ! -e "$F50_ROOT/Policy/stopped" ] || OLD_LATCH=1
if f50_root_has_data; then HAD_OLD=1; fi
[ ! -s "$F50_ROOT/Proxy/config.yaml" ] || HAD_USER_CONFIG=1
f50_preserve_user_data() {
# Preserve templates too: they are user-editable, not disposable executable resources.
for rel in ${preservedSettings} ${F50_PROXY_USER_DATA.map((name) => `Proxy/${name}`).join(' ')}; do
  src="$F50_ROOT/$rel"; dst="$PKG/$rel"
  [ -e "$src" ] || continue
  [ ! -L "$src" ] || { f50_install_fail user_data_symlink; return 1; }
  mkdir -p "\${dst%/*}" && rm -rf "$dst" && cp -pR "$src" "$dst" || { f50_install_fail preserve_user_data_failed; return 1; }
done
# Custom provider/rule files under Proxy are user data, not part of executable/UI replacement.
for src in "$F50_ROOT"/Proxy/* "$F50_ROOT"/Proxy/.[!.]* "$F50_ROOT"/Proxy/..?*; do
  [ -e "$src" ] || continue
  case "\${src##*/}" in ${replacedProxyEntries}|${F50_PROXY_USER_DATA.join('|')}) continue ;; esac
  # 链接一律不跟随（含目录内子链接）：cp -pPR 保留链接本身，避免把目标内容搬进包后随回滚丢失。
  [ -z "$(find "$src" -type l 2>/dev/null)" ] || { f50_install_fail user_data_symlink; return 1; }
  dst="$PKG/Proxy/\${src##*/}"
  rm -rf "$dst" && cp -pPR "$src" "$dst" || { f50_install_fail preserve_user_data_failed; return 1; }
done
# Work files and queued uploads are not durable settings and must not migrate.
if [ -d "$PKG/Tools/gist-sync" ]; then
  for transient in work jobs yq-runtime; do
    [ ! -L "$PKG/Tools/gist-sync/$transient" ] && rm -rf "$PKG/Tools/gist-sync/$transient" || { f50_install_fail gist_transient_cleanup_failed; return 1; }
  done
fi
}
f50_preserve_user_data || exit 1

YQ="$PKG/Tools/yq_linux_arm64"
CFG="$PKG/Proxy/config.yaml"
[ -s "$CFG" ] || { f50_install_fail configuration_missing; exit 1; }
probe=$(f50_limit 5 "$YQ" --version 2>&1); probe_rc=$?
[ "$probe_rc" = 0 ] || { f50_install_fail yaml_parser_not_executable; exit 1; }
f50_ensure_install_secret() {
  write_err=$(f50_fill_secret "$CFG" "$YQ" 2>&1)
  case "$?" in
    0) return 0 ;;
    2) [ "$HAD_USER_CONFIG" = 1 ] || f50_install_fail config_probe_failed ;;
    *) f50_install_fail secret_write_failed "$write_err" ;;
  esac
}
f50_ensure_install_secret || exit 1
f50_ensure_install_dashboard() {
  write_err=$(f50_update_panel_config "$PKG" 2>&1) || { f50_install_fail panel_config_write_failed "$write_err"; return 1; }
  chmod 600 "$CFG" || { f50_install_fail panel_config_write_failed; return 1; }
}
f50_ensure_install_dashboard || exit 1
for template_file in "$PKG/Tools/template.yaml" "$PKG/Tools/template.base.yaml"; do
  [ -s "$template_file" ] || { f50_install_fail template_missing "$(basename "$template_file")"; exit 1; }
  "$YQ" e -e 'tag == "!!map"' "$template_file" >/dev/null 2>&1 || {
    f50_install_fail template_not_yaml_map "$(basename "$template_file")"
    exit 1
  }
done
f50_preflight_config() {
  NEEDS_CONFIG=ready
  f50_limit 5 "$YQ" e -e 'tag == "!!map" and ((.proxies // []) | tag == "!!seq") and ((."proxy-providers" // {}) | tag == "!!map")' "$CFG" >/dev/null 2>&1
  parse_rc=$?
  if [ "$parse_rc" = 0 ]; then
    urls=$(f50_limit 5 "$YQ" e -r '."proxy-providers"[] | select(.type == "http") | ("URL=" + (.url // ""))' "$CFG" 2>/dev/null)
    parse_rc=$?
  fi
  case "$parse_rc" in
    0) ;;
    124|137|126|127) f50_install_fail config_probe_failed; return 1 ;;
    *) NEEDS_CONFIG=invalid_config ;;
  esac
  if [ "$NEEDS_CONFIG" = ready ] && [ -n "$urls" ]; then
    while IFS= read -r url; do
      url=\${url#URL=}
      case "$url" in
        http://*|https://*) authority=\${url#*://}; authority=\${authority%%[/?#]*}
          case "$authority" in ''|*@*|*[[:space:]]*) NEEDS_CONFIG=invalid_subscription ;; esac ;;
        *) NEEDS_CONFIG=invalid_subscription ;;
      esac
    done <<EOF_F50_URLS
$urls
EOF_F50_URLS
  fi
  if [ "$NEEDS_CONFIG" = ready ]; then
    sources=$(f50_limit 5 "$YQ" e -r '((.proxies // []) | length) + ((."proxy-providers" // {}) | length)' "$CFG" 2>/dev/null); sources_rc=$?
    [ "$sources_rc" = 0 ] || { f50_install_fail config_probe_failed; return 1; }
    case "$sources" in ''|*[!0-9]*) f50_install_fail config_probe_failed; return 1 ;; esac
    [ "$sources" != 0 ] || NEEDS_CONFIG=missing_subscription
  fi
  case "$NEEDS_CONFIG" in invalid_config|invalid_subscription)
    if [ "$HAD_USER_CONFIG" = 0 ] || [ "$OLD_RUNNING" = 1 ]; then f50_install_fail "$NEEDS_CONFIG"; return 1; fi ;;
  esac
}
f50_preflight_config || exit 1
if [ "$F50_OLD_FOUND" = 1 ]; then
  CLEAN_ATTEMPTED=1
  f50_clean_environment || { f50_install_fail old_environment_cleanup_failed; exit 1; }
  f50_preserve_user_data || exit 1
  f50_ensure_install_secret || exit 1
  f50_ensure_install_dashboard || exit 1
  f50_preflight_config || exit 1
else
  echo F50_CLEAN_STATE=skipped_no_old_environment
fi
printf '%s\\n' 'explicit start required' > "$PKG/Policy/stopped" || { f50_install_fail stopped_latch_failed; exit 1; }
if [ "$HAD_OLD" = 0 ] && [ -d "$F50_ROOT" ]; then
  rm -f "$F50_ROOT/Policy/stopped" || { f50_install_fail stale_latch_remove_failed; exit 1; }
  find "$F50_ROOT" -depth -type d -exec rmdir {} \\; 2>/dev/null
  [ ! -e "$F50_ROOT" ] || { f50_install_fail target_changed_during_install; exit 1; }
fi
if [ "$HAD_OLD" = 1 ]; then
  BACKUP="$F50_ROOT.rollback.install.\${F50_WORK##*.}"
  [ ! -e "$BACKUP" ] || { f50_install_fail backup_already_exists; exit 1; }
  mv "$F50_ROOT" "$BACKUP" || { BACKUP=; f50_install_fail backup_rename_failed; exit 1; }
  MOVED_OLD=1
fi
if ! mv "$PKG" "$F50_ROOT"; then
  f50_install_fail commit_failed; exit 1
fi
COMMITTED=1
panel_probe=$(f50_validate_zashboard "$F50_ROOT/Proxy/WebUI/zashboard" 2>&1); panel_rc=$?
printf '%s\\n' "$panel_probe"
[ "$panel_rc" = 0 ] || { f50_install_fail panel_postcheck_failed "$panel_probe"; exit 1; }
if [ "$HAD_OLD:$OLD_LATCH:$OLD_RUNNING" = 1:1:0 ]; then
  status=installed_stopped
elif [ "$NEEDS_CONFIG" != ready ]; then
  status=installed_needs_configuration
elif f50_start_service start 85; then
  status=installed_running
elif [ "$HAD_OLD:$F50_OLD_FOUND:$F50_START_CODE" = 0:0:service_failed ] &&
     printf '%s\\n' "$F50_START_DETAIL" | grep -Eiq 'network is unreachable|no such host|could not resolve host|temporary failure in name resolution|i/o timeout' &&
     CLASH_ROOT="$F50_ROOT" f50_limit 5 sh "$F50_ROOT/Scripts/Clash.Service" verify-stopped >/dev/null 2>&1 &&
     CLASH_ROOT="$F50_ROOT" f50_limit 5 sh "$F50_ROOT/Scripts/Clash.Service" verify-clean >/dev/null 2>&1; then
  printf 'explicit start required\\n' > "$F50_ROOT/Policy/stopped" || { f50_install_fail stopped_latch_failed; exit 1; }
  status=installed_waiting_network
else
  f50_install_fail "$F50_START_CODE" "$F50_START_DETAIL"
  exit 1
fi
[ "$status" = installed_running ] || f50_resume_schedulers
SUCCESS=1
if [ -n "$BACKUP" ] && [ -d "$BACKUP/Tools/gist-sync" ]; then
  [ ! -L "$BACKUP/Tools/gist-sync" ] && rm -rf "$BACKUP/Tools/gist-sync" || { KEEP_WORK=1; f50_install_fail gist_backup_cleanup_failed; exit 1; }
fi
if [ -n "$BACKUP" ]; then
  echo F50_INSTALL_WARNING=previous_components_retained
fi
exit 0
`;
  return buildF50MaintenanceFunctions('install', staged) + '\nZIP=' + shellQuote(uploaded) + '\n' + transaction.replace(/^ +/gm, '');
}
