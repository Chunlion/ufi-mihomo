// @f50-section:start tun_compat
function buildF50Tun6CompatFunctions() {
  const [major, minor, patch] = F50_MIPS_MIN_VERSION.split('.').map(Number);
  // Notes: f50_load_tun_state reads traffic_mode/ipv6/tun_stack once for reuse;
  // f50_prepare_tun_stack re-resolves F50_TUN_ROOT for standalone calls and
  // restores the selected stack when the legacy controller writes mixed;
  // f50_finish_tun_stack re-runs policy/route hooks after TUN reload;
  // f50_tun6_return_route reloads state when invoked before f50_check_tun_stack.
  return `f50_check_mips_version() {
  mips_root=${F50_ROOT_FALLBACK}
  mips_banner=$("$mips_root/Proxy/Clash.Core" -v 2>&1) || { echo F50_ERROR=mips_core_version_unavailable; return 2; }
  mips_version=$(printf '%s\\n' "$mips_banner" | sed -n 's/.*[vV]\\([0-9][0-9]*\\)\\.\\([0-9][0-9]*\\)\\.\\([0-9][0-9]*\\).*/\\1 \\2 \\3/p' | head -1)
  printf '%s\\n' "$mips_version" | awk 'NF!=3 {exit 1} {exit !(($1>${major})||($1==${major}&&$2>${minor})||($1==${major}&&$2==${minor}&&$3>=${patch}))}' || {
    echo F50_ERROR=mips_requires_mihomo_${F50_MIPS_MIN_VERSION}; return 1
  }
  echo F50_MIPS_VERSION_OK=1
}
f50_load_tun_state() {
  F50_TUN_ROOT=${F50_ROOT_FALLBACK}
  F50_TUN_FILE="$F50_TUN_ROOT/Policy/options.conf"
  F50_TUN_MODE=''; F50_TUN_IPV6=''; F50_TUN_STACK=''
  [ -r "$F50_TUN_FILE" ] || return 1
  f50_tun_lines=$(awk '/^(traffic_mode|ipv6|tun_stack)=/' "$F50_TUN_FILE" 2>/dev/null)
  while IFS='=' read -r f50_tun_key f50_tun_value; do
    case "$f50_tun_key" in
      traffic_mode) F50_TUN_MODE=$f50_tun_value;;
      ipv6) F50_TUN_IPV6=$f50_tun_value;;
      tun_stack) F50_TUN_STACK=$f50_tun_value;;
    esac
  done <<F50_TUN_STATE
$f50_tun_lines
F50_TUN_STATE
  return 0
}
f50_check_tun_stack() {
  case "$1" in start|restart|boot) ;; *) return 0;; esac
  f50_load_tun_state || return 0
  [ "$F50_TUN_MODE" = tun ] || return 0
  F50_SELECTED_TUN_STACK=$F50_TUN_STACK
  case "$F50_SELECTED_TUN_STACK" in
    auto|'')
      mips_probe=$(f50_check_mips_version); mips_rc=$?
      case "$mips_rc" in
        0) F50_SELECTED_TUN_STACK=mips;;
        1) if [ "$F50_TUN_IPV6" = on ]; then F50_SELECTED_TUN_STACK=gvisor; else F50_SELECTED_TUN_STACK=mixed; fi
           echo F50_TUN_AUTO_FALLBACK="$F50_SELECTED_TUN_STACK";;
        *) printf '%s\\n' "$mips_probe"; return "$mips_rc";;
      esac;;
    mixed|gvisor|system) ;;
    mips) f50_check_mips_version || return 1;;
    *) echo F50_ERROR=invalid_tun_stack; return 1;;
  esac
}
f50_prepare_tun_stack() {
  F50_TUN_ROOT=${F50_ROOT_FALLBACK}
  case "$1:$2" in
    policy:apply|policy:boot-apply|policy:verify) f50_tun6_return_route "$2"; return $?;;
  esac
  [ -n "$F50_SELECTED_TUN_STACK" ] || return 0
  tun6_cfg="$F50_TUN_ROOT/Proxy/config.yaml"
  tun6_yq="$F50_TUN_ROOT/Tools/yq_linux_arm64"
  "$tun6_yq" eval -e '.tun.enable == true' "$tun6_cfg" >/dev/null 2>&1 || {
    echo F50_ERROR=tun_config_mismatch; return 1
  }
  F50_TUN_STACK="$F50_SELECTED_TUN_STACK" "$tun6_yq" eval -e '.tun.stack == strenv(F50_TUN_STACK)' "$tun6_cfg" >/dev/null 2>&1 && return 0
  tun6_candidate="$tun6_cfg.tun6.$$"
  F50_TUN_STACK="$F50_SELECTED_TUN_STACK" "$tun6_yq" eval -P -o=yaml -I=2 '.tun.stack = strenv(F50_TUN_STACK)' "$tun6_cfg" > "$tun6_candidate" &&
    "$F50_TUN_ROOT/Proxy/Clash.Core" -t -d "$F50_TUN_ROOT/Proxy" -f "$tun6_candidate" >/dev/null 2>&1 &&
    chmod 600 "$tun6_candidate" && mv -f "$tun6_candidate" "$tun6_cfg" || {
      rm -f "$tun6_candidate"; echo F50_ERROR=tun_stack_prepare_failed; return 1
    }
  F50_CONFIG_RELOAD_REQUIRED=1
}
f50_finish_tun_stack() {
  [ -n "$F50_SELECTED_TUN_STACK" ] || return 0
  f50_run_controller policy apply || { echo F50_ERROR=tun_policy_apply_failed; return 1; }
  f50_tun6_return_route apply || { echo F50_ERROR=tun_return_route_apply_failed; return 1; }
  f50_run_controller policy verify || { echo F50_ERROR=tun_policy_verify_failed; return 1; }
  f50_tun6_return_route verify || { echo F50_ERROR=tun_return_route_verify_failed; return 1; }
  echo F50_TUN_STACK_READY="$F50_SELECTED_TUN_STACK"
}
f50_tun6_return_route() {
  [ -n "$F50_TUN_FILE" ] || f50_load_tun_state || return 0
  [ "$F50_TUN_MODE" = tun ] && [ "$F50_TUN_IPV6" = on ] || return 0
  case "$F50_TUN_STACK" in mixed|system) ;; *) return 0;; esac
  # Android policy routing otherwise sends the system stack's SYN-ACK to the cellular interface.
  tun6_waited=0
  while :; do
    tun6_prefixes=$(f50_tun6_prefixes); tun6_rc=$?
    case "$tun6_rc" in
      0) ;;
      2) echo F50_ERROR=tun6_address_query_failed; return 1;;
      *) echo F50_ERROR=tun6_address_parse_failed; return 1;;
    esac
    if [ -n "$tun6_prefixes" ] || [ "$1" = verify ] || [ "$tun6_waited" -ge 2 ]; then break; fi
    sleep 1; tun6_waited=$((tun6_waited + 1))
  done
  [ -n "$tun6_prefixes" ] || { echo F50_ERROR=tun6_address_missing; return 1; }
  for tun6_prefix in $tun6_prefixes; do
    if [ "$1" = verify ]; then
      f50_tun6_verify_route "$tun6_prefix"; tun6_rc=$?
      case "$tun6_rc" in
        0) ;;
        2) echo F50_ERROR=tun6_route_query_failed; return 1;;
        *) echo F50_ERROR=tun6_return_route_missing; return 1;;
      esac
    else
      ip -6 route replace "$tun6_prefix" dev KanoTun table 17667 proto 242 || {
        echo F50_ERROR=tun6_return_route_failed; return 1
      }
    fi
  done
  echo F50_TUN_IPV6_RETURN_READY=1
}
${f50ServicePatchMarker('KANO_TUN_STACK_COMPAT')}
${f50ServicePatchMarker('KANO_TUN_AUTO_MIPS')}
${f50ServicePatchMarker('KANO_TUN_IPV6_RETURN')}
`; }
// @f50-section:end tun_compat
