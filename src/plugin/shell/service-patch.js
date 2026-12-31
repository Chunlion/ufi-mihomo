const F50_TRUSTED_SERVICE_HASHES = ["5cff3c10fc2f556fa1ac7c5ba204ab2168b143da1ffcb6c82a444700c5a7dd25","08a32d4aed30e4dceb32cc8bc3d8df33d2ae70e0e9b203f816db7fdf71edf3ab","84bf02d2dc8f6e391415a4b0c2f59c462b2fa974711dd795eb6b69005405e1ec","8ac8749f149c3d5aae7e49ecd192ae8894e2a3a48af8ed56086fc16c0e473dfc"];

function buildF50RedactFunction() { return `f50_redact() {
  awk '{
    low=tolower($0)
    if(low ~ /bearer[ \\t]|["\\047]?(${F50_SENSITIVE_KEYS})["\\047]?[ \\t]*[:=]/){print "[SENSITIVE_ERROR_REDACTED]";next}
    gsub(/[A-Za-z][A-Za-z0-9+.-]*:\\/\\/[^ \\t"<>]+/,"[URL_REDACTED]")
    print
  }'
}`; }
function buildF50PanelConfigCheck() {
  // unified-delay 只要求“用户已明确设置”：未设置才走修复补默认值，显式 false 必须被尊重。
  // 面板字段同理：只在缺失时补，用户显式写入的值不再被覆盖。
  return `tag == "!!map" and has("external-ui") and has("external-ui-url") and (has("external-ui-name") | not) and (has("unified-delay") or strenv(F50_CONFIG_SOURCE) == "subscription_original")`;
}
// These byte ranges target the bundled ARM64 controller; unknown builds remain untouched.
// @f50-section:start http_controller_patches
const F50_HTTP_CONTROLLER_PATCHES = {
  "8.0.0-compat.2.3": {
    "0880e42c78dea90ce7dc3e946df0174308388c126b1eab17a643d85a145744c7": [
      {
        "offset": 2580116,
        "before": "BARA+Z8UAPFgAABU4gNAshUAABQEAED5hQBAuQaNjtKGDq7yvwAGa2AAAFTiA0CyDQAAFIQQQDmfzAFxYAAAVA==",
        "after": "BARA+Z8QAPFgAABUnxQA8YEBAFQHAED55QBAuQaNjtKGDq7yvwAGa8EAAFSfEADxwAAAVOUQQDm/zAFxYAAAVA==",
        "size": 64
      },
      {
        "offset": 2589324,
        "before": "fwAA8Q==",
        "after": "+aIAFA==",
        "size": 4
      },
      {
        "offset": 2756208,
        "before": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
        "after": "o6HrteTDQPmEBED5nxAA8cAAAFRjAIDSogQA0EJUJ5EFXf8XHyAD1UMAgNICFwCQQmwEkQBd/xc=",
        "size": 56
      },
      {
        "offset": 208,
        "before": "ZA4qAAAAAAA=",
        "after": "qA4qAAAAAAA=",
        "size": 8
      },
      {
        "offset": 216,
        "before": "ZA4qAAAAAAA=",
        "after": "qA4qAAAAAAA=",
        "size": 8
      },
      {
        "offset": 5767440,
        "before": "AAAAAAAAAAAAAAAAAA==",
        "after": "PWh0dHAsaHR0cHM4MA==",
        "size": 13
      },
      {
        "offset": 4016104,
        "before": "sHA0AAAAAAAGAAAAAAAAAA==",
        "after": "EAFZAAAAAAALAAAAAAAAAA==",
        "size": 16
      },
      {
        "offset": 3448114,
        "before": "c3Vic2NyaXB0aW9uIFVSTCBtdXN0IGJlIEhUVFBTIHdpdGhvdXQgdXNlcmluZm8=",
        "after": "c3Vic2NyaXB0aW9uIFVSTCBtdXN0IHVzZSBIVFRQKFMpLCBubyB1c2VyaW5mby4=",
        "size": 47
      }
    ]
  }
};
const F50_HTTP_CONTROLLER_PATCHED_HASH = '532fdfa4901aa31906a25b7b3f7fa96c92ce6b530df297ba4d8f4ab9c5a2ad07';
function buildF50HttpSubscriptionPatchScript(root = "'/data/clash'") {
  const [originalHash, patches] = Object.entries(F50_HTTP_CONTROLLER_PATCHES[F50_COMPAT_VERSION])[0];
  const specs = patches.map(p => shellQuote([p.offset, p.size, p.before, p.after].join('|'))).join(' ');
  return `(set -e
ROOT=${root}
NEW=''
trap 'rm -f "$NEW"' EXIT
# F50 uses ARM64; the bundled ARMv7 controller has a different binary layout.
BIN="$ROOT/Scripts/clashctl_arm64"
[ -f "$BIN" ] || { echo F50_BACKEND_MISSING; exit 1; }
[ ! -L "$BIN" ] || { echo F50_ERROR=controller_http_patch_symlink; exit 1; }
command -v sha256sum >/dev/null 2>&1 || { echo F50_ERROR=controller_http_patch_hash_tool_missing; exit 1; }
PATCH_HASH=$(sha256sum "$BIN" | awk '{print $1}')
case "$PATCH_HASH" in
  ${originalHash}) ;;
  ${F50_HTTP_CONTROLLER_PATCHED_HASH}) ;;
  *)
    echo F50_CONTROLLER_HTTP_PATCH=skipped_unknown_build
    exit 0 ;;
esac
command -v dd >/dev/null 2>&1 && command -v base64 >/dev/null 2>&1 || { echo F50_ERROR=controller_http_patch_tools_missing; exit 1; }
OLD=0; CURRENT=0
set -- ${specs}
for SPEC do
  IFS='|' read -r OFFSET SIZE BEFORE AFTER <<EOF_F50_HTTP_SPEC
$SPEC
EOF_F50_HTTP_SPEC
  ACTUAL=$(dd if="$BIN" bs=1 skip="$OFFSET" count="$SIZE" 2>/dev/null | base64 | tr -d '\\r\\n')
  if [ "$ACTUAL" = "$BEFORE" ]; then OLD=$((OLD + 1))
  elif [ "$ACTUAL" = "$AFTER" ]; then CURRENT=$((CURRENT + 1))
  else echo F50_ERROR=controller_http_patch_unsupported; exit 1
  fi
done
[ "$OLD" = ${patches.length} ] || [ "$CURRENT" = ${patches.length} ] || { echo F50_ERROR=controller_http_patch_incomplete; exit 1; }
if [ "$CURRENT" = ${patches.length} ]; then echo F50_CONTROLLER_HTTP_PATCH=already_current; exit 0; fi
ORIGINAL="$BIN.http.original"
[ ! -L "$ORIGINAL" ] || { echo F50_ERROR=controller_http_patch_backup_symlink; exit 1; }
if [ -e "$ORIGINAL" ]; then
  [ "$(sha256sum "$ORIGINAL" | awk '{print $1}')" = ${originalHash} ] || { echo F50_ERROR=controller_http_patch_backup_mismatch; exit 1; }
else
  NEW="$BIN.http.$$"
  cp -p "$BIN" "$NEW" && chmod 600 "$NEW" && mv "$NEW" "$ORIGINAL" || { echo F50_ERROR=controller_http_patch_backup_failed; exit 1; }
fi
NEW="$BIN.http.$$"
cp -p "$BIN" "$NEW" || exit 1
for SPEC do
  IFS='|' read -r OFFSET SIZE BEFORE AFTER <<EOF_F50_HTTP_SPEC
$SPEC
EOF_F50_HTTP_SPEC
  ACTUAL=$(dd if="$NEW" bs=1 skip="$OFFSET" count="$SIZE" 2>/dev/null | base64 | tr -d '\\r\\n')
  [ "$ACTUAL" != "$BEFORE" ] || printf '%s' "$AFTER" | base64 -d | dd of="$NEW" bs=1 seek="$OFFSET" conv=notrunc 2>/dev/null || exit 1
  ACTUAL=$(dd if="$NEW" bs=1 skip="$OFFSET" count="$SIZE" 2>/dev/null | base64 | tr -d '\\r\\n')
  [ "$ACTUAL" = "$AFTER" ] || { echo F50_ERROR=controller_http_patch_verify_failed; exit 1; }
done
[ "$(sha256sum "$NEW" | awk '{print $1}')" = ${F50_HTTP_CONTROLLER_PATCHED_HASH} ] || { echo F50_ERROR=controller_http_patch_hash_mismatch; exit 1; }
chmod 755 "$NEW" || exit 1
if cmp -s "$BIN" "$NEW"; then rm -f "$NEW"; else mv -f "$NEW" "$BIN" || exit 1; fi
NEW=''
)`;
}
// @f50-section:end http_controller_patches
// 模板/生成模式以控制器重建后的配置为底，按与 JS 整形相同的受控边界恢复用户自定义项
// （日志级别、嗅探、profile、本地代理端口与非受控 dns 子键），订阅生成的节点与规则不被反向覆盖。
// 用户可能在设备上手改配置：dns/tun/sniffer/profile 的非法类型由控制器生成的值兜底；
// sniffer/profile 的显式 null 是核心接受的值，恢复时保留。
// 否则 yq 合并直接报错，会把整个启动拖成 F50_ERROR=original_config_merge_failed。
// 上传配置遇下载故障时，只在临时配置中将有有效缓存的 HTTP provider 投影为 file；启动后原样恢复 HTTP 模式。
// 用临时 inline provider 保留原过滤与覆写规则，让核心检验实际可用节点；分享链接只转换临时副本。
// 注释放在 JS 侧而非生成的脚本里：设备脚本每多一行都是安装包体积。
// @f50-section:start service_compat
function buildF50OriginalConfigFunctions() { return `${f50ServicePatchMarker('KANO_ORIGINAL_CONFIG_PRESERVATION')}
${buildF50RedactFunction()}
f50_save_original_config() {
  case "$1" in start|restart|prepare|boot) ;; *) return 0 ;; esac
  F50_CONFIG_RELOAD_REQUIRED=0
  F50_CONFIG_SOURCE=$(sed -n 's/^KANO_CONFIG_SOURCE=//p' "$CLASH_ROOT/Tools/config_source.conf" 2>/dev/null | tr -d '\\r' | head -n 1)
  export F50_CONFIG_SOURCE
  F50_SUB_CONVERT_MODE=$(sed -n 's/^# KANO_SUB_CONVERT_MODE=//p' "$CLASH_ROOT/Proxy/subscription_urls.txt" 2>/dev/null | tr -d '\\r' | head -n 1)
  F50_PRESERVE_HTTP_PROVIDER=0
  case "$F50_CONFIG_SOURCE:$F50_SUB_CONVERT_MODE" in
    template.yaml:|template.yaml:provider) F50_PRESERVE_HTTP_PROVIDER=1 ;;
  esac
  export F50_SUB_CONVERT_MODE F50_PRESERVE_HTTP_PROVIDER
  F50_YQ_MERGE_FLAG=
  if "$CLASH_ROOT/Tools/yq_linux_arm64" --help 2>/dev/null | grep -q -- '--yaml-fix-merge-anchor-to-spec'; then F50_YQ_MERGE_FLAG=--yaml-fix-merge-anchor-to-spec; fi
  F50_ORIGINAL_CONFIG="$CLASH_ROOT/Proxy/config.yaml.original.$$"
  F50_ORIGINAL_CANDIDATE="$F50_ORIGINAL_CONFIG.new"
  umask 077
  cp "$CLASH_ROOT/Proxy/config.yaml" "$F50_ORIGINAL_CONFIG" || { rm -f "$F50_ORIGINAL_CONFIG"; return 1; }
  export F50_ORIGINAL_CONFIG
  trap 'rc=$?; trap - EXIT; if [ -s "$F50_ORIGINAL_CONFIG" ]; then mv -f "$F50_ORIGINAL_CONFIG" "$CLASH_ROOT/Proxy/config.yaml" || rc=1; fi; rm -f "$F50_ORIGINAL_CANDIDATE"; exit "$rc"' EXIT
  "$CLASH_ROOT/Tools/yq_linux_arm64" eval $F50_YQ_MERGE_FLAG -e -P -o=yaml -I=2 'select(tag == "!!map") | select([.. | select(tag == "!!map") | keys | select(length != (unique | length))] | length == 0) | explode(.)' "$F50_ORIGINAL_CONFIG" > "$F50_ORIGINAL_CANDIDATE" || { echo F50_ERROR=original_config_normalize_failed; return 1; }
  mv -f "$F50_ORIGINAL_CANDIDATE" "$CLASH_ROOT/Proxy/config.yaml" || { echo F50_ERROR=original_config_normalize_failed; return 1; }
}
f50_prepare_cached_providers() (
  case "$1:$F50_CONFIG_SOURCE" in start:uploaded_config|restart:uploaded_config|boot:uploaded_config) ;; *) return 0;; esac
  cfg="$CLASH_ROOT/Proxy/config.yaml"
  yq="$CLASH_ROOT/Tools/yq_linux_arm64"
  proxy_root=$(readlink -f "$CLASH_ROOT/Proxy") || return 1
  while :; do
    names=$("$yq" e -r '(."proxy-providers" // {}) | select(tag == "!!map") | to_entries | .[] | select(.value.type == "http") | .key' "$cfg") || return 1
    [ -n "$names" ] || return 0
    [ ! -e "$F50_OPERATION_LOCK/cancelled" ] || return 1
    output=$("$binary" prepare 2>&1); rc=$?
    if [ "$rc" = 0 ]; then [ ! -e "$F50_OPERATION_LOCK/cancelled" ]; return $?; fi
    error=$(printf '%s\\n' "$output" | sed -n '/^F50_ERROR=provider /p' | head -n 1)
    provider=
    while IFS= read -r name; do
      case "$error" in "F50_ERROR=provider $name: "*)
        [ -z "$provider" ] || { printf '%s\\n' "$output"; return "$rc"; }
        provider=$name;;
      esac
    done <<EOF_F50_HTTP_PROVIDERS
$names
EOF_F50_HTTP_PROVIDERS
    reason=\${error#"F50_ERROR=provider $provider: "}
    case "$reason" in
      *'subscription server HTTP '[45][0-9][0-9]*|*'dial tcp'*|*'lookup '*|*timeout*|*'timed out'*|*'deadline exceeded'*|*'connection reset'*|*'connection refused'*|*'network is unreachable'*|*'no such host'*|*'unexpected EOF'*) ;;
      *) printf '%s\\n' "$output"; return "$rc";;
    esac
    [ -n "$provider" ] || { printf '%s\\n' "$output"; return "$rc"; }
    export F50_CACHED_PROVIDER="$provider"
    cache=$("$yq" e -r '."proxy-providers"[strenv(F50_CACHED_PROVIDER)].path // ""' "$cfg") || return 1
    if [ -z "$cache" ]; then
      url=$("$yq" e -r '."proxy-providers"[strenv(F50_CACHED_PROVIDER)].url // ""' "$cfg") || return 1
      digest=$(printf '%s' "$url" | md5sum) || { printf '%s\\n' "$output"; return "$rc"; }
      cache="proxies/\${digest%% *}"
    fi
    case "$cache" in /*) file="$cache";; *) file="$proxy_root/$cache";; esac
    file=$(readlink -f "$file" 2>/dev/null) || { printf '%s\\n' "$output"; return "$rc"; }
    case "$file" in "$proxy_root"/*) ;; *) printf '%s\\n' "$output"; return "$rc";; esac
    [ -f "$file" ] && [ -s "$file" ] || { printf '%s\\n' "$output"; return "$rc"; }
    if ! "$yq" e -e 'tag == "!!map" and ((.proxies | tag) == "!!seq")' "$file" >/dev/null 2>&1; then
      converted="$F50_ORIGINAL_CANDIDATE.converted"
      trap 'rm -f "$converted"' EXIT
      conversion=$("$CLASH_ROOT/Tools/kano-f50-helper-converter" convert-subscription --input "$file" --output "$converted" 2>/dev/null) &&
        printf '%s\\n' "$conversion" | "$yq" e -e '.ok == true and .format == "share-links"' - >/dev/null 2>&1 || { printf '%s\\n' "$output"; return "$rc"; }
      file="$converted"
    fi
    if ! F50_CACHE_DOC="$file" "$yq" e $F50_YQ_MERGE_FLAG -e -P -o=yaml '."proxy-providers"[strenv(F50_CACHED_PROVIDER)] | .type = "inline" | .payload = (load(strenv(F50_CACHE_DOC)) | explode(.) | .proxies) | select((.payload | tag) == "!!seq" and (.payload | any_c((tag == "!!map") and ((.name | tag) == "!!str") and ((.type | tag) == "!!str")))) | {"proxy-providers":{"F50_CACHE_PROBE": .}}' "$cfg" > "$F50_ORIGINAL_CANDIDATE" ||
       ! "$CLASH_ROOT/Proxy/Clash.Core" -t -d "$proxy_root" -f "$F50_ORIGINAL_CANDIDATE" >/dev/null 2>&1; then
      printf '%s\\n' "$output"
      echo F50_ERROR=provider_cache_invalid
      return "$rc"
    fi
    [ ! -e "$F50_OPERATION_LOCK/cancelled" ] || return 1
    F50_CACHED_PATH="$cache" "$yq" e -P -o=yaml -I=2 '."proxy-providers"[strenv(F50_CACHED_PROVIDER)] |= (.type = "file" | .path = strenv(F50_CACHED_PATH) | del(.url))' "$cfg" > "$F50_ORIGINAL_CANDIDATE" &&
      chmod 600 "$F50_ORIGINAL_CANDIDATE" && mv -f "$F50_ORIGINAL_CANDIDATE" "$cfg" || return 1
    printf 'F50_WARNING=provider_cache_fallback:%s\\n' "$provider"
  done
)
f50_restore_original_config() {
  [ -n "$F50_ORIGINAL_CONFIG" ] || return 0
  "$CLASH_ROOT/Tools/yq_linux_arm64" eval $F50_YQ_MERGE_FLAG -P -o=yaml -I=2 '
    explode(.) as $runtime | (load(strenv(F50_ORIGINAL_CONFIG)) | explode(.)) as $original |
    (strenv(F50_CONFIG_SOURCE) == "uploaded_config") as $uploaded |
    (strenv(F50_PRESERVE_HTTP_PROVIDER) == "1" and
      ([$original."proxy-providers" | select(tag == "!!map") | .[] |
        select(strenv(F50_SUB_CONVERT_MODE) == "provider" or .type == "http")] | length > 0)) as $preserve_providers |
    ($original | with_entries(select((.value | tag) == "!!map" or ((.key == "sniffer" or .key == "profile") and .value == null) or (.key | test("^(dns|tun|sniffer|profile)$") | not)))) as $original |
    (($original + ($runtime | pick(${JSON.stringify([...F50_ORIGINAL_MANAGED_KEYS, 'secret', 'x-f50-profile', 'proxy-providers', 'x-f50-provider-sources'])}) |
      ((select($uploaded) | pick(${JSON.stringify([...CONTROLLED_TOP_KEYS, 'secret', 'x-f50-profile'])})), select($uploaded | not))) |
    .dns = (($original.dns // $runtime.dns) * ($runtime.dns | pick(${JSON.stringify(F50_ORIGINAL_DNS_KEYS)}))) |
    .tun = (($runtime.tun // {}) + (($original.tun // {}) | omit(${JSON.stringify(CONTROLLED_TUN_KEYS)}))) |
    del(${F50_FORBIDDEN_TOP_KEYS.map((key) => `.${JSON.stringify(key)}`).join(', ')}) |
    select(strenv(F50_CONFIG_SOURCE) == "subscription_original" or $uploaded)),
    (($original | omit(${JSON.stringify(F50_RESTORE_EXCLUDED_KEYS)})) as $user |
    ($runtime + $user) |
    .dns = ((.dns // {}) + (($original.dns // {}) | omit(${JSON.stringify(CONTROLLED_DNS_KEYS)}))) |
    .tun = ((.tun // {}) + (($original.tun // {}) | omit(${JSON.stringify(CONTROLLED_TUN_KEYS)}))) |
    .sniffer = ((.sniffer // {}) + ($original.sniffer // {})) |
    .profile = ((.profile // {}) + ($original.profile // {})) |
    . += ($original | pick(["sniffer", "profile"]) | with_entries(select(.value == null))) |
    . += (pick(["rule-providers"]) | with_entries(select((.value | tag) == "!!map") | .value |= with_entries(.key as $key | .value += (($original."rule-providers"[$key] // {}) | pick(["proxy"]))))) |
    (select($preserve_providers | not),
      (select($preserve_providers) | ."proxy-providers" = $original."proxy-providers" | del(."x-f50-provider-sources"))) |
    select(strenv(F50_CONFIG_SOURCE) != "subscription_original" and ($uploaded | not)))) |
    .secret = (($original.secret | select(. != "")) // (.secret | select(. != "")) // "${F50_DEFAULT_SECRET}")
  ' "$CLASH_ROOT/Proxy/config.yaml" > "$F50_ORIGINAL_CANDIDATE" || { echo F50_ERROR=original_config_merge_failed; return 1; }
  F50_CONFIG_TEST_OUTPUT=$("$CLASH_ROOT/Proxy/Clash.Core" -t -d "$CLASH_ROOT/Proxy" -f "$F50_ORIGINAL_CANDIDATE" 2>&1)
  F50_CONFIG_TEST_RC=$?
  if [ "$F50_CONFIG_TEST_RC" != 0 ]; then
    echo F50_ERROR=original_config_invalid
    printf '%s\\n' "$F50_CONFIG_TEST_OUTPUT" | f50_redact | tail -n 12 | sed 's/^/F50_CONFIG_TEST_DETAIL=/'
    return 1
  fi
  chmod 600 "$F50_ORIGINAL_CANDIDATE" || return 1
  if cmp -s "$F50_ORIGINAL_CANDIDATE" "$CLASH_ROOT/Proxy/config.yaml" 2>/dev/null; then
    rm -f "$F50_ORIGINAL_CANDIDATE" || return 1
  else
    runtime_json=$("$CLASH_ROOT/Tools/yq_linux_arm64" eval $F50_YQ_MERGE_FLAG -o=json -I=0 'sort_keys(..)' "$CLASH_ROOT/Proxy/config.yaml") || return 1
    restored_json=$("$CLASH_ROOT/Tools/yq_linux_arm64" eval $F50_YQ_MERGE_FLAG -o=json -I=0 'sort_keys(..)' "$F50_ORIGINAL_CANDIDATE") || return 1
    mv -f "$F50_ORIGINAL_CANDIDATE" "$CLASH_ROOT/Proxy/config.yaml" || return 1
    [ "$runtime_json" = "$restored_json" ] || F50_CONFIG_RELOAD_REQUIRED=1
    unset runtime_json restored_json
  fi
  rm -f "$F50_ORIGINAL_CONFIG"
  trap - EXIT
}
${buildF50ServiceLeaseGate()}
case "$1" in start|restart|boot)
  if [ "\${F50_SERVICE_CAPTURED:-0}" != 1 ]; then
    f50_service_output=$(F50_SERVICE_CAPTURED=1 sh "$0" "$@" 2>&1)
    f50_service_rc=$?
    f50_service_output=$(printf '%s\\n' "$f50_service_output" | f50_redact)
    (umask 077; printf '%s\\n' "$f50_service_output" > "\${CLASH_ROOT%/*}/kano_clash_start.log" && chmod 600 "\${CLASH_ROOT%/*}/kano_clash_start.log") || echo F50_START_LOG_WRITE_FAILED=1
    printf '%s\\n' "$f50_service_output"
    exit "$f50_service_rc"
  fi
  ;;
esac
`; }
function buildF50CurlLocator() { return `${f50ServicePatchMarker('KANO_CURL_ABSOLUTE')}
f50_find_curl() {
  F50_CURL_BIN=
  for curl_candidate in /data/data/com.minikano.f50_sms/files/curl /data/kano_tproxy_tools/bin/curl "$(command -v curl 2>/dev/null)"; do
    case "$curl_candidate" in /*) ;; *) continue;; esac
    [ -f "$curl_candidate" ] && [ -x "$curl_candidate" ] || continue
    "$curl_candidate" --version >/dev/null 2>&1 || continue
    F50_CURL_BIN=$curl_candidate
    return 0
  done
  echo F50_ERROR=curl_executable_unavailable
  return 1
}
`; }

// A curl patch marker alone cannot certify a partially edited Service.
function buildF50ServiceCurlPatchScript(service) { return `(set -e
SERVICE=${service}
[ -f "$SERVICE" ] && [ ! -L "$SERVICE" ] || { echo F50_ERROR=service_patch_unsafe; exit 1; }
TMP="$SERVICE.audit5.$$"; FUNCTIONS="$TMP.functions"
umask 077
trap 'rm -f "$TMP" "$FUNCTIONS"' EXIT
trap 'exit 130' HUP INT TERM
printf '%s' ${shellQuote(buildF50CurlLocator())} > "$FUNCTIONS"
if grep -qx ${shellQuote(f50ServicePatchMarker('KANO_CURL_ABSOLUTE'))} "$SERVICE"; then
  awk '/^#[[:space:]]*KANO_CURL_ABSOLUTE=[0-9]+$/ {copy=1} copy {print} copy && /^}$/ {exit}' "$SERVICE" > "$TMP"
  cmp -s "$TMP" "$FUNCTIONS" && grep -qF 'code=$("$F50_CURL_BIN" -sS --noproxy' "$SERVICE" &&
    grep -qx '  f50_find_curl || return 1' "$SERVICE" && grep -qF 'F50_SERVICE_FINALIZED=0' "$SERVICE" && sh -n "$SERVICE" || { echo F50_ERROR=service_curl_patch_mismatch; exit 1; }
else
  awk -v functions="$FUNCTIONS" '
    /^repair_panel_config\\(\\) \\{/ {while((getline line < functions)>0) print line; close(functions); helpers++}
    /^  auth=/ {print "  f50_find_curl || return 1"; locators++}
    /^  code=\\$\\(curl -sS --noproxy / {sub(/\\$\\(curl /,"$(\\"$F50_CURL_BIN\\" "); calls++}
    /^  reload_rc=\\$\\?/ {print; print "  if [ \\"$reload_rc\\" = 0 ] && [ \\"$code\\" != 000 ]; then echo F50_API_AVAILABLE=1; else echo F50_API_AVAILABLE=0; fi"; next}
    /^    echo "F50_ERROR=panel_config_reload_failed/ {print "    echo F50_PANEL_RELOAD_OK=0"}
    /^  echo F50_PANEL_CONFIG_RELOADED=1$/ {print "  echo F50_PANEL_RELOAD_OK=1"}
    /^    repair_panel_config \\|\\| exit 1$/ {print "    echo F50_CORE_STARTED=1"; print "    repair_panel_config || { echo F50_SERVICE_FINALIZED=0; exit 1; }"; finalizers++; next}
    /^exit 0$/ {print "case \\"$action\\" in start|restart|boot) echo F50_SERVICE_BODY_FINALIZED=1;; esac"}
    {print}
    END {if(helpers!=1 || calls!=1 || locators!=1 || finalizers!=1) exit 1}
  ' "$SERVICE" > "$TMP" || { echo F50_ERROR=service_curl_patch_shape; exit 1; }
  sh -n "$TMP" || exit 1
  service_mode=$(stat -c '%a' "$SERVICE") || exit 1
  case "$service_mode" in ''|*[!0-7]*) exit 1;; esac
  chmod "$service_mode" "$TMP" || exit 1
  mv -f "$TMP" "$SERVICE" || exit 1
fi
echo F50_SERVICE_CURL_PATCH_OK=1
)`; }

function buildF50OriginalServicePatchScript(service = shellQuote(CLASH_SERVICE)) {
  const functions = buildF50OriginalConfigFunctions();
  const bootRetryGate = 'if [ "$1" = boot ] && [ "$F50_BOOT_RETRY_ACTIVE" != 1 ]; then f50_retry_boot_service "$0" "$@"; exit $?; fi';
  const repairGate = 'if [ "$action" = watch-repair ]; then f50_watch_repair "$@"; exit $?; fi';
  const bootStopGate = 'if [ "$action" = boot ] && [ -f "$CLASH_ROOT/Policy/stopped" ]; then echo F50_BOOT_SKIPPED=stopped; exit 0; fi';
  const dnsCompat = buildF50Ipv6DnsCompatFunctions().replace(/^ +/gm, '') + `
disable_unsupported_ipv6_dns_hijack() {
  case "$1:$2" in boot:*|start:*|restart:*|policy:apply|policy:boot-apply) ;; *) return 0 ;; esac
  f50_disable_unsupported_ipv6_dns_hijack
}
`;
  const tunCleanup = buildF50NetworkCompatHelpers().split('f50_disable_unsupported_ipv6_dns_hijack() {')[0]
    .replace('f50_drop_detached_tun_rules()', 'drop_detached_tun_rules()');
  // Skip rewriting only if every patch marker is current and the script parses.
  return `(set -e
F50_SERVICE_TARGET=${service}
[ -f "$F50_SERVICE_TARGET" ] && [ ! -L "$F50_SERVICE_TARGET" ] || { echo F50_ERROR=service_patch_unsafe; exit 1; }
if grep -qx ${shellQuote(f50ServicePatchMarker('KANO_TUN_RULE_CLEANUP'))} "$F50_SERVICE_TARGET" && grep -qx ${shellQuote(f50ServicePatchMarker('KANO_ORIGINAL_CONFIG_PRESERVATION'))} "$F50_SERVICE_TARGET" &&
  grep -qx ${shellQuote(f50ServicePatchMarker('KANO_CURL_ABSOLUTE'))} "$F50_SERVICE_TARGET" && grep -qx ${shellQuote(f50ServicePatchMarker('KANO_TUN_IPV6_RETURN'))} "$F50_SERVICE_TARGET" &&
  grep -qx ${shellQuote(f50ServicePatchMarker('KANO_IPV6_SUFFIX_LAN_ONLY'))} "$F50_SERVICE_TARGET" &&
  grep -qx ${shellQuote(f50ServicePatchMarker('KANO_IPV6_DNS_SPLIT'))} "$F50_SERVICE_TARGET" && sh -n "$F50_SERVICE_TARGET"; then
  echo F50_SERVICE_PATCH_COMMITTED=1
  exit 0
fi
F50_SERVICE_WORK=$(mktemp -d "$F50_SERVICE_TARGET.patch.XXXXXX") || exit 1
umask 077
F50_SERVICE_CANDIDATE="$F50_SERVICE_WORK/candidate"
F50_SERVICE_BACKUP="$F50_SERVICE_WORK/original"
F50_SERVICE_COMMITTED=0
f50_service_patch_finish() {
  patch_rc=$?; trap - EXIT HUP INT TERM
  if [ "$patch_rc" != 0 ] && [ "$F50_SERVICE_COMMITTED" = 1 ]; then
    if cp -p "$F50_SERVICE_BACKUP" "$F50_SERVICE_TARGET.rollback.$$" && mv -f "$F50_SERVICE_TARGET.rollback.$$" "$F50_SERVICE_TARGET" &&
      [ "$(sha256sum "$F50_SERVICE_TARGET" | awk '{print $1}')" = "$F50_SERVICE_OLD_HASH" ]; then echo F50_SERVICE_PATCH_ROLLBACK=verified
    else echo F50_ERROR=service_patch_rollback_failed; echo "F50_SERVICE_PATCH_BACKUP=$F50_SERVICE_BACKUP"; exit 1; fi
  fi
  rm -rf "$F50_SERVICE_WORK" || patch_rc=1
  exit "$patch_rc"
}
trap f50_service_patch_finish EXIT
trap 'exit 130' HUP INT TERM
F50_SERVICE_OLD_HASH=$(sha256sum "$F50_SERVICE_TARGET" | awk '{print $1}')
[ -n "$F50_SERVICE_OLD_HASH" ] || exit 1
cp -p "$F50_SERVICE_TARGET" "$F50_SERVICE_BACKUP" && cp -p "$F50_SERVICE_BACKUP" "$F50_SERVICE_CANDIDATE" || exit 1
[ "$(sha256sum "$F50_SERVICE_BACKUP" | awk '{print $1}')" = "$F50_SERVICE_OLD_HASH" ] || exit 1
(set -e
SERVICE="$F50_SERVICE_CANDIDATE"
patch_setup() {
  FUNCTIONS="$TMP.functions"
  trap 'rm -f "$TMP" "$FUNCTIONS"' EXIT
}
patch_finish() {
  sh -n "$TMP" && chmod 755 "$TMP" && mv -f "$TMP" "$SERVICE" && rm -f "$FUNCTIONS" || exit 1
  trap - EXIT
}
if ! grep -qx ${shellQuote(f50ServicePatchMarker('KANO_TUN_RULE_CLEANUP'))} "$SERVICE"; then
  TMP="$SERVICE.tun.$$"
  patch_setup
  printf '%s' ${shellQuote(tunCleanup)} > "$FUNCTIONS" || exit 1
  awk -v functions="$FUNCTIONS" '
    /^drop_detached_tun_rules\\(\\) \\{/ {
      while ((getline line < functions) > 0) print line
      close(functions); replaced++; skipping=1; next
    }
    skipping { if($0=="}") skipping=0; next }
    { print }
    END { if(replaced!=1 || skipping) exit 1 }
  ' "$SERVICE" > "$TMP" || exit 1
  patch_finish
fi
if ! grep -qx ${shellQuote(f50ServicePatchMarker('KANO_ORIGINAL_CONFIG_PRESERVATION'))} "$SERVICE"; then
TMP="$SERVICE.original.$$"
patch_setup
printf '%s' ${shellQuote(functions)} > "$FUNCTIONS" || exit 1
panel_guarded=$(grep -Ec '^[[:space:]]*#[[:space:]]*KANO_PANEL_WRITE_GUARD=[0-9]+$' "$SERVICE" || true)
panel_skip=$(grep -c ${shellQuote(`  ${f50ServicePatchMarker('KANO_PANEL_WRITE_GUARD')}`)} "$SERVICE" || true)
awk -v functions="$FUNCTIONS" -v panel_guarded="$panel_guarded" -v panel_skip="$panel_skip" -v panel_check=${shellQuote(buildF50PanelConfigCheck())} '
  /^#[[:space:]]*KANO_ORIGINAL_CONFIG_PRESERVATION=[0-9]+$/ { skipping=1 }
  skipping && $0 != "action=$1" { next }
  $0 == "action=$1" { skipping=0 }
  $0 == "f50_save_original_config \\"$action\\" || exit 1" || $0 == "f50_prepare_cached_providers \\"$action\\" || exit 1" || $0 == "f50_restore_original_config || exit 1" { next }
  $0 == "action=$1" { while ((getline line < functions) > 0) print line; close(functions); helpers++ }
  $0 == "repair_panel_config() {" { panel=1 }
  panel && index($0, "  if \\"$yq\\" eval -e ") == 1 {
    print "  if \\"$yq\\" eval -e " sprintf("%c",39) panel_check sprintf("%c",39) " \\"$cfg\\" >/dev/null 2>&1; then"
    next
  }
  panel && !panel_guarded && ($0 == "  \\"$yq\\" eval " sprintf("%c",39) || $0 == "  \\"$yq\\" eval -P -o=yaml -I=2 " sprintf("%c",39)) {
    print "  ${f50ServicePatchMarker('KANO_PANEL_WRITE_GUARD')}"
    print "  if \\"$yq\\" eval -e " sprintf("%c",39) panel_check sprintf("%c",39) " \\"$cfg\\" >/dev/null 2>&1; then"
    print "    \\"$CLASH_ROOT/Proxy/Clash.Core\\" -t -d \\"$CLASH_ROOT/Proxy\\" -f \\"$cfg\\" >/dev/null 2>&1 || { echo F50_ERROR=panel_config_invalid; return 1; }"
    print "    if [ \\"\${F50_CONFIG_RELOAD_REQUIRED:-0}\\" != 1 ]; then echo F50_PANEL_CONFIG_UNCHANGED=1; return 0; fi"
    print "  else"
    panel_open=1
  }
  panel && $0 ~ /^  #[[:space:]]*KANO_PANEL_WRITE_GUARD=[0-9]+$/ { $0 = "  ${f50ServicePatchMarker('KANO_PANEL_WRITE_GUARD')}" }
  panel && !panel_skip && $0 == "    \\"$CLASH_ROOT/Proxy/Clash.Core\\" -t -d \\"$CLASH_ROOT/Proxy\\" -f \\"$cfg\\" >/dev/null 2>&1 || { echo F50_ERROR=panel_config_invalid; return 1; }" {
    print
    print "    if [ \\"\${F50_CONFIG_RELOAD_REQUIRED:-0}\\" != 1 ]; then echo F50_PANEL_CONFIG_UNCHANGED=1; return 0; fi"
    next
  }
  panel && $0 ~ /^  code=\\$\\(curl -sS --max-time 20 -K / { sub(/curl -sS --max-time 20/, "curl -sS --noproxy " sprintf("%c",39) "*" sprintf("%c",39) " --connect-timeout 3 --max-time 20") }
  panel && !panel_skip && $0 == "  echo F50_PANEL_CONFIG_RELOADED=1" { print "  F50_CONFIG_RELOAD_REQUIRED=0" }
  panel && panel_open && $0 ~ /^  auth=/ { print "  fi"; panel_open=0 }
  panel && $0 == "}" { panel=0 }
  $0 == "\\"$binary\\" \\"$@\\"" || $0 == "f50_run_controller \\"$@\\"" { print "f50_save_original_config \\"$action\\" || exit 1"; print "f50_prepare_cached_providers \\"$action\\" || exit 1"; saved++ }
  $0 == "  \\"$yq\\" eval " sprintf("%c", 39) { sub(/eval /, "eval -P -o=yaml -I=2 ") }
  $0 == "  start|restart)" { $0 = "  start|restart|boot)" }
  panel && index($0, ".\\"unified-delay\\" = true") { print "    (select(strenv(F50_CONFIG_SOURCE) == \\"subscription_original\\"), (select(strenv(F50_CONFIG_SOURCE) != \\"subscription_original\\") | (select(has(\\"unified-delay\\")), (select(has(\\"unified-delay\\") | not) | .\\"unified-delay\\" = true)))) |"; next }
  $0 == "    validate_zashboard || restore_zashboard || exit 1" {
    print "    if ! validate_zashboard; then"
    print "      panel_restore_output=$(restore_zashboard 2>&1); panel_restore_rc=$?"
    print "      printf \\"%s\\\\n\\" \\"$panel_restore_output\\" | sed " sprintf("%c",39) "s/^F50_ERROR=/F50_WARNING=/" sprintf("%c",39)
    print "      [ \\"$panel_restore_rc\\" = 0 ] || echo F50_WARNING=panel_files_unavailable"
    print "    fi"
    next
  }
  index($0,"start:*|restart:*|policy:apply") && !index($0,"boot:*|start:") { sub(/start:/,"boot:*|start:") }
  { print }
  $0 == "[ \\"$rc\\" = 0 ] || exit \\"$rc\\"" { print "f50_restore_original_config || exit 1"; restored++ }
  END { if (helpers != 1 || saved != 1 || restored != 1 || panel_open) exit 1 }
' "$SERVICE" > "$TMP" || exit 1
patch_finish
fi
${buildF50ServiceCurlPatchScript('"$SERVICE"')} || exit 1
if ! grep -qx ${shellQuote(f50ServicePatchMarker('KANO_TUN_IPV6_RETURN'))} "$SERVICE"; then
TMP="$SERVICE.tun6.$$"
patch_setup
printf '%s' ${shellQuote(buildF50Tun6CompatFunctions())} > "$FUNCTIONS" || exit 1
awk -v functions="$FUNCTIONS" '
  /^f50_prepare_tun6_stack\\(\\) \\{/ { skipping=1 }
  /^f50_check_mips_version\\(\\) \\{/ { skipping=1 }
  skipping { if($0 ~ /^#[[:space:]]*KANO_(TUN6_)?TUN_STACK_COMPAT=[0-9]+$/) skipping=0; next }
  $0 ~ /^#[[:space:]]*KANO_TUN_(AUTO_MIPS|IPV6_RETURN)=[0-9]+$/ { next }
  $0 == "f50_prepare_tun6_stack \\"$action\\" || exit 1" || $0 == "    f50_finish_tun6_stack || exit 1" { next }
  $0 == "f50_check_tun_stack \\"$action\\" || exit 1" || $0 == "f50_prepare_tun_stack \\"$action\\" || exit 1" || $0 == "f50_prepare_tun_stack \\"$@\\" || exit 1" || $0 == "    f50_finish_tun_stack || exit 1" { next }
  $0 == "action=$1" { while ((getline line < functions) > 0) print line; close(functions); helpers++ }
  $0 == "f50_save_original_config \\"$action\\" || exit 1" { print "f50_check_tun_stack \\"$action\\" || exit 1"; checked++ }
  { print }
  $0 == "f50_restore_original_config || exit 1" { print "f50_prepare_tun_stack \\"$@\\" || exit 1"; prepared++ }
  $0 == "    repair_panel_config || { echo F50_SERVICE_FINALIZED=0; exit 1; }" { print "    f50_finish_tun_stack || exit 1"; finalized++ }
  END { if(helpers!=1 || prepared!=1 || finalized!=1 || checked!=1 || skipping) exit 1 }
' "$SERVICE" > "$TMP" || exit 1
patch_finish
fi
if ! grep -qx ${shellQuote(f50ServicePatchMarker('KANO_IPV6_SUFFIX_LAN_ONLY'))} "$SERVICE" ||
   ! grep -qx ${shellQuote(f50ServicePatchMarker('KANO_IPV6_DNS_SPLIT'))} "$SERVICE"; then
TMP="$SERVICE.dns.$$"
patch_setup
printf '%s' ${shellQuote(dnsCompat)} > "$FUNCTIONS" || exit 1
awk -v functions="$FUNCTIONS" -v retry_gate=${shellQuote(bootRetryGate)} -v stop_gate=${shellQuote(bootStopGate)} -v repair_gate=${shellQuote(repairGate)} '
  /^f50_disable_unsupported_ipv6_dns_hijack\\(\\) \\{/ { legacy=1 }
  legacy { if($0 ~ /^#[[:space:]]*KANO_IPV6_DNS_SPLIT=[0-9]+$/) legacy=0; next }
  /^disable_unsupported_ipv6_dns_hijack\\(\\) \\{/ {
    while ((getline line < functions) > 0) print line
    close(functions); helpers++; skipping=1; next
  }
  skipping { if($0=="}") skipping=0; next }
  $0 == retry_gate || $0 == stop_gate || $0 == repair_gate { next }
  /^  code=\\$\\(.*--max-time 20 -K / && !panel_retry {
    print "  for panel_attempt in 1 2 3; do"; retrying=1
  }
  $0 == "  for panel_attempt in 1 2 3; do" { panel_retry=1 }
  retrying && $0 == "  reload_rc=$?" {
    print
    print "    [ \\"$reload_rc\\" = 7 ] && [ \\"$panel_attempt\\" != 3 ] || break"
    print "    sleep 1"
    print "  done"; retrying=0; next
  }
  /^#[[:space:]]*KANO_ORIGINAL_CONFIG_PRESERVATION=[0-9]+$/ {
    print retry_gate
    boot_gate++
  }
  $0 == "action=$1" {
    print
    print stop_gate
    print repair_gate
    stopped_gate++
    next
  }
  $0 == "\\"$binary\\" \\"$@\\"" { print "f50_run_controller \\"$@\\""; calls++; next }
  $0 == "f50_run_controller \\"$@\\"" { calls++ }
  { print }
  END { if(helpers!=1 || calls!=1 || boot_gate!=1 || stopped_gate!=1 || skipping || legacy) exit 1 }
' "$SERVICE" > "$TMP" || exit 1
patch_finish
fi
) || exit 1
sh -n "$F50_SERVICE_CANDIDATE" || exit 1
service_mode=$(stat -c '%a' "$F50_SERVICE_TARGET") || exit 1
case "$service_mode" in ''|*[!0-7]*) exit 1;; esac
chmod "$service_mode" "$F50_SERVICE_CANDIDATE" || exit 1
[ "$(sha256sum "$F50_SERVICE_TARGET" | awk '{print $1}')" = "$F50_SERVICE_OLD_HASH" ] || { echo F50_ERROR=service_patch_target_changed; exit 1; }
if ! cmp -s "$F50_SERVICE_CANDIDATE" "$F50_SERVICE_TARGET"; then
  F50_SERVICE_NEW_HASH=$(sha256sum "$F50_SERVICE_CANDIDATE" | awk '{print $1}')
  F50_SERVICE_COMMITTED=1
  mv -f "$F50_SERVICE_CANDIDATE" "$F50_SERVICE_TARGET" || exit 1
  [ "$(sha256sum "$F50_SERVICE_TARGET" | awk '{print $1}')" = "$F50_SERVICE_NEW_HASH" ] && sh -n "$F50_SERVICE_TARGET" || { echo F50_ERROR=service_patch_verify; exit 1; }
fi
echo F50_SERVICE_PATCH_COMMITTED=1
)`;
}
async function ensureOriginalSubscriptionService() {
  const res = await runShellWithRoot(buildF50OriginalServicePatchScript(), 10000);
  return !!res.success;
}
// @f50-section:end service_compat
