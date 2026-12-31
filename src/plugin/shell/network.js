// @part rules
function buildF50NetworkHelpers() { return `${buildF50TableProbe()}f50_save() {
  fw_ipt=$1; fw_out=$2; fw_save="\${fw_ipt}-save"
  if command -v "$fw_save" >/dev/null 2>&1; then
    if f50_limit 5 "$fw_save" > "$fw_out" 2> "$fw_out.err"; then rm -f "$fw_out.err"; return 0; fi
    fw_err=$(cat "$fw_out.err"); rm -f "$fw_out.err"
    f50_table_absent "$fw_err" && { : > "$fw_out"; return 0; }
    printf 'F50_CLEAN_ERROR=%s_snapshot_failed\\n' "$fw_ipt"; return 1
  fi
  if ! command -v "$fw_ipt" >/dev/null 2>&1; then
    if [ "$fw_ipt" = ip6tables ] && [ ! -e "$F50_PROC/net/if_inet6" ]; then : > "$fw_out"; return 0; fi
    printf 'F50_CLEAN_ERROR=%s_missing\\n' "$fw_ipt"; return 1
  fi
  : > "$fw_out"
  for fw_table in mangle nat filter raw; do
    fw_text=$(f50_limit 7 "$fw_ipt" -w 5 -t "$fw_table" -S 2>&1); fw_rc=$?
    if [ "$fw_rc" != 0 ]; then
      f50_table_absent "$fw_text" && continue
      printf 'F50_CLEAN_ERROR=%s_%s_unreadable\\n' "$fw_ipt" "$fw_table"; return 1
    fi
    printf '*%s\\n%s\\nCOMMIT\\n' "$fw_table" "$fw_text" >> "$fw_out"
  done
}
f50_firewall_plan() {
  # Tokenize save/-S output without eval; comments can contain spaces, quotes and fake '-j' text.
  awk -v bin="$1" '
  function owned(c){return c ~ /^KANO_F50_(PRE|DNS|FWD|POST|INPUT)$/ || c ~ /^KANO_(POLICY_PRE|POLICY|DNS_HIJACK|DNS|QUIC_BLOCK|QUIC|MAC_BYPASS|PR_FWD)(_A|_B)?$/}
  function words(s,a, i,c,q,esc,k,v,started){
    for(i in a)delete a[i]; k=0;v="";q="";esc=0;started=0;
    for(i=1;i<=length(s);i++){c=substr(s,i,1);
      if(esc){v=v c;esc=0;started=1;continue}
      if(c=="\\\\"&&q!="\\047"){esc=1;started=1;continue}
      if(q!=""){if(c==q)q="";else v=v c;started=1;continue}
      if(c=="\\047"||c=="\\042"){q=c;started=1;continue}
      if(c==" "||c=="\\t"){if(started){a[++k]=v;v="";started=0};continue}
      v=v c;started=1
    }
    if(q!=""||esc)return -1; if(started)a[++k]=v;return k
  }
  function arg(s){if(s ~ /[\\r\\n]/){bad=1;return};print "a" s}
  function begin(){print "@";arg(bin);arg("-t");arg(table)}
  /^\\*/{table=substr($0,2);if(table !~ /^(mangle|nat|filter|raw|security)$/)bad=1;next}
  /^:/ {c=substr($1,2);if(owned(c))chains[table SUBSEP c]=1;next}
  /^-N /{if(owned($2))chains[table SUBSEP $2]=1;next}
  /^-A /{
    n=words($0,a);if(n<2){bad=1;next};target=""
    for(i=3;i<n;i++){if(a[i]=="--comment"){i++;continue};if(a[i]=="-j"||a[i]=="-g")target=a[i+1]}
    if(!owned(a[2])&&owned(target)){begin();arg("-D");for(i=2;i<=n;i++)arg(a[i]);print "!"}
  }
  END{
    for(c in chains){split(c,p,SUBSEP);table=p[1];begin();arg("-F");arg(p[2]);print "!"}
    for(c in chains){split(c,p,SUBSEP);table=p[1];begin();arg("-X");arg(p[2]);print "!"}
    if(bad)exit 2
  }' "$2" > "$3" || { echo F50_CLEAN_ERROR=firewall_snapshot_parse_failed; return 1; }
}
f50_ip_snapshot() {
  rt_file=$1; shift
  if f50_limit 4 ip "$@" > "$rt_file" 2> "$rt_file.err"; then rm -f "$rt_file.err"; return 0; fi
  rt_err=$(cat "$rt_file.err"); rm -f "$rt_file.err"
  f50_table_absent "$rt_err" && { : > "$rt_file"; return 0; }
  echo F50_CLEAN_ERROR=route_snapshot_failed; return 1
}
f50_routes_plan() {
  awk -v family="$1" '
  function val(k, i){for(i=2;i<NF;i++)if($i==k)return $(i+1);return ""}
  function canonical( i,k){
    if(val("from")!="all")return 0;
    for(i=2;i<=NF;i++){
      k=$i;
      if(k ~ /^\\[.*\\]$/)continue;
      if(k=="proto"||k=="protocol"){i++;continue}
      if(k=="from"||k=="fwmark"||k=="iif"||k=="lookup"){i++;continue}
      return 0
    }
    return 1
  }
  function arg(s){print "a" s}
  function begin(){print "@";arg("ip");arg(family)}
  FNR==NR{
    t=val("lookup");p=$1;sub(/:$/,"",p);m=val("fwmark");d=val("iif");
    # ip rule show may append display-only tokens such as [detached]; rebuild commands from owned fields only.
    if(canonical()&&d==""&&p=="1777"&&t=="17666"&&(m=="0x10000000/0x10000000"||m=="268435456/268435456")){
      begin();arg("rule");arg("del");arg("pref");arg(p);arg("fwmark");arg(m);arg("lookup");arg(t);print "!"
    } else if(canonical()&&m==""&&p=="1776"&&t=="17667"&&(d=="lo"||d=="KanoTun")){
      begin();arg("rule");arg("del");arg("pref");arg(p);arg("iif");arg(d);arg("lookup");arg(t);print "!"
    }
    else if(t=="17666"||t=="17667")foreign[t]=1;
    next
  }
  {t=val("table");if((t=="17666"||t=="17667")&&val("proto")=="242")routes[t]=1}
  END{for(t in routes){if(foreign[t]){bad=1;continue};begin();arg("route");arg("flush");arg("table");arg(t);arg("proto");arg("242");print "!"};if(bad)exit 3}
  ' "$2" "$3" > "$4" || { echo F50_CLEAN_ERROR=owned_route_table_still_used_by_foreign_rule; return 1; }
}
f50_network_snapshot() {
  nw_dir=$1
  mkdir -p "$nw_dir" || return 1
  : > "$nw_dir/plan"
  for nw_bin in iptables ip6tables; do
    f50_save "$nw_bin" "$nw_dir/$nw_bin.save" || return 1
    f50_firewall_plan "$nw_bin" "$nw_dir/$nw_bin.save" "$nw_dir/$nw_bin.plan" || return 1
    cat "$nw_dir/$nw_bin.plan" >> "$nw_dir/plan" || return 1
  done
  for nw_family in 4 6; do
    f50_ip_snapshot "$nw_dir/rules$nw_family" -"$nw_family" rule show || return 1
    f50_ip_snapshot "$nw_dir/routes$nw_family" -"$nw_family" route show table all || return 1
    # A sentinel ensures NR/FNR still distinguishes an empty rule set from the route file.
    printf '\\n' >> "$nw_dir/rules$nw_family"
    f50_routes_plan -"$nw_family" "$nw_dir/rules$nw_family" "$nw_dir/routes$nw_family" "$nw_dir/ip$nw_family.plan" || return 1
    cat "$nw_dir/ip$nw_family.plan" >> "$nw_dir/plan" || return 1
  done
  f50_ip_snapshot "$nw_dir/links" -o link show || return 1
  if awk '$2 ~ /^KanoTun(:|@)/{found=1} END{exit !found}' "$nw_dir/links"; then
    if [ -r "$F50_SYSNET/KanoTun/tun_flags" ] && awk '
      {dev="";tab="";proto="";for(i=1;i<NF;i++){if($i=="dev")dev=$(i+1);if($i=="table")tab=$(i+1);if($i=="proto")proto=$(i+1)}
       if(dev=="KanoTun"&&(tab=="17666"||tab=="17667")&&proto=="242")found=1}
      END{exit !found}' "$nw_dir/routes4" "$nw_dir/routes6"; then
      printf '@\\naip\\nalink\\nadelete\\naKanoTun\\n!\\n' >> "$nw_dir/plan"
    else
      echo F50_CLEAN_ERROR=tun_ownership_unverified
      return 1
    fi
  fi
}
f50_execute_plan() {
  plan_file=$1; plan_bad=0; set --
  while IFS= read -r plan_line; do
    case "$plan_line" in
      @) set -- ;;
      a*) set -- "$@" "\${plan_line#a}" ;;
      '!')
        case "$1" in ip) ;; iptables|ip6tables) plan_bin=$1; shift; set -- "$plan_bin" -w 5 "$@" ;; *) echo F50_CLEAN_ERROR=invalid_cleanup_command; return 1 ;; esac
        plan_output=$(f50_limit 7 "$@" 2>&1); plan_rc=$?
        if [ "$plan_rc" != 0 ]; then
          printf 'F50_CLEAN_ERROR=network_delete_failed:%s:rc=%s\\n' "$1" "$plan_rc"
          printf '%s\\n' "$plan_output" | f50_redact
          plan_bad=1
        fi
        ;;
    esac
  done < "$plan_file"
  [ "$plan_bad" = 0 ]
}
`; }
// @f50-section:start network_blocks
// @f50-section:start network_compat
function buildF50NetworkCompatHelpers() {
  const includeFullDns = arguments[0] !== false;
  const dnsCompat = includeFullDns
    ? buildF50Ipv6DnsCompatFunctions()
    : buildF50Ipv6DnsCompatFunctions().split('\nf50_dns_restore_options() {')[0];
  return `${f50ServicePatchMarker('KANO_TUN_RULE_CLEANUP')}
f50_drop_detached_tun_rules() {
  case "$1" in stop|recover|restart) tun_cleanup_active=1 ;; *) tun_cleanup_active=0 ;; esac
  for detached_family in 4 6; do
    detached_rules=$(ip -"$detached_family" rule show 2>/dev/null) || continue
    tun_rule_fields=$(printf '%s\\n' "$detached_rules" | awk -v active="$tun_cleanup_active" '
      {
        p=$1; sub(/:$/, "", p); src=""; dev=""; table=""; detached=0; foreign=0
        for(i=2;i<=NF;i++) {
          k=$i
          if(k=="[detached]") { detached=1; continue }
          if(k ~ /^\\[.*\\]$/) continue
          if(k=="from") { src=$(++i); continue }
          if(k=="iif") { dev=$(++i); continue }
          if(k=="lookup") { table=$(++i); continue }
          if(k=="proto" || k=="protocol") { i++; continue }
          foreign=1
        }
        if(!foreign && p=="1776" && src=="all" && dev=="KanoTun" && table=="17667" && (active==1 || detached))
          print p, dev, table
      }') || return 1
    [ -n "$tun_rule_fields" ] || continue
    printf '%s\\n' "$tun_rule_fields" | while read -r tun_pref tun_iif tun_table; do
      ip -"$detached_family" rule del pref "$tun_pref" iif "$tun_iif" lookup "$tun_table" || {
        echo "F50_ERROR=detached_tun_rule_cleanup_failed_ipv$detached_family"
        exit 1
      }
    done || return 1
  done
  return 0
}
${dnsCompat}`; }
// @f50-section:end network_compat
// @part ownership
  const buildOwnedCoreFunctions = () => `
CORE=${shellQuote(CLASH_CORE)}
kano_is_owned_core() (
  case "$1" in ''|*[!0-9]*) exit 1 ;; esac
  exe="$(readlink "/proc/$1/exe" 2>/dev/null)"
  case "$exe" in "$CORE"|"$CORE (deleted)") ;; *) exit 1 ;; esac
  if [ "$2" != all ]; then
    cmd="$(tr '\\0' ' ' < "/proc/$1/cmdline" 2>/dev/null)"
    case " $cmd " in *" -t "*|*" --test "*) exit 1 ;; esac
  fi
)
kano_core_pids() (
  found=0
  candidates="$(pidof Clash.Core 2>/dev/null) $(pidof mihomo 2>/dev/null)"
  for pid in $candidates; do
    if kano_is_owned_core "$pid" "$1"; then printf '%s\\n' "$pid"; found=1; fi
  done
  [ "$found" = 0 ] || exit 0
  for p in /proc/[0-9]*; do
    IFS= read -r name < "$p/comm" 2>/dev/null || continue
    case "$name" in Clash.Core|mihomo) ;; *) continue ;; esac
    pid="\${p##*/}"
    kano_is_owned_core "$pid" "$1" && printf '%s\\n' "$pid"
  done
  exit 0
)
find_runtime_pid() {
  kano_core_pids runtime | head -n 1
}
`;




  const removePluginOwnedArtifactsCmd = () => `(
  cleanup_rc=0
  for lock in /dev/kano_boot_write.lock /dev/kano_clash_boot.lock /dev/kano_policy_apply.lock; do
    [ -d "$lock" ] || continue
    owner="$(cat "$lock/pid" 2>/dev/null)"
    case "$owner" in
      ''|*[!0-9]*) rm -rf "$lock" || cleanup_rc=1 ;;
      *) if kill -0 "$owner" 2>/dev/null; then echo "UNINSTALL_LOCK_BUSY:$lock"; cleanup_rc=1
         else rm -rf "$lock" || cleanup_rc=1; fi ;;
    esac
  done
  [ "$cleanup_rc" -eq 0 ] || { echo KANO_ERROR_STAGE=uninstall_artifact_cleanup; echo KANO_ERROR_CODE=artifact_remains; }
  exit "$cleanup_rc"
)`;
