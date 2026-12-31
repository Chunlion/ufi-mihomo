// @f50-section:start ipv6_dns_compat
function buildF50Ipv6DnsCompatFunctions() {
  // The DNS fallback temporarily disables the controller's single hijack flag under the lease.
  return `f50_disable_unsupported_ipv6_dns_hijack() {
  compat_options="${F50_ROOT_FALLBACK}/Policy/options.conf"
  [ -r "$compat_options" ] || return 0
  grep -qx 'ipv6=on' "$compat_options" || return 0
  grep -qx 'dns_hijack=on' "$compat_options" || return 0
  if grep -qx 'traffic_mode=off' "$compat_options"; then return 0; fi
  f50_ipv6_nat_unavailable || return 0
  echo F50_WARNING=ipv6_nat_unavailable_ipv4_dns_preserved
}
${buildF50TableProbe()}f50_ipv6_nat_unavailable() {
  f50_nat_probe=$(ip6tables -w 5 -t nat -S 2>&1) && return 1
  f50_table_absent "$f50_nat_probe"
}
f50_dns_restore_options() {
  [ -e "$f50_dns_backup" ] || return 0
  [ -f "$f50_dns_backup" ] && [ ! -L "$f50_dns_backup" ] && [ ! -L "$f50_dns_options" ] || {
    echo F50_ERROR=ipv6_dns_options_unsafe; return 1
  }
  cp -p "$f50_dns_backup" "$f50_dns_options.restore.$$" &&
    mv -f "$f50_dns_options.restore.$$" "$f50_dns_options" && rm -f "$f50_dns_backup" || {
      echo F50_ERROR=ipv6_dns_options_restore_failed; return 1
    }
}
f50_dns4_address() {
  printf '%s\\n' "$1" | awk '
    {n=split($0,p,"/"); if(n>2 || p[1] !~ /^[0-9.]+$/ || (n==2 && (p[2] !~ /^[0-9]+$/ || p[2]>32))) exit 1
     if(split(p[1],o,".")!=4) exit 1
     for(i=1;i<=4;i++) if(o[i]=="" || length(o[i])>3 || o[i]>255) exit 1}
  '
}
f50_dns4_rule() {
  if [ "$dns4_action" = verify ]; then
    iptables -w 5 -t nat -C "$@" || { echo F50_ERROR=ipv4_dns_rule_missing; return 1; }
  else
    printf '%s' '-A' >> "$dns4_batch" || return 1
    printf ' %s' "$@" >> "$dns4_batch" || return 1
    printf '\\n' >> "$dns4_batch" || return 1
  fi
}
f50_ipv4_dns_rules() {
  dns4_action=$1
  dns4_port=$(sed -n 's/^dns_port=//p' "$f50_dns_options" | head -1)
  dns4_port=\${dns4_port:-1053}
  case "$dns4_port" in *[!0-9]*|'') echo F50_ERROR=invalid_dns_port; return 1;; esac
  [ "$dns4_port" -ge 1 ] && [ "$dns4_port" -le 65535 ] || { echo F50_ERROR=invalid_dns_port; return 1; }
  dns4_mode=$(sed -n 's/^traffic_mode=//p' "$f50_dns_options" | head -1)
  dns4_interfaces=$(iptables -w 5 -t mangle -S PREROUTING | awk '
    $1=="-A" && $2=="PREROUTING" {
      iface=""; owned=0
      for(i=3;i<=NF;i++) { if($i=="-i") iface=$(i+1); if($i=="-j" && $(i+1)=="KANO_F50_PRE") owned=1 }
      if(owned && iface!="" && !seen[iface]++) print iface
    }') || return 1
  [ -n "$dns4_interfaces" ] || { echo F50_ERROR=ipv4_dns_lan_missing; return 1; }
  if [ "$dns4_action" = apply ]; then
    dns4_existing=$(iptables -w 5 -t nat -S) || return 1
    printf '*nat\\n:KANO_F50_DNS - [0:0]\\n' > "$dns4_batch" || return 1
    printf '%s\\n' "$dns4_existing" | awk '$1=="-A" && $2=="PREROUTING" {
      for (i=3; i<NF; i++) if ($i=="-j" && $(i+1)=="KANO_F50_DNS") {sub(/^-A /,"-D "); print; break}
    }' >> "$dns4_batch" || return 1
  fi
  if [ "$dns4_mode" = tproxy ] && [ -r "$f50_dns_root/Policy/device_bypass.txt" ]; then
    tr -d '\\r' < "$f50_dns_root/Policy/device_bypass.txt" | sed 's/#.*//;/^[[:space:]]*$/d' |
      while read -r dns4_device; do
        case "$dns4_device" in
          *:*)
            if printf '%s\\n' "$dns4_device" | grep -Eq '^([[:xdigit:]]{2}:){5}[[:xdigit:]]{2}$'; then
              for dns4_protocol in udp tcp; do
                f50_dns4_rule KANO_F50_DNS -m mac --mac-source "$dns4_device" -p "$dns4_protocol" --dport 53 -j ACCEPT || exit 1
              done
            fi ;;
          *)
            f50_dns4_address "$dns4_device" || { echo F50_ERROR=invalid_dns_bypass_address; exit 1; }
            for dns4_protocol in udp tcp; do
              f50_dns4_rule KANO_F50_DNS -s "$dns4_device" -p "$dns4_protocol" --dport 53 -j ACCEPT || exit 1
            done ;;
        esac
      done || return 1
  fi
  if [ "$dns4_mode" = tun ] && grep -qx 'private_route_enabled=on' "$f50_dns_options"; then
    for dns4_cidr in $(sed -n 's/^private_route_cidrs=//p' "$f50_dns_options"); do
      case "$dns4_cidr" in *:*) continue;; esac
      f50_dns4_address "$dns4_cidr" || { echo F50_ERROR=invalid_dns_private_route; return 1; }
      f50_dns4_rule KANO_F50_DNS -d "$dns4_cidr" -j ACCEPT || return 1
    done
  fi
  for dns4_protocol in udp tcp; do
    f50_dns4_rule KANO_F50_DNS -p "$dns4_protocol" --dport 53 -j REDIRECT --to-ports "$dns4_port" || return 1
  done
  f50_dns4_rule KANO_F50_DNS -j RETURN || return 1
  for dns4_interface in $dns4_interfaces; do
    for dns4_protocol in udp tcp; do
      f50_dns4_rule PREROUTING -i "$dns4_interface" -p "$dns4_protocol" --dport 53 -j KANO_F50_DNS || return 1
    done
  done
  if [ "$dns4_action" = apply ]; then
    printf 'COMMIT\\n' >> "$dns4_batch" || return 1
    iptables-restore -w 5 -n < "$dns4_batch" || { echo F50_ERROR=ipv4_dns_apply_failed; return 1; }
    f50_ipv4_dns_rules verify || return 1
  fi
  echo F50_IPV4_DNS_VERIFIED=1
}
f50_ipv6_interface_addresses() {
  v6_rows=$(ip -6 -o addr show dev "$1" scope global 2>/dev/null) || return 1
  printf '%s\\n' "$v6_rows" | awk '$3=="inet6"&&$4~/\\/64$/&&$0!~/(^|[[:space:]])(deprecated|tentative|dadfailed)([[:space:]]|$)/{a=$4;sub(/\\/.*/,"",a);if(a~/^[0-9a-fA-F:]+$/&&tolower(a)!~/^(fe[89ab]|fc|fd|ff|::)/&&!s[a]++)print a}'
}
f50_ipv6_lan_addresses() {
  lan_addresses=$(f50_ipv6_interface_addresses br0); lan_rc=$?
  if [ "$lan_rc" != 0 ] && [ -d /sys/class/net/br0 ]; then return 1; fi
  if [ -n "$lan_addresses" ]; then printf '%s\\n' "$lan_addresses"; return; fi
  lan_bridge=''
  for lan_path in /sys/class/net/*/bridge; do
    [ -d "$lan_path" ] || continue
    lan_name=\${lan_path%/bridge}; lan_name=\${lan_name##*/}
    case "$lan_name" in br0|KanoTun) continue ;; esac
    [ -z "$lan_bridge" ] || return "$lan_rc"
    lan_bridge=$lan_name
  done
  if [ -n "$lan_bridge" ]; then f50_ipv6_interface_addresses "$lan_bridge"; else return "$lan_rc"; fi
}
f50_expand_ipv6_bypass_suffixes() {
  r=\${1:-${F50_ROOT_FALLBACK}}; sf="$r/Policy/ipv6_bypass_suffixes.txt"; bf="$r/Policy/device_bypass.txt"
  [ -f "$sf" ] && [ ! -L "$sf" ] || return 0
  [ ! -L "$bf" ] || { echo F50_ERROR=invalid_device_bypass_path; return 1; }
  sl=$(tr -d '\\r' < "$sf" 2>/dev/null | sed 's/#.*//;s/[[:space:]]//g;/^$/d')
  pa=""; se=""
  if [ -n "$sl" ]; then
    pa=$(f50_ipv6_lan_addresses) || { echo F50_WARNING=ipv6_bypass_probe_failed; return 0; }
  fi
  if [ -z "$pa" ]; then
    if [ "$2" = check ]; then
      if grep -q 'kano-v6-suffix$' "$bf" 2>/dev/null; then return 2; fi
      return 0
    fi
    if [ -f "$bf" ] && grep -q '#[[:space:]]*kano-v6-suffix[[:space:]]*$' "$bf" 2>/dev/null; then
      tf="$bf.sfx.$$"
      awk '!/#[[:space:]]*kano-v6-suffix[[:space:]]*$/' "$bf" > "$tf" && chmod 600 "$tf" 2>/dev/null && mv -f "$tf" "$bf" || { rm -f "$tf"; return 1; }
    fi
    [ -z "$sl" ] || echo F50_WARNING=ipv6_bypass_prefix_unavailable
    return 0
  fi
  se=$(printf '%s\\n' "$sl" | awk -v pa="$pa" '
    function hv(s, i,v){v=0;for(i=1;i<=length(s);i++)v=v*16+index("0123456789abcdef",substr(s,i,1))-1;return v}
    function e6(a,o, sd,l,rn,nl,nr,i){
      for(i=1;i<=8;i++)o[i]=0;a=tolower(a)
      if(index(a,"::")){if(gsub(/::/,"::",a)>1)return 0;split(a,sd,"::");nl=sd[1]==""?0:split(sd[1],l,":");nr=sd[2]==""?0:split(sd[2],rn,":");if(nl+nr>8)return 0;for(i=1;i<=nl;i++){if(l[i]!~/^[0-9a-f]{1,4}$/)return 0;o[i]=hv(l[i])}for(i=1;i<=nr;i++){if(rn[i]!~/^[0-9a-f]{1,4}$/)return 0;o[8-nr+i]=hv(rn[i])}}
      else{if(split(a,l,":")!=8)return 0;for(i=1;i<=8;i++){if(l[i]!~/^[0-9a-f]{1,4}$/)return 0;o[i]=hv(l[i])}}
      return 1
    }
    function f6(a, i,cs,cl,bs,bl,o){
      bl=0;cl=0;for(i=1;i<=8;i++)if(!a[i]){if(!cl)cs=i;if(++cl>bl){bs=cs;bl=cl}}else cl=0
      if(bl<2)bl=0;o=""
      for(i=1;i<=8;i++){if(bl&&i==bs){o=o "::";i+=bl-1;continue};o=o (o==""||substr(o,length(o)-1)=="::"?"":":") sprintf("%x",a[i])}
      return o
    }
    BEGIN{np=split(pa,plist,"\\n");pc=0;for(j=1;j<=np;j++){if(plist[j]=="")continue;if(!e6(plist[j],pt))exit 1;pc++;for(i=1;i<=4;i++)px[pc,i]=pt[i]}if(!pc)exit 1}
    /^::[0-9a-fA-F:]+$/{if(!e6($0,s)||s[1]||s[2]||s[3]||s[4]||(!s[5]&&!s[6]&&!s[7]&&s[8]<2))next;for(j=1;j<=pc;j++){for(i=1;i<=4;i++)s[i]=px[j,i];ip=f6(s);if(!u[ip]++)print ip " # kano-v6-suffix"}}
  ') || { echo F50_ERROR=ipv6_bypass_suffix_expand_failed; return 1; }
  se=$(printf '%s\\n' "$se" | LC_ALL=C sort -u) || return 1
  if [ "$2" = check ]; then
    [ "$se" = "$(grep 'kano-v6-suffix$' "$bf" 2>/dev/null | LC_ALL=C sort -u)" ] || return 2
    return 0
  fi
  mkdir -p "$r/Policy" || return 1
  sb=""; [ -f "$bf" ] && sb=$(tr -d '\\r' < "$bf" | awk '!/#[[:space:]]*kano-v6-suffix[[:space:]]*$/&&!/^[[:space:]]*$/')
  sn="$bf.sfx.$$"
  { [ -z "$sb" ] || printf '%s\\n' "$sb"; [ -z "$se" ] || printf '%s\\n' "$se"; } > "$sn" && chmod 600 "$sn" 2>/dev/null || { rm -f "$sn"; return 1; }
  mv -f "$sn" "$bf" || { rm -f "$sn"; return 1; }
  echo F50_IPV6_SUFFIX_SYNCED=1
}
# Distinguish a missing core from an unreadable process or a configuration test.
f50_core_pid() (
  proc=\${F50_PROC:-/proc}
  [ -r "$proc/self/stat" ] && command -v pidof >/dev/null || exit 2
  for pid in $(pidof Clash.Core mihomo 2>/dev/null); do
    exe=$(readlink "$proc/$pid/exe") || exit 2
    [ "$exe" = "$CLASH_ROOT/Proxy/Clash.Core" ] || exit 2
    args=$(tr '\\000' '\\n' < "$proc/$pid/cmdline") || exit 2
    printf '%s\\n' "$args" | grep -qx -- '-t' && exit 2
    echo "$pid"; exit 0
  done
  # A renamed process must not be mistaken for a crash.
  ls -l "$proc"/[0-9]*/exe 2>/dev/null | grep -Fq "$CLASH_ROOT/Proxy/Clash.Core" && exit 2
  exit 1
)
f50_dns_port() {
  port=$(sed -n 's/^dns_port=//p' "$1" | head -1)
  port=\${port:-1053}
  case "$port" in *[!0-9]*) return 1;; esac
  [ "$port" -ge 1 ] && [ "$port" -le 65535 ]
}
f50_dns_sockets() (
  proc=\${F50_PROC:-/proc}
  [ -r "$proc/net/tcp" ] && [ -r "$proc/net/udp" ] || { echo unknown; exit; }
  fds=$(ls -l "$proc/$1/fd/" 2>/dev/null) || { echo unknown; exit; }
  hex=$(printf '%04X' "$2")
  set -- "$proc/net/tcp" "$proc/net/udp"
  for proto in tcp6 udp6; do
    if [ -e "$proc/net/$proto" ]; then set -- "$@" "$proc/net/$proto"; fi
  done
  state=$(printf '%s\\n' "$fds" | awk -v port="$hex" '
    FILENAME=="-" {if($NF~/^socket:/){gsub(/[^0-9]/,"",$NF);owned[$NF]=1};next}
    $2 ~ (":" port "$") && ($4=="0A" || $4=="07") {
      if(!($10 in owned)) foreign=1
      else if($2 ~ /^0+:/) {if($4=="0A")tcp=1;else udp=1}
    }
    END{print foreign?"conflict":tcp&&udp?"ready":"missing"}
  ' - "$@" 2>/dev/null) || state=unknown
  echo "$state"
)
# A www.baidu.com IN A question, transaction 0x4635. TCP carries a two-byte length.
f50_dns_query() (
  for tool in nc timeout od; do command -v "$tool" >/dev/null || { echo untested; exit; }; done
  proto=$1; dest=$2; offset=0; set --
  if [ "$proto" = udp ]; then set -- -u; else offset=2; fi
  {
    [ "$offset" = 0 ] || printf '\\000\\037'
    printf '\\106\\065\\001\\000\\000\\001\\000\\000\\000\\000\\000\\000\\003www\\005baidu\\003com\\000\\000\\001\\000\\001'
  } | timeout 2 nc "$@" -w 2 127.0.0.1 "$dest" 2>/dev/null |
    od -An -tu1 -N 48 | awk -v o="$offset" '
      {for(i=1;i<=NF;i++)b[++n]=$i}
      END{
        if(!n)print "no_reply"
        else if(n<o+12 || b[o+1]!=70 || b[o+2]!=53 || b[o+3]<128)print "invalid"
        else if(b[o+4]%16)print "rcode_" b[o+4]%16
        else if(int(b[o+3]/2)%2)print "truncated"
        else print (b[o+7]+b[o+8]>0 && n>o+31)?"ok":"empty"
      }'
)
f50_dns_ready() (
  f50_dns_port "$1" || exit 1
  pid=$(f50_core_pid) || exit 1
  [ "$(f50_dns_sockets "$pid" "$port")" = ready ] || exit 1
  for proto in udp tcp; do
    case "$(f50_dns_query "$proto" "$port")" in
      ok|untested) ;;
      *) exit 1 ;;
    esac
  done
)
f50_dns_rules_state() (
  rules=$("\${2:-iptables}" -w 1 -t nat -S 2>/dev/null) || { echo unknown; exit; }
  printf '%s\\n' "$rules" | awk -v port="$1" '
    $1=="-A" && ($2=="PREROUTING" || $2=="KANO_F50_DNS") {
      p=d=j=to=""
      for(i=3;i<NF;i++){
        if($i=="-p")p=$(i+1)
        if($i=="--dport")d=$(i+1)
        if($i=="-j")j=$(i+1)
        if($i=="--to-ports")to=$(i+1)
      }
      if($2=="PREROUTING"){
        if(j=="KANO_F50_DNS"){if(p=="")jump["udp"]=jump["tcp"]=1;else jump[p]=1}
        else if(d==53 && !jump[p] && (j=="REDIRECT" || j=="DNAT" || j=="ACCEPT" || j=="RETURN"))early=1
      }else if(d==53 && j=="REDIRECT" && to==port)redirect[p]=1
    }
    END{print early?"order":!jump["udp"]&&!jump["tcp"]?"absent":jump["udp"]&&jump["tcp"]&&redirect["udp"]&&redirect["tcp"]?"ready":"partial"}'
)
f50_dns_report() (
  opt="$CLASH_ROOT/Policy/options.conf"
  f50_dns_port "$opt" || exit 1
  echo "DNS_PORT=$port"
  echo "DNS_RULES=$(f50_dns_rules_state "$port")"
  pid=$(f50_core_pid) || { echo DNS_SOCKET=unknown; exit 0; }
  sockets=$(f50_dns_sockets "$pid" "$port")
  echo "DNS_SOCKET=$sockets"
  [ "$sockets" = ready ] || exit 0
  echo "DNS_UDP=$(f50_dns_query udp "$port")"
  echo "DNS_TCP=$(f50_dns_query tcp "$port")"
)
f50_watch_owner() {
  [ ! -e "$1/stopped" ] && [ -r "$1/.ipv6-watch" ] && read -r owner < "$1/.ipv6-watch" &&
    [ "$owner" = "$2" ] && grep -Eq '^traffic_mode=(tun|tproxy)$' "$1/options.conf"
}
# Read-only address/route checks shared by TUN verification and the watcher.
f50_tun6_prefixes() (
  tun6_addresses=$(ip -6 -o addr show scope global 2>/dev/null) || exit 2
  printf '%s\\n' "$tun6_addresses" | awk '$2=="KanoTun" && $3=="inet6" && $4 ~ /^[0-9a-fA-F:]+\\/[0-9]+$/ && $4 !~ /^[fF][eE]80:/ && !seen[$4]++ {print $4}' || exit 3
)
f50_tun6_verify_route() (
  tun6_return=$(ip -6 route show table 17667 exact "$1" 2>/dev/null) || exit 2
  printf '%s\\n' "$tun6_return" | awk '
        $1 ~ /:/ {dev="";proto="";for(i=2;i<NF;i++){if($i=="dev")dev=$(i+1);if($i=="proto")proto=$(i+1)}
          if(dev=="KanoTun" && proto=="242")found=1}
        END{exit !found}'
)
f50_watch_ipv6_reason() (
  opt=$1; wan=$2; pid=$3
  grep -qx 'ipv6=on' "$opt" && printf '%s\\n' "$wan" | grep -q '^wan 6 ' || exit 0
  mode=$(sed -n 's/^traffic_mode=//p' "$opt" | head -1)
  case "$mode" in tproxy|tun) ;; *) exit 0;; esac
  # Only inspect successfully read snapshots when an IPv6 uplink is available.
  pre6=$(ip6tables -w 1 -t mangle -S PREROUTING 2>/dev/null) || exit 0
  rules6=$(ip -6 rule show 2>/dev/null) || exit 0
  routes6=$(ip -6 route show table all 2>/dev/null) || exit 0
  if ! printf '%s\\n' "$pre6" | grep -Eq ' -j KANO_F50_PRE( |$)' ||
     ! printf '%s\\n' "$rules6" | awk -v mode="$mode" '
       $1=="1776:" && $2=="from" && $3=="all" && $4=="iif" && $6=="lookup" && $7=="17667" {
         if($5=="lo" || (mode=="tun" && $5=="KanoTun"))back=1}
       $1=="1777:" {
       src=mark=tab="";for(i=2;i<NF;i++){if($i=="from")src=$(i+1);if($i=="fwmark")mark=$(i+1);if($i=="lookup")tab=$(i+1)}
       if(src=="all" && tab=="17666" && (mark=="0x10000000/0x10000000" || mark=="268435456/268435456"))found=1}
       END{exit !(back && found)}' ||
     ! printf '%s\\n' "$routes6" | awk -v mode="$mode" '
       {dev=tab=proto="";for(i=1;i<NF;i++){if($i=="dev")dev=$(i+1);if($i=="table")tab=$(i+1);if($i=="proto")proto=$(i+1)}
        if(tab=="17666" && proto=="242" && ((mode=="tproxy" && $1=="local" && ($2=="default" || $2=="::/0") && dev=="lo") || (mode=="tun" && ($1=="default" || $1=="::/0") && dev=="KanoTun")))found=1}
       END{exit !found}'; then
    echo ipv6-policy; exit
  fi
  # Explicit system/mixed stacks need an owned return route for every current TUN prefix.
  if [ "$mode" = tun ] && grep -Eq '^tun_stack=(system|mixed)$' "$opt"; then
    tun6=$(f50_tun6_prefixes) || exit 0
    if [ -n "$tun6" ]; then
      # An empty owned table in the successful snapshot is a known loss even
      # on ip implementations which fail an exact query for an absent table.
      if ! printf '%s\\n' "$routes6" | awk '
        {dev=tab=proto="";for(i=1;i<NF;i++){if($i=="dev")dev=$(i+1);if($i=="table")tab=$(i+1);if($i=="proto")proto=$(i+1)}
         if(dev=="KanoTun" && tab=="17667" && proto=="242")found=1}
        END{exit !found}'; then
        echo ipv6-policy; exit
      fi
      for tun6_prefix in $tun6; do
        f50_tun6_verify_route "$tun6_prefix"; tun6_rc=$?
        case "$tun6_rc" in
          1) echo ipv6-policy; exit;;
          0) ;;
          *) exit 0;;
        esac
      done
    fi
  fi
  if grep -qx 'dns_hijack=on' "$opt" && f50_dns_port "$opt"; then
    # An absent or unreadable IPv6 NAT table reports unknown, not a fault.
    case "$(f50_dns_rules_state "$port" ip6tables)" in
      absent|partial) [ "$(f50_dns_sockets "$pid" "$port")" != ready ] || echo ipv6-dns;;
    esac
  fi
)
f50_watch_reason() (
  opt="$CLASH_ROOT/Policy/options.conf"
  pid=$(f50_core_pid); rc=$?
  if [ "$rc" = 1 ]; then echo core; exit; fi
  [ "$rc" = 0 ] || exit 0
  pre=$(iptables -w 1 -t mangle -S PREROUTING 2>/dev/null) || exit 0
  if grep -qx 'traffic_mode=tproxy' "$opt" && ! printf '%s\\n' "$pre" | grep -Eq ' -j KANO_F50_PRE( |$)'; then
    echo policy; exit
  fi
  if grep -qx 'dns_hijack=on' "$opt" && f50_dns_port "$opt"; then
    rules=$(f50_dns_rules_state "$port")
    case "$rules" in unknown|order) exit 0;;
      *) case "$(f50_dns_sockets "$pid" "$port"):$rules" in
        missing:ready|missing:partial) echo detach; exit ;;
        ready:absent|ready:partial) echo dns; exit ;;
      esac;;
    esac
  fi
  if grep -qx 'ipv6=on' "$opt"; then
    if [ "$#" = 0 ]; then wan=$(f50_boot_network | grep '^wan '); else wan=$1; fi
    f50_watch_ipv6_reason "$opt" "$wan" "$pid"
  fi
)
f50_watch_repair() {
  # This is called after acquiring the Service lease. Re-evaluate the fault under the lock.
  f50_watch_owner "$CLASH_ROOT/Policy" "$2" && [ -n "$3" ] &&
    [ "$(f50_watch_reason)" = "$3" ] || return 1
  export F50_AUTO_REPAIR=1
  case "$3" in
    core) sh "$0" restart ;;
    dns|ipv6-dns) f50_dns_ready "$CLASH_ROOT/Policy/options.conf" && sh "$0" policy apply ;;
    policy|detach|ipv6-policy) sh "$0" policy apply ;;
    *) return 1 ;;
  esac
}
f50_watch_tick() {
  wan=$(f50_boot_network | grep '^wan ')
  fault=$(f50_watch_reason "$wan")
  if [ "$1" = rule ] && [ "$fault" != ipv6-policy ]; then return 0; fi
  if [ -z "$fault" ] || [ -z "$wan" ]; then last_fault=; return 0; fi
  if [ "$wan" != "$last_wan" ] || [ "$fault" != "$last_fault" ]; then
    last_fault=$fault; last_wan=$wan; return 0
  fi
  now=$(date +%s) || return 0
  [ "$now" -ge "$retry_after" ] || return 0
  if [ "$fault" = core ]; then
    if [ "$now" -ge "$reset_at" ]; then reset_at=$((now+900)); restarts=0; fi
    [ "$restarts" -lt 3 ] || return 0
    restarts=$((restarts+1))
  fi
  retry_after=$((now+120))
  last_fault=
  F50_V6_WATCHER= sh "$0" watch-repair "$$" "$fault"
}

f50_v6_enabled() {
  [ ! -e "$1/stopped" ] && grep -q '^[[:space:]]*::' "$1/ipv6_bypass_suffixes.txt" 2>/dev/null &&
    awk '/^ipv6=on$/{v=1}/^traffic_mode=tproxy$/{t=1}END{exit !(v&&t)}' "$1/options.conf" 2>/dev/null
}
f50_watch_current() {
  [ -r "$1/.ipv6-watch" ] && read -r owner < "$1/.ipv6-watch" && [ "$owner" = "$2" ] &&
    f50_v6_enabled "$1" || return 1
  for pid in $(pidof Clash.Core mihomo 2>/dev/null); do
    [ "$(readlink "/proc/$pid/exe")" = "$CLASH_ROOT/Proxy/Clash.Core" ] && return 0
  done
  return 1
}
f50_watch_sync() (
  [ -n "$CLASH_ROOT" ] && [ -f "$0" ] || return 0
  p="$CLASH_ROOT/Policy"
  [ -z "$F50_V6_WATCHER$F50_AUTO_REPAIR" ] || return 0
  case "$1:$2" in
    stop:*|recover:*|policy:flush) rm -f "$p/.ipv6-watch"; return ;;
    start:*|restart:*|boot:*|policy:apply|policy:boot-apply) ;;
    *) return ;;
  esac
  if [ -e "$p/stopped" ] || ! grep -Eq '^traffic_mode=(tun|tproxy)$' "$p/options.conf"; then rm -f "$p/.ipv6-watch"; return; fi
  unset KANO_TPROXY_TASK F50_SERVICE_LEASED F50_INSTALL_TRANSACTION F50_SERVICE_CAPTURED F50_BOOT_RETRY_ACTIVE
  nohup sh "$0" watch-ipv6 </dev/null >/dev/null 2>&1 &
  echo "$!" > "$p/.ipv6-watch"
)
f50_watch_check() {
  f50_watch_current "$CLASH_ROOT/Policy" "$F50_V6_WATCHER" || return 1
  f50_expand_ipv6_bypass_suffixes "$CLASH_ROOT" check
  [ "$?" = 2 ] || return 0
  watch_before=$se
  sleep 3
  f50_expand_ipv6_bypass_suffixes "$CLASH_ROOT" check
  [ "$?" = 2 ] && [ "$watch_before" = "$se" ] || return 0
  sh "$0" policy apply || return 0
}
f50_boot_network() (
  addresses=$(ip -o addr show 2>/dev/null) || exit 1
  {
    printf '%s\\n' "$addresses" | awk '$2!~/^(lo|dummy[0-9]*|KanoTun)$/&&/ scope global/&&!/ (tentative|dadfailed|deprecated)( |$)/{print $2,$3,$4}'
    for family in 4 6; do
      ip -"$family" route show table all 2>/dev/null | awk -v family="$family" '
        $1=="default" {
          dev=via=table=""
          for(i=2;i<NF;i++){if($i=="dev")dev=$(i+1);if($i=="via")via=$(i+1);if($i=="table")table=$(i+1)}
          if(dev!~/^(lo|dummy[0-9]*|KanoTun)?$/ && !/ linkdown/)print "wan",family,dev,via,table
        }'
    done
  } | sort -u
)
if [ "$1" = dns-check ]; then f50_dns_report; exit $?; fi
if [ "$1" = watch-ipv6 ]; then
  export F50_V6_WATCHER=$$
  retry_after=0; reset_at=0; restarts=0; last_fault=
  sleep 3
  while f50_watch_owner "$CLASH_ROOT/Policy" "$$"; do
    echo tick
    if grep -qx 'ipv6=on' "$CLASH_ROOT/Policy/options.conf" && command -v timeout >/dev/null 2>&1; then
      start=$(date +%s)
      timeout 45 ip -6 monitor address rule
      [ "$(date +%s)" -ge $((start+5)) ] && continue
    fi
    sleep 30
  done | while read -r event; do
    # Keep debounce and cooldown state in one consumer across monitor restarts.
    case "$event" in
      tick) f50_watch_tick </dev/null || :; f50_watch_check </dev/null || : ;;
      *Deleted*1776:*|*Deleted*1777:*) f50_watch_tick rule </dev/null || : ;;
      *inet6*) f50_watch_check </dev/null || :; continue ;;
      *) continue ;;
    esac
    if [ "$last_fault" = ipv6-policy ] && [ "$(date +%s)" -ge "$retry_after" ]; then
      sleep 3
      f50_watch_tick </dev/null || :
    fi
  done
  exit 0
fi
f50_retry_boot_service() (
  boot_service=$1
  shift
  boot_root=${F50_ROOT_FALLBACK}
  boot_wait=0; boot_max=1
  if [ "$boot_root" = /data/clash ]; then boot_wait=60; boot_max=6; fi
  boot_wait=\${F50_BOOT_WAIT_MAX:-$boot_wait}
  boot_max=\${F50_BOOT_MAX_ATTEMPTS:-$boot_max}
  wait_lan_v6=0; policy="$boot_root/Policy"
  f50_v6_enabled "$policy" && wait_lan_v6=1
  boot_log="\${boot_root%/*}/kano_policy_boot.log"
  umask 077
  [ "$boot_root" = /data/clash ] || boot_log="$boot_root/kano_policy_boot.log"
  ( : > "$boot_log" ) || boot_log=/dev/null
  boot_record() { echo "$*" >> "$boot_log" || :; }
  boot_attempt=1
  while :; do
    waited=0; previous=
    while [ "$waited" -lt "$boot_wait" ] && [ ! -f "$policy/stopped" ]; do
      current=$(f50_boot_network)
      if [ "$current" = "$previous" ] && printf '%s\\n' "$current" | grep -q '^wan ' &&
         { [ "$wait_lan_v6" = 0 ] || [ -n "$(f50_ipv6_lan_addresses)" ]; }; then
        break
      fi
      previous=$current
      sleep 3; waited=$((waited + 3))
    done
    if [ -f "$policy/stopped" ]; then
      boot_record result=stopped; echo F50_BOOT_SKIPPED=stopped; return 0
    fi
    boot_output=$(F50_BOOT_RETRY_ACTIVE=1 sh "$boot_service" "$@" 2>&1); boot_rc=$?
    boot_stage=controller
    case "$boot_output" in *F50_CORE_STARTED=1*|*START_STATE=started_verified_process*) boot_stage=finalize ;; esac
    case "$boot_output" in *F50_BOOT_RETRY=network*) boot_stage=network_changed ;; esac
    boot_record "attempt=$boot_attempt wait=$waited stage=$boot_stage rc=$boot_rc"
    if [ "$boot_stage" != finalize ] && [ "$boot_rc" -ne 0 ] && [ "$boot_attempt" -lt "$boot_max" ] && [ ! -f "$policy/stopped" ] &&
       ! printf '%s\\n' "$boot_output" | grep -qi '^F50_ERROR=operation_release_unverified$' &&
       printf '%s\\n' "$boot_output" | grep -Eiq 'F50_BOOT_RETRY=network|(i/o|handshake|connection|operation) timeout|timeout was reached|client\\.timeout exceeded|timed out|context deadline exceeded|network is unreachable|temporary failure|connection refused|no such host|could not resolve|failed to connect|f50_error=operation_busy'; then
      boot_record "retry=$boot_attempt"
      echo "F50_WARNING=boot_retry_$boot_attempt"
      sleep "\${F50_BOOT_RETRY_DELAY:-15}"
      boot_attempt=$((boot_attempt + 1))
      continue
    fi
    boot_record "result=$boot_rc"
    [ -z "$boot_output" ] || printf '%s\\n' "$boot_output"
    return "$boot_rc"
  done
)
f50_run_controller_once() (
  case "$1" in snapshot|status|version|--version|help|--help|profile|verify-clean|verify-stopped)
    "$binary" "$@"; exit $?;;
  esac
  f50_dns_root=${F50_ROOT_FALLBACK}
  f50_dns_options="$f50_dns_root/Policy/options.conf"
  f50_dns_backup="$f50_dns_options.ipv6_dns"
  f50_dns_restore_options || exit 1
  case "$1:$2" in start:*|restart:*|boot:*|policy:apply|policy:boot-apply)
    f50_expand_ipv6_bypass_suffixes "$f50_dns_root" || exit 1 ;;
  esac
  case "$1:$2" in start:*|restart:*|boot:*|policy:apply|policy:boot-apply|policy:verify) ;;
    *) "$binary" "$@"; exit $?;;
  esac
  if ! grep -qx 'dns_hijack=on' "$f50_dns_options" || grep -qx 'traffic_mode=off' "$f50_dns_options"; then "$binary" "$@"; exit $?; fi
  split=0
  if grep -qx 'ipv6=on' "$f50_dns_options" && f50_ipv6_nat_unavailable; then split=1; fi
  # Start without redirects. A later policy apply can enable them without restarting the core.
  case "$1:$2" in
    policy:verify)
      if [ "$split" = 0 ] && [ ! -f "$f50_dns_root/Policy/.dns-pending" ]; then "$binary" "$@"; exit $?; fi ;;
    policy:apply|policy:boot-apply)
      if [ "$split" = 0 ] && f50_dns_ready "$f50_dns_options"; then
        "$binary" "$@" || exit $?
        rm -f "$f50_dns_root/Policy/.dns-pending"
        exit 0
      fi ;;
  esac
  [ ! -L "$f50_dns_options" ] || { echo F50_ERROR=ipv6_dns_options_unsafe; exit 1; }
  umask 077
  dns4_batch="$f50_dns_root/Policy/.ipv4_dns.$$"
  f50_dns_finish() {
    f50_dns_exit=$?
    trap - EXIT HUP INT TERM
    f50_dns_restore_options || f50_dns_exit=1
    rm -f "$dns4_batch" "$f50_dns_options.tmp.$$" "$f50_dns_options.restore.$$" || f50_dns_exit=1
    exit "$f50_dns_exit"
  }
  trap f50_dns_finish EXIT
  trap 'exit 130' HUP INT TERM
  cp -p "$f50_dns_options" "$f50_dns_backup" || exit 1
  awk '{if($0=="dns_hijack=on")print "dns_hijack=off";else print}' "$f50_dns_options" > "$f50_dns_options.tmp.$$" &&
    chmod 600 "$f50_dns_options.tmp.$$" && mv -f "$f50_dns_options.tmp.$$" "$f50_dns_options" || exit 1
  "$binary" "$@"; f50_dns_rc=$?
  f50_dns_restore_options || exit 1
  [ "$f50_dns_rc" = 0 ] || exit "$f50_dns_rc"
  pending="$f50_dns_root/Policy/.dns-pending"
  if [ "$1:$2" = policy:verify ]; then
    if [ -f "$pending" ]; then echo F50_WARNING=dns_hijack_pending; exit 0; fi
    f50_ipv4_dns_rules verify || exit 1
  else
    if ! f50_dns_ready "$f50_dns_options"; then
      : > "$pending" || exit 1
      echo F50_WARNING=dns_hijack_pending
      exit 0
    fi
    if [ "$split" = 0 ]; then
      "$binary" policy apply || exit $?
      rm -f "$pending"
      exit 0
    fi
    f50_ipv4_dns_rules apply || exit 1
    rm -f "$pending"
  fi
  echo F50_WARNING=ipv6_nat_unavailable_ipv4_dns_preserved
)
f50_run_controller() {
  if [ -n "$F50_V6_WATCHER" ]; then
    f50_watch_current "$CLASH_ROOT/Policy" "$F50_V6_WATCHER" || return 1
    f50_expand_ipv6_bypass_suffixes "$CLASH_ROOT" check
    [ "$?" = 2 ] || return 0
    # Keep the last applied list if the controller fails after expanding the new prefix.
    bf="$CLASH_ROOT/Policy/device_bypass.txt"
    saved_list="$CLASH_ROOT/Policy/.ipv6-previous.$$"
    if [ -f "$bf" ]; then cp -p "$bf" "$saved_list" || return 1; else : > "$saved_list" || return 1; fi
    if f50_run_controller_once "$@"; then rm -f "$saved_list"; return 0; fi
    mv -f "$saved_list" "$bf"
    return 1
  fi
  if [ "$1" != boot ]; then
    f50_run_controller_once "$@" || return $?
    f50_watch_sync "$@" || echo F50_WARNING=ipv6_watch_failed
    return 0
  fi
  boot_before=$(f50_boot_network)
  f50_run_controller_once "$@"; boot_rc=$?
  if [ "$boot_rc" = 0 ]; then
    f50_watch_sync "$@" || echo F50_WARNING=ipv6_watch_failed
  else
    boot_latch="${F50_ROOT_FALLBACK}/Policy/stopped"
    if [ "$(cat "$boot_latch" 2>/dev/null)" = 'explicit start required' ] &&
       "$binary" verify-stopped && "$binary" verify-clean &&
       [ ! -f "$F50_OPERATION_LOCK/cancelled" ] && rm -f "$boot_latch"; then
      boot_after=$(f50_boot_network)
      [ "$boot_before" = "$boot_after" ] || echo F50_BOOT_RETRY=network
    fi
  fi
  return "$boot_rc"
}
${f50ServicePatchMarker('KANO_IPV6_SUFFIX_LAN_ONLY')}
${f50ServicePatchMarker('KANO_IPV6_DNS_SPLIT')}
`; }

// @f50-section:start table_probe
function buildF50TableProbe() { return `f50_table_absent() {
  case "$1" in
    *'Table does not exist'*|*'table does not exist'*|*'Address family not supported'*|*'address family not supported'*) return 0 ;;
    ip6tables*:*'No such file or directory'*|ip6tables*:*'Protocol not supported'*) return 0 ;;
  esac
  return 1
}
`; }
function buildF50NatProbe() { return buildF50TableProbe() + `if probe=$(ip6tables -w 5 -t nat -S 2>&1); then echo F50_IPV6_NAT=1
elif f50_table_absent "$probe"; then echo F50_IPV6_NAT=0
else echo F50_IPV6_NAT=unknown; fi`; }
// @f50-section:end table_probe
// @f50-section:end ipv6_dns_compat
// @f50-section:end network_blocks
