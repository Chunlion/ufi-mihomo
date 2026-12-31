  const gistBootBlockCmd = (snapshot = '') => `awk -v saved=${shellQuote(snapshot)} '
    function insert( line, rc) {
      while ((rc = (getline line < saved)) > 0) print line
      close(saved)
      if (rc < 0) exit 1
    }
    { key=$0; sub(/\\r$/, "", key) }
    saved != "" && NR == 1 {
      if (key ~ /^#!/) { print; insert(); next }
      insert()
    }
    key == "# KANO_GIST_SYNC_BEGIN" {
      if (seen++) { bad=1; exit 1 }
      inside=1
      if (saved != "") next
    }
    saved == "" && inside { print }
    key == "# KANO_GIST_SYNC_END" {
      if (!inside) { bad=1; exit 1 }
      inside=0
      next
    }
    saved != "" && !inside { print }
    END {
      if (inside || bad) exit 1
      if (saved != "" && NR == 0) insert()
    }' "$BOOT_SOURCE"`;

  const removeBootLinesCmd = ({ enable = false, removeGist = false, restoreGistFrom = '' } = {}) => `
        (
          set -e
          BOOT_LOCK=/dev/kano_boot_write.lock
          if ! mkdir "$BOOT_LOCK" 2>/dev/null; then
            mkdir "$BOOT_LOCK/recover" 2>/dev/null || { echo BOOT_WRITE_BUSY; exit 1; }
            owner=$(cat "$BOOT_LOCK/pid" 2>/dev/null || true)
            case "$owner" in
              ''|*[!0-9]*)
                sleep 1
                owner=$(cat "$BOOT_LOCK/pid" 2>/dev/null || true)
                case "$owner" in ''|*[!0-9]*) ;; *) rmdir "$BOOT_LOCK/recover"; echo BOOT_WRITE_BUSY; exit 1 ;; esac
                rm -f "$BOOT_LOCK/pid"
                rmdir "$BOOT_LOCK/recover"; rmdir "$BOOT_LOCK" 2>/dev/null || { echo BOOT_WRITE_BUSY; exit 1; } ;;
              *)
                if kill -0 "$owner" 2>/dev/null; then
                  rmdir "$BOOT_LOCK/recover"
                  echo BOOT_WRITE_BUSY; exit 1
                fi
                rm -f "$BOOT_LOCK/pid"
                rmdir "$BOOT_LOCK/recover"
                rmdir "$BOOT_LOCK" || exit 1
                ;;
            esac
            mkdir "$BOOT_LOCK" 2>/dev/null || { echo BOOT_WRITE_BUSY; exit 1; }
          fi
          printf '%s\\n' "$$" > "$BOOT_LOCK/pid" || exit 1
          BOOT_TMP=${shellQuote(`${BOOT_FILE}.kano`)}.$$
          trap 'rm -f "$BOOT_TMP" "$BOOT_LOCK/pid"; rmdir "$BOOT_LOCK"' EXIT
          trap 'exit 1' HUP INT TERM
          BOOT_SOURCE=${shellQuote(BOOT_FILE)}
          ${restoreGistFrom ? '[ ! -L "$BOOT_SOURCE" ] || exit 1\n          ' : ''}[ -f "$BOOT_SOURCE" ] || BOOT_SOURCE=/dev/null
          ${restoreGistFrom ? `${gistBootBlockCmd(restoreGistFrom)} > "$BOOT_TMP" || exit 1
          if cmp -s "$BOOT_SOURCE" "$BOOT_TMP"; then exit 0; fi` : `awk \
            -v remove_gist=${removeGist ? 1 : 0} \
            -v async=${shellQuote(BOOT_ASYNC_LINE)} \
            -v cleanup=${shellQuote(BOOT_CLEANUP_LINE)} \
            -v runtime=${shellQuote(LEGACY_BOOT_SERVICE_LINE)} \
            -v service=${shellQuote(BOOT_SERVICE_LINE)} \
            -v legacy_wrapper=${shellQuote(LEGACY_BOOT_FIX_WRAPPER_LINE)} \
            -v legacy_inotify=${shellQuote(LEGACY_BOOT_INOTIFY_LINE)} \
            -v inotify=${shellQuote(BOOT_INOTIFY_LINE)} \
            -v legacy_policy=${shellQuote(LEGACY_BOOT_POLICY_TOOLS_LINE)} \
            -v policy=${shellQuote(BOOT_POLICY_TOOLS_LINE)} \
            -v mac=${shellQuote(LEGACY_BOOT_MAC_BYPASS_LINE)} \
            '{ sub(/\\r$/, ""); line=$0; gsub(/^[ \t]+|[ \t]+$/, "", line);
               if(remove_gist && line == "# KANO_GIST_SYNC_BEGIN") { if(gist) exit 1; gist=1; next }
               if(remove_gist && line == "# KANO_GIST_SYNC_END") { if(!gist) exit 1; gist=0; next }
               if(remove_gist && gist) next;
               if(line != "/data/clash/Scripts/Clash.Service start" && line != async && line != cleanup && line != runtime && line != service && line != legacy_wrapper && line != legacy_inotify && line != inotify && line != legacy_policy && line != policy && line != mac) print }
             END { if(remove_gist && gist) exit 1 }' \
           "$BOOT_SOURCE" > "$BOOT_TMP" || exit 1`}
          ${enable ? `printf '%s\\n' ${shellQuote(BOOT_ASYNC_LINE)} >> "$BOOT_TMP" || exit 1` : ''}
          sh -n "$BOOT_TMP" || exit 1
          mv "$BOOT_TMP" ${shellQuote(BOOT_FILE)} || exit 1
        ) || exit $?
        `;

  // 策略脚本仍保留为高级功能，但不再成为基础开机自启的必需项。


  const syncSafePolicyFilesCmd = () => `
        mkdir -p ${shellQuote(CLASH_POLICY_DIR)} ${shellQuote(CLASH_SAFE_POLICY_DIR)} || exit 1
        sync_policy_file() {
          src="$1"; dst="$2"; staged="$dst.kano_sync.$$"
          [ ! -L "$src" ] && [ ! -L "$dst" ] || return 1
          [ -f "$src" ] || printf '# empty\\n' > "$src" || return 1
          if ! cp "$src" "$staged" || ! chmod 600 "$staged" || ! mv -f "$staged" "$dst"; then
            rm -f "$staged"; echo F50_ERROR=policy_copy_failed; return 1
          fi
          chmod 600 "$src" || return 1
        }
        sync_policy_file ${shellQuote(CLASH_REJECT_DOMAIN_FILE)} ${shellQuote(CLASH_SAFE_REJECT_DOMAIN_FILE)} || exit 1
        sync_policy_file ${shellQuote(CLASH_DIRECT_DOMAIN_FILE)} ${shellQuote(CLASH_SAFE_DIRECT_DOMAIN_FILE)} || exit 1
        sync_policy_file ${shellQuote(CLASH_DIRECT_IP_FILE)} ${shellQuote(CLASH_SAFE_DIRECT_IP_FILE)} || exit 1
        sync_policy_file ${shellQuote(CLASH_PROXY_DOMAIN_FILE)} ${shellQuote(CLASH_SAFE_PROXY_DOMAIN_FILE)} || exit 1
        `;


  const prepareYqRuntimeCmd = () => `
        KANO_YQ_RUNTIME=/data/kano_yq_runtime
        KANO_YQ_TMP="$KANO_YQ_RUNTIME/tmp"
        KANO_YQ_HOME="$KANO_YQ_RUNTIME/home"
        mkdir -p "$KANO_YQ_TMP" "$KANO_YQ_HOME" || {
          echo "YQ_RUNTIME_PREPARE_FAILED: cannot create $KANO_YQ_RUNTIME"
          exit 1
        }
        chmod 700 "$KANO_YQ_RUNTIME" "$KANO_YQ_TMP" "$KANO_YQ_HOME" 2>/dev/null || true
        export TMPDIR="$KANO_YQ_TMP"
        export TMP="$KANO_YQ_TMP"
        export TEMP="$KANO_YQ_TMP"
        export HOME="$KANO_YQ_HOME"
        export XDG_CONFIG_HOME="$KANO_YQ_HOME"
        `;

  const pruneKanoBackupsCmd = (keep = 8) => `
        prune_kano_backup_series() {
          base="$1"
          max_keep="$2"
          count=0
          ls -1t "\${base}".before_* 2>/dev/null | while IFS= read -r stale; do
            case "$stale" in *.source|*.source.absent) continue ;; esac
            count=$((count + 1))
            [ "$count" -le "$max_keep" ] || rm -f "$stale" "$stale.source" "$stale.source.absent" 2>/dev/null || true
          done
        }
        prune_kano_backup_series ${shellQuote(CLASH_CONFIG)} ${shellQuote(String(keep))}
        prune_kano_backup_series ${shellQuote(CLASH_TEMPLATE)} ${shellQuote(String(keep))}
        prune_kano_backup_series ${shellQuote(CLASH_TEMPLATE_BASE)} ${shellQuote(String(keep))}
        `;

  const addBootLinesCmd = () => `
        [ -x ${shellQuote(CLASH_SERVICE)} ] && grep -qxF ${shellQuote(`# KANO_SERVICE_WRAPPER_VERSION=${CLASH_SERVICE_WRAPPER_VERSION}`)} ${shellQuote(CLASH_SERVICE)} || exit 1
        ${removeBootLinesCmd({ enable: true })}
        `;
