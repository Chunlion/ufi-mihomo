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
