  const packageOutputValues = (output, prefix) => String(output || '').split('\n')
    .filter((line) => line.startsWith(prefix)).map((line) => line.slice(prefix.length).trim()).filter(Boolean);

  // @f50-section:start restore_config_package
  const restoreConfigPackageFromFile = async (file, opener) => {
    const txId = `${Date.now()}_${createRandomString(6)}`;
    // 先恢复依赖文件，最后替换运行配置。
    const backupFiles = configPackageBackupFiles();
    const restoreFiles = [...backupFiles.filter((item) => item.label !== 'config.yaml'),
      ...backupFiles.filter((item) => item.label === 'config.yaml')];
    const requiredNames = backupFiles.filter((item) => !item.optional).map((item) => item.label);
    const restoreOrderText = restoreFiles.map((item) => item.label).join('\n');
    const confirmed = await askConfirm(
      `mm_config_package_restore_confirm_${createRandomString(4)}`,
      '导入配置包？',
      `将按以下顺序回灌配置文件：<br>${textToHtml(restoreOrderText)}<br><br>缺少必要文件时不会覆盖现有配置。订阅自动更新、备用节点和 Gist 设置不在配置包内。`,
      '开始导入',
      '取消',
      opener,
    );
    if (!confirmed) return false;

    const isZipPackage = /\.zip$/i.test(file.name || '');
    const isTarPackage = /\.(tar\.gz|tgz)$/i.test(file.name || '');
    if (!isZipPackage && !isTarPackage) {
      createToast('仅支持 .tar.gz、.tgz 或 .zip 格式的配置包', 'red');
      return false;
    }
    if (file.size > 8 * 1024 * 1024) {
      createToast('配置包大小不能超过 8 MB', 'red');
      return false;
    }

    const wasRunning = !!(await getCorePid());
    const oldControllerInfo = wasRunning ? await buildControllerInfo() : null;
    const rollbackPath = await createConfigRollbackPoint('config_package_restore');
    if (rollbackPath === null) {
      createToast('无法创建 config.yaml 回滚点；配置包导入已取消，现有配置未改动。', 'red', 9000);
      return false;
    }
    let uploadedPath = '';
    try {
      uploadedPath = await uploadFileToDevice(file);
    } catch (e) {
      createToast(`配置包上传失败<br>${safeTextToHtml(e && e.message ? e.message : e)}`, 'red', 9000);
      return false;
    }
    const requiredNamesCmd = requiredNames.map((name) => shellQuote(name)).join(' ');
    const fileArgs = restoreFiles.map(({ label, path }) => `${shellQuote(label)} ${shellQuote(path)}`);
    const cleanupStagedFilesCmd = restoreFiles.map(({ path }) => `rm -f ${shellQuote(path)}.kano_restore.$$ || true`).join('\n');
    const rollbackFilesCmd = (postCommit) => `
        rollback_restore_file() {
          name="$1"
          dst="$2"
          staged="$dst.${postCommit ? 'kano_post_restore' : 'kano_restore'}.$$"
          rm -f "$staged" 2>/dev/null || true
          if [ -f "$ROLLBACK_DIR/$name.had" ] && [ -f "$ROLLBACK_DIR/$name" ]; then
            cp "$ROLLBACK_DIR/$name" "$staged" && chmod 600 "$staged" && mv -f "$staged" "$dst" || return 1
          elif [ -f "$ROLLBACK_DIR/$name.absent" ]; then
            rm -f "$dst" || return 1
          fi
        }
        ${fileArgs.slice().reverse().map((args) =>
          `rollback_restore_file ${args} || ${postCommit ? 'exit 1' : 'restore_failed=1'}`).join('\n')}`;
    const restoreRes = await runShellWithRoot(`
        set +e
        SRC=${shellQuote(uploadedPath)}
        STAGE=${shellQuote(`/data/kano_config_package_restore_${txId}`)}
        ROLLBACK_DIR=${shellQuote(`/data/kano_config_package_restore_${txId}_rollback`)}
        YQ=${shellQuote(`${CLASH_DIR}/Tools/yq_linux_arm64`)}
        ${prepareYqRuntimeCmd()}
        COMMIT_STARTED=0
        COMMIT_DONE=0
        cleanup_restore_transaction() {
          rc=$?
          trap - EXIT
          if [ "$rc" -ne 0 ] && [ "$COMMIT_STARTED" = "1" ] && [ "$COMMIT_DONE" != "1" ]; then
            restore_failed=0
            ${rollbackFilesCmd(false)}
            if [ "$restore_failed" = 0 ]; then echo RESTORE_TRANSACTION_ROLLED_BACK
            else echo "F50_RECOVERY_PACKAGE=$ROLLBACK_DIR"; echo RESTORE_TRANSACTION_INCOMPLETE; fi
          fi
          ${cleanupStagedFilesCmd}
          rm -rf "$STAGE" 2>/dev/null || true
          if [ "$rc" -ne 0 ]; then
            if [ "$COMMIT_STARTED" = 0 ] || { [ "$COMMIT_DONE" != 1 ] && [ "\${restore_failed:-0}" = 0 ]; }; then
              rm -rf "$ROLLBACK_DIR" || echo "F50_RECOVERY_PACKAGE=$ROLLBACK_DIR"
            else echo "F50_RECOVERY_PACKAGE=$ROLLBACK_DIR"; fi
          fi
          rm -f "$SRC" 2>/dev/null || true
          exit "$rc"
        }
        trap cleanup_restore_transaction EXIT
        [ -s "$SRC" ] || { echo "RESTORE_FAILED: uploaded package missing"; exit 1; }
        rm -rf "$STAGE" "$ROLLBACK_DIR" 2>/dev/null || true
        mkdir -p "$STAGE" "$ROLLBACK_DIR" ${shellQuote(CLASH_PROXY_DIR)} ${shellQuote(`${CLASH_DIR}/Tools`)} || exit 1
        if [ ${shellQuote(isZipPackage ? '1' : '0')} = '1' ]; then
          command -v unzip >/dev/null 2>&1 || { echo "RESTORE_FAILED: unzip missing"; exit 1; }
          unzip -t "$SRC" >/data/kano_config_package_archive_test.out 2>&1 || {
            echo "RESTORE_FAILED: zip integrity test failed"
            cat /data/kano_config_package_archive_test.out 2>/dev/null || true
            exit 1
          }
          archive_names=$(unzip -Z1 "$SRC" 2>/dev/null); list_rc=$?
          if [ "$list_rc" != 0 ]; then
            archive_listing=$(unzip -l "$SRC" 2>/dev/null); list_rc=$?
            archive_names=$(printf '%s\\n' "$archive_listing" | awk '/^[ \\t]*[0-9]+[ \\t]+[-0-9]+[ \\t]+[0-9:]+[ \\t]+/ {sub(/^[ \\t]*[0-9]+[ \\t]+[-0-9]+[ \\t]+[0-9:]+[ \\t]+/,"");print}')
          fi
          [ "$list_rc" = 0 ] || { echo "RESTORE_FAILED: zip listing failed"; exit 1; }
        else
          command -v tar >/dev/null 2>&1 || { echo "RESTORE_FAILED: tar missing"; exit 1; }
          tar -tzf "$SRC" >/data/kano_config_package_archive_list.out 2>&1 || {
            echo "RESTORE_FAILED: tar integrity test failed"
            cat /data/kano_config_package_archive_list.out 2>/dev/null || true
            exit 1
          }
          archive_names=$(cat /data/kano_config_package_archive_list.out) || exit 1
        fi
        [ -n "$archive_names" ] || { echo "RESTORE_FAILED: empty archive listing"; exit 1; }
        while IFS= read -r member; do
          case "$member" in /*|../*|*/../*|*/..|..|*\\\\*|*[[:cntrl:]]*) echo "RESTORE_FAILED: unsafe archive path"; exit 1;; esac
        done <<EOF_F50_RESTORE_MEMBERS
$archive_names
EOF_F50_RESTORE_MEMBERS
        if [ ${shellQuote(isZipPackage ? '1' : '0')} = '1' ]; then
          unzip -q "$SRC" -d "$STAGE" || { echo "RESTORE_FAILED: unzip failed"; exit 1; }
        else
          tar -xzf "$SRC" -C "$STAGE" || { echo "RESTORE_FAILED: tar failed"; exit 1; }
        fi
        if find "$STAGE" -type l 2>/dev/null | grep -q .; then
          echo "RESTORE_FAILED: package contains symbolic links"
          exit 1
        fi
        if find "$STAGE" ! -type f ! -type d 2>/dev/null | grep -q .; then
          echo "RESTORE_FAILED: package contains unsupported file types"
          exit 1
        fi
        stage_kb="$(du -sk "$STAGE" 2>/dev/null | awk '{print $1}')"
        echo "$stage_kb" | grep -Eq '^[0-9]+$' || stage_kb=0
        [ "$stage_kb" -le 32768 ] || { echo "RESTORE_FAILED: extracted package exceeds 32 MiB"; exit 1; }
        missing=0
        for name in ${requiredNamesCmd}; do
          if [ ! -f "$STAGE/$name" ]; then
            echo "RESTORE_MISSING: $name"
            missing=1
          fi
        done
        [ "$missing" -eq 0 ] || exit 2
        for name in ${requiredNamesCmd}; do
          file_size="$(wc -c < "$STAGE/$name" 2>/dev/null || echo 0)"
          echo "$file_size" | grep -Eq '^[0-9]+$' || file_size=0
          [ "$file_size" -le 8388608 ] || { echo "RESTORE_FAILED: $name exceeds 8 MiB"; exit 1; }
        done
        [ -s "$STAGE/config.yaml" ] || { echo "RESTORE_FAILED: config.yaml empty"; exit 1; }
        ${yqExecutableCheckCmd()}
        for yaml_file in "$STAGE/config.yaml" "$STAGE/template.yaml" "$STAGE/template.base.yaml"; do
          "$YQ" e '.' "$yaml_file" >/dev/null 2>/data/kano_config_package_yaml_test.out || {
            echo "RESTORE_FAILED: invalid YAML in $(basename "$yaml_file")"
            cat /data/kano_config_package_yaml_test.out 2>/dev/null || true
            exit 1
          }
          root_type="$("$YQ" e 'type' "$yaml_file" 2>/dev/null)"
          [ "$root_type" = "!!map" ] || {
            echo "RESTORE_FAILED: $(basename "$yaml_file") root must be a map"
            exit 1
          }
        done
        for json_file in "$STAGE/rule_override.json" "$STAGE/rule_override_applied.json"; do
          if command -v jq >/dev/null 2>&1; then
            jq -e 'type == "object"' "$json_file" >/dev/null 2>&1 || { echo "RESTORE_FAILED: invalid JSON object in $(basename "$json_file")"; exit 1; }
          else
            "$YQ" e -e 'type == "!!map"' "$json_file" >/dev/null 2>&1 || { echo "RESTORE_FAILED: invalid JSON object in $(basename "$json_file")"; exit 1; }
          fi
        done
        override_size="$(wc -c < "$STAGE/override.js")" || exit 1
        [ "$override_size" -le ${OVERRIDE_JS_MAX_BYTES} ] || { echo "RESTORE_FAILED: override.js exceeds ${OVERRIDE_JS_MAX_BYTES} bytes"; exit 1; }
        stage_restore_file() {
          name="$1"
          dst="$2"
          src="$STAGE/$name"
          if [ "$3" = 1 ] && [ ! -e "$src" ]; then echo "PRESERVED_OPTIONAL: $name"; return 0; fi
          [ ! -L "$src" ] && [ ! -L "$dst" ] || return 1
          staged="$dst.kano_restore.$$"
          mkdir -p "$(dirname "$dst")" || return 1
          if [ -e "$dst" ]; then
            cp "$dst" "$ROLLBACK_DIR/$name" || return 1
            touch "$ROLLBACK_DIR/$name.had" || return 1
          else
            touch "$ROLLBACK_DIR/$name.absent" || return 1
          fi
          cp "$src" "$staged" || return 1
          chmod 600 "$staged" || return 1
          touch "$ROLLBACK_DIR/$name.selected" || return 1
          echo "STAGED: $name"
        }
        commit_restore_file() {
          name="$1"
          dst="$2"
          [ -f "$ROLLBACK_DIR/$name.selected" ] || return 0
          staged="$dst.kano_restore.$$"
          [ -f "$staged" ] || return 1
          mv -f "$staged" "$dst" || return 1
          echo "RESTORED: $name"
        }
        export F50_LIVE_CONFIG=${shellQuote(CLASH_CONFIG)}
        export F50_FIXED_SECRET=${shellQuote(F50_DEFAULT_SECRET)}
        if [ -s "$F50_LIVE_CONFIG" ]; then
          "$YQ" e '.secret = (load(strenv(F50_LIVE_CONFIG)).secret // strenv(F50_FIXED_SECRET))' "$STAGE/config.yaml" > "$STAGE/config.safe" || exit 1
        else
          "$YQ" e '.secret = strenv(F50_FIXED_SECRET)' "$STAGE/config.yaml" > "$STAGE/config.safe" || exit 1
        fi
        mv -f "$STAGE/config.safe" "$STAGE/config.yaml" || exit 1
        unset F50_LIVE_CONFIG F50_FIXED_SECRET
        ${fileArgs.map((args, i) => `stage_restore_file ${args} ${restoreFiles[i].optional ? 1 : 0} || exit 1`).join('\n')}
        COMMIT_STARTED=1
        ${fileArgs.map((args) => `commit_restore_file ${args} || exit 1`).join('\n')}
        COMMIT_DONE=1
        sync 2>/dev/null || true
        ${pruneKanoBackupsCmd()}
        rm -f /data/kano_config_package_archive_test.out /data/kano_config_package_archive_list.out /data/kano_config_package_yaml_test.out 2>/dev/null || true
        echo "RESTORE_ROLLBACK_DIR=$ROLLBACK_DIR"
        echo "RESTORE_DONE"
        `, 90 * 1000);
    const restoreOutput = String(restoreRes.content || '');
    if (!restoreRes.success || !restoreOutput.includes('RESTORE_DONE')) {
      const missingFiles = packageOutputValues(restoreOutput, 'RESTORE_MISSING: ');
      if (missingFiles.length > 0) {
        createToast(`配置包缺少必要文件，导入已停止<br>${textToHtml(missingFiles.join('\n'))}`, 'red', 10000);
      } else {
        createToast(`配置包导入失败<br>${safeTextToHtml(restoreOutput)}`, 'red', 10000);
      }
      return false;
    }

    const [packageRollbackDir] = packageOutputValues(restoreOutput, 'RESTORE_ROLLBACK_DIR=');
    const restoreOriginalConfigOnly = (context) => restoreOrRemoveConfigAtRollback(rollbackPath, context);
    const applyPackage = async ({ recovering = false } = {}) => {
      const reload = await reloadConfigHot(oldControllerInfo);
      if (reload.success) return reapplyPolicyRulesSilent();
      if (!recovering) createToast(`配置热重载失败，已改用服务重启<br>${safeTextToHtml(reload.responseText || reload.content || '')}`, 'yellow');
      return restartClashOk({ skipCheck: true });
    };
    const rollbackRestoredPackage = async (context = '配置包导入', detail = '') => {
      if (!packageRollbackDir) {
        const configRestored = await restoreOriginalConfigOnly(context);
        createToast(
          `${escapeHtml(context)}失败；完整配置包回滚点缺失，config.yaml ${configRestored ? '已恢复' : '未能恢复'}`,
          'red',
          10000,
        );
        return false;
      }
      const rollbackRes = await runShellWithRoot(`
        set +e
        ROLLBACK_DIR=${shellQuote(packageRollbackDir)}
        [ -d "$ROLLBACK_DIR" ] || { echo "PACKAGE_ROLLBACK_MISSING: $ROLLBACK_DIR"; exit 1; }
        ${rollbackFilesCmd(true)}
        sync 2>/dev/null || true
        rm -rf "$ROLLBACK_DIR" 2>/dev/null || true
        echo "PACKAGE_RESTORE_ROLLED_BACK"
      `, 45 * 1000);
      if (!rollbackRes.success || !String(rollbackRes.content || '').includes('PACKAGE_RESTORE_ROLLED_BACK')) {
        const configRestored = await restoreOriginalConfigOnly(context);
        createToast(
          `${escapeHtml(context)}失败，且完整配置包回滚失败；config.yaml ${configRestored ? '已单独恢复' : '也未能恢复'}<br>${safeTextToHtml(rollbackRes.content || detail || '')}`,
          'red',
          10000,
        );
        return false;
      }
      if (!wasRunning) {
        createToast(`${escapeHtml(context)}失败，已恢复导入前的配置，核心保持停止`, 'yellow', 9000);
        return true;
      }
      const sanitized = await sanitizeConfigForTProxy({ showToast: false, errorToast: false });
      const runtimeRecovered = sanitized ? await applyPackage({ recovering: true }) : await restartClashOk({ skipCheck: true });
      createToast(
        `${escapeHtml(context)}失败，已恢复导入前的配置${runtimeRecovered ? '和运行状态' : '；核心或网络策略未能恢复'}${detail ? `<br>${safeTextToHtml(detail)}` : ''}`,
        runtimeRecovered ? 'yellow' : 'red',
        9000,
      );
      return runtimeRecovered;
    };

    if (!(await sanitizeConfigForTProxy({ showToast: false, errorToast: false }))) {
      await rollbackRestoredPackage('导入配置包清理');
      return false;
    }
    if (wasRunning && !(await applyPackage())) {
      await rollbackRestoredPackage('导入配置包后启动');
      return false;
    }

    if (packageRollbackDir) {
      await runShellWithRoot(`rm -rf ${shellQuote(packageRollbackDir)} 2>/dev/null || true`);
    }
    const restoredFiles = packageOutputValues(restoreOutput, 'RESTORED: ');
    createToast(`配置包已回灌${wasRunning ? '' : '，核心保持停止'}<br>已恢复文件：${textToHtml(restoredFiles.join('\n') || restoreOrderText)}`, 'green', 9000);
    if (wasRunning && refreshSubscriptionAfterRestore) await refreshSubscriptionAfterRestore();
    return true;
  };

  // @f50-section:end restore_config_package
  const packageUploadEl = createImportInput('.tar.gz,.tgz,.zip,application/gzip,application/zip', '导入配置包', restoreConfigPackageFromFile);

  const backupBtn = createActionButton('导出配置包');
  backupBtn.onclick = async () => {
    if (!(await ensureReady({ readOnly: true }))) return;
    return runCriticalButtonOperation('导出配置包', backupBtn, '导出中…', async () => {
      try { await exportConfigPackage(); }
      catch (error) { createToast(`配置包导出失败<br>${safeTextToHtml(error?.message || String(error))}`, 'red'); }
    });
  };
  // @f50-section:start export_config_package
  const exportConfigPackage = async () => {
    createToast('正在导出猫猫配置包…', 'green');
    const t = `${Date.now()}_${Array.from(crypto.getRandomValues(new Uint8Array(16)), b => b.toString(16).padStart(2, '0')).join('')}`;
    const backupFiles = configPackageBackupFiles();
    const defaultOverrideJsForBackup = buildDefaultOverrideJs();
    const defaultRuleOverrideJsonForBackup = JSON.stringify(defaultRuleOverrideConfig(), null, 2) + '\n';
    const copyBackupFilesCmd = backupFiles.map((item) => `
        copy_backup_file ${shellQuote(item.path)} ${shellQuote(item.label)}
        `).join('');
    const res = await runShellWithRoot(`
        set -e
        UPLOAD_DIR=${shellQuote(`${F50_FILES_DIR}/uploads`)}
        PKG_DIR=/data/kano_config_package_${t}
        PKG_BASE="$UPLOAD_DIR/mm_config_package_${t}"
        PKG=
        PACK_READY=0
        trap 'rm -rf "$PKG_DIR"; [ "$PACK_READY" = 1 ] || rm -f "$PKG"' EXIT
        mkdir -p "$UPLOAD_DIR"
        rm -rf "$UPLOAD_DIR"/mm_config_package_* 2>/dev/null || true
        mkdir -p "$PKG_DIR"
        packed_count=0
        omitted_count=0
        copy_backup_file() {
          src="$1"
          name="$2"
          if [ -f "$src" ]; then
            cp "$src" "$PKG_DIR/$name" || exit 1
            chmod 600 "$PKG_DIR/$name" || return 1
            packed_count=$((packed_count + 1))
            echo "PACKED: $name"
            return 0
          fi
          # 源文件缺失时按名称兜底：mac_bypass.txt 是 tproxy 模式下 device_bypass 的派生镜像，
          # 从未保存过网络设置的设备上本来就不存在，不能因此判导出失败。
          case "$name" in
            config.yaml)
              echo "MISSING_REQUIRED: $name"
              return 1
              ;;
            template.yaml)
              cp "$PKG_DIR/config.yaml" "$PKG_DIR/$name" || return 1
              ;;
            template.base.yaml)
              cp "$PKG_DIR/template.yaml" "$PKG_DIR/$name" || return 1
              ;;
            subscription_urls.txt)
              printf '%s\n' '# KANO_SUB_RULE_MODE=template' > "$PKG_DIR/$name" || return 1
              ;;
            override.js)
              printf '%s' ${shellQuote(defaultOverrideJsForBackup)} > "$PKG_DIR/$name" || return 1
              ;;
             sub_rule_mode.conf)
               mode=$(sed -n 's/^# KANO_SUB_RULE_MODE=//p' "$PKG_DIR/subscription_urls.txt" | head -n 1 | tr -d '\\r')
               case "$mode" in original) ;; *) mode=template ;; esac
               printf 'KANO_SUB_RULE_MODE=%s\\n' "$mode" > "$PKG_DIR/$name" || return 1
               ;;
             config_source.conf|sub_user_agent.conf|mac_bypass.txt|device_bypass.txt|ipv6_bypass_suffixes.txt|direct_domain.list|direct_ip.list|proxy_domain.list|reject_domain.list)
              : > "$PKG_DIR/$name" || return 1
              ;;
            rule_override.json|rule_override_applied.json)
              printf '%s' ${shellQuote(defaultRuleOverrideJsonForBackup)} > "$PKG_DIR/$name" || return 1
              ;;
            ipv6_snat_mappings.txt)
              # An absent mapping is not an instruction to erase existing mappings on restore.
              omitted_count=$((omitted_count + 1))
              echo "OMITTED_OPTIONAL: $name"
              return 0
              ;;
            device_notes.json)
              printf '%s\n' '{}' > "$PKG_DIR/$name" || return 1
              ;;
            *)
              echo "MISSING_REQUIRED: $name"
              return 1
              ;;
          esac
          chmod 600 "$PKG_DIR/$name" || return 1
          packed_count=$((packed_count + 1))
          echo "DEFAULTED: $name"
        }
        ${copyBackupFilesCmd}
        [ "$((packed_count + omitted_count))" -eq ${backupFiles.length} ] || {
          echo "PACK_FAILED: incomplete package ($packed_count copied, $omitted_count optional omissions/${backupFiles.length})"
          exit 1
        }
        if command -v tar >/dev/null 2>&1; then
          PKG="$PKG_BASE.tar.gz"
          (cd "$PKG_DIR" && tar -czf "$PKG" .)
        elif command -v zip >/dev/null 2>&1; then
          PKG="$PKG_BASE.zip"
          (cd "$PKG_DIR" && zip -q -r "$PKG" .)
        else
          echo "PACK_FAILED: tar/zip missing"
          exit 1
        fi
        rm -rf "$PKG_DIR" 2>/dev/null || true
        [ -s "$PKG" ] || { echo "PACK_FAILED: empty package"; exit 1; }
        (
          unset KANO_TPROXY_TASK
          exec nohup sh -c 'sleep 300; rm -f "$1"' sh "$PKG"
        ) </dev/null >/dev/null 2>&1 &
        chmod 644 "$PKG"
        echo "PACKAGE_NAME=$(basename "$PKG")"
        PACK_READY=1
        `, 30 * 1000);
    if (!res.success) return createToast(`配置包导出失败<br>${safeTextToHtml(res.content || '')}`, 'red');
    const [packageName = `mm_config_package_${t}.tar.gz`] = packageOutputValues(res.content, 'PACKAGE_NAME=');
    const packedFiles = packageOutputValues(res.content, 'PACKED: ');
    const defaultedFiles = packageOutputValues(res.content, 'DEFAULTED: ');
    createToast(
      `配置包已导出<br>包含文件：${textToHtml([...packedFiles, ...defaultedFiles].join('\n') || '无')}` +
        (defaultedFiles.length ? `<br>已补默认文件：${textToHtml(defaultedFiles.join('\n'))}` : ''),
      defaultedFiles.length ? 'yellow' : 'green',
      8000,
    );
    const a = document.createElement('a');
    a.download = `猫猫配置备份包_${t}${packageName.endsWith('.zip') ? '.zip' : '.tar.gz'}`;
    a.href = `/api/uploads/${encodeURIComponent(packageName)}`;
    a.target = '_blank';
    a.style.display = 'none';
    document.body.appendChild(a);
    a.click();
    a.remove();
  };
  // @f50-section:end export_config_package
